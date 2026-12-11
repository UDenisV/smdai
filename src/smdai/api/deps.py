"""Зависимости FastAPI: контекст, сессия БД, текущий пользователь, проверка прав.

Токен доступа (JWT, выданный по OAuth 2.0 Password Grant) принимается:
  * из заголовка Authorization: Bearer — для API и интеграций (SIEM);
  * из HttpOnly-cookie — для веб-интерфейса. Изменяющие запросы с cookie
    дополнительно требуют заголовок X-CSRF-Token (защита от CSRF).
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from smdai.db.models import User
from smdai.services import audit
from smdai.services.audit import Event
from smdai.services.context import AppContext
from smdai.services.security import Permission, decode_access_token

TOKEN_COOKIE = "smdai_token"
CSRF_HEADER = "x-csrf-token"
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/token", auto_error=False)


def get_ctx(request: Request) -> AppContext:
    return request.app.state.ctx


def get_db(ctx: Annotated[AppContext, Depends(get_ctx)]) -> Iterator[Session]:
    yield from ctx.db.session()


def client_ip(request: Request) -> str | None:
    # за обратным прокси (nginx в Docker) реальный адрес передаётся в X-Real-IP
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


def csrf_token(access_token: str, secret: str) -> str:
    return hmac.new(secret.encode(), b"csrf:" + access_token.encode(), hashlib.sha256).hexdigest()[:32]


Ctx = Annotated[AppContext, Depends(get_ctx)]
Db = Annotated[Session, Depends(get_db)]
ClientIp = Annotated[str | None, Depends(client_ip)]


def get_current_user(
    request: Request, bearer: Annotated[str | None, Depends(oauth2_scheme)], ctx: Ctx, db: Db
) -> User:
    token = bearer or request.cookies.get(TOKEN_COOKIE)
    user_id = decode_access_token(token, ctx.settings.jwt_secret) if token else None
    user = db.get(User, user_id) if user_id else None
    if user is None or not user.is_active:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Требуется авторизация",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not bearer and request.method not in _SAFE_METHODS:
        sent = request.headers.get(CSRF_HEADER, "")
        if not hmac.compare_digest(sent, csrf_token(token, ctx.settings.jwt_secret)):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Недействительный CSRF-токен, обновите страницу")
    request.state.user = user
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def has_permission(user: User, permission: Permission) -> bool:
    return permission.value in user.role.permissions


def require(permission: Permission):
    """Проверка права по RBAC; отказ фиксируется в AuditLog с оповещением администратора."""

    def checker(user: CurrentUser, db: Db, request: Request, ip: ClientIp) -> User:
        if not has_permission(user, permission):
            audit.record(
                db,
                Event.ACCESS_DENIED,
                user=user,
                ip=ip,
                severity="warning",
                permission=permission.value,
                path=request.url.path,
                method=request.method,
            )
            audit.raise_alert(
                db,
                "access_denied",
                f"Попытка несанкционированного доступа: {user.username} → {request.method} {request.url.path}",
                username=user.username,
                permission=permission.value,
                ip=ip,
            )
            db.commit()
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Недостаточно прав для выполнения операции")
        return user

    return checker
