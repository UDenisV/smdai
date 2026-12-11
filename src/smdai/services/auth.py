"""Проверка учётных данных с блокировкой подбора пароля."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from smdai.db.models import User
from smdai.services import audit
from smdai.services.audit import Event
from smdai.services.context import AppContext
from smdai.services.errors import ServiceError
from smdai.services.security import create_access_token, verify_password


def authenticate(ctx: AppContext, db: Session, username: str, password: str, ip: str | None) -> tuple[User, str]:
    """Возвращает пользователя и JWT-токен доступа; неудачи фиксируются в AuditLog."""
    limit = ctx.settings.max_failed_logins
    user = db.scalar(select(User).where(User.username == username))
    locked = user is not None and user.failed_logins >= limit
    if user is None or not user.is_active or locked or not verify_password(user.password_hash, password):
        if user is not None and not locked:
            user.failed_logins += 1
        audit.record(
            db,
            Event.LOGIN_FAILED,
            user=user,
            ip=ip,
            severity="warning",
            username=username,
            reason="locked" if locked else "bad_credentials",
        )
        if user is not None and not locked and user.failed_logins == limit:
            audit.raise_alert(db, "account_locked", f"Учётная запись {user.username} заблокирована после неудачных входов", ip=ip)
        db.commit()
        raise ServiceError(401, "Учётная запись заблокирована, обратитесь к администратору" if locked else "Неверное имя пользователя или пароль")
    user.failed_logins = 0
    user.last_login_at = datetime.now(UTC)
    audit.record(db, Event.LOGIN, user=user, ip=ip)
    db.commit()
    token = create_access_token(user.id, user.role.name, ctx.settings.jwt_secret, ctx.settings.access_token_minutes)
    return user, token
