"""Авторизация: OAuth 2.0 Resource Owner Password Grant → JWT Bearer-токен."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.security import OAuth2PasswordRequestForm

from smdai.api.deps import ClientIp, Ctx, CurrentUser, Db
from smdai.api.schemas import Token, UserOut
from smdai.services.auth import authenticate

router = APIRouter(prefix="/api/auth", tags=["Авторизация"])


@router.post("/token", response_model=Token)
def login(form: Annotated[OAuth2PasswordRequestForm, Depends()], ctx: Ctx, db: Db, ip: ClientIp) -> Token:
    _, token = authenticate(ctx, db, form.username, form.password, ip)
    return Token(access_token=token)


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser) -> UserOut:
    return UserOut.of(user)
