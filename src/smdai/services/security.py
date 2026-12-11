"""Аутентификация (OAuth 2.0 Password Grant + JWT Bearer) и ролевая модель RBAC."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_hasher = PasswordHasher()


class Permission(StrEnum):
    MARK = "mark"  # маркировка объектов
    VERIFY = "verify"  # верификация фрагментов, атрибуция
    DOWNLOAD = "download"  # выгрузка маркированных объектов
    VIEW_HISTORY = "view_history"  # история маркировок и верификаций
    VIEW_AUDIT = "view_audit"  # журнал AuditLog
    REPORTS = "reports"  # отчёты об инцидентах
    VIEW_ALERTS = "view_alerts"
    ADMIN_USERS = "admin_users"
    ADMIN_WHITELIST = "admin_whitelist"
    ADMIN_REGISTRY = "admin_registry"
    ADMIN_SYSTEM = "admin_system"
    ADMIN_SOURCES = "admin_sources"  # подключения к защищаемым СУБД
    ADMIN_POLICIES = "admin_policies"  # политики маркировки
    ADMIN_BACKUP = "admin_backup"  # резервное копирование и регламентные задания


class RoleName(StrEnum):
    ADMIN = "admin"
    OFFICER = "officer"


ROLE_TITLES = {
    RoleName.ADMIN: "Администратор",
    RoleName.OFFICER: "Офицер информационной безопасности",
}

# Разделение обязанностей: администратор настраивает систему, но не выпускает
# маркированные объекты и не ведёт расследования; офицер ИБ — наоборот.
ROLE_PERMISSIONS: dict[RoleName, set[Permission]] = {
    RoleName.ADMIN: {
        Permission.VIEW_AUDIT,
        Permission.VIEW_HISTORY,
        Permission.VIEW_ALERTS,
        Permission.ADMIN_USERS,
        Permission.ADMIN_WHITELIST,
        Permission.ADMIN_REGISTRY,
        Permission.ADMIN_SYSTEM,
        Permission.ADMIN_SOURCES,
        Permission.ADMIN_POLICIES,
        Permission.ADMIN_BACKUP,
    },
    RoleName.OFFICER: {
        Permission.MARK,
        Permission.VERIFY,
        Permission.DOWNLOAD,
        Permission.VIEW_HISTORY,
        Permission.VIEW_AUDIT,
        Permission.REPORTS,
        Permission.VIEW_ALERTS,
    },
}


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def validate_password_policy(password: str) -> None:
    if len(password) < 10 or password.isalpha() or password.isdigit():
        raise ValueError("Пароль должен содержать не менее 10 символов, включая буквы и цифры")


def create_access_token(user_id: uuid.UUID, role: str, secret: str, minutes: int) -> str:
    now = datetime.now(UTC)
    payload = {"sub": str(user_id), "role": role, "iat": now, "exp": now + timedelta(minutes=minutes)}
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_access_token(token: str, secret: str) -> uuid.UUID | None:
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"], options={"require": ["sub", "exp"]})
        return uuid.UUID(payload["sub"])
    except (jwt.PyJWTError, ValueError):
        return None
