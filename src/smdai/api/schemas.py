"""Схемы запросов и ответов API."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(ORM):
    id: uuid.UUID
    username: str
    full_name: str
    role: str
    role_title: str
    permissions: list[str]
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None
    deleted_at: datetime | None = None  # учётная запись удалена (раздел «Удалённые»)

    @classmethod
    def of(cls, u) -> UserOut:
        return cls(
            id=u.id,
            username=u.username,
            full_name=u.full_name,
            role=u.role.name,
            role_title=u.role.title,
            permissions=u.role.permissions,
            is_active=u.is_active,
            created_at=u.created_at,
            last_login_at=u.last_login_at,
            deleted_at=u.deleted_at,
        )


class UserCreate(BaseModel):
    username: str = Field(pattern=r"^[a-zA-Z0-9_.-]{3,64}$")
    full_name: str = ""
    password: str
    role: str


class UserUpdate(BaseModel):
    full_name: str | None = None
    password: str | None = None
    role: str | None = None
    is_active: bool | None = None


class SignatureOut(ORM):
    id: uuid.UUID
    code: str
    method: str
    source_db: str
    export_session: str
    recipient: str
    recipient_details: str
    created_at: datetime


class DataObjectOut(ORM):
    id: uuid.UUID
    filename: str
    format: str
    size_original: int
    size_marked: int
    sha256_original: str
    sha256_marked: str
    created_at: datetime
    created_by: str
    signature: SignatureOut | None

    @classmethod
    def of(cls, o) -> DataObjectOut:
        s = o.signature
        return cls(
            id=o.id,
            filename=o.filename,
            format=o.format,
            size_original=o.size_original,
            size_marked=o.size_marked,
            sha256_original=o.sha256_original,
            sha256_marked=o.sha256_marked,
            created_at=o.created_at,
            created_by=o.created_by.username,
            signature=SignatureOut(
                id=s.id,
                code=f"{s.code:016x}",
                method=s.method,
                source_db=s.source_db,
                export_session=s.export_session,
                recipient=s.recipient,
                recipient_details=s.recipient_details,
                created_at=s.created_at,
            )
            if s
            else None,
        )


class IncidentOut(ORM):
    id: uuid.UUID
    filename: str
    sha256: str
    size: int
    source_url: str
    status: str
    findings: list[dict[str, Any]]
    created_at: datetime
    created_by: str

    @classmethod
    def of(cls, i) -> IncidentOut:
        return cls(
            id=i.id,
            filename=i.filename,
            sha256=i.sha256,
            size=i.size,
            source_url=i.source_url,
            status=i.status,
            findings=i.findings,
            created_at=i.created_at,
            created_by=i.created_by.username,
        )


class AuditOut(ORM):
    id: int
    ts: datetime
    event: str
    severity: str
    username: str | None
    ip: str | None
    object_id: uuid.UUID | None
    signature_id: uuid.UUID | None
    details: dict[str, Any]


class AlertOut(ORM):
    id: int
    ts: datetime
    kind: str
    severity: str
    message: str
    details: dict[str, Any]
    acknowledged: bool


class WhitelistIn(BaseModel):
    cidr: str
    description: str = ""


class WhitelistOut(ORM):
    id: int
    cidr: str
    description: str


class IntegrityReport(BaseModel):
    registry_ok: bool
    corrupted_signatures: list[uuid.UUID]
    audit_ok: bool
    broken_audit_records: list[int]
    signatures_total: int
    audit_records_total: int
