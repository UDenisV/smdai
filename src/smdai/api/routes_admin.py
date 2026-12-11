"""Журнал AuditLog, оповещения и функции администратора."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import select

from smdai.api.deps import ClientIp, Ctx, Db, require
from smdai.api.schemas import AlertOut, AuditOut, IntegrityReport, UserCreate, UserOut, UserUpdate, WhitelistIn, WhitelistOut
from smdai.db.models import Alert, IpWhitelistEntry, User
from smdai.services import admin as admin_service
from smdai.services import queries
from smdai.services.errors import NotFound
from smdai.services.security import Permission

router = APIRouter(prefix="/api", tags=["Журнал и администрирование"])


# ---------------------------------------------------------------- журнал и оповещения


@router.get("/audit", response_model=list[AuditOut])
def audit_log(
    _: Annotated[User, Depends(require(Permission.VIEW_AUDIT))],
    db: Db,
    event: str | None = None,
    object_id: uuid.UUID | None = None,
    username: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    return queries.list_audit(db, event, object_id, username, None, date_from, date_to, limit, offset)


@router.get("/alerts", response_model=list[AlertOut])
def alerts(
    _: Annotated[User, Depends(require(Permission.VIEW_ALERTS))],
    db: Db,
    unacknowledged: bool = False,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
):
    return queries.list_alerts(db, unacknowledged, limit)


@router.post("/alerts/{alert_id}/ack", response_model=AlertOut)
def ack_alert(_: Annotated[User, Depends(require(Permission.VIEW_ALERTS))], db: Db, alert_id: int):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFound("Оповещение не найдено")
    alert.acknowledged = True
    db.commit()
    return alert


# ---------------------------------------------------------------- учётные записи

Admin = Annotated[User, Depends(require(Permission.ADMIN_USERS))]


@router.get("/admin/users", response_model=list[UserOut])
def list_users(_: Admin, db: Db):
    return [UserOut.of(u) for u in db.scalars(select(User).order_by(User.username)).unique()]


@router.post("/admin/users", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(admin: Admin, db: Db, ip: ClientIp, body: UserCreate):
    user = admin_service.create_user(db, admin, ip, body.username, body.full_name, body.password, body.role)
    return UserOut.of(user)


@router.patch("/admin/users/{user_id}", response_model=UserOut)
def update_user(admin: Admin, db: Db, ip: ClientIp, user_id: uuid.UUID, body: UserUpdate):
    user = admin_service.update_user(db, admin, ip, user_id, **body.model_dump(exclude_unset=True))
    return UserOut.of(user)


@router.delete("/admin/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(admin: Admin, db: Db, ip: ClientIp, user_id: uuid.UUID, purge: bool = False):
    """Удаление деактивированной учётной записи (перенос в «Удалённые»).

    purge=true — окончательное удаление записи из «Удалённых», если с ней не связаны записи реестра.
    """
    if purge:
        admin_service.purge_user(db, admin, ip, user_id)
    else:
        admin_service.delete_user(db, admin, ip, user_id)


# ---------------------------------------------------------------- белый список IP

WlAdmin = Annotated[User, Depends(require(Permission.ADMIN_WHITELIST))]


@router.get("/admin/whitelist", response_model=list[WhitelistOut])
def list_whitelist(_: WlAdmin, db: Db):
    return db.scalars(select(IpWhitelistEntry).order_by(IpWhitelistEntry.id)).all()


@router.post("/admin/whitelist", response_model=WhitelistOut, status_code=status.HTTP_201_CREATED)
def add_whitelist(admin: WlAdmin, db: Db, ip: ClientIp, body: WhitelistIn):
    return admin_service.add_whitelist(db, admin, ip, body.cidr, body.description)


@router.delete("/admin/whitelist/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_whitelist(admin: WlAdmin, db: Db, ip: ClientIp, entry_id: int):
    admin_service.delete_whitelist(db, admin, ip, entry_id)


# ---------------------------------------------------------------- реестр


@router.post("/admin/registry/verify", response_model=IntegrityReport)
def verify_registry(admin: Annotated[User, Depends(require(Permission.ADMIN_REGISTRY))], ctx: Ctx, db: Db, ip: ClientIp):
    r = admin_service.run_integrity_check(ctx, db, admin, ip, trigger="manual")
    return IntegrityReport(
        registry_ok=r.registry_ok,
        corrupted_signatures=r.corrupted_signatures,
        audit_ok=r.audit_ok,
        broken_audit_records=r.broken_audit_records,
        signatures_total=r.signatures_total,
        audit_records_total=r.audit_records_total,
    )
