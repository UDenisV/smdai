"""Выборки для истории операций, журнала и оповещений (с фильтрами и постраничностью)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from smdai.db.models import Alert, AuditLog, DataObject, Incident, Signature


def list_objects(
    db: Session,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
    until: datetime | None = None,
) -> list[DataObject]:
    q = select(DataObject).order_by(DataObject.created_at.desc())
    if until:
        q = q.where(DataObject.created_at <= until)
    if date_from:
        q = q.where(DataObject.created_at >= date_from)
    if date_to:
        q = q.where(DataObject.created_at <= date_to)
    if search:
        like = f"%{search.strip()}%"
        q = q.join(Signature).where(
            or_(
                DataObject.filename.ilike(like),
                Signature.recipient.ilike(like),
                Signature.source_db.ilike(like),
                Signature.export_session.ilike(like),
            )
        )
    return list(db.scalars(q.limit(limit).offset(offset)).unique())


def list_incidents(
    db: Session,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    status: str | None = None,
    limit: int = 100,
    offset: int = 0,
    until: datetime | None = None,
) -> list[Incident]:
    q = select(Incident).order_by(Incident.created_at.desc())
    if until:
        q = q.where(Incident.created_at <= until)
    if date_from:
        q = q.where(Incident.created_at >= date_from)
    if date_to:
        q = q.where(Incident.created_at <= date_to)
    if status:
        q = q.where(Incident.status == status)
    return list(db.scalars(q.limit(limit).offset(offset)).unique())


def list_audit(
    db: Session,
    event: str | None = None,
    object_id: uuid.UUID | None = None,
    username: str | None = None,
    severity: str | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: int = 100,
    offset: int = 0,
    user_id: uuid.UUID | None = None,
) -> list[AuditLog]:
    q = select(AuditLog).order_by(AuditLog.id.desc())
    if user_id:
        q = q.where(AuditLog.user_id == user_id)
    if event:
        q = q.where(AuditLog.event == event)
    if object_id:
        q = q.where(AuditLog.object_id == object_id)
    if username:
        q = q.where(AuditLog.username == username)
    if severity:
        q = q.where(AuditLog.severity == severity)
    if date_from:
        q = q.where(AuditLog.ts >= date_from)
    if date_to:
        q = q.where(AuditLog.ts <= date_to)
    return list(db.scalars(q.limit(limit).offset(offset)))


def transfer_events(db: Session, object_ids: list[str]) -> dict[str, list[AuditLog]]:
    """События передачи объектов (выдача, скачивания, внешние обращения) — для отчёта."""
    ids = [uuid.UUID(str(i)) for i in object_ids]
    if not ids:
        return {}
    q = (
        select(AuditLog)
        .where(AuditLog.object_id.in_(ids), AuditLog.event.in_(["mark", "download", "external_access"]))
        .order_by(AuditLog.id)
    )
    out: dict[str, list[AuditLog]] = {str(i): [] for i in ids}
    for e in db.scalars(q):
        out[str(e.object_id)].append(e)
    return out


def list_alerts(
    db: Session, unacknowledged: bool = False, limit: int = 100, offset: int = 0, until: datetime | None = None
) -> list[Alert]:
    q = select(Alert).order_by(Alert.id.desc())
    if unacknowledged:
        q = q.where(Alert.acknowledged.is_(False))
    if until:
        q = q.where(Alert.ts <= until)
    return list(db.scalars(q.limit(limit).offset(offset)))


@dataclass
class ActivityDay:
    day: date
    marks: int = 0
    checks: int = 0
    leaks: int = 0
    level: int = 0  # 0–4: насыщенность клетки на карте активности


def activity(db: Session, tz: ZoneInfo, weeks: int = 12, now: datetime | None = None) -> list[list[ActivityDay | None]]:
    """Маркировки и верификации по дням за последние недели: столбцы — недели, строки — дни (пн…вс).

    Дни после сегодняшнего — None. Уровень клетки считается от самого активного дня периода.
    """
    today = (now or datetime.now(UTC)).astimezone(tz).date()
    start = today - timedelta(days=today.weekday() + 7 * (weeks - 1))
    since = datetime(start.year, start.month, start.day, tzinfo=tz).astimezone(UTC)
    days = {start + timedelta(days=i): ActivityDay(start + timedelta(days=i)) for i in range(7 * weeks)}

    def local(ts: datetime) -> date:
        return (ts if ts.tzinfo else ts.replace(tzinfo=UTC)).astimezone(tz).date()

    for ts in db.scalars(select(DataObject.created_at).where(DataObject.created_at >= since)):
        if (d := days.get(local(ts))) is not None:
            d.marks += 1
    for ts, status in db.execute(select(Incident.created_at, Incident.status).where(Incident.created_at >= since)):
        if (d := days.get(local(ts))) is not None:
            d.checks += 1
            d.leaks += status == "confirmed"
    peak = max((d.marks + d.checks for d in days.values()), default=0)
    for d in days.values():
        total = d.marks + d.checks
        d.level = 0 if not total else min(4, 1 + (total * 4 - 1) // max(peak, 1))
    return [[days[start + timedelta(days=7 * w + i)] if start + timedelta(days=7 * w + i) <= today else None
             for i in range(7)] for w in range(weeks)]
