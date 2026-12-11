"""Карточка пользователя: с какими базами и получателями работал, адреса входа, действия."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from smdai.db.models import AuditLog, DataObject, ExportJob, Incident, MarkingPolicyVersion, Signature, User
from smdai.services.audit import Event


@dataclass
class DatabaseUse:
    source: str  # имя источника (сегмента) или «без указания»
    tables: list[str] = field(default_factory=list)
    files: int = 0  # выданных файлов с этим источником
    exports: int = 0  # выгрузок из СУБД
    rows: int = 0  # выгружено строк
    last: datetime | None = None

    def seen(self, when: datetime | None) -> None:
        if when is not None and (self.last is None or _naive(when) > _naive(self.last)):
            self.last = when


@dataclass
class Profile:
    user: User
    files: int
    exports: int
    incidents: int
    confirmed: int
    policies: int
    databases: list[DatabaseUse]
    recipients: list[tuple[str, int, datetime]]  # получатель, выдач, последняя
    addresses: list[tuple[str, int, datetime]]  # IP-адрес, событий, последнее
    account_events: list[AuditLog]  # действия администраторов над этой учётной записью

    @property
    def history(self) -> int:
        return self.files + self.exports + self.incidents + self.policies


def _naive(value: datetime) -> datetime:
    return value.replace(tzinfo=None)


def profile(db: Session, user: User, until: datetime | None = None) -> Profile:
    """until — момент открытия карточки: при подгрузке порций списки не сдвигаются от новых записей."""
    sig_until = [Signature.created_at <= until] if until else []
    count = lambda model, *where: db.scalar(select(func.count()).select_from(model).where(model.created_by_id == user.id, *where))  # noqa: E731

    # базы данных: выдачи файлов с указанным источником и выгрузки из подключённых СУБД
    dbs: dict[str, DatabaseUse] = {}
    for source, n, last in db.execute(
        select(Signature.source_db, func.count(), func.max(Signature.created_at))
        .where(Signature.created_by_id == user.id, *sig_until)
        .group_by(Signature.source_db)
    ):
        use = dbs.setdefault(source or "", DatabaseUse(source or ""))
        use.files += n
        use.seen(last)
    jobs = select(ExportJob).where(ExportJob.created_by_id == user.id)
    if until:
        jobs = jobs.where(ExportJob.created_at <= until)
    for job in db.scalars(jobs).unique():
        name = job.data_source.name if job.data_source else "—"
        use = dbs.setdefault(name, DatabaseUse(name))
        use.exports += 1
        use.rows += job.processed_rows or 0
        if job.table_ref not in use.tables:
            use.tables.append(job.table_ref)
        use.seen(job.created_at)
    # выгрузка создаёт и объект с сигнатурой — не считаем её дважды как «выдачу файла»
    for use in dbs.values():
        use.files = max(use.files - use.exports, 0)
    databases = sorted(dbs.values(), key=lambda u: _naive(u.last) if u.last else datetime.min, reverse=True)

    recipients = [
        (r, n, last)
        for r, n, last in db.execute(
            select(Signature.recipient, func.count(), func.max(Signature.created_at))
            .where(Signature.created_by_id == user.id, *sig_until)
            .group_by(Signature.recipient)
            .order_by(func.max(Signature.created_at).desc())
        )
    ]
    addresses = [
        (ip, n, last)
        for ip, n, last in db.execute(
            select(AuditLog.ip, func.count(), func.max(AuditLog.ts))
            .where(AuditLog.user_id == user.id, AuditLog.ip.is_not(None), *([AuditLog.ts <= until] if until else []))
            .group_by(AuditLog.ip)
            .order_by(func.max(AuditLog.ts).desc())
        )
    ]
    # события USER_CHANGED о нём (target — имя учётной записи) и неудачные входы под его именем
    account_events = [
        e
        for e in db.scalars(
            select(AuditLog)
            .where(AuditLog.event.in_([Event.USER_CHANGED, Event.LOGIN_FAILED]), *([AuditLog.ts <= until] if until else []))
            .order_by(AuditLog.id.desc())
        )
        if (e.details or {}).get("target") == user.username
        or (e.event == Event.LOGIN_FAILED and (e.details or {}).get("username") == user.username)
        or (e.event == Event.LOGIN_FAILED and e.username == user.username)
    ]
    exports = count(ExportJob)
    # каждая завершённая выгрузка тоже создаёт маркированный объект — «выданные файлы» без них
    files = count(DataObject) - count(ExportJob, ExportJob.status == "completed")
    return Profile(
        user=user,
        files=files,
        exports=exports,
        incidents=count(Incident),
        confirmed=count(Incident, Incident.status == "confirmed"),
        policies=count(MarkingPolicyVersion),
        databases=databases,
        recipients=recipients,
        addresses=addresses,
        account_events=account_events,
    )
