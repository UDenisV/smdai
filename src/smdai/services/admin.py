"""Администрирование: учётные записи, белый список IP, состояние системы."""

from __future__ import annotations

import ipaddress
import shutil
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from smdai.db.models import (
    Alert,
    AuditLog,
    DataObject,
    DataSource,
    ExportJob,
    Incident,
    IpWhitelistEntry,
    MarkingPolicyVersion,
    Role,
    Signature,
    User,
)
from smdai.services import audit
from smdai.services.audit import Event
from smdai.services.context import AppContext
from smdai.services.errors import Conflict, Invalid, NotFound
from smdai.services.security import hash_password, validate_password_policy


# ---------------------------------------------------------------- учётные записи


def _role(db: Session, name: str) -> Role:
    role = db.scalar(select(Role).where(Role.name == name))
    if role is None:
        raise Invalid(f"Неизвестная роль: {name}")
    return role


def _check_password(password: str) -> None:
    try:
        validate_password_policy(password)
    except ValueError as e:
        raise Invalid(str(e)) from e


def create_user(
    db: Session, admin: User, ip: str | None, username: str, full_name: str, password: str, role: str
) -> User:
    _check_password(password)
    user = User(username=username, full_name=full_name, password_hash=hash_password(password), role=_role(db, role))
    db.add(user)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        existing = db.scalar(select(User).where(User.username == username))
        if existing is not None and existing.deleted_at is not None:
            raise Conflict(f"Имя {username} занято удалённой учётной записью (её история хранится в реестре)") from e
        raise Conflict("Пользователь с таким именем уже существует") from e
    audit.record(db, Event.USER_CHANGED, user=admin, ip=ip, action="create", target=username, role=role)
    db.commit()
    return user


def update_user(
    db: Session,
    admin: User,
    ip: str | None,
    user_id: uuid.UUID,
    *,
    full_name: str | None = None,
    password: str | None = None,
    role: str | None = None,
    is_active: bool | None = None,
) -> User:
    user = _get_user(db, user_id)
    if user.deleted_at is not None:
        raise Invalid(f"Учётная запись {user.username} удалена — изменить или восстановить её нельзя")
    if user.id == admin.id and (is_active is False or (role and role != user.role.name)):
        raise Invalid("Нельзя деактивировать себя или сменить себе роль")
    changes: dict = {}
    if full_name is not None:
        user.full_name = changes["full_name"] = full_name
    if role is not None:
        user.role = _role(db, role)
        changes["role"] = role
    if is_active is not None:
        user.is_active = changes["is_active"] = is_active
        if is_active:
            user.failed_logins = 0  # повторная активация снимает блокировку
    if password is not None:
        _check_password(password)
        user.password_hash = hash_password(password)
        user.failed_logins = 0
        changes["password"] = "changed"
    audit.record(db, Event.USER_CHANGED, user=admin, ip=ip, action="update", target=user.username, changes=changes)
    db.commit()
    return user


# Жизненный цикл учётной записи: активная → деактивированная → удалённая.
# Удалённая не может войти и не восстанавливается, но строка сохраняется: реестр
# ссылается на автора выдачи (у сигнатур автор входит в HMAC записи). Окончательно
# стереть можно только удалённую запись без истории.
_AUTHORED = (
    (DataObject, "маркированных объектов"),
    (Incident, "верификаций"),
    (ExportJob, "выгрузок из СУБД"),
    (MarkingPolicyVersion, "версий политики маркировки"),
)


def user_history(db: Session) -> dict[uuid.UUID, int]:
    """Число записей реестра, автором которых указана учётная запись."""
    counts: dict[uuid.UUID, int] = {}
    for model, _ in _AUTHORED:
        for user_id, n in db.execute(select(model.created_by_id, func.count()).group_by(model.created_by_id)):
            counts[user_id] = counts.get(user_id, 0) + n
    return counts


def _get_user(db: Session, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise NotFound("Пользователь не найден")
    return user


def delete_user(db: Session, admin: User, ip: str | None, user_id: uuid.UUID) -> str:
    """Перевод деактивированной учётной записи в «Удалённые»: вход закрыт навсегда, история сохраняется."""
    user = _get_user(db, user_id)
    if user.deleted_at is not None:
        raise Conflict(f"Учётная запись {user.username} уже удалена")
    if user.id == admin.id:
        raise Invalid("Нельзя удалить собственную учётную запись")
    if user.is_active:
        raise Invalid(f"Сначала деактивируйте учётную запись {user.username}: удалить можно только деактивированную")
    user.deleted_at = datetime.now(UTC)
    user.password_hash = "!"  # не совпадёт ни с одним паролем
    user.failed_logins = 0
    audit.record(db, Event.USER_CHANGED, user=admin, ip=ip, action="delete", target=user.username)
    db.commit()
    return user.username


def purge_user(db: Session, admin: User, ip: str | None, user_id: uuid.UUID) -> str:
    """Окончательное удаление: только удалённая учётная запись без истории в реестре."""
    user = _get_user(db, user_id)
    if user.deleted_at is None:
        raise Invalid("Окончательно удалить можно только запись из раздела «Удалённые»")
    refs = [
        f"{title}: {n}"
        for model, title in _AUTHORED
        if (n := db.scalar(select(func.count()).select_from(model).where(model.created_by_id == user.id)))
    ]
    if refs:
        raise Conflict(
            f"Учётную запись {user.username} нельзя стереть: с ней связаны записи реестра ({', '.join(refs)}). "
            "Она остаётся в разделе «Удалённые», чтобы реестр показывал, кто выдал объект."
        )
    username = user.username
    db.delete(user)
    audit.record(db, Event.USER_CHANGED, user=admin, ip=ip, action="purge", target=username)
    db.commit()
    return username


# ---------------------------------------------------------------- белый список


def add_whitelist(db: Session, admin: User, ip: str | None, cidr: str, description: str) -> IpWhitelistEntry:
    try:
        cidr = str(ipaddress.ip_network(cidr.strip(), strict=False))
    except ValueError as e:
        raise Invalid(f"Некорректный диапазон IP-адресов: {cidr}") from e
    entry = IpWhitelistEntry(cidr=cidr, description=description.strip())
    db.add(entry)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise Conflict("Диапазон уже в белом списке") from e
    audit.record(db, Event.WHITELIST_CHANGED, user=admin, ip=ip, action="add", cidr=cidr)
    db.commit()
    return entry


def delete_whitelist(db: Session, admin: User, ip: str | None, entry_id: int) -> None:
    entry = db.get(IpWhitelistEntry, entry_id)
    if entry is None:
        raise NotFound("Запись не найдена")
    db.delete(entry)
    audit.record(db, Event.WHITELIST_CHANGED, user=admin, ip=ip, action="delete", cidr=entry.cidr)
    db.commit()


# ---------------------------------------------------------------- целостность


@dataclass
class IntegrityResult:
    corrupted_signatures: list[uuid.UUID]
    broken_audit_records: list[int]
    signatures_total: int
    audit_records_total: int

    @property
    def registry_ok(self) -> bool:
        return not self.corrupted_signatures

    @property
    def audit_ok(self) -> bool:
        return not self.broken_audit_records


def run_integrity_check(
    ctx: AppContext, db: Session, user: User | None, ip: str | None, trigger: str
) -> IntegrityResult:
    """Проверка контрольных сумм реестра и хэш-цепочки журнала."""
    result = IntegrityResult(
        corrupted_signatures=[s.id for s in ctx.registry.verify(db)],
        broken_audit_records=audit.verify_chain(db, ctx.settings.mark_secret.encode()),
        signatures_total=db.scalar(select(func.count()).select_from(Signature)),
        audit_records_total=db.scalar(select(func.count()).select_from(AuditLog)),
    )
    ok = result.registry_ok and result.audit_ok
    audit.record(
        db,
        Event.REGISTRY_CHECK,
        user=user,
        ip=ip,
        severity="info" if ok else "critical",
        trigger=trigger,
        registry_ok=result.registry_ok,
        audit_ok=result.audit_ok,
        corrupted_signatures=[str(i) for i in result.corrupted_signatures],
        broken_audit_records=result.broken_audit_records,
    )
    if not ok:
        audit.raise_alert(
            db,
            "registry_integrity",
            "Нарушена целостность реестра сигнатур или журнала AuditLog",
            severity="critical",
            trigger=trigger,
            corrupted_signatures=[str(i) for i in result.corrupted_signatures],
            broken_audit_records=result.broken_audit_records,
        )
    db.commit()
    return result


# ---------------------------------------------------------------- состояние системы


@dataclass
class SystemStatus:
    db_ok: bool
    db_latency_ms: float | None
    db_dialect: str
    disk_total: int
    disk_free: int
    storage_used: int
    signatures: int
    objects: int
    incidents: int
    confirmed_incidents: int
    users: int
    open_alerts: int
    avg_mark_ms: float | None
    last_integrity_check: AuditLog | None
    sources: list[DataSource]

    @property
    def disk_used_pct(self) -> float:
        return 100 * (1 - self.disk_free / self.disk_total) if self.disk_total else 0


def system_status(ctx: AppContext, db: Session) -> SystemStatus:
    started = time.perf_counter()
    try:
        db.execute(text("SELECT 1"))
        db_ok, latency = True, (time.perf_counter() - started) * 1000
    except Exception:
        db_ok, latency = False, None
    disk = shutil.disk_usage(ctx.storage_dir)
    storage_used = sum(p.stat().st_size for p in ctx.storage_dir.iterdir() if p.is_file())
    count = lambda model, *where: db.scalar(select(func.count()).select_from(model).where(*where))  # noqa: E731
    # средняя длительность последних 50 маркировок (модули маркировки)
    recent = db.scalars(select(AuditLog.details).where(AuditLog.event == Event.MARK).order_by(AuditLog.id.desc()).limit(50))
    durations = [d["duration_ms"] for d in recent if d and "duration_ms" in d]
    return SystemStatus(
        db_ok=db_ok,
        db_latency_ms=latency,
        db_dialect=ctx.db.engine.dialect.name,
        disk_total=disk.total,
        disk_free=disk.free,
        storage_used=storage_used,
        signatures=count(Signature),
        objects=count(DataObject),
        incidents=count(Incident),
        confirmed_incidents=count(Incident, Incident.status == "confirmed"),
        users=count(User),
        open_alerts=count(Alert, Alert.acknowledged.is_(False)),
        avg_mark_ms=sum(durations) / len(durations) if durations else None,
        last_integrity_check=db.scalar(
            select(AuditLog).where(AuditLog.event == Event.REGISTRY_CHECK).order_by(AuditLog.id.desc()).limit(1)
        ),
        sources=list(db.scalars(select(DataSource).order_by(DataSource.name))),
    )
