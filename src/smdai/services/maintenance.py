"""Регламентные задания и встроенный планировщик.

Задания хранятся в таблице scheduled_tasks: периодичность задаёт администратор,
время следующего запуска сдвигается на целое число интервалов (пропущенные во
время простоя запуски не накапливаются). Перед выполнением задание
«захватывается» условным UPDATE, поэтому даже при нескольких экземплярах
приложения оно выполняется один раз.
"""

from __future__ import annotations

import logging
import shutil
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from smdai.db.models import Alert, DataObject, ExportJob, ScheduledTask, SystemSetting, User
from smdai.services import audit
from smdai.services import backup as backup_service
from smdai.services.admin import run_integrity_check
from smdai.services.audit import Event
from smdai.services.context import AppContext
from smdai.services.errors import Conflict, Invalid, NotFound
from smdai.services.exports import RESUMABLE, recover_interrupted
from smdai.services.sources import active_sources, check_source

log = logging.getLogger("smdai.maintenance")

SETTINGS_KEY = "maintenance"


def _aware(value: datetime | None) -> datetime | None:
    """SQLite возвращает время без часового пояса; в БД всегда UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


# ---------------------------------------------------------------- параметры хранения


@dataclass
class MaintenanceSettings:
    retention_days: int = 90
    backup_keep: int = 14  # сколько последних копий хранить
    backup_include_files: bool = False  # включать маркированные файлы хранилища
    purge_audit: bool = True  # переносить записи журнала старше срока в архив

    def validate(self) -> None:
        if not 7 <= self.retention_days <= 3650:
            raise Invalid("Срок хранения: от 7 до 3650 дней")
        if not 1 <= self.backup_keep <= 365:
            raise Invalid("Число хранимых копий: от 1 до 365")


def get_settings(db: Session) -> MaintenanceSettings:
    row = db.get(SystemSetting, SETTINGS_KEY)
    known = {f.name for f in fields(MaintenanceSettings)}
    return MaintenanceSettings(**{k: v for k, v in (row.value if row else {}).items() if k in known})


def save_settings(db: Session, admin: User, ip: str | None, new: MaintenanceSettings) -> MaintenanceSettings:
    new.validate()
    row = db.get(SystemSetting, SETTINGS_KEY) or SystemSetting(key=SETTINGS_KEY)
    old = get_settings(db)
    row.value = asdict(new)
    row.updated_at = datetime.now(UTC)
    db.add(row)
    changes = {k: v for k, v in asdict(new).items() if getattr(old, k) != v}
    audit.record(db, Event.SETTINGS_CHANGED, user=admin, ip=ip, section="maintenance", changes=changes)
    db.commit()
    return new


# ---------------------------------------------------------------- задания


@dataclass(frozen=True)
class TaskSpec:
    name: str
    title: str
    description: str
    default_minutes: int
    max_minutes: int  # верхняя граница периодичности для задания
    first_delay: timedelta  # первый запуск после установки
    alerts_itself: bool = False  # задание само формирует оповещения о своих находках


DAY, WEEK = 24 * 60, 7 * 24 * 60
MIN_INTERVAL = 5  # минут: чаще запускать регламентные задания бессмысленно

TASKS: dict[str, TaskSpec] = {
    t.name: t
    for t in (
        TaskSpec(
            "backup",
            "Резервное копирование",
            "Копия реестра сигнатур, журнала и конфигурации",
            DAY,
            DAY,
            timedelta(minutes=15),
        ),
        TaskSpec(
            "source_check",
            "Проверка связи с СУБД",
            "Подключение ко всем активным защищаемым СУБД",
            DAY,
            DAY,
            timedelta(minutes=5),
            alerts_itself=True,
        ),
        TaskSpec(
            "integrity",
            "Проверка целостности реестра",
            "HMAC записей реестра и хэш-цепочка журнала AuditLog",
            WEEK,
            WEEK,
            timedelta(days=7),  # при запуске системы проверка уже выполнена
            alerts_itself=True,
        ),
        TaskSpec(
            "cleanup",
            "Очистка устаревших данных",
            "Временные файлы, журнал и оповещения старше срока хранения",
            DAY,
            WEEK,
            timedelta(hours=1),
        ),
    )
}

def split_interval(minutes: int) -> tuple[int, int, int]:
    """Периодичность как сутки, часы и минуты (для полей формы)."""
    days, rest = divmod(minutes, DAY)
    hours, mins = divmod(rest, 60)
    return days, hours, mins


def join_interval(days: int, hours: int, minutes: int) -> int:
    if min(days, hours, minutes) < 0 or hours > 23 or minutes > 59:
        raise Invalid("Периодичность: сутки — не меньше 0, часы — от 0 до 23, минуты — от 0 до 59")
    return days * DAY + hours * 60 + minutes


def describe_interval(minutes: int) -> str:
    """«1 сут 2 ч 30 мин» — без нулевых составляющих."""
    parts = [f"{v} {unit}" for v, unit in zip(split_interval(minutes), ("сут", "ч", "мин")) if v]
    return " ".join(parts) or "0 мин"

def spec(name: str) -> TaskSpec:
    if name not in TASKS:
        raise NotFound("Задание не найдено")
    return TASKS[name]


def ensure_tasks(db: Session) -> None:
    """При запуске: недостающие задания создаются, «зависшие» после сбоя — освобождаются."""
    now = datetime.now(UTC)
    for t in TASKS.values():
        task = db.get(ScheduledTask, t.name)
        if task is None:
            db.add(ScheduledTask(name=t.name, interval_minutes=t.default_minutes, next_run_at=now + t.first_delay))
        elif task.running:
            task.running = False
            task.last_ok = False
            task.last_message = "Выполнение прервано остановкой сервера"
    db.commit()


def list_tasks(db: Session) -> list[ScheduledTask]:
    tasks = {t.name: t for t in db.scalars(select(ScheduledTask))}
    return [tasks[name] for name in TASKS if name in tasks]


def update_task(
    db: Session, admin: User, ip: str | None, name: str, interval_minutes: int, next_run_at: datetime | None
) -> ScheduledTask:
    t = spec(name)
    if not MIN_INTERVAL <= interval_minutes <= t.max_minutes:
        period = "сутки" if t.max_minutes == DAY else "неделю"
        raise Invalid(
            f"«{t.title}»: периодичность от {MIN_INTERVAL} мин до {describe_interval(t.max_minutes)} (не реже раза в {period})"
        )
    task = db.get(ScheduledTask, name)
    task.interval_minutes = interval_minutes
    if next_run_at is not None:
        task.next_run_at = next_run_at.astimezone(UTC)
    else:
        # новый интервал отсчитывается от последнего запуска
        base = _aware(task.last_started_at) or datetime.now(UTC)
        task.next_run_at = max(datetime.now(UTC), base + timedelta(minutes=interval_minutes))
    audit.record(
        db,
        Event.SETTINGS_CHANGED,
        user=admin,
        ip=ip,
        section="schedule",
        task=name,
        interval_minutes=interval_minutes,
        interval=describe_interval(interval_minutes),
        next_run_at=_aware(task.next_run_at).isoformat(),
    )
    db.commit()
    return task


def advance(next_run_at: datetime, interval_minutes: int, now: datetime) -> datetime:
    """Следующее время запуска строго после now с сохранением фазы расписания."""
    step = timedelta(minutes=interval_minutes)
    nxt = _aware(next_run_at) + step
    if nxt <= now:
        nxt += step * ((now - nxt) // step + 1)
    return nxt


def _claim(db: Session, name: str, now: datetime, scheduled: bool) -> bool:
    task = db.get(ScheduledTask, name)
    if task is None or task.running or (scheduled and _aware(task.next_run_at) > now):
        return False
    stmt = update(ScheduledTask).where(ScheduledTask.name == name, ScheduledTask.running.is_(False))
    values: dict = {"running": True, "last_started_at": now}
    if scheduled:
        stmt = stmt.where(ScheduledTask.next_run_at == task.next_run_at)
        values["next_run_at"] = advance(task.next_run_at, task.interval_minutes, now)
    claimed = db.execute(stmt.values(**values)).rowcount == 1
    db.commit()
    return claimed


@dataclass
class TaskResult:
    name: str
    ok: bool
    message: str
    duration_s: float


def run_task(
    ctx: AppContext,
    name: str,
    *,
    user: User | None = None,
    ip: str | None = None,
    trigger: str = "manual",
    now: datetime | None = None,
) -> TaskResult:
    """Выполнение задания (вручную или по расписанию) с фиксацией результата."""
    t = spec(name)
    now = now or datetime.now(UTC)
    with ctx.db.sessions() as db:
        if not _claim(db, name, now, scheduled=trigger == "schedule"):
            raise Conflict(f"Задание «{t.title}» уже выполняется")
    started = time.perf_counter()
    try:
        with ctx.db.sessions() as db:
            ok, message = HANDLERS[name](ctx, db, user, ip, trigger, now)
    except Exception as e:  # noqa: BLE001 — сбой задания фиксируется и не останавливает планировщик
        log.exception("Регламентное задание %s завершилось ошибкой", name)
        ok, message = False, f"{type(e).__name__}: {e}"
        alert = True
    else:
        alert = not ok and not t.alerts_itself
    duration = time.perf_counter() - started
    with ctx.db.sessions() as db:
        task = db.get(ScheduledTask, name)
        task.running = False
        task.last_finished_at = datetime.now(UTC)
        task.last_ok = ok
        task.last_message = message
        audit.record(
            db,
            Event.MAINTENANCE,
            user=user,
            ip=ip,
            severity="info" if ok else "warning",
            task=name,
            trigger=trigger,
            ok=ok,
            message=message,
            duration_ms=round(duration * 1000),
        )
        if alert:
            audit.raise_alert(
                db,
                "maintenance_failed",
                f"Регламентное задание «{t.title}» не выполнено: {message}",
                severity="critical" if name == "backup" else "warning",
                task=name,
            )
        db.commit()
    return TaskResult(name, ok, message, duration)


def run_due(ctx: AppContext, now: datetime | None = None) -> list[TaskResult]:
    """Выполнение всех заданий, время которых наступило (вызывается планировщиком)."""
    now = now or datetime.now(UTC)
    with ctx.db.sessions() as db:
        due = [t.name for t in list_tasks(db) if not t.running and _aware(t.next_run_at) <= now]
    results = []
    for name in due:
        try:
            results.append(run_task(ctx, name, trigger="schedule", now=now))
        except Conflict:
            pass  # задание захвачено другим исполнителем
    return results


# ---------------------------------------------------------------- обработчики


def _do_backup(ctx: AppContext, db: Session, user: User | None, ip: str | None, trigger: str, now: datetime):
    s = get_settings(db)
    info = backup_service.create_backup(ctx, include_files=s.backup_include_files, trigger=trigger)
    removed = backup_service.prune_backups(ctx, s.backup_keep)
    audit.record(
        db,
        Event.BACKUP_CREATED,
        user=user,
        ip=ip,
        backup=info.name,
        size=info.size,
        records=info.records,
        files=info.files,
        trigger=trigger,
        removed=removed,
    )
    db.commit()
    message = f"Создана копия {info.name}: записей {info.records}"
    if info.files:
        message += f", файлов {info.files}"
    if removed:
        message += f"; удалено устаревших копий: {len(removed)}"
    return True, message


def _do_source_check(ctx: AppContext, db: Session, user: User | None, ip: str | None, trigger: str, now: datetime):
    sources = active_sources(db)
    if not sources:
        return True, "Активных источников данных нет"
    failed = [src.name for src in sources if not check_source(ctx, db, src, user, ip)[0]]
    if failed:
        return False, f"Доступно {len(sources) - len(failed)} из {len(sources)}; недоступны: {', '.join(failed)}"
    return True, f"Все источники доступны ({len(sources)})"


def _do_integrity(ctx: AppContext, db: Session, user: User | None, ip: str | None, trigger: str, now: datetime):
    r = run_integrity_check(ctx, db, user, ip, trigger=trigger)
    summary = f"записей реестра {r.signatures_total}, журнала {r.audit_records_total}"
    if r.registry_ok and r.audit_ok:
        return True, f"Нарушений нет: {summary}"
    return False, (
        f"Обнаружены нарушения ({summary}): изменённых записей реестра {len(r.corrupted_signatures)}, "
        f"разрывов цепочки журнала {len(r.broken_audit_records)}"
    )


def _old(path: Path, cutoff: datetime) -> bool:
    return datetime.fromtimestamp(path.stat().st_mtime, UTC) < cutoff


def _do_cleanup(ctx: AppContext, db: Session, user: User | None, ip: str | None, trigger: str, now: datetime):
    s = get_settings(db)
    cutoff = now - timedelta(days=s.retention_days)

    # незавершённые выгрузки, не возобновлённые за срок хранения
    expired = list(db.scalars(select(ExportJob).where(ExportJob.status.in_(RESUMABLE), ExportJob.updated_at < cutoff)))
    for job in expired:
        Path(job.output_path).unlink(missing_ok=True)
        job.status = "expired"
        job.error = f"Срок хранения незавершённой выгрузки ({s.retention_days} дн.) истёк, промежуточный файл удалён"
    db.flush()

    # файлы хранилища, не связанные ни с объектом реестра, ни с выгрузкой (остатки сбоев)
    referenced = {Path(p).name for p in db.scalars(select(DataObject.storage_path))}
    referenced |= {Path(p).name for p in db.scalars(select(ExportJob.output_path).where(ExportJob.status != "expired"))}
    orphans = 0
    if ctx.storage_dir.is_dir():
        for path in ctx.storage_dir.iterdir():
            if path.is_file() and path.name not in referenced and _old(path, cutoff):
                path.unlink()
                orphans += 1

    # рабочие каталоги прерванного резервного копирования
    if ctx.backup_dir.is_dir():
        for path in ctx.backup_dir.glob(".tmp-*"):
            if _old(path, now - timedelta(days=1)):
                shutil.rmtree(path, ignore_errors=True)

    alerts = db.execute(delete(Alert).where(Alert.acknowledged.is_(True), Alert.ts < cutoff)).rowcount

    archived, archive = 0, None
    if s.purge_audit:
        archived, archive = audit.archive_and_purge(db, cutoff, ctx.backup_dir / "audit-archive", ctx.settings.mark_secret.encode())
        if archived:
            audit.record(
                db, Event.AUDIT_ARCHIVED, user=user, ip=ip, records=archived, archive=archive.name, cutoff=cutoff.isoformat()
            )
    db.commit()
    parts = [
        f"срок хранения {s.retention_days} дн.",
        f"файлов удалено: {orphans}",
        f"просроченных выгрузок: {len(expired)}",
        f"оповещений удалено: {alerts}",
    ]
    if s.purge_audit:
        parts.append(f"записей журнала перенесено в архив: {archived}")
    return True, "; ".join(parts)


HANDLERS: dict[str, Callable] = {
    "backup": _do_backup,
    "source_check": _do_source_check,
    "integrity": _do_integrity,
    "cleanup": _do_cleanup,
}


# ---------------------------------------------------------------- восстановление


def restore(ctx: AppContext, path: Path) -> tuple[backup_service.RestoreResult, bool]:
    """Восстановление из копии и проверка целостности восстановленного реестра.

    Возвращает результат восстановления и признак «реестр и журнал целы».
    """
    result = backup_service.restore_backup(ctx, path)
    with ctx.db.sessions() as db:
        # копия могла быть снята во время выполнения заданий и выгрузок
        db.execute(update(ScheduledTask).values(running=False))
        recover_interrupted(db)
        check = run_integrity_check(ctx, db, None, None, trigger="restore")
        audit.record(
            db,
            Event.RESTORE,
            severity="warning",
            backup=result.backup.name,
            backup_created_at=result.backup.created_at.isoformat() if result.backup.created_at else None,
            records=sum(result.tables.values()),
            files=result.files,
            duration_ms=round(result.duration_s * 1000),
        )
        db.commit()
    return result, check.registry_ok and check.audit_ok


# ---------------------------------------------------------------- планировщик


class Scheduler:
    """Фоновый поток: раз в scheduler_poll_seconds запускает задания, время которых наступило."""

    def __init__(self, ctx: AppContext):
        self.ctx = ctx
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="smdai-scheduler", daemon=True)
        self._thread.start()
        log.info("Планировщик регламентных заданий запущен")

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)

    def _loop(self) -> None:
        while not self._stop.wait(self.ctx.settings.scheduler_poll_seconds):
            try:
                for r in run_due(self.ctx):
                    log.log(logging.INFO if r.ok else logging.WARNING, "Задание %s: %s", r.name, r.message)
            except Exception:  # noqa: BLE001 — недоступность БД не должна останавливать поток
                log.exception("Ошибка планировщика")
