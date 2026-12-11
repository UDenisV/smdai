"""Веб-интерфейс и API: резервное копирование и регламентные задания."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from smdai.api.deps import ClientIp, Ctx, Db, require
from smdai.db.models import User
from smdai.services import audit, maintenance
from smdai.services import backup as backup_service
from smdai.services.audit import Event
from smdai.services.backup import BackupError
from smdai.services.errors import ServiceError
from smdai.services.security import Permission
from smdai.web.routes import Perm, paginate, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/admin", tags=["Резервное копирование и обслуживание"])

BackupAdmin = Annotated[User, Depends(require(Permission.ADMIN_BACKUP))]


# ---------------------------------------------------------------- веб-интерфейс


BACKUPS_PAGE = 10


def _backups(request: Request, ctx, page: int = 0):
    items = backup_service.list_backups(ctx)

    def fetch(limit: int, offset: int, as_of: datetime) -> list:
        existing = [b for b in items if b.created_at is None or b.created_at <= as_of]
        return existing[offset:offset + limit]

    return paginate(request, fetch, page, BACKUPS_PAGE, path="/admin/maintenance/backups")


def _main_block(request: Request, ctx, db, **extra) -> HTMLResponse:
    return render(
        request,
        "partials/maintenance_main.html",
        tasks=maintenance.list_tasks(db),
        specs=maintenance.TASKS,
        backups=_backups(request, ctx),
        **extra,
    )


@router.get("/admin/maintenance")
def maintenance_page(request: Request, _: Perm(Permission.ADMIN_BACKUP), ctx: Ctx, db: Db):
    return render(
        request,
        "admin_maintenance.html",
        tasks=maintenance.list_tasks(db),
        specs=maintenance.TASKS,
        backups=_backups(request, ctx),
        settings=maintenance.get_settings(db),
        backup_dir=ctx.backup_dir.resolve(),
    )


@router.get("/admin/maintenance/backups")
def backups_more(request: Request, _: Perm(Permission.ADMIN_BACKUP), ctx: Ctx, page: int = 0):
    return render(request, "partials/backups_rows.html", backups=_backups(request, ctx, page))


def _parse_local(ctx, value: str) -> datetime | None:
    """Значение <input type=datetime-local> в часовом поясе интерфейса."""
    if not value.strip():
        return None
    return datetime.fromisoformat(value).replace(tzinfo=ZoneInfo(ctx.settings.display_timezone))


@router.post("/admin/maintenance/tasks/{name}")
def task_update(
    request: Request,
    admin: Perm(Permission.ADMIN_BACKUP),
    ctx: Ctx,
    db: Db,
    ip: ClientIp,
    name: str,
    interval_days: Annotated[int, Form()] = 0,
    interval_hours: Annotated[int, Form()] = 0,
    interval_minutes: Annotated[int, Form()] = 0,
    next_run_at: Annotated[str, Form()] = "",
):
    try:
        minutes = maintenance.join_interval(interval_days, interval_hours, interval_minutes)
        maintenance.update_task(db, admin, ip, name, minutes, _parse_local(ctx, next_run_at))
    except ValueError:
        return _main_block(request, ctx, db, error="Некорректное время следующего запуска")
    except ServiceError as e:
        return _main_block(request, ctx, db, error=e.message)
    return _main_block(request, ctx, db, message=f"Расписание «{maintenance.TASKS[name].title}» сохранено")


@router.post("/admin/maintenance/tasks/{name}/run")
def task_run(request: Request, admin: Perm(Permission.ADMIN_BACKUP), ctx: Ctx, db: Db, ip: ClientIp, name: str):
    try:
        r = maintenance.run_task(ctx, name, user=admin, ip=ip, trigger="manual")
    except ServiceError as e:
        return _main_block(request, ctx, db, error=e.message)
    db.expire_all()  # задание выполнялось в отдельных сессиях
    title = maintenance.TASKS[name].title
    if r.ok:
        return _main_block(request, ctx, db, message=f"«{title}» выполнено за {r.duration_s:.1f} с: {r.message}")
    return _main_block(request, ctx, db, error=f"«{title}» не выполнено: {r.message}")


@router.post("/admin/maintenance/settings")
def settings_save(
    request: Request,
    admin: Perm(Permission.ADMIN_BACKUP),
    db: Db,
    ip: ClientIp,
    retention_days: Annotated[int, Form()],
    backup_keep: Annotated[int, Form()],
    backup_include_files: Annotated[bool, Form()] = False,
    purge_audit: Annotated[bool, Form()] = False,
):
    new = maintenance.MaintenanceSettings(retention_days, backup_keep, backup_include_files, purge_audit)
    try:
        settings = maintenance.save_settings(db, admin, ip, new)
    except ServiceError as e:
        return render(request, "partials/maintenance_settings.html", settings=new, error=e.message)
    return render(request, "partials/maintenance_settings.html", settings=settings, message="Параметры хранения сохранены")


@router.post("/admin/maintenance/backups/{name}/verify")
def backup_verify(request: Request, _: Perm(Permission.ADMIN_BACKUP), ctx: Ctx, db: Db, name: str):
    try:
        manifest = backup_service.verify_backup(ctx, backup_service.backup_path(ctx, name))
    except BackupError as e:
        return _main_block(request, ctx, db, error=f"{name}: {e.message}")
    rows = sum(t["rows"] for t in manifest["tables"].values())
    return _main_block(request, ctx, db, message=f"{name}: подпись и контрольные суммы всех частей верны (записей {rows})")


@router.get("/admin/maintenance/backups/{name}")
def backup_download(admin: Perm(Permission.ADMIN_BACKUP), ctx: Ctx, db: Db, ip: ClientIp, name: str):
    return _download(ctx, db, admin, ip, name)


def _download(ctx, db, admin: User, ip: str | None, name: str) -> FileResponse:
    path = backup_service.backup_path(ctx, name)
    audit.record(db, Event.BACKUP_DOWNLOADED, user=admin, ip=ip, backup=name, size=path.stat().st_size)
    db.commit()
    return FileResponse(path, filename=name, media_type="application/gzip")


# ---------------------------------------------------------------- API


class TaskOut(BaseModel):
    name: str
    title: str
    interval_minutes: int
    next_run_at: datetime
    running: bool
    last_started_at: datetime | None
    last_finished_at: datetime | None
    last_ok: bool | None
    last_message: str


class TaskRunOut(BaseModel):
    name: str
    ok: bool
    message: str
    duration_s: float


class BackupOut(BaseModel):
    name: str
    size: int
    created_at: datetime | None
    trigger: str
    records: int
    files: int
    valid: bool
    error: str


def _backup_out(b: backup_service.BackupInfo) -> BackupOut:
    return BackupOut(
        name=b.name, size=b.size, created_at=b.created_at, trigger=b.trigger, records=b.records, files=b.files, valid=b.valid, error=b.error
    )


@api.get("/maintenance/tasks", response_model=list[TaskOut])
def api_tasks(_: BackupAdmin, db: Db):
    return [
        TaskOut(title=maintenance.TASKS[t.name].title, **{k: getattr(t, k) for k in TaskOut.model_fields if k != "title"})
        for t in maintenance.list_tasks(db)
    ]


@api.post("/maintenance/tasks/{name}/run", response_model=TaskRunOut)
def api_task_run(admin: BackupAdmin, ctx: Ctx, ip: ClientIp, name: str):
    r = maintenance.run_task(ctx, name, user=admin, ip=ip, trigger="manual")
    return TaskRunOut(name=r.name, ok=r.ok, message=r.message, duration_s=r.duration_s)


@api.get("/backups", response_model=list[BackupOut])
def api_backups(_: BackupAdmin, ctx: Ctx):
    return [_backup_out(b) for b in backup_service.list_backups(ctx)]


@api.post("/backups", response_model=TaskRunOut, status_code=201)
def api_backup_create(admin: BackupAdmin, ctx: Ctx, ip: ClientIp):
    """Внеплановая резервная копия (выполняется как задание «Резервное копирование»)."""
    r = maintenance.run_task(ctx, "backup", user=admin, ip=ip, trigger="manual")
    if not r.ok:
        raise ServiceError(500, f"Резервная копия не создана: {r.message}")
    return TaskRunOut(name=r.name, ok=r.ok, message=r.message, duration_s=r.duration_s)


@api.get("/backups/{name}")
def api_backup_download(admin: BackupAdmin, ctx: Ctx, db: Db, ip: ClientIp, name: str):
    return _download(ctx, db, admin, ip, name)
