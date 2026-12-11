"""Веб-интерфейс: источники данных (администратор) и выгрузка из СУБД (офицер ИБ)."""

from __future__ import annotations

import uuid
from typing import Annotated

import psycopg
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select

from smdai.api.deps import ClientIp, Ctx, Db
from smdai.core.formats.base import DataFormat
from smdai.core.methods import METHOD_TITLES, Method
from smdai.db.models import DataSource, ExportJob
from smdai.services import exports, sources
from smdai.services.errors import NotFound, ServiceError
from smdai.services.security import Permission
from smdai.web.routes import Perm, paginate, render

router = APIRouter(include_in_schema=False)


def _pg_message(e: psycopg.Error) -> str:
    return f"Ошибка обращения к СУБД: {sources.pg_error_message(e)}"


# ---------------------------------------------------------------- администратор: источники


def _sources_context(db) -> dict:
    items = db.scalars(select(DataSource).order_by(DataSource.name)).all()
    return {"sources": items, "with_exports": sources.sources_with_exports(db)}


def _sources_table(request: Request, db, **extra) -> HTMLResponse:
    return render(request, "partials/sources_table.html", **_sources_context(db), **extra)


@router.get("/admin/sources")
def sources_page(request: Request, _: Perm(Permission.ADMIN_SOURCES), db: Db):
    return render(request, "admin_sources.html", **_sources_context(db), ssl_modes=sources.SSL_MODES)


@router.post("/admin/sources")
def sources_create(
    request: Request,
    admin: Perm(Permission.ADMIN_SOURCES),
    ctx: Ctx,
    db: Db,
    ip: ClientIp,
    name: Annotated[str, Form()],
    host: Annotated[str, Form()],
    dbname: Annotated[str, Form()],
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    port: Annotated[int, Form()] = 5432,
    sslmode: Annotated[str, Form()] = "prefer",
    allowed_tables: Annotated[str, Form()] = "",
):
    try:
        src = sources.create_source(
            ctx, db, admin, ip,
            name=name, host=host, port=port, dbname=dbname, username=username, password=password,
            sslmode=sslmode, allowed_tables=sources.parse_patterns(allowed_tables),
        )
    except ServiceError as e:
        return _sources_table(request, db, error=e.message)
    # сразу проверяем подключение и учётные данные
    ok, message = sources.check_source(ctx, db, src, admin, ip)
    if ok:
        return _sources_table(request, db, message=f"Источник «{src.name}» добавлен. Подключение успешно: {message}")
    return _sources_table(request, db, error=f"Источник «{src.name}» добавлен, но подключиться не удалось: {message}")


@router.post("/admin/sources/{source_id}/check")
def sources_check(request: Request, admin: Perm(Permission.ADMIN_SOURCES), ctx: Ctx, db: Db, ip: ClientIp, source_id: int):
    src = sources.get_source(db, source_id)
    ok, message = sources.check_source(ctx, db, src, admin, ip)
    if ok:
        return _sources_table(request, db, message=f"«{src.name}»: подключение успешно. {message}")
    return _sources_table(request, db, error=f"«{src.name}»: {message}")


@router.post("/admin/sources/{source_id}")
def sources_update(
    request: Request,
    admin: Perm(Permission.ADMIN_SOURCES),
    db: Db,
    ip: ClientIp,
    source_id: int,
    action: Annotated[str, Form()],
    allowed_tables: Annotated[str, Form()] = "",
):
    src = sources.get_source(db, source_id)
    if action == "delete":
        try:
            name = sources.delete_source(db, admin, ip, src)
        except ServiceError as e:
            return _sources_table(request, db, error=e.message)
        return _sources_table(request, db, message=f"Источник «{name}» удалён")
    if action == "allowed":
        sources.update_source(db, admin, ip, src, allowed_tables=sources.parse_patterns(allowed_tables))
        return _sources_table(request, db, message=f"Права доступа к таблицам «{src.name}» обновлены")
    sources.update_source(db, admin, ip, src, is_active=action == "activate")
    return _sources_table(request, db, message=f"Источник «{src.name}» {'включён' if src.is_active else 'отключён'}")


# ---------------------------------------------------------------- офицер: выгрузка


@router.get("/export")
def export_page(request: Request, _: Perm(Permission.MARK), db: Db, page: int = 0):
    jobs = paginate(request, lambda limit, offset, as_of: exports.list_jobs(db, limit, offset, as_of), page, size=20)
    if jobs.only_rows:
        return render(request, "partials/export_jobs_rows.html", jobs=jobs)
    return render(request, "export.html", sources=sources.active_sources(db), methods=METHOD_TITLES, jobs=jobs)


@router.get("/export/tables")
def export_tables(request: Request, _: Perm(Permission.MARK), ctx: Ctx, db: Db, source_id: int | None = None):
    if not source_id:
        return render(request, "partials/export_tables.html", tables=[], source_id=None)
    try:
        tables = sources.list_tables(ctx, sources.get_source(db, source_id, active_only=True))
    except psycopg.Error as e:
        return render(request, "partials/inline_error.html", 502, message=_pg_message(e))
    return render(request, "partials/export_tables.html", tables=tables, source_id=source_id)


@router.get("/export/columns")
def export_columns(request: Request, _: Perm(Permission.MARK), ctx: Ctx, db: Db, source_id: int, table: str = ""):
    if "." not in table:
        return HTMLResponse("")
    schema, name = table.split(".", 1)
    try:
        cols = sources.table_columns(ctx, sources.get_source(db, source_id, active_only=True), schema, name)
    except psycopg.Error as e:
        return render(request, "partials/inline_error.html", 502, message=_pg_message(e))
    except ServiceError as e:
        return render(request, "partials/inline_error.html", e.status_code, message=e.message)
    return render(request, "partials/export_columns.html", columns=cols)


@router.post("/export")
def export_start(
    request: Request,
    user: Perm(Permission.MARK),
    ctx: Ctx,
    db: Db,
    ip: ClientIp,
    source_id: Annotated[int | None, Form()] = None,
    table: Annotated[str, Form()] = "",
    columns: Annotated[list[str] | None, Form()] = None,
    format: Annotated[str, Form()] = "csv",
    method: Annotated[str, Form()] = "",
    recipient: Annotated[str, Form()] = "",
    recipient_details: Annotated[str, Form()] = "",
    export_session: Annotated[str, Form()] = "",
):
    if not source_id or "." not in table:
        return render(request, "partials/inline_error.html", 422, message="Выберите источник данных и таблицу")
    if not columns:
        return render(request, "partials/inline_error.html", 422, message="Выберите хотя бы один столбец")
    schema, name = table.split(".", 1)
    try:
        job = exports.create_export(
            ctx, db, user, ip,
            source_id=source_id, schema=schema, table=name, columns=columns,
            fmt=DataFormat(format), method=Method(method) if method else None,
            recipient=recipient, recipient_details=recipient_details, export_session=export_session,
        )
    except ServiceError as e:
        return render(request, "partials/inline_error.html", e.status_code, message=e.message)
    db.refresh(job)
    return render(request, "partials/export_job.html", job=job)


@router.get("/export/jobs/{job_id}")
def export_job(request: Request, _: Perm(Permission.VIEW_HISTORY), db: Db, job_id: uuid.UUID):
    """Карточка задания; пока оно выполняется, страница опрашивает её раз в секунду."""
    job = db.get(ExportJob, job_id)
    if job is None:
        raise NotFound("Задание не найдено")
    return render(request, "partials/export_job.html", job=job)


@router.post("/export/jobs/{job_id}/resume")
def export_resume(request: Request, user: Perm(Permission.MARK), ctx: Ctx, db: Db, ip: ClientIp, job_id: uuid.UUID):
    try:
        job = exports.resume_export(ctx, db, user, ip, job_id)
    except ServiceError as e:
        return render(request, "partials/inline_error.html", e.status_code, message=e.message)
    db.refresh(job)
    return render(request, "partials/export_job.html", job=job)
