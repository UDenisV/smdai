"""Источники данных (PostgreSQL) и маркированные выгрузки из них."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

import psycopg
from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from smdai.api.deps import ClientIp, Ctx, Db, require
from smdai.core.formats.base import DataFormat
from smdai.core.methods import Method
from smdai.db.models import DataSource, ExportJob, User
from smdai.services import exports, sources
from smdai.services.errors import NotFound, ServiceError
from smdai.services.security import Permission

router = APIRouter(prefix="/api", tags=["Источники данных и выгрузки"])

SourcesAdmin = Annotated[User, Depends(require(Permission.ADMIN_SOURCES))]
Officer = Annotated[User, Depends(require(Permission.MARK))]


class SourceIn(BaseModel):
    name: str
    host: str
    port: int = 5432
    dbname: str
    username: str
    password: str = Field(min_length=1)
    sslmode: str = "prefer"
    allowed_tables: list[str] = []


class SourceUpdate(BaseModel):
    is_active: bool | None = None
    allowed_tables: list[str] | None = None


class SourceOut(BaseModel):
    id: int
    name: str
    host: str
    port: int
    dbname: str
    username: str
    sslmode: str
    allowed_tables: list[str]
    is_active: bool
    last_check_at: datetime | None
    last_check_ok: bool | None
    last_check_message: str

    model_config = {"from_attributes": True}


class CheckOut(BaseModel):
    ok: bool
    message: str


class TableOut(BaseModel):
    schema_: str = Field(alias="schema")
    name: str
    estimated_rows: int

    model_config = {"populate_by_name": True}


class ColumnOut(BaseModel):
    name: str
    data_type: str
    is_key: bool


class ExportIn(BaseModel):
    source_id: int
    schema_: str = Field("public", alias="schema")
    table: str
    columns: list[str] = []
    format: DataFormat = DataFormat.CSV
    method: Method | None = None
    recipient: str
    recipient_details: str = ""
    export_session: str = ""


class ExportOut(BaseModel):
    id: uuid.UUID
    source: str
    table: str
    format: str
    method: str | None
    recipient: str
    export_session: str
    status: str
    total_rows: int | None
    processed_rows: int
    progress: float
    checkpoints_count: int
    resumed_count: int
    error: str
    data_object_id: uuid.UUID | None
    created_at: datetime
    finished_at: datetime | None

    @classmethod
    def of(cls, j: ExportJob) -> ExportOut:
        return cls(
            id=j.id,
            source=j.data_source.name,
            table=j.table_ref,
            format=j.format,
            method=j.method,
            recipient=j.recipient,
            export_session=j.export_session,
            status=j.status,
            total_rows=j.total_rows,
            processed_rows=j.processed_rows,
            progress=round(j.progress, 1),
            checkpoints_count=j.checkpoints_count,
            resumed_count=j.resumed_count,
            error=j.error,
            data_object_id=j.data_object_id,
            created_at=j.created_at,
            finished_at=j.finished_at,
        )


def _pg(e: psycopg.Error) -> ServiceError:
    return ServiceError(502, f"Ошибка обращения к СУБД: {sources.pg_error_message(e)}")


# ---------------------------------------------------------------- администратор


@router.get("/admin/sources", response_model=list[SourceOut])
def list_sources(_: SourcesAdmin, db: Db):
    return db.scalars(select(DataSource).order_by(DataSource.name)).all()


@router.post("/admin/sources", response_model=SourceOut, status_code=status.HTTP_201_CREATED)
def create_source(admin: SourcesAdmin, ctx: Ctx, db: Db, ip: ClientIp, body: SourceIn):
    return sources.create_source(ctx, db, admin, ip, **body.model_dump())


@router.patch("/admin/sources/{source_id}", response_model=SourceOut)
def update_source(admin: SourcesAdmin, db: Db, ip: ClientIp, source_id: int, body: SourceUpdate):
    return sources.update_source(db, admin, ip, sources.get_source(db, source_id), **body.model_dump(exclude_unset=True))


@router.delete("/admin/sources/{source_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_source(admin: SourcesAdmin, db: Db, ip: ClientIp, source_id: int):
    """Удаление источника, по которому не было выгрузок (иначе 409 — только отключение)."""
    sources.delete_source(db, admin, ip, sources.get_source(db, source_id))


@router.post("/admin/sources/{source_id}/check", response_model=CheckOut)
def check_source(admin: SourcesAdmin, ctx: Ctx, db: Db, ip: ClientIp, source_id: int):
    ok, message = sources.check_source(ctx, db, sources.get_source(db, source_id), admin, ip)
    return CheckOut(ok=ok, message=message)


# ---------------------------------------------------------------- офицер ИБ


@router.get("/sources", response_model=list[SourceOut])
def available_sources(_: Officer, db: Db):
    return sources.active_sources(db)


@router.get("/sources/{source_id}/tables", response_model=list[TableOut])
def tables(_: Officer, ctx: Ctx, db: Db, source_id: int):
    try:
        found = sources.list_tables(ctx, sources.get_source(db, source_id, active_only=True))
    except psycopg.Error as e:
        raise _pg(e) from e
    return [TableOut(schema=t.schema, name=t.name, estimated_rows=t.estimated_rows) for t in found]


@router.get("/sources/{source_id}/tables/{schema}/{table}/columns", response_model=list[ColumnOut])
def columns(_: Officer, ctx: Ctx, db: Db, source_id: int, schema: str, table: str):
    try:
        cols = sources.table_columns(ctx, sources.get_source(db, source_id, active_only=True), schema, table)
    except psycopg.Error as e:
        raise _pg(e) from e
    return [ColumnOut(name=c.name, data_type=c.data_type, is_key=c.is_key) for c in cols]


@router.post("/exports", response_model=ExportOut, status_code=status.HTTP_202_ACCEPTED)
def start_export(user: Officer, ctx: Ctx, db: Db, ip: ClientIp, body: ExportIn):
    job = exports.create_export(
        ctx,
        db,
        user,
        ip,
        source_id=body.source_id,
        schema=body.schema_,
        table=body.table,
        columns=body.columns,
        fmt=body.format,
        method=body.method,
        recipient=body.recipient,
        recipient_details=body.recipient_details,
        export_session=body.export_session,
    )
    db.refresh(job)
    return ExportOut.of(job)


@router.get("/exports", response_model=list[ExportOut])
def list_exports(_: Annotated[User, Depends(require(Permission.VIEW_HISTORY))], db: Db):
    return [ExportOut.of(j) for j in exports.list_jobs(db)]


@router.get("/exports/{job_id}", response_model=ExportOut)
def get_export(_: Annotated[User, Depends(require(Permission.VIEW_HISTORY))], db: Db, job_id: uuid.UUID):
    job = db.get(ExportJob, job_id)
    if job is None:
        raise NotFound("Задание не найдено")
    return ExportOut.of(job)


@router.post("/exports/{job_id}/resume", response_model=ExportOut, status_code=status.HTTP_202_ACCEPTED)
def resume(user: Officer, ctx: Ctx, db: Db, ip: ClientIp, job_id: uuid.UUID):
    job = exports.resume_export(ctx, db, user, ip, job_id)
    db.refresh(job)
    return ExportOut.of(job)

