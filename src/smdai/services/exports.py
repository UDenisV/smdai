"""Маркированная выгрузка таблиц из защищаемой СУБД с контрольными точками.

Алгоритм:
  1. Строки читаются порциями (export_batch_rows) по ключу упорядочивания —
     первичному ключу таблицы, а при его отсутствии по ctid (keyset-пагинация,
     без OFFSET: каждая порция читается за постоянное время).
  2. Порция сериализуется в выбранный формат, маркируется
     (MarkingEngine.mark_chunk) и дописывается в файл, после чего файл
     синхронизируется на диск (fsync).
  3. В БД фиксируется контрольная точка: последний ключ, размер файла,
     смещение фазы маркера, число строк. Запись в файл всегда предшествует
     фиксации точки, поэтому после сбоя файл обрезается до размера из точки
     и выгрузка продолжается без пропусков и дублей.
  4. При разрыве соединения задание получает статус «прервано» и может быть
     возобновлено; после завершения объект и сигнатура заносятся в реестр.
"""

from __future__ import annotations

import codecs
import csv
import hashlib
import io
import json
import logging
import math
import os
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from decimal import Decimal
from pathlib import Path

import psycopg
from psycopg import sql
from sqlalchemy import select
from sqlalchemy.orm import Session

from smdai.core.formats.base import DataFormat
from smdai.core.methods import CapacityError, Method
from smdai.db.models import DataObject, DataSource, ExportJob, Signature, User, utcnow
from smdai.services import audit, policies
from smdai.services.audit import Event
from smdai.services.context import AppContext
from smdai.services.errors import Invalid
from smdai.services.sources import connect, get_source, is_allowed, list_columns, pg_error_message, primary_key

log = logging.getLogger("smdai.exports")

ACTIVE = ("pending", "running")
RESUMABLE = ("interrupted", "failed")

# Точка внедрения для тестов: вызывается после фиксации каждой контрольной точки.
after_checkpoint: Callable[[ExportJob], None] | None = None


# ---------------------------------------------------------------- сериализация


def _plain(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (bytes, memoryview)):
        return "\\x" + bytes(v).hex()
    if isinstance(v, (datetime, date, time)):
        return v.isoformat()
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, default=str)
    return str(v)


def _json_value(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return repr(v) if math.isfinite(v) else json.dumps(str(v))
    if isinstance(v, Decimal):
        return str(v) if v.is_finite() else json.dumps(str(v))
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, default=str)
    return json.dumps(_plain(v), ensure_ascii=False)


def _sql_value(v) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, (int, float, Decimal)) and str(v) not in ("nan", "inf", "-inf", "NaN", "Infinity", "-Infinity"):
        return str(v)
    return "'" + _plain(v).replace("'", "''") + "'"


_SIMPLE_IDENT = re.compile(r"^[a-z_][a-z0-9_]*$")


def _ident(name: str) -> str:
    return name if _SIMPLE_IDENT.match(name) else '"' + name.replace('"', '""') + '"'


@dataclass
class Serializer:
    fmt: DataFormat
    schema: str
    table: str
    columns: list[str]

    def header(self) -> str:
        if self.fmt is DataFormat.CSV:
            return self._csv([self.columns])
        if self.fmt is DataFormat.JSON:
            return "[\n"
        return ""

    def rows(self, rows: list[tuple], first: bool) -> str:
        if self.fmt is DataFormat.CSV:
            return self._csv([[_plain(v) for v in r] for r in rows])
        if self.fmt is DataFormat.JSON:
            keys = [json.dumps(c, ensure_ascii=False) for c in self.columns]
            objs = ["{" + ", ".join(f"{k}: {_json_value(v)}" for k, v in zip(keys, r)) + "}" for r in rows]
            return ("" if first else ",\n") + ",\n".join(objs)
        target = f"{_ident(self.schema)}.{_ident(self.table)}"
        cols = ", ".join(_ident(c) for c in self.columns)
        return "".join(f"INSERT INTO {target} ({cols}) VALUES ({', '.join(_sql_value(v) for v in r)});\n" for r in rows)

    def footer(self) -> str:
        return "\n]\n" if self.fmt is DataFormat.JSON else ""

    @staticmethod
    def _csv(rows: list[list[str]]) -> str:
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerows(rows)
        return buf.getvalue()


# ---------------------------------------------------------------- чтение порций


def _fetch_batch(conn: psycopg.Connection, job: ExportJob, last_key: list | None, limit: int) -> tuple[list[tuple], list | None]:
    """Следующая порция строк после last_key и ключ её последней строки."""
    table = sql.SQL("{}.{}").format(sql.Identifier(job.schema_name), sql.Identifier(job.table_name))
    cols = sql.SQL(", ").join(map(sql.Identifier, job.columns))
    n = len(job.columns)
    if job.key_columns:
        # ключ квалифицируется именем таблицы, а его текстовые копии получают псевдонимы,
        # чтобы не конфликтовать с одноимёнными выгружаемыми столбцами
        key = sql.SQL(", ").join(sql.Identifier(job.schema_name, job.table_name, k) for k in job.key_columns)
        key_text = sql.SQL(", ").join(
            sql.SQL("{}::text AS {}").format(sql.Identifier(job.schema_name, job.table_name, k), sql.Identifier(f"__smdai_key{i}"))
            for i, k in enumerate(job.key_columns)
        )
        where = sql.SQL("")
        params: list = []
        if last_key:
            where = sql.SQL("WHERE ({}) > ({})").format(key, sql.SQL(", ").join(sql.Placeholder() * len(last_key)))
            params = list(last_key)
        q = sql.SQL("SELECT {}, {} FROM {} {} ORDER BY {} LIMIT {}").format(cols, key_text, table, where, key, sql.Literal(limit))
    else:
        where = sql.SQL("WHERE ctid > %s::tid") if last_key else sql.SQL("")
        params = list(last_key or [])
        # псевдоним обязателен: иначе ORDER BY ctid сортировал бы по текстовой копии, а не по tid
        q = sql.SQL("SELECT {}, ctid::text AS __smdai_key0 FROM {} {} ORDER BY ctid LIMIT {}").format(
            cols, table, where, sql.Literal(limit)
        )
    rows = conn.execute(q, params).fetchall()
    if not rows:
        return [], last_key
    return [r[:n] for r in rows], list(rows[-1][n:])


# ---------------------------------------------------------------- задания


def create_export(
    ctx: AppContext,
    db: Session,
    user: User,
    ip: str | None,
    *,
    source_id: int,
    schema: str,
    table: str,
    columns: list[str],
    fmt: DataFormat,
    method: Method | None,
    recipient: str,
    recipient_details: str = "",
    export_session: str = "",
) -> ExportJob:
    src = get_source(db, source_id, active_only=True)
    if not recipient.strip():
        raise Invalid("Укажите получателя выгрузки")
    if not is_allowed(src, schema, table):
        raise Invalid(f"Таблица {schema}.{table} не разрешена администратором для выгрузки")
    try:
        with connect(ctx, src) as conn:
            available = [c.name for c in list_columns(conn, schema, table)]
            if not available:
                raise Invalid(f"Таблица {schema}.{table} не найдена")
            unknown = [c for c in columns if c not in available]
            if unknown:
                raise Invalid(f"Нет столбцов: {', '.join(unknown)}")
            keys = primary_key(conn, schema, table)
            table_sql = sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier(table))
            total = conn.execute(sql.SQL("SELECT count(*) FROM {}").format(table_sql)).fetchone()[0]
    except psycopg.Error as e:
        raise Invalid(f"Ошибка обращения к СУБД «{src.name}»: {pg_error_message(e)}") from e
    if total == 0:
        raise Invalid("Таблица пуста — выгружать нечего")

    sig = ctx.registry.issue(db)
    job_id = uuid.uuid4()
    job = ExportJob(
        id=job_id,
        data_source_id=src.id,
        schema_name=schema,
        table_name=table,
        columns=[c for c in available if c in columns] if columns else available,
        key_columns=keys,
        format=fmt.value,
        method=method.value if method else None,
        recipient=recipient.strip(),
        recipient_details=recipient_details.strip(),
        export_session=export_session.strip() or uuid.uuid4().hex[:16],
        signature_uuid=sig.uuid,
        signature_code=sig.code,
        status="running",
        total_rows=total,
        output_path=str(ctx.storage_dir / f"{job_id}.{fmt.value}"),
        created_by_id=user.id,
    )
    db.add(job)
    audit.record(
        db,
        Event.EXPORT_STARTED,
        user=user,
        ip=ip,
        job_id=str(job_id),
        source=src.name,
        table=job.table_ref,
        rows=total,
        format=fmt.value,
        recipient=job.recipient,
    )
    db.commit()
    _submit(ctx, job_id)
    return job


def resume_export(ctx: AppContext, db: Session, user: User, ip: str | None, job_id: uuid.UUID) -> ExportJob:
    # блокируется только строка задания (связанные таблицы подгружаются внешним соединением)
    job = db.get(ExportJob, job_id, with_for_update={"of": ExportJob})
    if job is None:
        raise Invalid("Задание не найдено")
    if job.status not in RESUMABLE:
        raise Invalid("Возобновить можно только прерванное или завершившееся ошибкой задание")
    job.status = "running"
    job.error = ""
    job.resumed_count += 1
    audit.record(
        db, Event.EXPORT_RESUMED, user=user, ip=ip, job_id=str(job.id), from_rows=job.processed_rows, table=job.table_ref
    )
    db.commit()
    _submit(ctx, job_id)
    return job


def _submit(ctx: AppContext, job_id: uuid.UUID) -> None:
    if ctx.settings.export_inline:
        run_export(ctx, job_id)  # синхронно — для тестов
    else:
        ctx.executor.submit(run_export, ctx, job_id)


def run_export(ctx: AppContext, job_id: uuid.UUID) -> None:
    """Выполнение (или продолжение) задания с последней контрольной точки."""
    with ctx.db.sessions() as db:
        job = db.get(ExportJob, job_id)
        if job is None or job.status != "running":
            return
        try:
            _run(ctx, db, job)
        except (psycopg.OperationalError, psycopg.InterfaceError) as e:
            db.rollback()
            job = db.get(ExportJob, job_id)
            _stop(db, job, "interrupted", f"Разрыв соединения с СУБД: {pg_error_message(e)}")
        except Exception as e:  # noqa: BLE001 — любая ошибка фиксируется в задании и журнале
            log.exception("Выгрузка %s завершилась ошибкой", job_id)
            db.rollback()
            job = db.get(ExportJob, job_id)
            message = str(e) if isinstance(e, (CapacityError, Invalid)) else f"{type(e).__name__}: {e}"
            _stop(db, job, "failed", message)


def _stop(db: Session, job: ExportJob, status: str, message: str) -> None:
    job.status = status
    job.error = message
    job.updated_at = utcnow()
    event = Event.EXPORT_INTERRUPTED if status == "interrupted" else Event.EXPORT_FAILED
    audit.record(
        db, event, severity="warning", job_id=str(job.id), table=job.table_ref, rows=job.processed_rows, error=message
    )
    db.commit()


def _run(ctx: AppContext, db: Session, job: ExportJob) -> None:
    cp = dict(job.checkpoint or {})
    path = Path(job.output_path)
    fmt = DataFormat(job.format)
    ser = Serializer(fmt, job.schema_name, job.table_name, job.columns)
    batch_rows = ctx.settings.export_batch_rows
    src: DataSource = job.data_source

    with open(path, "r+b" if path.exists() else "w+b") as out:
        # восстановление файла до последней контрольной точки
        out.truncate(cp.get("bytes", 0))
        out.seek(cp.get("bytes", 0))
        with connect(ctx, src) as conn:
            while True:
                rows, last_key = _fetch_batch(conn, job, cp.get("last_key"), batch_rows)
                if not rows:
                    break
                first = cp.get("rows", 0) == 0
                text = (ser.header() if first else "") + ser.rows(rows, first)
                method = Method(job.method) if job.method else None
                # версия политики фиксируется первой порцией: при возобновлении правила не меняются
                version = cp.get("policy_version")
                policy = policies.get(db, version) if version is not None else policies.current(db)
                chunk = ctx.engine.mark_chunk(
                    text, fmt, job.signature_code, method, cp.get("offset", 0), first, policy, job.columns
                )
                if job.method is None:
                    job.method = chunk.method.value
                # BOM в начале CSV: без него Excel открывает UTF-8 в кодировке Windows-1251
                bom = codecs.BOM_UTF8 if first and fmt is DataFormat.CSV else b""
                out.write(bom + chunk.text.encode("utf-8"))
                out.flush()
                os.fsync(out.fileno())
                cp = {
                    "last_key": last_key,
                    "bytes": out.tell(),
                    "offset": cp.get("offset", 0) + chunk.carriers,
                    "rows": cp.get("rows", 0) + len(rows),
                    "policy_version": policy.version,
                }
                job.checkpoint = cp
                job.processed_rows = cp["rows"]
                job.checkpoints_count += 1
                job.updated_at = utcnow()
                db.commit()
                if after_checkpoint is not None:
                    after_checkpoint(job)
        out.write(ser.footer().encode("utf-8"))
        out.truncate()
        out.flush()
        os.fsync(out.fileno())

    _finalize(ctx, db, job, path)


def _finalize(ctx: AppContext, db: Session, job: ExportJob, path: Path) -> None:
    """Регистрация маркированного объекта и сигнатуры в реестре (одной транзакцией)."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    size = path.stat().st_size
    obj = DataObject(
        filename=f"{job.table_name}.{job.format}",
        format=job.format,
        size_original=size,
        size_marked=size,
        sha256_original="",
        sha256_marked=digest.hexdigest(),
        storage_path=str(path),
        created_by_id=job.created_by_id,
    )
    db.add(obj)
    db.flush()
    src = job.data_source
    sig = Signature(
        id=job.signature_uuid,
        code=job.signature_code,
        method=job.method,
        data_object_id=obj.id,
        source_db=src.name,
        export_session=job.export_session,
        recipient=job.recipient,
        recipient_details=job.recipient_details,
        created_by_id=job.created_by_id,
    )
    ctx.registry.seal(sig)
    db.add(sig)
    job.status = "completed"
    job.data_object_id = obj.id
    job.finished_at = job.updated_at = datetime.now(UTC)
    creator = db.get(User, job.created_by_id)
    audit.record(
        db,
        Event.MARK,
        user=creator,
        object_id=obj.id,
        signature_id=sig.id,
        filename=obj.filename,
        format=job.format,
        method=job.method,
        recipient=job.recipient,
        source_db=src.name,
        export_session=job.export_session,
        table=job.table_ref,
        rows=job.processed_rows,
        checkpoints=job.checkpoints_count,
        policy_version=(job.checkpoint or {}).get("policy_version", 0),
        resumed=job.resumed_count,
        job_id=str(job.id),
    )
    db.commit()


def recover_interrupted(db: Session) -> int:
    """При запуске: задания, оборванные остановкой сервера, помечаются прерванными."""
    jobs = list(db.scalars(select(ExportJob).where(ExportJob.status.in_(ACTIVE))))
    for job in jobs:
        _stop(db, job, "interrupted", "Выполнение прервано перезапуском сервера")
    return len(jobs)


def list_jobs(db: Session, limit: int = 100, offset: int = 0, until: datetime | None = None) -> list[ExportJob]:
    q = select(ExportJob).order_by(ExportJob.created_at.desc())
    if until:
        q = q.where(ExportJob.created_at <= until)
    return list(db.scalars(q.limit(limit).offset(offset)).unique())
