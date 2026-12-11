"""Адаптер PostgreSQL: подключения к защищаемым СУБД, их проверка и каталог таблиц."""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from datetime import UTC, datetime

import psycopg
from psycopg import sql
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from smdai.db.models import DataSource, ExportJob, User
from smdai.services import audit
from smdai.services.audit import Event
from smdai.services.context import AppContext
from smdai.services.errors import Conflict, Invalid, NotFound

SSL_MODES = ("disable", "prefer", "require", "verify-ca", "verify-full")
CONNECT_TIMEOUT = 5
_NAME_RE = re.compile(r"^[\w.\-]{1,128}$")


@dataclass
class TableInfo:
    schema: str
    name: str
    estimated_rows: int
    can_read: bool

    @property
    def ref(self) -> str:
        return f"{self.schema}.{self.name}"


@dataclass
class ColumnInfo:
    name: str
    data_type: str
    is_key: bool


# ---------------------------------------------------------------- подключение


def connect(ctx: AppContext, src: DataSource) -> psycopg.Connection:
    return psycopg.connect(
        host=src.host,
        port=src.port,
        dbname=src.dbname,
        user=src.username,
        password=ctx.secrets.decrypt(src.password_enc),
        sslmode=src.sslmode,
        connect_timeout=CONNECT_TIMEOUT,
        application_name="smdai",
        autocommit=True,
    )


def check_source(ctx: AppContext, db: Session, src: DataSource, user: User | None, ip: str | None) -> tuple[bool, str]:
    """Проверка подключения и учётных данных; результат сохраняется."""
    try:
        with connect(ctx, src) as conn:
            version = conn.execute("SHOW server_version").fetchone()[0]
            tables = len(list_tables_raw(conn))
        ok, message = True, f"PostgreSQL {version}, доступно таблиц: {tables}"
    except psycopg.Error as e:
        ok, message = False, pg_error_message(e)
    src.last_check_at = datetime.now(UTC)
    src.last_check_ok = ok
    src.last_check_message = message
    audit.record(
        db,
        Event.SOURCE_CHECK,
        user=user,
        ip=ip,
        severity="info" if ok else "warning",
        source=src.name,
        ok=ok,
        message=message,
    )
    if not ok:
        audit.raise_alert(db, "source_unavailable", f"СУБД «{src.name}» недоступна: {message}", source=src.name)
    db.commit()
    return ok, message


# Сообщения сервера локализованы (lc_messages): распознаются английские и русские формулировки.
_AUTH_FAILED = ("password authentication failed", "не прошёл проверку подлинности")
_NO_ACCESS = ("no pg_hba.conf entry", "нет записи в pg_hba.conf")
_UNREACHABLE = ("timeout", "could not connect", "connection refused")
# «connection failed: connection to server at "…", port … failed: FATAL:  текст»
_LIBPQ_PREFIX = re.compile(r"^.*failed:\s*(?:(?:FATAL|ERROR|ВАЖНО|ОШИБКА):\s*)?", re.S)


def pg_error_message(e: psycopg.Error) -> str:
    """Понятное описание ошибки PostgreSQL для интерфейса и журнала."""
    text = str(e).strip().splitlines()[0] if str(e).strip() else type(e).__name__
    low = text.lower()
    if any(p in low for p in _AUTH_FAILED):
        return "Неверное имя пользователя или пароль"
    if ("database" in low and "does not exist" in low) or ("база данных" in low and "не существует" in low):
        return "База данных не существует"
    if "failed to resolve host" in low or "could not translate host name" in low:
        return "Сервер не найден: проверьте имя или адрес сервера"
    if any(p in low for p in _NO_ACCESS):
        return "Сервер СУБД запрещает подключение с этого адреса (pg_hba.conf)"
    if any(p in low for p in _UNREACHABLE):
        return f"Сервер недоступен: {_LIBPQ_PREFIX.sub('', text).strip() or text}"
    return _LIBPQ_PREFIX.sub("", text).strip() or text


# ---------------------------------------------------------------- каталог


def list_tables_raw(conn: psycopg.Connection) -> list[TableInfo]:
    rows = conn.execute(
        """
        SELECT n.nspname, c.relname, GREATEST(c.reltuples, 0)::bigint,
               has_table_privilege(c.oid, 'SELECT')
        FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p')
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
        ORDER BY n.nspname, c.relname
        """
    ).fetchall()
    return [TableInfo(*r) for r in rows]


def is_allowed(src: DataSource, schema: str, table: str) -> bool:
    if not src.allowed_tables:
        return True
    ref = f"{schema}.{table}"
    return any(fnmatch.fnmatchcase(ref, pattern) for pattern in src.allowed_tables)


def list_tables(ctx: AppContext, src: DataSource) -> list[TableInfo]:
    """Таблицы, разрешённые администратором и доступные учётной записи подключения."""
    with connect(ctx, src) as conn:
        return [t for t in list_tables_raw(conn) if t.can_read and is_allowed(src, t.schema, t.name)]


def list_columns(conn: psycopg.Connection, schema: str, table: str) -> list[ColumnInfo]:
    keys = set(primary_key(conn, schema, table))
    rows = conn.execute(
        """
        SELECT column_name, data_type FROM information_schema.columns
        WHERE table_schema = %s AND table_name = %s ORDER BY ordinal_position
        """,
        (schema, table),
    ).fetchall()
    return [ColumnInfo(name, dtype, name in keys) for name, dtype in rows]


def primary_key(conn: psycopg.Connection, schema: str, table: str) -> list[str]:
    rows = conn.execute(
        """
        SELECT a.attname
        FROM pg_index i
        JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
        WHERE i.indrelid = %s::regclass AND i.indisprimary
        ORDER BY array_position(i.indkey, a.attnum)
        """,
        (sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier(table)).as_string(conn),),
    ).fetchall()
    return [r[0] for r in rows]


def table_columns(ctx: AppContext, src: DataSource, schema: str, table: str) -> list[ColumnInfo]:
    if not is_allowed(src, schema, table):
        raise Invalid(f"Таблица {schema}.{table} не разрешена для выгрузки")
    with connect(ctx, src) as conn:
        columns = list_columns(conn, schema, table)
    if not columns:
        raise NotFound(f"Таблица {schema}.{table} не найдена")
    return columns


# ---------------------------------------------------------------- управление


def get_source(db: Session, source_id: int, active_only: bool = False) -> DataSource:
    src = db.get(DataSource, source_id)
    if src is None or (active_only and not src.is_active):
        raise NotFound("Источник данных не найден")
    return src


def _validate(name: str, host: str, port: int, dbname: str, username: str, sslmode: str) -> None:
    if not _NAME_RE.match(name):
        raise Invalid("Имя источника: 1–128 символов (буквы, цифры, _ . -)")
    if not host.strip() or not dbname.strip() or not username.strip():
        raise Invalid("Укажите сервер, базу данных и пользователя")
    if not 1 <= port <= 65535:
        raise Invalid("Некорректный порт")
    if sslmode not in SSL_MODES:
        raise Invalid(f"Режим SSL должен быть одним из: {', '.join(SSL_MODES)}")


def parse_patterns(text: str) -> list[str]:
    return [p.strip() for p in re.split(r"[\s,;]+", text) if p.strip()]


def create_source(
    ctx: AppContext,
    db: Session,
    admin: User,
    ip: str | None,
    *,
    name: str,
    host: str,
    port: int,
    dbname: str,
    username: str,
    password: str,
    sslmode: str = "prefer",
    allowed_tables: list[str] | None = None,
) -> DataSource:
    _validate(name, host, port, dbname, username, sslmode)
    src = DataSource(
        name=name.strip(),
        host=host.strip(),
        port=port,
        dbname=dbname.strip(),
        username=username.strip(),
        password_enc=ctx.secrets.encrypt(password),
        sslmode=sslmode,
        allowed_tables=allowed_tables or [],
    )
    db.add(src)
    try:
        db.flush()
    except IntegrityError as e:
        db.rollback()
        raise Conflict("Источник с таким именем уже существует") from e
    audit.record(db, Event.SOURCE_CHANGED, user=admin, ip=ip, action="create", source=src.name, host=src.host, dbname=src.dbname)
    db.commit()
    return src


def update_source(
    db: Session, admin: User, ip: str | None, src: DataSource, *, is_active: bool | None = None, allowed_tables: list[str] | None = None
) -> DataSource:
    changes: dict = {}
    if is_active is not None:
        src.is_active = changes["is_active"] = is_active
    if allowed_tables is not None:
        src.allowed_tables = changes["allowed_tables"] = allowed_tables
    audit.record(db, Event.SOURCE_CHANGED, user=admin, ip=ip, action="update", source=src.name, changes=changes)
    db.commit()
    return src


def sources_with_exports(db: Session) -> set[int]:
    """Источники, по которым выполнялись выгрузки (их можно только отключить)."""
    return set(db.scalars(select(ExportJob.data_source_id).distinct()))


def delete_source(db: Session, admin: User, ip: str | None, src: DataSource) -> str:
    jobs = db.scalar(select(func.count()).select_from(ExportJob).where(ExportJob.data_source_id == src.id))
    if jobs:
        raise Conflict(
            f"Источник «{src.name}» нельзя удалить — по нему выполнено выгрузок: {jobs}. "
            "Они остаются в реестре и указывают на этот источник. Отключите источник: новые выгрузки станут невозможны."
        )
    name = src.name
    db.delete(src)
    audit.record(db, Event.SOURCE_CHANGED, user=admin, ip=ip, action="delete", source=name)
    db.commit()
    return name


def active_sources(db: Session) -> list[DataSource]:
    return list(db.scalars(select(DataSource).where(DataSource.is_active.is_(True)).order_by(DataSource.name)))
