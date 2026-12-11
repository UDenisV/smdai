"""Резервное копирование реестра сигнатур и конфигурации.

Копия — архив tar.gz:
  manifest.json            состав копии: таблицы, число записей, SHA-256 каждой части
  manifest.sig             HMAC-SHA256(manifest.json) на ключе SMDAI_MARK_SECRET
  config.json              параметры конфигурации без секретов
  tables/<таблица>.jsonl   записи таблиц реестра, по одной JSON-строке на запись
  files/<файл>             маркированные файлы хранилища (если включено)

Подпись манифеста защищает копию от подмены: восстановить можно только целую
копию, созданную системой с тем же ключом маркировки. Сам ключ в копию не
входит — его хранят отдельно: без него маркеры не атрибутируются.

Таблицы читаются в одной транзакции (в PostgreSQL — REPEATABLE READ), поэтому
копия согласована: реестр, журнал и якорь хэш-цепочки соответствуют одному моменту.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import shutil
import tarfile
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import DateTime, Table, Uuid, select, text
from sqlalchemy.engine import make_url

from smdai import __version__
from smdai.config import Settings
from smdai.db.models import Base
from smdai.db.upgrade import upgrade_row, upgrade_schema
from smdai.services.context import AppContext
from smdai.services.errors import Invalid, NotFound

FORMAT_VERSION = 1
PREFIX = "smdai-backup-"
SUFFIX = ".tar.gz"
NAME_RE = re.compile(r"^smdai-backup-\d{8}-\d{6}(-\d+)?\.tar\.gz$")
BATCH = 1000
_SECRET_SETTINGS = {"mark_secret", "jwt_secret", "bootstrap_admin_password"}


class BackupError(Invalid):
    """Копия повреждена, подменена или создана с другим ключом."""


@dataclass
class BackupInfo:
    name: str
    path: Path
    size: int
    created_at: datetime | None
    trigger: str = ""
    tables: dict[str, int] = field(default_factory=dict)
    files: int = 0
    valid: bool = True
    error: str = ""
    sort_key: datetime | None = None  # для непригодных копий — время изменения файла

    @property
    def records(self) -> int:
        return sum(self.tables.values())


@dataclass
class RestoreResult:
    backup: BackupInfo
    duration_s: float
    tables: dict[str, int]
    files: int


# ---------------------------------------------------------------- служебное


def _key_check(secret: bytes) -> str:
    """Отпечаток ключа: позволяет отличить «чужой ключ» от «подмены копии»."""
    return hmac.new(secret, b"smdai-backup-key-check", hashlib.sha256).hexdigest()[:16]


def _sign(secret: bytes, data: bytes) -> str:
    return hmac.new(secret, b"smdai-backup:" + data, hashlib.sha256).hexdigest()


def _secret(ctx: AppContext) -> bytes:
    return ctx.settings.mark_secret.encode()


def _encode(v):
    if isinstance(v, uuid.UUID):
        return str(v)
    if isinstance(v, datetime):
        # SQLite возвращает время без часового пояса; в реестре всегда UTC
        return (v if v.tzinfo else v.replace(tzinfo=UTC)).isoformat()
    raise TypeError(f"Неподдерживаемый тип {type(v).__name__}")


def _decoder(table: Table, storage_dir: Path) -> Callable[[dict], dict]:
    converters: dict[str, Callable] = {}
    for col in table.columns:
        if isinstance(col.type, Uuid):
            converters[col.name] = uuid.UUID
        elif isinstance(col.type, DateTime):
            converters[col.name] = datetime.fromisoformat
    # файлы хранилища восстанавливаются в каталог текущей установки
    relocate = {"data_objects": "storage_path", "export_jobs": "output_path"}.get(table.name)

    def decode(row: dict) -> dict:
        row = upgrade_row(table.name, row)  # копия прежней версии системы
        for name, conv in converters.items():
            if row.get(name) is not None:
                row[name] = conv(row[name])
        if relocate and row.get(relocate):
            row[relocate] = str(storage_dir / re.split(r"[\\/]", row[relocate])[-1])
        return row

    return decode


def config_snapshot(settings: Settings) -> dict:
    """Параметры конфигурации без секретов (пароль в адресе БД скрыт)."""
    data = settings.model_dump(exclude=_SECRET_SETTINGS, mode="json")
    data["database_url"] = make_url(settings.database_url).render_as_string(hide_password=True)
    return data


def _add_bytes(tar: tarfile.TarFile, name: str, data: bytes, mtime: float) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = mtime
    tar.addfile(info, io.BytesIO(data))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _member_bytes(tar: tarfile.TarFile, name: str) -> bytes:
    try:
        f = tar.extractfile(name)
    except KeyError:
        f = None
    if f is None:
        raise BackupError(f"В копии нет обязательной части {name}")
    return f.read()


# ---------------------------------------------------------------- создание


def _unique_path(directory: Path, created: datetime) -> Path:
    base = f"{PREFIX}{created:%Y%m%d-%H%M%S}"
    path, n = directory / f"{base}{SUFFIX}", 1
    while path.exists():
        n += 1
        path = directory / f"{base}-{n}{SUFFIX}"
    return path


def create_backup(ctx: AppContext, *, include_files: bool = False, trigger: str = "manual") -> BackupInfo:
    ctx.backup_dir.mkdir(parents=True, exist_ok=True)
    created = datetime.now(UTC)
    final = _unique_path(ctx.backup_dir, created)
    work = ctx.backup_dir / f".tmp-{uuid.uuid4().hex}"
    work.mkdir()
    try:
        tables: dict[str, dict] = {}
        stored_files: list[str] = []
        engine = ctx.db.engine
        opts = {"isolation_level": "REPEATABLE READ"} if engine.dialect.name == "postgresql" else {}
        with engine.connect().execution_options(**opts) as conn, conn.begin():
            for table in Base.metadata.sorted_tables:
                digest, rows = hashlib.sha256(), 0
                with open(work / f"{table.name}.jsonl", "wb") as out:
                    result = conn.execution_options(yield_per=BATCH).execute(
                        select(table).order_by(*table.primary_key.columns)
                    )
                    for row in result.mappings():
                        line = (json.dumps(dict(row), default=_encode, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
                        out.write(line)
                        digest.update(line)
                        rows += 1
                        if include_files and table.name == "data_objects":
                            stored_files.append(re.split(r"[\\/]", row["storage_path"])[-1])
                tables[table.name] = {"rows": rows, "sha256": digest.hexdigest()}

        # в копию попадают только файлы зарегистрированных объектов (незавершённые выгрузки — нет)
        files = {}
        for name in stored_files:
            path = ctx.storage_dir / name
            if path.is_file():
                files[name] = {"size": path.stat().st_size, "sha256": _sha256_file(path)}

        config = json.dumps(config_snapshot(ctx.settings), ensure_ascii=False, indent=2).encode()
        manifest = {
            "format": FORMAT_VERSION,
            "app_version": __version__,
            "created_at": created.isoformat(),
            "trigger": trigger,
            "dialect": engine.dialect.name,
            "key_check": _key_check(_secret(ctx)),
            "config_sha256": hashlib.sha256(config).hexdigest(),
            "tables": tables,
            "files": files,
        }
        manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode()
        partial = work / final.name
        mtime = created.timestamp()
        with tarfile.open(partial, "w:gz") as tar:
            _add_bytes(tar, "manifest.json", manifest_bytes, mtime)
            _add_bytes(tar, "manifest.sig", _sign(_secret(ctx), manifest_bytes).encode(), mtime)
            _add_bytes(tar, "config.json", config, mtime)
            for name in tables:
                tar.add(work / f"{name}.jsonl", arcname=f"tables/{name}.jsonl")
            for name in files:
                tar.add(ctx.storage_dir / name, arcname=f"files/{name}")
        with open(partial, "r+b") as f:  # в Windows fsync требует дескриптора с правом записи
            os.fsync(f.fileno())
        os.replace(partial, final)  # копия появляется в каталоге только целиком
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return _info(final, manifest)


def _info(path: Path, manifest: dict) -> BackupInfo:
    return BackupInfo(
        name=path.name,
        path=path,
        size=path.stat().st_size,
        created_at=datetime.fromisoformat(manifest["created_at"]),
        trigger=manifest.get("trigger", ""),
        tables={name: t["rows"] for name, t in manifest["tables"].items()},
        files=len(manifest.get("files", {})),
    )


# ---------------------------------------------------------------- проверка


def read_manifest(ctx: AppContext, path: Path) -> dict:
    """Манифест с проверкой подписи и ключа (без чтения всей копии)."""
    try:
        with tarfile.open(path, "r:gz") as tar:
            manifest_bytes = _member_bytes(tar, "manifest.json")
            signature = _member_bytes(tar, "manifest.sig").decode().strip()
    except (tarfile.TarError, OSError, EOFError) as e:
        raise BackupError(f"Файл не является резервной копией СМДАИ или повреждён: {e}") from e
    try:
        manifest = json.loads(manifest_bytes)
    except ValueError as e:
        raise BackupError("Манифест копии повреждён") from e
    if manifest.get("key_check") != _key_check(_secret(ctx)):
        raise BackupError("Копия создана с другим ключом маркировки (SMDAI_MARK_SECRET) — восстановление невозможно")
    if not hmac.compare_digest(signature, _sign(_secret(ctx), manifest_bytes)):
        raise BackupError("Подпись манифеста не совпадает — копия изменена")
    if manifest.get("format") != FORMAT_VERSION:
        raise BackupError(f"Неподдерживаемая версия формата копии: {manifest.get('format')}")
    return manifest


def verify_backup(ctx: AppContext, path: Path) -> dict:
    """Полная проверка: подпись манифеста и контрольные суммы всех частей."""
    manifest = read_manifest(ctx, path)
    expected = {f"tables/{n}.jsonl": t["sha256"] for n, t in manifest["tables"].items()}
    expected |= {f"files/{n}": f["sha256"] for n, f in manifest.get("files", {}).items()}
    expected["config.json"] = manifest["config_sha256"]
    seen = set()
    with tarfile.open(path, "r:gz") as tar:
        for member in tar:
            if member.name not in expected:
                continue
            f = tar.extractfile(member)
            digest = hashlib.sha256()
            for block in iter(lambda: f.read(1 << 20), b""):
                digest.update(block)
            if digest.hexdigest() != expected[member.name]:
                raise BackupError(f"Контрольная сумма части {member.name} не совпадает — копия изменена или повреждена")
            seen.add(member.name)
    missing = set(expected) - seen
    if missing:
        raise BackupError(f"В копии отсутствуют части: {', '.join(sorted(missing))}")
    return manifest


# ---------------------------------------------------------------- перечень и хранение


def backup_path(ctx: AppContext, name: str) -> Path:
    if not NAME_RE.match(name):
        raise NotFound("Резервная копия не найдена")
    path = ctx.backup_dir / name
    if not path.is_file():
        raise NotFound("Резервная копия не найдена")
    return path


def list_backups(ctx: AppContext) -> list[BackupInfo]:
    if not ctx.backup_dir.is_dir():
        return []
    result = []
    for path in ctx.backup_dir.glob(f"{PREFIX}*{SUFFIX}"):
        if not NAME_RE.match(path.name):
            continue
        try:
            result.append(_info(path, read_manifest(ctx, path)))
        except BackupError as e:
            mtime = datetime.fromtimestamp(path.stat().st_mtime, UTC)
            result.append(BackupInfo(path.name, path, path.stat().st_size, None, valid=False, error=e.message, sort_key=mtime))
    # новые первыми (по времени создания из манифеста, а не по имени файла)
    return sorted(result, key=lambda b: b.created_at or b.sort_key, reverse=True)


def prune_backups(ctx: AppContext, keep: int) -> list[str]:
    """Удаление самых старых копий сверх заданного числа."""
    removed = []
    for info in list_backups(ctx)[keep:]:
        info.path.unlink(missing_ok=True)
        removed.append(info.name)
    return removed


# ---------------------------------------------------------------- восстановление


def _reset_sequences(conn) -> None:
    """После вставки с явными идентификаторами счётчики PostgreSQL продолжают с max(id)+1."""
    for table in Base.metadata.sorted_tables:
        col = table.autoincrement_column
        if col is None:
            continue
        conn.execute(
            text(
                f'SELECT setval(pg_get_serial_sequence(:t, :c), COALESCE(MAX("{col.name}"), 0) + 1, false) FROM "{table.name}"'
            ),
            {"t": table.name, "c": col.name},
        )


def restore_backup(ctx: AppContext, path: Path) -> RestoreResult:
    """Замена содержимого реестра данными копии (одной транзакцией).

    Перед восстановлением копия проверяется целиком: повреждённая или чужая
    копия отклоняется, не затрагивая текущие данные.
    """
    started = time.perf_counter()
    manifest = verify_backup(ctx, path)
    unknown = set(manifest["tables"]) - set(Base.metadata.tables)
    if unknown:
        raise BackupError(f"Копия содержит неизвестные таблицы ({', '.join(sorted(unknown))}) — она создана более новой версией")
    engine = ctx.db.engine
    upgrade_schema(engine)
    Base.metadata.create_all(engine)
    counts: dict[str, int] = {}
    with tarfile.open(path, "r:gz") as tar, engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            names = ", ".join(f'"{t.name}"' for t in Base.metadata.sorted_tables)
            conn.execute(text(f"LOCK TABLE {names} IN ACCESS EXCLUSIVE MODE"))
        for table in reversed(Base.metadata.sorted_tables):
            conn.execute(table.delete())
        for table in Base.metadata.sorted_tables:
            if table.name not in manifest["tables"]:
                continue  # таблица появилась в более новой версии — остаётся пустой
            decode = _decoder(table, ctx.storage_dir)
            member = tar.extractfile(f"tables/{table.name}.jsonl")
            batch, n = [], 0
            for line in member:
                batch.append(decode(json.loads(line)))
                if len(batch) >= BATCH:
                    conn.execute(table.insert(), batch)
                    n += len(batch)
                    batch.clear()
            if batch:
                conn.execute(table.insert(), batch)
                n += len(batch)
            counts[table.name] = n
        if engine.dialect.name == "postgresql":
            _reset_sequences(conn)

    files = manifest.get("files", {})
    if files:
        ctx.storage_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(path, "r:gz") as tar:
            for name in files:
                target = ctx.storage_dir / Path(name).name  # только имя файла: без выхода за каталог
                with tar.extractfile(f"files/{name}") as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)
    return RestoreResult(_info(path, manifest), time.perf_counter() - started, counts, len(files))
