"""Журнал AuditLog с контролем целостности (хэш-цепочка).

hash_i = SHA-256(hash_{i-1} || каноническое JSON-представление записи i).
Удаление, вставка или правка любой записи задним числом разрывает цепочку,
что выявляет verify_chain().

Записи старше срока хранения переносятся в архивный файл (archive_and_purge);
хэш последней перенесённой записи сохраняется как «якорь» цепочки, заверенный
HMAC, — проверка продолжается с него, а удаление начала журнала без ключа
по-прежнему обнаруживается.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import json
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from smdai.db.models import Alert, AuditLog, SystemSetting, User

GENESIS = "0" * 64
ANCHOR_KEY = "audit_anchor"


class Event:
    LOGIN = "login"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"
    ACCESS_DENIED = "access_denied"
    MARK = "mark"
    MARK_REJECTED = "mark_rejected"
    DOWNLOAD = "download"
    EXTERNAL_ACCESS = "external_access"
    VERIFY = "verify"
    LEAK_CONFIRMED = "leak_confirmed"
    REPORT = "report"
    USER_CHANGED = "user_changed"
    WHITELIST_CHANGED = "whitelist_changed"
    REGISTRY_CHECK = "registry_check"
    SOURCE_CHANGED = "source_changed"
    SOURCE_CHECK = "source_check"
    EXPORT_STARTED = "export_started"
    EXPORT_INTERRUPTED = "export_interrupted"
    EXPORT_RESUMED = "export_resumed"
    EXPORT_FAILED = "export_failed"
    POLICY_CHANGED = "policy_changed"
    BACKUP_CREATED = "backup_created"
    BACKUP_DOWNLOADED = "backup_downloaded"
    RESTORE = "restore"
    MAINTENANCE = "maintenance"
    SETTINGS_CHANGED = "settings_changed"
    AUDIT_ARCHIVED = "audit_archived"
    REGISTRY_VIEWED = "registry_viewed"


def _ts(value: datetime) -> str:
    if value.tzinfo is None:  # SQLite возвращает время без часового пояса
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def _digest(prev_hash: str, rec: AuditLog) -> str:
    body = json.dumps(
        {
            "ts": _ts(rec.ts),
            "event": rec.event,
            "severity": rec.severity,
            "user_id": str(rec.user_id) if rec.user_id else None,
            "username": rec.username,
            "ip": rec.ip,
            "object_id": str(rec.object_id) if rec.object_id else None,
            "signature_id": str(rec.signature_id) if rec.signature_id else None,
            "details": rec.details,
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256((prev_hash + body).encode()).hexdigest()


def record(
    db: Session,
    event: str,
    *,
    user: User | None = None,
    ip: str | None = None,
    object_id: uuid.UUID | None = None,
    signature_id: uuid.UUID | None = None,
    severity: str = "info",
    **details,
) -> AuditLog:
    """Добавляет запись в журнал (в рамках текущей транзакции вызывающего)."""
    # блокировка последней записи сериализует вставки в PostgreSQL
    last = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1).with_for_update())
    if last is None:
        anchor = _anchor(db)
        prev_hash = anchor["hash"] if anchor else GENESIS
    else:
        prev_hash = last.hash
    rec = AuditLog(
        ts=datetime.now(UTC),
        event=event,
        severity=severity,
        user_id=user.id if user else None,
        username=user.username if user else details.pop("username", None),
        ip=ip,
        object_id=object_id,
        signature_id=signature_id,
        details=details,
        prev_hash=prev_hash,
    )
    rec.hash = _digest(rec.prev_hash, rec)
    db.add(rec)
    db.flush()
    return rec


# ---------------------------------------------------------------- якорь цепочки


def _anchor(db: Session) -> dict | None:
    row = db.get(SystemSetting, ANCHOR_KEY)
    return row.value if row else None


def _anchor_mac(secret: bytes, record_id: int, record_hash: str) -> str:
    return hmac.new(secret, f"smdai-audit-anchor:{record_id}:{record_hash}".encode(), hashlib.sha256).hexdigest()


def verify_chain(db: Session, secret: bytes) -> list[int]:
    """Идентификаторы записей, на которых нарушена целостность журнала."""
    prev, after = GENESIS, 0
    anchor = _anchor(db)
    if anchor and hmac.compare_digest(anchor.get("mac", ""), _anchor_mac(secret, anchor["id"], anchor["hash"])):
        prev, after = anchor["hash"], anchor["id"]
    # при подделанном якоре проверка идёт от начала: первая запись не сойдётся с GENESIS
    broken = []
    for rec in db.scalars(select(AuditLog).where(AuditLog.id > after).order_by(AuditLog.id)):
        if rec.prev_hash != prev or _digest(prev, rec) != rec.hash:
            broken.append(rec.id)
        prev = rec.hash
    return broken


def _record_dict(rec: AuditLog) -> dict:
    return {
        "id": rec.id,
        "ts": _ts(rec.ts),
        "event": rec.event,
        "severity": rec.severity,
        "user_id": str(rec.user_id) if rec.user_id else None,
        "username": rec.username,
        "ip": rec.ip,
        "object_id": str(rec.object_id) if rec.object_id else None,
        "signature_id": str(rec.signature_id) if rec.signature_id else None,
        "details": rec.details,
        "prev_hash": rec.prev_hash,
        "hash": rec.hash,
    }


def archive_and_purge(db: Session, cutoff: datetime, archive_dir: Path, secret: bytes) -> tuple[int, Path | None]:
    """Перенос записей старше cutoff в архивный файл и удаление их из журнала.

    Переносится только непрерывное начало цепочки и только если цепочка цела:
    повреждённый журнал — улика, его не удаляют. Возвращает число перенесённых
    записей и путь к архиву.
    """
    last_id = db.scalar(select(func.max(AuditLog.id)).where(AuditLog.ts < cutoff))
    if last_id is None:
        return 0, None
    if verify_chain(db, secret):
        raise ValueError("Журнал AuditLog повреждён — перенос в архив отменён до разбора нарушения")
    records = list(db.scalars(select(AuditLog).where(AuditLog.id <= last_id).order_by(AuditLog.id)))
    archive_dir.mkdir(parents=True, exist_ok=True)
    path = archive_dir / f"audit-{records[0].id:010d}-{last_id:010d}.jsonl.gz"
    tmp = path.with_suffix(".partial")
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(_record_dict(rec), ensure_ascii=False, default=str) + "\n")
    with open(tmp, "r+b") as f:  # в Windows fsync требует дескриптора с правом записи
        os.fsync(f.fileno())
    os.replace(tmp, path)

    last = records[-1]
    anchor = db.get(SystemSetting, ANCHOR_KEY) or SystemSetting(key=ANCHOR_KEY)
    anchor.value = {
        "id": last.id,
        "hash": last.hash,
        "mac": _anchor_mac(secret, last.id, last.hash),
        "archive": path.name,
        "archived_at": datetime.now(UTC).isoformat(),
    }
    anchor.updated_at = datetime.now(UTC)
    db.add(anchor)
    db.execute(delete(AuditLog).where(AuditLog.id <= last_id))
    db.flush()
    return len(records), path


def raise_alert(db: Session, kind: str, message: str, severity: str = "warning", **details) -> Alert:
    alert = Alert(kind=kind, message=message, severity=severity, details=details)
    db.add(alert)
    db.flush()
    return alert
