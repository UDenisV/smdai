"""Сценарий маркировки: проверка → встраивание → запись в реестр и AuditLog."""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass
from pathlib import PurePath

from sqlalchemy.orm import Session

from smdai.core.engine import Detection, detect_format
from smdai.core.methods import Method
from smdai.db.models import DataObject, Signature, User
from smdai.services import audit, policies
from smdai.services.audit import Event
from smdai.services.context import AppContext


class AlreadyMarkedError(Exception):
    """Объект уже содержит маркер системы."""

    def __init__(self, detections: list[Detection], known: dict[int, Signature]):
        self.detections = detections
        self.known = known
        super().__init__("Объект уже маркирован")


@dataclass
class MarkRequest:
    filename: str
    data: bytes
    recipient: str
    method: Method | None = None
    recipient_details: str = ""
    source_db: str = ""
    export_session: str | None = None
    force: bool = False


def mark_object(ctx: AppContext, db: Session, user: User, req: MarkRequest, ip: str | None) -> DataObject:
    fmt = detect_format(req.filename, "")
    policy = policies.current(db)
    existing = ctx.engine.detect(req.data, fmt, policies.all_versions(db))
    if existing and not req.force:
        known = ctx.registry.find_by_codes(db, [d.code for d in existing])
        audit.record(
            db,
            Event.MARK_REJECTED,
            user=user,
            ip=ip,
            severity="warning",
            filename=req.filename,
            reason="already_marked",
            signatures=[str(s.id) for s in known.values()],
        )
        db.commit()
        raise AlreadyMarkedError(existing, known)

    new = ctx.registry.issue(db)
    started = time.perf_counter()
    outcome = ctx.engine.mark(req.data, fmt, new.code, req.method, policy)
    duration_ms = round((time.perf_counter() - started) * 1000)

    object_id = uuid.uuid4()
    path = ctx.storage_dir / f"{object_id}{PurePath(req.filename).suffix.lower()}"
    path.write_bytes(outcome.content)
    try:
        obj = DataObject(
            id=object_id,
            filename=PurePath(req.filename).name,
            format=fmt.value,
            size_original=len(req.data),
            size_marked=len(outcome.content),
            sha256_original=hashlib.sha256(req.data).hexdigest(),
            sha256_marked=hashlib.sha256(outcome.content).hexdigest(),
            storage_path=str(path),
            created_by_id=user.id,
        )
        sig = Signature(
            id=new.uuid,
            code=new.code,
            method=outcome.method.value,
            data_object_id=object_id,
            source_db=req.source_db.strip(),
            export_session=(req.export_session or "").strip() or uuid.uuid4().hex[:16],
            recipient=req.recipient.strip(),
            recipient_details=req.recipient_details.strip(),
            created_by_id=user.id,
        )
        ctx.registry.seal(sig)
        db.add_all([obj, sig])
        audit.record(
            db,
            Event.MARK,
            user=user,
            ip=ip,
            object_id=object_id,
            signature_id=sig.id,
            filename=obj.filename,
            format=fmt.value,
            method=outcome.method.value,
            recipient=sig.recipient,
            source_db=sig.source_db,
            export_session=sig.export_session,
            carriers=outcome.stats.carriers,
            copies=round(outcome.stats.copies, 1),
            remarked=bool(existing),
            duration_ms=duration_ms,
            policy_version=policy.version,
        )
        db.commit()  # объект, сигнатура и запись журнала — одной транзакцией
    except Exception:
        db.rollback()
        path.unlink(missing_ok=True)
        raise
    db.refresh(obj)
    return obj
