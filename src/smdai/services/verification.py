"""Сценарий верификации: сигнатурный анализ фрагмента и атрибуция источника."""

from __future__ import annotations

import hashlib

from sqlalchemy.orm import Session

from smdai.core.engine import decode_bytes
from smdai.core.formats.base import FormatError
from smdai.core.methods import METHOD_TITLES
from smdai.db.models import Incident, User
from smdai.services import audit, policies
from smdai.services.audit import Event
from smdai.services.context import AppContext


def verify_fragment(
    ctx: AppContext, db: Session, user: User, filename: str, data: bytes, source_url: str, ip: str | None
) -> Incident:
    try:
        text = decode_bytes(data).text
    except FormatError:
        text = data.decode("utf-8", errors="replace")
    # формат фрагмента из внешнего источника неизвестен — пробуются все
    detections = ctx.engine.detect_text(text, policies=policies.all_versions(db))
    known = ctx.registry.find_by_codes(db, sorted({d.code for d in detections}))

    findings = []
    for det in detections:
        sig = known.get(det.code)
        finding = {
            "code": f"{det.code:016x}",
            "method": det.method.value,
            "method_title": METHOD_TITLES[det.method],
            "format": det.format.value if det.format else None,
            "copies": round(det.copies, 2),
            "agreement": round(det.agreement, 4),
            "registered": sig is not None,
        }
        if sig is not None:
            obj = sig.data_object
            finding |= {
                "signature_id": str(sig.id),
                "recipient": sig.recipient,
                "recipient_details": sig.recipient_details,
                "source_db": sig.source_db,
                "export_session": sig.export_session,
                "issued_at": sig.created_at.isoformat(),
                "issued_by": sig.created_by.username,
                "object_id": str(obj.id),
                "object_filename": obj.filename,
            }
        findings.append(finding)

    confirmed = any(f["registered"] for f in findings)
    incident = Incident(
        filename=filename,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        source_url=source_url.strip(),
        status="confirmed" if confirmed else "not_found",
        findings=findings,
        created_by_id=user.id,
    )
    db.add(incident)
    db.flush()
    audit.record(
        db,
        Event.VERIFY,
        user=user,
        ip=ip,
        incident_id=str(incident.id),
        filename=filename,
        status=incident.status,
    )
    for f in findings:
        if f["registered"]:
            audit.record(
                db,
                Event.LEAK_CONFIRMED,
                user=user,
                ip=ip,
                severity="critical",
                signature_id=known[int(f["code"], 16)].id,
                incident_id=str(incident.id),
                recipient=f["recipient"],
                source_db=f["source_db"],
                export_session=f["export_session"],
            )
            audit.raise_alert(
                db,
                "leak_confirmed",
                f"Подтверждена утечка: объект «{f['object_filename']}», получатель «{f['recipient']}»",
                severity="critical",
                incident_id=str(incident.id),
                signature_id=f["signature_id"],
            )
        else:
            # маркер с верной HMAC-суммой, но без записи в реестре: реестр повреждён
            audit.raise_alert(
                db,
                "registry_integrity",
                f"Найден подлинный маркер {f['code']}, отсутствующий в реестре сигнатур",
                severity="critical",
                incident_id=str(incident.id),
            )
    db.commit()
    db.refresh(incident)
    return incident
