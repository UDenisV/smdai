"""Технические отчёты об инцидентах."""

from __future__ import annotations

from datetime import datetime

from smdai.db.models import Incident


def incident_report(inc: Incident) -> dict:
    """Отчёт в формате JSON (для передачи в SIEM)."""
    attributed = [f for f in inc.findings if f.get("registered")]
    return {
        "schema": "smdai.incident.v1",
        "incident_id": str(inc.id),
        "generated_at": datetime.now().astimezone().isoformat(),
        "verified_at": inc.created_at.isoformat(),
        "analyst": inc.created_by.username,
        "evidence": {
            "filename": inc.filename,
            "sha256": inc.sha256,
            "size": inc.size,
            "source_url": inc.source_url,
        },
        "verdict": {
            "leak_confirmed": inc.status == "confirmed",
            "sources": [
                {
                    "recipient": f["recipient"],
                    "source_db": f["source_db"],
                    "export_session": f["export_session"],
                    "object_id": f["object_id"],
                    "object_filename": f["object_filename"],
                    "issued_at": f["issued_at"],
                    "signature_id": f["signature_id"],
                }
                for f in attributed
            ],
        },
        "findings": inc.findings,
    }
