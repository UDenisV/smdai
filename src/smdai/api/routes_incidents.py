"""Верификация подозрительных фрагментов и инциденты."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import Response

from smdai.api.deps import ClientIp, Ctx, Db, require
from smdai.api.routes_objects import read_upload
from smdai.api.schemas import IncidentOut
from smdai.db.models import Incident, User
from smdai.reports import incident_pdf, incident_report
from smdai.services import audit, queries
from smdai.services.audit import Event
from smdai.services.security import Permission
from smdai.services.verification import verify_fragment

router = APIRouter(prefix="/api/incidents", tags=["Верификация"])


@router.post("/verify", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def verify(
    user: Annotated[User, Depends(require(Permission.VERIFY))],
    ctx: Ctx,
    db: Db,
    ip: ClientIp,
    file: Annotated[UploadFile | None, File(description="Файл с подозрительными данными")] = None,
    text: Annotated[str | None, Form(description="Или фрагмент текста")] = None,
    source_url: Annotated[str, Form(max_length=1024)] = "",
):
    if file is not None:
        data, filename = await read_upload(file), file.filename or "fragment"
    elif text:
        data, filename = text.encode(), "fragment.txt"
    else:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Передайте файл или фрагмент текста")
    return IncidentOut.of(verify_fragment(ctx, db, user, filename, data, source_url, ip))


@router.get("", response_model=list[IncidentOut])
def list_incidents(
    _: Annotated[User, Depends(require(Permission.VIEW_HISTORY))],
    db: Db,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    status_: Annotated[str | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    return [IncidentOut.of(i) for i in queries.list_incidents(db, date_from, date_to, status_, limit, offset)]


def _get(db, incident_id: uuid.UUID) -> Incident:
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Инцидент не найден")
    return inc


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(_: Annotated[User, Depends(require(Permission.VIEW_HISTORY))], db: Db, incident_id: uuid.UUID):
    return IncidentOut.of(_get(db, incident_id))


@router.get("/{incident_id}/report.json")
def report_json(
    user: Annotated[User, Depends(require(Permission.REPORTS))], db: Db, ip: ClientIp, incident_id: uuid.UUID
) -> dict:
    """Технический отчёт об инциденте в формате JSON (для передачи в SIEM)."""
    inc = _get(db, incident_id)
    audit.record(db, Event.REPORT, user=user, ip=ip, incident_id=str(inc.id), format="json")
    db.commit()
    return incident_report(inc)


@router.get("/{incident_id}/report.pdf")
def report_pdf(
    user: Annotated[User, Depends(require(Permission.REPORTS))], ctx: Ctx, db: Db, ip: ClientIp, incident_id: uuid.UUID
):
    """Техническое заключение об атрибуции в формате PDF."""
    inc = _get(db, incident_id)
    pdf = incident_pdf(
        inc,
        queries.transfer_events(db, [f["object_id"] for f in inc.findings if f.get("registered")]),
        generated_by=user.full_name or user.username,
        tz=ctx.settings.display_timezone,
    )
    audit.record(db, Event.REPORT, user=user, ip=ip, incident_id=str(inc.id), format="pdf")
    db.commit()
    return Response(
        pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="incident-{str(inc.id)[:8]}.pdf"'},
    )
