"""Маркировка объектов, история маркировок, выдача маркированных файлов."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import FileResponse, JSONResponse

from smdai.api.deps import ClientIp, Ctx, Db, require
from smdai.api.schemas import DataObjectOut
from smdai.core.engine import MAX_OBJECT_SIZE, decode_bytes, detect_format, parse
from smdai.core.formats.base import FormatError
from smdai.core.methods import METHOD_TITLES, CapacityError, Method, capacity
from smdai.core.policy import ContentClassifier
from smdai.db.models import DataObject, User
from smdai.services import policies, queries
from smdai.services.marking import AlreadyMarkedError, MarkRequest, mark_object
from smdai.services.monitoring import register_access
from smdai.services.security import Permission

router = APIRouter(prefix="/api/objects", tags=["Маркировка"])


async def read_upload(file: UploadFile) -> bytes:
    data = await file.read(MAX_OBJECT_SIZE + 1)
    if len(data) > MAX_OBJECT_SIZE:
        raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Размер объекта превышает 50 МБ")
    return data


@router.get("/methods")
def methods(_: Annotated[User, Depends(require(Permission.MARK))]) -> list[dict]:
    return [{"id": m.value, "title": t} for m, t in METHOD_TITLES.items()]


@router.post("/analyze")
async def analyze(
    _: Annotated[User, Depends(require(Permission.MARK))],
    db: Db,
    file: Annotated[UploadFile, File()],
) -> dict:
    """Предварительный анализ: формат, носители каждого метода, типы контента по политике."""
    data = await read_upload(file)
    classifier = ContentClassifier(policies.current(db))
    try:
        fmt = detect_format(file.filename, "")
        doc = parse(decode_bytes(data).text, fmt, classifier)
    except FormatError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    return {
        "format": fmt.value,
        "capacity": {m.value: n for m, n in capacity(doc).items()},
        "policy_version": classifier.policy.version,
        "content_types": [
            {"title": r.title, "action": r.action.value, "count": n} for r, n in classifier.report()
        ],
    }


@router.post("/mark", response_model=DataObjectOut, status_code=status.HTTP_201_CREATED)
async def mark(
    user: Annotated[User, Depends(require(Permission.MARK))],
    ctx: Ctx,
    db: Db,
    ip: ClientIp,
    file: Annotated[UploadFile, File(description="Файл .csv, .json или .sql (до 50 МБ)")],
    recipient: Annotated[str, Form(min_length=1, max_length=256)],
    method: Annotated[Method | None, Form()] = None,
    recipient_details: Annotated[str, Form(max_length=4000)] = "",
    source_db: Annotated[str, Form(max_length=256)] = "",
    export_session: Annotated[str, Form(max_length=64)] = "",
    force: Annotated[bool, Form()] = False,
):
    data = await read_upload(file)
    req = MarkRequest(
        filename=file.filename or "object",
        data=data,
        recipient=recipient,
        method=method,
        recipient_details=recipient_details,
        source_db=source_db,
        export_session=export_session or None,
        force=force,
    )
    try:
        obj = mark_object(ctx, db, user, req, ip)
    except AlreadyMarkedError as e:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": "Объект уже содержит маркер системы. Для повторной маркировки передайте force=true.",
                "signatures": [
                    {"id": str(s.id), "recipient": s.recipient, "created_at": s.created_at.isoformat()}
                    for s in e.known.values()
                ],
            },
        )
    except (FormatError, CapacityError) as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(e)) from e
    return DataObjectOut.of(obj)


@router.get("", response_model=list[DataObjectOut])
def history(
    _: Annotated[User, Depends(require(Permission.VIEW_HISTORY))],
    db: Db,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    return [DataObjectOut.of(o) for o in queries.list_objects(db, date_from, date_to, None, limit, offset)]


@router.get("/{object_id}", response_model=DataObjectOut)
def get_object(_: Annotated[User, Depends(require(Permission.VIEW_HISTORY))], db: Db, object_id: uuid.UUID):
    obj = db.get(DataObject, object_id)
    if obj is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Объект не найден")
    return DataObjectOut.of(obj)


@router.get("/{object_id}/download")
def download(
    user: Annotated[User, Depends(require(Permission.DOWNLOAD))], db: Db, ip: ClientIp, object_id: uuid.UUID
):
    """Выдача маркированного файла. Каждое обращение проверяется по белому списку IP."""
    obj = db.get(DataObject, object_id)
    if obj is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Объект не найден")
    register_access(db, user, obj, ip)
    return FileResponse(obj.storage_path, filename=obj.filename, media_type="application/octet-stream")
