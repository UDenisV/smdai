"""Веб-интерфейс СМДАИ (серверные шаблоны Jinja2 + HTMX).

Полные страницы отдаются на обычные GET-запросы; на запросы HTMX
(заголовок HX-Request) — только изменяемый фрагмент страницы.
Вся прикладная логика — в smdai.services, здесь только представление.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import urlencode
from typing import Annotated
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import select

from smdai.api.deps import TOKEN_COOKIE, ClientIp, Ctx, CurrentUser, Db, require
from smdai.api.routes_objects import read_upload
from smdai.core.engine import choose_method, decode_bytes, detect_format, parse
from smdai.core.formats.base import FormatError
from smdai.core import codec
from smdai.core.methods import METHOD_TITLES, CapacityError, Method, capacity
from smdai.core.policy import ContentClassifier
from smdai.db.models import Alert, DataObject, Incident, IpWhitelistEntry, Role, User
from smdai.services import admin as admin_service
from smdai.services import audit, policies, queries, user_profile
from smdai.services.audit import Event
from smdai.services.auth import authenticate
from smdai.services.errors import NotFound, ServiceError
from smdai.services.marking import AlreadyMarkedError, MarkRequest, mark_object
from smdai.services.security import Permission
from smdai.services.verification import verify_fragment
from smdai.web.templating import base_context

router = APIRouter(include_in_schema=False)

PAGE_SIZE = 50


def render(request: Request, template: str, status_code: int = 200, **context) -> HTMLResponse:
    templates = request.app.state.templates
    return templates.TemplateResponse(request, template, base_context(request) | context, status_code=status_code)


def is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"


def day_bounds(ctx, day_from: str | None, day_to: str | None) -> tuple[datetime | None, datetime | None]:
    """Даты из полей <input type=date> → границы периода с учётом часового пояса."""
    tz = ZoneInfo(ctx.settings.display_timezone)

    def parse_day(s: str | None, end: bool) -> datetime | None:
        if not s:
            return None
        try:
            d = date.fromisoformat(s)
        except ValueError:
            return None
        return datetime.combine(d + timedelta(days=1) if end else d, time.min, tz)

    return parse_day(day_from, False), parse_day(day_to, True)


@dataclass
class Page:
    """Порция строк списка и адрес следующей порции (для строки «Показать ещё»)."""

    rows: list
    more_url: str | None
    only_rows: bool  # запрос следующей порции: отдаются только строки таблицы


def paginate(request: Request, fetch, page: int = 0, size: int = PAGE_SIZE, path: str | None = None) -> Page:
    """fetch(limit, offset, as_of) → список «сначала новые»; запрашивается на одну запись больше,
    чтобы узнать, есть ли продолжение.

    as_of — момент открытия списка: следующие порции берутся только из записей, существовавших
    тогда. Иначе новые записи (журнал растёт, пока его листают) сдвигали бы смещение и строки
    повторялись. path — адрес порций, если список выводится и в ответах на POST-запросы.
    """
    page = max(page, 0)
    try:
        as_of = datetime.fromisoformat(request.query_params["as_of"])
    except (KeyError, ValueError):
        as_of = datetime.now(UTC)
    rows = list(fetch(size + 1, page * size, as_of))
    more_url = None
    if len(rows) > size:
        params = {} if path else {k: v for k, v in request.query_params.items() if k not in ("page", "rows", "as_of")}
        params |= {"page": page + 1, "rows": 1, "as_of": as_of.isoformat()}
        more_url = f"{path or request.url.path}?{urlencode(params)}"
    return Page(rows[:size], more_url, request.query_params.get("rows") == "1")


def safe_next(url: str | None) -> str:
    return url if url and url.startswith("/") and not url.startswith("//") else "/"


def Perm(p: Permission):  # noqa: N802 — читается как тип в сигнатуре
    return Annotated[User, Depends(require(p))]


# ---------------------------------------------------------------- вход и выход


@router.get("/login")
def login_page(request: Request, next: str = "/"):
    return render(request, "login.html", next=safe_next(next))


@router.post("/login")
def login_submit(
    request: Request,
    ctx: Ctx,
    db: Db,
    ip: ClientIp,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    next: Annotated[str, Form()] = "/",
):
    try:
        _, token = authenticate(ctx, db, username.strip(), password, ip)
    except ServiceError as e:
        return render(request, "login.html", status.HTTP_401_UNAUTHORIZED, error=e.message, username=username, next=safe_next(next))
    resp = RedirectResponse(safe_next(next), status.HTTP_303_SEE_OTHER)
    resp.set_cookie(
        TOKEN_COOKIE,
        token,
        max_age=ctx.settings.access_token_minutes * 60,
        httponly=True,
        samesite="strict",
        secure=ctx.settings.secure_cookies,
    )
    return resp


@router.post("/logout")
def logout(user: CurrentUser, db: Db, ip: ClientIp):
    audit.record(db, Event.LOGOUT, user=user, ip=ip)
    db.commit()
    resp = Response(status_code=status.HTTP_204_NO_CONTENT, headers={"HX-Redirect": "/login"})
    resp.delete_cookie(TOKEN_COOKIE)
    return resp


# ---------------------------------------------------------------- обзор


@router.get("/")
def dashboard(request: Request, user: CurrentUser, ctx: Ctx, db: Db):
    perms = set(user.role.permissions)
    data: dict = {}
    if Permission.VIEW_HISTORY in perms:
        data["objects"] = queries.list_objects(db, limit=5)
        data["incidents"] = queries.list_incidents(db, limit=5)
        data["activity"] = queries.activity(db, ZoneInfo(ctx.settings.display_timezone), weeks=53)
    if Permission.VIEW_ALERTS in perms:
        data["alerts"] = queries.list_alerts(db, unacknowledged=True, limit=5)
    if Permission.ADMIN_SYSTEM in perms:
        data["status"] = admin_service.system_status(ctx, db)
    if Permission.VIEW_AUDIT in perms:
        data["audit"] = queries.list_audit(db, limit=8)
    return render(request, "dashboard.html", **data)


# ---------------------------------------------------------------- маркировка


@router.get("/mark")
def mark_page(request: Request, _: Perm(Permission.MARK)):
    return render(request, "mark.html", methods=METHOD_TITLES)


@router.post("/mark/analyze")
async def mark_analyze(request: Request, _: Perm(Permission.MARK), ctx: Ctx, db: Db, file: Annotated[UploadFile, File()]):
    """Предварительный анализ файла: формат, носители, наличие маркера."""
    data = await read_upload(file)
    classifier = ContentClassifier(policies.current(db))
    try:
        fmt = detect_format(file.filename, "")
        decoded = decode_bytes(data)
        doc = parse(decoded.text, fmt, classifier)
    except FormatError as e:
        return render(request, "partials/inline_error.html", 422, message=str(e))
    cap = capacity(doc)
    try:
        recommended = choose_method(doc, decoded.encoding)
    except CapacityError:
        recommended = None
    existing = ctx.engine.detect(data, fmt, policies.all_versions(db))
    content_types: dict[tuple[str, str], int] = {}
    for rule, n in classifier.report():
        content_types[(rule.title, rule.action.value)] = content_types.get((rule.title, rule.action.value), 0) + n
    known = ctx.registry.find_by_codes(db, [d.code for d in existing])
    return render(
        request,
        "partials/mark_analysis.html",
        filename=file.filename,
        size=len(data),
        fmt=fmt.value,
        encoding=decoded.encoding,
        single_byte=decoded.encoding == "cp1251",
        capacity=cap,
        min_carriers=codec.FRAME_BITS,
        recommended=recommended,
        existing=list(known.values()),
        content_types=content_types,
        policy_version=classifier.policy.version,
    )


@router.post("/mark")
async def mark_submit(
    request: Request,
    user: Perm(Permission.MARK),
    ctx: Ctx,
    db: Db,
    ip: ClientIp,
    file: Annotated[UploadFile, File()],
    recipient: Annotated[str, Form(max_length=256)] = "",
    method: Annotated[str, Form()] = "",
    recipient_details: Annotated[str, Form(max_length=4000)] = "",
    source_db: Annotated[str, Form(max_length=256)] = "",
    export_session: Annotated[str, Form(max_length=64)] = "",
    force: Annotated[bool, Form()] = False,
):
    if not recipient.strip():
        return render(request, "partials/inline_error.html", 422, message="Укажите получателя объекта")
    data = await read_upload(file)
    req = MarkRequest(
        filename=file.filename or "object",
        data=data,
        recipient=recipient,
        method=Method(method) if method else None,
        recipient_details=recipient_details,
        source_db=source_db,
        export_session=export_session or None,
        force=force,
    )
    try:
        obj = mark_object(ctx, db, user, req, ip)
    except AlreadyMarkedError as e:
        return render(request, "partials/mark_conflict.html", 409, known=list(e.known.values()), detections=e.detections)
    except (FormatError, CapacityError) as e:
        return render(request, "partials/inline_error.html", 422, message=str(e))
    return render(request, "partials/mark_result.html", obj=obj)


# ---------------------------------------------------------------- верификация


@router.get("/verify")
def verify_page(request: Request, _: Perm(Permission.VERIFY)):
    return render(request, "verify.html")


@router.post("/verify")
async def verify_submit(
    request: Request,
    user: Perm(Permission.VERIFY),
    ctx: Ctx,
    db: Db,
    ip: ClientIp,
    file: Annotated[UploadFile | None, File()] = None,
    text: Annotated[str, Form()] = "",
    source_url: Annotated[str, Form(max_length=1024)] = "",
):
    if file is not None and file.filename:
        data, filename = await read_upload(file), file.filename
    elif text.strip():
        data, filename = text.encode(), "fragment.txt"
    else:
        return render(request, "partials/inline_error.html", 422, message="Загрузите файл или вставьте фрагмент текста")
    incident = verify_fragment(ctx, db, user, filename, data, source_url, ip)
    return render(request, "partials/verify_result.html", inc=incident)


# ---------------------------------------------------------------- история и карточки


@router.get("/history")
def history(
    request: Request,
    _: Perm(Permission.VIEW_HISTORY),
    ctx: Ctx,
    db: Db,
    tab: str = "objects",
    date_from: str = "",
    date_to: str = "",
    q: str = "",
    page: int = 0,
):
    start, end = day_bounds(ctx, date_from, date_to)
    status_ = request.query_params.get("status") or None
    if tab == "incidents":
        p = paginate(request, lambda limit, offset, as_of: queries.list_incidents(db, start, end, status_, limit, offset, as_of), page)
    else:
        tab = "objects"
        p = paginate(request, lambda limit, offset, as_of: queries.list_objects(db, start, end, q or None, limit, offset, as_of), page)
    context = dict(tab=tab, page=p, date_from=date_from, date_to=date_to, q=q, status=status_ or "")
    if p.only_rows:
        return render(request, f"partials/history_{tab}_rows.html", **context)
    if is_htmx(request) and request.headers.get("hx-target") == "history-table":
        return render(request, f"partials/history_{tab}.html", **context)
    return render(request, "history.html", **context)


@router.get("/objects/{object_id}")
def object_page(request: Request, _: Perm(Permission.VIEW_HISTORY), db: Db, object_id: uuid.UUID, page: int = 0):
    obj = db.get(DataObject, object_id)
    if obj is None:
        raise NotFound("Объект не найден")
    events = paginate(
        request, lambda limit, offset, as_of: queries.list_audit(db, object_id=object_id, date_to=as_of, limit=limit, offset=offset), page
    )
    if events.only_rows:
        return render(request, "partials/object_events_rows.html", events=events)
    return render(request, "object.html", obj=obj, events=events)


@router.get("/incidents/{incident_id}")
def incident_page(request: Request, _: Perm(Permission.VIEW_HISTORY), db: Db, incident_id: uuid.UUID):
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise NotFound("Инцидент не найден")
    return render(request, "incident.html", inc=inc)


# ---------------------------------------------------------------- журнал и оповещения


@router.get("/audit")
def audit_page(
    request: Request,
    _: Perm(Permission.VIEW_AUDIT),
    ctx: Ctx,
    db: Db,
    event: str = "",
    username: str = "",
    severity: str = "",
    date_from: str = "",
    date_to: str = "",
    page: int = 0,
):
    start, end = day_bounds(ctx, date_from, date_to)

    def fetch(limit: int, offset: int, as_of: datetime) -> list:
        until = min(end, as_of) if end else as_of
        return queries.list_audit(db, event or None, None, username.strip() or None, severity or None, start, until, limit, offset)

    p = paginate(request, fetch, page)
    context = dict(
        rows=p.rows,
        more_url=p.more_url,
        filters=dict(event=event, username=username, severity=severity, date_from=date_from, date_to=date_to),
    )
    if p.only_rows or (is_htmx(request) and request.headers.get("hx-target") == "audit-rows"):
        return render(request, "partials/audit_rows.html", **context)
    return render(request, "audit.html", **context)


@router.get("/alerts")
def alerts_page(request: Request, _: Perm(Permission.VIEW_ALERTS), db: Db, all: bool = False, page: int = 0):
    alerts = paginate(request, lambda limit, offset, as_of: queries.list_alerts(db, not all, limit, offset, as_of), page)
    if alerts.only_rows:
        return render(request, "partials/alerts_rows.html", alerts=alerts)
    return render(request, "alerts.html", alerts=alerts, show_all=all)


@router.post("/alerts/{alert_id}/ack")
def alert_ack(request: Request, _: Perm(Permission.VIEW_ALERTS), db: Db, alert_id: int):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFound("Оповещение не найдено")
    alert.acknowledged = True
    db.commit()
    return render(request, "partials/alert_row.html", a=alert)


# ---------------------------------------------------------------- администрирование: пользователи


def _users_context(db) -> dict:
    users = db.scalars(select(User).order_by(User.username)).unique().all()
    return {
        "active": [u for u in users if u.deleted_at is None and u.is_active],
        "inactive": [u for u in users if u.deleted_at is None and not u.is_active],
        "deleted": sorted((u for u in users if u.deleted_at is not None), key=lambda u: u.deleted_at, reverse=True),
        "roles": db.scalars(select(Role).order_by(Role.id)).all(),
        "history": admin_service.user_history(db),
    }


def _users_table(request: Request, db, **extra) -> HTMLResponse:
    return render(request, "partials/users_table.html", **_users_context(db), **extra)


@router.get("/admin/users")
def users_page(request: Request, _: Perm(Permission.ADMIN_USERS), ctx: Ctx, db: Db):
    return render(request, "admin_users.html", **_users_context(db), max_failed=ctx.settings.max_failed_logins)


@router.post("/admin/users")
def users_create(
    request: Request,
    admin: Perm(Permission.ADMIN_USERS),
    db: Db,
    ip: ClientIp,
    username: Annotated[str, Form()],
    password: Annotated[str, Form()],
    role: Annotated[str, Form()],
    full_name: Annotated[str, Form()] = "",
):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,64}", username.strip()):
        return _users_table(request, db, error="Имя пользователя: 3–64 символа, латиница, цифры, _ . -")
    try:
        admin_service.create_user(db, admin, ip, username.strip(), full_name.strip(), password, role)
    except ServiceError as e:
        return _users_table(request, db, error=e.message)
    return _users_table(request, db, message=f"Учётная запись {username} создана")


@router.post("/admin/users/{user_id}")
def users_update(
    request: Request,
    admin: Perm(Permission.ADMIN_USERS),
    db: Db,
    ip: ClientIp,
    user_id: uuid.UUID,
    action: Annotated[str, Form()],
    role: Annotated[str, Form()] = "",
    password: Annotated[str, Form()] = "",
):
    if action in ("delete", "purge"):
        try:
            if action == "delete":
                username = admin_service.delete_user(db, admin, ip, user_id)
                message = f"Учётная запись {username} перенесена в раздел «Удалённые»"
            else:
                username = admin_service.purge_user(db, admin, ip, user_id)
                message = f"Учётная запись {username} удалена окончательно"
        except ServiceError as e:
            return _users_table(request, db, error=e.message)
        return _users_table(request, db, message=message)
    kwargs = {
        "activate": {"is_active": True},
        "deactivate": {"is_active": False},
        "role": {"role": role},
        "password": {"password": password},
    }.get(action)
    if kwargs is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Неизвестное действие")
    try:
        user = admin_service.update_user(db, admin, ip, user_id, **kwargs)
    except ServiceError as e:
        return _users_table(request, db, error=e.message)
    messages = {
        "activate": f"Учётная запись {user.username} активирована",
        "deactivate": f"Учётная запись {user.username} деактивирована",
        "role": f"Роль {user.username} изменена",
        "password": f"Пароль {user.username} изменён",
    }
    return _users_table(request, db, message=messages[action])


@router.get("/admin/users/{user_id}")
def user_card(request: Request, _: Perm(Permission.ADMIN_USERS), db: Db, user_id: uuid.UUID, page: int = 0):
    """Карточка пользователя: базы данных, получатели, адреса входа и журнал действий."""
    person = db.get(User, user_id)
    if person is None:
        raise NotFound("Пользователь не найден")
    events = paginate(
        request,
        lambda limit, offset, as_of: queries.list_audit(db, user_id=user_id, date_to=as_of, limit=limit, offset=offset),
        page,
    )
    if events.only_rows:
        return render(request, "partials/audit_rows.html", rows=events.rows, more_url=events.more_url)
    p = user_profile.profile(db, person)
    lists = {name: _profile_page(request, db, person, name, 0, p) for name in USER_CARD_LISTS}
    return render(request, "admin_user.html", p=p, events=events, lists=lists)


# списки карточки пользователя, которые подгружаются порциями «Показать ещё»
USER_CARD_LISTS = ("databases", "recipients", "addresses", "account_events")
USER_CARD_PAGE = 10


def _profile_page(request: Request, db, person: User, name: str, page: int, ready=None) -> Page:
    def fetch(limit, offset, as_of):
        prof = ready if ready is not None and page == 0 else user_profile.profile(db, person, until=as_of)
        return getattr(prof, name)[offset:offset + limit]
    return paginate(request, fetch, page, USER_CARD_PAGE, path=f"/admin/users/{person.id}/list/{name}")


@router.get("/admin/users/{user_id}/list/{name}")
def user_card_list(request: Request, _: Perm(Permission.ADMIN_USERS), db: Db, user_id: uuid.UUID, name: str, page: int = 0):
    """Следующая порция одного из списков карточки пользователя."""
    person = db.get(User, user_id)
    if person is None or name not in USER_CARD_LISTS:
        raise NotFound("Список не найден")
    part = _profile_page(request, db, person, name, page)
    return render(request, "partials/user_card_rows.html", name=name, rows=part.rows, more_url=part.more_url)


# ---------------------------------------------------------------- администрирование: белый список


def _whitelist_table(request: Request, db, **extra) -> HTMLResponse:
    entries = db.scalars(select(IpWhitelistEntry).order_by(IpWhitelistEntry.id)).all()
    return render(request, "partials/whitelist_table.html", entries=entries, **extra)


@router.get("/admin/whitelist")
def whitelist_page(request: Request, _: Perm(Permission.ADMIN_WHITELIST), db: Db, ip: ClientIp):
    entries = db.scalars(select(IpWhitelistEntry).order_by(IpWhitelistEntry.id)).all()
    return render(request, "admin_whitelist.html", entries=entries, client_ip=ip)


@router.post("/admin/whitelist")
def whitelist_add(
    request: Request,
    admin: Perm(Permission.ADMIN_WHITELIST),
    db: Db,
    ip: ClientIp,
    cidr: Annotated[str, Form()],
    description: Annotated[str, Form()] = "",
):
    try:
        entry = admin_service.add_whitelist(db, admin, ip, cidr, description)
    except ServiceError as e:
        return _whitelist_table(request, db, error=e.message)
    return _whitelist_table(request, db, message=f"Диапазон {entry.cidr} добавлен")


@router.post("/admin/whitelist/{entry_id}/delete")
def whitelist_delete(request: Request, admin: Perm(Permission.ADMIN_WHITELIST), db: Db, ip: ClientIp, entry_id: int):
    try:
        admin_service.delete_whitelist(db, admin, ip, entry_id)
    except ServiceError as e:
        return _whitelist_table(request, db, error=e.message)
    return _whitelist_table(request, db, message="Диапазон удалён")


# ---------------------------------------------------------------- администрирование: состояние системы


@router.get("/admin/system")
def system_page(request: Request, _: Perm(Permission.ADMIN_SYSTEM), ctx: Ctx, db: Db):
    return render(request, "admin_system.html", status=admin_service.system_status(ctx, db))


@router.post("/admin/system/integrity")
def system_integrity(request: Request, admin: Perm(Permission.ADMIN_REGISTRY), ctx: Ctx, db: Db, ip: ClientIp):
    result = admin_service.run_integrity_check(ctx, db, admin, ip, trigger="manual")
    return render(request, "partials/integrity_result.html", result=result, checked_at=datetime.now().astimezone())


# ---------------------------------------------------------------- справка


@router.get("/help")
def help_page(request: Request, user: CurrentUser):
    return render(request, "help.html", min_carriers=codec.FRAME_BITS)
