"""Веб-интерфейс: просмотр таблиц реестра администратором (только чтение)."""

from __future__ import annotations

from fastapi import APIRouter, Request

from smdai.api.deps import ClientIp, Db
from smdai.services import audit
from smdai.services import registry_browser as browser
from smdai.services.audit import Event
from smdai.services.security import Permission
from smdai.web.routes import Perm, is_htmx, paginate, render

router = APIRouter(include_in_schema=False)


@router.get("/admin/registry")
def registry_page(request: Request, _: Perm(Permission.ADMIN_REGISTRY), db: Db):
    return render(request, "admin_registry.html", tables=browser.tables(db))


@router.get("/admin/registry/{name}")
def registry_table(request: Request, admin: Perm(Permission.ADMIN_REGISTRY), db: Db, ip: ClientIp, name: str, q: str = "", page: int = 0):
    table = browser.info(db, name)
    rows = paginate(request, lambda limit, offset, as_of: browser.fetch(db, name, q, limit, offset, as_of), page)
    context = dict(table=table, columns=browser.columns(name), rows=rows, q=q, hidden=browser.is_hidden)
    if rows.only_rows:
        return render(request, "partials/registry_rows.html", **context)
    if is_htmx(request):
        return render(request, "partials/registry_table.html", **context)
    # просмотр реестра фиксируется в журнале (поиск и подгрузка порций — нет)
    audit.record(db, Event.REGISTRY_VIEWED, user=admin, ip=ip, table=name)
    db.commit()
    return render(request, "admin_registry_table.html", **context)
