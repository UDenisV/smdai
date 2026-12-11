"""Точка входа веб-приложения СМДАИ.

Запуск для разработки:
    uvicorn smdai.app:create_app --factory --reload
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from smdai import __version__
from smdai.api import routes_admin, routes_auth, routes_incidents, routes_objects, routes_sources
from smdai.bootstrap import bootstrap
from smdai.config import Settings, get_settings
from smdai.services.context import AppContext
from smdai.services.errors import ServiceError
from smdai.services.maintenance import Scheduler
from smdai.web import routes as web_routes
from smdai.web import routes_db as web_routes_db
from smdai.web import routes_maintenance as web_routes_maintenance
from smdai.web import routes_policies as web_routes_policies
from smdai.web import routes_registry as web_routes_registry
from smdai.web.templating import STATIC_DIR, base_context, make_templates


def _is_api(request: Request) -> bool:
    return request.url.path.startswith(("/api/", "/docs", "/openapi"))


def _web_error(request: Request, status_code: int, message: str) -> Response:
    """Ошибка для браузера: всплывающее уведомление (HTMX) или страница."""
    if status_code == 401:
        target = "/login?next=" + quote(request.url.path)
        if request.headers.get("hx-request"):
            return Response(status_code=401, headers={"HX-Redirect": target})
        return RedirectResponse(target, status_code=303)
    templates = request.app.state.templates
    context = base_context(request) | {"status_code": status_code, "message": message}
    if request.headers.get("hx-request"):
        resp = templates.TemplateResponse(request, "partials/toast.html", context, status_code=status_code)
        resp.headers["HX-Retarget"] = "#toast"
        resp.headers["HX-Reswap"] = "innerHTML"
        return resp
    return templates.TemplateResponse(request, "error.html", context, status_code=status_code)


def create_app(settings: Settings | None = None) -> FastAPI:
    ctx = AppContext.from_settings(settings or get_settings())

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        bootstrap(ctx)
        scheduler = Scheduler(ctx)
        if ctx.settings.scheduler_enabled:
            scheduler.start()
        yield
        scheduler.stop()
        ctx.executor.shutdown(wait=False, cancel_futures=True)
        ctx.db.engine.dispose()

    app = FastAPI(
        title="СМДАИ",
        description="Система превентивной маркировки данных и атрибуции источников утечек информации",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.ctx = ctx
    app.state.templates = make_templates(ctx.settings.display_timezone)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    for module in (
        routes_auth,
        routes_objects,
        routes_incidents,
        routes_admin,
        routes_sources,
        web_routes,
        web_routes_db,
        web_routes_policies,
        web_routes_maintenance,
        web_routes_registry,
    ):
        app.include_router(module.router)
    app.include_router(web_routes_policies.api)
    app.include_router(web_routes_maintenance.api)

    @app.get("/api/health", tags=["Служебное"])
    def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.exception_handler(ServiceError)
    async def service_error(request: Request, exc: ServiceError):
        if _is_api(request):
            headers = {"WWW-Authenticate": "Bearer"} if exc.status_code == 401 else None
            return JSONResponse({"detail": exc.message}, status_code=exc.status_code, headers=headers)
        return _web_error(request, exc.status_code, exc.message)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        if _is_api(request):
            return await http_exception_handler(request, exc)
        message = {404: "Страница не найдена"}.get(exc.status_code, str(exc.detail))
        return _web_error(request, exc.status_code, message)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        if _is_api(request):
            return await request_validation_exception_handler(request, exc)
        return _web_error(request, 422, "Проверьте правильность заполнения полей формы")

    return app
