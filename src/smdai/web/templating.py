"""Шаблонизатор Jinja2: фильтры, справочники названий, навигация по ролям."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import Request
from fastapi.templating import Jinja2Templates

from smdai import __version__
from smdai.api.deps import TOKEN_COOKIE, csrf_token
from smdai.core.methods import METHOD_TITLES
from smdai.services.maintenance import TASKS, describe_interval, split_interval
from smdai.services.security import Permission
from smdai.web import pixels

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"

EVENT_TITLES = {
    "login": "Вход в систему",
    "login_failed": "Неудачный вход",
    "logout": "Выход из системы",
    "access_denied": "Отказ в доступе",
    "mark": "Маркировка объекта",
    "mark_rejected": "Маркировка отклонена",
    "download": "Выдача объекта",
    "external_access": "Обращение с внешнего IP",
    "verify": "Верификация фрагмента",
    "leak_confirmed": "Подтверждена утечка",
    "report": "Формирование отчёта",
    "user_changed": "Изменение учётной записи",
    "whitelist_changed": "Изменение белого списка",
    "registry_check": "Проверка целостности",
    "source_changed": "Изменение источника данных",
    "source_check": "Проверка подключения к СУБД",
    "export_started": "Запуск выгрузки из СУБД",
    "export_interrupted": "Выгрузка прервана",
    "export_resumed": "Выгрузка возобновлена",
    "export_failed": "Ошибка выгрузки",
    "policy_changed": "Изменение политики маркировки",
    "backup_created": "Резервное копирование",
    "backup_downloaded": "Выдача резервной копии",
    "restore": "Восстановление из копии",
    "maintenance": "Регламентное задание",
    "settings_changed": "Изменение настроек",
    "audit_archived": "Архивирование журнала",
    "registry_viewed": "Просмотр реестра",
}

JOB_STATUS = {
    "pending": ("ожидает", ""),
    "running": ("выполняется", "primary"),
    "interrupted": ("прервана", "warning"),
    "failed": ("ошибка", "danger"),
    "completed": ("завершена", "success"),
    "expired": ("срок истёк", ""),
}

TRIGGER_TITLES = {
    "schedule": "по расписанию",
    "manual": "вручную",
    "startup": "при запуске",
    "restore": "после восстановления",
    "cli": "из командной строки",
}

ALERT_TITLES = {
    "external_access": "Выход за периметр",
    "access_denied": "Несанкционированный доступ",
    "leak_confirmed": "Утечка подтверждена",
    "registry_integrity": "Целостность реестра",
    "account_locked": "Блокировка учётной записи",
    "source_unavailable": "СУБД недоступна",
    "maintenance_failed": "Сбой регламентного задания",
}

FORMAT_TITLES = {"csv": "CSV", "json": "JSON", "sql": "SQL"}

PERMISSION_TITLES = {
    "mark": "Маркировка объектов",
    "verify": "Верификация и атрибуция",
    "download": "Выдача маркированных объектов",
    "view_history": "Просмотр истории операций",
    "view_audit": "Просмотр журнала AuditLog",
    "reports": "Формирование отчётов",
    "view_alerts": "Просмотр оповещений",
    "admin_users": "Управление учётными записями",
    "admin_whitelist": "Управление белым списком IP",
    "admin_registry": "Контроль целостности реестра",
    "admin_system": "Мониторинг состояния системы",
    "admin_sources": "Подключения к защищаемым СУБД",
    "admin_policies": "Управление политиками маркировки",
    "admin_backup": "Резервное копирование и обслуживание",
}

# (путь, заголовок, требуемое право, раздел меню)
NAV = [
    ("/", "Обзор", None, "main"),
    ("/mark", "Маркировка файла", Permission.MARK, "main"),
    ("/export", "Выгрузка из СУБД", Permission.MARK, "main"),
    ("/verify", "Верификация", Permission.VERIFY, "main"),
    ("/history", "История операций", Permission.VIEW_HISTORY, "main"),
    ("/audit", "Журнал AuditLog", Permission.VIEW_AUDIT, "main"),
    ("/alerts", "Оповещения", Permission.VIEW_ALERTS, "main"),
    ("/admin/users", "Учётные записи", Permission.ADMIN_USERS, "admin"),
    ("/admin/sources", "Источники данных", Permission.ADMIN_SOURCES, "admin"),
    ("/admin/policies", "Политики маркировки", Permission.ADMIN_POLICIES, "admin"),
    ("/admin/whitelist", "Белый список IP", Permission.ADMIN_WHITELIST, "admin"),
    ("/admin/system", "Состояние системы", Permission.ADMIN_SYSTEM, "admin"),
    ("/admin/maintenance", "Обслуживание", Permission.ADMIN_BACKUP, "admin"),
    ("/admin/registry", "Просмотр реестра", Permission.ADMIN_REGISTRY, "admin"),
    ("/help", "Справка", None, "help"),
]


def make_templates(display_timezone: str) -> Jinja2Templates:
    tz = ZoneInfo(display_timezone)
    templates = Jinja2Templates(directory=TEMPLATES_DIR)
    env = templates.env

    def dt(value: datetime | str | None, fmt: str = "%d.%m.%Y %H:%M:%S") -> str:
        if value is None:
            return "—"
        if isinstance(value, str):
            value = datetime.fromisoformat(value)
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(tz).strftime(fmt)

    def filesize(n: int | None) -> str:
        if n is None:
            return "—"
        for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
            if n < 1024 or unit == "ТБ":
                return f"{n:.0f} {unit}" if unit == "Б" else f"{n:.1f} {unit}"
            n /= 1024
        return str(n)

    env.filters.update(
        dt=dt,
        filesize=filesize,
        event_title=lambda e: EVENT_TITLES.get(e, e),
        alert_title=lambda k: ALERT_TITLES.get(k, k),
        method_title=lambda m: METHOD_TITLES.get(m, m) if m else "—",
        format_title=lambda f: FORMAT_TITLES.get(f, f or "—"),
        permission_title=lambda p: PERMISSION_TITLES.get(p, p),
        job_status=lambda s: JOB_STATUS.get(s, (s, ""))[0],
        job_badge=lambda s: JOB_STATUS.get(s, (s, ""))[1],
        trigger_title=lambda t: TRIGGER_TITLES.get(t, t or "—"),
        task_title=lambda t: TASKS[t].title if t in TASKS else t,
        thousands=lambda n: f"{n:,}".replace(",", " ") if isinstance(n, int) else "—",
        code_hex=lambda c: f"{c:016x}" if isinstance(c, int) else c,
    )
    env.tests["datetime"] = lambda v: isinstance(v, datetime)
    env.tests["uuid"] = lambda v: isinstance(v, uuid.UUID)
    env.globals.update(
        EVENT_TITLES=EVENT_TITLES,
        METHOD_TITLES=METHOD_TITLES,
        Permission=Permission,
        split_interval=split_interval,
        describe_interval=describe_interval,
        icon=pixels.icon,
        identicon=pixels.identicon,
        px_mask=pixels.data_uri,
        px_css_vars=pixels.css_vars,
    )
    return templates


def base_context(request: Request) -> dict:
    """Пользователь, CSRF-токен и меню для всех страниц."""
    user = getattr(request.state, "user", None)
    ctx = request.app.state.ctx
    # Make browser caches pick up changed frontend assets after a deployment.
    static_version = f"{__version__}-{max((STATIC_DIR / name).stat().st_mtime_ns for name in ('app.js', 'app.css', 'login.js'))}"
    token = request.cookies.get(TOKEN_COOKIE)
    perms = set(user.role.permissions) if user else set()
    path = request.url.path
    nav = [
        {"href": href, "title": title, "section": section, "icon": pixels.NAV_ICONS.get(href, "dashboard"),
         "active": path == href or (href != "/" and path.startswith(href))}
        for href, title, perm, section in NAV
        if perm is None or perm.value in perms
    ]
    return {
        "static_version": static_version,
        "request": request,
        "user": user,
        "perms": perms,
        "csrf": csrf_token(token, ctx.settings.jwt_secret) if token else "",
        "nav": nav,
    }
