"""Просмотр таблиц реестра администратором (только чтение)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import String, Table, Text, cast, func, or_, select
from sqlalchemy.orm import Session

from smdai.db.models import Base
from smdai.services.errors import NotFound

TITLES = {
    "signatures": ("Реестр сигнатур", "Выданные коды маркеров: получатель, источник, сессия выгрузки"),
    "data_objects": ("Маркированные объекты", "Файлы, выданные получателям, и их контрольные суммы"),
    "incidents": ("Инциденты", "Проведённые верификации подозрительных фрагментов"),
    "audit_log": ("Журнал AuditLog", "События системы, связанные хэш-цепочкой"),
    "export_jobs": ("Выгрузки из СУБД", "Задания маркированной выгрузки и контрольные точки"),
    "alerts": ("Оповещения", "Оповещения администратору и офицеру ИБ"),
    "users": ("Учётные записи", "Пользователи системы"),
    "roles": ("Роли", "Роли RBAC и их права"),
    "data_sources": ("Источники данных", "Подключения к защищаемым СУБД"),
    "marking_policies": ("Политики маркировки", "Неизменяемые версии правил маркировки"),
    "ip_whitelist": ("Белый список IP", "Диапазоны корпоративной сети"),
    "scheduled_tasks": ("Регламентные задания", "Расписание и результаты заданий планировщика"),
    "system_settings": ("Системные настройки", "Параметры хранения и якорь цепочки журнала"),
}
# секреты не показываются даже администратору
HIDDEN = {("users", "password_hash"), ("data_sources", "password_enc")}
# порядок «сначала новые»
_ORDER = ("ts", "created_at", "updated_at")


@dataclass
class TableInfo:
    name: str
    title: str
    description: str
    rows: int


def _table(name: str) -> Table:
    table = Base.metadata.tables.get(name)
    if table is None or name not in TITLES:
        raise NotFound("Таблица не найдена")
    return table


def tables(db: Session) -> list[TableInfo]:
    return [
        TableInfo(name, *TITLES[name], db.scalar(select(func.count()).select_from(Base.metadata.tables[name])))
        for name in TITLES
        if name in Base.metadata.tables
    ]


def info(db: Session, name: str) -> TableInfo:
    table = _table(name)
    return TableInfo(name, *TITLES[name], db.scalar(select(func.count()).select_from(table)))


def columns(name: str) -> list[str]:
    return [c.name for c in _table(name).columns]


def is_hidden(table: str, column: str) -> bool:
    return (table, column) in HIDDEN


def fetch(db: Session, name: str, search: str, limit: int, offset: int, until: datetime | None = None) -> list[dict]:
    table = _table(name)
    order = next((table.c[c] for c in _ORDER if c in table.c), None)
    q = select(table).order_by(*(o.desc() for o in ([order] if order is not None else list(table.primary_key.columns))))
    if until is not None and order is not None:
        q = q.where(order <= until)  # записи, появившиеся после открытия списка, не сдвигают порции
    if search.strip():
        like = f"%{search.strip()}%"
        searchable = [c for c in table.columns if not is_hidden(name, c.name)]
        q = q.where(or_(*(cast(c, Text).ilike(like) if not isinstance(c.type, (String, Text)) else c.ilike(like) for c in searchable)))
    return [dict(r) for r in db.execute(q.limit(limit).offset(offset)).mappings()]
