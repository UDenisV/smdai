"""Обновление схемы реестра между версиями системы.

Новые таблицы создаёт Base.metadata.create_all; изменения существующих таблиц
выполняются здесь: каждый шаг проверяет фактическую схему и потому безопасен
при повторном запуске.
"""

from __future__ import annotations

import logging

from sqlalchemy import Engine, inspect, text

log = logging.getLogger("smdai")


def upgrade_schema(engine: Engine) -> list[str]:
    applied: list[str] = []
    insp = inspect(engine)

    # 0.2: периодичность регламентных заданий хранится в минутах, а не в часах
    if insp.has_table("scheduled_tasks"):
        columns = {c["name"] for c in insp.get_columns("scheduled_tasks")}
        if "interval_hours" in columns and "interval_minutes" not in columns:
            with engine.begin() as conn:
                conn.execute(text("ALTER TABLE scheduled_tasks ADD COLUMN interval_minutes INTEGER"))
                conn.execute(text("UPDATE scheduled_tasks SET interval_minutes = interval_hours * 60"))
                conn.execute(text("ALTER TABLE scheduled_tasks DROP COLUMN interval_hours"))
            applied.append("scheduled_tasks.interval_hours → interval_minutes")

    # 0.3: отметка удаления учётной записи (раздел «Удалённые»)
    if insp.has_table("users") and "deleted_at" not in {c["name"] for c in insp.get_columns("users")}:
        column_type = "TIMESTAMP WITH TIME ZONE" if engine.dialect.name == "postgresql" else "DATETIME"
        with engine.begin() as conn:
            conn.execute(text(f"ALTER TABLE users ADD COLUMN deleted_at {column_type}"))
        applied.append("users.deleted_at")

    for step in applied:
        log.warning("Обновление схемы реестра: %s", step)
    return applied


def upgrade_row(table: str, row: dict) -> dict:
    """Приведение записи из резервной копии прежней версии к текущей схеме."""
    if table == "scheduled_tasks" and "interval_hours" in row and "interval_minutes" not in row:
        row["interval_minutes"] = row.pop("interval_hours") * 60
    return row
