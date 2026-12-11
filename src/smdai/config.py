"""Конфигурация СМДАИ (переменные окружения с префиксом SMDAI_ или файл .env)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SMDAI_", env_file=".env", extra="ignore")

    # Реестр сигнатур. В продакшене — PostgreSQL:
    # postgresql+psycopg://smdai:***@db:5432/smdai
    database_url: str = "sqlite:///./smdai.db"

    # Секрет HMAC-контрольной суммы маркеров. Смена ключа делает все ранее
    # выданные маркеры неатрибутируемыми — хранить и резервировать отдельно!
    mark_secret: str = Field(min_length=32)
    # Секрет подписи JWT-токенов доступа (OAuth 2.0 Bearer).
    jwt_secret: str = Field(min_length=32)
    access_token_minutes: int = 60

    storage_dir: Path = Path("./storage")

    # Часовой пояс для отображения времени в веб-интерфейсе (в БД — UTC).
    display_timezone: str = "Europe/Moscow"
    # Cookie с токеном только по HTTPS (включить за TLS-прокси).
    secure_cookies: bool = False

    # Учётная запись администратора, создаваемая при первом запуске.
    bootstrap_admin_username: str = "admin"
    bootstrap_admin_password: str | None = None

    # Выгрузка из СУБД: строк в порции (= частота контрольных точек) и число параллельных выгрузок.
    export_batch_rows: int = 10_000
    export_workers: int = 2
    export_inline: bool = False  # выполнять выгрузку синхронно (для тестов)

    # Блокировка подбора пароля.
    max_failed_logins: int = 5

    # Резервные копии реестра и архив журнала; периодичность и срок
    # хранения задаёт администратор на странице «Обслуживание».
    backup_dir: Path = Path("./backups")
    # Встроенный планировщик регламентных заданий.
    scheduler_enabled: bool = True
    scheduler_poll_seconds: int = 30


@lru_cache
def get_settings() -> Settings:
    return Settings()
