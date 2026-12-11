"""Контейнер зависимостей приложения."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from smdai.config import Settings
from smdai.core.engine import MarkingEngine
from smdai.core.signature import SignatureCodec
from smdai.db.session import Database
from smdai.services.crypto import SecretBox
from smdai.services.registry import Registry


@dataclass
class AppContext:
    settings: Settings
    db: Database
    engine: MarkingEngine
    registry: Registry
    secrets: SecretBox
    executor: ThreadPoolExecutor  # фоновые выгрузки из СУБД (параллельно несколько потоков)
    storage_dir: Path
    backup_dir: Path

    @classmethod
    def from_settings(cls, settings: Settings) -> AppContext:
        secret = settings.mark_secret.encode()
        codec = SignatureCodec(secret)
        storage = settings.storage_dir
        storage.mkdir(parents=True, exist_ok=True)
        return cls(
            settings=settings,
            db=Database(settings.database_url),
            engine=MarkingEngine(codec),
            registry=Registry(codec, secret),
            secrets=SecretBox(secret),
            executor=ThreadPoolExecutor(max_workers=settings.export_workers, thread_name_prefix="smdai-export"),
            storage_dir=storage,
            backup_dir=settings.backup_dir,
        )
