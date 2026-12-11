"""Схема БД реестра сигнатур (PostgreSQL; для разработки и тестов — SQLite)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, ForeignKey, Integer, String, Text, Uuid
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True)
    title: Mapped[str] = mapped_column(String(128))
    permissions: Mapped[list[str]] = mapped_column(JSON, default=list)


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(256), default="")
    password_hash: Mapped[str] = mapped_column(String(256))
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Удалённая учётная запись: вход закрыт, запись показывается в разделе «Удалённые».
    # Строка сохраняется — реестр и журнал по-прежнему показывают, кто выдал объект.
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    role: Mapped[Role] = relationship(lazy="joined")


class DataObject(Base):
    """Маркированный информационный объект (результат одной сессии выгрузки)."""

    __tablename__ = "data_objects"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    filename: Mapped[str] = mapped_column(String(512))
    format: Mapped[str] = mapped_column(String(16))
    size_original: Mapped[int] = mapped_column(BigInteger)
    size_marked: Mapped[int] = mapped_column(BigInteger)
    sha256_original: Mapped[str] = mapped_column(String(64), index=True)
    sha256_marked: Mapped[str] = mapped_column(String(64), index=True)
    storage_path: Mapped[str] = mapped_column(String(1024))
    created_by_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    created_by: Mapped[User] = relationship(lazy="joined")
    signature: Mapped[Signature] = relationship(back_populates="data_object", lazy="joined", uselist=False)


class Signature(Base):
    """Запись реестра: связь встроенного кода с контекстом внедрения и получателем."""

    __tablename__ = "signatures"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    code: Mapped[int] = mapped_column(BigInteger, unique=True, index=True)
    method: Mapped[str] = mapped_column(String(32))
    data_object_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("data_objects.id"))
    source_db: Mapped[str] = mapped_column(String(256), default="")  # защищаемый сегмент (имя БД)
    export_session: Mapped[str] = mapped_column(String(64), index=True)  # идентификатор сессии выгрузки
    recipient: Mapped[str] = mapped_column(String(256))  # лицо или подразделение
    recipient_details: Mapped[str] = mapped_column(Text, default="")
    created_by_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # HMAC полей записи: подмена получателя в реестре обнаруживается при старте
    integrity: Mapped[str] = mapped_column(String(64))

    data_object: Mapped[DataObject] = relationship(back_populates="signature")
    created_by: Mapped[User] = relationship(lazy="joined")


class AuditLog(Base):
    """Журнал событий и передачи данных. Записи связаны хэш-цепочкой."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    event: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    username: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(64))
    object_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, index=True)
    signature_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class Incident(Base):
    """Проведённая верификация подозрительного фрагмента."""

    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    filename: Mapped[str] = mapped_column(String(512))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    source_url: Mapped[str] = mapped_column(String(1024), default="")  # где обнаружен фрагмент
    status: Mapped[str] = mapped_column(String(16))  # confirmed | not_found
    findings: Mapped[list] = mapped_column(JSON, default=list)
    created_by_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    created_by: Mapped[User] = relationship(lazy="joined")


class IpWhitelistEntry(Base):
    __tablename__ = "ip_whitelist"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cidr: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(256), default="")


class DataSource(Base):
    """Подключение к защищаемой СУБД (PostgreSQL)."""

    __tablename__ = "data_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)  # имя сегмента для атрибуции
    host: Mapped[str] = mapped_column(String(256))
    port: Mapped[int] = mapped_column(Integer, default=5432)
    dbname: Mapped[str] = mapped_column(String(128))
    username: Mapped[str] = mapped_column(String(128))
    password_enc: Mapped[str] = mapped_column(Text)  # AES-GCM, см. services/crypto.py
    sslmode: Mapped[str] = mapped_column(String(16), default="prefer")
    # Разрешённые для выгрузки таблицы: шаблоны "schema.table", "schema.*"; пусто — все.
    allowed_tables: Mapped[list[str]] = mapped_column(JSON, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_check_ok: Mapped[bool | None] = mapped_column(Boolean)
    last_check_message: Mapped[str] = mapped_column(Text, default="")


class ExportJob(Base):
    """Задание на маркированную выгрузку таблицы с контрольными точками."""

    __tablename__ = "export_jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    data_source_id: Mapped[int] = mapped_column(ForeignKey("data_sources.id"))
    schema_name: Mapped[str] = mapped_column(String(128))
    table_name: Mapped[str] = mapped_column(String(128))
    columns: Mapped[list[str]] = mapped_column(JSON, default=list)  # пусто — все столбцы
    key_columns: Mapped[list[str]] = mapped_column(JSON, default=list)  # ключ упорядочивания; пусто — ctid
    format: Mapped[str] = mapped_column(String(16))
    method: Mapped[str | None] = mapped_column(String(32))  # None — выбирается по первой порции
    recipient: Mapped[str] = mapped_column(String(256))
    recipient_details: Mapped[str] = mapped_column(Text, default="")
    export_session: Mapped[str] = mapped_column(String(64))
    signature_uuid: Mapped[uuid.UUID] = mapped_column(Uuid)
    signature_code: Mapped[int] = mapped_column(BigInteger)
    # pending | running | interrupted | failed | completed | expired (истёк срок хранения незавершённой выгрузки)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    total_rows: Mapped[int | None] = mapped_column(BigInteger)
    processed_rows: Mapped[int] = mapped_column(BigInteger, default=0)
    # контрольная точка: последний ключ, размер файла, смещение фазы маркера
    checkpoint: Mapped[dict] = mapped_column(JSON, default=dict)
    checkpoints_count: Mapped[int] = mapped_column(Integer, default=0)
    resumed_count: Mapped[int] = mapped_column(Integer, default=0)
    output_path: Mapped[str] = mapped_column(String(1024))
    error: Mapped[str] = mapped_column(Text, default="")
    data_object_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("data_objects.id"))
    created_by_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    data_source: Mapped[DataSource] = relationship(lazy="joined")
    created_by: Mapped[User] = relationship(lazy="joined")

    @property
    def table_ref(self) -> str:
        return f"{self.schema_name}.{self.table_name}"

    @property
    def progress(self) -> float:
        if self.status == "completed":
            return 100.0
        return min(99.9, 100 * self.processed_rows / self.total_rows) if self.total_rows else 0.0


class MarkingPolicyVersion(Base):
    """Версия политики маркировки. Версии неизменяемы: каждое изменение правил создаёт новую."""

    __tablename__ = "marking_policies"

    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rules: Mapped[list[dict]] = mapped_column(JSON, default=list)
    comment: Mapped[str] = mapped_column(String(512), default="")
    created_by_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    created_by: Mapped[User] = relationship(lazy="joined")


class SystemSetting(Base):
    """Параметры, изменяемые администратором в работающей системе (хранение, резервное копирование)."""

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScheduledTask(Base):
    """Регламентное задание встроенного планировщика и результат его последнего запуска."""

    __tablename__ = "scheduled_tasks"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    interval_minutes: Mapped[int] = mapped_column(Integer)  # до версии 0.2 — interval_hours (см. bootstrap)
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    running: Mapped[bool] = mapped_column(Boolean, default=False)  # захват задания одним исполнителем
    last_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ok: Mapped[bool | None] = mapped_column(Boolean)
    last_message: Mapped[str] = mapped_column(Text, default="")


class Alert(Base):
    """Оповещение администратору / офицеру ИБ."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    kind: Mapped[str] = mapped_column(String(64))  # external_access | access_denied | registry_integrity | ...
    severity: Mapped[str] = mapped_column(String(16), default="warning")
    message: Mapped[str] = mapped_column(Text)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
