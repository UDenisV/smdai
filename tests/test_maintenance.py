"""Резервное копирование, восстановление и регламентные задания."""

import gzip
import hashlib
import io
import json
import re
import shutil
import tarfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text, update

import samples
from conftest import INTERNAL, OFFICER_PW, login
from smdai.app import create_app
from smdai.config import Settings
from smdai.db.models import Alert, AuditLog, DataObject, DataSource, ExportJob, ScheduledTask, Signature, SystemSetting, User
from smdai.services import audit, maintenance
from smdai.services import backup as backup_service
from smdai.services.backup import BackupError
from smdai.services.context import AppContext
from smdai.services.errors import Conflict
from test_api import db_session, mark


def ctx_of(client) -> AppContext:
    return client.app.state.ctx


def leak(client, officer, recipient="Отдел продаж"):
    """Маркированная выдача и «утёкший» фрагмент из неё."""
    obj = mark(client, officer, samples.csv_text().encode(), recipient=recipient).json()
    marked = client.get(f"/api/objects/{obj['id']}/download", headers=officer).content
    return obj, "\n".join(marked.decode().splitlines()[100:140])


def verify(client, headers, text):
    r = client.post("/api/incidents/verify", data={"text": text}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def rewrite_archive(src: Path, dst: Path, change) -> None:
    """Пересборка архива с изменением отдельных частей: change(имя, данные) -> данные."""
    with tarfile.open(src, "r:gz") as tin, tarfile.open(dst, "w:gz") as tout:
        for member in tin:
            data = change(member.name, tin.extractfile(member).read())
            member.size = len(data)
            tout.addfile(member, io.BytesIO(data))


def as_admin(db) -> User:
    return db.scalar(select(User).where(User.username == "admin"))


# ---------------------------------------------------------------- копирование и восстановление


def test_backup_and_restore_in_place(client, admin, officer):
    _, fragment = leak(client, officer, "Петров П.П.")
    r = client.post("/api/admin/backups", headers=admin)
    assert r.status_code == 201, r.text
    backups = client.get("/api/admin/backups", headers=admin).json()
    assert len(backups) == 1 and backups[0]["valid"] and backups[0]["records"] > 0
    name = backups[0]["name"]

    # после копии: посторонняя учётная запись и ещё одна выдача — восстановление их откатит
    r = client.post(
        "/api/admin/users",
        json={"username": "intruder", "full_name": "", "password": "Intruder-pass-1", "role": "admin"},
        headers=admin,
    )
    assert r.status_code == 201
    mark(client, officer, samples.json_text().encode(), "late.json")

    ctx = ctx_of(client)
    if ctx.db.engine.dialect.name == "postgresql":
        # как в новой БД: счётчики идентификаторов начинаются с 1 — восстановление обязано их сдвинуть
        with db_session(client) as db:
            for table in ("audit_log", "alerts", "roles"):
                seq = db.scalar(text("SELECT pg_get_serial_sequence(:t, 'id')"), {"t": table})
                db.execute(text(f"ALTER SEQUENCE {seq} RESTART WITH 1"))
            db.commit()
    result, intact = maintenance.restore(ctx, ctx.backup_dir / name)
    assert intact and result.tables["signatures"] == 1
    with db_session(client) as db:
        assert db.scalar(select(User).where(User.username == "intruder")) is None
        assert db.scalar(select(func.count()).select_from(Signature)) == 1

    # восстановленный реестр атрибутирует утечку; новые записи не конфликтуют
    # с восстановленными идентификаторами (в PostgreSQL — сброс счётчиков)
    inc = verify(client, officer, fragment)
    assert inc["status"] == "confirmed" and inc["findings"][0]["recipient"] == "Петров П.П."
    report = client.post("/api/admin/registry/verify", headers=admin).json()
    assert report["registry_ok"] and report["audit_ok"]
    events = [e["event"] for e in client.get("/api/audit?limit=20", headers=admin).json()]
    assert "restore" in events


def test_restore_into_new_installation(client, admin, officer, tmp_path):
    """Критический сбой: сервер развёрнут заново, реестр восстановлен из копии."""
    obj, fragment = leak(client, officer, "Сидоров С.С.")
    ctx = ctx_of(client)
    with db_session(client) as db:
        maintenance.save_settings(db, as_admin(db), None, maintenance.MaintenanceSettings(backup_include_files=True))
    r = maintenance.run_task(ctx, "backup")
    assert r.ok, r.message
    archive = backup_service.list_backups(ctx)[0]
    assert archive.files == 1

    new = tmp_path / "new-server"
    settings = Settings(
        database_url=f"sqlite:///{new / 'registry.db'}",
        mark_secret=ctx.settings.mark_secret,  # ключ хранится отдельно и переносится на новый сервер
        jwt_secret="another-jwt-secret-0123456789abcdef",
        storage_dir=new / "storage",
        backup_dir=new / "backups",
        scheduler_enabled=False,
    )
    app = create_app(settings)
    result, intact = maintenance.restore(app.state.ctx, archive.path)
    assert intact and result.files == 1
    with TestClient(app, headers=INTERNAL) as c:
        officer2 = login(c, "officer", OFFICER_PW)
        inc = verify(c, officer2, fragment)
        assert inc["findings"][0]["recipient"] == "Сидоров С.С."
        # маркированный файл восстановлен в хранилище новой установки
        r = c.get(f"/api/objects/{obj['id']}/download", headers=officer2)
        assert r.status_code == 200 and len(r.content) == obj["size_marked"]
    app.state.ctx.db.engine.dispose()


def test_damaged_or_foreign_backup_rejected(client, admin, officer, tmp_path):
    leak(client, officer)
    ctx = ctx_of(client)
    assert maintenance.run_task(ctx, "backup").ok
    path = backup_service.list_backups(ctx)[0].path
    backup_service.verify_backup(ctx, path)

    with tarfile.open(path, "r:gz") as t:
        sig_data = t.extractfile("tables/signatures.jsonl").read()
        manifest = json.loads(t.extractfile("manifest.json").read())
    forged_sig = sig_data.replace("Отдел продаж".encode(), "Невиновный".encode())
    assert forged_sig != sig_data

    # 1) подмена получателя в копии
    forged = tmp_path / "forged.tar.gz"
    rewrite_archive(path, forged, lambda n, d: forged_sig if n == "tables/signatures.jsonl" else d)
    with pytest.raises(BackupError, match="Контрольная сумма части tables/signatures.jsonl"):
        backup_service.verify_backup(ctx, forged)

    # 2) подмена с пересчётом контрольной суммы в манифесте — не сходится подпись
    manifest["tables"]["signatures"]["sha256"] = hashlib.sha256(forged_sig).hexdigest()
    forged_manifest = json.dumps(manifest).encode()
    forged2 = ctx.backup_dir / "smdai-backup-20000101-000000.tar.gz"
    rewrite_archive(
        path, forged2, lambda n, d: forged_sig if n == "tables/signatures.jsonl" else forged_manifest if n == "manifest.json" else d
    )
    with pytest.raises(BackupError, match="Подпись манифеста"):
        maintenance.restore(ctx, forged2)
    listed = {b.name: b for b in backup_service.list_backups(ctx)}
    assert not listed[forged2.name].valid

    # отклонённое восстановление не затрагивает текущие данные
    with db_session(client) as db:
        assert db.scalar(select(Signature.recipient)) == "Отдел продаж"

    # 3) копия чужой установки (другой ключ маркировки)
    other = AppContext.from_settings(
        Settings(
            database_url=f"sqlite:///{tmp_path / 'other.db'}",
            mark_secret="completely-different-mark-secret-0123456789",
            jwt_secret="jwt-secret-for-tests-0123456789abcdef",
            storage_dir=tmp_path / "other-storage",
            backup_dir=tmp_path / "other-backups",
        )
    )
    with pytest.raises(BackupError, match="другим ключом"):
        backup_service.read_manifest(other, path)
    other.db.engine.dispose()

    # 4) не архив
    junk = tmp_path / "junk.tar.gz"
    junk.write_bytes(b"not a backup")
    with pytest.raises(BackupError, match="не является резервной копией"):
        backup_service.verify_backup(ctx, junk)


def test_seal_without_id_stays_valid(client, officer):
    """Запись, «запечатанная» до присвоения идентификатора, не должна выглядеть подделанной."""
    ctx = ctx_of(client)
    obj = mark(client, officer, samples.csv_text().encode()).json()
    with db_session(client) as db:
        sig = Signature(
            code=ctx.registry.issue(db).code,
            method="zero_width",
            data_object_id=uuid.UUID(obj["id"]),
            export_session="S",
            recipient="R",
            created_by_id=db.scalar(select(User.id).where(User.username == "officer")),
        )
        ctx.registry.seal(sig)
        db.add(sig)
        db.commit()
        assert ctx.registry.verify(db) == []


def test_old_backups_pruned(client, admin):
    ctx = ctx_of(client)
    with db_session(client) as db:
        maintenance.save_settings(db, as_admin(db), None, maintenance.MaintenanceSettings(backup_keep=2))
    names = []
    for _ in range(3):
        assert maintenance.run_task(ctx, "backup").ok
        names.append(backup_service.list_backups(ctx)[0].name)
    kept = [b.name for b in backup_service.list_backups(ctx)]
    assert kept == [names[2], names[1]]  # самая старая удалена


def test_backup_api_rejects_path_traversal(client, admin):
    assert client.get("/api/admin/backups/..%2F..%2Ftest.db", headers=admin).status_code == 404
    assert client.get("/api/admin/backups/smdai-backup-20990101-000000.tar.gz", headers=admin).status_code == 404


# ---------------------------------------------------------------- планировщик


def test_scheduler_runs_due_tasks_once(client, admin):
    ctx = ctx_of(client)
    now = datetime.now(UTC)
    with db_session(client) as db:
        tasks = maintenance.list_tasks(db)
        assert [t.name for t in tasks] == ["backup", "source_check", "integrity", "cleanup"]
        assert all(maintenance._aware(t.next_run_at) > now for t in tasks)  # первый запуск отложен
    assert maintenance.run_due(ctx, now) == []

    later = now + timedelta(days=3, minutes=1)  # сервер «простоял» трое суток
    results = maintenance.run_due(ctx, later)
    assert {r.name for r in results} == {"backup", "source_check", "cleanup"}
    assert all(r.ok for r in results), [r.message for r in results]
    with db_session(client) as db:
        task = db.get(ScheduledTask, "backup")
        # пропущенные запуски не накапливаются: следующий — в пределах интервала
        assert later < maintenance._aware(task.next_run_at) <= later + timedelta(hours=24)
        assert task.last_ok and "Создана копия" in task.last_message and not task.running
    assert maintenance.run_due(ctx, later) == []
    assert len(backup_service.list_backups(ctx)) == 1

    # проверка целостности — не реже раза в неделю
    results = maintenance.run_due(ctx, later + timedelta(days=8))
    assert "integrity" in {r.name for r in results}
    events = [e["event"] for e in client.get("/api/audit?event=registry_check", headers=admin).json()]
    assert events and client.get("/api/audit?event=registry_check", headers=admin).json()[0]["details"]["trigger"] == "schedule"


def test_minute_schedule_and_legacy_schema(client, tmp_path):
    """Задание раз в 15 минут; база прежней версии (периодичность в часах) обновляется при запуске."""
    ctx = ctx_of(client)
    with db_session(client) as db:
        task = db.get(ScheduledTask, "source_check")
        task.interval_minutes, task.next_run_at = 15, datetime.now(UTC) - timedelta(minutes=1)
        db.commit()
    now = datetime.now(UTC)
    assert [r.name for r in maintenance.run_due(ctx, now)] == ["source_check"]
    with db_session(client) as db:
        nxt = maintenance._aware(db.get(ScheduledTask, "source_check").next_run_at)
        assert now < nxt <= now + timedelta(minutes=15)
    assert maintenance.split_interval(90) == (0, 1, 30) and maintenance.split_interval(1440 + 125) == (1, 2, 5)
    assert maintenance.join_interval(1, 2, 5) == 1565
    assert maintenance.describe_interval(1440) == "1 сут" and maintenance.describe_interval(150) == "2 ч 30 мин"

    from sqlalchemy import create_engine

    from smdai.db.upgrade import upgrade_row, upgrade_schema

    legacy = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    with legacy.begin() as conn:
        conn.execute(text("CREATE TABLE scheduled_tasks (name VARCHAR(32) PRIMARY KEY, interval_hours INTEGER NOT NULL, next_run_at DATETIME)"))
        conn.execute(text("INSERT INTO scheduled_tasks VALUES ('backup', 24, '2026-10-13 02:00:00')"))
    assert upgrade_schema(legacy) and not upgrade_schema(legacy)  # второй запуск ничего не меняет
    with legacy.connect() as conn:
        assert conn.execute(text("SELECT interval_minutes FROM scheduled_tasks")).scalar() == 1440
    legacy.dispose()
    assert upgrade_row("scheduled_tasks", {"name": "x", "interval_hours": 168})["interval_minutes"] == 10080


def test_task_cannot_run_twice(client):
    ctx = ctx_of(client)
    with db_session(client) as db:
        db.execute(update(ScheduledTask).where(ScheduledTask.name == "backup").values(running=True))
        db.commit()
    with pytest.raises(Conflict):
        maintenance.run_task(ctx, "backup")
    # после перезапуска сервера «зависшее» задание освобождается
    with db_session(client) as db:
        maintenance.ensure_tasks(db)
        task = db.get(ScheduledTask, "backup")
        assert not task.running and task.last_ok is False


def test_failed_task_raises_alert(client, admin, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("No space left on device")

    monkeypatch.setattr(backup_service, "create_backup", broken)
    r = maintenance.run_task(ctx_of(client), "backup")
    assert not r.ok and "No space left" in r.message
    alerts = client.get("/api/alerts", headers=admin).json()
    assert alerts[0]["kind"] == "maintenance_failed" and alerts[0]["severity"] == "critical"
    with db_session(client) as db:
        assert db.get(ScheduledTask, "backup").running is False


def test_unreachable_source_reported(client, admin):
    ctx = ctx_of(client)
    with db_session(client) as db:
        db.add(DataSource(name="crm_down", host="127.0.0.1", port=1, dbname="crm", username="u", password_enc=ctx.secrets.encrypt("p")))
        db.commit()
    r = maintenance.run_task(ctx, "source_check")
    assert not r.ok and "недоступны: crm_down" in r.message
    kinds = [a["kind"] for a in client.get("/api/alerts", headers=admin).json()]
    assert kinds.count("source_unavailable") == 1 and "maintenance_failed" not in kinds  # без дублирующего оповещения


# ---------------------------------------------------------------- очистка


def test_cleanup_removes_expired_data(client, admin, officer):
    ctx = ctx_of(client)
    leak(client, officer)
    orphan = ctx.storage_dir / "orphan.tmp"
    orphan.write_text("остаток сбоя")
    partial = ctx.storage_dir / "partial.csv"
    partial.write_text("id\n1\n")
    with db_session(client) as db:
        src = DataSource(name="old", host="h", dbname="d", username="u", password_enc="x")
        db.add(src)
        db.flush()
        job = ExportJob(
            data_source_id=src.id,
            schema_name="public",
            table_name="t",
            format="csv",
            recipient="r",
            export_session="s",
            signature_uuid=uuid.uuid4(),
            signature_code=1,
            status="interrupted",
            output_path=str(partial),
            created_by_id=db.scalar(select(User.id).where(User.username == "officer")),
        )
        db.add(job)
        db.add_all([Alert(kind="test", message="просмотрено", acknowledged=True), Alert(kind="test", message="открыто")])
        db.commit()
        stored = Path(db.scalar(select(DataObject.storage_path)))

    future = datetime.now(UTC) + timedelta(days=91)
    r = maintenance.run_task(ctx, "cleanup", now=future)
    assert r.ok, r.message
    assert not orphan.exists() and not partial.exists() and stored.exists()
    with db_session(client) as db:
        assert db.get(ExportJob, job.id).status == "expired"
        assert set(db.scalars(select(Alert.message))) == {"открыто"}
        # журнал перенесён в архив целиком; новые записи продолжают цепочку от якоря
        assert [e.event for e in db.scalars(select(AuditLog).order_by(AuditLog.id))] == ["audit_archived", "maintenance"]
    assert client.post("/api/admin/registry/verify", headers=admin).json()["audit_ok"]

    archives = list((ctx.backup_dir / "audit-archive").glob("*.jsonl.gz"))
    assert len(archives) == 1
    with gzip.open(archives[0], "rt", encoding="utf-8") as f:
        lines = [json.loads(line) for line in f]
    assert lines[0]["prev_hash"] == audit.GENESIS and "mark" in {x["event"] for x in lines}
    assert all(b["prev_hash"] == a["hash"] for a, b in zip(lines, lines[1:]))

    # подмена якоря (попытка скрыть удаление записей) обнаруживается
    with db_session(client) as db:
        anchor = db.get(SystemSetting, audit.ANCHOR_KEY)
        anchor.value = {**anchor.value, "id": anchor.value["id"] + 5}
        db.commit()
    assert not client.post("/api/admin/registry/verify", headers=admin).json()["audit_ok"]


def test_damaged_audit_not_archived(client, admin):
    ctx = ctx_of(client)
    with db_session(client) as db:
        first = db.scalar(select(func.min(AuditLog.id)))
        db.execute(update(AuditLog).where(AuditLog.id == first).values(details={"подделка": True}))
        db.commit()
        total = db.scalar(select(func.count()).select_from(AuditLog))
    r = maintenance.run_task(ctx, "cleanup", now=datetime.now(UTC) + timedelta(days=91))
    assert not r.ok and "повреждён" in r.message
    with db_session(client) as db:
        # улики не удалены: к журналу добавилась лишь запись о сбое задания
        assert db.scalar(select(func.count()).select_from(AuditLog)) == total + 1
    assert "maintenance_failed" in [a["kind"] for a in client.get("/api/alerts", headers=admin).json()]


# ---------------------------------------------------------------- веб-интерфейс


def test_maintenance_page(client, admin_web, officer_web):
    b, h = admin_web
    r = b.get("/admin/maintenance")
    assert r.status_code == 200 and "Регламентные задания" in r.text and "Проверка связи с СУБД" in r.text

    r = b.post("/admin/maintenance/tasks/backup/run", headers=h)
    assert "Создана копия" in r.text
    name = re.search(r"smdai-backup-[\d-]+\.tar\.gz", r.text).group(0)
    r = b.post(f"/admin/maintenance/backups/{name}/verify", headers=h)
    assert "контрольные суммы всех частей верны" in r.text
    r = b.get(f"/admin/maintenance/backups/{name}")
    assert r.status_code == 200 and r.content[:2] == b"\x1f\x8b"

    # Копирование не реже раза в сутки, проверка целостности — раза в неделю
    def schedule(task, d=0, hh=0, mm=0, **extra):
        data = {"interval_days": d, "interval_hours": hh, "interval_minutes": mm, **extra}
        return b.post(f"/admin/maintenance/tasks/{task}", data=data, headers=h).text

    assert "не реже раза в сутки" in schedule("backup", d=1, mm=1)
    assert "от 5 мин" in schedule("source_check", mm=2)
    assert "минуты — от 0 до 59" in schedule("source_check", hh=1, mm=75)
    assert "сохранено" in schedule("source_check", hh=2, mm=30)
    assert "сохранено" in schedule("integrity", d=3, hh=12, next_run_at="2030-01-01T02:00")
    with db_session(client) as db:
        assert db.get(ScheduledTask, "source_check").interval_minutes == 150
        task = db.get(ScheduledTask, "integrity")
        assert task.interval_minutes == 3 * 24 * 60 + 12 * 60
        assert maintenance._aware(task.next_run_at) == datetime(2030, 1, 1, 2, 0, tzinfo=ZoneInfo("Europe/Moscow"))
    # форма раскладывает периодичность на сутки, часы и минуты
    page = b.get("/admin/maintenance").text
    assert 'name="interval_hours" min="0" max="23" value="2"' in page and 'name="interval_minutes" min="0" max="59" value="30"' in page
    assert 'name="interval_days" min="0" value="3"' in page

    r = b.post("/admin/maintenance/settings", data={"retention_days": 3, "backup_keep": 5}, headers=h)
    assert "от 7 до 3650" in r.text
    r = b.post("/admin/maintenance/settings", data={"retention_days": 120, "backup_keep": 5, "purge_audit": "true"}, headers=h)
    assert "сохранены" in r.text
    with db_session(client) as db:
        s = maintenance.get_settings(db)
        assert (s.retention_days, s.backup_keep, s.purge_audit, s.backup_include_files) == (120, 5, True, False)

    r = b.get("/audit")
    assert "Резервное копирование" in r.text and "Изменение настроек" in r.text and "срок хранения, дн. — 120" in r.text

    # офицеру ИБ раздел недоступен
    ob, _ = officer_web
    assert ob.get("/admin/maintenance").status_code == 403
    assert ob.get(f"/admin/maintenance/backups/{name}").status_code == 403
    assert 'href="/admin/maintenance"' not in ob.get("/").text  # нет пункта меню
