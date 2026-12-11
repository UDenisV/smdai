"""Общие фикстуры: приложение на временной БД, учётные записи администратора и офицера."""

import os
import re

import pytest
from fastapi.testclient import TestClient

from smdai.app import create_app
from smdai.config import Settings
from smdai.db.models import Base

ADMIN_PW = "Admin-password-1"
OFFICER_PW = "Officer-password-1"
INTERNAL = {"X-Real-IP": "10.0.0.15"}
EXTERNAL = {"X-Real-IP": "203.0.113.77"}


@pytest.fixture
def client(tmp_path):
    # SMDAI_TEST_DATABASE_URL=postgresql+psycopg://... — прогон на PostgreSQL (БД очищается)
    url = os.environ.get("SMDAI_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 'test.db'}"
    settings = Settings(
        database_url=url,
        mark_secret="mark-secret-for-tests-0123456789abcdef",
        jwt_secret="jwt-secret-for-tests-0123456789abcdef",
        storage_dir=tmp_path / "storage",
        backup_dir=tmp_path / "backups",
        bootstrap_admin_password=ADMIN_PW,
        export_inline=True,  # выгрузки из СУБД выполняются синхронно
        scheduler_enabled=False,  # регламентные задания тесты запускают явно
    )
    app = create_app(settings)
    Base.metadata.drop_all(app.state.ctx.db.engine)
    with TestClient(app, headers=INTERNAL) as c:
        yield c
    app.state.ctx.db.engine.dispose()


def login(client, username, password):
    r = client.post("/api/auth/token", data={"username": username, "password": password}, headers=INTERNAL)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}", **INTERNAL}


@pytest.fixture
def admin(client):
    return login(client, "admin", ADMIN_PW)


@pytest.fixture
def officer(client, admin):
    r = client.post(
        "/api/admin/users",
        json={"username": "officer", "full_name": "Офицер ИБ", "password": OFFICER_PW, "role": "officer"},
        headers=admin,
    )
    assert r.status_code == 201, r.text
    return login(client, "officer", OFFICER_PW)


# ---------------------------------------------------------------- веб-интерфейс


def browser(client) -> TestClient:
    """Отдельный «браузер» со своими cookie на том же приложении."""
    return TestClient(client.app, headers=INTERNAL, follow_redirects=False)


def web_login(client, username, password) -> tuple[TestClient, dict]:
    """Вход через форму; возвращает браузер и заголовки HTMX-запроса с CSRF-токеном."""
    b = browser(client)
    r = b.post("/login", data={"username": username, "password": password, "next": "/"})
    assert r.status_code == 303, r.text
    csrf = re.search(r'"X-CSRF-Token": "([0-9a-f]+)"', b.get("/").text).group(1)
    return b, {"X-CSRF-Token": csrf, "HX-Request": "true"}


@pytest.fixture
def officer_web(client, officer):
    return web_login(client, "officer", OFFICER_PW)


@pytest.fixture
def admin_web(client, admin):
    return web_login(client, "admin", ADMIN_PW)
