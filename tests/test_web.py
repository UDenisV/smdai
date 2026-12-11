"""Тесты веб-интерфейса: вход, CSRF, RBAC, сценарии маркировки и верификации через формы."""

import re

import samples
from conftest import ADMIN_PW, browser


def test_login_flow(client, admin):
    b = browser(client)
    r = b.get("/")
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/"
    r = b.post("/login", data={"username": "admin", "password": "wrong"})
    assert r.status_code == 401 and "Неверное имя пользователя или пароль" in r.text
    r = b.post("/login", data={"username": "admin", "password": ADMIN_PW, "next": "/audit"})
    assert r.status_code == 303 and r.headers["location"] == "/audit"
    assert "httponly" in r.headers["set-cookie"].lower() and "samesite=strict" in r.headers["set-cookie"].lower()
    # открытый редирект на чужой сайт не допускается
    r = b.post("/login", data={"username": "admin", "password": ADMIN_PW, "next": "//evil.example"})
    assert r.headers["location"] == "/"


def test_officer_pages_render(officer_web):
    b, _ = officer_web
    for path, marker in [
        ("/", "Последние маркировки"),
        ("/mark", "Маркировка объекта"),
        ("/verify", "Верификация фрагмента"),
        ("/history", "История операций"),
        ("/history?tab=incidents", "Верификации"),
        ("/audit", "Журнал AuditLog"),
        ("/alerts", "Оповещения"),
        ("/help", "Методы встраивания"),
    ]:
        r = b.get(path)
        assert r.status_code == 200 and marker in r.text, path
    nav = b.get("/").text
    assert 'href="/mark"' in nav and 'href="/admin/users"' not in nav


def test_admin_pages_render(admin_web):
    b, _ = admin_web
    for path, marker in [
        ("/", "Реестр сигнатур"),
        ("/admin/users", "Новая учётная запись"),
        ("/admin/whitelist", "192.168.0.0/16"),
        ("/admin/system", "Целостность реестра"),
    ]:
        r = b.get(path)
        assert r.status_code == 200 and marker in r.text, path
    assert 'href="/mark"' not in b.get("/").text


def test_rbac_and_csrf(officer_web, admin_web):
    b, hx = officer_web
    r = b.get("/admin/users")
    assert r.status_code == 403 and "Доступ запрещён" in r.text
    # запрос HTMX — уведомление вместо страницы
    r = b.post("/admin/whitelist", data={"cidr": "1.2.3.4"}, headers=hx)
    assert r.status_code == 403 and r.headers["hx-retarget"] == "#toast"
    # без CSRF-токена изменяющий запрос отклоняется
    r = b.post("/mark", files={"file": ("c.csv", samples.csv_text().encode())}, data={"recipient": "X"})
    assert r.status_code == 403 and "CSRF" in r.text
    a, _ = admin_web
    assert a.get("/mark").status_code == 403


def test_mark_verify_through_forms(officer_web):
    b, hx = officer_web
    src = samples.csv_text().encode()
    r = b.post("/mark/analyze", files={"file": ("clients.csv", src)}, headers=hx)
    assert r.status_code == 200 and "рекомендуется" in r.text

    r = b.post(
        "/mark",
        files={"file": ("clients.csv", src)},
        data={"recipient": "Сидоров С.С., бухгалтерия", "source_db": "erp", "method": ""},
        headers=hx,
    )
    assert r.status_code == 200 and "Объект маркирован" in r.text
    object_id = re.search(r"/api/objects/([0-9a-f-]{36})/download", r.text).group(1)
    marked = b.get(f"/api/objects/{object_id}/download").content

    # повторная маркировка — предупреждение и подтверждение
    r = b.post("/mark/analyze", files={"file": ("clients.csv", marked)}, headers=hx)
    assert "Объект уже маркирован" in r.text
    r = b.post("/mark", files={"file": ("clients.csv", marked)}, data={"recipient": "Другой"}, headers=hx)
    assert r.status_code == 409 and "Сидоров С.С., бухгалтерия" in r.text
    r = b.post("/mark", files={"file": ("clients.csv", marked)}, data={"recipient": "Другой", "force": "true"}, headers=hx)
    assert r.status_code == 200

    leak = "\n".join(marked.decode().splitlines()[10:40])
    r = b.post("/verify", data={"text": leak, "source_url": "https://paste.example/abc"}, headers=hx)
    assert r.status_code == 200 and "Утечка подтверждена" in r.text and "Сидоров С.С., бухгалтерия" in r.text
    incident_id = re.search(r'/incidents/([0-9a-f-]{36})"', r.text).group(1)

    assert "Сидоров" in b.get(f"/objects/{object_id}").text
    assert "paste.example" in b.get(f"/incidents/{incident_id}").text
    assert b.get(f"/api/incidents/{incident_id}/report.json").json()["verdict"]["leak_confirmed"]
    assert "clients.csv" in b.get("/history?q=бухгалтерия", headers={"HX-Request": "true", "HX-Target": "history-table"}).text
    audit = b.get("/audit?event=leak_confirmed").text
    assert "Подтверждена утечка" in audit


def test_form_errors_inline(officer_web):
    b, hx = officer_web
    r = b.post("/mark", files={"file": ("x.xlsx", b"PK")}, data={"recipient": "X"}, headers=hx)
    assert r.status_code == 422 and "Неподдерживаемый формат" in r.text
    r = b.post("/mark", files={"file": ("x.csv", samples.csv_text().encode())}, data={"recipient": " "}, headers=hx)
    assert r.status_code == 422 and "Укажите получателя" in r.text
    r = b.post("/verify", data={"text": ""}, headers=hx)
    assert r.status_code == 422


def test_admin_forms(admin_web, client):
    b, hx = admin_web
    r = b.post("/admin/users", data={"username": "petrov", "full_name": "Петров", "password": "Petrov-pass-1", "role": "officer"}, headers=hx)
    assert "Учётная запись petrov создана" in r.text
    r = b.post("/admin/users", data={"username": "petrov", "password": "Petrov-pass-1", "role": "officer"}, headers=hx)
    assert "уже существует" in r.text
    r = b.post("/admin/users", data={"username": "weak", "password": "123", "role": "officer"}, headers=hx)
    assert "не менее 10 символов" in r.text

    r = b.post("/admin/whitelist", data={"cidr": "198.51.100.0/24", "description": "Филиал"}, headers=hx)
    assert "198.51.100.0/24" in r.text
    r = b.post("/admin/whitelist", data={"cidr": "garbage"}, headers=hx)
    assert "Некорректный диапазон" in r.text

    r = b.post("/admin/system/integrity", headers=hx)
    assert "Нарушений не обнаружено" in r.text


def test_alert_ack_and_logout(officer_web, client, officer):
    b, hx = officer_web
    # внешнее скачивание порождает оповещение
    r = b.post("/mark", files={"file": ("c.csv", samples.csv_text().encode())}, data={"recipient": "X"}, headers=hx)
    object_id = re.search(r"/api/objects/([0-9a-f-]{36})/download", r.text).group(1)
    b.get(f"/api/objects/{object_id}/download", headers={"X-Real-IP": "203.0.113.9"})
    page = b.get("/alerts").text
    assert "203.0.113.9" in page
    alert_id = re.search(r'hx-post="/alerts/(\d+)/ack"', page).group(1)
    r = b.post(f"/alerts/{alert_id}/ack", headers=hx)
    assert "просмотрено" in r.text

    r = b.post("/logout", headers=hx)
    assert r.status_code == 204 and r.headers["hx-redirect"] == "/login"
    assert b.get("/").status_code == 303
