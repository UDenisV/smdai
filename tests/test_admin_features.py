"""Удаление учётных записей и источников, просмотр реестра, подгрузка списков, демо-данные."""

import re

from sqlalchemy import select

import samples
from smdai import demo
from smdai.db.models import Alert, DataSource, User
from test_api import db_session, mark


def create_user(client, admin, username, role="officer"):
    r = client.post(
        "/api/admin/users",
        json={"username": username, "full_name": "Тест", "password": "Test-password-1", "role": role},
        headers=admin,
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


# ---------------------------------------------------------------- удаление


def test_user_lifecycle_deactivate_delete_purge(client, admin, officer, admin_web):
    """Активная → деактивированная → удалённая → (без истории) стёрта окончательно."""
    officer_id = next(u["id"] for u in client.get("/api/admin/users", headers=admin).json() if u["username"] == "officer")
    mark(client, officer, samples.csv_text().encode())  # у офицера появляется история в реестре
    spare = create_user(client, admin, "spare")

    # активную учётную запись удалить нельзя — сначала деактивация
    r = client.delete(f"/api/admin/users/{spare}", headers=admin)
    assert r.status_code == 422 and "Сначала деактивируйте" in r.json()["detail"]
    me = client.get("/api/auth/me", headers=admin).json()["id"]
    assert client.delete(f"/api/admin/users/{me}", headers=admin).status_code == 422

    for uid in (spare, officer_id):
        client.patch(f"/api/admin/users/{uid}", json={"is_active": False}, headers=admin)
        assert client.delete(f"/api/admin/users/{uid}", headers=admin).status_code == 204

    users = {u["username"]: u for u in client.get("/api/admin/users", headers=admin).json()}
    assert users["officer"]["deleted_at"] and users["spare"]["deleted_at"]
    # удалённую нельзя восстановить, под ней нельзя войти, её имя нельзя занять
    assert client.patch(f"/api/admin/users/{officer_id}", json={"is_active": True}, headers=admin).status_code == 422
    assert client.post("/api/auth/token", data={"username": "officer", "password": "Officer-password-1"}).status_code == 401
    r = client.post("/api/admin/users", json={"username": "officer", "full_name": "", "password": "Officer-password-1", "role": "officer"}, headers=admin)
    assert r.status_code == 409 and "удалённой" in r.json()["detail"]

    # окончательно стирается только запись без истории
    assert client.delete(f"/api/admin/users/{spare}?purge=true", headers=admin).status_code == 204
    r = client.delete(f"/api/admin/users/{officer_id}?purge=true", headers=admin)
    assert r.status_code == 409 and "маркированных объектов: 1" in r.json()["detail"]
    with db_session(client) as db:
        assert db.scalar(select(User).where(User.username == "spare")) is None
        assert db.scalar(select(User).where(User.username == "officer")).deleted_at is not None
    # реестр по-прежнему показывает, кто выдал объект, и цел
    assert client.get("/api/objects", headers=admin).status_code == 200
    assert client.post("/api/admin/registry/verify", headers=admin).json()["registry_ok"]

    # страница: три раздела, «Удалить» — только у деактивированных
    create_user(client, admin, "newbie")
    client.patch(f"/api/admin/users/{create_user(client, admin, 'leaving')}", json={"is_active": False}, headers=admin)
    b, h = admin_web
    page = b.get("/admin/users").text
    sections = {part.split(" <span")[0]: part for part in page.split("<h2>")[1:]}
    active, inactive, deleted = sections["Активные учётные записи"], sections["Деактивированные"], sections["Удалённые"]
    assert "newbie" in active and ">Удалить<" not in active
    assert "leaving" in inactive and ">Удалить<" in inactive
    assert "officer" in deleted and "хранится для реестра" in deleted
    r = b.post(f"/admin/users/{users['officer']['id']}", data={"action": "purge"}, headers=h)
    assert "нельзя стереть" in r.text

    actions = [e["details"].get("action") for e in client.get("/api/audit?event=user_changed&limit=100", headers=admin).json()]
    assert "delete" in actions and "purge" in actions


def test_delete_source_only_without_exports(client, admin, admin_web):
    r = client.post(
        "/api/admin/sources",
        json={"name": "old_billing", "host": "127.0.0.1", "port": 1, "dbname": "b", "username": "u", "password": "p"},
        headers=admin,
    )
    assert r.status_code == 201
    source_id = r.json()["id"]
    b, h = admin_web
    assert ">Удалить<" in b.get("/admin/sources").text
    r = b.post(f"/admin/sources/{source_id}", data={"action": "delete"}, headers=h)
    assert "удалён" in r.text
    with db_session(client) as db:
        assert db.get(DataSource, source_id) is None


def test_sources_allowed_tables_save_from_web_form(client, admin, admin_web):
    r = client.post(
        "/api/admin/sources",
        json={"name": "crm_web", "host": "127.0.0.1", "port": 1, "dbname": "b", "username": "u", "password": "p"},
        headers=admin,
    )
    assert r.status_code == 201
    source_id = r.json()["id"]
    b, h = admin_web
    r = b.post(
        f"/admin/sources/{source_id}",
        data={"action": "allowed", "allowed_tables": "crm.clients, crm.contracts"},
        headers=h,
    )
    assert r.status_code == 200 and "обновлены" in r.text
    with db_session(client) as db:
        assert db.get(DataSource, source_id).allowed_tables == ["crm.clients", "crm.contracts"]


def test_delete_source_with_exports_refused(client, admin):
    import uuid

    from smdai.db.models import ExportJob

    r = client.post(
        "/api/admin/sources",
        json={"name": "crm", "host": "127.0.0.1", "port": 1, "dbname": "b", "username": "u", "password": "p"},
        headers=admin,
    )
    source_id = r.json()["id"]
    with db_session(client) as db:
        admin_id = db.scalar(select(User.id).where(User.username == "admin"))
        db.add(ExportJob(
            data_source_id=source_id, schema_name="public", table_name="t", format="csv", recipient="r",
            export_session="s", signature_uuid=uuid.uuid4(), signature_code=1, status="failed", output_path="x",
            created_by_id=admin_id,
        ))
        db.commit()
    r = client.delete(f"/api/admin/sources/{source_id}", headers=admin)
    assert r.status_code == 409 and "выгрузок: 1" in r.json()["detail"]


# ---------------------------------------------------------------- просмотр реестра


def test_registry_browser(client, admin, officer, admin_web, officer_web):
    mark(client, officer, samples.csv_text().encode(), recipient="Получатель для поиска")
    b, h = admin_web
    page = b.get("/admin/registry").text
    assert "Реестр сигнатур" in page and "Учётные записи" in page

    users = b.get("/admin/registry/users").text
    assert "скрыто" in users and "$argon2" not in users  # хэши паролей не показываются
    found = b.get("/admin/registry/signatures", params={"q": "для поиска"}, headers=h).text
    assert "Получатель для поиска" in found
    assert "Ничего не найдено" in b.get("/admin/registry/signatures", params={"q": "нет такого"}, headers=h).text
    assert b.get("/admin/registry/no_such_table").status_code == 404

    events = [e["details"].get("table") for e in client.get("/api/audit?event=registry_viewed", headers=admin).json()]
    assert "users" in events and events.count("signatures") == 0  # поиск не засоряет журнал

    ob, _ = officer_web
    assert ob.get("/admin/registry").status_code == 403


# ---------------------------------------------------------------- подгрузка списков


def test_show_more_loads_next_page(client, admin, admin_web):
    with db_session(client) as db:
        db.add_all(Alert(kind="test", message=f"Оповещение {i:03d}") for i in range(120))
        db.commit()
    b, h = admin_web
    page = b.get("/alerts").text
    assert page.count("Оповещение ") == 50
    more = re.search(r'hx-get="(/alerts\?[^"]+)"', page).group(1).replace("&amp;", "&")
    # пока список листают, появляются новые оповещения — порции не должны сдвинуться
    with db_session(client) as db:
        db.add_all(Alert(kind="test", message=f"Новое {i}") for i in range(10))
        db.commit()
    second = b.get(more, headers=h).text
    assert "Новое" not in second
    assert second.count("Оповещение ") == 50 and "<html" not in second  # только строки таблицы
    first_ids = set(re.findall(r"Оповещение (\d{3})", page))
    assert not first_ids & set(re.findall(r"Оповещение (\d{3})", second))
    third = b.get(re.search(r'hx-get="(/alerts\?[^"]+)"', second).group(1).replace("&amp;", "&"), headers=h).text
    assert third.count("Оповещение ") == 20 and "Показать ещё" not in third


# ---------------------------------------------------------------- демо-данные


def test_demo_data_is_consistent():
    female_names = {name for name, _ in demo.FEMALE}
    for r in demo.clients(500):
        last, first, patr = r["full_name"].split()
        female = patr.endswith("на")  # «Петровна», «Игоревна»; мужские — на «ич»
        assert (first in female_names) == female and last.endswith("а") == female, r["full_name"]
        assert r["email"].split("@")[1] in demo.DOMAINS and r["phone"].startswith("+7 (9")
    files = demo.example_files()
    assert files["clients.csv"].startswith(b"\xef\xbb\xbf") and "Москва" in files["clients.json"].decode()
    assert files["clients.sql"].decode().count("INSERT INTO clients") == 300


# ---------------------------------------------------------------- карточка пользователя


def test_user_card(client, admin, officer, admin_web, officer_web):
    mark(client, officer, samples.csv_text().encode(), recipient="Захаров И.П., отдел продаж", source_db="crm_prod")
    mark(client, officer, samples.json_text().encode(), "c.json", recipient="ООО «Аудит»", source_db="hr")
    client.post("/api/incidents/verify", data={"text": "нет маркеров"}, headers=officer)
    officer_id = next(u["id"] for u in client.get("/api/admin/users", headers=admin).json() if u["username"] == "officer")
    client.patch(f"/api/admin/users/{officer_id}", json={"role": "officer", "full_name": "Орлова Е.В."}, headers=admin)

    b, h = admin_web
    page = b.get(f"/admin/users/{officer_id}").text
    assert "Орлова Е.В." in page
    for expected in ("crm_prod", "hr", "Захаров И.П., отдел продаж", "ООО «Аудит»", "10.0.0.15", "Маркировка объекта", "Верификация фрагмента"):
        assert expected in page, expected
    assert re.search(r"Выдано файлов</div><div class=\"value\">2<", page)
    assert "создана" in page and "изменена" in page  # действия администратора над записью

    # журнал подгружается порциями
    for _ in range(30):
        client.get("/api/objects", headers=officer)  # чтение не пишет в журнал — пишем выдачами
    obj = client.get("/api/objects", headers=officer).json()[0]["id"]
    for _ in range(60):
        client.get(f"/api/objects/{obj}/download", headers=officer)
    page = b.get(f"/admin/users/{officer_id}").text
    more = re.search(rf'hx-get="(/admin/users/{officer_id}\?[^"]+)"', page)
    assert more, "нет «Показать ещё» в журнале действий"
    rows = b.get(more.group(1).replace("&amp;", "&"), headers=h).text
    assert "Выдача объекта" in rows and "<html" not in rows

    # ссылки на карточку — из списка учётных записей и журнала; офицеру карточка недоступна
    assert f'href="/admin/users/{officer_id}"' in b.get("/admin/users").text
    assert f'href="/admin/users/{officer_id}"' in b.get("/audit").text
    ob, _ = officer_web
    assert ob.get(f"/admin/users/{officer_id}").status_code == 403
    assert f'href="/admin/users/' not in ob.get("/history").text
    assert b.get("/admin/users/00000000-0000-0000-0000-000000000000").status_code == 404


def test_user_card_lists_show_more(client, admin, officer, admin_web):
    """Списки карточки («Кому выдавал данные» и др.) подгружаются порциями по 10, без повторов."""
    for i in range(23):
        mark(client, officer, samples.csv_text().encode(), recipient=f"Получатель {i:02d}", source_db=f"db{i:02d}")
    officer_id = next(u["id"] for u in client.get("/api/admin/users", headers=admin).json() if u["username"] == "officer")
    b, h = admin_web
    page = b.get(f"/admin/users/{officer_id}").text
    table = page.split("<h2>Кому выдавал данные</h2>")[1].split("</table>")[0]  # журнал ниже тоже упоминает получателей
    seen = set(re.findall(r"Получатель \d\d", table))
    assert len(seen) == 10
    url = re.search(rf'hx-get="(/admin/users/{officer_id}/list/recipients\?[^"]+)"', page).group(1)
    assert re.search(rf'hx-get="/admin/users/{officer_id}/list/databases\?', page), "нет «Показать ещё» у баз данных"
    while url:
        # пока листают, появляется новая выдача — в порции она не попадает
        mark(client, officer, samples.csv_text().encode(), recipient="Появился позже")
        rows = b.get(url.replace("&amp;", "&"), headers=h).text
        assert "<html" not in rows and "Появился позже" not in rows
        got = re.findall(r"Получатель \d\d", rows)
        assert not seen & set(got)
        seen |= set(got)
        nxt = re.search(r'hx-get="([^"]+)"', rows)
        url = nxt.group(1) if nxt else None
    assert seen == {f"Получатель {i:02d}" for i in range(23)}
    assert b.get(f"/admin/users/{officer_id}/list/unknown").status_code == 404


def test_pdf_report_with_extreme_values(client, officer):
    """Поля предельной длины не ломают заключение (раньше строка таблицы выше страницы давала ошибку 500)."""
    word = "Сверхдлинноеназваниебезединогопробела" * 3
    r = mark(client, officer, samples.csv_text().encode(), (word * 2)[:200] + ".csv",
             recipient=((word + " получатель ") * 3)[:256], recipient_details=((word + " описание ") * 40)[:4000], source_db=word)
    assert r.status_code == 201, r.text
    body = client.get(f"/api/objects/{r.json()['id']}/download", headers=officer).content.decode()
    inc = client.post("/api/incidents/verify", data={"text": "\n".join(body.splitlines()[100:140]),
                                                     "source_url": "https://forum.example.org/" + "x" * 900}, headers=officer).json()
    assert inc["status"] == "confirmed"
    pdf = client.get(f"/api/incidents/{inc['id']}/report.pdf", headers=officer)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    import pypdfium2

    doc = pypdfium2.PdfDocument(pdf.content)
    text = re.sub(r"\s+", " ", " ".join(doc[i].get_textpage().get_text_range() for i in range(len(doc))))
    assert "сокращено, всего 4000 символов" in text
