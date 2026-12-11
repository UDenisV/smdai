from sqlalchemy import select, update

import samples
from conftest import ADMIN_PW, EXTERNAL
from smdai.db.models import Alert, AuditLog, Signature


def mark(client, headers, content, filename="clients.csv", **form):
    data = {"recipient": "Отдел продаж", "source_db": "crm_prod", **form}
    return client.post("/api/objects/mark", files={"file": (filename, content)}, data=data, headers=headers)


def db_session(client):
    return client.app.state.ctx.db.sessions()


def test_full_leak_investigation(client, officer):
    r = mark(client, officer, samples.csv_text().encode(), recipient="Иванов И.И., отдел продаж", export_session="EXP-42")
    assert r.status_code == 201, r.text
    obj = r.json()
    assert obj["signature"]["recipient"] == "Иванов И.И., отдел продаж"
    assert obj["signature"]["method"] == "zero_width"

    marked = client.get(f"/api/objects/{obj['id']}/download", headers=officer).content
    assert len(marked) == obj["size_marked"]

    # кусок выгрузки «всплыл» на форуме
    leaked = "\n".join(marked.decode().splitlines()[120:160])
    r = client.post("/api/incidents/verify", data={"text": leaked, "source_url": "https://forum.example/t/1"}, headers=officer)
    assert r.status_code == 201
    inc = r.json()
    assert inc["status"] == "confirmed"
    finding = inc["findings"][0]
    assert finding["recipient"] == "Иванов И.И., отдел продаж"
    assert finding["source_db"] == "crm_prod" and finding["export_session"] == "EXP-42"

    report = client.get(f"/api/incidents/{inc['id']}/report.json", headers=officer).json()
    assert report["verdict"]["leak_confirmed"] is True
    assert report["verdict"]["sources"][0]["export_session"] == "EXP-42"

    r = client.get(f"/api/incidents/{inc['id']}/report.pdf", headers=officer)
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF") and b"DejaVu" in r.content  # шрифт с кириллицей встроен

    events = [e["event"] for e in client.get("/api/audit", headers=officer).json()]
    assert {"mark", "download", "verify", "leak_confirmed", "report"} <= set(events)


def test_clean_data_not_attributed(client, officer):
    r = client.post("/api/incidents/verify", files={"file": ("x.csv", samples.csv_text().encode())}, headers=officer)
    assert r.json()["status"] == "not_found" and r.json()["findings"] == []


def test_two_recipients_are_distinguished(client, officer):
    src = samples.json_text().encode()
    a = mark(client, officer, src, "c.json", recipient="Подрядчик А", method="homoglyph").json()
    b = mark(client, officer, src, "c.json", recipient="Подрядчик Б", method="structure").json()
    leaked_b = client.get(f"/api/objects/{b['id']}/download", headers=officer).content
    inc = client.post("/api/incidents/verify", files={"file": ("leak.json", leaked_b)}, headers=officer).json()
    assert [f["recipient"] for f in inc["findings"]] == ["Подрядчик Б"]
    assert a["signature"]["code"] != b["signature"]["code"]


def test_remarking_requires_confirmation(client, officer):
    first = mark(client, officer, samples.sql_text().encode(), "dump.sql").json()
    marked = client.get(f"/api/objects/{first['id']}/download", headers=officer).content
    r = mark(client, officer, marked, "dump.sql")
    assert r.status_code == 409 and r.json()["signatures"][0]["id"] == first["signature"]["id"]
    assert mark(client, officer, marked, "dump.sql", force="true").status_code == 201


def test_input_validation(client, officer):
    assert mark(client, officer, b"PK\x03\x04", "report.xlsx").status_code == 422
    assert mark(client, officer, b'{"broken": ', "x.json").status_code == 422
    r = mark(client, officer, b"id,amount\n1,2\n", "tiny.csv", method="structure")
    assert r.status_code == 422 and "носителей" in r.json()["detail"]


def test_external_download_raises_alert(client, officer):
    obj = mark(client, officer, samples.csv_text().encode()).json()
    assert client.get(f"/api/objects/{obj['id']}/download", headers=officer).status_code == 200
    with db_session(client) as db:
        assert db.scalar(select(Alert).where(Alert.kind == "external_access")) is None

    ext = {**officer, **EXTERNAL}
    assert client.get(f"/api/objects/{obj['id']}/download", headers=ext).status_code == 200
    with db_session(client) as db:
        alert = db.scalar(select(Alert).where(Alert.kind == "external_access"))
        assert alert.details["ip"] == "203.0.113.77" and alert.details["object_id"] == obj["id"]


def test_whitelist_management(client, admin, officer):
    r = client.post("/api/admin/whitelist", json={"cidr": "203.0.113.0/24", "description": "Филиал"}, headers=admin)
    assert r.status_code == 201
    obj = mark(client, officer, samples.csv_text().encode()).json()
    client.get(f"/api/objects/{obj['id']}/download", headers={**officer, **EXTERNAL})
    with db_session(client) as db:
        assert db.scalar(select(Alert).where(Alert.kind == "external_access")) is None
    assert client.post("/api/admin/whitelist", json={"cidr": "not-an-ip"}, headers=admin).status_code == 422


def test_rbac_separation_of_duties(client, admin, officer):
    # администратор не выпускает маркированные объекты
    assert mark(client, admin, samples.csv_text().encode()).status_code == 403
    # офицер не управляет учётными записями
    assert client.get("/api/admin/users", headers=officer).status_code == 403
    assert client.post("/api/admin/registry/verify", headers=officer).status_code == 403
    # без токена — 401
    assert client.get("/api/objects").status_code == 401

    denied = client.get("/api/audit", params={"event": "access_denied"}, headers=admin).json()
    assert {d["username"] for d in denied} == {"admin", "officer"}
    kinds = [a["kind"] for a in client.get("/api/alerts", headers=admin).json()]
    assert kinds.count("access_denied") == 3


def test_bruteforce_lockout(client, admin):
    for _ in range(5):
        client.post("/api/auth/token", data={"username": "admin", "password": "wrong"})
    r = client.post("/api/auth/token", data={"username": "admin", "password": ADMIN_PW})
    assert r.status_code == 401 and "заблокирована" in r.json()["detail"]


def test_registry_and_audit_tampering_detected(client, admin, officer):
    obj = mark(client, officer, samples.csv_text().encode()).json()
    r = client.post("/api/admin/registry/verify", headers=admin).json()
    assert r["registry_ok"] and r["audit_ok"]

    with db_session(client) as db:
        # злоумышленник с доступом к БД «переписывает» получателя и заметает следы в журнале
        db.execute(update(Signature).values(recipient="Невиновный сотрудник"))
        db.execute(update(AuditLog).where(AuditLog.event == "mark").values(details={"recipient": "Невиновный"}))
        db.commit()

    r = client.post("/api/admin/registry/verify", headers=admin).json()
    assert not r["registry_ok"] and r["corrupted_signatures"] == [obj["signature"]["id"]]
    assert not r["audit_ok"] and r["broken_audit_records"]


def test_history_and_methods(client, officer):
    mark(client, officer, samples.csv_text().encode())
    mark(client, officer, samples.json_text().encode(), "c.json", method="structure")
    hist = client.get("/api/objects", headers=officer).json()
    assert [h["format"] for h in hist] == ["json", "csv"]
    r = client.post("/api/objects/analyze", files={"file": ("c.json", samples.json_text().encode())}, headers=officer)
    assert r.json()["capacity"]["structure"] > 112
