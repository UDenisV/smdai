"""Выгрузка из PostgreSQL с маркировкой и контрольными точками.

Тесты с реальной СУБД выполняются, если задана переменная окружения
SMDAI_TEST_PG_SOURCE=postgresql://user:password@host:port/dbname
(в этой базе создаются и удаляются тестовые таблицы).
"""

import codecs
import csv
import io
import json
import os
import re
from urllib.parse import urlparse

import psycopg
import pytest

import samples
from smdai.core.engine import MarkingEngine
from smdai.core.formats.base import DataFormat
from smdai.core.methods import Method
from smdai.core.signature import SignatureCodec
from smdai.services import exports

PG_URL = os.environ.get("SMDAI_TEST_PG_SOURCE")
needs_pg = pytest.mark.skipif(not PG_URL, reason="не задан SMDAI_TEST_PG_SOURCE")
ROWS = 120_000


# ---------------------------------------------------------------- без СУБД: непрерывность маркера между порциями


@pytest.mark.parametrize("method", list(Method))
@pytest.mark.parametrize("fmt", list(DataFormat))
def test_chunked_marking_forms_one_stream(fmt, method):
    engine = MarkingEngine(SignatureCodec(b"chunk-test-secret-0123456789abcdef"))
    code = engine.signatures.generate().code
    rows = [tuple(r.values()) for r in samples.rows(1000)]
    ser = exports.Serializer(fmt, "public", "clients", list(samples.rows(1)[0].keys()))
    out, offset, chosen = [], 0, method
    for i in range(0, len(rows), 150):  # порции по 150 строк
        first = i == 0
        text = (ser.header() if first else "") + ser.rows(rows[i : i + 150], first)
        chunk = engine.mark_chunk(text, fmt, code, chosen, offset, first)
        out.append(chunk.text)
        offset += chunk.carriers
    out.append(ser.footer())
    whole = "".join(out)
    if fmt is DataFormat.JSON:
        assert len(json.loads(whole)) == 1000
    elif fmt is DataFormat.CSV:
        assert len(list(csv.reader(io.StringIO(whole)))) == 1001
    found = [d for d in engine.detect_text(whole, fmt) if d.code == code]
    assert found and found[0].method is method
    if method is not Method.ZERO_WIDTH:
        # весь файл — единый поток: согласованность носителей полная
        assert max(d.agreement for d in found) == 1.0


# ---------------------------------------------------------------- с СУБД


@pytest.fixture(scope="module")
def pg():
    with psycopg.connect(PG_URL, autocommit=True) as conn:
        conn.execute("DROP TABLE IF EXISTS public.clients, public.events_nopk, crm.secret CASCADE")
        conn.execute("CREATE SCHEMA IF NOT EXISTS crm")
        conn.execute(
            """
            CREATE TABLE public.clients (
                id bigint PRIMARY KEY, full_name text, email text, city text, comment text,
                amount numeric(12, 2), created date, vip boolean)
            """
        )
        conn.execute(
            f"""
            INSERT INTO public.clients
            SELECT g,
                   (ARRAY['Иван Петров','Мария Сидорова','Olga Smith','Сергей Волков','Анна Козлова'])[g % 5 + 1],
                   'user' || g || '@example.com',
                   (ARRAY['Москва','Казань','Новосибирск','Санкт-Петербург'])[g % 4 + 1],
                   (ARRAY['Постоянный клиент, скидка 5%','Просил перезвонить после обеда','VIP customer since 2019'])[g % 3 + 1],
                   round((g * 37 % 100000) / 3.0, 2), DATE '2020-01-01' + g % 2000, g % 7 = 0
            FROM generate_series(1, {ROWS}) g
            """
        )
        conn.execute("CREATE TABLE public.events_nopk (msg text, payload jsonb, tags text[], at timestamptz)")
        conn.execute(
            """
            INSERT INTO public.events_nopk
            SELECT 'Событие номер ' || g || ' — вход пользователя в систему', jsonb_build_object('n', g, 'ok', g % 2 = 0),
                   ARRAY['a', 'b'], TIMESTAMPTZ '2026-01-01 00:00:00+03' + g * INTERVAL '1 minute'
            FROM generate_series(1, 3000) g
            """
        )
        conn.execute("CREATE TABLE crm.secret (id int PRIMARY KEY, note text)")
        conn.execute("INSERT INTO crm.secret VALUES (1, 'Совершенно секретно')")
        yield conn
        conn.execute("DROP TABLE IF EXISTS public.clients, public.events_nopk, crm.secret CASCADE")
        conn.execute("DROP SCHEMA IF EXISTS crm, restore CASCADE")


def source_body(**over):
    u = urlparse(PG_URL)
    body = dict(
        name="crm_prod", host=u.hostname, port=u.port or 5432, dbname=u.path.lstrip("/"),
        username=u.username, password=u.password, sslmode="disable", allowed_tables=["public.*"],
    )
    return body | over


@pytest.fixture
def source(client, admin, pg):
    r = client.post("/api/admin/sources", json=source_body(), headers=admin)
    assert r.status_code == 201, r.text
    return r.json()


def export(client, officer, source, **over):
    body = dict(source_id=source["id"], schema="public", table="clients", format="csv", recipient="Петров П.П., аналитика") | over
    return client.post("/api/exports", json=body, headers=officer)


@needs_pg
def test_source_check_and_catalog(client, admin, officer, source):
    r = client.post(f"/api/admin/sources/{source['id']}/check", headers=admin).json()
    assert r["ok"] and "PostgreSQL" in r["message"]

    bad = client.post("/api/admin/sources", json=source_body(name="bad", password="wrong"), headers=admin).json()
    r = client.post(f"/api/admin/sources/{bad['id']}/check", headers=admin).json()
    assert not r["ok"] and "пароль" in r["message"]
    assert "source_unavailable" in [a["kind"] for a in client.get("/api/alerts", headers=admin).json()]

    tables = {f"{t['schema']}.{t['name']}" for t in client.get(f"/api/sources/{source['id']}/tables", headers=officer).json()}
    assert {"public.clients", "public.events_nopk"} <= tables and "crm.secret" not in tables  # разрешено только public.*
    cols = client.get(f"/api/sources/{source['id']}/tables/public/clients/columns", headers=officer).json()
    assert [c["name"] for c in cols if c["is_key"]] == ["id"]

    # пароль в реестре хранится зашифрованным
    from smdai.db.models import DataSource

    with client.app.state.ctx.db.sessions() as db:
        assert source_body()["password"] not in db.get(DataSource, source["id"]).password_enc


@needs_pg
def test_large_export_with_checkpoints(client, officer, source):
    r = export(client, officer, source, method="structure", export_session="EXP-0412")
    assert r.status_code == 202, r.text
    job = client.get(f"/api/exports/{r.json()['id']}", headers=officer).json()
    assert job["status"] == "completed" and job["processed_rows"] == ROWS
    assert job["checkpoints_count"] == ROWS // 10_000

    raw = client.get(f"/api/objects/{job['data_object_id']}/download", headers=officer).content
    assert raw.startswith(codecs.BOM_UTF8)  # чтобы Excel распознал UTF-8
    data = raw.decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(data)))
    assert rows[0] == ["id", "full_name", "email", "city", "comment", "amount", "created", "vip"]
    assert len(rows) == ROWS + 1 and rows[1][:3] == ["1", "Мария Сидорова", "user1@example.com"]

    leak = "\n".join(data.splitlines()[70_000:70_400])
    inc = client.post("/api/incidents/verify", data={"text": leak}, headers=officer).json()
    f = inc["findings"][0]
    assert inc["status"] == "confirmed" and f["source_db"] == "crm_prod" and f["export_session"] == "EXP-0412"


@needs_pg
def test_resume_after_connection_loss(client, officer, source, monkeypatch):
    def drop_connection(job):
        if job.checkpoints_count == 3:
            raise psycopg.OperationalError("server closed the connection unexpectedly")

    monkeypatch.setattr(exports, "after_checkpoint", drop_connection)
    job = export(client, officer, source, method="homoglyph").json()
    assert job["status"] == "interrupted" and job["processed_rows"] == 30_000
    assert "Разрыв соединения" in job["error"]

    monkeypatch.setattr(exports, "after_checkpoint", None)
    job = client.post(f"/api/exports/{job['id']}/resume", headers=officer).json()
    assert job["status"] == "completed" and job["processed_rows"] == ROWS and job["resumed_count"] == 1

    raw = client.get(f"/api/objects/{job['data_object_id']}/download", headers=officer).content
    assert raw.count(codecs.BOM_UTF8) == 1 and raw.startswith(codecs.BOM_UTF8)  # возобновление не дублирует BOM
    data = raw.decode("utf-8-sig")
    ids = [int(r[0]) for r in list(csv.reader(io.StringIO(data)))[1:]]
    assert ids == list(range(1, ROWS + 1))  # ни пропусков, ни дублей
    inc = client.post("/api/incidents/verify", files={"file": ("leak.csv", data[:2_000_000].encode())}, headers=officer).json()
    assert inc["status"] == "confirmed"
    events = [e["event"] for e in client.get("/api/audit", headers=officer).json()]
    assert {"export_started", "export_interrupted", "export_resumed", "mark"} <= set(events)


@needs_pg
def test_json_export_without_primary_key(client, officer, source):
    job = export(client, officer, source, table="events_nopk", format="json").json()
    assert job["status"] == "completed", job["error"]
    data = client.get(f"/api/objects/{job['data_object_id']}/download", headers=officer).content
    items = json.loads(data)
    assert len(items) == 3000 and items[0]["payload"] == {"n": 1, "ok": False} and items[0]["tags"] == ["a", "b"]
    inc = client.post("/api/incidents/verify", files={"file": ("leak.json", data)}, headers=officer).json()
    assert inc["status"] == "confirmed"


@needs_pg
def test_sql_export_loads_back_identically(client, officer, source, pg):
    job = export(client, officer, source, format="sql", method="structure", columns=["id", "full_name", "city", "amount"]).json()
    assert job["status"] == "completed", job["error"]
    dump = client.get(f"/api/objects/{job['data_object_id']}/download", headers=officer).content.decode()
    pg.execute("DROP SCHEMA IF EXISTS restore CASCADE")
    pg.execute("CREATE SCHEMA restore")
    pg.execute("CREATE TABLE restore.clients (id bigint PRIMARY KEY, full_name text, city text, amount numeric(12, 2))")
    with pg.transaction():
        pg.execute(dump.replace("INSERT INTO public.clients", "INSERT INTO restore.clients"))
    diff = pg.execute(
        "SELECT count(*) FROM (SELECT id, full_name, city, amount FROM public.clients "
        "EXCEPT SELECT * FROM restore.clients) d"
    ).fetchone()[0]
    assert diff == 0  # маркированный дамп загружается в PostgreSQL без изменения данных


@needs_pg
def test_export_through_web_ui(client, officer_web, admin_web, pg, monkeypatch):
    a, ahx = admin_web
    u = urlparse(PG_URL)
    form = dict(name="billing", host=u.hostname, port=str(u.port), dbname=u.path.lstrip("/"),
                username=u.username, password=u.password, sslmode="disable", allowed_tables="public.clients")
    r = a.post("/admin/sources", data=form, headers=ahx)
    assert "Подключение успешно" in r.text
    assert "доступен" in a.get("/admin/system").text
    source_id = re.search(r'/admin/sources/(\d+)/check', r.text).group(1)

    b, hx = officer_web
    assert "billing" in b.get("/export").text
    r = b.get(f"/export/tables?source_id={source_id}", headers=hx)
    assert "public.clients" in r.text and "events_nopk" not in r.text
    r = b.get(f"/export/columns?source_id={source_id}&table=public.clients", headers=hx)
    assert 'value="full_name"' in r.text

    def drop_connection(job):
        if job.checkpoints_count == 2:
            raise psycopg.OperationalError("connection reset")

    monkeypatch.setattr(exports, "after_checkpoint", drop_connection)
    data = {"source_id": source_id, "table": "public.clients", "columns": ["id", "full_name", "city"],
            "format": "json", "method": "", "recipient": "Сидоров С.С., бухгалтерия"}
    r = b.post("/export", data=data, headers=hx)
    assert "Выгрузка прервана" in r.text and "Возобновить" in r.text
    job_id = re.search(r'/export/jobs/([0-9a-f-]{36})/resume', r.text).group(1)

    monkeypatch.setattr(exports, "after_checkpoint", None)
    r = b.post(f"/export/jobs/{job_id}/resume", headers=hx)
    assert "Выгрузка завершена" in r.text
    object_id = re.search(r"/api/objects/([0-9a-f-]{36})/download", r.text).group(1)
    items = json.loads(b.get(f"/api/objects/{object_id}/download").content)
    assert len(items) == ROWS and list(items[0]) == ["id", "full_name", "city"]
    assert "Выгрузка возобновлена" in b.get("/audit").text



@needs_pg
def test_export_access_control(client, admin, officer, source):
    assert export(client, officer, source, table="secret", schema="crm").status_code == 422
    assert export(client, admin, source).status_code == 403
    assert client.post("/api/admin/sources", json=source_body(name="x"), headers=officer).status_code == 403
    assert export(client, officer, source, recipient=" ").status_code == 422
