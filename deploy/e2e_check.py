"""Сквозная проверка системы СМДАИ (все функции обеих ролей).

    python deploy/e2e_check.py                              # на временном стенде (по умолчанию)
    python deploy/e2e_check.py --keep                       # стенд не удаляется после проверки
    python deploy/e2e_check.py --url https://localhost:8443 # на уже развёрнутом стенде

По умолчанию поднимает отдельный временный стенд (docker compose -p smdai-e2e,
порты 9443/9080, собственные тома), заполняет его демонстрационной историей
(smdai.cli demo-seed), проверяет через HTTPS и браузер Edge (Playwright) и
удаляет вместе с томами — рабочий стенд не затрагивается.

С --url проверка создаёт на указанном стенде тестовые объекты и учётные
записи e2e_*: используйте это только для тестовых установок.
Кроме функций проверяется отсутствие «кракозябр» во всех страницах, файлах и отчётах.

Пароли: admin — SMDAI_BOOTSTRAP_ADMIN_PASSWORD из .env (или SMDAI_E2E_ADMIN_PASSWORD),
officer — Officer-password-1 (создаётся demo-seed).
"""

from __future__ import annotations

import argparse
import atexit
import codecs
import csv
import io
import json
import os
import re
import ssl
import sys
import subprocess
import tarfile
import tempfile
import time
import traceback
import urllib.parse
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
RUN = time.strftime("%H%M%S")

cli = argparse.ArgumentParser(description="Сквозная проверка СМДАИ")
cli.add_argument("--url", help="проверить уже развёрнутый стенд (иначе поднимается временный)")
cli.add_argument("--keep", action="store_true", help="не удалять временный стенд после проверки")
args = cli.parse_args()


def _env_file(key: str) -> str | None:
    env = ROOT / ".env"
    if env.exists():
        for line in env.read_text(encoding="utf-8-sig").splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip()
    return None


ADMIN_PW = os.environ.get("SMDAI_E2E_ADMIN_PASSWORD") or _env_file("SMDAI_BOOTSTRAP_ADMIN_PASSWORD") or "Admin-password-1"
OFFICER_PW = os.environ.get("SMDAI_E2E_OFFICER_PASSWORD", "Officer-password-1")

# ---------------------------------------------------------------- временный стенд
PROJECT = "smdai-e2e"
ISOLATED = not args.url
STAND_ENV = {**os.environ, "SMDAI_HTTPS_PORT": "9443", "SMDAI_HTTP_PORT": "9080"}


def compose(*cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    r = subprocess.run(["docker", "compose", "-p", PROJECT, "--profile", "demo", *cmd], cwd=ROOT, env=STAND_ENV,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and r.returncode != 0:
        raise SystemExit(f"docker compose {' '.join(cmd)}: код {r.returncode}\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    return r


def teardown() -> None:
    if any(not ok for _, _, ok, _ in results):
        # журнал приложения временного стенда — для разбора сбоев (стенд сейчас будет удалён)
        log = compose("logs", "--no-color", "--timestamps", "app", check=False).stdout
        (ROOT / "deploy" / "e2e_app.log").write_text(log, encoding="utf-8")
        print("Журнал приложения сохранён: deploy/e2e_app.log")
    if args.keep:
        print(f"\nВременный стенд оставлен: https://localhost:9443 (удалить: docker compose -p {PROJECT} --profile demo down -v)")
        return
    compose("down", "-v", check=False)
    print("\nВременный стенд удалён")


if ISOLATED:
    print("Подготовка временного стенда smdai-e2e (порты 9443/9080)…", flush=True)
    t0 = time.perf_counter()
    compose("down", "-v", check=False)  # остатки прошлого запуска
    atexit.register(teardown)
    compose("up", "-d", "--build", "--wait", "db", "app", "nginx", "demo-db")
    for _ in range(120):  # демо-СУБД заполняет 200 000 строк при первом запуске
        r = compose("exec", "-T", "demo-db", "psql", "-U", "crm_owner", "-d", "crm", "-tAc",
                    "SELECT count(*) FROM pg_roles WHERE rolname = 'smdai_reader'", check=False)
        if r.stdout.strip() == "1":
            break
        time.sleep(1)
    time.sleep(3)  # после инициализации PostgreSQL перезапускается
    seed = compose("exec", "-T", "app", "python", "-m", "smdai.cli", "demo-seed")
    print("  " + seed.stdout.strip().splitlines()[-1], flush=True)
    ca = Path(tempfile.mkdtemp()) / "ca.crt"
    compose("cp", "certs:/certs/ca.crt", str(ca))
    BASE, HTTP_BASE = "https://localhost:9443", "http://localhost:9080"
    tls = ssl.create_default_context(cafile=str(ca))
    print(f"  стенд готов за {time.perf_counter() - t0:.0f} с", flush=True)
else:
    BASE = args.url.rstrip("/")
    HTTP_BASE = BASE.replace("https://", "http://").replace(":8443", ":8080")
    tls = ssl.create_default_context()  # системное хранилище Windows (УЦ стенда установлен)

# UTF-8, прочитанный как Windows-1251 («РџСЂРёРІРµС‚»), как Latin-1 («ÐŸÑ€Ð¸»), символы замены
MOJIBAKE = re.compile(
    r"(?:[РС][Ѐ-Џѐ-џ -¿‐-›№]){3,}|(?:[ÐÑ][\u0080-¿]){2,}|�|\?{4,}"
)

results: list[tuple[str, str, bool, str]] = []
section = ""


def check(name: str):
    def wrap(fn):
        try:
            detail = fn() or ""
            results.append((section, name, True, str(detail)))
            print(f"  ✔ {name}{' — ' + str(detail) if detail else ''}", flush=True)
        except Exception as e:  # noqa: BLE001 — сбой одной проверки не останавливает остальные
            msg = f"{type(e).__name__}: {e}" if not isinstance(e, AssertionError) else str(e) or "условие не выполнено"
            results.append((section, name, False, msg))
            print(f"  ✘ {name} — {msg}", flush=True)
            if os.environ.get("SMDAI_E2E_TRACE"):
                traceback.print_exc()
        return fn

    return wrap


def begin(title: str) -> None:
    global section
    section = title
    print(f"\n{title}", flush=True)


def clean(text: str, where: str) -> None:
    m = MOJIBAKE.search(text)
    assert m is None, f"кракозябры в «{where}»: …{text[max(0, m.start() - 30):m.end() + 30]!r}…"


assert MOJIBAKE.search("Привет, мир".encode().decode("cp1251"))
assert MOJIBAKE.search("Привет".encode().decode("latin-1"))
assert not MOJIBAKE.search("Съешь же ещё этих мягких французских булок, да выпей чаю. Ёлка, «кавычки», № 5 — тире")


def api_client(user: str, password: str) -> httpx.Client:
    c = httpx.Client(base_url=BASE, verify=tls, timeout=180)
    r = c.post("/api/auth/token", data={"username": user, "password": password})
    assert r.status_code == 200, f"вход {user}: {r.status_code} {r.text}"
    c.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    return c


def web_client(user: str, password: str) -> tuple[httpx.Client, dict]:
    c = httpx.Client(base_url=BASE, verify=tls, timeout=180, follow_redirects=False)
    r = c.post("/login", data={"username": user, "password": password, "next": "/"})
    assert r.status_code == 303, f"вход через форму {user}: {r.status_code}"
    csrf = re.search(r'"X-CSRF-Token": "([0-9a-f]+)"', c.get("/").text).group(1)
    return c, {"X-CSRF-Token": csrf, "HX-Request": "true"}


def fragment(text: str, start: int = 100, n: int = 40) -> str:
    return "\n".join(text.splitlines()[start:start + n])


def verify_text(c: httpx.Client, text: str) -> dict:
    r = c.post("/api/incidents/verify", data={"text": text})
    assert r.status_code == 201, r.text
    return r.json()


def attributed(inc: dict, recipient: str) -> str:
    assert inc["status"] == "confirmed", f"утечка не подтверждена: {inc['status']}"
    names = [f.get("recipient") for f in inc["findings"] if f.get("registered")]
    assert recipient in names, f"получатель {names}, ожидался «{recipient}»"
    return f"атрибутировано «{recipient}»"


def content_filename(resp: httpx.Response) -> str:
    cd = resp.headers.get("content-disposition", "")
    m = re.search(r"filename\*=utf-8''([^;]+)", cd, re.I)
    if m:
        return urllib.parse.unquote(m.group(1))
    m = re.search(r'filename="?([^";]+)"?', cd)
    return m.group(1) if m else ""


def mark(c: httpx.Client, filename: str, data: bytes, recipient: str, method: str = "", **extra) -> httpx.Response:
    form = {"recipient": recipient, "source_db": "e2e", "method": method, **extra}
    return c.post("/api/objects/mark", files={"file": (filename, data)}, data={k: v for k, v in form.items() if v != ""})


def download(c: httpx.Client, object_id: str) -> httpx.Response:
    r = c.get(f"/api/objects/{object_id}/download")
    assert r.status_code == 200, f"скачивание: {r.status_code}"
    return r


# =====================================================================
admin = api_client("admin", ADMIN_PW)
officer = api_client("officer", OFFICER_PW)
state: dict = {}

begin("1. Доступность и вход")


@check("Сервер отвечает по HTTPS")
def _():
    r = httpx.get(BASE + "/api/health", verify=tls)
    assert r.json()["status"] == "ok"
    return r.json()["version"]


@check("HTTP перенаправляется на HTTPS")
def _():
    r = httpx.get(HTTP_BASE + "/login", follow_redirects=False)
    assert r.status_code in (301, 302, 307, 308) and r.headers["location"].startswith("https://"), r.status_code


@check("Неверный пароль отклоняется с понятным сообщением")
def _():
    r = httpx.post(BASE + "/api/auth/token", data={"username": "officer", "password": "wrong-password-1"}, verify=tls)
    assert r.status_code == 401
    clean(r.text, "ответ входа")
    return r.json()["detail"]


@check("Вход через форму: cookie HttpOnly, Secure, SameSite=Strict")
def _():
    c = httpx.Client(base_url=BASE, verify=tls, follow_redirects=False)
    r = c.post("/login", data={"username": "officer", "password": OFFICER_PW, "next": "/"})
    cookie = r.headers.get("set-cookie", "").lower()
    assert r.status_code == 303 and "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie, cookie


@check("Изменяющий запрос без CSRF-токена отклоняется")
def _():
    c, _ = web_client("officer", OFFICER_PW)
    r = c.post("/verify", data={"text": "x"})
    assert r.status_code == 403, r.status_code


@check("Блокировка после 5 неудачных попыток и разблокировка администратором")
def _():
    name = f"e2e_lock_{RUN}"
    r = admin.post("/api/admin/users", json={"username": name, "full_name": "Проверка блокировки", "password": "Lock-password-1", "role": "officer"})
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    state["temp_users"] = [uid]
    for _ in range(5):
        httpx.post(BASE + "/api/auth/token", data={"username": name, "password": "bad-password-1"}, verify=tls)
    r = httpx.post(BASE + "/api/auth/token", data={"username": name, "password": "Lock-password-1"}, verify=tls)
    assert r.status_code == 401 and "заблокирован" in r.json()["detail"], r.text
    admin.patch(f"/api/admin/users/{uid}", json={"is_active": True})
    r = httpx.post(BASE + "/api/auth/token", data={"username": name, "password": "Lock-password-1"}, verify=tls)
    assert r.status_code == 200, r.text


begin("2. Разграничение доступа (RBAC)")


@check("Офицеру недоступно администрирование, администратору — маркировка")
def _():
    assert officer.get("/api/admin/users").status_code == 403
    assert officer.get("/api/admin/backups").status_code == 403
    assert admin.post("/api/objects/mark", files={"file": ("a.csv", b"a\n1\n")}, data={"recipient": "x"}).status_code == 403
    assert admin.post("/api/incidents/verify", data={"text": "x"}).status_code == 403


@check("Отказ в доступе фиксируется в журнале и оповещении")
def _():
    events = admin.get("/api/audit", params={"event": "access_denied", "limit": 5}).json()
    alerts = admin.get("/api/alerts", params={"limit": 20}).json()
    assert events and any(a["kind"] == "access_denied" for a in alerts)


@check("Веб-страницы закрыты по ролям")
def _():
    o, _ = web_client("officer", OFFICER_PW)
    a, _ = web_client("admin", ADMIN_PW)
    denied = [p for p in ("/admin/users", "/admin/sources", "/admin/policies", "/admin/whitelist", "/admin/system", "/admin/maintenance") if o.get(p).status_code != 403]
    denied += [p for p in ("/mark", "/export", "/verify") if a.get(p).status_code != 403]
    assert not denied, f"доступны без права: {denied}"


begin("3. Учётные записи и белый список")


@check("Создание, смена роли и пароля, деактивация")
def _():
    name = f"e2e_user_{RUN}"
    r = admin.post("/api/admin/users", json={"username": name, "full_name": "Тестовый Офицер Ёлкин", "password": "User-password-1", "role": "officer"})
    assert r.status_code == 201, r.text
    u = r.json()
    state["temp_users"].append(u["id"])
    assert u["full_name"] == "Тестовый Офицер Ёлкин"
    assert admin.post("/api/admin/users", json={"username": name, "full_name": "", "password": "User-password-1", "role": "officer"}).status_code == 409
    weak = admin.patch(f"/api/admin/users/{u['id']}", json={"password": "short"})
    assert weak.status_code == 422 and "10 символов" in weak.text
    assert admin.patch(f"/api/admin/users/{u['id']}", json={"role": "admin"}).json()["role"] == "admin"
    admin.patch(f"/api/admin/users/{u['id']}", json={"is_active": False})
    r = httpx.post(BASE + "/api/auth/token", data={"username": name, "password": "User-password-1"}, verify=tls)
    assert r.status_code == 401


@check("Белый список: проверка формата, добавление, удаление")
def _():
    assert admin.post("/api/admin/whitelist", json={"cidr": "300.1.1.1/8", "description": "x"}).status_code == 422
    r = admin.post("/api/admin/whitelist", json={"cidr": "198.51.100.7", "description": "Филиал e2e"})
    assert r.status_code == 201 and r.json()["cidr"] == "198.51.100.7/32", r.text
    assert admin.delete(f"/api/admin/whitelist/{r.json()['id']}").status_code == 204


begin("4. Маркировка файлов: форматы × методы")

SOURCES = {
    "csv": (EXAMPLES / "clients.csv").read_bytes(),
    "json": (EXAMPLES / "clients.json").read_bytes(),
    "sql": (EXAMPLES / "clients.sql").read_bytes(),
}


def assert_same_structure(fmt: str, original: bytes, marked: bytes) -> None:
    o = codecs.decode(original, "utf-8-sig")
    m = codecs.decode(marked, "utf-8-sig")
    if fmt == "csv":
        ro, rm = list(csv.reader(io.StringIO(o))), list(csv.reader(io.StringIO(m)))
        assert len(ro) == len(rm) and all(len(a) == len(b) for a, b in zip(ro, rm)), "структура CSV изменилась"
        assert [r[0] for r in ro] == [r[0] for r in rm], "ключевой столбец изменился"
    elif fmt == "json":
        jo, jm = json.loads(o), json.loads(m)
        assert len(jo["clients"]) == len(jm["clients"]) and jo["clients"][5]["id"] == jm["clients"][5]["id"]
    else:
        assert o.count("INSERT INTO") == m.count("INSERT INTO")


for fmt in ("csv", "json", "sql"):
    for method in ("", "zero_width", "structure", "homoglyph"):
        title = {"": "автовыбор", "zero_width": "невидимые символы", "structure": "структура", "homoglyph": "гомоглифы"}[method]

        @check(f"{fmt.upper()}, {title}: маркировка → выдача → утечка 40 записей → атрибуция")
        def _(fmt=fmt, method=method, title=title):
            recipient = f"Получатель {fmt}/{title} {RUN}"
            r = mark(officer, f"clients.{fmt}", SOURCES[fmt], recipient, method)
            assert r.status_code == 201, r.text
            obj = r.json()
            body = download(officer, obj["id"]).content
            assert_same_structure(fmt, SOURCES[fmt], body)
            text = body.decode("utf-8-sig")
            clean(text, f"маркированный {fmt}")
            # 40 записей: в CSV и SQL это 40 строк, в JSON с отступами — 360 (запись занимает 9 строк)
            leak = fragment(text, 900, 360) if fmt == "json" else fragment(text)
            return attributed(verify_text(officer, leak), recipient) + f", метод {obj['signature']['method']}"


begin("5. Кодировки и имена файлов")


@check("CSV с BOM: метка сохраняется (Excel открывает без кракозябр)")
def _():
    r = mark(officer, "bom.csv", SOURCES["csv"], f"BOM {RUN}")
    body = download(officer, r.json()["id"]).content
    assert SOURCES["csv"].startswith(codecs.BOM_UTF8) and body.startswith(codecs.BOM_UTF8)


@check("Windows-1251, автовыбор: файл остаётся в 1251 и атрибутируется")
def _():
    src = SOURCES["csv"].decode("utf-8-sig").encode("cp1251")
    r = mark(officer, "cp1251.csv", src, f"Кодировка 1251 {RUN}")
    assert r.status_code == 201, r.text
    body = download(officer, r.json()["id"]).content
    text = body.decode("cp1251")  # не должно падать
    clean(text, "маркированный CSV в 1251")
    leak = fragment(text).encode("cp1251")
    inc = officer.post("/api/incidents/verify", files={"file": ("leak.csv", leak)}).json()
    return attributed(inc, f"Кодировка 1251 {RUN}") + f", метод {r.json()['signature']['method']}"


@check("UTF-16 (Excel «Текст в Юникоде»): маркировка и атрибуция")
def _():
    src = codecs.BOM_UTF16_LE + SOURCES["csv"].decode("utf-8-sig").encode("utf-16-le")
    r = mark(officer, "unicode.csv", src, f"UTF-16 {RUN}")
    assert r.status_code == 201, r.text
    body = download(officer, r.json()["id"]).content
    assert body.startswith(codecs.BOM_UTF16_LE)
    leak = codecs.BOM_UTF16_LE + fragment(body[2:].decode("utf-16-le")).encode("utf-16-le")
    inc = officer.post("/api/incidents/verify", files={"file": ("leak.csv", leak)}).json()
    return attributed(inc, f"UTF-16 {RUN}")


@check("Кириллическое имя файла сохраняется при выдаче")
def _():
    name = "Клиенты — выгрузка №1.csv"
    r = mark(officer, name, SOURCES["csv"], f"Имя файла {RUN}")
    assert r.status_code == 201, r.text
    got = content_filename(download(officer, r.json()["id"]))
    assert got == name, f"получено имя {got!r}"


@check("Ошибки формата понятны: неподдерживаемый тип, пустой, битый JSON, слишком мало данных")
def _():
    msgs = []
    for fname, data in (("doc.txt", b"text"), ("empty.csv", b""), ("bad.json", b'{"a": [1, 2'), ("tiny.csv", b"id\n1\n")):
        r = mark(officer, fname, data, "x")
        assert r.status_code == 422, f"{fname}: {r.status_code} {r.text}"
        clean(r.text, fname)
        msgs.append(r.json()["detail"][:60])
    return "; ".join(msgs)


begin("6. Повторная маркировка и верификация")


@check("Повторная маркировка требует подтверждения, с подтверждением — выполняется")
def _():
    first = mark(officer, "again.json", SOURCES["json"], f"Первый {RUN}").json()
    marked = download(officer, first["id"]).content
    r = mark(officer, "again.json", marked, f"Второй {RUN}")
    assert r.status_code == 409, r.status_code
    clean(r.text, "ответ 409")
    r = mark(officer, "again.json", marked, f"Второй {RUN}", force="true")
    assert r.status_code == 201, r.text


@check("Два получателя одного файла различаются")
def _():
    a = mark(officer, "two.csv", SOURCES["csv"], f"Сотрудник А {RUN}").json()
    b = mark(officer, "two.csv", SOURCES["csv"], f"Сотрудник Б {RUN}").json()
    ta, tb = (download(officer, x["id"]).content.decode("utf-8-sig") for x in (a, b))
    attributed(verify_text(officer, fragment(ta, 200)), f"Сотрудник А {RUN}")
    inc = verify_text(officer, fragment(tb, 50))
    names = {f["recipient"] for f in inc["findings"] if f.get("registered")}
    assert names == {f"Сотрудник Б {RUN}"}, names
    state["incident"] = inc["id"]
    state["incident_recipient"] = f"Сотрудник Б {RUN}"


@check("Чистые данные не атрибутируются")
def _():
    inc = officer.post("/api/incidents/verify", files={"file": ("clean.csv", SOURCES["csv"])}).json()
    assert inc["status"] == "not_found" and not inc["findings"], inc["status"]


begin("7. Отчёты")


@check("JSON-отчёт: кириллица без искажений")
def _():
    r = officer.get(f"/api/incidents/{state['incident']}/report.json")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/json")
    clean(r.text, "JSON-отчёт")
    assert state["incident_recipient"] in r.text and r.json()["verdict"]["leak_confirmed"] is True


@check("PDF-заключение: кириллица извлекается из текста документа")
def _():
    import pypdfium2

    r = officer.get(f"/api/incidents/{state['incident']}/report.pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    pdf = pypdfium2.PdfDocument(r.content)
    text = "\n".join(pdf[i].get_textpage().get_text_range() for i in range(len(pdf)))
    clean(text, "PDF")
    assert state["incident_recipient"] in text.replace("\r", "").replace("\n", " "), "получатель не найден в тексте PDF"
    return f"{len(pdf)} стр."


begin("8. Журнал, история, оповещения, периметр")


@check("История и журнал содержат операции, фильтры работают")
def _():
    objs = officer.get("/api/objects", params={"limit": 200}).json()
    assert any(o["signature"] and RUN in o["signature"]["recipient"] for o in objs)
    for ev in ("mark", "download", "verify", "leak_confirmed", "report"):
        assert officer.get("/api/audit", params={"event": ev, "limit": 1}).json(), f"нет событий {ev}"
    clean(json.dumps(officer.get("/api/audit", params={"limit": 200}).json(), ensure_ascii=False), "журнал")


@check("Выдача объекта на адрес вне белого списка вызывает оповещение")
def _():
    entries = admin.get("/api/admin/whitelist").json()
    docker_net = next((e for e in entries if e["cidr"] == "172.16.0.0/12"), None)
    assert docker_net, "в белом списке нет 172.16.0.0/12 (сеть Docker)"
    obj = mark(officer, "perimeter.csv", SOURCES["csv"], f"Периметр {RUN}").json()
    before = {a["id"] for a in admin.get("/api/alerts", params={"limit": 200}).json()}
    admin.delete(f"/api/admin/whitelist/{docker_net['id']}")
    try:
        download(officer, obj["id"])
    finally:
        admin.post("/api/admin/whitelist", json={"cidr": docker_net["cidr"], "description": docker_net["description"]})
    new = [a for a in admin.get("/api/alerts", params={"limit": 200}).json() if a["id"] not in before]
    assert any(a["kind"] == "external_access" for a in new), [a["kind"] for a in new]
    return "белый список восстановлен"


@check("Оповещение подтверждается")
def _():
    alert = officer.get("/api/alerts", params={"unacknowledged": True, "limit": 1}).json()[0]
    assert officer.post(f"/api/alerts/{alert['id']}/ack").json()["acknowledged"] is True


begin("9. Политики маркировки")


@check("Правило-исключение: столбец email не изменяется, маркер на месте")
def _():
    original = admin.get("/api/admin/policies").json()
    rules = original["rules"] + [{"title": "e2e: email не маркировать", "kind": "column", "syntax": "glob", "pattern": "email", "action": "exclude", "enabled": True}]
    r = admin.put("/api/admin/policies", json={"rules": rules, "comment": "e2e: проверка исключения"})
    assert r.status_code == 200, r.text
    try:
        obj = mark(officer, "policy.csv", SOURCES["csv"], f"Политика {RUN}", "homoglyph").json()
        body = download(officer, obj["id"]).content.decode("utf-8-sig")
    finally:
        admin.put("/api/admin/policies", json={"rules": original["rules"], "comment": "e2e: восстановление правил"})
    src_rows = list(csv.reader(io.StringIO(SOURCES["csv"].decode("utf-8-sig"))))
    rows = list(csv.reader(io.StringIO(body)))
    col = src_rows[0].index("email")
    assert [r[col] for r in rows] == [r[col] for r in src_rows], "значения email изменены"
    attributed(verify_text(officer, fragment(body)), f"Политика {RUN}")
    return f"версия {r.json()['version']}, правила восстановлены"


@check("Проверка значений по правилам (веб)")
def _():
    a, h = web_client("admin", ADMIN_PW)
    r = a.post("/admin/policies/test", data={"column": "email", "values": "ivanov@example.com\n+7 (912) 345-67-89"}, headers=h)
    assert r.status_code == 200
    clean(r.text, "проверка правил")


begin("10. Источники данных и выгрузка из СУБД")


@check("Ошибочные подключения дают понятные сообщения")
def _():
    a, h = web_client("admin", ADMIN_PW)
    out = []
    for host, user, pw, expect in (("demo-db", "smdai_reader", "wrong-pass", "Неверное имя пользователя или пароль"),
                                   ("no-such-host.invalid", "u", "p", "Сервер не найден")):
        r = a.post("/admin/sources", data={"name": f"e2e_{host[:8]}_{RUN}", "host": host, "port": "5432", "dbname": "crm",
                                            "username": user, "password": pw, "sslmode": "disable", "allowed_tables": ""}, headers=h)
        clean(r.text, "ошибка подключения")
        assert expect in r.text, f"нет сообщения «{expect}»"
        out.append(expect)
    # нерабочие тестовые источники отключаются (удаление проверяется в разделе 13)
    for s in admin.get("/api/admin/sources").json():
        if s["name"].startswith("e2e_"):
            admin.patch(f"/api/admin/sources/{s['id']}", json={"is_active": False})
    return "; ".join(out)


@check("Демо-источник доступен, каталог таблиц и столбцов")
def _():
    src = next(s for s in admin.get("/api/admin/sources").json() if s["name"] == "crm_demo")
    r = admin.post(f"/api/admin/sources/{src['id']}/check").json()
    assert r["ok"], r["message"]
    state["source"] = src["id"]
    tables = [t["schema"] + "." + t["name"] for t in officer.get(f"/api/sources/{src['id']}/tables").json()]
    cols = [c["name"] for c in officer.get(f"/api/sources/{src['id']}/tables/crm/contracts/columns").json()]
    assert "crm.contracts" in tables and "subject" in cols
    return f"{r['message']}; таблицы: {', '.join(tables)}"


def run_export(fmt: str, method: str | None, columns: list[str] | None = None) -> tuple[dict, bytes]:
    body = {"source_id": state["source"], "schema": "crm", "table": "contracts", "format": fmt, "recipient": f"Выгрузка {fmt} {RUN}"}
    if method:
        body["method"] = method
    if columns:
        body["columns"] = columns
    r = officer.post("/api/exports", json=body)
    assert r.status_code == 202, r.text
    job = r.json()
    for _ in range(240):
        job = officer.get(f"/api/exports/{job['id']}").json()
        if job["status"] not in ("pending", "running"):
            break
        time.sleep(0.5)
    assert job["status"] == "completed", f"{job['status']}: {job['error']}"
    return job, download(officer, job["data_object_id"]).content


@check("Выгрузка CSV: BOM, кириллица, все строки, атрибуция")
def _():
    job, raw = run_export("csv", None)
    assert raw.startswith(codecs.BOM_UTF8)
    text = raw.decode("utf-8-sig")
    clean(text, "выгрузка CSV")
    assert len(text.splitlines()) == job["total_rows"] + 1
    return attributed(verify_text(officer, fragment(text, 5000)), f"Выгрузка csv {RUN}")


@check("Выгрузка JSON (гомоглифы, выбранные столбцы): корректный JSON, атрибуция")
def _():
    job, raw = run_export("json", "homoglyph", ["id", "number", "subject"])
    items = json.loads(raw)
    assert len(items) == job["total_rows"] and set(items[0]) == {"id", "number", "subject"}
    clean(raw.decode(), "выгрузка JSON")
    return attributed(verify_text(officer, fragment(raw.decode(), 3000, 60)), f"Выгрузка json {RUN}")


@check("Выгрузка SQL (структура): INSERT на каждую строку, атрибуция")
def _():
    job, raw = run_export("sql", "structure")
    text = raw.decode()
    clean(text, "выгрузка SQL")
    assert text.count("INSERT INTO") == job["total_rows"]
    return attributed(verify_text(officer, fragment(text, 7000, 200)), f"Выгрузка sql {RUN}")


begin("11. Администрирование и обслуживание")


@check("Проверка целостности реестра и журнала")
def _():
    r = admin.post("/api/admin/registry/verify").json()
    assert r["registry_ok"] and r["audit_ok"], r
    # ни одна проверка за всё время (в т. ч. при заполнении демо-данными) не находила нарушений
    false_alarms = [a["message"] for a in admin.get("/api/alerts", params={"limit": 1000}).json() if a["kind"] == "registry_integrity"]
    assert not false_alarms, f"оповещения о нарушении целостности: {false_alarms[:2]}"
    return f"сигнатур {r['signatures_total']}, записей журнала {r['audit_records_total']}"


@check("Регламентные задания выполняются вручную")
def _():
    out = []
    for name in ("source_check", "integrity", "cleanup"):
        r = admin.post(f"/api/admin/maintenance/tasks/{name}/run").json()
        assert r["ok"], f"{name}: {r['message']}"
        clean(r["message"], name)
        out.append(name)
    return ", ".join(out)


@check("Резервная копия: создание, подпись, содержимое без искажений")
def _():
    r = admin.post("/api/admin/backups")
    assert r.status_code == 201, r.text
    name = admin.get("/api/admin/backups").json()[0]["name"]
    raw = admin.get(f"/api/admin/backups/{name}").content
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        names = tar.getnames()
        sigs = tar.extractfile("tables/signatures.jsonl").read().decode()
        config = json.loads(tar.extractfile("config.json").read())
    assert "manifest.sig" in names and RUN in sigs
    clean(sigs, "копия: сигнатуры")
    assert "mark_secret" not in config and "jwt_secret" not in config, "секреты попали в копию"
    return name


begin("12. Веб-интерфейс")

PAGES_ADMIN = ["/", "/admin/users", "/admin/sources", "/admin/policies", "/admin/whitelist", "/admin/system",
               "/admin/maintenance", "/audit", "/alerts", "/history", "/history?tab=incidents", "/help"]
PAGES_OFFICER = ["/", "/mark", "/export", "/verify", "/history", "/history?tab=incidents", "/audit", "/alerts", "/help"]


@check("Все страницы открываются без ошибок кодировки")
def _():
    n = 0
    for user, pw, pages in (("admin", ADMIN_PW, PAGES_ADMIN), ("officer", OFFICER_PW, PAGES_OFFICER)):
        c, _ = web_client(user, pw)
        obj = officer.get("/api/objects", params={"limit": 1}).json()[0]["id"]
        extra = [f"/objects/{obj}", f"/incidents/{state['incident']}"]
        for p in pages + extra:
            r = c.get(p)
            assert r.status_code == 200, f"{user} {p}: {r.status_code}"
            clean(r.text, f"{user} {p}")
            n += 1
    return f"страниц: {n}"


@check("Браузер: маркировка, верификация и выгрузка через интерфейс без ошибок JS")
def _():
    from playwright.sync_api import sync_playwright

    errors: list[str] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge")
        # УЦ временного стенда не установлен в Windows — цепочку уже проверил httpx с его сертификатом
        ctx = browser.new_context(viewport={"width": 1440, "height": 1000}, accept_downloads=True, ignore_https_errors=ISOLATED)
        page = ctx.new_page()
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(BASE + "/login")
        page.fill("input[name=username]", "officer")
        page.fill("input[name=password]", OFFICER_PW)
        page.click("button[type=submit]")
        page.wait_for_url(BASE + "/")

        page.goto(BASE + "/mark")
        def wait(selector: str, timeout: int, where: str, container: str = "main") -> None:
            try:
                page.wait_for_selector(selector, timeout=timeout)
            except Exception as e:  # noqa: BLE001
                shot = ROOT / "deploy" / "e2e_browser_failure.png"
                page.screenshot(path=str(shot), full_page=True)
                text = page.inner_text(container)[:300].replace(chr(10), " ")
                raise AssertionError(f"шаг «{where}»: нет {selector} за {timeout // 1000} с; на странице: {text!r}; снимок {shot.name}") from e

        page.set_input_files("#mark-form input[type=file]", str(EXAMPLES / "clients.json"))
        wait("text=Носителей", 20000, "анализ файла")
        page.fill("input[name=recipient]", f"Через интерфейс {RUN}")
        page.click("#mark-form button[type=submit]")
        wait("#mark-result a:has-text('Скачать')", 30000, "маркировка", "#mark-result")
        with page.expect_download() as d:
            page.click("#mark-result a:has-text('Скачать')")
        marked = Path(d.value.path()).read_text(encoding="utf-8")

        page.goto(BASE + "/verify")
        page.fill("textarea[name=text]", fragment(marked, 300, 80))
        page.click("form button[type=submit]")
        wait("#verify-result .verdict", 30000, "верификация", "main")
        verdict = page.inner_text("#verify-result")
        assert "Утечка подтверждена" in verdict and f"Через интерфейс {RUN}" in verdict, verdict[:200]

        page.goto(BASE + "/export")
        page.select_option("select[name=source_id]", label="crm_demo (crm)")
        page.wait_for_selector("select[name=table]")
        page.select_option("select[name=table]", value="crm.contracts")
        page.wait_for_selector("input[name=columns]")
        page.fill("input[name=recipient]", f"Выгрузка через интерфейс {RUN}")
        page.click("button:has-text('Запустить выгрузку')")
        wait("text=Выгрузка завершена", 60000, "выгрузка", "#export-result")
        browser.close()
    assert not errors, f"ошибки JS: {errors[:3]}"
    return "маркировка, верификация, выгрузка"


begin("13. Удаление, расписание, просмотр реестра, подгрузка списков")


@check("Учётные записи: деактивация → «Удалённые» → окончательно (только без истории); источники")
def _():
    users = {u["username"]: u for u in admin.get("/api/admin/users").json()}
    # активную удалить нельзя — сначала деактивация
    officer_id = users["officer"]["id"]
    r = admin.delete(f"/api/admin/users/{officer_id}")
    assert r.status_code == 422 and "Сначала деактивируйте" in r.json()["detail"], r.text
    me = admin.get("/api/auth/me").json()["id"]
    assert admin.delete(f"/api/admin/users/{me}").status_code == 422
    # lebedeva.ov деактивирована после утечки (demo-seed) и выдавала объекты: удаляется, но не стирается
    leb = users.get("lebedeva.ov")
    if leb:
        assert admin.delete(f"/api/admin/users/{leb['id']}").status_code == 204
        r = admin.delete(f"/api/admin/users/{leb['id']}?purge=true")
        assert r.status_code == 409 and "нельзя стереть" in r.json()["detail"], r.text
        assert admin.patch(f"/api/admin/users/{leb['id']}", json={"is_active": True}).status_code == 422
    # временная запись без истории: деактивация → удаление → окончательно
    temp = state["temp_users"].pop()
    admin.patch(f"/api/admin/users/{temp}", json={"is_active": False})
    assert admin.delete(f"/api/admin/users/{temp}").status_code == 204
    assert admin.delete(f"/api/admin/users/{temp}?purge=true").status_code == 204
    assert temp not in {u["id"] for u in admin.get("/api/admin/users").json()}
    removed = 0
    for s in admin.get("/api/admin/sources").json():
        if s["name"].startswith("e2e_"):
            assert admin.delete(f"/api/admin/sources/{s['id']}").status_code == 204
            removed += 1
    crm = next(s for s in admin.get("/api/admin/sources").json() if s["name"] == "crm_demo")
    r = admin.delete(f"/api/admin/sources/{crm['id']}")
    assert r.status_code == 409 and "выгрузок" in r.json()["detail"], r.text
    a, _ = web_client("admin", ADMIN_PW)
    page = a.get("/admin/users").text
    assert "Деактивированные" in page and "Удалённые" in page and (not leb or "хранится для реестра" in page)
    assert admin.post("/api/admin/registry/verify").json()["registry_ok"]
    return f"удалено источников: {removed}; lebedeva.ov в «Удалённых» хранится для реестра"


@check("Расписание: сутки, часы и минуты по отдельности; интервалы вне допустимых границ отклоняются")
def _():
    a, h = web_client("admin", ADMIN_PW)

    def schedule(task, d=0, hh=0, mm=0):
        data = {"interval_days": d, "interval_hours": hh, "interval_minutes": mm}
        return a.post(f"/admin/maintenance/tasks/{task}", data=data, headers=h).text

    assert "от 5 мин" in schedule("source_check", mm=2)
    assert "не реже раза в сутки" in schedule("backup", d=1, hh=1)
    assert "сохранено" in schedule("source_check", hh=2, mm=30)
    task = next(t for t in admin.get("/api/admin/maintenance/tasks").json() if t["name"] == "source_check")
    assert task["interval_minutes"] == 150, task
    schedule("source_check", d=1)
    return "2 ч 30 мин = 150 мин"


@check("Просмотр реестра: таблицы, поиск, пароли скрыты, офицеру недоступно")
def _():
    a, h = web_client("admin", ADMIN_PW)
    page = a.get("/admin/registry").text
    assert "Реестр сигнатур" in page and "Журнал AuditLog" in page
    users = a.get("/admin/registry/users").text
    assert "скрыто" in users and "$argon2" not in users, "хэши паролей видны"
    sources_ = a.get("/admin/registry/data_sources").text
    assert "скрыто" in sources_
    found = a.get("/admin/registry/signatures", params={"q": "Аудит-Консалт"}, headers=h).text
    assert "Аудит-Консалт" in found
    assert a.get("/admin/registry/no_such_table").status_code == 404
    o, _ = web_client("officer", OFFICER_PW)
    assert o.get("/admin/registry").status_code == 403
    clean(users + found, "просмотр реестра")


@check("«Показать ещё»: журнал в просмотре реестра подгружается порциями без повторов")
def _():
    a, h = web_client("admin", ADMIN_PW)
    first = a.get("/admin/registry/audit_log").text
    more = re.search(r'hx-get="(/admin/registry/audit_log\?[^"]+)"', first)
    assert more, "нет кнопки «Показать ещё» при сотнях записей"
    second = a.get(more.group(1).replace("&amp;", "&"), headers=h).text
    ids1 = re.findall(r"<tr>\s*<td>\s*(?:<span[^>]*>)?(\d+)", first)
    ids2 = re.findall(r"<tr>\s*<td>\s*(?:<span[^>]*>)?(\d+)", second)
    assert ids1 and ids2 and not set(ids1) & set(ids2), "порции пересекаются"
    return f"порции по {len(ids1)} и {len(ids2)} записей"


begin("14. Граничные значения: длинные данные не выходят за рамки")

# Обнаружение «вылезающих» элементов: всё, что выходит за свою карточку (вне прокручиваемых
# таблиц), таблицы шире карточки (кроме намеренно широкого просмотра реестра) и прокрутка страницы.
OVERFLOW_JS = r"""() => {
  const issues = [];
  const desc = (el) => el.tagName.toLowerCase()
      + (typeof el.className === 'string' && el.className ? '.' + el.className.trim().split(/\s+/).join('.') : '')
      + ' «' + (el.textContent || '').trim().slice(0, 40) + '»';
  for (const box of document.querySelectorAll('main .card, main .stat, main .alert, main .verdict, main .page-head')) {
    const br = box.getBoundingClientRect();
    if (!br.width) continue;
    for (const el of box.querySelectorAll('*')) {
      if (el.closest('.table-wrap') || !el.getClientRects().length) continue;
      const r = el.getBoundingClientRect();
      if (r.width && (r.right > br.right + 1 || r.left < br.left - 1)) { issues.push('за карточкой: ' + desc(el)); break; }
    }
  }
  // на узком экране таблица законно прокручивается внутри карточки — ширину проверяем на широком
  for (const tw of (window.innerWidth > 1000 ? document.querySelectorAll('main .table-wrap') : [])) {
    if (tw.querySelector('table.registry')) continue;
    if (tw.scrollWidth > tw.clientWidth + 2) issues.push('таблица шире карточки на ' + (tw.scrollWidth - tw.clientWidth) + 'px: ' + desc(tw.querySelector('thead') || tw));
  }
  const over = document.documentElement.scrollWidth - document.documentElement.clientWidth;
  if (over > 0) issues.push('прокрутка страницы на ' + over + 'px');
  return [...new Set(issues)].slice(0, 6);
}"""

LONG_WORD = "Сверхдлинноеназваниебезединогопробела" * 3  # 111 символов без пробелов
LONG_TEXT = "Получатель с очень подробным описанием подразделения, договора и основания выдачи данных "


@check("Предельно длинные значения во всех полях принимаются")
def _():
    if not ISOLATED:
        return "пропущено: только на временном стенде (создаёт данные предельной длины)"
    recipient = (LONG_WORD + " " + LONG_TEXT * 3)[:256]
    r = mark(officer, (LONG_WORD + "_" + LONG_WORD)[:200] + ".csv", SOURCES["csv"], recipient,
             recipient_details=((LONG_TEXT + LONG_WORD + " ") * 20)[:4000], source_db=LONG_WORD, export_session="S" * 64)
    assert r.status_code == 201, r.text
    state["long_object"] = r.json()["id"]
    body = download(officer, r.json()["id"]).content.decode("utf-8-sig")
    inc = officer.post("/api/incidents/verify", files={"file": ((LONG_WORD * 2)[:200] + ".csv", fragment(body).encode())},
                       data={"source_url": "https://forum.example.org/threads/" + "x" * 900}).json()
    assert inc["status"] == "confirmed", inc["status"]
    state["long_incident"] = inc["id"]
    name = ("u" + "x" * 70)[:64]
    r = admin.post("/api/admin/users", json={"username": name, "full_name": (LONG_WORD + " ") * 2, "password": "Long-password-1", "role": "officer"})
    assert r.status_code == 201, r.text
    state["long_user"] = r.json()["id"]
    state.setdefault("temp_users", []).append(r.json()["id"])
    r = admin.post("/api/admin/sources", json={"name": ("src_" + "x" * 130)[:128], "host": ("host-" + "y" * 200)[:200] + ".invalid",
                                              "dbname": "d" * 100, "username": "u" * 100, "password": "p",
                                              "allowed_tables": ["schema_" + "z" * 60 + ".*"] * 4})
    assert r.status_code == 201, r.text
    admin.post(f"/api/admin/sources/{r.json()['id']}/check")  # длинное сообщение об ошибке → оповещение
    admin.post("/api/admin/whitelist", json={"cidr": "198.51.100.0/24", "description": LONG_WORD + " " + LONG_TEXT})
    original = admin.get("/api/admin/policies").json()
    admin.put("/api/admin/policies", json={"rules": original["rules"] + [
        {"title": LONG_WORD, "kind": "value", "syntax": "regex", "pattern": "(" + "|".join(["[A-Z]{2}\\d{6}"] * 25) + ")",
         "action": "protect", "enabled": True}], "comment": LONG_TEXT * 2})
    job = officer.post("/api/exports", json={"source_id": state["source"], "schema": "crm", "table": "contracts", "format": "csv",
                                              "recipient": recipient, "recipient_details": (LONG_TEXT * 10)[:4000]}).json()
    for _ in range(120):
        if officer.get(f"/api/exports/{job['id']}").json()["status"] not in ("pending", "running"):
            break
        time.sleep(0.5)
    return "файл, получатель, URL, логин, источник, правило, выгрузка"


@check("Страницы с длинными данными: ничего не выходит за рамки (1440 и 400 px)")
def _():
    if not ISOLATED:
        return "пропущено: только на временном стенде"
    from playwright.sync_api import sync_playwright

    admin_pages = ["/", "/admin/users", f"/admin/users/{state['long_user']}", "/admin/sources", "/admin/policies", "/admin/whitelist",
                   "/admin/system", "/admin/maintenance", "/audit", "/alerts?all=1", "/history", "/history?tab=incidents",
                   f"/objects/{state['long_object']}", f"/incidents/{state['long_incident']}", "/admin/registry",
                   "/admin/registry/signatures", "/help"]
    officer_pages = ["/", "/export", "/history", "/history?tab=incidents", f"/objects/{state['long_object']}",
                     f"/incidents/{state['long_incident']}", "/alerts?all=1", "/audit"]
    problems = []
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge")
        for user, pw, pages in (("admin", ADMIN_PW, admin_pages), ("officer", OFFICER_PW, officer_pages)):
            ctx = browser.new_context(viewport={"width": 1440, "height": 1000}, ignore_https_errors=ISOLATED)
            page = ctx.new_page()
            page.goto(BASE + "/login")
            page.fill("input[name=username]", user)
            page.fill("input[name=password]", pw)
            page.click("button[type=submit]")
            page.wait_for_url(BASE + "/")
            for width in (1440, 400):
                page.set_viewport_size({"width": width, "height": 1000})
                for path in pages:
                    page.goto(BASE + path)
                    for issue in page.evaluate(OVERFLOW_JS):
                        problems.append(f"{user} {width}px {path}: {issue}")
            if user == "officer":  # карточка выгрузки с длинным получателем
                page.set_viewport_size({"width": 1440, "height": 1000})
                page.goto(BASE + "/export")
                page.locator("button:has-text('Подробнее')").first.click()
                page.wait_for_selector("#export-result .card")
                problems += [f"officer 1440px /export (карточка выгрузки): {i}" for i in page.evaluate(OVERFLOW_JS)]
            ctx.close()
        browser.close()
    state["layout_problems"] = problems
    assert not problems, f"{len(problems)} нарушений: " + " | ".join(problems[:12])
    return f"страниц: {len(admin_pages) + len(officer_pages)} × 2 ширины"


@check("PDF-заключение с длинными данными: текст не выходит за поля страницы")
def _():
    if not ISOLATED:
        return "пропущено: только на временном стенде"
    import pypdfium2

    pdf = pypdfium2.PdfDocument(officer.get(f"/api/incidents/{state['long_incident']}/report.pdf").content)
    outside = []
    for i in range(len(pdf)):
        page = pdf[i]
        width = page.get_width()
        text = page.get_textpage()
        for j in range(text.count_chars()):
            left, _bottom, right, _top = text.get_charbox(j)
            if right > width - 20 or left < 20:  # поля страницы
                outside.append(f"стр. {i + 1}: «{text.get_text_range(max(j - 15, 0), 30)}»")
                break
    assert not outside, "; ".join(outside[:4])
    return f"{len(pdf)} стр."


# ---------------------------------------------------------------- уборка
for uid in state.get("temp_users", []):
    admin.patch(f"/api/admin/users/{uid}", json={"is_active": False})
    admin.delete(f"/api/admin/users/{uid}")
    admin.delete(f"/api/admin/users/{uid}", params={"purge": "true"})

total, failed = len(results), [r for r in results if not r[2]]
print(f"\nИтог: пройдено {total - len(failed)} из {total}")
for sec, name, _, msg in failed:
    print(f"  ✘ [{sec}] {name}: {msg}")
out = ROOT / "deploy" / "e2e_results.json"
out.write_text(json.dumps([{"section": s, "check": n, "ok": ok, "detail": d} for s, n, ok, d in results], ensure_ascii=False, indent=2), encoding="utf-8")
sys.exit(1 if failed else 0)
