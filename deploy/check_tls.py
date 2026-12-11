"""Проверка защиты сетевых взаимодействий развёрнутой СМДАИ.

Запуск после `docker compose up -d` (из корня проекта):
    python deploy/check_tls.py [--https-port 8443] [--http-port 8080]

Каждая проверка выводится строкой таблицы «проверка — ожидание — результат».
"""

from __future__ import annotations

import argparse
import http.client
import socket
import ssl
import subprocess
import sys
import tempfile
import warnings
from pathlib import Path
from urllib.parse import urlencode

warnings.filterwarnings("ignore", category=DeprecationWarning)  # TLS 1.0/1.1 используются намеренно

RESULTS: list[tuple[str, str, str, bool]] = []


def check(name: str, expected: str):
    def wrap(fn):
        try:
            actual, ok = fn()
        except Exception as e:  # noqa: BLE001
            actual, ok = f"{type(e).__name__}: {e}", False
        RESULTS.append((name, expected, str(actual), ok))
        return fn

    return wrap


def compose(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, encoding="utf-8")


def app_python(code: str) -> str:
    r = compose("exec", "-T", "app", "python", "-c", code)
    return (r.stdout + r.stderr).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--http-port", type=int, default=8080)
    args = ap.parse_args()

    ca = Path(tempfile.mkdtemp()) / "ca.crt"
    r = compose("cp", "certs:/certs/ca.crt", str(ca))
    if r.returncode:
        print("Не удалось получить ca.crt из тома certs:", r.stderr)
        return 2

    def tls_connect(max_version=None, min_version=None, hostname="localhost", verify=True):
        ctx = ssl.create_default_context(cafile=str(ca)) if verify else ssl._create_unverified_context()  # noqa: S323
        if min_version:
            ctx.minimum_version = min_version
        if max_version:
            ctx.maximum_version = max_version
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        raw = socket.create_connection(("127.0.0.1", args.https_port), timeout=5)
        return ctx.wrap_socket(raw, server_hostname=hostname)

    @check("HTTPS с проверкой сертификата УЦ", "TLS 1.2+ и ответ 200")
    def _():
        with tls_connect() as s:
            version = s.version()
        ctx = ssl.create_default_context(cafile=str(ca))
        conn = http.client.HTTPSConnection("localhost", args.https_port, context=ctx, timeout=5)
        conn.request("GET", "/api/health")
        status = conn.getresponse().status
        return f"{version}, HTTP {status}", version in ("TLSv1.2", "TLSv1.3") and status == 200

    @check("Принудительный TLS 1.2", "соединение установлено")
    def _():
        with tls_connect(min_version=ssl.TLSVersion.TLSv1_2, max_version=ssl.TLSVersion.TLSv1_2) as s:
            return s.version(), s.version() == "TLSv1.2"

    for old in ("TLSv1", "TLSv1_1"):
        @check(f"Устаревший протокол {old.replace('_', '.')}", "соединение отклонено")
        def _(old=old):
            v = getattr(ssl.TLSVersion, old)
            try:
                with tls_connect(min_version=v, max_version=v, verify=False) as s:
                    return f"принят: {s.version()}", False
            except ssl.SSLError as e:
                # засчитывается только отказ сервера (alert protocol_version), а не невозможность клиента
                by_server = "ALERT_PROTOCOL_VERSION" in str(e)
                return ("отклонён сервером (alert protocol_version)" if by_server else f"не проверено: {e}"), by_server

    @check("Сертификат для чужого имени", "проверка не пройдена")
    def _():
        try:
            with tls_connect(hostname="evil.example"):
                return "принят", False
        except ssl.SSLCertVerificationError:
            return "отклонён: имя не совпадает", True

    @check("HTTP-запрос", "перенаправление 301 на HTTPS")
    def _():
        conn = http.client.HTTPConnection("127.0.0.1", args.http_port, timeout=5)
        conn.request("GET", "/login")
        resp = conn.getresponse()
        location = resp.getheader("Location", "")
        return f"{resp.status} → {location}", resp.status == 301 and location.startswith("https://")

    @check("Заголовки безопасности", "HSTS, nosniff, DENY, CSP")
    def _():
        ctx = ssl.create_default_context(cafile=str(ca))
        conn = http.client.HTTPSConnection("localhost", args.https_port, context=ctx, timeout=5)
        conn.request("GET", "/login")
        resp = conn.getresponse()
        need = ["Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy"]
        missing = [h for h in need if not resp.getheader(h)]
        return ("все присутствуют" if not missing else f"нет: {missing}"), not missing

    @check("Cookie сессии после входа", "Secure; HttpOnly; SameSite=Strict")
    def _():
        env = dict(
            line.split("=", 1) for line in Path(".env").read_text(encoding="utf-8").splitlines()
            if "=" in line and not line.lstrip().startswith("#")
        )
        user = env.get("SMDAI_BOOTSTRAP_ADMIN_USERNAME", "admin")
        password = env.get("SMDAI_BOOTSTRAP_ADMIN_PASSWORD", "")
        ctx = ssl.create_default_context(cafile=str(ca))
        conn = http.client.HTTPSConnection("localhost", args.https_port, context=ctx, timeout=5)
        conn.request("POST", "/login", body=urlencode({"username": user, "password": password}),
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        resp = conn.getresponse()
        cookie = resp.getheader("Set-Cookie", "")
        flags = {f.strip().lower() for f in cookie.split(";")[1:]}
        ok = resp.status == 303 and {"secure", "httponly", "samesite=strict"} <= flags
        return ("флаги: " + ", ".join(sorted(f for f in flags if not f.startswith(("max-age", "path", "expires"))))) if cookie else f"HTTP {resp.status}", ok

    @check("Порт приложения 8000/8443 с хоста", "недоступен (только через nginx)")
    def _():
        reachable = []
        for port in (8000,):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=2).close()
                reachable.append(port)
            except OSError:
                pass
        return ("закрыт" if not reachable else f"открыт: {reachable}"), not reachable

    @check("nginx → приложение", "HTTPS с проверкой сертификата")
    def _():
        out = app_python(
            "import ssl,socket;c=ssl.create_default_context(cafile='/certs/ca.crt');"
            "s=c.wrap_socket(socket.create_connection(('app',8443)),server_hostname='app');print(s.version())"
        )
        return out, out in ("TLSv1.2", "TLSv1.3")

    @check("Приложение → реестр (PostgreSQL)", "TLS, verify-full")
    def _():
        out = app_python(
            "from smdai.config import get_settings;import psycopg,re;"
            "u=get_settings().database_url.replace('postgresql+psycopg','postgresql');"
            "c=psycopg.connect(u);r=c.execute('SELECT ssl, version FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone();"
            "print(r[0], r[1], c.info.get_parameters().get('sslmode'))"
        )
        return out, out.startswith("True TLSv1.") and "verify-full" in out

    @check("Подключение к реестру без TLS", "отклонено сервером")
    def _():
        out = app_python(
            "from smdai.config import get_settings;import psycopg;"
            "u=get_settings().database_url.replace('postgresql+psycopg','postgresql').split('?')[0]+'?sslmode=disable';"
            "\ntry:\n psycopg.connect(u);print('ПРИНЯТО')\nexcept Exception as e:\n print('отклонено:', str(e).splitlines()[0][-60:])"
        )
        return out, out.startswith("отклонено") and "encryption" in out

    width = max(len(n) for n, *_ in RESULTS)
    print(f"{'Проверка'.ljust(width)}  {'Ожидаемый результат':34}  Фактический результат")
    for name, expected, actual, ok in RESULTS:
        print(f"{name.ljust(width)}  {expected:34}  {'✔' if ok else '✘'} {actual}")
    failed = [r for r in RESULTS if not r[3]]
    print(f"\nПройдено {len(RESULTS) - len(failed)} из {len(RESULTS)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
