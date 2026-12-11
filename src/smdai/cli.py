"""Служебные команды СМДАИ.

    python -m smdai.cli serve              — запуск сервера (HTTPS, если заданы сертификаты)
    python -m smdai.cli health             — проверка работоспособности (для Docker HEALTHCHECK)
    python -m smdai.cli gen-certs --out D  — выпуск сертификатов TLS
    python -m smdai.cli backup             — резервная копия реестра и конфигурации
    python -m smdai.cli verify-backup F    — проверка подписи и контрольных сумм копии
    python -m smdai.cli restore F          — восстановление реестра из копии
    python -m smdai.cli demo-seed          — демонстрационная история в чистой установке
    python -m smdai.cli demo-examples      — примеры файлов для маркировки (каталог examples)

Восстановление выполняется при остановленном сервере приложения:
    docker compose stop app
    docker compose run --rm app python -m smdai.cli restore smdai-backup-20261012-020000.tar.gz
    docker compose start app
"""

from __future__ import annotations

import argparse
import os
import ssl
import sys
import urllib.request
from pathlib import Path


def _tls_paths() -> tuple[str | None, str | None]:
    return os.environ.get("SMDAI_TLS_CERT"), os.environ.get("SMDAI_TLS_KEY")


def serve(_: argparse.Namespace) -> None:
    import logging

    import uvicorn

    # сообщения приложения (планировщик, выгрузки) — в журнал контейнера рядом с журналом uvicorn
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(name)s: %(message)s")
    cert, key = _tls_paths()
    port = int(os.environ.get("SMDAI_PORT", "8443" if cert else "8000"))
    ssl_opts = {}
    if cert and key:
        # Python 3.10+ по умолчанию допускает только TLS 1.2 и выше
        ssl_opts = {"ssl_certfile": cert, "ssl_keyfile": key}
    uvicorn.run(
        "smdai.app:create_app",
        factory=True,
        host=os.environ.get("SMDAI_HOST", "0.0.0.0"),
        port=port,
        proxy_headers=True,
        forwarded_allow_ips="*",
        **ssl_opts,
    )


def health(_: argparse.Namespace) -> None:
    cert, _key = _tls_paths()
    scheme = "https" if cert else "http"
    port = os.environ.get("SMDAI_PORT", "8443" if cert else "8000")
    ctx = ssl.create_default_context(cafile=os.environ.get("SMDAI_TLS_CA")) if cert else None
    if ctx is not None:
        ctx.check_hostname = False  # проверяется цепочка доверия; имя — localhost
    with urllib.request.urlopen(f"{scheme}://127.0.0.1:{port}/api/health", timeout=5, context=ctx) as r:
        sys.exit(0 if r.status == 200 else 1)


def gen_certs(args: argparse.Namespace) -> None:
    from smdai.tls import DEFAULT_HOSTS, generate

    extra = [h.strip() for h in (args.hosts or os.environ.get("SMDAI_TLS_HOSTNAMES", "")).split(",") if h.strip()]
    hosts = list(dict.fromkeys(extra + DEFAULT_HOSTS))
    created = generate(Path(args.out), hosts, force=args.force)
    print(("Выпущены сертификаты для: " + ", ".join(hosts)) if created else "Сертификаты уже существуют — пропуск")


def _context():
    from smdai.config import get_settings
    from smdai.services.context import AppContext

    return AppContext.from_settings(get_settings())


def _archive(ctx, value: str) -> Path:
    """Путь к копии: как указан или по имени в каталоге резервных копий."""
    path = Path(value)
    if not path.is_file() and (ctx.backup_dir / value).is_file():
        path = ctx.backup_dir / value
    if not path.is_file():
        sys.exit(f"Файл не найден: {value}")
    return path


def _describe(manifest: dict) -> str:
    rows = sum(t["rows"] for t in manifest["tables"].values())
    sigs = manifest["tables"].get("signatures", {}).get("rows", 0)
    files = len(manifest.get("files", {}))
    return f"создана {manifest['created_at']}, записей {rows} (сигнатур {sigs}), файлов {files}"


def backup(args: argparse.Namespace) -> None:
    from smdai.db.models import Base
    from smdai.services import audit
    from smdai.services.audit import Event
    from smdai.services.backup import create_backup

    ctx = _context()
    # без bootstrap: команда может выполняться рядом с работающим сервером
    Base.metadata.create_all(ctx.db.engine)
    info = create_backup(ctx, include_files=args.with_files, trigger="cli")
    with ctx.db.sessions() as db:
        audit.record(db, Event.BACKUP_CREATED, backup=info.name, size=info.size, records=info.records, files=info.files, trigger="cli")
        db.commit()
    print(f"Резервная копия: {info.path} ({info.size} байт, записей {info.records}, файлов {info.files})")


def verify_backup(args: argparse.Namespace) -> None:
    from smdai.services.backup import BackupError
    from smdai.services.backup import verify_backup as verify

    ctx = _context()
    try:
        manifest = verify(ctx, _archive(ctx, args.archive))
    except BackupError as e:
        sys.exit(f"Копия непригодна: {e.message}")
    print(f"Копия цела: {_describe(manifest)}")


def restore(args: argparse.Namespace) -> None:
    from smdai.services import maintenance
    from smdai.services.backup import BackupError, read_manifest

    ctx = _context()
    path = _archive(ctx, args.archive)
    try:
        manifest = read_manifest(ctx, path)
    except BackupError as e:
        sys.exit(f"Копия непригодна: {e.message}")
    print(f"Копия {path.name}: {_describe(manifest)}")
    if not args.yes:
        answer = input("Текущее содержимое реестра будет заменено данными копии. Продолжить? [да/нет] ")
        if answer.strip().lower() not in ("да", "д", "yes", "y"):
            sys.exit("Отменено")
    try:
        result, intact = maintenance.restore(ctx, path)
    except BackupError as e:
        sys.exit(f"Восстановление отменено, данные не изменены: {e.message}")
    print(f"Восстановлено записей: {sum(result.tables.values())}, файлов: {result.files} за {result.duration_s:.1f} с")
    print("Целостность реестра и журнала: " + ("нарушений нет" if intact else "ОБНАРУЖЕНЫ НАРУШЕНИЯ"))
    sys.exit(0 if intact else 2)


def demo_seed(args: argparse.Namespace) -> None:
    from smdai.bootstrap import bootstrap
    from smdai.demo import seed
    from smdai.services.errors import ServiceError

    ctx = _context()
    bootstrap(ctx)  # схема, роли и администратор — как при первом запуске
    try:
        stats = seed(ctx, crm_host=args.crm_host)
    except ServiceError as e:
        sys.exit(f"Демо-данные не заполнены: {e.message}")
    print(f"Готово: сотрудников {stats['users']}, выдач файлов {stats['objects']}, "
          f"выгрузок {stats['exports']}, расследований {stats['incidents']}")


def demo_examples(args: argparse.Namespace) -> None:
    from smdai.demo import write_examples

    for path in write_examples(Path(args.out)):
        print(f"{path} ({path.stat().st_size} байт)")


def main() -> None:
    parser = argparse.ArgumentParser(prog="smdai")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve").set_defaults(func=serve)
    sub.add_parser("health").set_defaults(func=health)
    g = sub.add_parser("gen-certs")
    g.add_argument("--out", required=True)
    g.add_argument("--hosts", help="дополнительные имена через запятую (например, smdai.corp.local)")
    g.add_argument("--force", action="store_true")
    g.set_defaults(func=gen_certs)
    b = sub.add_parser("backup")
    b.add_argument("--with-files", action="store_true", help="включить маркированные файлы хранилища")
    b.set_defaults(func=backup)
    v = sub.add_parser("verify-backup")
    v.add_argument("archive", help="путь к копии или её имя в каталоге резервных копий")
    v.set_defaults(func=verify_backup)
    r = sub.add_parser("restore")
    r.add_argument("archive", help="путь к копии или её имя в каталоге резервных копий")
    r.add_argument("--yes", action="store_true", help="не запрашивать подтверждение")
    r.set_defaults(func=restore)
    d = sub.add_parser("demo-seed", help="заполнить чистую установку демонстрационной историей за 30 дней")
    d.add_argument("--crm-host", default="demo-db", help="сервер демонстрационной СУБД CRM")
    d.set_defaults(func=demo_seed)
    e = sub.add_parser("demo-examples", help="сохранить примеры файлов для маркировки")
    e.add_argument("--out", default="examples")
    e.set_defaults(func=demo_examples)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
