"""Выпуск сертификатов TLS для компонентов СМДАИ.

При первом развёртывании создаются:
  * ca.crt / ca.key   — локальный удостоверяющий центр (УЦ) организации;
  * server.crt / server.key — сертификат, подписанный этим УЦ, с именами всех
    компонентов (nginx, app, db, localhost, …) в расширении subjectAltName.

Им защищаются все соединения: браузер → nginx, nginx → приложение,
приложение → PostgreSQL. Для промышленной эксплуатации файлы можно заменить
сертификатами корпоративного УЦ — имена файлов те же.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEFAULT_HOSTS = ["localhost", "127.0.0.1", "nginx", "app", "db"]
POSTGRES_UID = 70  # пользователь postgres в образе postgres:alpine


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "СМДАИ"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _san(hosts: list[str]) -> x509.SubjectAlternativeName:
    names: list[x509.GeneralName] = []
    for h in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            names.append(x509.DNSName(h))
    return x509.SubjectAlternativeName(names)


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    path.chmod(0o600)


def generate(out: Path, hosts: list[str], days: int = 825, force: bool = False) -> bool:
    """Создаёт УЦ и сертификат сервера. Возвращает False, если файлы уже есть."""
    out.mkdir(parents=True, exist_ok=True)
    if (out / "server.crt").exists() and not force:
        return False
    now = dt.datetime.now(dt.UTC)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("СМДАИ — локальный УЦ"))
        .issuer_name(_name("СМДАИ — локальный УЦ"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        # идентификаторы ключей обязательны для строгой проверки (RFC 5280, Python 3.13+)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(hosts[0]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(_san(hosts), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, True, False, False, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    _write_key(out / "ca.key", ca_key)
    (out / "ca.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    _write_key(out / "server.key", key)
    (out / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    # PostgreSQL требует, чтобы ключ принадлежал его пользователю и был закрыт от остальных
    db_key = out / "db.key"
    db_key.write_bytes((out / "server.key").read_bytes())
    db_key.chmod(0o600)
    if hasattr(os, "chown") and os.geteuid() == 0:
        os.chown(db_key, POSTGRES_UID, POSTGRES_UID)
        # приложение (uid 1000) читает ключ сервера и сертификаты
        for f in ("server.key", "server.crt", "ca.crt"):
            os.chown(out / f, 1000, 1000)
    return True
