"""Сетевой мониторинг обращений к маркированным объектам."""

from __future__ import annotations

import ipaddress

from sqlalchemy import select
from sqlalchemy.orm import Session

from smdai.db.models import DataObject, IpWhitelistEntry, User
from smdai.services import audit
from smdai.services.audit import Event

# Белый список по умолчанию: частные диапазоны RFC 1918 и loopback.
DEFAULT_WHITELIST = [
    ("127.0.0.0/8", "Loopback"),
    ("::1/128", "Loopback IPv6"),
    ("10.0.0.0/8", "Корпоративная сеть (RFC 1918)"),
    ("172.16.0.0/12", "Корпоративная сеть (RFC 1918)"),
    ("192.168.0.0/16", "Корпоративная сеть (RFC 1918)"),
]


def is_whitelisted(db: Session, ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for cidr in db.scalars(select(IpWhitelistEntry.cidr)):
        net = ipaddress.ip_network(cidr, strict=False)
        if addr.version == net.version and addr in net:
            return True
    return False


def register_access(db: Session, user: User, obj: DataObject, ip: str | None) -> bool:
    """Фиксирует обращение к объекту; при внешнем IP — оповещение. Возвращает True, если IP внешний."""
    sig = obj.signature
    audit.record(db, Event.DOWNLOAD, user=user, ip=ip, object_id=obj.id, signature_id=sig.id if sig else None)
    external = not is_whitelisted(db, ip)
    if external:
        audit.record(
            db,
            Event.EXTERNAL_ACCESS,
            user=user,
            ip=ip,
            severity="critical",
            object_id=obj.id,
            signature_id=sig.id if sig else None,
        )
        audit.raise_alert(
            db,
            "external_access",
            f"Обращение к маркированному объекту «{obj.filename}» с внешнего адреса {ip}",
            severity="critical",
            ip=ip,
            object_id=str(obj.id),
            username=user.username,
        )
    db.commit()
    return external
