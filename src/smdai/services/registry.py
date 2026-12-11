"""Реестр сигнатур: выпуск, поиск по коду, контроль целостности записей."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from smdai.core.signature import NewSignature, SignatureCodec
from smdai.db.models import Signature


class Registry:
    def __init__(self, codec: SignatureCodec, secret: bytes):
        self.codec = codec
        self._secret = secret

    def integrity_mac(self, sig: Signature) -> str:
        """HMAC неизменяемых полей записи реестра."""
        body = json.dumps(
            [
                str(sig.id),
                sig.code,
                sig.method,
                str(sig.data_object_id),
                sig.source_db,
                sig.export_session,
                sig.recipient,
                sig.recipient_details,
                str(sig.created_by_id),
            ],
            ensure_ascii=False,
        )
        return hmac.new(self._secret, b"smdai-registry:" + body.encode(), hashlib.sha256).hexdigest()

    def issue(self, db: Session) -> NewSignature:
        """Новый уникальный код (коллизия 63-битных кодов практически исключена, но проверяется)."""
        while True:
            new = self.codec.generate()
            if db.scalar(select(Signature.id).where(Signature.code == new.code)) is None:
                return new

    def seal(self, sig: Signature) -> None:
        # Значения по умолчанию SQLAlchemy подставляет только при записи в БД, а поля
        # входят в HMAC: без явных значений запись позже выглядела бы подделанной.
        if sig.id is None:
            sig.id = uuid.uuid4()
        for name in ("source_db", "recipient_details"):
            if getattr(sig, name) is None:
                setattr(sig, name, "")
        sig.integrity = self.integrity_mac(sig)

    def find_by_codes(self, db: Session, codes: list[int]) -> dict[int, Signature]:
        if not codes:
            return {}
        return {s.code: s for s in db.scalars(select(Signature).where(Signature.code.in_(codes)))}

    def verify(self, db: Session) -> list[Signature]:
        """Записи реестра, контрольная сумма которых не сходится."""
        return [
            s
            for s in db.scalars(select(Signature))
            if not hmac.compare_digest(s.integrity, self.integrity_mac(s))
        ]
