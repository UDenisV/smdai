"""Генератор уникальных сигнатур и упаковка маркера.

Каждая сигнатура в реестре имеет UUID (первичный ключ) и 63-битный код,
который встраивается в данные. Встраиваемый маркер (payload) — 96 бит:

    +----------------------+------------------------------+
    | code (64 бит, BE)    | HMAC-SHA256(key, code)[:4]   |
    +----------------------+------------------------------+

Контрольная сумма маркера — усечённый HMAC с секретным ключом системы:
без ключа злоумышленник не может подделать маркер «чужого» получателя,
а случайные данные проходят проверку с вероятностью 2^-32. Вместе с
синхрословом кодека (2^-16) и проверкой наличия кода в реестре это даёт
вероятность ложноположительного срабатывания много ниже 10^-9
(см. smdai.core.codec).
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass

CODE_BITS = 63  # помещается в BIGINT PostgreSQL без знака
CODE_BYTES = 8
MAC_BYTES = 4
PAYLOAD_BYTES = CODE_BYTES + MAC_BYTES
PAYLOAD_BITS = PAYLOAD_BYTES * 8


@dataclass(frozen=True, slots=True)
class NewSignature:
    uuid: uuid.UUID
    code: int
    payload: bytes


class SignatureCodec:
    """Генерация кодов и упаковка/проверка маркера с HMAC-контрольной суммой."""

    def __init__(self, secret: bytes):
        if len(secret) < 16:
            raise ValueError("Секретный ключ маркировки должен быть не короче 16 байт")
        self._secret = secret

    def _mac(self, code_bytes: bytes) -> bytes:
        return hmac.new(self._secret, b"smdai-mark:" + code_bytes, hashlib.sha256).digest()[:MAC_BYTES]

    def generate(self) -> NewSignature:
        code = secrets.randbits(CODE_BITS)
        return NewSignature(uuid=uuid.uuid4(), code=code, payload=self.pack(code))

    def pack(self, code: int) -> bytes:
        if not 0 <= code < (1 << CODE_BITS):
            raise ValueError("Код сигнатуры вне допустимого диапазона")
        code_bytes = code.to_bytes(CODE_BYTES, "big")
        return code_bytes + self._mac(code_bytes)

    def unpack(self, payload: bytes) -> int | None:
        """Возвращает код, если контрольная сумма верна, иначе None."""
        if len(payload) != PAYLOAD_BYTES:
            return None
        code_bytes, mac = payload[:CODE_BYTES], payload[CODE_BYTES:]
        if not hmac.compare_digest(mac, self._mac(code_bytes)):
            return None
        code = int.from_bytes(code_bytes, "big")
        return code if code < (1 << CODE_BITS) else None
