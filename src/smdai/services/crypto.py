"""Шифрование учётных данных подключений к СУБД (AES-256-GCM).

Ключ выводится из секрета маркировки через HKDF, поэтому отдельного ключа
хранить не нужно, а утечка дампа реестра не раскрывает пароли к СУБД.
"""

from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class SecretBox:
    def __init__(self, master_secret: bytes):
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"smdai-credentials").derive(master_secret)
        self._aead = AESGCM(key)

    def encrypt(self, plaintext: str) -> str:
        nonce = os.urandom(12)
        return base64.b64encode(nonce + self._aead.encrypt(nonce, plaintext.encode(), None)).decode()

    def decrypt(self, token: str) -> str:
        raw = base64.b64decode(token)
        return self._aead.decrypt(raw[:12], raw[12:], None).decode()
