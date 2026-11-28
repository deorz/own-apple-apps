"""Order-bound recovery of access codes; authentication still uses a hash."""

import os
import re
import uuid
from pathlib import Path
from typing import Self

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD_PREFIX = b'ownapps/access-code/v1\x00'
KEY_PATTERN = re.compile(rb'[0-9a-fA-F]{64}(?:\r?\n)?')


class AccessCodeCipher:
    def __init__(self, key: bytes) -> None:
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError('invalid_access_code_key')
        self._cipher = AESGCM(key)

    @classmethod
    def from_file(cls, path: str | Path) -> Self:
        try:
            with Path(path).open('rb') as stream:
                raw = stream.read(67)
            if not KEY_PATTERN.fullmatch(raw):
                raise ValueError
            return cls(bytes.fromhex(raw.strip().decode('ascii')))
        except (OSError, ValueError, TypeError):
            raise ValueError('invalid_access_code_key') from None

    @staticmethod
    def _aad(order_id: str, generation: int) -> bytes:
        return AAD_PREFIX + uuid.UUID(order_id).bytes + int(generation).to_bytes(8, 'big')

    def encrypt(self, order_id: str, generation: int, code: str) -> bytes:
        nonce = os.urandom(12)
        return b'\x01' + nonce + self._cipher.encrypt(nonce, code.encode('ascii'), self._aad(order_id, generation))

    def decrypt(self, order_id: str, generation: int, envelope: bytes) -> str | None:
        try:
            if not isinstance(envelope, bytes) or not 30 <= len(envelope) <= 256 or envelope[0] != 1:
                return None
            plain = self._cipher.decrypt(envelope[1:13], envelope[13:], self._aad(order_id, generation))
            return plain.decode('ascii')
        except (InvalidTag, ValueError, OverflowError, UnicodeError, TypeError):
            return None
