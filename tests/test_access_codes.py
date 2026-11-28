"""Access code cipher: round-trip, generation binding, key loading."""

import pytest

from ownapps.services.access_codes import AccessCodeCipher

ORDER = '01234567-89ab-cdef-0123-456789abcdef'
KEY = bytes(range(32))


def test_roundtrip() -> None:
    cipher = AccessCodeCipher(KEY)
    envelope = cipher.encrypt(ORDER, 1, 'code-123')
    assert cipher.decrypt(ORDER, 1, envelope) == 'code-123'


def test_generation_binding() -> None:
    cipher = AccessCodeCipher(KEY)
    envelope = cipher.encrypt(ORDER, 1, 'code-123')
    assert cipher.decrypt(ORDER, 2, envelope) is None


def test_order_binding() -> None:
    cipher = AccessCodeCipher(KEY)
    envelope = cipher.encrypt(ORDER, 1, 'code-123')
    assert cipher.decrypt('ffffffff-89ab-cdef-0123-456789abcdef', 1, envelope) is None


def test_tampered_envelope_rejected() -> None:
    cipher = AccessCodeCipher(KEY)
    envelope = bytearray(cipher.encrypt(ORDER, 1, 'code-123'))
    envelope[-1] ^= 1
    assert cipher.decrypt(ORDER, 1, bytes(envelope)) is None


def test_malformed_envelopes_return_none() -> None:
    cipher = AccessCodeCipher(KEY)
    assert cipher.decrypt(ORDER, 1, b'') is None
    assert cipher.decrypt(ORDER, 1, b'\x00' * 40) is None
    assert cipher.decrypt(ORDER, 1, b'\x01short') is None
    assert cipher.decrypt(ORDER, 1, b'\x01' + b'x' * 300) is None


def test_invalid_key_rejected() -> None:
    with pytest.raises(ValueError):
        AccessCodeCipher(b'short')
    with pytest.raises(ValueError):
        AccessCodeCipher('0' * 64)  # type: ignore[arg-type]


def test_from_file_roundtrip(tmp_path: object) -> None:
    import pathlib

    key_file = pathlib.Path(str(tmp_path)) / 'key'
    key_file.write_text(KEY.hex() + '\n')
    cipher = AccessCodeCipher.from_file(key_file)
    envelope = cipher.encrypt(ORDER, 1, 'code-123')
    assert cipher.decrypt(ORDER, 1, envelope) == 'code-123'


def test_from_file_rejects_garbage(tmp_path: object) -> None:
    import pathlib

    base = pathlib.Path(str(tmp_path))
    for content in ('zz' * 32, 'abcd', ''):
        bad = base / 'bad'
        bad.write_text(content)
        with pytest.raises(ValueError):
            AccessCodeCipher.from_file(bad)
    with pytest.raises(ValueError):
        AccessCodeCipher.from_file(base / 'missing')
