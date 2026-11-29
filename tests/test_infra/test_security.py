"""Security helpers: hashing round-trip and rejection paths."""

from ownapps.infra.security import digest, hash_password, verify_password


def test_hash_verify_roundtrip() -> None:
    encoded = hash_password('secret-слово')
    assert verify_password('secret-слово', encoded)
    assert not verify_password('wrong', encoded)
    assert encoded.startswith('pbkdf2_sha256$600000$')


def test_verify_rejects_malformed_encoded() -> None:
    assert not verify_password('x', '')
    assert not verify_password('x', 'md5$1$ab$cd')
    assert not verify_password('x', 'pbkdf2_sha256$notanumber$ab$cd')
    assert not verify_password('x', 'pbkdf2_sha256$600000$nothex$zz')


def test_digest_is_stable_and_hex() -> None:
    assert digest('a') == digest('a')
    assert digest('a') != digest('b')
    assert len(digest('a')) == 64
    int(digest('a'), 16)
