"""OTA tokens: issue/verify round-trip, binding, expiry and tampering."""

from ownapps.services.ota import OTATokens

ORDER = {'id': '01234567-89ab-cdef-0123-456789abcdef', 'access_generation': 1}
APP_ID = 'fedcba98-7654-3210-fedc-ba9876543210'


def make(clock: float = 1000.0) -> tuple[OTATokens, list[float]]:
    now = [clock]
    return OTATokens('secret-32-chars-xxxxxxxxxxxxxxxx', lambda: now[0]), now


def test_issue_verify_roundtrip() -> None:
    ota, now = make()
    token = ota.issue(ORDER, APP_ID, 'manifest')
    assert ota.verify(token, ORDER, APP_ID, 'manifest')


def test_token_binds_to_resource() -> None:
    ota, _ = make()
    token = ota.issue(ORDER, APP_ID, 'manifest')
    assert not ota.verify(token, ORDER, APP_ID, 'package')


def test_token_binds_to_order_and_app() -> None:
    ota, _ = make()
    token = ota.issue(ORDER, APP_ID, 'manifest')
    other_order = dict(ORDER, id='ffffffff-89ab-cdef-0123-456789abcdef')
    other_app = 'aaaaaaaa-7654-3210-fedc-ba9876543210'
    assert not ota.verify(token, other_order, APP_ID, 'manifest')
    assert not ota.verify(token, ORDER, other_app, 'manifest')


def test_token_binds_to_access_generation() -> None:
    ota, _ = make()
    token = ota.issue(ORDER, APP_ID, 'manifest')
    rotated = dict(ORDER, access_generation=2)
    assert not ota.verify(token, rotated, APP_ID, 'manifest')


def test_token_expires_within_hour() -> None:
    ota, now = make()
    token = ota.issue(ORDER, APP_ID, 'manifest')
    now[0] = 1000.0 + 3599
    assert ota.verify(token, ORDER, APP_ID, 'manifest')
    now[0] = 1000.0 + 3600
    assert not ota.verify(token, ORDER, APP_ID, 'manifest')


def test_tampered_signature_rejected() -> None:
    ota, _ = make()
    token = ota.issue(ORDER, APP_ID, 'manifest')
    body, signature = token.split('.')
    flipped = ('0' if signature[0] != '0' else '1') + signature[1:]
    assert not ota.verify(body + '.' + flipped, ORDER, APP_ID, 'manifest')


def test_malformed_tokens_rejected() -> None:
    ota, _ = make()
    for token in ('', 'x', 'a.b.c', '.' + '0' * 64, 'x' * 2000 + '.' + '0' * 64):
        assert not ota.verify(token, ORDER, APP_ID, 'manifest')


def test_unconfigured_secret() -> None:
    ota, _ = make(0.0)
    ota.secret = b''
    assert not ota.verify('x.y', ORDER, APP_ID, 'manifest')
    import pytest

    with pytest.raises(ValueError):
        ota.issue(ORDER, APP_ID, 'manifest')
