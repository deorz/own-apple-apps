"""Access code cipher: round-trip, generation binding, key loading, storage integration."""

import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from ownapps.domain.errors import AccessCodeError, WorkerError
from ownapps.infra.security import verify_password
from ownapps.infra.storage import Store
from ownapps.services.access_codes import AccessCodeCipher
from ownapps.services.lifecycle import Lifecycle
from ownapps.services.ota import OTATokens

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


class OfflineWorker:
    def call(self, *args):
        raise WorkerError()


@pytest.fixture
def stored(tmp_path: Path) -> SimpleNamespace:
    path = tmp_path / 'site.sqlite3'
    now = [1800000000]

    def clock() -> int:
        return now[0]

    cipher = AccessCodeCipher(b'\x17' * 32)
    store = Store(path, clock, cipher)
    order, code = store.create_order()
    return SimpleNamespace(path=path, now=now, clock=clock, cipher=cipher, store=store, order=order, code=code)


def test_restart_recovers_same_code_without_plaintext_in_database(stored):
    reopened = Store(stored.path, stored.clock, AccessCodeCipher(b'\x17' * 32))
    assert reopened.reveal_access_code(stored.order['id']) == stored.code
    assert verify_password(stored.code, stored.order['access_code_hash'])
    assert stored.code.encode() not in stored.path.read_bytes()
    assert (b'\x17' * 32).hex() not in repr(stored.cipher)


def test_tamper_wrong_order_wrong_generation_and_wrong_key_are_unavailable(stored):
    encrypted = stored.order['access_code_ciphertext']
    wrong = Store(stored.path, stored.clock, AccessCodeCipher(b'\x18' * 32))
    assert wrong.reveal_access_code(stored.order['id']) is None
    assert wrong.order(stored.order['id'])['access_code_ciphertext'] == encrypted
    assert stored.cipher.decrypt(str(uuid.uuid4()), 1, encrypted) is None
    assert stored.cipher.decrypt(stored.order['id'], 2, encrypted) is None
    for invalid in (encrypted[:-1], encrypted[:-1] + bytes([encrypted[-1] ^ 1]), b'\x02' + encrypted[1:]):
        with stored.store.connect() as db:
            db.execute('UPDATE orders SET access_code_ciphertext=?', (invalid,))
        assert stored.store.reveal_access_code(stored.order['id']) is None


def test_explicit_reissue_revokes_code_sessions_ota_and_replay_only(stored):
    order_id = stored.order['id']
    client = stored.store.new_session('client', order=stored.order)
    operator = stored.store.new_session('operator')
    tokens = OTATokens('synthetic-ota-key', stored.clock)
    token = tokens.issue(stored.order, 'app', 'ipa')
    with stored.store.connect() as db:
        db.execute(
            "UPDATE orders SET state='published',expires_at=?,revision=18,auth_generation=9,"
            "auth_state='authenticated',auth_expires_at=? WHERE id=?",
            (stored.now[0] + 500, stored.now[0] + 600, order_id),
        )
    before = stored.store.order(order_id)
    with stored.store.connect() as db:
        db.execute(
            'INSERT INTO applications (id,order_id,app_store_id,state,title,sha256) '
            "VALUES ('app',?,123,'verified','Synthetic',?)",
            (order_id, 'a' * 64),
        )
        db.execute(
            'INSERT INTO jobs (id,order_id,kind,application_id,generation,state,created_at,deadline) '
            "VALUES ('job',?,'download','app',18,'downloading',?,?)",
            (order_id, stored.now[0], stored.now[0] + 3600),
        )
    apps_before = [dict(row) for row in stored.store.applications(order_id)]
    jobs_before = [dict(row) for row in stored.store.jobs(order_id)]
    updated, code = stored.store.reissue_access_code(order_id, 1)
    assert code != stored.code
    assert not verify_password(stored.code, updated['access_code_hash'])
    assert stored.store.reveal_access_code(order_id) == code
    assert stored.store.session(client, 'client') is None
    assert stored.store.session(operator, 'operator') is not None
    assert not tokens.verify(token, updated, 'app', 'ipa')
    assert apps_before == [dict(row) for row in stored.store.applications(order_id)]
    assert jobs_before == [dict(row) for row in stored.store.jobs(order_id)]
    for field in ('revision', 'auth_generation', 'auth_state', 'auth_expires_at', 'expires_at', 'state'):
        assert before[field] == updated[field]
    with pytest.raises(AccessCodeError) as failure:
        stored.store.reissue_access_code(order_id, 1)
    assert failure.value.code == 'stale_generation'
    assert stored.store.reveal_access_code(order_id) == code
    assert code.encode() not in stored.path.read_bytes()


def test_legacy_missing_key_and_closed_or_expired_code_are_never_recovered(stored):
    order_id = stored.order['id']
    with stored.store.connect() as db:
        db.execute('UPDATE orders SET access_code_ciphertext=NULL WHERE id=?', (order_id,))
    assert stored.store.reveal_access_code(order_id) is None
    assert not stored.store.can_reveal_access_code(stored.store.order(order_id))
    assert verify_password(stored.code, stored.store.order(order_id)['access_code_hash'])
    with pytest.raises(AccessCodeError):
        Store(stored.path, stored.clock).reissue_access_code(order_id, 1)
    _, new_code = stored.store.reissue_access_code(order_id, 1)
    stored.now[0] += 86400
    assert stored.store.reveal_access_code(order_id) is None
    with pytest.raises(AccessCodeError):
        stored.store.reissue_access_code(order_id, 2)
    lifecycle = Lifecycle(stored.store, OfflineWorker(), stored.clock)
    lifecycle.close(order_id, True)
    closed = stored.store.order(order_id)
    assert closed['access_code_ciphertext'] is None
    assert closed['access_code_hash'] == ''
    lifecycle.cleanup(closed)
    assert stored.store.order(order_id)['cleanup_state'] == 'error'
    assert stored.store.reveal_access_code(order_id) is None
    assert new_code.encode() not in stored.path.read_bytes()


def test_key_file_validation_is_fail_closed_and_errors_do_not_echo_input(stored, tmp_path):
    path = tmp_path / 'key'
    for raw in (b'synthetic-secret-invalid', b'a' * 63, b'a' * 65, b'a' * 67 + b'ignored'):
        path.write_bytes(raw)
        with pytest.raises(ValueError, match='^invalid_access_code_key$'):
            AccessCodeCipher.from_file(path)
    path.write_text('17' * 32 + '\n')
    assert (
        AccessCodeCipher.from_file(path).decrypt(stored.order['id'], 1, stored.order['access_code_ciphertext'])
        == stored.code
    )
