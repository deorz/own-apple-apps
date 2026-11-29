"""Lifecycle: input validation, worker endpoint naming, core job flows."""

from pathlib import Path
from typing import Any

import pytest

from ownapps.domain.errors import LifecycleError, WorkerRejected
from ownapps.infra.storage import Store
from ownapps.services.lifecycle import Lifecycle, app_store_id, endpoint, identifier

ORDER_ID = '01234567-89ab-cdef-0123-456789abcdef'
ORDER_JOB_ID = 'aaaaaaa1-89ab-cdef-0123-456789abcdef'


class FakeWorker:
    def __init__(self, responses: list[dict[str, Any]] | None = None) -> None:
        self.responses = responses or []
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, endpoint_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((endpoint_name, payload))
        if self.responses:
            response = self.responses.pop(0)
            if 'raise' in response:
                raise WorkerRejected(response['raise'])
            return response
        return {'state': 'idle'}


def make(tmp_path: Path, worker: FakeWorker, clock: float = 1000.0) -> tuple[Lifecycle, Store]:
    now = [clock]
    store = Store(str(tmp_path / 'lifecycle.sqlite3'), lambda: now[0])
    return Lifecycle(store, worker, lambda: now[0]), store


def create(store: Store) -> dict[str, Any]:
    result = store.create_order()
    assert result is not None
    order, _ = result
    return dict(order)


def test_identifier_normalizes_uuid() -> None:
    assert identifier(ORDER_ID) == ORDER_ID
    assert identifier(ORDER_ID.upper()) == ORDER_ID


def test_identifier_rejects_garbage() -> None:
    for value in ('', 'x', 42, None, '../etc'):
        with pytest.raises(LifecycleError) as info:
            identifier(value)
        assert info.value.status == 400


def test_app_store_id_accepts_number_and_url() -> None:
    assert app_store_id(' 492224193 ') == 492224193
    assert app_store_id('https://apps.apple.com/ru/app/id492224193') == 492224193
    assert app_store_id('https://apps.apple.com/app/id123?x=1') == 123


def test_app_store_id_rejects_bad_input() -> None:
    for value in ('', 'abc', 'http://apps.apple.com/app/id1', 'https://evil.com/id1', '0', '-5', '9' * 20):
        with pytest.raises(LifecycleError):
            app_store_id(value)


def test_endpoint_prefixes_version() -> None:
    assert endpoint('login') == 'v1/login'
    assert endpoint('status') == 'v1/status'


def test_login_flow_reaches_worker_and_persists_auth(tmp_path: Path) -> None:
    worker = FakeWorker(
        [
            {'state': 'waiting_2fa'},
        ]
    )
    lifecycle, store = make(tmp_path, worker)
    order = create(store)
    job = lifecycle.login(order['id'], 'user@example.com', 'pw')
    assert job['kind'] == 'login'
    assert worker.calls[0][0] == 'v1/login'
    assert worker.calls[0][1]['account'] == 'user@example.com'
    updated = store.order(order['id'])
    assert updated['auth_state'] == 'waiting_2fa'


def test_login_rejects_credential_shape_before_any_call(tmp_path: Path) -> None:
    worker = FakeWorker()
    lifecycle, store = make(tmp_path, worker)
    order = create(store)
    for account, password in (
        ('', 'pw'),
        ('a\r\nb', 'pw'),
        ('user@example.com', ''),
        ('user@example.com', 'p\x00w'),
        ('x' * 321, 'pw'),
    ):
        with pytest.raises(LifecycleError) as info:
            lifecycle.login(order['id'], account, password)
        assert info.value.code == 'invalid_credentials_form'
    assert worker.calls == []


def test_auth_action_requires_six_digit_code(tmp_path: Path) -> None:
    lifecycle, store = make(tmp_path, FakeWorker())
    order = create(store)
    with pytest.raises(LifecycleError) as info:
        lifecycle.auth_action(order['id'], ORDER_JOB_ID, 'code', '12')
    assert info.value.code == 'invalid_code_form'


def test_reserve_is_idempotent_per_operation(tmp_path: Path) -> None:
    lifecycle, store = make(tmp_path, FakeWorker())
    order = create(store)
    first, fresh = lifecycle.reserve(order['id'], 'login', operation_id=ORDER_JOB_ID)
    assert first is not None and fresh
    second, fresh_again = lifecycle.reserve(order['id'], 'login', operation_id=ORDER_JOB_ID)
    assert second is not None and not fresh_again
    assert second['id'] == first['id']


def test_download_requires_authentication(tmp_path: Path) -> None:
    lifecycle, store = make(tmp_path, FakeWorker())
    order = create(store)
    with pytest.raises(LifecycleError) as info:
        lifecycle.reserve(order['id'], 'download', app_id=ORDER_JOB_ID)
    assert info.value.code == 'reauth_required'


def test_result_validates_shape(tmp_path: Path) -> None:
    lifecycle, store = make(tmp_path, FakeWorker())
    order = create(store)
    with pytest.raises(LifecycleError) as info:
        lifecycle.result(order['id'], ORDER_JOB_ID, 'maybe', 'iPhone 15', '17.0', '')
    assert info.value.code == 'invalid_device_result'


def test_close_then_cleanup(tmp_path: Path) -> None:
    class CleanupEchoWorker:
        def __init__(self) -> None:
            self.seen: dict[str, Any] = {}

        def call(self, endpoint_name: str, payload: dict[str, Any]) -> dict[str, Any]:
            self.seen = dict(payload)
            return {
                'state': 'cleaned',
                'order_id': payload['order_id'],
                'operation_id': payload['operation_id'],
                'generation': payload['generation'],
            }

    worker = CleanupEchoWorker()
    lifecycle, store = make(tmp_path, worker)  # type: ignore[arg-type]
    order = create(store)
    lifecycle.close(order['id'])
    closed = store.order(order['id'])
    assert closed['state'] == 'closed'
    assert closed['access_code_hash'] == ''
    lifecycle.cleanup(closed)
    assert worker.seen['order_id'] == order['id']
    final = store.order(order['id'])
    assert final['cleanup_state'] == 'done'
    assert final['slot'] is None


def test_cleanup_failure_keeps_slot_occupied(tmp_path: Path) -> None:
    lifecycle, store = make(tmp_path, FakeWorker([{'state': 'idle'}]))
    order = create(store)
    lifecycle.close(order['id'])
    closed = store.order(order['id'])
    lifecycle.cleanup(closed)
    final = store.order(order['id'])
    assert final['cleanup_state'] == 'error'
    assert final['error_code'] == 'cleanup_failed'
