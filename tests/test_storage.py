"""Store: schema, order creation, sessions and login limits."""

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from ownapps.domain.errors import AccessCodeError
from ownapps.infra.security import hash_password, verify_password
from ownapps.infra.storage import Store

if TYPE_CHECKING:
    from collections.abc import Callable


def make_store(path: Path, clock: 'Callable[[], float]') -> Store:
    return Store(str(path / 'test.sqlite3'), clock)


@pytest.fixture()
def store(tmp_path: Path) -> Store:
    now = [1000.0]
    return make_store(tmp_path, lambda: now[0])


def test_create_order_returns_code_and_occupies_slot(store: Store) -> None:
    result = store.create_order()
    assert result is not None
    order, code = result
    assert verify_password(code, order['access_code_hash'])
    assert order['state'] == 'preparing'
    assert store.current()['id'] == order['id']
    assert store.create_order() is None


def test_session_roundtrip_and_roles(store: Store) -> None:
    result = store.create_order()
    assert result is not None
    order, _ = result
    raw = store.new_session('operator', '', order)
    assert store.session(raw, 'operator') is not None
    assert store.session(raw, 'client') is None
    assert store.session(raw, 'anonymous_operator') is None


def test_new_session_replaces_old(store: Store) -> None:
    result = store.create_order()
    assert result is not None
    order, _ = result
    old = store.new_session('operator', '', order)
    new = store.new_session('operator', old, order)
    assert store.session(old, 'operator') is None
    assert store.session(new, 'operator') is not None


def test_reserve_attempt_caps_at_five(store: Store) -> None:
    for _ in range(5):
        assert store.reserve_attempt('operator')
    assert not store.reserve_attempt('operator')
    store.clear_attempts('operator')
    assert store.reserve_attempt('operator')


def test_reserve_attempt_resets_after_window(tmp_path: Path) -> None:
    now = {'t': 1000.0}
    store = make_store(tmp_path, lambda: now['t'])
    for _ in range(5):
        assert store.reserve_attempt('operator')
    assert not store.reserve_attempt('operator')
    now['t'] = 2000.0
    assert store.reserve_attempt('operator')


def test_reissue_requires_cipher(store: Store) -> None:
    result = store.create_order()
    assert result is not None
    order, _ = result
    with pytest.raises(AccessCodeError) as info:
        store.reissue_access_code(order['id'], 1)
    assert info.value.code == 'access_code_unavailable'


def test_invalid_password_hash_rejected() -> None:
    assert not verify_password('x', hash_password('y'))
