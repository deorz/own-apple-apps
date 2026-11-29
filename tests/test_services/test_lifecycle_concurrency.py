"""Concurrent web processes must not mistake stale worker snapshots for outcomes."""

import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ownapps.domain.errors import LifecycleError, WorkerRejected
from ownapps.infra.storage import Store
from ownapps.services.lifecycle import Lifecycle
from ownapps_worker.service import Conflict, Coordinator
from tests.worker.test_service_api import ScriptedRunner


class WorkerProxy:
    def __init__(self, coordinator):
        self.coordinator = coordinator
        self.before = lambda action, payload: None
        self.after = lambda action, response: None
        self.calls = []

    def call(self, endpoint, payload):
        action = endpoint.removeprefix('v1/')
        self.calls.append(action)
        self.before(action, payload)
        try:
            result = self.coordinator.call(action, payload)
        except Conflict as exc:
            raise WorkerRejected(str(exc)) from None
        self.after(action, result)
        return result


@pytest.fixture
def env(tmp_path: Path):
    now = [1800000000.0]

    def clock() -> float:
        return now[0]

    coordinator = Coordinator(tmp_path / 'worker', tmp_path / 'published', ScriptedRunner(), clock=clock)
    proxy = WorkerProxy(coordinator)
    store = Store(tmp_path / 'site.sqlite3', clock)
    lifecycle = Lifecycle(store, proxy, clock)
    # Independent connections and instances model multiple ASGI processes.
    other = Lifecycle(Store(tmp_path / 'site.sqlite3', clock), proxy, clock)
    order, _ = store.create_order()
    yield SimpleNamespace(
        now=now,
        coordinator=coordinator,
        proxy=proxy,
        store=store,
        lifecycle=lifecycle,
        other=other,
        order_id=order['id'],
    )
    coordinator.close()


def wait(env, predicate):
    end = time.monotonic() + 3
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.01)
    pytest.fail('Expected state did not arrive')


def waiting_login(env):
    job = env.lifecycle.login(env.order_id, 'synthetic@example.test', 'synthetic-password')
    wait(env, lambda: env.coordinator.call('status', {'order_id': env.order_id})['state'] == 'awaiting_2fa')
    env.lifecycle.refresh(env.order_id)
    assert env.store.order(env.order_id)['auth_state'] == 'waiting_2fa'
    return job


def test_negative_status_before_dispatch_cannot_hide_later_ack(env):
    dispatch, release_dispatch = threading.Event(), threading.Event()
    snapshot, release_snapshot = threading.Event(), threading.Event()
    errors = []

    def before(action, payload):
        if action == 'login':
            dispatch.set()
            if not release_dispatch.wait(3):
                raise AssertionError('Dispatch was not released')

    def after(action, response):
        if action == 'status' and threading.current_thread().name == 'stale-poll':
            snapshot.set()
            if not release_snapshot.wait(3):
                raise AssertionError('Snapshot was not released')

    env.proxy.before, env.proxy.after = before, after

    def do_login():
        try:
            env.lifecycle.login(env.order_id, 'synthetic@example.test', 'synthetic-password')
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=do_login)
    poll = threading.Thread(target=env.other.refresh, args=(env.order_id,), name='stale-poll')
    thread.start()
    try:
        assert dispatch.wait(2)
        # Both a completed early poll and a delayed early snapshot are safe.
        env.other.refresh(env.order_id)
        assert env.store.order(env.order_id)['auth_state'] == 'starting'
        poll.start()
        assert snapshot.wait(2)
        release_dispatch.set()
        thread.join(2)
        assert not thread.is_alive()
        assert not errors
        wait(env, lambda: env.coordinator.call('status', {'order_id': env.order_id})['state'] == 'awaiting_2fa')
        env.lifecycle.refresh(env.order_id)
        release_snapshot.set()
        poll.join(2)
        assert env.store.order(env.order_id)['auth_state'] == 'waiting_2fa'
        assert env.proxy.calls.count('login') == 1
    finally:
        release_dispatch.set()
        release_snapshot.set()
        thread.join(3)
        if poll.ident:
            poll.join(3)


def test_stale_2fa_snapshot_and_duplicate_rejection_do_not_lose_success(env):
    job = waiting_login(env)
    snapshot, release = threading.Event(), threading.Event()

    def after(action, response):
        if action == 'status' and threading.current_thread().name == 'stale-poll':
            snapshot.set()
            if not release.wait(3):
                raise AssertionError('Snapshot was not released')

    env.proxy.after = after
    poll = threading.Thread(target=env.other.refresh, args=(env.order_id,), name='stale-poll')
    poll.start()
    try:
        assert snapshot.wait(2)
        env.lifecycle.auth_action(env.order_id, job['id'], 'code', '001234')
        assert env.store.order(env.order_id)['auth_state'] in ('verifying', 'authenticated')
        release.set()
        poll.join(2)
        assert env.store.order(env.order_id)['auth_state'] in ('verifying', 'authenticated')
        with pytest.raises(LifecycleError):
            env.other.auth_action(env.order_id, job['id'], 'code', '001234')
        assert env.proxy.calls.count('code') == 1
        env.coordinator.thread.join(2)
        # A definitive rejection of a side request must not fail the login.
        with pytest.raises(LifecycleError):
            env.lifecycle.deliver('code', env.store.jobs(env.order_id)[0], {'code': '001234'})
        env.lifecycle.refresh(env.order_id)
        assert env.store.order(env.order_id)['auth_state'] == 'authenticated'
    finally:
        release.set()
        poll.join(3)


def test_crash_before_dispatch_is_finite_without_replaying_credentials(env):
    job, _ = env.lifecycle.reserve(env.order_id, 'login')
    env.other.refresh(env.order_id)
    assert env.store.order(env.order_id)['auth_state'] == 'starting'
    env.now[0] = job['deadline']
    env.other.refresh(env.order_id)
    assert env.store.jobs(env.order_id)[0]['state'] not in ('starting', 'unknown', 'verifying')
    assert 'login' not in env.proxy.calls
    # A suspended sender cannot dispatch an expired reservation afterwards.
    with pytest.raises(LifecycleError):
        env.lifecycle.deliver('login', job, {'account': 'synthetic@example.test', 'password': 'synthetic-password'})
    assert 'login' not in env.proxy.calls


def test_late_success_snapshot_cannot_override_cancel_intent(env):
    job = waiting_login(env)
    env.lifecycle.auth_action(env.order_id, job['id'], 'code', '001234')
    env.coordinator.thread.join(2)
    success = env.coordinator.call('status', {'order_id': env.order_id})
    assert success['state'] == 'authenticated'
    captured = env.store.jobs(env.order_id)[0]
    env.lifecycle.auth_action(env.order_id, job['id'], 'cancel')
    env.lifecycle.apply(captured, success)
    env.lifecycle.refresh(env.order_id)
    assert env.store.order(env.order_id)['auth_state'] == 'cancelled'
    assert env.store.order(env.order_id)['auth_expires_at'] is None
    assert not (env.coordinator.root / 'orders' / env.order_id / 'auth').exists()


def test_cancel_before_worker_acceptance_fences_late_login(env):
    dispatch, release = threading.Event(), threading.Event()
    failures = []

    def before(action, payload):
        if action == 'login':
            dispatch.set()
            if not release.wait(3):
                raise AssertionError('Dispatch was not released')

    env.proxy.before = before

    def do_login():
        try:
            env.lifecycle.login(env.order_id, 'synthetic@example.test', 'synthetic-password')
        except Exception as exc:
            failures.append(exc)

    thread = threading.Thread(target=do_login)
    thread.start()
    try:
        assert dispatch.wait(2)
        job = env.store.jobs(env.order_id)[0]
        env.other.auth_action(env.order_id, job['id'], 'cancel')
        assert env.store.order(env.order_id)['auth_state'] == 'cancelled'
        release.set()
        thread.join(2)
        assert not thread.is_alive()
        assert not failures
        assert env.coordinator.call('status', {'order_id': env.order_id})['state'] == 'cancelled'
        assert env.store.order(env.order_id)['auth_state'] == 'cancelled'
        assert env.coordinator.runner.calls == 0
    finally:
        release.set()
        thread.join(3)
