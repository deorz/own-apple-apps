"""Web lifecycle ↔ real worker API contract; only Apple calls are synthetic.

These scenarios catch protocol disagreements that independent fake workers do
not catch. ZIP verification, coordinator persistence and publication are real.
"""

import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from ownapps.domain.errors import WorkerError
from ownapps.infra.storage import Store
from ownapps.services.lifecycle import Lifecycle
from ownapps_worker.api import create_worker
from ownapps_worker.service import Coordinator
from tests.worker.test_service_api import ScriptedRunner


class WorkerHTTP:
    def __init__(self, coordinator):
        self.token = 'synthetic-integration-service-secret'
        self.client = TestClient(create_worker(coordinator, self.token))

    def call(self, endpoint, payload):
        response = self.client.post('/' + endpoint, json=payload, headers={'Authorization': 'Bearer ' + self.token})
        if response.status_code >= 400:
            raise WorkerError('worker_unavailable')
        return response.json()


@pytest.fixture
def env(tmp_path: Path):
    now = [1800000000.0]
    runner = ScriptedRunner()
    coordinator = Coordinator(tmp_path / 'worker', tmp_path / 'published', runner, clock=lambda: now[0])
    store = Store(str(tmp_path / 'site.db'), lambda: now[0])
    lifecycle = Lifecycle(store, WorkerHTTP(coordinator), lambda: now[0])
    # Fixtures are a few KiB; production reserves room for 4 GiB downloads.
    # Keep the Docker test /tmp at 32 MiB and isolate only this capacity probe.
    with patch('ownapps_worker.service.shutil.disk_usage', return_value=SimpleNamespace(free=16 * 1024**3)):
        order, _ = store.create_order()
        yield SimpleNamespace(
            root=tmp_path,
            now=now,
            runner=runner,
            coordinator=coordinator,
            store=store,
            lifecycle=lifecycle,
            order_id=order['id'],
        )
    coordinator.close()


def wait(env, predicate, reason):
    until = time.monotonic() + 5
    while time.monotonic() < until:
        env.lifecycle.refresh(env.order_id)
        if predicate():
            return
        time.sleep(0.01)
    pytest.fail(reason)


def authorize(env):
    job = env.lifecycle.login(env.order_id, 'synthetic@example.invalid', ' synthetic password ')
    wait(env, lambda: env.store.order(env.order_id)['auth_state'] == 'waiting_2fa', '2FA not requested')
    env.lifecycle.auth_action(env.order_id, job['id'], 'code', '001234')
    wait(env, lambda: env.store.order(env.order_id)['auth_state'] == 'authenticated', 'Authorization not confirmed')


def download(env, app_store_id):
    env.lifecycle.select(env.order_id, str(app_store_id))
    application = next(a for a in env.store.applications(env.order_id) if a['app_store_id'] == app_store_id)
    env.lifecycle.download(env.order_id, application['id'])
    wait(
        env,
        lambda: env.lifecycle.application(env.order_id, application['id'])['state'] == 'verified',
        'IPA not verified',
    )
    return application['id']


def test_authorization_expiry_cleans_auth_but_preserves_published_files(env):
    authorize(env)
    auth_expiry = env.store.order(env.order_id)['auth_expires_at']
    env.now[0] += 60
    app_id = download(env, 123456789)
    env.lifecycle.publish(env.order_id)
    wait(env, lambda: env.store.order(env.order_id)['state'] == 'published', 'Publication did not finish')
    published = env.root / 'published' / env.order_id / (app_id + '.ipa')
    assert published.is_file()
    env.now[0] = auth_expiry
    env.lifecycle.tick()
    order = env.store.order(env.order_id)
    assert order['state'] == 'published'
    assert order['auth_state'] == 'expired'
    assert order['auth_expires_at'] is None
    assert published.is_file()
    assert not (env.root / 'worker' / 'orders' / env.order_id / 'auth').exists()
    assert env.lifecycle.available(order)
    assert not any(job['state'] in ('preparing', 'unknown') for job in env.store.jobs(env.order_id))


def test_remove_readd_reuses_verified_file_and_publish_returns_selected_set(env):
    authorize(env)
    first = download(env, 123456789)
    download(env, 987654321)
    calls = env.runner.calls
    env.lifecycle.remove(env.order_id, first)
    replacement = download(env, 123456789)
    assert first != replacement
    assert env.runner.calls == calls, 'Verified App Store ID was downloaded twice'
    other = next(a for a in env.store.applications(env.order_id) if a['app_store_id'] == 987654321)
    env.lifecycle.remove(env.order_id, other['id'])
    env.lifecycle.publish(env.order_id)
    wait(env, lambda: env.store.order(env.order_id)['state'] == 'published', 'Publication did not finish')
    assert env.store.order(env.order_id)['state'] == 'published'
    assert len(env.store.applications(env.order_id)) == 1
    assert (env.root / 'published' / env.order_id / (replacement + '.ipa')).is_file()


def test_close_during_worker_verification_prevents_late_publication(env):
    authorize(env)
    download(env, 123456789)
    entered, release = threading.Event(), threading.Event()

    def stalled_verification(path, expected_id, *, check):
        entered.set()
        while not release.wait(0.01):
            check()
        pytest.fail('Verification should be cancelled before release')

    try:
        with patch('ownapps_worker.service.verify_ipa', stalled_verification):
            env.lifecycle.publish(env.order_id)
            assert entered.wait(2), 'Worker did not begin publication verification'
            env.lifecycle.close(env.order_id)
            env.lifecycle.cleanup(env.store.order(env.order_id))
    finally:
        release.set()
    order = env.store.order(env.order_id)
    assert order['state'] == 'closed'
    assert order['cleanup_state'] == 'done'
    assert order['slot'] is None
    assert not (env.root / 'published' / env.order_id).exists()
    assert not (env.root / 'worker' / 'orders' / env.order_id).exists()
    assert env.store.create_order() is not None, 'Cleaned slot was not released'
