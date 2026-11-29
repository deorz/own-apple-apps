"""Worker HTTP API over a real Coordinator with a scripted runner (no Apple calls)."""

import queue
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from ownapps_worker.api import create_worker
from ownapps_worker.runner import WorkerFailure
from ownapps_worker.service import Conflict, Coordinator
from tests.worker.test_ipa import make_ipa


def uid():
    return str(uuid.uuid4())


class ScriptedRunner:
    def __init__(self):
        self.calls = 0
        self.fail_check = False
        self.password = None

    def run(self, action, directory, output, payload, on_event, cancel, codes, deadline, clock):
        self.calls += 1
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'test-state').write_text('test session')
        if action == 'login':
            self.password = payload['password']
            on_event('awaiting_2fa')
            while clock() < deadline:
                if cancel.is_set():
                    raise WorkerFailure('cancelled')
                try:
                    code = codes.get(timeout=0.01)
                    break
                except queue.Empty:
                    pass
            else:
                raise WorkerFailure('timed_out')
            if code != '001234':
                raise WorkerFailure('apple_operation_failed')
            on_event('authenticated')
        elif action == 'check':
            if self.fail_check:
                raise WorkerFailure('auth_required')
            on_event('authenticated')
        else:
            make_ipa(output, payload['app_store_id'])
            on_event('downloaded')


@pytest.fixture
def env(tmp_path: Path):
    root = tmp_path
    runner = ScriptedRunner()
    worker = Coordinator(root / 'data', root / 'published', runner)
    env = SimpleNamespace(root=root, runner=runner, worker=worker, order=uid(), generation=0)
    yield env
    env.worker.close()


def request(env, **fields):
    env.generation += 1
    return {'order_id': env.order, 'operation_id': uid(), 'generation': env.generation, **fields}


def wait(env, expected):
    until = time.monotonic() + 3
    result = None
    while time.monotonic() < until:
        result = env.worker.call('status', {'order_id': env.order})
        if result['state'] in expected:
            return result
        time.sleep(0.01)
    pytest.fail(f'state did not reach {expected}: {result}')


def login(env):
    req = request(env, account='owner@example.test', password='  password with spaces  ')
    env.worker.call('login', req)
    wait(env, {'awaiting_2fa'})
    env.worker.call('code', {**req, 'code': '001234'})
    wait(env, {'authenticated'})
    env.worker.thread.join(1)
    return req


def test_login_generation_idempotency_password_and_secret_free_metadata(env):
    req = request(env, account='owner@example.test', password='  password with spaces  ')
    env.worker.call('login', req)
    wait(env, {'awaiting_2fa'})
    env.worker.call('login', req)
    assert env.runner.calls == 1
    with pytest.raises(Conflict):
        env.worker.call('code', {**req, 'operation_id': uid(), 'code': '001234'})
    env.worker.call('code', {**req, 'code': '001234'})
    wait(env, {'authenticated'})
    assert env.runner.password == '  password with spaces  '
    persisted = (env.root / 'data/state.json').read_text()
    assert 'owner@example' not in persisted
    assert 'password with' not in persisted
    assert '001234' not in persisted


def test_wrong_code_cancel_and_explicit_retry(env):
    req = request(env, account='+79991234567', password='secret')
    env.worker.call('login', req)
    wait(env, {'awaiting_2fa'})
    env.worker.call('code', {**req, 'code': '999999'})
    wait(env, {'failed'})
    env.worker.thread.join(1)
    assert env.runner.calls == 1
    assert not (env.root / f'data/orders/{env.order}/auth').exists()
    retry = request(env, account='+79991234567', password='new secret')
    env.worker.call('login', retry)
    wait(env, {'awaiting_2fa'})
    env.worker.call('cancel', retry)
    assert wait(env, {'cancelled'})['error_code'] == 'cancelled'


def test_cancel_completed_login_removes_auth_and_cannot_cancel_next_generation(env):
    req = login(env)
    result = env.worker.call('cancel', req)
    assert result['state'] == 'cancelled'
    assert result['auth_expires_at'] is None
    assert not (env.root / f'data/orders/{env.order}/auth').exists()
    assert env.worker.call('cancel', req)['state'] == 'cancelled'
    login(env)
    with pytest.raises(Conflict):
        env.worker.call('cancel', req)
    assert env.worker.call('status', {'order_id': env.order})['state'] == 'authenticated'


def test_cancel_before_login_delivery_fences_late_submission(env):
    req = request(env, account='owner@example.test', password='secret', kind='login')
    result = env.worker.call('cancel', req)
    assert result['state'] == 'cancelled'
    assert env.worker.call('login', req)['state'] == 'cancelled'
    assert env.runner.calls == 0


def test_verified_download_publication_cleanup_and_closed_order_fence(env):
    old_login = login(env)
    app = uid()
    req = request(env, application_id=app, app_store_id=123)
    with patch('ownapps_worker.service.shutil.disk_usage', return_value=type('Disk', (), {'free': 100 * 1024**3})()):
        env.worker.call('download', req)
    result = wait(env, {'verified'})
    env.worker.thread.join(1)
    metadata = result['applications'][0]
    env.worker.call('prepare', request(env, applications=[metadata]))
    wait(env, {'prepared'})
    env.worker.thread.join(1)
    assert (env.root / f'published/{env.order}/{app}.ipa').exists()
    cleanup = request(env)
    assert env.worker.call('cleanup', cleanup)['state'] == 'cleaned'
    assert not (env.root / f'data/orders/{env.order}').exists()
    assert not (env.root / f'published/{env.order}').exists()
    with pytest.raises(Conflict):
        env.worker.call('login', old_login)
    assert env.worker.call('cleanup', cleanup)['state'] == 'cleaned'
    env.order = uid()
    login(env)


def test_cleanup_failure_retains_fence_and_retry_really_deletes(env):
    login(env)
    cleanup = request(env)
    with patch.object(env.worker, '_remove', side_effect=OSError('cannot delete')):
        assert env.worker.call('cleanup', cleanup)['state'] == 'unknown'
    assert env.worker.call('status', {'order_id': env.order})['state'] == 'unknown'
    assert env.worker.call('cleanup', cleanup)['state'] == 'cleaned'
    assert not (env.root / f'data/orders/{env.order}').exists()


def test_restart_during_failed_cleanup_never_revalidates_closed_account(env):
    login(env)
    cleanup = request(env)
    with patch.object(env.worker, '_remove', side_effect=OSError('cannot delete')):
        env.worker.call('cleanup', cleanup)
    env.worker.close()
    before = env.runner.calls
    env.worker = Coordinator(env.root / 'data', env.root / 'published', env.runner)
    assert env.runner.calls == before
    assert env.worker.call('status', {'order_id': env.order})['state'] == 'unknown'
    assert env.worker.call('cleanup', cleanup)['state'] == 'cleaned'


def test_restart_does_not_trust_saved_authorization(env):
    login(env)
    env.worker.close()
    env.runner.fail_check = True
    env.worker = Coordinator(env.root / 'data', env.root / 'published', env.runner)
    result = wait(env, {'failed'})
    assert result['error_code'] == 'auth_required'
    assert result['auth_expires_at'] is None


def test_cached_download_rebind_and_publication_exact_selection(env):
    login(env)
    first, second = uid(), uid()
    with patch('ownapps_worker.service.shutil.disk_usage', return_value=type('Disk', (), {'free': 100 * 1024**3})()):
        env.worker.call('download', request(env, application_id=first, app_store_id=123))
        wait(env, {'verified'})
        env.worker.thread.join(1)
        before = env.runner.calls
        result = env.worker.call('download', request(env, application_id=second, app_store_id=123))
    assert before == env.runner.calls
    selected = next(app for app in result['applications'] if app['id'] == second)
    publication = request(env, applications=[selected])
    env.worker.call('prepare', publication)
    result = wait(env, {'prepared'})
    env.worker.thread.join(1)
    assert [app['id'] for app in result['applications']] == [second]
    assert [app['id'] for app in env.worker.call('status', publication)['applications']] == [second]


def test_auth_cleanup_preserves_verified_and_published_files(env):
    login(env)
    app = uid()
    with patch('ownapps_worker.service.shutil.disk_usage', return_value=type('Disk', (), {'free': 100 * 1024**3})()):
        env.worker.call('download', request(env, application_id=app, app_store_id=123))
    result = wait(env, {'verified'})
    env.worker.thread.join(1)
    env.worker.call('prepare', request(env, applications=result['applications']))
    wait(env, {'prepared'})
    env.worker.thread.join(1)
    req = request(env)
    assert env.worker.call('auth_cleanup', req)['state'] == 'auth_required'
    assert env.worker.call('auth_cleanup', req)['state'] == 'auth_required'
    assert (env.root / f'published/{env.order}/{app}.ipa').exists()
    assert not (env.root / f'data/orders/{env.order}/auth').exists()


def test_completed_tombstones_pruned_after_30_days_pending_kept(env):
    login(env)
    env.worker.call('cleanup', request(env))
    pending = uid()
    env.worker.data['closed'][pending] = {'complete': False, 'closed_at': 0, 'generation': 1}
    env.worker.clock = lambda: time.time() + 31 * 86400
    with env.worker.lock:
        env.worker._prune()
    assert env.order not in env.worker.data['closed']
    assert pending in env.worker.data['closed']


def test_private_api_rejects_missing_auth_and_oversized_input(env):
    with TestClient(create_worker(env.worker, 't' * 32)) as client:
        assert client.post('/v1/status', json={'order_id': env.order}).status_code == 401
        headers = {'Authorization': 'Bearer ' + 't' * 32}
        assert client.post('/v1/status', headers=headers, content='x' * 16385).status_code == 413
        assert client.post('/v1/status', headers=headers, json={'order_id': env.order}).json()['state'] == 'idle'


def test_deadline_with_fake_clock(env):
    now = [1000.0]
    env.worker.close()
    env.worker = Coordinator(env.root / 'data', env.root / 'published', env.runner, clock=lambda: now[0])
    req = request(env, account='person@example.test', password='secret', deadline=1010)
    env.worker.call('login', req)
    wait(env, {'awaiting_2fa'})
    now[0] = 1011
    assert wait(env, {'failed'})['error_code'] == 'timed_out'
