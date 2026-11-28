import queue
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from test_ipa import make_ipa

from ownapps_worker.api import create_worker
from ownapps_worker.runner import WorkerFailure
from ownapps_worker.service import Conflict, Coordinator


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


class WorkerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.runner = ScriptedRunner()
        self.worker = Coordinator(self.root / 'data', self.root / 'published', self.runner)
        self.order = uid()
        self.generation = 0

    def tearDown(self):
        self.worker.close()
        self.temporary.cleanup()

    def request(self, **fields):
        self.generation += 1
        return {'order_id': self.order, 'operation_id': uid(), 'generation': self.generation, **fields}

    def wait(self, expected):
        until = time.monotonic() + 3
        while time.monotonic() < until:
            result = self.worker.call('status', {'order_id': self.order})
            if result['state'] in expected:
                return result
            time.sleep(0.01)
        self.fail(f'state did not reach {expected}: {result}')

    def login(self):
        request = self.request(account='owner@example.test', password='  password with spaces  ')
        self.worker.call('login', request)
        self.wait({'awaiting_2fa'})
        self.worker.call('code', {**request, 'code': '001234'})
        self.wait({'authenticated'})
        self.worker.thread.join(1)
        return request

    def test_login_generation_idempotency_password_and_secret_free_metadata(self):
        request = self.request(account='owner@example.test', password='  password with spaces  ')
        self.worker.call('login', request)
        self.wait({'awaiting_2fa'})
        self.worker.call('login', request)
        self.assertEqual(self.runner.calls, 1)
        with self.assertRaises(Conflict):
            self.worker.call('code', {**request, 'operation_id': uid(), 'code': '001234'})
        self.worker.call('code', {**request, 'code': '001234'})
        self.wait({'authenticated'})
        self.assertEqual(self.runner.password, '  password with spaces  ')
        persisted = (self.root / 'data/state.json').read_text()
        self.assertNotIn('owner@example', persisted)
        self.assertNotIn('password with', persisted)
        self.assertNotIn('001234', persisted)

    def test_wrong_code_cancel_and_explicit_retry(self):
        request = self.request(account='+79991234567', password='secret')
        self.worker.call('login', request)
        self.wait({'awaiting_2fa'})
        self.worker.call('code', {**request, 'code': '999999'})
        self.wait({'failed'})
        self.worker.thread.join(1)
        self.assertEqual(self.runner.calls, 1)
        self.assertFalse((self.root / f'data/orders/{self.order}/auth').exists())
        retry = self.request(account='+79991234567', password='new secret')
        self.worker.call('login', retry)
        self.wait({'awaiting_2fa'})
        self.worker.call('cancel', retry)
        self.assertEqual(self.wait({'cancelled'})['error_code'], 'cancelled')

    def test_cancel_completed_login_removes_auth_and_cannot_cancel_next_generation(self):
        request = self.login()
        result = self.worker.call('cancel', request)
        self.assertEqual(result['state'], 'cancelled')
        self.assertIsNone(result['auth_expires_at'])
        self.assertFalse((self.root / f'data/orders/{self.order}/auth').exists())
        self.assertEqual(self.worker.call('cancel', request)['state'], 'cancelled')
        self.login()
        with self.assertRaises(Conflict):
            self.worker.call('cancel', request)
        self.assertEqual(self.worker.call('status', {'order_id': self.order})['state'], 'authenticated')

    def test_cancel_before_login_delivery_fences_late_submission(self):
        request = self.request(account='owner@example.test', password='secret', kind='login')
        result = self.worker.call('cancel', request)
        self.assertEqual(result['state'], 'cancelled')
        self.assertEqual(self.worker.call('login', request)['state'], 'cancelled')
        self.assertEqual(self.runner.calls, 0)

    def test_verified_download_publication_cleanup_and_closed_order_fence(self):
        old_login = self.login()
        app = uid()
        request = self.request(application_id=app, app_store_id=123)
        with patch(
            'ownapps_worker.service.shutil.disk_usage', return_value=type('Disk', (), {'free': 100 * 1024**3})()
        ):
            self.worker.call('download', request)
        result = self.wait({'verified'})
        self.worker.thread.join(1)
        metadata = result['applications'][0]
        self.worker.call('prepare', self.request(applications=[metadata]))
        self.wait({'prepared'})
        self.worker.thread.join(1)
        self.assertTrue((self.root / f'published/{self.order}/{app}.ipa').exists())
        cleanup = self.request()
        self.assertEqual(self.worker.call('cleanup', cleanup)['state'], 'cleaned')
        self.assertFalse((self.root / f'data/orders/{self.order}').exists())
        self.assertFalse((self.root / f'published/{self.order}').exists())
        with self.assertRaises(Conflict):
            self.worker.call('login', old_login)
        self.assertEqual(self.worker.call('cleanup', cleanup)['state'], 'cleaned')
        self.order = uid()
        self.login()

    def test_cleanup_failure_retains_fence_and_retry_really_deletes(self):
        self.login()
        cleanup = self.request()
        with patch.object(self.worker, '_remove', side_effect=OSError('cannot delete')):
            self.assertEqual(self.worker.call('cleanup', cleanup)['state'], 'unknown')
        self.assertEqual(self.worker.call('status', {'order_id': self.order})['state'], 'unknown')
        self.assertEqual(self.worker.call('cleanup', cleanup)['state'], 'cleaned')
        self.assertFalse((self.root / f'data/orders/{self.order}').exists())

    def test_restart_during_failed_cleanup_never_revalidates_closed_account(self):
        self.login()
        cleanup = self.request()
        with patch.object(self.worker, '_remove', side_effect=OSError('cannot delete')):
            self.worker.call('cleanup', cleanup)
        self.worker.close()
        before = self.runner.calls
        self.worker = Coordinator(self.root / 'data', self.root / 'published', self.runner)
        self.assertEqual(self.runner.calls, before)
        self.assertEqual(self.worker.call('status', {'order_id': self.order})['state'], 'unknown')
        self.assertEqual(self.worker.call('cleanup', cleanup)['state'], 'cleaned')

    def test_restart_does_not_trust_saved_authorization(self):
        self.login()
        self.worker.close()
        self.runner.fail_check = True
        self.worker = Coordinator(self.root / 'data', self.root / 'published', self.runner)
        result = self.wait({'failed'})
        self.assertEqual(result['error_code'], 'auth_required')
        self.assertIsNone(result['auth_expires_at'])

    def test_cached_download_rebind_and_publication_exact_selection(self):
        self.login()
        first, second = uid(), uid()
        with patch(
            'ownapps_worker.service.shutil.disk_usage', return_value=type('Disk', (), {'free': 100 * 1024**3})()
        ):
            self.worker.call('download', self.request(application_id=first, app_store_id=123))
            self.wait({'verified'})
            self.worker.thread.join(1)
            before = self.runner.calls
            result = self.worker.call('download', self.request(application_id=second, app_store_id=123))
        self.assertEqual(before, self.runner.calls)
        selected = next(app for app in result['applications'] if app['id'] == second)
        publication = self.request(applications=[selected])
        result = self.worker.call('prepare', publication)
        result = self.wait({'prepared'})
        self.worker.thread.join(1)
        self.assertEqual([app['id'] for app in result['applications']], [second])
        self.assertEqual([app['id'] for app in self.worker.call('status', publication)['applications']], [second])

    def test_auth_cleanup_preserves_verified_and_published_files(self):
        self.login()
        app = uid()
        with patch(
            'ownapps_worker.service.shutil.disk_usage', return_value=type('Disk', (), {'free': 100 * 1024**3})()
        ):
            self.worker.call('download', self.request(application_id=app, app_store_id=123))
        result = self.wait({'verified'})
        self.worker.thread.join(1)
        self.worker.call('prepare', self.request(applications=result['applications']))
        self.wait({'prepared'})
        self.worker.thread.join(1)
        request = self.request()
        self.assertEqual(self.worker.call('auth_cleanup', request)['state'], 'auth_required')
        self.assertEqual(self.worker.call('auth_cleanup', request)['state'], 'auth_required')
        self.assertTrue((self.root / f'published/{self.order}/{app}.ipa').exists())
        self.assertFalse((self.root / f'data/orders/{self.order}/auth').exists())

    def test_completed_tombstones_pruned_after_30_days_pending_kept(self):
        self.login()
        self.worker.call('cleanup', self.request())
        pending = uid()
        self.worker.data['closed'][pending] = {'complete': False, 'closed_at': 0, 'generation': 1}
        self.worker.clock = lambda: time.time() + 31 * 86400
        with self.worker.lock:
            self.worker._prune()
        self.assertNotIn(self.order, self.worker.data['closed'])
        self.assertIn(pending, self.worker.data['closed'])

    def test_private_api_rejects_missing_auth_and_oversized_input(self):
        with TestClient(create_worker(self.worker, 't' * 32)) as client:
            self.assertEqual(client.post('/v1/status', json={'order_id': self.order}).status_code, 401)
            headers = {'Authorization': 'Bearer ' + 't' * 32}
            self.assertEqual(client.post('/v1/status', headers=headers, content='x' * 16385).status_code, 413)
            self.assertEqual(
                client.post('/v1/status', headers=headers, json={'order_id': self.order}).json()['state'], 'idle'
            )

    def test_deadline_with_fake_clock(self):
        now = [1000.0]
        self.worker.close()
        self.worker = Coordinator(self.root / 'data', self.root / 'published', self.runner, clock=lambda: now[0])
        request = self.request(account='person@example.test', password='secret', deadline=1010)
        self.worker.call('login', request)
        self.wait({'awaiting_2fa'})
        now[0] = 1011
        self.assertEqual(self.wait({'failed'})['error_code'], 'timed_out')
