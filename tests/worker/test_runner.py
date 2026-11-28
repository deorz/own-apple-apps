import queue
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ownapps_worker.runner import BRIDGE_ERRORS, BridgeRunner, WorkerFailure

BRIDGE = Path(__file__).parent / 'fixtures/runner_bridge.py'


class RunnerTests(unittest.TestCase):
    def test_failure_codes_are_fixed_allowlist_and_unknown_text_is_discarded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / 'key'
            key.write_text('k' * 32)
            for code in [*BRIDGE_ERRORS, 'synthetic@example.test password=secret code=001234']:
                with self.subTest(code=code), self.assertRaises(WorkerFailure) as failure:
                    BridgeRunner(BRIDGE, key).run(
                        'login',
                        root / 'auth',
                        root / 'unused',
                        {'synthetic_error': code},
                        lambda state: None,
                        threading.Event(),
                        queue.Queue(),
                        time.time() + 30,
                    )
                self.assertEqual(failure.exception.code, code if code in BRIDGE_ERRORS else 'apple_operation_failed')

    def test_download_survives_temporary_file_disappearing_during_progress_check(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / 'key'
            key.write_text('k' * 32)
            output = root / 'out.ipa'
            temporary = root / 'out.ipa.tmp'
            temporary.write_bytes(b'in-progress download')
            original_stat = Path.stat
            removed = []

            def disappear_after_stat(path, *args, **kwargs):
                result = original_stat(path, *args, **kwargs)
                if path == temporary and not removed:
                    # Simulate ipatool removing its temporary file immediately
                    # after the filesystem reports its current size.
                    temporary.unlink()
                    removed.append(True)
                return result

            with patch.object(Path, 'stat', disappear_after_stat):
                result = BridgeRunner(BRIDGE, key).run(
                    'download',
                    root / 'auth',
                    output,
                    {},
                    lambda state: None,
                    threading.Event(),
                    queue.Queue(),
                    time.time() + 5,
                )
            self.assertEqual(result, 'downloaded')
            self.assertTrue(removed)
            self.assertEqual(output.read_bytes(), b'synthetic completed download')

    def test_real_process_secrets_only_stdin_and_fd(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / 'key'
            key.write_text('synthetic-separate-key-' * 3)
            codes = queue.Queue()

            def event(state):
                if state == 'awaiting_2fa':
                    codes.put('001234')

            result = BridgeRunner(BRIDGE, key).run(
                'login',
                root / 'auth',
                root / 'unused',
                {'account': 'synthetic@example.test', 'password': '  synthetic-password  '},
                event,
                threading.Event(),
                codes,
                time.time() + 5,
            )
            self.assertEqual(result, 'authenticated')
            audit = (root / 'auth/audit').read_text()
            for secret in ('synthetic-password', 'synthetic@example.test', '001234', 'synthetic-separate-key'):
                self.assertNotIn(secret, audit)

    def test_zero_exit_without_auth_confirmation_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key = root / 'key'
            key.write_text('k' * 32)
            with self.assertRaises(WorkerFailure) as failure:
                BridgeRunner(BRIDGE, key).run(
                    'check',
                    root / 'auth',
                    root / 'unused',
                    {},
                    lambda state: None,
                    threading.Event(),
                    queue.Queue(),
                    time.time() + 5,
                )
            self.assertEqual(failure.exception.code, 'apple_operation_failed')
