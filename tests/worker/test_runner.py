"""BridgeRunner protocol: fixed failure codes, secret hygiene, edge cases."""

import queue
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from ownapps_worker.runner import BRIDGE_ERRORS, BridgeRunner, WorkerFailure

BRIDGE = Path(__file__).parent / 'fixtures/runner_bridge.py'


@pytest.mark.parametrize('code', [*sorted(BRIDGE_ERRORS), 'synthetic@example.test password=secret code=001234'])
def test_failure_codes_are_fixed_allowlist_and_unknown_text_is_discarded(tmp_path, code):
    key = tmp_path / 'key'
    key.write_text('k' * 32)
    with pytest.raises(WorkerFailure) as failure:
        BridgeRunner(BRIDGE, key).run(
            'login',
            tmp_path / 'auth',
            tmp_path / 'unused',
            {'synthetic_error': code},
            lambda state: None,
            threading.Event(),
            queue.Queue(),
            time.time() + 30,
        )
    assert failure.value.code == (code if code in BRIDGE_ERRORS else 'apple_operation_failed')


def test_download_survives_temporary_file_disappearing_during_progress_check(tmp_path):
    key = tmp_path / 'key'
    key.write_text('k' * 32)
    output = tmp_path / 'out.ipa'
    temporary = tmp_path / 'out.ipa.tmp'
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
            tmp_path / 'auth',
            output,
            {},
            lambda state: None,
            threading.Event(),
            queue.Queue(),
            time.time() + 5,
        )
    assert result == 'downloaded'
    assert removed
    assert output.read_bytes() == b'synthetic completed download'


def test_real_process_secrets_only_stdin_and_fd(tmp_path):
    key = tmp_path / 'key'
    key.write_text('synthetic-separate-key-' * 3)
    codes = queue.Queue()

    def event(state):
        if state == 'awaiting_2fa':
            codes.put('001234')

    result = BridgeRunner(BRIDGE, key).run(
        'login',
        tmp_path / 'auth',
        tmp_path / 'unused',
        {'account': 'synthetic@example.test', 'password': '  synthetic-password  '},
        event,
        threading.Event(),
        codes,
        time.time() + 5,
    )
    assert result == 'authenticated'
    audit = (tmp_path / 'auth/audit').read_text()
    for secret in ('synthetic-password', 'synthetic@example.test', '001234', 'synthetic-separate-key'):
        assert secret not in audit


def test_zero_exit_without_auth_confirmation_fails(tmp_path):
    key = tmp_path / 'key'
    key.write_text('k' * 32)
    with pytest.raises(WorkerFailure) as failure:
        BridgeRunner(BRIDGE, key).run(
            'check',
            tmp_path / 'auth',
            tmp_path / 'unused',
            {},
            lambda state: None,
            threading.Event(),
            queue.Queue(),
            time.time() + 5,
        )
    assert failure.value.code == 'apple_operation_failed'
