"""Run as container PID1 with network disabled; no account or Apple calls."""

import json
import os
import queue
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'src'))
from ownapps_worker.runner import BridgeRunner, WorkerFailure

assert os.getpid() == 1, 'This regression must exercise the real PID1 parent'
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    key = root / 'key'
    key.write_bytes(b'synthetic-key-for-pid1-regression-' * 2)
    frames = bytearray()
    read = os.read

    def capture_protocol(fd, count):
        data = read(fd, count)
        frames.extend(data)
        return data

    with patch('ownapps_worker.runner.os.read', capture_protocol):
        try:
            BridgeRunner('/usr/local/bin/ipatool-bridge', key).run(
                'check',
                root / 'auth',
                root / 'unused',
                {'machine': '02:00:00:00:00:01'},
                lambda state: None,
                threading.Event(),
                queue.Queue(),
                time.time() + 15,
            )
        except WorkerFailure as error:
            assert error.code == 'apple_operation_failed'
        else:
            raise AssertionError('An empty synthetic keyring cannot authenticate')
    messages = [json.loads(line) for line in frames.splitlines() if line]
    assert messages == [{'state': 'failed', 'error_code': 'apple_operation_failed'}], (
        'Bridge must read request and report empty keyring, not silently exit before initialization'
    )
print('pid1_bridge_initialization_ok')
