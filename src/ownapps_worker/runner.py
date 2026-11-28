"""Bounded subprocess transport. Secrets only cross stdin and an inherited FD."""

import json
import os
import queue
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from ownapps_worker.ipa import MAX_IPA

BRIDGE_ERRORS: Final[frozenset[str]] = frozenset(
    {
        'auth_required',
        'license_required',
        'apple_operation_failed',
        'apple_bag_failed',
        'apple_assets_failed',
        'apple_runtime_failed',
        'apple_provisioning_failed',
        'apple_auth_response_failed',
        'worker_network_failed',
        'worker_storage_failed',
    }
)

CHILD_ENVIRONMENT: Final[dict[str, str]] = {
    'PATH': '/usr/local/bin:/usr/bin:/bin',
    'LANG': 'C.UTF-8',
}

PROGRESS_TIMEOUT_SECONDS = 300
CODE_WAIT_SECONDS = 300
STATUS_BUFFER_LIMIT = 65536
CHUNK_SIZE = 4096
SELECT_INTERVAL = 0.1


class WorkerFailure(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class BridgeRunner:
    def __init__(self, binary: str | Path, key_file: str | Path) -> None:
        self.binary = str(binary)
        self.key_file = Path(key_file)

    def run(
        self,
        action: str,
        directory: str | Path,
        output: str | Path,
        payload: dict[str, Any],
        on_event: Callable[[str], None],
        cancel: threading.Event,
        codes: queue.Queue[str],
        deadline: float,
        clock: Callable[[], float] = time.time,
    ) -> str:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        cache = directory / 'cache'
        cache.mkdir(mode=0o700, exist_ok=True)
        # No inherited user credentials or general environment in the child.
        environment = CHILD_ENVIRONMENT | {'XDG_CACHE_HOME': str(cache), 'TMPDIR': str(directory)}
        with self.key_file.open('rb') as key:
            process = subprocess.Popen(
                [self.binary, action, str(directory), str(output), str(key.fileno())],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=environment,
                pass_fds=(key.fileno(),),
                start_new_session=True,
                bufsize=0,
            )
        assert process.stdin is not None
        assert process.stdout is not None
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        state: str | None = None
        buffer = b''
        waiting_until: float | None = None
        last_progress = clock()
        previous_size = 0
        try:
            process.stdin.write(json.dumps(payload, ensure_ascii=False).encode() + b'\n')
            payload.clear()
            while True:
                now = clock()
                if cancel.is_set():
                    raise WorkerFailure('cancelled')
                if now >= deadline or (waiting_until is not None and now >= waiting_until):
                    raise WorkerFailure('timed_out')
                if action == 'download':
                    paths = [Path(output), Path(str(output) + '.tmp')]
                    sizes = []
                    for path in paths:
                        try:
                            sizes.append(path.stat().st_size)
                        except FileNotFoundError:
                            # ipatool removes/replaces .ipa.tmp during completion.
                            sizes.append(0)
                    if max(sizes) > MAX_IPA:
                        raise WorkerFailure('file_too_large')
                    size = sum(sizes)
                    if size != previous_size:
                        previous_size, last_progress = size, now
                    if now - last_progress >= PROGRESS_TIMEOUT_SECONDS:
                        raise WorkerFailure('download_stalled')
                if waiting_until is not None:
                    try:
                        pending_code = codes.get_nowait()
                    except queue.Empty:
                        pass
                    else:
                        process.stdin.write(json.dumps({'code': pending_code}).encode() + b'\n')
                        waiting_until = None
                for selector_key, _ in selector.select(SELECT_INTERVAL):
                    chunk = os.read(selector_key.fd, CHUNK_SIZE)
                    if not chunk:
                        selector.unregister(selector_key.fileobj)
                        continue
                    buffer += chunk
                    if len(buffer) > STATUS_BUFFER_LIMIT:
                        raise WorkerFailure('invalid_bridge_response')
                    while b'\n' in buffer:
                        line, buffer = buffer.split(b'\n', 1)
                        try:
                            message = json.loads(line)
                        except (ValueError, UnicodeError):
                            raise WorkerFailure('invalid_bridge_response') from None
                        state = message.get('state')
                        if state == 'failed':
                            failure_code = message.get('error_code')
                            if failure_code not in BRIDGE_ERRORS:
                                failure_code = 'apple_operation_failed'
                            raise WorkerFailure(failure_code)
                        if state not in {'awaiting_2fa', 'authenticated', 'downloaded'}:
                            raise WorkerFailure('invalid_bridge_response')
                        if state == 'awaiting_2fa':
                            if action != 'login' or waiting_until is not None:
                                raise WorkerFailure('invalid_bridge_response')
                            waiting_until = min(deadline, now + CODE_WAIT_SECONDS)
                        on_event(state)
                if process.poll() is not None and not selector.get_map():
                    break
            expected = 'downloaded' if action == 'download' else 'authenticated'
            if process.returncode != 0 or state != expected:
                raise WorkerFailure('apple_operation_failed')
            assert state is not None
            return state
        finally:
            payload.clear()
            selector.close()
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=2)
            process.stdin.close()
            process.stdout.close()
