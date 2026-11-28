"""Isolated HTTP fixture: synthetic exception, no worker or Apple operations."""

import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))

import uvicorn  # noqa: E402

from ownapps.infra.security import hash_password  # noqa: E402
from ownapps.web.app import Settings, create_app  # noqa: E402
from ownapps_worker.api import create_worker  # noqa: E402


class NoOperations:
    def call(self, action, payload):
        raise AssertionError('No worker operation is allowed in the logging fixture')


def main():
    with tempfile.TemporaryDirectory() as directory, socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(32)
        port = listener.getsockname()[1]
        if sys.argv[1] == 'app':
            app = create_app(
                Settings(
                    str(Path(directory) / 'site.db'),
                    hash_password('synthetic-operator-only'),
                    f'https://127.0.0.1:{port}',
                )
            )
        else:
            app = create_worker(NoOperations(), 'synthetic-service-secret-' * 2)

        @app.get('/__synthetic_error')
        async def failure():
            raise RuntimeError('synthetic-logging@example.invalid password=synthetic-private-password code=029571')

        config = uvicorn.Config(
            app,
            host='127.0.0.1',
            port=port,
            log_config=str(ROOT / 'logging.json'),
            access_log=False,
            proxy_headers=False,
            lifespan='off',
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=lambda: server.run(sockets=[listener]), daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.01)
            if not server.started:
                raise RuntimeError('synthetic_server_not_started')
            try:
                urllib.request.urlopen(f'http://127.0.0.1:{port}/__synthetic_error', timeout=5)
            except urllib.error.HTTPError as response:
                assert response.code == 500
                assert response.read() == b'Internal Server Error'
            else:
                raise AssertionError('Expected a generic HTTP 500 response')
        finally:
            server.should_exit = True
            thread.join(5)
        if thread.is_alive():
            raise RuntimeError('synthetic_server_not_stopped')
        print('canary_http_500_ok')


if __name__ == '__main__':
    main()
