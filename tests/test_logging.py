"""Logging hygiene: SafeEventFilter scrubs messages; real uvicorn runs stay clean."""

import io
import logging
import subprocess
import sys
from pathlib import Path

import pytest

from ownapps.services.audit import SafeEventFilter

ROOT = Path(__file__).resolve().parents[1]


def test_dynamic_message_arguments_and_exception_are_never_formatted():
    class MustNotFormat:
        def __str__(self):
            raise AssertionError('An unsafe message or argument was formatted')

        __repr__ = __str__

    output = io.StringIO()
    handler = logging.StreamHandler(output)
    handler.setFormatter(logging.Formatter('%(levelname)s %(message)s'))
    handler.addFilter(SafeEventFilter())
    record = logging.LogRecord(
        'synthetic',
        logging.ERROR,
        __file__,
        1,
        MustNotFormat(),
        (MustNotFormat(),),
        (RuntimeError, RuntimeError('synthetic-password'), None),
        sinfo='synthetic-otp-029571',
    )
    record.exc_text = 'synthetic-logging@example.invalid'
    handler.handle(record)
    assert output.getvalue() == 'ERROR server_error\n'


@pytest.mark.parametrize('component', ['app', 'worker'])
def test_real_uvicorn_http_failures_do_not_log_credentials_for_app_or_worker(component):
    result = subprocess.run(
        [sys.executable, str(ROOT / 'tests/worker/fixtures/logging_server.py'), component],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, 'Isolated HTTP fixture failed'
    assert 'canary_http_500_ok' in output
    assert 'ERROR server_error' in output
    for forbidden in (
        'synthetic-logging@example.invalid',
        'synthetic-private-password',
        '029571',
        'Traceback',
        'RuntimeError',
        '/__synthetic_error',
    ):
        assert forbidden not in output
