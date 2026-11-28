"""Allowlisted process events only: never format message arguments or exceptions."""

import logging
from typing import Any, Final

EVENTS: Final[dict[str, str]] = {
    'Started server process [%d]': 'server_started',
    'Waiting for application startup.': 'application_starting',
    'Application startup complete.': 'application_started',
    'Uvicorn running on %s://%s:%d (Press CTRL+C to quit)': 'server_listening',
    'Shutting down': 'server_stopping',
    'Waiting for application shutdown.': 'application_stopping',
    'Application shutdown complete.': 'application_stopped',
    'Finished server process [%d]': 'server_stopped',
    'maintenance_failed': 'maintenance_failed',
}

FALLBACK_EVENTS: Final[dict[str, str]] = {'ERROR': 'server_error', 'WARNING': 'server_warning', 'INFO': 'server_event'}


class SafeEventFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # Do not call getMessage(), str(), repr() or formatException(): any of
        # them could interpolate request credentials or a downstream response.
        level = record.levelno if type(record.levelno) is int else logging.ERROR
        severity = 'ERROR' if level >= logging.ERROR else 'WARNING' if level >= logging.WARNING else 'INFO'
        fallback = FALLBACK_EVENTS[severity]
        msg: Any = record.msg
        event = EVENTS.get(msg, fallback) if type(msg) is str else fallback
        record.msg = event
        record.message = event
        record.args = ()
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        record.levelname = severity
        return True
