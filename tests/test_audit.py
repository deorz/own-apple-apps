"""Safe event filter: allowlist mapping and credential scrubbing."""

import logging

from ownapps.services.audit import SafeEventFilter


def make_record(msg: object, level: int = logging.INFO, **kwargs: object) -> logging.LogRecord:
    return logging.LogRecord(
        name='test',
        level=level,
        pathname='p',
        lineno=1,
        msg=msg,
        args=kwargs.get('args'),
        exc_info=kwargs.get('exc_info'),
    )


def test_known_event_mapped() -> None:
    record = make_record('Shutting down')
    assert SafeEventFilter().filter(record)
    assert record.msg == 'server_stopping'
    assert record.message == 'server_stopping'


def test_unknown_event_falls_back_by_level() -> None:
    for level, expected in (
        (logging.ERROR, 'server_error'),
        (logging.WARNING, 'server_warning'),
        (logging.INFO, 'server_event'),
    ):
        record = make_record('some random message', level)
        SafeEventFilter().filter(record)
        assert record.msg == expected
        assert (
            record.levelname
            == ('ERROR', 'WARNING', 'INFO')[(logging.ERROR, logging.WARNING, logging.INFO).index(level)]
        )


def test_args_and_exc_info_scrubbed() -> None:
    record = make_record('bad %s', args=('secret',))
    record.exc_info = (ValueError, ValueError('password'), None)
    assert SafeEventFilter().filter(record)
    assert record.args == ()
    assert record.exc_info is None
    assert record.exc_text is None
    assert record.stack_info is None
    assert 'secret' not in str(record.msg)
    assert 'password' not in str(record.message)


def test_non_string_msg_uses_fallback() -> None:
    record = make_record(42)
    SafeEventFilter().filter(record)
    assert record.msg == 'server_event'


def test_maintenance_event_preserved() -> None:
    record = make_record('maintenance_failed', logging.ERROR)
    SafeEventFilter().filter(record)
    assert record.msg == 'maintenance_failed'
