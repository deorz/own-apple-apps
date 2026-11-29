"""BoundaryMiddleware receive semantics: body delivered once, then disconnect."""

import asyncio

from ownapps.web.middleware import BoundaryMiddleware
from ownapps.web.settings import Settings


def test_request_body_is_delivered_once_then_disconnect_is_forwarded():
    # A real ASGI server can wait for disconnect after consuming the body.
    # Replaying http.request forever causes a busy loop in consumers.
    messages = iter(
        [
            {'type': 'http.request', 'body': b'field=value', 'more_body': False},
            {'type': 'http.disconnect'},
        ]
    )
    observed = []

    async def receive():
        return next(messages)

    async def downstream(scope, receive, send):
        observed.append(await receive())
        observed.append(await receive())

    async def send(message):
        pass

    settings = Settings(':memory:', 'pbkdf2_sha256$600000$' + 'ab' * 16 + '$' + 'cd' * 32, 'https://ownapps.test:8443')
    middleware = BoundaryMiddleware(downstream, settings)

    async def scenario():
        await middleware(
            {'type': 'http', 'method': 'POST', 'headers': [(b'host', b'ownapps.test:8443')]},
            receive,
            send,
        )

    asyncio.run(scenario())
    assert observed[0]['body'] == b'field=value'
    assert observed[1]['type'] == 'http.disconnect'
