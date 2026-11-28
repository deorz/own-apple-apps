"""ASGI boundary: host/method/origin checks, body cap, response security headers."""

from urllib.parse import urlsplit

from fastapi import Request
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ownapps.web.errors import error
from ownapps.web.settings import Settings

SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b'cache-control', b'no-store'),
    (b'referrer-policy', b'same-origin'),
    (b'x-content-type-options', b'nosniff'),
    (
        b'content-security-policy',
        b"default-src 'none'; connect-src 'self'; script-src 'self'; style-src 'self'; "
        b"img-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ),
)


class BoundaryMiddleware:
    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        headers = dict(scope['headers'])
        request = Request(scope)
        expected = urlsplit(self.settings.public_origin).netloc.encode()
        response: Response | None = None
        if headers.get(b'host', b'').lower() != expected.lower():
            response = error(400, 'invalid_host', request)
        elif scope['method'] not in ('GET', 'HEAD', 'POST'):
            response = error(405, 'invalid_method', request)
        elif (
            scope['method'] == 'POST'
            and b'origin' in headers
            and headers[b'origin'] != self.settings.public_origin.encode()
        ):
            response = error(400, 'invalid_origin', request)
        if response is None and b'content-length' in headers:
            try:
                length = int(headers[b'content-length'])
                if length < 0:
                    response = error(400, 'invalid_request', request)
                elif length > self.settings.max_body_bytes:
                    response = error(413, 'body_too_large', request)
            except ValueError:
                response = error(400, 'invalid_request', request)
        body = bytearray()
        if response is None:
            while True:
                message = await receive()
                if message['type'] == 'http.disconnect':
                    return
                body.extend(message.get('body', b''))
                if len(body) > self.settings.max_body_bytes:
                    response = error(413, 'body_too_large', request)
                    break
                if not message.get('more_body', False):
                    break

        async def secured_send(message: Message) -> None:
            if message['type'] == 'http.response.start':
                message['headers'] += list(SECURITY_HEADERS)
            await send(message)

        if response is not None:
            return await response(scope, receive, secured_send)

        delivered = False

        async def buffered_receive() -> Message:
            nonlocal delivered
            if not delivered:
                delivered = True
                return {'type': 'http.request', 'body': bytes(body), 'more_body': False}
            return await receive()

        await self.app(scope, buffered_receive, secured_send)
