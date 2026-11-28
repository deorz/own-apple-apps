"""Request-scoped helpers shared by all routes: sessions, CSRF, forms, pages."""

import hmac
from collections.abc import Callable
from typing import Annotated, Any, Final
from urllib.parse import parse_qs

from fastapi import Depends, HTTPException, Request
from starlette.responses import Response

from ownapps.infra.security import csrf_token
from ownapps.infra.storage import Row, Store

COOKIES: Final[dict[str, str]] = {'operator': '__Host-ownapps_operator', 'client': '__Host-ownapps_client'}


def raw_cookie(request: Request, role: str) -> str:
    return request.cookies.get(COOKIES[role], '')


def authenticated(request: Request, role: str) -> Row:
    store: Store = request.app.state.store
    raw = raw_cookie(request, role)
    session = store.session(raw, role)
    if session is None:
        raise HTTPException(401, 'session_expired' if raw else 'authentication_required')
    return session


def available(request: Request, order: Row | None) -> bool:
    clock: Callable[[], float] = request.app.state.clock
    return bool(
        order
        and order['state'] in ('preparing', 'published')
        and clock() < (order['expires_at'] or order['draft_expires_at'])
    )


def client_order(request: Request, order_id: str) -> Row:
    store: Store = request.app.state.store
    session = authenticated(request, 'client')
    order = store.order(order_id)
    if not order or session['order_id'] != order_id:
        raise HTTPException(401, 'access_denied')
    if not available(request, order) or session['access_generation'] != order['access_generation']:
        raise HTTPException(410, 'order_unavailable')
    return order


def page(request: Request, name: str, raw: str = '', **context: Any) -> Response:
    templates = request.app.state.templates
    settings = request.app.state.settings
    return templates.TemplateResponse(
        request=request,
        name=name,
        context={'csrf': csrf_token(raw), 'environment_label': settings.environment_label, **context},
    )


def set_cookie(response: Response, role: str, raw: str) -> Response:
    response.set_cookie(COOKIES[role], raw, max_age=43200, secure=True, httponly=True, samesite='lax', path='/')
    return response


async def form(request: Request) -> dict[str, str]:
    if request.headers.get('content-type', '').split(';')[0] != 'application/x-www-form-urlencoded':
        raise HTTPException(400, 'invalid_form')
    try:
        values = parse_qs((await request.body()).decode('utf-8'), keep_blank_values=True, max_num_fields=8)
    except (UnicodeDecodeError, ValueError):
        raise HTTPException(400, 'invalid_form') from None
    if any(len(items) != 1 for items in values.values()):
        raise HTTPException(400, 'invalid_form')
    return {key: items[0] for key, items in values.items()}


#: Parsed, single-valued form body for route signatures.
FormValues = Annotated[dict[str, str], Depends(form)]


def check_csrf(request: Request, values: dict[str, str], role: str) -> None:
    store: Store = request.app.state.store
    raw = raw_cookie(request, role)
    session = store.session(raw, role) or store.session(raw, 'anonymous_' + role)
    if session is None or not hmac.compare_digest(values.get('csrf', '').encode(), csrf_token(raw).encode()):
        raise HTTPException(400, 'invalid_csrf')
