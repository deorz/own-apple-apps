"""Operator panel: current order, creation, access codes, application and order actions."""

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from ownapps.domain.errors import AccessCodeError
from ownapps.infra.known_apps import KNOWN_APPS
from ownapps.web.deps import FormValues, authenticated, available, check_csrf, page, raw_cookie
from ownapps.web.errors import error
from ownapps.web.status import status_snapshot

router = APIRouter()


def operator_action(request: Request, values: dict, order_id: str) -> None:
    authenticated(request, 'operator')
    check_csrf(request, values, 'operator')
    if not request.app.state.store.order(order_id):
        raise HTTPException(404, 'order_unavailable')


@router.get('/operator/updates')
def operator_updates(request: Request):
    authenticated(request, 'operator')
    store = request.app.state.store
    current = store.current()
    if current:
        request.app.state.lifecycle.refresh(current['id'])
    return status_snapshot(store, request.app.state.clock, store.current())


@router.get('/operator')
def operator(request: Request):
    authenticated(request, 'operator')
    store = request.app.state.store
    settings = request.app.state.settings
    current = store.current()
    if current:
        request.app.state.lifecycle.refresh(current['id'])
        current = store.current()
    return page(
        request,
        'operator.html',
        raw_cookie(request, 'operator'),
        order=current,
        applications=store.applications(current['id']) if current else [],
        results=store.results(current['id']) if current else [],
        live=status_snapshot(store, request.app.state.clock, current),
        known_apps=KNOWN_APPS,
        order_url=settings.public_origin + '/orders/' + current['id'] + '/login' if current else '',
        code_recoverable=store.can_reveal_access_code(current) if current else False,
        code_management_enabled=request.app.state.code_cipher is not None,
    )


@router.post('/operator/orders')
def create_order(request: Request, values: FormValues):
    authenticated(request, 'operator')
    check_csrf(request, values, 'operator')
    store = request.app.state.store
    result = store.create_order()
    if result is None:
        return error(409, 'order_busy', request)
    order, code = result
    # Explicit POST disclosure only: ordinary pages and polling never carry the code.
    return page(
        request,
        'created.html',
        raw_cookie(request, 'operator'),
        order=order,
        code=code,
        order_url=request.app.state.settings.public_origin + '/orders/' + order['id'] + '/login',
        code_recoverable=store.can_reveal_access_code(order),
    )


@router.post('/operator/orders/{order_id}/access-code/reveal')
@router.post('/operator/orders/{order_id}/access-code/rotate')
def access_code_action(request: Request, order_id: str, values: FormValues):
    operator_action(request, values, order_id)
    store = request.app.state.store
    order = store.order(order_id)
    if not available(request, order):
        raise HTTPException(410, 'order_unavailable')
    action = request.url.path.rsplit('/', 1)[-1]
    if action == 'reveal':
        code = store.reveal_access_code(order_id)
        if code is None:
            raise HTTPException(409, 'access_code_unavailable')
    else:
        try:
            generation = int(values.get('access_generation', ''))
        except (TypeError, ValueError):
            raise HTTPException(400, 'invalid_request') from None
        try:
            order, code = store.reissue_access_code(order_id, generation)
        except AccessCodeError as exc:
            raise HTTPException(410 if exc.code == 'order_unavailable' else 409, exc.code) from None
    return page(
        request,
        'created.html',
        raw_cookie(request, 'operator'),
        order=order,
        code=code,
        order_url=request.app.state.settings.public_origin + '/orders/' + order['id'] + '/login',
        access_mode='rotated' if action == 'rotate' else 'revealed',
        code_recoverable=store.can_reveal_access_code(order),
    )


@router.post('/operator/orders/{order_id}/applications')
def select_application(request: Request, order_id: str, values: FormValues):
    operator_action(request, values, order_id)
    request.app.state.lifecycle.select(order_id, values.get('app_store_id', ''))
    return RedirectResponse('/operator', 303)


@router.post('/operator/orders/{order_id}/applications/{app_id}/download')
@router.post('/operator/orders/{order_id}/applications/{app_id}/remove')
def application_action(request: Request, order_id: str, app_id: str, values: FormValues):
    operator_action(request, values, order_id)
    if request.url.path.endswith('/download'):
        request.app.state.lifecycle.download(order_id, app_id)
    else:
        request.app.state.lifecycle.remove(order_id, app_id)
    return RedirectResponse('/operator', 303)


@router.post('/operator/orders/{order_id}/publish')
@router.post('/operator/orders/{order_id}/close')
@router.post('/operator/orders/{order_id}/cleanup')
def order_action(request: Request, order_id: str, values: FormValues):
    operator_action(request, values, order_id)
    lifecycle = request.app.state.lifecycle
    store = request.app.state.store
    action = request.url.path.rsplit('/', 1)[-1]
    if action == 'publish':
        if not request.app.state.settings.ota_secret:
            return error(503, 'ota_not_configured', request)
        lifecycle.publish(order_id)
    elif action == 'close':
        lifecycle.close(order_id)
        lifecycle.cleanup(store.order(order_id))
    else:
        order = store.order(order_id)
        if order['state'] not in ('closed', 'expired'):
            return error(409, 'order_not_closed', request)
        lifecycle.cleanup(order)
    return RedirectResponse('/operator', 303)
