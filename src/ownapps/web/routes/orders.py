"""Client order pages: status, icons, Apple sign-in, device results."""

import uuid
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from ownapps.domain.errors import WorkerError, WorkerRejected
from ownapps.services.lifecycle import endpoint
from ownapps.web.deps import FormValues, available, check_csrf, client_order, page, raw_cookie
from ownapps.web.status import status_snapshot

router = APIRouter()


@router.get('/orders/{order_id}/updates')
def order_updates(request: Request, order_id: str):
    client_order(request, order_id)
    request.app.state.lifecycle.refresh(order_id)
    return status_snapshot(request.app.state.store, request.app.state.clock, client_order(request, order_id))


@router.get('/orders/{order_id}')
def status(request: Request, order_id: str):
    store = request.app.state.store
    settings = request.app.state.settings
    ota = request.app.state.ota
    client_order(request, order_id)
    request.app.state.lifecycle.refresh(order_id)
    order = client_order(request, order_id)
    applications = [dict(a) for a in store.applications(order_id)]
    for item in applications:
        if order['state'] == 'published' and settings.ota_secret:
            manifest = (
                settings.public_origin
                + f'/ota/{order_id}/manifest/{item["id"]}.plist?token='
                + ota.issue(order, item['id'], 'manifest')
            )
            item['install_url'] = 'itms-services://?action=download-manifest&url=' + quote(manifest, safe='')
    return page(
        request,
        'order.html',
        raw_cookie(request, 'client'),
        order=order,
        applications=applications,
        operation_id=str(uuid.uuid4()),
        results={r['application_id']: dict(r) for r in store.results(order_id)},
        live=status_snapshot(store, request.app.state.clock, order),
    )


@router.api_route('/orders/{order_id}/applications/{app_id}/icon', methods=['GET', 'HEAD'])
def application_icon(request: Request, order_id: str, app_id: str):
    store = request.app.state.store
    is_operator = store.session(raw_cookie(request, 'operator'), 'operator') is not None
    if is_operator:
        order = store.order(order_id)
        if not available(request, order):
            raise HTTPException(404, 'application_missing')
    else:
        order = client_order(request, order_id)
    lifecycle = request.app.state.lifecycle
    item = lifecycle.application(order_id, app_id)
    allowed_states = ('verified', 'published') if is_operator else ('published',)
    allowed_orders = ('preparing', 'published') if is_operator else ('published',)
    if order['state'] not in allowed_orders or not item or item['state'] not in allowed_states:
        raise HTTPException(404, 'application_missing')
    try:
        result = lifecycle.worker.call(endpoint('icon'), {'order_id': order_id, 'application_id': app_id})
    except (WorkerError, WorkerRejected):
        raise HTTPException(404, 'application_missing') from None
    key = order_id + '/' + app_id + '.png'
    if (
        result.get('state') != 'ready'
        or result.get('order_id') != order_id
        or result.get('application_id') != app_id
        or result.get('icon_storage_key') != key
    ):
        raise HTTPException(404, 'application_missing')
    return Response(media_type='image/png', headers={'X-Accel-Redirect': '/_protected/' + key})


@router.post('/orders/{order_id}/apple-auth')
def apple_auth(request: Request, order_id: str, values: FormValues):
    client_order(request, order_id)
    check_csrf(request, values, 'client')
    request.app.state.lifecycle.login(
        order_id, values.get('account', ''), values.get('password', ''), values.get('operation_id')
    )
    return RedirectResponse('/orders/' + order_id, 303)


@router.post('/orders/{order_id}/apple-auth/{attempt_id}/code')
@router.post('/orders/{order_id}/apple-auth/{attempt_id}/cancel')
def apple_action(request: Request, order_id: str, attempt_id: str, values: FormValues):
    client_order(request, order_id)
    check_csrf(request, values, 'client')
    request.app.state.lifecycle.auth_action(
        order_id, attempt_id, request.url.path.rsplit('/', 1)[-1], values.get('code')
    )
    return RedirectResponse('/orders/' + order_id, 303)


@router.get('/orders/{order_id}/applications/{app_id}/result')
def device_result_page(request: Request, order_id: str, app_id: str):
    store = request.app.state.store
    order = client_order(request, order_id)
    item = request.app.state.lifecycle.application(order_id, app_id)
    if order['state'] != 'published' or not item or item['state'] != 'published':
        raise HTTPException(404, 'application_missing')
    saved = next((dict(result) for result in store.results(order_id) if result['application_id'] == app_id), None)
    return page(request, 'result.html', raw_cookie(request, 'client'), order=order, item=item, saved=saved)


@router.post('/orders/{order_id}/applications/{app_id}/result')
def device_result(request: Request, order_id: str, app_id: str, values: FormValues):
    client_order(request, order_id)
    check_csrf(request, values, 'client')
    request.app.state.lifecycle.result(
        order_id,
        app_id,
        values.get('result', ''),
        values.get('model', '').strip(),
        values.get('ios', '').strip(),
        values.get('error_code', ''),
    )
    return RedirectResponse('/orders/' + order_id, 303)
