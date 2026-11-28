"""Health check, entry page, login/logout for both roles."""

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from ownapps.infra.security import verify_password
from ownapps.web.deps import COOKIES, FormValues, authenticated, available, check_csrf, page, raw_cookie, set_cookie
from ownapps.web.errors import error

router = APIRouter()


@router.get('/healthz')
def health() -> dict[str, str]:
    return {'status': 'ok'}


@router.get('/')
def home(request: Request):
    return page(request, 'home.html')


@router.get('/operator/login')
@router.get('/orders/{order_id}/login')
def login_page(request: Request):
    store = request.app.state.store
    order_id = request.path_params.get('order_id', '')
    role = 'client' if order_id else 'operator'
    raw = raw_cookie(request, role)
    if not (store.session(raw, role) or store.session(raw, 'anonymous_' + role)):
        raw = store.new_session('anonymous_' + role, raw)
    return set_cookie(page(request, 'login.html', raw, role=role), role, raw)


@router.post('/operator/login')
@router.post('/orders/{order_id}/login')
def login(request: Request, values: FormValues):
    store = request.app.state.store
    settings = request.app.state.settings
    order_id = request.path_params.get('order_id', '')
    role = 'client' if order_id else 'operator'
    check_csrf(request, values, role)
    scope = 'order:' + order_id if order_id else 'operator'
    # Unknown orders share one bucket rather than growing a bucket per arbitrary URL.
    order = store.order(order_id) if order_id else None
    if order_id and not order:
        scope = 'unknown_order'
    if not store.reserve_attempt(scope):
        return error(429, 'rate_limited', request)
    encoded = (
        settings.operator_password_hash
        if role == 'operator'
        else (order['access_code_hash'] if order else request.app.state.dummy_hash)
    )
    valid = verify_password(values.get('password' if role == 'operator' else 'code', ''), encoded)
    if not valid or (role == 'client' and not available(request, order)):
        return error(401, 'invalid_operator_password' if role == 'operator' else 'invalid_access_code', request)
    store.clear_attempts(scope)
    raw = store.new_session(role, raw_cookie(request, role), order)
    return set_cookie(RedirectResponse('/operator' if role == 'operator' else '/orders/' + order_id, 303), role, raw)


@router.post('/operator/logout')
@router.post('/logout')
def logout(request: Request, values: FormValues):
    role = 'operator' if request.url.path.startswith('/operator') else 'client'
    authenticated(request, role)
    check_csrf(request, values, role)
    request.app.state.store.logout(raw_cookie(request, role))
    response = RedirectResponse('/operator/login' if role == 'operator' else '/', 303)
    response.delete_cookie(COOKIES[role], secure=True, httponly=True, samesite='lax')
    return response
