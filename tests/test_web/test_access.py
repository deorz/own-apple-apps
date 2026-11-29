"""Web access flows: sessions, roles, rate limits, boundaries, secret redaction."""

import concurrent.futures
import re
import threading
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from ownapps.infra.security import hash_password, verify_password
from ownapps.web.app import create_app
from ownapps.web.deps import COOKIES
from ownapps.web.settings import Settings

PASSWORD = 'synthetic-operator-password'
ORIGIN = 'https://ownapps.test:8443'


@pytest.fixture
def env(tmp_path: Path) -> SimpleNamespace:
    now = [1800000000.0]
    settings = Settings(str(tmp_path / 'test.db'), hash_password(PASSWORD), ORIGIN)
    app = create_app(settings, clock=lambda: now[0])
    return SimpleNamespace(
        now=now,
        settings=settings,
        app=app,
        operator=TestClient(app, base_url=ORIGIN, follow_redirects=False),
        customer=TestClient(app, base_url=ORIGIN, follow_redirects=False),
    )


def client(env: SimpleNamespace, app=None) -> TestClient:
    return TestClient(app or env.app, base_url=env.settings.public_origin, follow_redirects=False)


def csrf(c: TestClient, path: str) -> str:
    page = c.get(path)
    assert page.status_code == 200, page.text
    return re.search(r'name="csrf" value="([^"]+)"', page.text)[1]


def operator_login(env: SimpleNamespace, c: TestClient | None = None):
    c = c or env.operator
    token = csrf(c, '/operator/login')
    result = c.post('/operator/login', data={'csrf': token, 'password': PASSWORD})
    assert result.status_code == 303, result.text
    return result


def create_order(env: SimpleNamespace):
    operator_login(env)
    token = csrf(env.operator, '/operator')
    result = env.operator.post('/operator/orders', data={'csrf': token})
    assert result.status_code == 200, result.text
    assert 'data-copy-target="order-url"' in result.text
    assert 'data-copy-target="access-code"' in result.text
    assert 'data-live-page' not in result.text
    code = re.search(r'id="access-code">([^<]+)', result.text)[1]
    order = env.app.state.store.current()
    return order, code


def customer_login(env: SimpleNamespace, order, code):
    path = f'/orders/{order["id"]}/login'
    token = csrf(env.customer, path)
    result = env.customer.post(path, data={'csrf': token, 'code': code})
    assert result.status_code == 303, result.text
    return result


def test_create_open_persist_and_logout_separate_roles(env):
    login = operator_login(env)
    for flag in ['Secure', 'HttpOnly', 'SameSite=lax', 'Path=/']:
        assert flag in login.headers['set-cookie']
    order, code = create_order(env)
    assert len(code) >= 22
    assert verify_password(code, order['access_code_hash'])
    assert code not in env.operator.get('/operator').text
    assert env.customer.get('/orders/' + order['id']).status_code == 401
    customer_login(env, order, code)
    assert env.customer.get('/orders/' + order['id']).status_code == 200
    assert env.customer.get('/operator').status_code == 401
    assert env.customer.post('/operator/orders', data={'csrf': 'bad'}).status_code == 401
    restarted = client(env, create_app(env.settings, clock=lambda: env.now[0]))
    restarted.cookies.update(env.customer.cookies)
    assert restarted.get('/orders/' + order['id']).status_code == 200
    assert restarted.get('/operator').status_code == 401
    token = csrf(env.customer, '/orders/' + order['id'])
    assert env.customer.post('/logout', data={'csrf': token}).status_code == 303
    assert env.customer.get('/orders/' + order['id']).status_code == 401
    assert restarted.get('/orders/' + order['id']).status_code == 401
    assert env.operator.get('/operator').status_code == 200
    database = Path(env.settings.database).read_bytes()
    for secret in (code, PASSWORD, restarted.cookies.get(COOKIES['client'])):
        assert secret.encode() not in database


def test_concurrent_http_creation_single_slot_and_restart(env):
    operator_login(env)
    token = csrf(env.operator, '/operator')
    other = client(env, create_app(env.settings, clock=lambda: env.now[0]))
    other.cookies.update(env.operator.cookies)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        responses = list(pool.map(lambda c: c.post('/operator/orders', data={'csrf': token}), [env.operator, other]))
    assert sorted(r.status_code for r in responses) == [200, 409]
    assert next(r for r in responses if r.status_code == 409).json()['code'] == 'order_busy'
    with env.app.state.store.connect() as db:
        assert db.execute('SELECT count(*) FROM orders').fetchone()[0] == 1
    for state, cleanup in [('published', 'pending'), ('expired', 'error'), ('closed', 'pending')]:
        with env.app.state.store.connect() as db:
            db.execute('UPDATE orders SET state=?, cleanup_state=?', (state, cleanup))
        assert other.post('/operator/orders', data={'csrf': token}).status_code == 409, state


def test_security_boundaries_and_secret_redaction(env):
    order, code = create_order(env)
    path = f'/orders/{order["id"]}/login'
    token = csrf(env.customer, path)
    for values in ({'code': code}, {'code': code, 'csrf': 'forged'}):
        assert env.customer.post(path, data=values).status_code == 400
    assert (
        env.customer.post(path, data={'csrf': token, 'code': code}, headers={'Origin': 'https://evil.test'}).status_code
        == 400
    )
    assert env.customer.get(path, headers={'Host': 'evil.test'}).status_code == 400
    response = env.customer.post(path, content='x' * 4097)
    assert response.status_code == 413
    assert 'x' * 100 not in response.text
    streamed = env.customer.post(path, content=iter([b'x' * 2048, b'y' * 2049]))
    assert streamed.status_code == 413
    assert env.customer.post(path, data={'csrf': token, 'code': code}, headers={'Origin': 'null'}).status_code == 400
    response = env.customer.post(path, data={'csrf': token, 'code': 'synthetic-wrong-secret'})
    assert response.status_code == 401
    assert 'synthetic-wrong-secret' not in response.text
    for header in ['cache-control', 'referrer-policy', 'content-security-policy', 'x-content-type-options']:
        assert header in response.headers
    customer_login(env, order, code)
    forged_operator = client(env)
    forged_operator.cookies.set(COOKIES['operator'], env.customer.cookies.get(COOKIES['client']))
    assert forged_operator.get('/operator').status_code == 401
    env.customer.cookies.set(COOKIES['client'], 'tampered')
    assert env.customer.get('/orders/' + order['id']).status_code == 401
    assert (
        env.customer.post('/orders/' + order['id'] + '/apple-auth', data={'password': 'synthetic'}).status_code == 401
    )


def test_limits_survive_restart_and_reset_after_window(env):
    order, code = create_order(env)
    for c, path, field in [
        (env.customer, '/orders/' + order['id'] + '/login', 'code'),
        (client(env), '/operator/login', 'password'),
    ]:
        token = csrf(c, path)
        for _ in range(5):
            assert c.post(path, data={'csrf': token, field: 'wrong'}).status_code == 401
        restarted = client(env, create_app(env.settings, clock=lambda: env.now[0]))
        restarted.cookies.update(c.cookies)
        assert restarted.post(path, data={'csrf': token, field: 'wrong'}).status_code == 429
        env.now[0] += 900
        assert c.post(path, data={'csrf': token, field: 'wrong'}).status_code == 401


def test_parallel_new_clients_share_operator_budget_before_password_verification(env):
    path = '/operator/login'
    second_app = create_app(env.settings, clock=lambda: env.now[0])
    clients = [client(env, env.app if index % 2 else second_app) for index in range(8)]
    tokens = [csrf(c, path) for c in clients]
    barrier = threading.Barrier(len(clients))

    def attempt(index):
        barrier.wait(timeout=5)
        return clients[index].post(
            path,
            data={'csrf': tokens[index], 'password': 'synthetic-wrong'},
            headers={'X-Forwarded-For': f'192.0.2.{index + 1}', 'X-Real-IP': f'198.51.100.{index + 1}'},
        )

    with patch('ownapps.web.routes.common.verify_password', wraps=verify_password) as verifier:
        assert clients[0].post(path, data={'csrf': 'invalid', 'password': 'wrong'}).status_code == 400
        assert verifier.call_count == 0
        with concurrent.futures.ThreadPoolExecutor(len(clients)) as pool:
            responses = list(pool.map(attempt, range(len(clients))))
        assert sorted(response.status_code for response in responses) == [401] * 5 + [429] * 3
        assert verifier.call_count == 5, 'Rejected requests must not perform expensive password checks'
    assert len({c.cookies.get(COOKIES['operator']) for c in clients}) == 8
    restarted = client(env, create_app(env.settings, clock=lambda: env.now[0]))
    token = csrf(restarted, path)
    with patch('ownapps.web.routes.common.verify_password', wraps=verify_password) as verifier:
        response = restarted.post(
            path, data={'csrf': token, 'password': 'synthetic-wrong'}, headers={'X-Forwarded-For': '203.0.113.99'}
        )
        assert response.status_code == 429
        assert verifier.call_count == 0, 'Restart/new cookie/spoofed IP must not reset the budget'


def test_rejected_requests_do_not_extend_fixed_window_or_hash_correct_password(env):
    path = '/operator/login'
    c = client(env)
    token = csrf(c, path)
    for _ in range(5):
        assert c.post(path, data={'csrf': token, 'password': 'synthetic-wrong'}).status_code == 401
    env.now[0] += 899
    with patch('ownapps.web.routes.common.verify_password', wraps=verify_password) as verifier:
        # The shared budget also delays a legitimate login: an availability tradeoff.
        assert c.post(path, data={'csrf': token, 'password': PASSWORD}).status_code == 429
        assert verifier.call_count == 0
        env.now[0] += 1
        assert c.post(path, data={'csrf': token, 'password': PASSWORD}).status_code == 303
        assert verifier.call_count == 1
    # Successful login clears its budget; the next failure is checked normally.
    token = csrf(c, path)
    assert c.post(path, data={'csrf': token, 'password': 'synthetic-wrong'}).status_code == 401


def test_session_binding_generation_expiry_and_rotation(env):
    order, code = create_order(env)
    env.customer.get('/orders/' + order['id'] + '/login')
    old_raw = env.customer.cookies.get(COOKIES['client'])
    customer_login(env, order, code)
    assert old_raw != env.customer.cookies.get(COOKIES['client'])
    assert env.app.state.store.session(old_raw, 'anonymous_client') is None
    with env.app.state.store.connect() as db:
        db.execute(
            """INSERT INTO orders (id, created_at, draft_expires_at, access_code_hash)
               VALUES ('previous-order', ?, ?, ?)""",
            (env.now[0], env.now[0] + 86400, order['access_code_hash']),
        )
    assert env.customer.get('/orders/previous-order').status_code == 401
    assert env.customer.get('/orders/other').status_code == 401
    with env.app.state.store.connect() as db:
        db.execute('UPDATE orders SET access_generation=2')
    assert env.customer.get('/orders/' + order['id']).status_code == 410
    customer_login(env, env.app.state.store.current(), code)
    env.now[0] += 43200
    assert env.customer.get('/orders/' + order['id']).status_code == 401
    assert env.operator.get('/operator').status_code == 401


def test_expired_order_never_reopens_or_releases_slot(env):
    order, code = create_order(env)
    env.now[0] = order['draft_expires_at'] - 1
    customer_login(env, order, code)
    env.now[0] += 1
    assert env.customer.get('/orders/' + order['id']).status_code == 401
    token = csrf(env.customer, '/orders/' + order['id'] + '/login')
    assert env.customer.post('/orders/' + order['id'] + '/login', data={'csrf': token, 'code': code}).status_code == 401
    assert env.app.state.store.create_order() is None


def test_unknown_orders_do_not_disclose_existence(env):
    order, code = create_order(env)
    responses = []
    for order_id in [order['id'], 'unknown']:
        path = '/orders/' + order_id + '/login'
        token = csrf(env.customer, path)
        responses.append(env.customer.post(path, data={'csrf': token, 'code': 'wrong'}))
    assert responses[0].status_code == responses[1].status_code
    assert responses[0].json() == responses[1].json()


def test_html_access_errors_give_context_without_disclosing_orders(env):
    html = {'Accept': 'text/html'}
    response = env.operator.get('/operator', headers=html)
    assert response.status_code == 401
    assert 'Введите пароль панели, чтобы продолжить' in response.text
    assert 'href="/operator/login"' in response.text
    token = csrf(env.operator, '/operator/login')
    wrong = env.operator.post('/operator/login', data={'csrf': token, 'password': 'synthetic-wrong'}, headers=html)
    assert 'Пароль панели не подошёл' in wrong.text
    assert 'synthetic-wrong' not in wrong.text
    stale = env.operator.post('/operator/login', data={'csrf': 'stale', 'password': 'synthetic-wrong'}, headers=html)
    assert stale.status_code == 400
    assert 'Страница устарела' in stale.text
    assert 'href="/operator/login"' in stale.text
    order, code = create_order(env)
    for order_id in (order['id'], '00000000-0000-0000-0000-000000000000'):
        path = '/orders/' + order_id + '/login'
        token = csrf(env.customer, path)
        response = env.customer.post(path, data={'csrf': token, 'code': 'wrong'}, headers=html)
        assert response.status_code == 401
        assert 'Проверьте ссылку и код' in response.text
        assert 'href="' + path + '"' in response.text
    customer_login(env, order, code)
    env.now[0] += 43200
    expired = env.customer.get('/orders/' + order['id'], headers=html)
    assert 'Введите код заказа, который передал исполнитель' in expired.text
    logout = env.customer.post('/logout', data={'csrf': 'stale'}, headers=html)
    assert 'href="/"' in logout.text
    assert 'На главную' in logout.text
    assert 'Ввести код заказа</a>' not in logout.text


def test_code_reveal_is_explicit_operator_post_and_absent_from_ordinary_views(env, tmp_path):
    key = tmp_path / 'synthetic-code-key'
    key.write_text('ab' * 32)
    env.settings = replace(env.settings, access_code_key_file=str(key))
    env.app = create_app(env.settings, clock=lambda: env.now[0])
    env.operator, env.customer = client(env), client(env)
    order, code = create_order(env)
    path = '/operator/orders/' + order['id'] + '/access-code/reveal'
    ordinary = env.operator.get('/operator')
    assert code not in ordinary.text
    assert env.settings.public_origin + '/orders/' + order['id'] + '/login' in ordinary.text
    assert 'Показать код заказа' in ordinary.text
    assert code not in env.operator.get('/operator/updates').text
    assert env.customer.post(path, data={'csrf': 'forged'}).status_code == 401
    assert env.operator.get(path).status_code == 405
    assert env.operator.post(path, data={'csrf': 'forged'}).status_code == 400
    token = csrf(env.operator, '/operator')
    reveal = env.operator.post(path, data={'csrf': token})
    assert reveal.status_code == 200
    assert 'id="access-code">' + code in reveal.text
    assert 'aria-label="Скопировать код"' in reveal.text
    assert 'data-live-page' not in reveal.text
    assert 'no-store' in reveal.headers['cache-control']
    assert code.encode() not in Path(env.settings.database).read_bytes()
    with env.app.state.store.connect() as db:
        db.execute("UPDATE orders SET state='closed' WHERE id=?", (order['id'],))
    assert env.operator.post(path, data={'csrf': token}).status_code == 410
