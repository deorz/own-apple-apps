"""End-to-end web flows over Lifecycle with a scripted fake worker."""

import logging
import plistlib
import re
import threading
import uuid
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ownapps.domain.errors import WorkerError
from ownapps.infra.security import hash_password
from ownapps.services.lifecycle import app_store_id
from ownapps.services.ota import OTATokens
from ownapps.web.app import create_app
from ownapps.web.settings import Settings
from tests.test_web import test_access


class FakeWorker:
    def __init__(self, clock):
        self.clock = clock
        self.state = {'state': 'idle', 'applications': []}
        self.calls = []
        self.cleanup_fails = self.unavailable = False
        self.auth_expiry = None
        self.on_prepare = None

    def call(self, action, payload):
        action = action.removeprefix('v1/')
        self.calls.append(action)
        if self.unavailable:
            raise WorkerError()
        if action == 'status':
            return self.state | {'auth_expires_at': self.auth_expiry}
        if action == 'icon':
            return {
                'state': 'ready',
                **payload,
                'icon_storage_key': payload['order_id'] + '/' + payload['application_id'] + '.png',
            }
        binding = {key: payload[key] for key in ('order_id', 'operation_id', 'generation')}
        if action == 'login':
            self.password_seen = payload['password']
            self.state = binding | {'state': 'awaiting_2fa', 'applications': []}
        elif action == 'code':
            self.code_seen = payload['code']
            self.auth_expiry = self.clock() + 604800
            self.state = binding | {'state': 'authenticated', 'auth_expires_at': self.auth_expiry, 'applications': []}
        elif action == 'cancel':
            self.state = binding | {'state': 'cancelled'}
        elif action == 'download':
            self.state = binding | {
                'state': 'verified',
                'applications': [
                    {
                        'id': payload['application_id'],
                        'app_store_id': payload['app_store_id'],
                        'title': 'Synthetic Application',
                        'bundle_id': 'test.synthetic',
                        'version': '2.3',
                        'build': '20301',
                        'minimum_ios': '16.0',
                        'size': 1500,
                        'sha256': 'a' * 64,
                    }
                ],
            }
        elif action == 'prepare':
            self.state = binding | {
                'state': 'prepared',
                'applications': [
                    dict(a, storage_key=payload['order_id'] + '/' + a['id'] + '.ipa') for a in payload['applications']
                ],
            }
            if self.on_prepare:
                self.on_prepare()
        elif action == 'cleanup':
            if self.cleanup_fails:
                raise WorkerError()
            self.auth_expiry = None
            self.state = binding | {'state': 'cleaned', 'applications': []}
        elif action == 'auth_cleanup':
            self.auth_expiry = None
            self.state = binding | {'state': 'auth_required'}
        return self.state


@pytest.fixture
def env(tmp_path: Path) -> SimpleNamespace:
    now = [1800000000.0]
    worker = FakeWorker(lambda: now[0])
    settings = Settings(
        str(tmp_path / 'test.db'),
        hash_password(test_access.PASSWORD),
        test_access.ORIGIN,
        ota_secret='synthetic-ota-key-' * 3,
    )
    app = create_app(settings, clock=lambda: now[0], worker=worker)
    env = SimpleNamespace(now=now, worker=worker, settings=settings, app=app)
    env.operator = test_access.client(env)
    env.customer = test_access.client(env)
    env.order, env.code = test_access.create_order(env)
    env.order_id = env.order['id']
    test_access.customer_login(env, env.order, env.code)
    return env


def post(env, path, values=None, customer=False):
    c = env.customer if customer else env.operator
    token = test_access.csrf(c, '/orders/' + env.order_id if customer else '/operator')
    return c.post(path, data={'csrf': token, **(values or {})})


def login(env):
    path = f'/orders/{env.order_id}/apple-auth'
    response = post(env, path, {'account': ' +79991234567 ', 'password': '  synthetic-secret  '}, True)
    assert response.status_code == 303, response.text
    assert env.worker.password_seen == '  synthetic-secret  '
    order = env.app.state.store.order(env.order_id)
    assert order['auth_state'] == 'waiting_2fa'
    response = post(env, path + '/' + order['auth_operation_id'] + '/code', {'code': '012345'}, True)
    assert response.status_code == 303, response.text
    assert env.worker.code_seen == '012345'
    return order['auth_operation_id']


def prepare(env):
    login(env)
    selected = f'/operator/orders/{env.order_id}/applications'
    for value in ('https://apps.apple.com/ru/app/example/id12345', '12345'):
        assert post(env, selected, {'app_store_id': value}).status_code == 303
    apps = env.app.state.store.applications(env.order_id)
    assert len(apps) == 1
    app_id = apps[0]['id']
    for _ in range(2):
        assert post(env, selected + '/' + app_id + '/download').status_code == 303
    assert env.worker.calls.count('download') == 1
    # Verified IPA icons are available in the operator panel before publication.
    icon = env.operator.get(f'/orders/{env.order_id}/applications/{app_id}/icon')
    assert icon.status_code == 200
    assert env.customer.get(f'/orders/{env.order_id}/applications/{app_id}/icon').status_code == 404
    assert icon.headers['x-accel-redirect'] == f'/_protected/{env.order_id}/{app_id}.png'
    return app_id


def publish(env):
    app_id = prepare(env)
    assert 'Приложения проверены' in env.operator.get('/operator/updates').json()['message']
    assert post(env, f'/operator/orders/{env.order_id}/publish').status_code == 303
    order = env.app.state.store.order(env.order_id)
    assert order['state'] == 'published'
    token = OTATokens(env.settings.ota_secret, lambda: env.now[0]).issue(order, app_id, 'manifest')
    return app_id, f'/ota/{env.order_id}/manifest/{app_id}.plist?token={token}'


def test_full_flow_metadata_cookie_free_tokens_and_device_result(env):
    app_id, manifest = publish(env)
    clean = test_access.client(env)
    response = clean.get(manifest)
    assert response.status_code == 200
    data = plistlib.loads(response.content)['items'][0]
    assert data['metadata']['bundle-version'] == '20301'
    for method in ('get', 'head'):
        response = getattr(clean, method)(data['assets'][0]['url'], headers={'Range': 'bytes=0-9'})
        assert response.status_code == 200
        assert response.headers['x-accel-redirect'] == f'/_protected/{env.order_id}/{app_id}.ipa'
    result_page = f'/orders/{env.order_id}/applications/{app_id}/result'
    assert test_access.client(env).get(result_page).status_code == 401
    assert env.customer.get(result_page).status_code == 200
    assert 'Synthetic Application' in env.customer.get(result_page).text
    assert 'data-live-page' not in env.customer.get(result_page).text
    first_snapshot = env.customer.get(f'/orders/{env.order_id}/updates').json()
    expires = env.app.state.store.order(env.order_id)['expires_at']
    env.now[0] += 15
    assert post(env, f'/operator/orders/{env.order_id}/publish').status_code == 303
    assert expires == env.app.state.store.order(env.order_id)['expires_at']
    assert first_snapshot == env.customer.get(f'/orders/{env.order_id}/updates').json()
    assert post(env, f'/operator/orders/{env.order_id}/applications', {'app_store_id': '999'}).status_code == 409
    assert (
        post(
            env,
            f'/orders/{env.order_id}/applications/{app_id}/result',
            {'result': 'first_launch_ok', 'model': 'iPhone 15', 'ios': '18.6', 'error_code': 'launch_failed'},
            True,
        ).status_code
        == 303
    )
    assert first_snapshot['version'] != env.customer.get(f'/orders/{env.order_id}/updates').json()['version']
    assert 'value="first_launch_ok" selected' in env.customer.get(result_page).text
    assert env.app.state.store.results(env.order_id)[0]['result'] == 'first_launch_ok'
    assert env.app.state.store.results(env.order_id)[0]['error_code'] is None
    rendered = env.customer.get('/orders/' + env.order_id).text
    assert 'value="first_launch_ok" selected' in rendered
    assert 'value="iPhone 15"' in rendered
    assert 'data-result-problem' in rendered
    assert '<option value="">Не уточнять</option>' in rendered
    assert (
        post(
            env,
            f'/orders/{env.order_id}/applications/{app_id}/result',
            {'result': 'failed', 'model': 'iPhone 15', 'ios': '18.6', 'error_code': 'launch_failed'},
            True,
        ).status_code
        == 303
    )
    failed = env.customer.get('/orders/' + env.order_id).text
    assert 'value="launch_failed" selected' in failed
    assert 'data-result-problem hidden' not in failed
    assert env.app.state.store.results(env.order_id)[0]['error_code'] == 'launch_failed'
    assert (
        post(
            env,
            f'/orders/{env.order_id}/applications/{app_id}/result',
            {'result': 'first_launch_ok', 'model': 'iPhone 15', 'ios': '18.6'},
            True,
        ).status_code
        == 303
    )
    assert 'Результат сохранён</strong><br>Установлено и открыто' in env.customer.get('/orders/' + env.order_id).text
    # Legacy inconsistent rows must not display a problem after success.
    with env.app.state.store.connect() as db:
        db.execute("UPDATE device_results SET error_code='launch_failed' WHERE application_id=?", (app_id,))
    assert 'Установка: Synthetic Application' in env.operator.get('/operator').text
    assert '· Приложение не открылось' not in env.operator.get('/operator').text
    assert '· Приложение не открылось' not in env.customer.get('/orders/' + env.order_id).text
    before_renewal = env.customer.get(f'/orders/{env.order_id}/updates').json()['version']
    env.now[0] += 1800
    assert before_renewal != env.customer.get(f'/orders/{env.order_id}/updates').json()['version']
    assert expires == env.app.state.store.order(env.order_id)['expires_at']
    database = Path(env.settings.database).read_bytes()
    for secret in ('synthetic-secret', '012345', '+79991234567', 'secret-not-persisted'):
        assert secret.encode() not in database


def test_explicit_legacy_code_reissue_preserves_publication_and_revokes_old_access(env, tmp_path):
    app_id, manifest = publish(env)
    before = dict(env.app.state.store.order(env.order_id))
    key = tmp_path / 'synthetic-code-key'
    key.write_text('cd' * 32)
    env.settings = replace(env.settings, access_code_key_file=str(key))
    operator_cookies = env.operator.cookies
    customer_cookies = env.customer.cookies
    env.app = create_app(env.settings, clock=lambda: env.now[0], worker=env.worker)
    env.operator, env.customer = test_access.client(env), test_access.client(env)
    env.operator.cookies.update(operator_cookies)
    env.customer.cookies.update(customer_cookies)
    panel = env.operator.get('/operator')
    assert 'не сохранён для повторного показа' in panel.text
    assert 'Клиенту нужно будет войти заново' in panel.text
    token = test_access.csrf(env.operator, '/operator')
    base = f'/operator/orders/{env.order_id}/access-code/'
    assert env.operator.post(base + 'reveal', data={'csrf': token}).status_code == 409
    before_snapshot = env.operator.get('/operator/updates').json()
    values = {'csrf': token, 'access_generation': str(before['access_generation'])}
    response = env.operator.post(base + 'rotate', data=values)
    assert response.status_code == 200, response.text
    new_code = re.search(r'id="access-code">([^<]+)', response.text)[1]
    assert new_code != env.code
    after_snapshot = env.operator.get('/operator/updates').json()
    assert before_snapshot['version'] != after_snapshot['version']
    assert before_snapshot['message'] == after_snapshot['message']
    assert set(after_snapshot) == {'version', 'message'}
    assert new_code not in env.operator.get('/operator/updates').text
    assert 'data-live-page' not in response.text
    after = env.app.state.store.order(env.order_id)
    for field in ('expires_at', 'published_at', 'auth_state', 'auth_expires_at', 'revision'):
        assert before[field] == after[field], field
    assert env.app.state.store.applications(env.order_id)[0]['state'] == 'published'
    assert test_access.client(env).get(manifest).status_code == 401
    assert env.customer.get('/orders/' + env.order_id).status_code == 401
    assert env.operator.post(base + 'rotate', data=values).status_code == 409
    test_access.customer_login(env, after, new_code)
    assert env.customer.get('/orders/' + env.order_id).status_code == 200
    assert env.worker.calls.count('login') == 1
    assert new_code not in env.operator.get('/operator').text


def test_known_app_choice_and_manual_id_share_existing_selection_flow(env):
    page = env.operator.get('/operator')
    assert 'Авито' in page.text
    assert 'data-app-search' in page.text
    assert 'Ввести ID или ссылку вручную' in page.text
    for app_id in ('417281773', '123456789'):
        assert post(env, f'/operator/orders/{env.order_id}/applications', {'app_store_id': app_id}).status_code == 303
    selected = env.app.state.store.applications(env.order_id)
    assert {item['app_store_id'] for item in selected} == {417281773, 123456789}
    assert all(item['state'] == 'selected' for item in selected)
    assert 'login' not in env.worker.calls
    assert 'download' not in env.worker.calls


def test_icons_are_bound_to_live_order_and_authorized_browser(env):
    app_id, _ = publish(env)
    path = f'/orders/{env.order_id}/applications/{app_id}/icon'
    assert test_access.client(env).get(path).status_code == 401
    for c in (env.customer, env.operator):
        response = c.get(path)
        assert response.status_code == 200
        assert response.headers['content-type'] == 'image/png'
        assert response.headers['x-accel-redirect'] == f'/_protected/{env.order_id}/{app_id}.png'
        assert c.head(path).content == b''
    with env.app.state.store.connect() as db:
        db.execute("UPDATE orders SET state='preparing' WHERE id=?", (env.order_id,))
    assert env.customer.get(path).status_code == 404
    assert env.operator.get(path).status_code == 200
    with env.app.state.store.connect() as db:
        db.execute("UPDATE orders SET state='published' WHERE id=?", (env.order_id,))
    assert env.customer.get(path.replace(app_id, str(uuid.uuid4()))).status_code == 404
    assert env.customer.get(path.replace(env.order_id, str(uuid.uuid4()))).status_code == 401
    with patch.object(
        env.worker,
        'call',
        return_value={
            'state': 'ready',
            'order_id': env.order_id,
            'application_id': app_id,
            'icon_storage_key': '../private.png',
        },
    ):
        assert env.customer.get(path).status_code == 404
    assert post(env, f'/operator/orders/{env.order_id}/close').status_code == 303
    assert env.operator.get(path).status_code == 404
    assert env.customer.get(path).status_code == 401


def test_close_failure_retry_and_next_order_rejects_old_links(env):
    _, manifest = publish(env)
    package = plistlib.loads(test_access.client(env).get(manifest).content)['items'][0]['assets'][0]['url']
    env.worker.cleanup_fails = True
    assert post(env, f'/operator/orders/{env.order_id}/close').status_code == 303
    assert test_access.client(env).get(manifest).status_code == 401
    assert test_access.client(env).head(package).status_code == 401
    assert env.app.state.store.current()['cleanup_state'] == 'error'
    assert env.app.state.store.create_order() is None
    env.worker.cleanup_fails = False
    env.app.state.lifecycle.tick()
    assert env.app.state.store.current() is None
    assert not env.app.state.store.applications(env.order_id)
    assert env.app.state.store.order(env.order_id)['access_code_hash'] == ''
    second, _ = env.app.state.store.create_order()
    assert env.customer.get('/orders/' + second['id']).status_code == 401
    assert test_access.client(env).get(manifest).status_code == 401
    env.now[0] += 30 * 86400
    env.app.state.lifecycle.tick()
    assert env.app.state.store.order(env.order_id) is None


def test_expiry_and_signature_binding(env):
    app_id, manifest = publish(env)
    order = env.app.state.store.order(env.order_id)
    tokens = OTATokens(env.settings.ota_secret, lambda: env.now[0])
    bad = tokens.issue(order, app_id, 'package')
    assert test_access.client(env).get(manifest.split('?')[0] + '?token=' + bad).status_code == 401
    for changed in (
        manifest + 'x',
        manifest.replace(app_id, str(uuid.uuid4())),
        manifest.replace(env.order_id, str(uuid.uuid4())),
    ):
        assert test_access.client(env).get(changed).status_code == 401
    env.now[0] += 3600
    assert test_access.client(env).get(manifest).status_code == 401
    env.now[0] = order['expires_at'] - 1
    fresh = manifest.split('?')[0] + '?token=' + tokens.issue(order, app_id, 'manifest')
    assert test_access.client(env).get(fresh).status_code == 200
    env.now[0] += 1
    assert test_access.client(env).get(fresh).status_code == 401
    env.app.state.lifecycle.tick()
    assert env.app.state.store.current() is None


def test_login_replay_stale_code_outage_and_cancel(env):
    op = str(uuid.uuid4())
    path = f'/orders/{env.order_id}/apple-auth'
    values = {'account': 'test@example.test', 'password': 'synthetic-pass', 'operation_id': op}
    for _ in range(2):
        assert post(env, path, values, True).status_code == 303
    assert env.worker.calls.count('login') == 1
    assert post(env, path + '/' + op + '/code', {'code': '１２３４５６'}, True).status_code == 400
    assert post(env, path + '/' + str(uuid.uuid4()) + '/code', {'code': '123456'}, True).status_code == 409
    token = test_access.csrf(env.customer, '/orders/' + env.order_id)
    env.worker.unavailable = True
    response = env.customer.post(path + '/' + op + '/code', data={'csrf': token, 'code': '012345'})
    assert response.status_code == 503
    assert '012345' not in response.text
    assert env.app.state.store.jobs(env.order_id)[0]['state'] == 'unknown'
    env.worker.unavailable = False
    assert post(env, path + '/' + op + '/cancel', customer=True).status_code == 303
    assert env.app.state.store.order(env.order_id)['auth_state'] == 'cancelled'


def test_timeout_and_restart_revalidate_authorization(env):
    path = f'/orders/{env.order_id}/apple-auth'
    assert post(env, path, {'account': 'x', 'password': 'synthetic'}, True).status_code == 303
    env.now[0] += 300
    env.app.state.lifecycle.tick()
    assert env.app.state.store.order(env.order_id)['auth_state'] == 'cancelled'
    login(env)
    restarted = create_app(env.settings, clock=lambda: env.now[0], worker=env.worker)
    env.worker.auth_expiry = None
    env.worker.state = {'state': 'auth_required'}
    restarted.state.lifecycle.tick()
    assert restarted.state.store.order(env.order_id)['auth_state'] == 'reauth_required'


def test_close_during_publication_never_reopens(env):
    prepare(env)
    env.worker.on_prepare = lambda: env.app.state.lifecycle.close(env.order_id)
    assert post(env, f'/operator/orders/{env.order_id}/publish').status_code == 303
    order = env.app.state.store.order(env.order_id)
    assert order['state'] == 'closed'
    assert order['published_at'] is None
    env.app.state.lifecycle.tick()
    assert env.app.state.store.current() is None


def test_bad_selection_unverified_publication_and_roles(env):
    for value in ('0', '-1', str(2**63), 'https://evil.test/id123', 'https://apps.apple.com:bad/id123'):
        assert post(env, f'/operator/orders/{env.order_id}/applications', {'app_store_id': value}).status_code == 400, (
            value
        )
    assert app_store_id('https://apps.apple.com/id123?next=https://evil.test') == 123
    assert post(env, f'/operator/orders/{env.order_id}/publish').status_code == 409
    token = test_access.csrf(env.customer, '/orders/' + env.order_id)
    assert env.customer.post(f'/operator/orders/{env.order_id}/close', data={'csrf': token}).status_code == 401


def test_auth_expiry_keeps_published_catalog(env):
    publish(env)
    with env.app.state.store.connect() as db:
        db.execute('UPDATE orders SET auth_expires_at=? WHERE id=?', (env.now[0] + 10, env.order_id))
    env.now[0] += 10
    env.app.state.lifecycle.tick()
    order = env.app.state.store.order(env.order_id)
    assert order['state'] == 'published'
    assert order['auth_state'] == 'expired'
    assert env.worker.calls.count('auth_cleanup') == 1


def test_cleanup_requires_bound_acknowledgement(env):
    original = env.worker.call

    def wrong(action, payload):
        if action.removeprefix('v1/') == 'cleanup':
            return {
                'state': 'cleaned',
                'order_id': str(uuid.uuid4()),
                'operation_id': payload['operation_id'],
                'generation': payload['generation'],
            }
        return original(action, payload)

    env.worker.call = wrong
    env.app.state.lifecycle.close(env.order_id)
    env.app.state.lifecycle.tick()
    assert env.app.state.store.current()['cleanup_state'] == 'error'


def test_browser_errors_explain_retry_without_echoing_input(env):
    token = test_access.csrf(env.customer, '/orders/' + env.order_id)
    response = env.customer.post(
        f'/orders/{env.order_id}/apple-auth',
        data={'csrf': token, 'account': '', 'password': 'synthetic-never-echo'},
        headers={'Accept': 'text/html'},
    )
    assert response.status_code == 400
    assert 'text/html' in response.headers['content-type']
    assert 'Введите почту или телефон Apple Account и пароль' in response.text
    assert 'href="/orders/' + env.order_id + '"' in response.text
    assert 'synthetic-never-echo' not in response.text


def test_auth_page_waits_then_shows_otp_and_failure_without_replaying_inputs(env):
    path = '/orders/' + env.order_id
    initial = env.customer.get(path)
    assert 'for="apple-account"' in initial.text
    assert 'id="apple-password"' in initial.text
    assert 'data-status-refresh=' not in initial.text
    assert "script-src 'self'" in initial.headers['content-security-policy']
    assert "connect-src 'self'" in initial.headers['content-security-policy']
    original = env.worker.call

    def delayed(action, payload):
        result = original(action, payload)
        if action.removeprefix('v1/') == 'login':
            env.worker.state['state'] = 'authenticating'
            return env.worker.state
        return result

    env.worker.call = delayed
    assert (
        post(
            env,
            path + '/apple-auth',
            {'account': 'synthetic-feedback@example.test', 'password': 'synthetic-feedback-secret'},
            True,
        ).status_code
        == 303
    )
    pending = env.customer.get(path)
    assert 'data-updates-url="' + path + '/updates"' in pending.text
    assert 'Запрос принят' in pending.text
    assert 'name="password"' not in pending.text
    waiting_version = env.customer.get(path + '/updates').json()['version']
    env.worker.state['state'] = 'awaiting_2fa'
    snapshot = env.customer.get(path + '/updates').json()
    assert waiting_version != snapshot['version']
    assert set(snapshot) == {'version', 'message'}
    otp = env.customer.get(path)
    assert 'Введите код подтверждения' in otp.text
    assert 'autocomplete="one-time-code"' in otp.text
    assert 'data-status-refresh=' not in otp.text
    env.worker.state.update(state='failed', error_code='apple_operation_failed')
    failure = env.customer.get(path)
    assert 'role="alert"' in failure.text
    assert 'Не удалось завершить вход' in failure.text
    assert 'data-status-refresh=' not in failure.text
    assert 'synthetic-feedback' not in failure.text
    assert env.worker.calls.count('login') == 1
    assert test_access.client(env).get(path + '/updates').status_code == 401
    assert env.customer.get('/operator/updates').status_code == 401
    assert env.customer.get('/orders/' + str(uuid.uuid4()) + '/updates').status_code == 401


def test_status_version_distinguishes_new_login_at_same_visible_phase(env):
    path = '/orders/' + env.order_id
    values = {'account': 'synthetic-new-attempt@example.test', 'password': 'synthetic-new-attempt-password'}
    assert post(env, path + '/apple-auth', values, True).status_code == 303
    first_order = env.app.state.store.order(env.order_id)
    first = env.customer.get(path + '/updates').json()
    assert first_order['auth_state'] == 'waiting_2fa'
    assert (
        post(env, path + '/apple-auth/' + first_order['auth_operation_id'] + '/cancel', customer=True).status_code
        == 303
    )
    assert post(env, path + '/apple-auth', values, True).status_code == 303
    next_order = env.app.state.store.order(env.order_id)
    second_response = env.customer.get(path + '/updates')
    second = second_response.json()
    assert next_order['auth_state'] == 'waiting_2fa'
    assert first_order['auth_generation'] != next_order['auth_generation']
    assert first['message'] == second['message']
    assert first['version'] != second['version']
    assert set(second) == {'version', 'message'}
    for private in (
        values['account'],
        values['password'],
        first_order['auth_operation_id'],
        next_order['auth_operation_id'],
        'auth_generation',
    ):
        assert private not in second_response.text
    assert second == env.customer.get(path + '/updates').json()


def test_fixed_backend_failure_reason_reaches_ui_without_raw_diagnostics(env):
    path = '/orders/' + env.order_id
    assert (
        post(
            env, path + '/apple-auth', {'account': 'synthetic@example.test', 'password': 'synthetic-password'}, True
        ).status_code
        == 303
    )
    env.worker.state.update(
        state='failed', error_code='apple_assets_failed', diagnostic='synthetic-private-error-details'
    )
    response = env.customer.get(path)
    assert 'Сервис не смог подготовить компоненты входа' in response.text
    assert 'synthetic-private-error-details' not in response.text
    assert env.app.state.store.order(env.order_id)['error_code'] == 'apple_assets_failed'
    assert b'synthetic-private-error-details' not in Path(env.settings.database).read_bytes()


def test_periodic_cleanup_survives_transient_error_without_logging_details(env, caplog):
    recovered = threading.Event()
    calls = []

    def tick():
        calls.append(True)
        if len(calls) == 2:
            raise OSError('synthetic-private-database-detail')
        if len(calls) >= 3:
            recovered.set()

    env.app.state.lifecycle.tick = tick
    with patch('ownapps.web.app.MAINTENANCE_INTERVAL', 0.01), caplog.at_level(logging.ERROR, logger='ownapps.web.app'):
        with test_access.client(env) as c:
            assert recovered.wait(2), 'Cleanup stopped after a transient failure'
            assert c.get('/healthz').status_code == 200
    assert [(r.levelname, r.name, r.getMessage()) for r in caplog.records] == [
        ('ERROR', 'ownapps.web.app', 'maintenance_failed')
    ]
