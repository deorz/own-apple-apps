"""Real HTTPS user flow with synthetic Apple transport, without browser cookies for OTA."""
import hashlib
from html.parser import HTMLParser
import http.cookiejar
import json
from pathlib import Path
import plistlib
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request


class FormParser(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.forms = []
        self.links = []
        self.current = None
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == 'form':
            self.current = {'action': values.get('action', ''), 'fields': {}}
            self.forms.append(self.current)
        elif tag == 'input' and self.current and values.get('name'):
            self.current['fields'][values['name']] = values.get('value', '')
        elif tag == 'a' and values.get('href'):
            self.links.append(values['href'])

    def handle_endtag(self, tag):
        if tag == 'form':
            self.current = None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    def __init__(self, origin, ssl_context):
        self.origin = origin
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl_context),
            urllib.request.HTTPCookieProcessor(self.cookies), NoRedirect())

    def request(self, path, method='GET', fields=None, headers=None):
        url = path if path.startswith('https://') else self.origin + path
        actual_headers = headers or {}
        data = None
        if fields is not None:
            data = urllib.parse.urlencode(fields).encode()
            actual_headers = {**actual_headers, 'Origin': self.origin,
                              'Content-Type': 'application/x-www-form-urlencoded'}
        request = urllib.request.Request(url, data=data, method=method, headers=actual_headers)
        try:
            response = self.opener.open(request, timeout=15)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, response.headers, response.read()

    def page(self, path):
        status, _, body = self.request(path)
        assert status == 200, f'Page request rejected: {status}'
        return body.decode()

    def submit(self, page, action, fields=None):
        forms = FormParser(page).forms
        match = next((form for form in forms if form['action'] == action), None)
        if match is None:
            implicit = [form for form in forms if not form['action']]
            match = implicit[0] if len(implicit) == 1 else None
        assert match is not None, f'Missing form action: {action.rsplit("/", 1)[-1]}'
        return self.request(action, 'POST', {**match['fields'], **(fields or {})})

    def action(self, page, action, fields=None):
        token = next(form['fields']['csrf'] for form in FormParser(page).forms if 'csrf' in form['fields'])
        return self.request(action, 'POST', {'csrf': token, **(fields or {})})


def poll_page(client, path, predicate, description):
    for _ in range(80):
        page = client.page(path)
        if predicate(page):
            return page
        time.sleep(0.25)
    raise AssertionError(f'Timed out waiting for {description}')


def run_checks(origin, password, directory, ssl_context):
    operator, customer, clean = (Client(origin, ssl_context) for _ in range(3))
    status, _, _ = operator.submit(operator.page('/operator/login'), '/operator/login', {'password': password})
    assert status == 303, f'Operator login: {status}'

    def create_order():
        status, _, body = operator.submit(operator.page('/operator'), '/operator/orders')
        assert status == 200, f'Create order: {status}'
        text = body.decode()
        order_id = re.search(r'/orders/([0-9a-f-]{36})/login', text)[1]
        code = re.search(r'id="access-code">([^<]+)', text)[1]
        return order_id, code

    def prepare_order(order_id, code):
        path = '/orders/' + order_id
        status, _, _ = customer.submit(customer.page(path + '/login'), path + '/login', {'code': code})
        assert status == 303, f'Client login: {status}'
        status, _, _ = customer.submit(customer.page(path), path + '/apple-auth',
                                      {'account': 'synthetic@example.invalid', 'password': ' synthetic password '})
        assert status == 303, f'Start login: {status}'
        page = poll_page(customer, path, lambda p: any(f['action'].endswith('/code') for f in FormParser(p).forms), '2FA')
        action = next(form['action'] for form in FormParser(page).forms if form['action'].endswith('/code'))
        status, _, _ = customer.submit(page, action, {'code': '001234'})
        assert status == 303, f'2FA submit: {status}'
        poll_page(customer, path, lambda p: 'Вход подтверждён' in p, 'authorization')
        add = f'/operator/orders/{order_id}/applications'
        status, _, _ = operator.submit(operator.page('/operator'), add, {'app_store_id': 'https://apps.apple.com/ru/app/id123456789'})
        assert status == 303, f'Application selection: {status}'
        panel = operator.page('/operator')
        action = next(form['action'] for form in FormParser(panel).forms if form['action'].endswith('/download'))
        app_id = action.split('/')[-2]
        status, _, _ = operator.submit(panel, action)
        assert status == 303, f'Download start: {status}'
        panel = poll_page(operator, '/operator', lambda p: 'test.synthetic.ownapps' in p, 'verified metadata')
        icon_path = f'/orders/{order_id}/applications/{app_id}/icon'
        assert customer.request(icon_path)[0] == 404, 'Unpublished icon reached customer'
        status, headers, icon = operator.request(icon_path)
        assert status == 200 and headers.get_content_type() == 'image/png' and icon.startswith(b'\x89PNG\r\n\x1a\n'), 'Verified icon unavailable to operator'
        assert clean.request(f'/_protected/{order_id}/{app_id}.png')[0] == 404, 'Unpublished internal icon leaked'
        status, _, _ = operator.submit(panel, f'/operator/orders/{order_id}/publish')
        assert status == 303, f'Publish: {status}'
        page = poll_page(customer, path, lambda p: any(link.startswith('itms-services:') for link in FormParser(p).links), 'published package')
        install = next(link for link in FormParser(page).links if link.startswith('itms-services:'))
        manifest_url = urllib.parse.parse_qs(urllib.parse.urlsplit(install).query)['url'][0]
        return app_id, manifest_url

    first_id, first_code = create_order()
    reveal_action = f'/operator/orders/{first_id}/access-code/reveal'
    assert clean.request(reveal_action, 'POST', {})[0] == 401, 'Unauthenticated code disclosure'
    assert operator.request(reveal_action, 'POST', {'csrf': 'invalid'})[0] == 400, 'Code disclosure without CSRF'
    status, headers, revealed = operator.submit(operator.page('/operator'), reveal_action)
    assert status == 200 and 'no-store' in headers.get('Cache-Control', '')
    assert re.search(r'id="access-code">([^<]+)', revealed.decode())[1] == first_code, 'Recovery changed code'
    assert 'data-live-page' not in revealed.decode(), 'POST disclosure page can auto-reload'
    assert clean.request(reveal_action)[0] == 405, 'GET revealed code'
    status, _, _ = operator.action(operator.page('/operator'), '/operator/orders')
    assert status == 409, f'Second active order should be rejected: {status}'
    app_id, manifest_url = prepare_order(first_id, first_code)
    icon_path = f'/orders/{first_id}/applications/{app_id}/icon'
    assert clean.request(icon_path)[0] == 401, 'Unauthenticated icon leaked'
    status, icon_headers, icon = customer.request(icon_path)
    assert status == 200 and icon.startswith(b'\x89PNG\r\n\x1a\n'), f'Protected normalized icon: {status}'
    assert icon_headers.get_content_type() == 'image/png', 'Nginx changed PNG content type'
    assert 'no-store' in icon_headers.get('Cache-Control', '') and icon_headers.get('X-Content-Type-Options') == 'nosniff'
    status, headers, body = customer.request(icon_path, method='HEAD')
    assert status == 200 and not body and int(headers['Content-Length']) == len(icon), 'Icon HEAD mismatch'
    assert operator.request(icon_path)[2] == icon, 'Operator icon differs from client icon'
    assert clean.request(f'/_protected/{first_id}/{app_id}.png')[0] == 404, 'Direct internal icon leaked'
    status, headers, body = clean.request(manifest_url)
    assert status == 200 and 'no-store' in headers.get('Cache-Control', ''), f'Cookie-free manifest: {status}'
    manifest = plistlib.loads(body)
    item = manifest['items'][0]
    assert item['metadata']['bundle-version'] == '123', 'Manifest must use build, not display version'
    package_url = next(asset['url'] for asset in item['assets'] if asset['kind'] == 'software-package')
    status, headers, package = clean.request(package_url)
    assert status == 200 and package[:2] == b'PK', f'Cookie-free package: {status}'
    sha = hashlib.sha256(package).hexdigest()
    assert sha in operator.page('/operator'), 'Published bytes differ from verified SHA-256'
    status, headers, body = clean.request(package_url, method='HEAD')
    assert status == 200 and body == b'' and int(headers['Content-Length']) == len(package), 'HEAD mismatch'
    status, headers, body = clean.request(package_url, headers={'Range': 'bytes=0-31'})
    assert status == 206 and body == package[:32], 'Range bytes mismatch'
    assert headers['Content-Range'] == f'bytes 0-31/{len(package)}', 'Range metadata mismatch'
    assert clean.request(f'/_protected/{first_id}/{app_id}.ipa')[0] == 404, 'Direct internal file leaked'
    assert clean.request(f'/static/{first_id}/{app_id}.ipa')[0] == 404, 'Static IPA leaked'
    assert clean.request('/operator')[0] == 401, 'Operator role leaked'
    bad_url = manifest_url[:-1] + ('A' if manifest_url[-1] != 'A' else 'B')
    assert clean.request(bad_url)[0] in (400, 401, 403), 'Forged signature accepted'
    panel = operator.page('/operator')
    assert operator.action(panel, f'/operator/orders/{first_id}/publish')[0] == 303, 'Repeated publication not idempotent'
    assert clean.request(package_url)[0] == 200, 'Repeated publication revoked existing token'
    result_action = f'/orders/{first_id}/applications/{app_id}/result'
    status, _, _ = customer.submit(customer.page('/orders/' + first_id), result_action,
        {'result': 'first_launch_ok', 'model': 'Synthetic iPhone', 'ios': '18.0', 'error_code': ''})
    assert status == 303, f'Result submission: {status}'
    rotate_action = f'/operator/orders/{first_id}/access-code/rotate'
    old_panel = operator.page('/operator')
    status, headers, rotated = operator.submit(old_panel, rotate_action)
    assert status == 200 and 'no-store' in headers.get('Cache-Control', '')
    new_code = re.search(r'id="access-code">([^<]+)', rotated.decode())[1]
    assert new_code != first_code and operator.submit(old_panel, rotate_action)[0] == 409, 'Rotation replay accepted'
    assert customer.request('/orders/' + first_id)[0] in (401, 410), 'Old client session survived rotation'
    assert clean.request(package_url)[0] == 401 and clean.request(manifest_url)[0] == 401, 'Old OTA survived rotation'
    login_path = '/orders/' + first_id + '/login'
    assert customer.submit(customer.page(login_path), login_path, {'code': new_code})[0] == 303
    refreshed = customer.page('/orders/' + first_id)
    install = next(link for link in FormParser(refreshed).links if link.startswith('itms-services:'))
    fresh_manifest = urllib.parse.parse_qs(urllib.parse.urlsplit(install).query)['url'][0]
    data = plistlib.loads(clean.request(fresh_manifest)[2])
    fresh_package = data['items'][0]['assets'][0]['url']
    assert hashlib.sha256(clean.request(fresh_package)[2]).hexdigest() == sha, 'Rotation changed IPA'
    assert operator.submit(operator.page('/operator'), f'/operator/orders/{first_id}/close')[0] == 303
    assert customer.request(icon_path)[0] in (401, 403, 404, 410), 'Closed icon remained accessible'
    assert clean.request(manifest_url)[0] in (401, 403, 404, 410), 'Closed manifest remained accessible'
    for method, headers in [('GET', {}), ('HEAD', {}), ('GET', {'Range': 'bytes=0-31'})]:
        assert clean.request(package_url, method=method, headers=headers)[0] in (401, 403, 404, 410), 'Closed IPA remained accessible'
    poll_page(operator, '/operator', lambda p: any(f['action'] == '/operator/orders' for f in FormParser(p).forms), 'cleanup and free slot')
    second_id, second_code = create_order()
    assert second_id != first_id
    assert customer.request('/orders/' + second_id)[0] in (401, 403, 410), 'Old session entered next order'
    assert clean.request(manifest_url)[0] in (401, 403, 404, 410), 'Old token revived in next order'
    # Keep a published synthetic second order for optional browser visual review.
    prepare_order(second_id, second_code)
    browser_file = Path(directory) / 'browser.json'
    browser = json.loads(browser_file.read_text())
    browser.update(order_id=second_id, access_code=second_code)
    browser_file.write_text(json.dumps(browser))
    return {'_closed_order_id': first_id, '_code_canaries': [first_code, new_code, second_code], 'https': 'pass', 'real_nginx_app_worker': 'pass', 'synthetic_apple_bridge': True,
            'auth_2fa_download_verify_publish': 'pass', 'cookie_free_ota_head_range_sha256': 'pass',
            'close_cleanup_next_order': 'pass', 'manifest_build': '123', 'sha256': sha,
            'operator_code_recovery_rotation_csrf_generation_and_ota': 'pass',
            'verified_icon_operator_only': 'pass', 'protected_icon_png_head_access_cleanup': 'pass', 'icon_sha256': hashlib.sha256(icon).hexdigest(),
            'actual_apple_login': 'not tested', 'iphone_install_first_launch': 'not tested'}
