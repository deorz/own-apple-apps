"""Exercise deployed DEV access and cleanup without making any Apple request."""
import argparse
import json
from pathlib import Path
import re
import ssl

from http_checks import Client, FormParser, poll_page


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credentials-file', type=Path, required=True)
    parser.add_argument('--result-file', type=Path, required=True)
    args = parser.parse_args()
    credentials = json.loads(args.credentials_file.read_text())
    assert credentials['url'].endswith('/operator/login')
    origin = credentials['url'][: -len('/operator/login')]
    operator, customer, anonymous = (Client(origin, ssl.create_default_context()) for _ in range(3))
    assert 'DEV · реальный Apple-вход' in operator.page('/operator/login')
    assert operator.submit(operator.page('/operator/login'), '/operator/login',
                           {'password': credentials['password']})[0] == 303
    credentials.clear()
    panel = operator.page('/operator')
    assert any(form['action'] == '/operator/orders' for form in FormParser(panel).forms), 'DEV slot is already occupied'
    status, _, body = operator.submit(panel, '/operator/orders')
    assert status == 200, f'Create order: {status}'
    text = body.decode()
    order_id = re.search(r'/orders/([0-9a-f-]{36})/login', text)[1]
    code = re.search(r'id="access-code">([^<]+)', text)[1]
    body = text = None
    path = '/orders/' + order_id
    try:
        assert anonymous.request(path)[0] == 401
        assert operator.action(operator.page('/operator'), '/operator/orders')[0] == 409
        assert customer.submit(customer.page(path + '/login'), path + '/login', {'code': code})[0] == 303
        code = None
        page = customer.page(path)
        assert 'DEV · реальный Apple-вход' in page
        assert any(form['action'] == path + '/apple-auth' for form in FormParser(page).forms)
        assert 'name="account"' in page and 'name="password"' in page
        # Deliberately stop before Apple form submission. Only order access is tested.
        assert anonymous.request('/_protected/not-a-file.ipa')[0] == 404
    finally:
        assert operator.submit(operator.page('/operator'), f'/operator/orders/{order_id}/close')[0] == 303
    poll_page(operator, '/operator', lambda p: any(f['action'] == '/operator/orders' for f in FormParser(p).forms), 'cleanup and free slot')
    assert customer.request(path)[0] in (401, 410)
    result = {'trusted_https': 'pass', 'dev_label': 'pass', 'operator_login': 'pass',
              'one_order_customer_access': 'pass', 'apple_form_present': 'pass',
              'apple_form_submitted': False, 'apple_account_operation_performed': False,
              'close_cleanup_slot_empty': 'pass', 'direct_internal_denied': 'pass'}
    args.result_file.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
