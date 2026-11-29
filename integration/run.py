"""Launch an isolated local HTTPS stack and exercise synthetic user scenarios.

Run with Python 3.13. All account inputs and IPA files are synthetic. Docker
requires daemon access. --keep leaves only this randomly named stack available
for manual browser checks; its printed directory contains the cleanup command.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import ssl

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--keep', action='store_true')
    parser.add_argument('--skip-build', action='store_true')
    parser.add_argument('--port', type=int, default=18443)
    args = parser.parse_args()
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', args.port))
    directory = Path(tempfile.mkdtemp(prefix='iphone-ownapps-e2e-'))
    directory.chmod(0o700)
    tls = directory / 'tls'
    tls.mkdir()
    password = secrets.token_urlsafe(24)
    salt = secrets.token_hex(16)
    password_hash = 'pbkdf2_sha256$600000$' + salt + '$' + hashlib.pbkdf2_hmac(
        'sha256', password.encode(), bytes.fromhex(salt), 600000).hex()
    values = {'operator_hash': password_hash, 'worker_token': secrets.token_urlsafe(32),
              'ota_key': secrets.token_urlsafe(32), 'keyring_key': secrets.token_urlsafe(32),
              'access_code_key': secrets.token_hex(32)}
    for name, value in values.items():
        path = directory / name
        path.write_text(value)
        # The parent directory is owner-only; container UIDs must read mounts.
        path.chmod(0o444)
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(tls / 'privkey.pem'), '-out', str(tls / 'fullchain.pem'),
                    '-days', '2', '-subj', '/CN=localhost',
                    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (tls / 'privkey.pem').chmod(0o444)
    project = 'ownapps-e2e-' + secrets.token_hex(4)
    env = os.environ.copy()
    env.update(OWNAPPS_PUBLIC_ORIGIN=f'https://localhost:{args.port}',
               OWNAPPS_HTTPS_PORT=str(args.port), OWNAPPS_TLS_DIR=str(tls),
               OWNAPPS_OPERATOR_HASH_FILE=str(directory / 'operator_hash'),
               OWNAPPS_WORKER_TOKEN_FILE=str(directory / 'worker_token'),
               OWNAPPS_OTA_SECRET_FILE=str(directory / 'ota_key'),
               OWNAPPS_KEYRING_KEY_FILE=str(directory / 'keyring_key'),
               OWNAPPS_ACCESS_CODE_KEY_FILE=str(directory / 'access_code_key'))
    env_file = directory / 'compose.env'
    env_file.write_text(''.join(f'{key}={value}\n' for key, value in env.items() if key.startswith('OWNAPPS_')))
    env_file.chmod(0o600)
    command = ['docker', 'compose', '--env-file', str(env_file), '-p', project,
               '-f', str(ROOT / 'deploy/compose.yaml'), '-f', str(ROOT / 'integration/compose.yaml')]
    (directory / 'cleanup.json').write_text(json.dumps(command + ['down', '--volumes', '--remove-orphans']))
    (directory / 'browser.json').write_text(json.dumps({'origin': env['OWNAPPS_PUBLIC_ORIGIN'],
        'operator_password': password, 'project': project}))
    (directory / 'browser.json').chmod(0o600)
    print(f'Isolated stack: {project}; runtime directory: {directory}', flush=True)
    try:
        subprocess.run(command + ['config', '--quiet'], env=env, check=True)
        up = command + ['up', '-d'] + ([] if args.skip_build else ['--build'])
        subprocess.run(up, env=env, check=True)
        ssl_context = ssl.create_default_context(cafile=str(tls / 'fullchain.pem'))
        for attempt in range(60):
            try:
                with urllib.request.urlopen(env['OWNAPPS_PUBLIC_ORIGIN'] + '/healthz',
                                            context=ssl_context, timeout=2) as response:
                    if response.status == 200:
                        break
            except (urllib.error.URLError, TimeoutError):
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError('HTTPS stack did not become healthy')
        subprocess.run(command + ['exec', '-T', 'nginx', 'nginx', '-t'], env=env, check=True)
        from http_checks import run_checks
        result = run_checks(env['OWNAPPS_PUBLIC_ORIGIN'], password, directory, ssl_context)
        closed_id = result.pop('_closed_order_id')
        code_canaries = result.pop('_code_canaries')
        subprocess.run(command + ['exec', '-T', 'worker', 'python', '-c',
            'from pathlib import Path; import sys; order=sys.argv[1]; '
            'assert not any(p.name == order for root in (Path("/worker-data"),Path("/published")) '
            'for p in root.rglob("*")), "Closed order files remain"', closed_id], env=env, check=True)
        logs = subprocess.check_output(command + ['logs', '--no-color'], env=env, stderr=subprocess.STDOUT)
        for secret in (password, 'synthetic@example.invalid', ' synthetic password ', '001234', *code_canaries):
            assert secret.encode() not in logs, 'A synthetic secret appeared in container logs'
        ids = subprocess.check_output(command + ['ps', '-q'], env=env, text=True).split()
        inspection = json.loads(subprocess.check_output(['docker', 'inspect', *ids], env=env))
        by_service = {item['Config']['Labels']['com.docker.compose.service']: item for item in inspection}
        for service, item in by_service.items():
            assert item['Config']['User'].split(':')[0] not in ('', '0', 'root'), f'{service} runs as root'
            assert item['HostConfig']['ReadonlyRootfs'], f'{service} root filesystem is writable'
            assert not item['HostConfig']['Privileged'], f'{service} is privileged'
            assert 'ALL' in item['HostConfig']['CapDrop'], f'{service} capabilities not dropped'
            assert not any(m['Destination'] == '/var/run/docker.sock' for m in item['Mounts'])
        nginx_networks = set(by_service['nginx']['NetworkSettings']['Networks'])
        worker_networks = set(by_service['worker']['NetworkSettings']['Networks'])
        assert nginx_networks.isdisjoint(worker_networks), 'Nginx can reach worker network'
        for service in ('app', 'worker'):
            assert not any(by_service[service]['NetworkSettings']['Ports'].values()), f'{service} has published port'
        assert all(m['Destination'] not in ('/worker-data', '/published') for m in by_service['app']['Mounts'])
        assert any(m['Destination'] == '/run/secrets/access_code_key' and not m['RW'] for m in by_service['app']['Mounts'])
        assert all(m['Destination'] != '/run/secrets/access_code_key' for role in ('worker', 'nginx') for m in by_service[role]['Mounts'])
        assert any(m['Destination'] == '/published' and not m['RW'] for m in by_service['nginx']['Mounts'])
        result.update(container_isolation='pass', closed_order_files_absent='pass', synthetic_secrets_absent_from_logs='pass')
        (directory / 'results.json').write_text(json.dumps(result, indent=2))
        print(json.dumps(result, indent=2), flush=True)
    finally:
        if args.keep:
            print(f'Stack retained for browser checks. Credentials: {directory / "browser.json"}', flush=True)
        else:
            subprocess.run(command + ['down', '--volumes', '--remove-orphans'], env=env, check=True)
            shutil.rmtree(directory)


if __name__ == '__main__':
    main()
