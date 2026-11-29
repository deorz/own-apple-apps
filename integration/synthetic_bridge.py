#!/usr/local/bin/python
"""Test-only stand-in for Apple, exercising the real worker process protocol."""
import json
import os
from pathlib import Path
import plistlib
import sys
import struct
import zlib
import zipfile


def synthetic_icon():
    def chunk(kind, value):
        return struct.pack('>I', len(value)) + kind + value + struct.pack('>I', zlib.crc32(kind + value) & 0xffffffff)
    pixels = (b'\0' + bytes((34, 86, 170, 255)) * 8) * 8
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 8, 8, 8, 6, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(pixels)) + chunk(b'IEND', b''))


def emit(state, error_code=''):
    print(json.dumps({'state': state, 'error_code': error_code}), flush=True)


action, auth_path, output_path, key_fd = sys.argv[1:]
if len(os.read(int(key_fd), 4096)) < 32:
    emit('failed', 'auth_required')
    sys.exit(1)
payload = json.loads(sys.stdin.readline())
auth = Path(auth_path)
auth.mkdir(parents=True, exist_ok=True, mode=0o700)
marker = auth / 'synthetic-authorized'
if action == 'login':
    emit('awaiting_2fa')
    if json.loads(sys.stdin.readline()).get('code') != '001234':
        emit('failed', 'apple_operation_failed')
        sys.exit(1)
    marker.write_text('synthetic; contains no account or password')
    marker.chmod(0o600)
    emit('authenticated')
elif action == 'check':
    emit('authenticated' if marker.exists() else 'failed', '' if marker.exists() else 'auth_required')
    sys.exit(0 if marker.exists() else 1)
elif action == 'download':
    if not marker.exists():
        emit('failed', 'auth_required')
        sys.exit(1)
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('iTunesMetadata.plist', plistlib.dumps({
            'itemId': int(payload['app_store_id']), 'softwareVersionBundleId': 'test.synthetic.ownapps'}))
        archive.writestr('Payload/Synthetic.app/Info.plist', plistlib.dumps({
            'CFBundleIdentifier': 'test.synthetic.ownapps', 'CFBundleDisplayName': 'Synthetic Ownapps',
            'CFBundleShortVersionString': '1.2.3', 'CFBundleVersion': '123', 'MinimumOSVersion': '16.0',
            'CFBundleIconFiles': ['OwnappsIcon']}))
        archive.writestr('Payload/Synthetic.app/OwnappsIcon.png', synthetic_icon())
        archive.writestr('Payload/Synthetic.app/test-data.bin', b'Synthetic data only. ' * 2048)
    emit('downloaded')
else:
    emit('failed', 'apple_operation_failed')
    sys.exit(1)
