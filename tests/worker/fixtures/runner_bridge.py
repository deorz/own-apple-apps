#!/usr/bin/env python3
"""Fixed test executable: stays outside noexec temporary/auth mounts."""

import json
import os
import sys
from pathlib import Path

secret = os.read(int(sys.argv[4]), 4096).decode()
request = json.loads(sys.stdin.readline())
if 'synthetic_error' in request:
    print(json.dumps({'state': 'failed', 'error_code': request['synthetic_error']}), flush=True)
    sys.exit(1)
if sys.argv[1] == 'check':
    # Deliberate empty exit-zero response exercises missing confirmation.
    sys.exit(0)
if sys.argv[1] == 'download':
    Path(sys.argv[3]).write_bytes(b'synthetic completed download')
    print(json.dumps({'state': 'downloaded'}), flush=True)
    sys.exit(0)
assert request['password'] == '  synthetic-password  '
assert secret not in str(sys.argv) + str(dict(os.environ))
assert request['password'] not in str(sys.argv) + str(dict(os.environ))
Path(sys.argv[2], 'audit').write_text(json.dumps({'argv': sys.argv, 'environment': dict(os.environ)}))
print(json.dumps({'state': 'awaiting_2fa'}), flush=True)
assert json.loads(sys.stdin.readline())['code'] == '001234'
print(json.dumps({'state': 'authenticated'}), flush=True)
