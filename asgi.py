"""ASGI entry point: `uvicorn asgi:app --host 0.0.0.0 --port 8000`."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'src'))

from ownapps.web.app import Settings, create_app  # noqa: E402

app = create_app(
    Settings(
        database=os.environ.get('OWNAPPS_DATABASE', '/data/ownapps.sqlite3'),
        access_code_key_file=os.environ['OWNAPPS_ACCESS_CODE_KEY_FILE'],
        operator_password_hash=Path(os.environ.get('OWNAPPS_OPERATOR_HASH_FILE', '/run/secrets/operator_hash'))
        .read_text()
        .strip(),
        public_origin=os.environ['OWNAPPS_PUBLIC_ORIGIN'],
        environment_label=os.environ.get('OWNAPPS_ENV_LABEL', 'Свои приложения'),
        worker_url=os.environ.get('OWNAPPS_WORKER_URL', ''),
        worker_secret=Path(os.environ.get('OWNAPPS_WORKER_SECRET_FILE', '/run/secrets/worker_token'))
        .read_text()
        .strip()
        if os.environ.get('OWNAPPS_WORKER_URL')
        else '',
        ota_secret=Path(os.environ.get('OWNAPPS_OTA_SECRET_FILE', '/run/secrets/ota_key')).read_text().strip()
        if os.environ.get('OWNAPPS_OTA_SECRET_FILE') or Path('/run/secrets/ota_key').exists()
        else '',
    )
)
