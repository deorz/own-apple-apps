"""Runtime configuration for the app process."""

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from ownapps.infra.security import verify_password


@dataclass(frozen=True)
class Settings:
    database: str
    operator_password_hash: str
    public_origin: str
    max_body_bytes: int = 4096
    worker_url: str = ''
    worker_secret: str = ''
    ota_secret: str = ''
    environment_label: str = 'Свои приложения'
    access_code_key_file: str | None = None

    def __post_init__(self):
        url = urlsplit(self.public_origin)
        if url.scheme != 'https' or not url.hostname or url.path or url.query or url.fragment or url.username:
            raise ValueError('public_origin must be an HTTPS origin without a trailing slash')
        if not re.fullmatch(
            r'pbkdf2_sha256\$600000\$[0-9a-f]{32}\$[0-9a-f]{64}', self.operator_password_hash
        ) or verify_password('', self.operator_password_hash):
            raise ValueError('operator password hash is required')
