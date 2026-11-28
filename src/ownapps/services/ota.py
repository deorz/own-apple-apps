"""Versioned, resource-bound OTA tokens, independent of browser sessions."""

import base64
import hashlib
import hmac
import json
from collections.abc import Callable, Mapping
from typing import Any

TOKEN_PREFIX = b'ownapps-ota-v1:'
TOKEN_TTL_SECONDS = 3600


class OTATokens:
    def __init__(self, secret: str, clock: Callable[[], float]) -> None:
        self.secret = secret.encode()
        self.clock = clock

    def issue(self, order: Mapping[str, Any], app_id: str, resource: str) -> str:
        if not self.secret:
            raise ValueError('ota_not_configured')
        data = [1, order['id'], app_id, resource, order['access_generation'], int(self.clock())]
        body = base64.urlsafe_b64encode(json.dumps(data, separators=(',', ':')).encode()).rstrip(b'=')
        signature = hmac.new(self.secret, TOKEN_PREFIX + body, hashlib.sha256).hexdigest()
        return body.decode() + '.' + signature

    def verify(self, token: str, order: Mapping[str, Any], app_id: str, resource: str) -> bool:
        if not self.secret:
            return False
        try:
            body, signature = token.split('.')
            if len(body) > 1024:
                return False
            expected = hmac.new(self.secret, TOKEN_PREFIX + body.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(signature, expected):
                return False
            data = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))
            return (
                isinstance(data, list)
                and len(data) == 6
                and data[:5] == [1, order['id'], app_id, resource, order['access_generation']]
                and type(data[5]) is int
                and 0 <= self.clock() - data[5] < TOKEN_TTL_SECONDS
            )
        except (ValueError, TypeError, UnicodeError):
            return False
