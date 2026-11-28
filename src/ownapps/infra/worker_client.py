"""Small, authenticated, bounded worker transport. Credentials are never retried."""

from typing import Any

import httpx

from ownapps.domain.errors import WORKER_REJECTION_CODES, WorkerError, WorkerRejected


class WorkerClient:
    def __init__(self, url: str = '', secret: str = '', transport: httpx.BaseTransport | None = None) -> None:
        self.url = url.rstrip('/')
        self.secret = secret
        self.transport = transport

    def call(self, endpoint: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.url or not self.secret:
            raise WorkerError('worker_unavailable')
        try:
            with httpx.Client(timeout=10, trust_env=False, transport=self.transport) as client:
                result = client.post(
                    f'{self.url}/{endpoint}',
                    json=payload,
                    headers={'Authorization': 'Bearer ' + self.secret},
                )
                if result.status_code in (400, 409, 413):
                    code = result.json().get('error_code')
                    raise WorkerRejected(code if code in WORKER_REJECTION_CODES else 'invalid_request')
                result.raise_for_status()
                data: Any = result.json()
                if not isinstance(data, dict):
                    raise ValueError
                return data
        except (httpx.HTTPError, ValueError):
            raise WorkerError('worker_unavailable') from None
