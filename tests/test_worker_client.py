"""Worker transport: rejection mapping, transport failures, unconfigured client."""

import httpx
import pytest

from ownapps.domain.errors import WorkerError, WorkerRejected
from ownapps.infra.worker_client import WorkerClient


def _client(handler: httpx.MockTransport) -> WorkerClient:
    return WorkerClient('https://worker.internal', 's3cret', transport=httpx.MockTransport(handler))


def test_unconfigured_client_raises_worker_error() -> None:
    with pytest.raises(WorkerError):
        WorkerClient().call('icon', {})


def test_rejection_maps_known_code() -> None:
    client = _client(lambda request: httpx.Response(409, json={'error_code': 'worker_busy'}))
    with pytest.raises(WorkerRejected) as info:
        client.call('v1/prepare', {'order_id': 'x'})
    assert info.value.code == 'worker_busy'


def test_rejection_normalizes_unknown_code() -> None:
    client = _client(lambda request: httpx.Response(400, json={'error_code': 'nope'}))
    with pytest.raises(WorkerRejected) as info:
        client.call('v1/prepare', {})
    assert info.value.code == 'invalid_request'


def test_server_error_maps_to_worker_error() -> None:
    client = _client(lambda request: httpx.Response(500))
    with pytest.raises(WorkerError):
        client.call('v1/prepare', {})


def test_non_dict_body_maps_to_worker_error() -> None:
    client = _client(lambda request: httpx.Response(200, json=[1, 2]))
    with pytest.raises(WorkerError):
        client.call('v1/prepare', {})


def test_success_returns_payload_and_sends_auth() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen['auth'] = request.headers['Authorization']
        seen['path'] = request.url.path
        return httpx.Response(200, json={'state': 'ready'})

    result = _client(handler).call('v1/icon', {'order_id': 'x'})
    assert result == {'state': 'ready'}
    assert seen['auth'] == 'Bearer s3cret'
    assert seen['path'] == '/v1/icon'
