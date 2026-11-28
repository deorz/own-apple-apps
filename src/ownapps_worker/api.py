import hmac
import json
import os
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ownapps_worker.runner import BridgeRunner
from ownapps_worker.service import Conflict, Coordinator


def create_worker(coordinator, token):
    if len(token) < 32:
        raise ValueError('worker token must contain at least 32 characters')
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.post('/v1/{action}')
    async def operation(action: str, request: Request):
        supplied = request.headers.get('authorization', '')
        if not hmac.compare_digest(supplied, 'Bearer ' + token):
            return JSONResponse({'error_code': 'unauthorized'}, status_code=401)
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > 16384:
                return JSONResponse({'error_code': 'body_too_large'}, status_code=413)
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError('invalid_body')
            # File operations may be slow; do not block the ASGI event loop.
            from starlette.concurrency import run_in_threadpool

            result = await run_in_threadpool(coordinator.call, action, payload)
            return JSONResponse(result, headers={'Cache-Control': 'no-store'})
        except Conflict as exc:
            return JSONResponse({'error_code': str(exc)}, status_code=409)
        except (ValueError, TypeError, KeyError, AttributeError):
            return JSONResponse({'error_code': 'invalid_request'}, status_code=400)
        except Exception:
            return JSONResponse({'error_code': 'worker_unavailable'}, status_code=503)
        finally:
            body.clear()

    return app


def from_environment():
    token = Path(os.environ.get('OWNAPPS_WORKER_TOKEN_FILE', '/run/secrets/worker_token')).read_text().strip()
    runner = BridgeRunner(
        os.environ.get('OWNAPPS_IPATOOL_BRIDGE', '/usr/local/bin/ipatool-bridge'),
        os.environ.get('OWNAPPS_KEYRING_KEY_FILE', '/run/secrets/keyring_key'),
    )
    coordinator = Coordinator(
        os.environ.get('OWNAPPS_WORKER_DATA', '/worker-data'),
        os.environ.get('OWNAPPS_PUBLISHED_ROOT', '/published'),
        runner,
    )
    return create_worker(coordinator, token)
