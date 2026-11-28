"""FastAPI application factory and wiring for the app process."""

import asyncio
import logging
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException

from ownapps.domain.errors import LifecycleError
from ownapps.domain.states import ERROR_LABELS, STATE_LABELS
from ownapps.infra.known_apps import get_known_app
from ownapps.infra.security import hash_password
from ownapps.infra.storage import Store
from ownapps.infra.worker_client import WorkerClient
from ownapps.services.access_codes import AccessCodeCipher
from ownapps.services.lifecycle import Lifecycle
from ownapps.services.ota import OTATokens
from ownapps.web.errors import error
from ownapps.web.middleware import BoundaryMiddleware
from ownapps.web.routes import common, operator, orders
from ownapps.web.routes import ota as ota_routes
from ownapps.web.settings import Settings

WEB_ROOT = Path(__file__).parent
MAINTENANCE_INTERVAL = 30


def create_app(
    settings: Settings | dict[str, Any],
    *,
    clock: Callable[[], float] = time.time,
    worker: Any = None,
) -> FastAPI:
    if isinstance(settings, dict):
        settings = Settings(**settings)
    code_cipher = AccessCodeCipher.from_file(settings.access_code_key_file) if settings.access_code_key_file else None
    store = Store(settings.database, clock, code_cipher=code_cipher)
    lifecycle = Lifecycle(store, worker or WorkerClient(settings.worker_url, settings.worker_secret), clock)
    ota = OTATokens(settings.ota_secret, clock)
    dummy_hash = hash_password('unavailable-order')

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await asyncio.to_thread(lifecycle.tick)

        async def maintenance() -> None:
            while True:
                await asyncio.sleep(MAINTENANCE_INTERVAL)
                try:
                    await asyncio.to_thread(lifecycle.tick)
                except Exception:
                    # A transient database/filesystem error must not disable
                    # later cleanup retries. Never log inputs or exception text.
                    logging.getLogger(__name__).error('maintenance_failed')

        task = asyncio.create_task(maintenance())
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.store = store
    app.state.settings = settings
    app.state.clock = clock
    app.state.environment_label = settings.environment_label
    app.state.lifecycle = lifecycle
    app.state.ota = ota
    app.state.code_cipher = code_cipher
    app.state.dummy_hash = dummy_hash
    app.add_middleware(BoundaryMiddleware, settings=settings)
    app.mount('/static', StaticFiles(directory=WEB_ROOT / 'static'), name='static')
    templates = Jinja2Templates(directory=WEB_ROOT / 'templates')
    templates.env.filters['utc'] = lambda value: datetime.fromtimestamp(value, UTC).strftime('%d.%m.%Y %H:%M UTC')
    templates.env.filters['state_label'] = lambda value: STATE_LABELS.get(value, 'Уточняем состояние')
    templates.env.filters['error_label'] = lambda value: ERROR_LABELS.get(value, 'Операция не завершена')
    templates.env.filters['known_title'] = lambda value: (get_known_app(value) or {}).get(
        'title', 'App Store ID ' + str(value)
    )
    app.state.templates = templates

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return error(exc.status_code, exc.detail if isinstance(exc.detail, str) else 'invalid_request', request)

    @app.exception_handler(LifecycleError)
    async def lifecycle_error(request: Request, exc: LifecycleError):
        return error(exc.status, exc.code, request)

    app.include_router(common.router)
    app.include_router(operator.router)
    app.include_router(orders.router)
    app.include_router(ota_routes.router)
    return app
