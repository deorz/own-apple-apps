"""Live status payload shared by the operator panel and the order page."""

import hashlib
import json
from collections.abc import Callable
from typing import Any

from ownapps.domain.states import ACTIVE, ERROR_LABELS, STATE_LABELS
from ownapps.infra.storage import Row, Store


def status_snapshot(store: Store, clock: Callable[[], float], order: Row | None) -> dict[str, Any]:
    if not order:
        data: dict[str, Any] = {'order': None}
        message = 'Можно создать новый заказ.'
    else:
        data = {
            key: order[key]
            for key in (
                'id',
                'state',
                'auth_state',
                'auth_generation',
                'access_generation',
                'error_code',
                'cleanup_state',
                'expires_at',
                'draft_expires_at',
            )
        }
        data['applications'] = [
            {key: item[key] for key in ('id', 'state', 'error_code', 'title', 'version', 'sha256')}
            for item in store.applications(order['id'])
        ]
        if order['state'] == 'published':
            # Renew 1-hour install links at most twice an hour; never hash
            # per-render tokens or nonce values into the status fingerprint.
            data['install_link_epoch'] = int(clock() // 1800)
        data['jobs'] = [
            {key: job[key] for key in ('kind', 'state', 'error_code')}
            for job in store.jobs(order['id'])
            if job['state'] in ACTIVE
        ]
        data['results'] = [
            {key: item[key] for key in ('application_id', 'result', 'error_code', 'recorded_at')}
            for item in store.results(order['id'])
        ]
        state = order['auth_state'] if order['state'] == 'preparing' else order['state']
        message = STATE_LABELS.get(state, 'Уточняем состояние')
        if order['error_code']:
            message += '. ' + ERROR_LABELS.get(order['error_code'], 'Обратитесь к исполнителю')
        if order['state'] == 'published':
            message = 'Приложения готовы к установке.'
        elif order['state'] == 'preparing' and order['auth_state'] == 'authenticated':
            apps = data['applications']
            if any(job['kind'] == 'prepare' for job in data['jobs']):
                message = 'Готовим доступ к установке.'
            elif any(item['state'] == 'downloading' for item in apps):
                message = 'Скачиваем и проверяем приложения.'
            elif any(item['state'] == 'failed' for item in apps):
                message = 'Не удалось скачать приложение. Исполнитель проверит причину.'
            elif apps and all(item['state'] == 'verified' for item in apps):
                message = 'Приложения проверены. Можно открыть доступ к установке.'
            elif apps:
                message = 'Приложения выбраны. Исполнитель начнёт скачивание.'
            else:
                message = 'Вход подтверждён. Исполнитель выберет приложения.'
    version = hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=True).encode()).hexdigest()
    return {'version': version, 'message': message}
