"""Boundary error rendering: JSON for API callers, a safe page for browsers."""

import re
from typing import Any, Final

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.responses import Response

from ownapps.domain.states import ERROR_LABELS

ERROR_MESSAGES: Final[dict[str, str]] = {
    'order_busy': 'Другой заказ ещё не закрыт или его данные удаляются. Обновите страницу.',
    'rate_limited': 'Слишком много попыток. Повторите через 15 минут.',
    'access_denied': 'Откройте ссылку на свой заказ и введите его код.',
    'authentication_required': 'Войдите, чтобы продолжить.',
    'session_expired': 'Не удалось восстановить вход. Войдите снова, чтобы продолжить.',
    'invalid_operator_password': 'Пароль панели не подошёл. Проверьте его и попробуйте снова.',
    'invalid_access_code': (
        'Не удалось открыть заказ. Проверьте ссылку и код. Если они верны, обратитесь к исполнителю.'
    ),
    'invalid_csrf': 'Страница устарела. Откройте её заново и повторите действие.',
    'invalid_origin': 'Откройте сайт напрямую и повторите действие.',
    'order_unavailable': 'Доступ к заказу закрыт. Обратитесь к исполнителю.',
    'worker_unavailable': 'Сервис временно недоступен. Подождите немного и обновите статус.',
    'invalid_credentials_form': 'Введите почту или телефон Apple Account и пароль. Уберите случайные переносы строк.',
    'invalid_code_form': 'Код должен содержать ровно шесть цифр.',
    'stale_operation': 'Эта попытка уже завершена или код уже отправлен. Обновите страницу.',
    'reauth_required': 'Нужно снова войти в Apple Account.',
    'busy': 'Другая операция ещё выполняется. Обновите страницу.',
    'applications_not_verified': 'Сначала завершите проверку всех выбранных приложений.',
    'invalid_app_store_id': 'Введите положительный App Store ID или ссылку apps.apple.com.',
    'catalog_frozen': 'После публикации состав приложений изменить нельзя.',
    'invalid_device_result': 'Укажите результат, модель iPhone и версию iOS.',
    'access_code_unavailable': 'Не удалось открыть сохранённый код. В панели заказа можно выдать новый.',
    'stale_generation': 'Код заказа уже изменился. Вернитесь в панель и откройте актуальный код.',
}

ERROR_HEADINGS: Final[dict[str, str]] = {
    'invalid_csrf': 'Откройте страницу заново',
    'invalid_access_code': 'Заказ не открылся',
    'invalid_operator_password': 'Не удалось войти',
    'order_unavailable': 'Доступ закрыт',
    'rate_limited': 'Слишком много попыток',
}


def error(status: int, code: str, request: Request | None = None) -> Response:
    payload: dict[str, Any] = {
        'code': code,
        'message': ERROR_MESSAGES.get(
            code, ERROR_LABELS.get(code, 'Запрос отклонён. Обновите страницу и повторите действие.')
        ),
        'retryable': status in (409, 429, 503),
    }
    if request and code in ('authentication_required', 'session_expired'):
        payload['message'] = (
            'Введите пароль панели, чтобы продолжить.'
            if request.url.path.startswith('/operator')
            else 'Введите код заказа, который передал исполнитель.'
        )
    if request and 'text/html' in request.headers.get('accept', ''):
        path = request.url.path
        login_back = status == 401 or path.endswith('/login')
        back = '/operator/login' if login_back else '/operator'
        if not path.startswith('/operator'):
            match = re.match(r'^/orders/([0-9a-f-]{36})(?:/|$)', path)
            back = '/orders/' + match[1] + ('/login' if login_back else '') if match else '/'
        entry_heading = 'Войдите в панель' if path.startswith('/operator') else 'Откройте заказ'
        entry_label = 'Войти в панель' if path.startswith('/operator') else 'Ввести код заказа'
        templates = request.app.state.templates
        return templates.TemplateResponse(
            request=request,
            name='error.html',
            context={
                'message': payload['message'],
                'back': back,
                'status': status,
                'back_label': 'На главную'
                if back == '/'
                else (
                    entry_label
                    if login_back
                    else ('Вернуться в панель' if path.startswith('/operator') else 'Вернуться к заказу')
                ),
                'heading': {
                    **ERROR_HEADINGS,
                    'session_expired': entry_heading,
                    'authentication_required': entry_heading,
                }.get(code, 'Не удалось завершить действие'),
                'environment_label': request.app.state.environment_label,
            },
            status_code=status,
        )
    return JSONResponse(payload, status_code=status)
