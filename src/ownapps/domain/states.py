"""Order/application states, error codes and UI labels."""

from typing import Final

ACTIVE: Final[tuple[str, ...]] = (
    'starting',
    'waiting_2fa',
    'verifying',
    'downloading',
    'preparing',
    'unknown',
)

ERRORS: Final[frozenset[str]] = frozenset(
    {
        'worker_unavailable',
        'interrupted',
        'invalid_credentials',
        'invalid_code',
        'timed_out',
        'cancelled',
        'reauth_required',
        'download_failed',
        'verification_failed',
        'not_owned',
        'insufficient_space',
        'cleanup_failed',
        'publication_failed',
        'auth_expired',
        'busy',
        'authentication_failed',
        'apple_bag_failed',
        'apple_assets_failed',
        'apple_runtime_failed',
        'apple_provisioning_failed',
        'apple_auth_response_failed',
        'worker_network_failed',
        'worker_storage_failed',
    }
)

STATE_MAP: Final[dict[str, str]] = {
    'authenticating': 'starting',
    'awaiting_2fa': 'waiting_2fa',
    'auth_required': 'reauth_required',
    'idle': 'interrupted',
    'checking_auth': 'verifying',
}

ERROR_MAP: Final[dict[str, str]] = {
    'auth_required': 'reauth_required',
    'license_required': 'not_owned',
    'apple_operation_failed': 'download_failed',
    'download_stalled': 'timed_out',
    'file_too_large': 'verification_failed',
    'invalid_ipa': 'verification_failed',
    'worker_failure': 'interrupted',
    'worker_busy': 'busy',
    'insufficient_disk': 'insufficient_space',
}

STATE_LABELS: Final[dict[str, str]] = {
    'preparing': 'Подготовка',
    'published': 'Опубликован',
    'closed': 'Закрыт',
    'expired': 'Срок завершён',
    'pending': 'Ожидает очистки',
    'done': 'Данные удалены',
    'error': 'Нужен повтор очистки',
    'none': 'Вход ещё не выполнен',
    'starting': 'Вход выполняется',
    'waiting_2fa': 'Ожидается код подтверждения',
    'verifying': 'Проверяем вход',
    'authenticated': 'Вход подтверждён',
    'reauth_required': 'Нужен новый вход',
    'failed': 'Не удалось завершить',
    'timed_out': 'Время ожидания истекло',
    'cancelled': 'Отменено',
    'interrupted': 'Прервано',
    'unknown': 'Уточняем состояние',
    'cancelling': 'Отменяем вход',
    'removed': 'Данные входа удалены',
    'selected': 'Выбрано',
    'downloading': 'Скачиваем и проверяем',
    'verified': 'Файл проверен',
    'installed': 'Установлено',
    'first_launch_ok': 'Установлено и открыто',
}

ERROR_LABELS: Final[dict[str, str]] = {
    'worker_unavailable': 'Сервис недоступен; состояние будет проверено повторно',
    'interrupted': 'Операция прервалась. Запустите её заново',
    'authentication_failed': 'Не удалось завершить вход в Apple Account. Попробуйте позже или сообщите исполнителю',
    'apple_bag_failed': 'Не удалось получить настройки входа от Apple. Попробуйте позже или сообщите исполнителю',
    'apple_assets_failed': 'Сервис не смог подготовить компоненты входа. Сообщите исполнителю',
    'apple_runtime_failed': 'Сервис входа не смог запуститься. Сообщите исполнителю',
    'apple_provisioning_failed': 'Не удалось завершить подготовку входа через Apple. Сообщите исполнителю',
    'apple_auth_response_failed': (
        'Не удалось подтвердить вход по ответу Apple. '
        'Это не указывает однозначно на ошибку в пароле; сообщите исполнителю'
    ),
    'worker_network_failed': 'Не удалось связаться с сервисом входа. Попробуйте позже',
    'worker_storage_failed': 'Не удалось подготовить защищённое хранилище для входа. Сообщите исполнителю',
    'invalid_credentials': 'Apple не принял данные входа',
    'invalid_code': 'Apple не принял код',
    'timed_out': 'Время ожидания истекло',
    'cancelled': 'Операция отменена',
    'reauth_required': 'Необходимо снова войти в Apple Account',
    'download_failed': 'Не удалось получить приложение',
    'verification_failed': 'Файл не прошёл проверку',
    'not_owned': 'Для приложения нужна уже полученная лицензия этого аккаунта',
    'insufficient_space': 'На сервере недостаточно свободного места',
    'cleanup_failed': 'Данные ещё не удалены; очистка будет повторена',
    'publication_failed': 'Не удалось подготовить файлы к публикации',
    'auth_expired': 'Нужно снова войти в Apple Account',
    'busy': 'Предыдущая операция ещё выполняется',
    'installation_failed': 'Приложение не установилось',
    'launch_failed': 'Приложение не открылось',
    'unavailable': 'Приложение недоступно',
    'other': 'Другая проблема',
}
