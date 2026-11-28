"""Domain invariants: label coverage for every state and error code."""

from ownapps.domain.errors import WORKER_REJECTION_CODES
from ownapps.domain.states import ACTIVE, ERROR_LABELS, ERROR_MAP, ERRORS, STATE_LABELS, STATE_MAP

ORDER_AND_APP_STATES = (
    'preparing',
    'published',
    'closed',
    'expired',
    'pending',
    'done',
    'error',
    'selected',
    'installed',
    'first_launch_ok',
    'cancelling',
    'removed',
)
AUTH_STATES = ('none', 'authenticated', 'failed')
TERMINAL_ERROR_CODES = ('installation_failed', 'launch_failed', 'other')


def test_active_states_have_labels() -> None:
    for state in ACTIVE:
        assert state in STATE_LABELS, state


def test_known_states_have_labels() -> None:
    for state in ORDER_AND_APP_STATES + AUTH_STATES:
        assert state in STATE_LABELS, state


def test_bridge_state_map_targets_are_domain_states() -> None:
    for target in STATE_MAP.values():
        assert target in STATE_LABELS, target


def test_domain_errors_have_labels() -> None:
    for code in ERRORS:
        assert code in ERROR_LABELS, code


def test_bridge_error_map_targets_are_domain_errors() -> None:
    for target in ERROR_MAP.values():
        assert target in ERROR_LABELS, target
        assert target in ERRORS, target


def test_extra_ui_error_codes_have_labels() -> None:
    for code in TERMINAL_ERROR_CODES:
        assert code in ERROR_LABELS, code


def test_shared_rejection_and_runtime_codes_have_labels() -> None:
    # Some rejection codes double as runtime error codes (e.g. publication_failed).
    for code in WORKER_REJECTION_CODES & ERRORS:
        assert code in ERROR_LABELS, code


def test_error_types_carry_codes() -> None:
    from ownapps.domain.errors import AccessCodeError, LifecycleError, WorkerRejected

    lifecycle = LifecycleError('busy', 409)
    assert (lifecycle.code, lifecycle.status) == ('busy', 409)
    assert LifecycleError('order_unavailable', 410).status == 410
    assert LifecycleError('busy').status == 409
    assert AccessCodeError('order_unavailable').code == 'order_unavailable'
    assert WorkerRejected('worker_busy').code == 'worker_busy'
