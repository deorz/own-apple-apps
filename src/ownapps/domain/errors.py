"""Domain error types."""

from typing import Final


class DomainError(Exception):
    """Base class for all domain errors."""


class LifecycleError(DomainError):
    """Lifecycle rule violation; `status` is the HTTP status to return."""

    def __init__(self, code: str, status: int = 409) -> None:
        self.code = code
        self.status = status
        super().__init__(code)


class AccessCodeError(DomainError):
    """Access code recovery/rotation refused; `code` names the reason."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class WorkerError(DomainError):
    """Worker transport failure (network, timeout, malformed response)."""


class WorkerRejected(DomainError):
    """Worker refused a request; `code` is a normalized domain error code."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


WORKER_REJECTION_CODES: Final[frozenset[str]] = frozenset(
    {
        'auth_required',
        'worker_busy',
        'stale_generation',
        'stale_operation',
        'closed_order',
        'insufficient_disk',
        'unverified_application',
        'publication_failed',
        'invalid_request',
        'body_too_large',
        'code_not_expected',
    }
)
