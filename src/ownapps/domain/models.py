"""Typed shapes of persisted rows."""

from typing import NotRequired, TypedDict


class Order(TypedDict):
    id: str
    state: str
    created_at: float
    draft_expires_at: float
    published_at: NotRequired[float | None]
    expires_at: NotRequired[float | None]
    access_code_hash: str
    access_generation: int
    cleanup_state: str
    revision: int
    slot: int | None
    auth_state: NotRequired[str | None]
    auth_expires_at: NotRequired[float | None]
    auth_operation_id: NotRequired[str | None]
    auth_generation: NotRequired[int | None]
    cleanup_operation_id: NotRequired[str | None]
    closed_at: NotRequired[float | None]
    error_code: NotRequired[str | None]
    access_code_ciphertext: NotRequired[bytes | None]


class Application(TypedDict):
    id: str
    order_id: str
    app_store_id: int
    state: str
    title: NotRequired[str | None]
    bundle_id: NotRequired[str | None]
    version: NotRequired[str | None]
    build: NotRequired[str | None]
    minimum_ios: NotRequired[str | None]
    size: NotRequired[int | None]
    sha256: NotRequired[str | None]
    storage_key: NotRequired[str | None]
    verified_at: NotRequired[float | None]
    error_code: NotRequired[str | None]


class Job(TypedDict):
    id: str
    order_id: str
    kind: str
    application_id: NotRequired[str | None]
    generation: int
    state: str
    created_at: float
    deadline: float
    error_code: NotRequired[str | None]
    worker_accepted: int
    auth_phase: int
    cancel_requested: int


class DeviceResult(TypedDict):
    application_id: str
    order_id: str
    result: str
    model: str
    ios: str
    error_code: NotRequired[str | None]
    recorded_at: float


class Session(TypedDict):
    id_hash: str
    role: str
    order_id: NotRequired[str | None]
    access_generation: NotRequired[int | None]
    expires_at: float
