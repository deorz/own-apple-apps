"""Durable order lifecycle; no network calls while a SQLite write lock is held."""

import re
import threading
import uuid
from collections.abc import Callable, Mapping
from typing import Any, Final
from urllib.parse import urlsplit

from ownapps.domain.errors import LifecycleError, WorkerError, WorkerRejected
from ownapps.domain.states import ACTIVE, ERROR_MAP, ERRORS, STATE_MAP
from ownapps.infra.storage import Row
from ownapps.infra.worker_client import WorkerClient

#: Worker endpoints are versioned per action: v1/<action>.
WORKER_API_VERSION = 'v1'

JOB_STATES: Final[dict[str, str]] = {'login': 'starting', 'download': 'downloading', 'prepare': 'preparing'}
TERMINAL_JOB_STATES = (
    *ACTIVE,
    'authenticated',
    'verified',
    'prepared',
    'failed',
    'cancelled',
    'timed_out',
    'interrupted',
    'reauth_required',
)
RESULT_STATES = ('installed', 'first_launch_ok', 'failed')
RESULT_ERROR_CODES = ('installation_failed', 'launch_failed', 'unavailable', 'other')
AUTH_TTL_SECONDS = 604800
JOB_DEADLINE_SECONDS = {'download': 3600}
DEFAULT_JOB_DEADLINE_SECONDS = 600
CODE_JOB_TTL_SECONDS = 300


def endpoint(action: str) -> str:
    return f'{WORKER_API_VERSION}/{action}'


def identifier(value: Any) -> str:
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise LifecycleError('invalid_request', 400) from None


def app_store_id(value: str) -> int:
    value = value.strip()
    if not re.fullmatch(r'[0-9]+', value):
        try:
            url = urlsplit(value)
            valid = (
                url.scheme == 'https'
                and url.hostname == 'apps.apple.com'
                and not url.username
                and not url.password
                and url.port in (None, 443)
            )
        except ValueError:
            valid = False
        if not valid:
            raise LifecycleError('invalid_app_store_id', 400)
        match = re.search(r'/id([0-9]+)(?:/|$)', url.path)
        value = match[1] if match else ''
    if not value or len(value) > 19 or not 0 < int(value) < 2**63:
        raise LifecycleError('invalid_app_store_id', 400)
    return int(value)


class Lifecycle:
    def __init__(self, store: Any, worker: WorkerClient, clock: Callable[[], float]) -> None:
        self.store = store
        self.worker = worker
        self.clock = clock
        self.tick_lock = threading.Lock()

    def available(self, order: Row | None) -> bool:
        return bool(
            order
            and order['state'] in ('preparing', 'published')
            and self.clock() < (order['expires_at'] or order['draft_expires_at'])
        )

    def require(self, db: Any, order_id: str, preparing: bool = False) -> Row:
        order = db.execute('SELECT * FROM orders WHERE id=?', (order_id,)).fetchone()
        if not self.available(order):
            raise LifecycleError('order_unavailable', 410)
        if preparing and order['state'] != 'preparing':
            raise LifecycleError('catalog_frozen')
        return order

    def application(self, order_id: str, app_id: str) -> Row | None:
        return next((a for a in self.store.applications(order_id) if a['id'] == app_id), None)

    def select(self, order_id: str, value: str) -> None:
        store_id = app_store_id(value)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.require(db, order_id, True)
            if db.execute(
                "SELECT 1 FROM jobs WHERE order_id=? AND kind='prepare' AND state IN ('preparing','unknown')",
                (order_id,),
            ).fetchone():
                raise LifecycleError('busy')
            db.execute(
                'INSERT OR IGNORE INTO applications (id,order_id,app_store_id) VALUES (?,?,?)',
                (str(uuid.uuid4()), order_id, store_id),
            )
            self._clear_legacy_application_error(db, order_id)

    @staticmethod
    def _clear_legacy_application_error(db: Any, order_id: str) -> None:
        # Older versions duplicated these application-only errors on the order.
        # Authentication, cleanup and transport failures have separate meanings.
        db.execute(
            'UPDATE orders SET error_code=NULL WHERE id=? '
            "AND error_code IN ('not_owned','download_failed','verification_failed')",
            (order_id,),
        )

    def remove(self, order_id: str, app_id: str) -> None:
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.require(db, order_id, True)
            if db.execute(
                'SELECT 1 FROM jobs WHERE order_id=? AND state IN (?,?,?,?,?,?)', (order_id, *ACTIVE)
            ).fetchone():
                raise LifecycleError('busy')
            db.execute('DELETE FROM applications WHERE id=? AND order_id=?', (app_id, order_id))
            self._clear_legacy_application_error(db, order_id)

    def reserve(
        self,
        order_id: str,
        kind: str,
        operation_id: str | None = None,
        app_id: str | None = None,
    ) -> tuple[dict[str, Any] | None, bool]:
        operation_id = identifier(operation_id) if operation_id else str(uuid.uuid4())
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            order = self.require(db, order_id, True)
            previous = db.execute('SELECT * FROM jobs WHERE id=?', (operation_id,)).fetchone()
            if previous:
                if previous['order_id'] != order_id or previous['kind'] != kind or previous['application_id'] != app_id:
                    raise LifecycleError('stale_operation')
                return dict(previous), False
            active = db.execute(
                'SELECT * FROM jobs WHERE order_id=? AND state IN (?,?,?,?,?,?)', (order_id, *ACTIVE)
            ).fetchone()
            if active:
                if active['kind'] == kind and active['application_id'] == app_id:
                    return dict(active), False
                raise LifecycleError('busy')
            if (
                kind == 'login'
                and order['auth_state'] == 'authenticated'
                and (order['auth_expires_at'] or 0) > self.clock()
            ):
                raise LifecycleError('already_authenticated')
            if kind == 'download':
                if order['auth_state'] != 'authenticated' or (order['auth_expires_at'] or 0) <= self.clock():
                    raise LifecycleError('reauth_required')
                app = db.execute('SELECT * FROM applications WHERE id=? AND order_id=?', (app_id, order_id)).fetchone()
                if not app:
                    raise LifecycleError('application_missing', 404)
                if app['state'] == 'verified':
                    return None, False
            if kind == 'prepare':
                apps = db.execute('SELECT * FROM applications WHERE order_id=?', (order_id,)).fetchall()
                if not apps or any(a['state'] != 'verified' for a in apps):
                    raise LifecycleError('applications_not_verified')
            generation = order['revision'] + 1
            state = JOB_STATES[kind]
            deadline = self.clock() + (JOB_DEADLINE_SECONDS.get(kind, DEFAULT_JOB_DEADLINE_SECONDS))
            db.execute('UPDATE orders SET revision=? WHERE id=?', (generation, order_id))
            db.execute(
                'INSERT INTO jobs (id,order_id,kind,application_id,generation,state,created_at,deadline) '
                'VALUES (?,?,?,?,?,?,?,?)',
                (operation_id, order_id, kind, app_id, generation, state, self.clock(), deadline),
            )
            if kind == 'login':
                db.execute(
                    "UPDATE orders SET auth_state='starting',auth_operation_id=?,auth_generation=?,"
                    'auth_expires_at=NULL,error_code=NULL WHERE id=?',
                    (operation_id, generation, order_id),
                )
            if kind == 'download':
                db.execute("UPDATE applications SET state='downloading',error_code=NULL WHERE id=?", (app_id,))
                self._clear_legacy_application_error(db, order_id)
            return dict(db.execute('SELECT * FROM jobs WHERE id=?', (operation_id,)).fetchone()), True

    def payload(self, job: Mapping[str, Any]) -> dict[str, Any]:
        return {key: job[key] for key in ('order_id', 'generation', 'deadline', 'kind')} | {'operation_id': job['id']}

    def deliver(self, action: str, job: Mapping[str, Any], extra: dict[str, Any] | None = None) -> dict[str, Any]:
        if action in ('login', 'download', 'prepare') and self.clock() >= job['deadline']:
            self.apply(job, {'state': 'timed_out', 'error_code': 'timed_out'}, source='rejected')
            raise LifecycleError('stale_operation')
        try:
            response = self.worker.call(endpoint(action), self.payload(job) | (extra or {}))
        except WorkerRejected as exc:
            code = ERROR_MAP.get(exc.code, exc.code)
            # A rejected side request is not the outcome of the login itself.
            # In particular, an already-submitted code can still authenticate.
            if action in ('code', 'cancel') and self.clock() < job['deadline']:
                raise LifecycleError('stale_operation' if code == 'code_not_expected' else code) from None
            self.apply(job, {'state': 'failed', 'error_code': code}, source='rejected')
            if code == 'reauth_required':
                with self.store.connect() as db:
                    db.execute(
                        "UPDATE orders SET auth_state='reauth_required' WHERE id=? AND revision=?",
                        (job['order_id'], job['generation']),
                    )
            raise LifecycleError(code) from None
        except WorkerError:
            with self.store.connect() as db:
                changed = db.execute(
                    "UPDATE jobs SET state='unknown',error_code='worker_unavailable' "
                    'WHERE id=? AND state IN (?,?,?,?,?,?)',
                    (job['id'], *ACTIVE),
                ).rowcount
                if changed:
                    db.execute(
                        "UPDATE orders SET error_code='worker_unavailable' WHERE id=? AND revision=?",
                        (job['order_id'], job['generation']),
                    )
            raise LifecycleError('worker_unavailable', 503) from None
        self.apply(job, response, source=action)
        return response

    def login(
        self, order_id: str, account: str, password: str, operation_id: str | None = None
    ) -> dict[str, Any] | None:
        account = account.strip()
        if (
            not account
            or len(account) > 320
            or not password
            or len(password.encode()) > 1024
            or any(c in account for c in '\r\n\x00')
            or '\x00' in password
        ):
            raise LifecycleError('invalid_credentials_form', 400)
        job, fresh = self.reserve(order_id, 'login', operation_id)
        if fresh:
            assert job is not None
            if not self.store.reserve_attempt('apple:' + order_id):
                self.apply(job, {'state': 'failed', 'error_code': 'busy'}, source='rejected')
                raise LifecycleError('rate_limited', 429)
            self.deliver('login', job, {'account': account, 'password': password})
        return job

    def auth_action(self, order_id: str, attempt_id: str, action: str, code: str | None = None) -> None:
        if action == 'code':
            if not code or not re.fullmatch(r'[0-9]{6}', code):
                raise LifecycleError('invalid_code_form', 400)
            if not self.store.reserve_attempt('apple-code:' + order_id):
                raise LifecycleError('rate_limited', 429)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            order = self.require(db, order_id, True)
            job = db.execute(
                "SELECT * FROM jobs WHERE id=? AND order_id=? AND kind='login'", (attempt_id, order_id)
            ).fetchone()
            if not job or order['auth_operation_id'] != attempt_id or job['state'] not in ACTIVE:
                raise LifecycleError('stale_operation')
            if action == 'code':
                if not code or not re.fullmatch(r'[0-9]{6}', code):
                    raise LifecycleError('invalid_code_form', 400)
                if (
                    job['state'] != 'waiting_2fa'
                    or job['auth_phase'] >= 2
                    or job['cancel_requested']
                    or self.clock() >= job['deadline']
                ):
                    raise LifecycleError('stale_operation')
                db.execute("UPDATE jobs SET state='verifying',auth_phase=2 WHERE id=?", (attempt_id,))
                db.execute("UPDATE orders SET auth_state='verifying' WHERE id=?", (order_id,))
            else:
                db.execute('UPDATE jobs SET cancel_requested=1 WHERE id=?', (attempt_id,))
                db.execute("UPDATE orders SET auth_state='cancelling' WHERE id=?", (order_id,))
            job = dict(job)
        self.deliver(action, job, {'code': code} if action == 'code' else {})

    def download(self, order_id: str, app_id: str) -> None:
        job, fresh = self.reserve(order_id, 'download', app_id=app_id)
        if fresh:
            assert job is not None
            app = self.application(order_id, app_id)
            assert app is not None
            self.deliver('download', job, {'application_id': app_id, 'app_store_id': app['app_store_id']})

    def publish(self, order_id: str) -> None:
        order = self.store.order(order_id)
        if self.available(order) and order['state'] == 'published':
            return
        job, fresh = self.reserve(order_id, 'prepare')
        if fresh:
            assert job is not None
            self.deliver('prepare', job, {'applications': [dict(a) for a in self.store.applications(order_id)]})

    def metadata(self, value: Any, app: Mapping[str, Any], prepared: bool = False) -> dict[str, Any]:
        if (
            not isinstance(value, dict)
            or value.get('id', app['id']) != app['id']
            or value.get('app_store_id') != app['app_store_id']
        ):
            raise ValueError
        result: dict[str, Any] = {}
        for key in ('title', 'bundle_id', 'version', 'build', 'minimum_ios'):
            item = value.get(key)
            if not isinstance(item, str) or not item or len(item) > 512 or any(ord(c) < 32 for c in item):
                raise ValueError
            result[key] = item
        if (
            not re.fullmatch(r'[0-9a-f]{64}', str(value.get('sha256', '')))
            or type(value.get('size')) is not int
            or not 0 < value['size'] <= 4 * 1024**3
        ):
            raise ValueError
        result.update(size=value['size'], sha256=value['sha256'])
        if prepared:
            key = app['order_id'] + '/' + app['id'] + '.ipa'
            if value.get('storage_key') != key or result['sha256'] != app['sha256'] or result['size'] != app['size']:
                raise ValueError
            for name in ('bundle_id', 'version', 'build', 'minimum_ios'):
                if result[name] != app[name]:
                    raise ValueError
            result['storage_key'] = key
        return result

    def apply(self, job: Mapping[str, Any], response: Mapping[str, Any], *, source: str = 'status') -> None:
        state = STATE_MAP.get(response.get('state') or '', response.get('state'))
        if (
            response.get('operation_id', job['id']) != job['id']
            or response.get('generation', job['generation']) != job['generation']
        ):
            return
        if state not in TERMINAL_JOB_STATES:
            state = 'unknown'
        code = ERROR_MAP.get(response.get('error_code') or '', response.get('error_code'))
        if job['kind'] == 'login' and response.get('error_code') == 'apple_operation_failed':
            code = 'authentication_failed'
        code = code if code in ERRORS else ('interrupted' if state in ('failed', 'unknown', 'interrupted') else None)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            order = db.execute('SELECT * FROM orders WHERE id=?', (job['order_id'],)).fetchone()
            current = db.execute('SELECT * FROM jobs WHERE id=?', (job['id'],)).fetchone()
            if (
                not self.available(order)
                or not current
                or current['state'] not in ACTIVE
                or order['revision'] != job['generation']
            ):
                return
            absent = response.get('state') == 'idle' or response.get('error_code') == 'stale_operation'
            if source == 'status' and absent and not job['worker_accepted'] and self.clock() < current['deadline']:
                # Another web process can observe the reservation before the
                # initial request reaches the worker. Its negative snapshot says
                # nothing about delivery. Keep reconciliation alive until an
                # acknowledgement or the worker-enforced operation deadline.
                return
            if (
                source != 'rejected'
                and not absent
                and response.get('operation_id') == job['id']
                and response.get('generation') == job['generation']
            ):
                db.execute('UPDATE jobs SET worker_accepted=1 WHERE id=?', (job['id'],))
            if job['kind'] == 'login':
                if current['cancel_requested']:
                    if state in ('failed', 'cancelled', 'timed_out', 'interrupted'):
                        state, code = 'cancelled', 'cancelled'
                    else:
                        # A success observed before cancellation was accepted is
                        # never proof that a requested cancellation has finished.
                        db.execute("UPDATE jobs SET state='unknown' WHERE id=?", (job['id'],))
                        db.execute("UPDATE orders SET auth_state='cancelling' WHERE id=?", (order['id'],))
                        return
                phase = current['auth_phase']
                if state in ('starting', 'waiting_2fa', 'verifying'):
                    phase = max(phase, {'starting': 0, 'waiting_2fa': 1, 'verifying': 2}[state])
                    state = ('starting', 'waiting_2fa', 'verifying')[phase]
                    db.execute('UPDATE jobs SET auth_phase=? WHERE id=?', (phase, job['id']))
                if state == 'authenticated':
                    expiry = min(
                        self.clock() + AUTH_TTL_SECONDS,
                        float(response.get('auth_expires_at') or self.clock() + AUTH_TTL_SECONDS),
                    )
                    db.execute(
                        'UPDATE orders SET auth_state=?,auth_expires_at=?,error_code=NULL WHERE id=?',
                        (state, expiry, order['id']),
                    )
                    db.execute(
                        'DELETE FROM login_limits WHERE scope IN (?,?)',
                        ('apple:' + order['id'], 'apple-code:' + order['id']),
                    )
                else:
                    db.execute('UPDATE orders SET auth_state=?,error_code=? WHERE id=?', (state, code, order['id']))
                if state == 'waiting_2fa' and current['state'] != 'waiting_2fa':
                    db.execute(
                        'UPDATE jobs SET deadline=MIN(deadline,?) WHERE id=?',
                        (self.clock() + CODE_JOB_TTL_SECONDS, job['id']),
                    )
            elif job['kind'] == 'download':
                if state == 'verified':
                    app = db.execute('SELECT * FROM applications WHERE id=?', (job['application_id'],)).fetchone()
                    try:
                        items = response.get('applications', [])
                        data = self.metadata(next(a for a in items if a.get('id') == app['id']), app)
                        db.execute(
                            'UPDATE applications SET '
                            + ','.join(key + '=?' for key in data)
                            + ",state='verified',verified_at=?,error_code=NULL WHERE id=?",
                            (*data.values(), self.clock(), app['id']),
                        )
                    except (ValueError, TypeError, StopIteration, AttributeError):
                        state, code = 'failed', 'verification_failed'
                if state not in ACTIVE and state != 'verified':
                    db.execute(
                        "UPDATE applications SET state='failed',error_code=? WHERE id=?", (code, job['application_id'])
                    )
            elif job['kind'] == 'prepare' and state == 'prepared':
                apps = db.execute('SELECT * FROM applications WHERE order_id=?', (order['id'],)).fetchall()
                try:
                    items = response.get('applications', [])
                    if len(items) != len(apps) or len({a.get('id') for a in items}) != len(apps):
                        raise ValueError
                    prepared = [
                        (app, self.metadata(next(a for a in items if a.get('id') == app['id']), app, True))
                        for app in apps
                    ]
                    for app, data in prepared:
                        db.execute(
                            "UPDATE applications SET state='published',storage_key=? WHERE id=?",
                            (data['storage_key'], app['id']),
                        )
                    db.execute(
                        "UPDATE orders SET state='published',published_at=?,expires_at=?,error_code=NULL WHERE id=?",
                        (self.clock(), self.clock() + AUTH_TTL_SECONDS, order['id']),
                    )
                except (ValueError, TypeError, StopIteration, AttributeError):
                    state, code = 'failed', 'publication_failed'
            elif job['kind'] == 'auth_cleanup' and state == 'reauth_required':
                state = 'cleaned'
                db.execute("UPDATE orders SET auth_state='expired',auth_expires_at=NULL WHERE id=?", (order['id'],))
            db.execute('UPDATE jobs SET state=?,error_code=? WHERE id=?', (state, code, job['id']))
            if code and job['kind'] != 'download':
                db.execute('UPDATE orders SET error_code=? WHERE id=?', (code, order['id']))

    def close(self, order_id: str, expired: bool = False) -> None:
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            order = db.execute('SELECT * FROM orders WHERE id=?', (order_id,)).fetchone()
            if not order:
                raise LifecycleError('order_unavailable', 404)
            if order['state'] in ('closed', 'expired'):
                return
            db.execute(
                'UPDATE orders SET state=?,access_generation=access_generation+1,revision=revision+1,'
                "cleanup_state='pending',cleanup_operation_id=?,closed_at=?,access_code_hash='',"
                'access_code_ciphertext=NULL WHERE id=?',
                ('expired' if expired else 'closed', str(uuid.uuid4()), self.clock(), order_id),
            )
            db.execute('DELETE FROM sessions WHERE order_id=?', (order_id,))
            db.execute(
                "UPDATE jobs SET state='cancelled',error_code='cancelled' WHERE order_id=? AND state IN (?,?,?,?,?,?)",
                (order_id, *ACTIVE),
            )

    def cleanup(self, order: Mapping[str, Any]) -> None:
        try:
            response = self.worker.call(
                endpoint('cleanup'),
                {
                    'order_id': order['id'],
                    'operation_id': order['cleanup_operation_id'],
                    'generation': order['revision'],
                },
            )
            success = (
                response.get('state') == 'cleaned'
                and response.get('order_id') == order['id']
                and response.get('operation_id') == order['cleanup_operation_id']
                and response.get('generation') == order['revision']
            )
        except (WorkerError, WorkerRejected):
            success = False
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            current = db.execute('SELECT * FROM orders WHERE id=?', (order['id'],)).fetchone()
            if not current or current['state'] not in ('closed', 'expired') or current['revision'] != order['revision']:
                return
            if success:
                for table in ('applications', 'jobs', 'device_results', 'sessions'):
                    db.execute(f'DELETE FROM {table} WHERE order_id=?', (order['id'],))
                db.execute(
                    'DELETE FROM login_limits WHERE scope IN (?,?,?)',
                    ('order:' + order['id'], 'apple:' + order['id'], 'apple-code:' + order['id']),
                )
                db.execute(
                    "UPDATE orders SET slot=NULL,cleanup_state='done',access_code_hash='',access_code_ciphertext=NULL,"
                    "auth_state='removed',auth_expires_at=NULL,auth_operation_id=NULL,auth_generation=NULL,"
                    'error_code=NULL WHERE id=?',
                    (order['id'],),
                )
            else:
                db.execute(
                    "UPDATE orders SET cleanup_state='error',error_code='cleanup_failed' WHERE id=?", (order['id'],)
                )

    def refresh(self, order_id: str) -> None:
        order = self.store.order(order_id)
        if not order:
            return
        if not self.available(order):
            if order['state'] in ('preparing', 'published'):
                self.close(order_id, True)
            return
        jobs = [j for j in self.store.jobs(order_id) if j['state'] in ACTIVE]
        for job in jobs:
            try:
                if job['cancel_requested'] or self.clock() >= job['deadline']:
                    self.deliver('cancel', job)
                else:
                    self.deliver('status', job)
            except LifecycleError:
                pass
        order = self.store.order(order_id)
        # The worker may restart independently. A completed login row is not proof
        # of a currently usable authorization, and latest worker operation may be
        # download/prepare rather than the original login operation.
        if order['auth_expires_at'] and not any(j['kind'] == 'login' for j in jobs):
            try:
                response = self.worker.call(endpoint('status'), {'order_id': order_id})
                state = response.get('state')
                expiry = response.get('auth_expires_at')
                valid = isinstance(expiry, (int, float)) and self.clock() < expiry
                auth_state = (
                    'verifying'
                    if state == 'checking_auth'
                    else 'unknown'
                    if state == 'unknown'
                    else 'authenticated'
                    if valid
                    else 'reauth_required'
                )
                with self.store.connect() as db:
                    db.execute(
                        'UPDATE orders SET auth_state=? WHERE id=? AND revision=? AND state IN (?,?)',
                        (auth_state, order_id, order['revision'], 'preparing', 'published'),
                    )
            except (WorkerError, WorkerRejected):
                with self.store.connect() as db:
                    db.execute(
                        "UPDATE orders SET auth_state='unknown',error_code='worker_unavailable' "
                        'WHERE id=? AND revision=?',
                        (order_id, order['revision']),
                    )

    def tick(self) -> None:
        if not self.tick_lock.acquire(blocking=False):
            return
        try:
            order = self.store.current()
            if order:
                self.refresh(order['id'])
                order = self.store.order(order['id'])
                if order['state'] in ('closed', 'expired'):
                    self.cleanup(order)
                elif order['auth_expires_at'] and order['auth_expires_at'] <= self.clock():
                    # Reserve a distinct generation before contacting the worker;
                    # failed cleanup keeps the single-operation lock occupied.
                    with self.store.connect() as db:
                        db.execute('BEGIN IMMEDIATE')
                        current = db.execute('SELECT * FROM orders WHERE id=?', (order['id'],)).fetchone()
                        pending = db.execute(
                            'SELECT * FROM jobs WHERE order_id=? AND state IN (?,?,?,?,?,?)', (order['id'], *ACTIVE)
                        ).fetchone()
                        if pending or current['revision'] != order['revision']:
                            return
                        generation, operation = current['revision'] + 1, str(uuid.uuid4())
                        db.execute(
                            "UPDATE orders SET revision=?,auth_state='expired' WHERE id=?", (generation, order['id'])
                        )
                        db.execute(
                            'INSERT INTO jobs (id,order_id,kind,generation,state,created_at,deadline) '
                            "VALUES (?,?,'auth_cleanup',?,'preparing',?,?)",
                            (
                                operation,
                                order['id'],
                                generation,
                                self.clock(),
                                self.clock() + DEFAULT_JOB_DEADLINE_SECONDS,
                            ),
                        )
                    try:
                        response = self.worker.call(
                            endpoint('auth_cleanup'),
                            {'order_id': order['id'], 'operation_id': operation, 'generation': generation},
                        )
                        if response.get('state') in ('auth_required', 'cleaned'):
                            with self.store.connect() as db:
                                db.execute(
                                    "UPDATE orders SET auth_state='expired',auth_expires_at=NULL "
                                    'WHERE id=? AND revision=?',
                                    (order['id'], generation),
                                )
                                db.execute("UPDATE jobs SET state='cleaned' WHERE id=?", (operation,))
                    except (WorkerError, WorkerRejected):
                        pass
            with self.store.connect() as db:
                db.execute(
                    "DELETE FROM orders WHERE slot IS NULL AND cleanup_state='done' AND closed_at <= ?",
                    (self.clock() - 30 * 86400,),
                )
                db.execute('DELETE FROM sessions WHERE expires_at <= ?', (self.clock(),))
                db.execute('DELETE FROM login_limits WHERE reset_at <= ?', (self.clock(),))
        finally:
            self.tick_lock.release()

    def result(self, order_id: str, app_id: str, result: str, model: str, ios: str, error_code: str) -> None:
        if (
            result not in RESULT_STATES
            or not model
            or not ios
            or len(model) > 80
            or len(ios) > 30
            or any(ord(c) < 32 for c in model + ios)
        ):
            raise LifecycleError('invalid_device_result', 400)
        # No free-form account/error text is persisted.
        code = error_code if result == 'failed' and error_code in RESULT_ERROR_CODES else None
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            order = self.require(db, order_id)
            if (
                order['state'] != 'published'
                or not db.execute(
                    "SELECT 1 FROM applications WHERE order_id=? AND id=? AND state='published'", (order_id, app_id)
                ).fetchone()
            ):
                raise LifecycleError('application_missing', 404)
            db.execute(
                'INSERT OR REPLACE INTO device_results VALUES (?,?,?,?,?,?,?)',
                (app_id, order_id, result, model, ios, code, self.clock()),
            )
