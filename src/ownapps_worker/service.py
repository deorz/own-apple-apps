"""Durable single-order coordinator; metadata never contains login inputs."""

import fcntl
import hashlib
import json
import os
import queue
import re
import shutil
import stat
import threading
import time
import uuid
from pathlib import Path

from ownapps_worker.icons import MAX_OUTPUT, PNG, extract_icon
from ownapps_worker.ipa import MAX_IPA, InvalidIPA, verify_ipa
from ownapps_worker.runner import WorkerFailure

BUSY = {'authenticating', 'awaiting_2fa', 'checking_auth', 'downloading', 'preparing'}


class Conflict(ValueError):
    pass


def identifier(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError('invalid_identifier')
    return value


class Coordinator:
    def __init__(self, root, published, runner, *, clock=time.time):
        self.root, self.published = Path(root), Path(published)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.published.mkdir(parents=True, exist_ok=True, mode=0o755)
        self.lockfile = (self.root / 'coordinator.lock').open('a')
        fcntl.flock(self.lockfile, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.runner, self.clock = runner, clock
        self.lock = threading.RLock()
        self.thread = None
        self.running_action = None
        self.cancel = threading.Event()
        self.codes = queue.Queue(maxsize=1)
        self.icon_misses = set()
        self.stopped = threading.Event()
        path = self.root / 'state.json'
        self.data = json.loads(path.read_text()) if path.exists() else {'orders': {}, 'closed': {}}
        for order in self.data['orders'].values():
            if order['order_id'] in self.data['closed']:
                order.update(state='unknown', error_code='cleanup_pending')
            elif order.get('cancel_requested'):
                order.update(state='unknown', error_code='cancel_pending')
            elif order['state'] in BUSY:
                order.update(state='interrupted', error_code='interrupted')
                self._remove(self._order_root(order['order_id']) / 'auth')
                order['auth_expires_at'] = None
            elif order.get('auth_expires_at'):
                # Never trust a disk record as proof of a live Apple session.
                order['state'] = 'checking_auth'
        self._save()
        for order in list(self.data['orders'].values()):
            if order['state'] == 'checking_auth':
                self._launch('check', order, {}, self.clock() + 600)
        self.janitor = threading.Thread(target=self._maintain, daemon=True)
        self.janitor.start()

    def _order_root(self, order_id):
        return self.root / 'orders' / order_id

    def _save(self):
        temporary = self.root / 'state.tmp'
        with temporary.open('w') as stream:
            json.dump(self.data, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.root / 'state.json')

    @staticmethod
    def _remove(path):
        if path.is_symlink():
            path.unlink()
        elif path.exists():
            shutil.rmtree(path)

    def _public(self, order):
        response = {
            key: order.get(key)
            for key in (
                'order_id',
                'operation_id',
                'generation',
                'state',
                'error_code',
                'authenticated_at',
                'auth_expires_at',
                'applications',
            )
        }
        if order.get('action') == 'prepare':
            response['applications'] = [a for a in order['applications'] if a['id'] in order.get('prepared_ids', [])]
        return response

    def _maintain(self):
        while not self.stopped.wait(1):
            with self.lock:
                self._prune()
                for order in self.data['orders'].values():
                    expiry = order.get('auth_expires_at')
                    if expiry and self.clock() >= expiry:
                        auth_running = self.thread and self.thread.is_alive() and self.running_action != 'prepare'
                        if auth_running:
                            self.cancel.set()
                        else:
                            try:
                                self._remove(self._order_root(order['order_id']) / 'auth')
                                order['auth_expires_at'] = None
                                if order['state'] not in {'preparing', 'prepared', 'verified'}:
                                    order.update(state='auth_required', error_code='auth_expired')
                            except OSError:
                                order.update(state='unknown', error_code='cleanup_failed')
                            self._save()

    def _prune(self):
        expired = [
            oid
            for oid, value in self.data['closed'].items()
            if value['complete'] and self.clock() - value['closed_at'] >= 30 * 86400
        ]
        for oid in expired:
            del self.data['closed'][oid]
        if expired:
            self._save()

    def close(self):
        self.stopped.set()
        self.cancel.set()
        if self.thread:
            self.thread.join(timeout=5)
        self.janitor.join(timeout=2)
        fcntl.flock(self.lockfile, fcntl.LOCK_UN)
        self.lockfile.close()

    def call(self, action, payload):
        order_id = identifier(payload.get('order_id'))
        with self.lock:
            order = self.data['orders'].get(order_id)
            if action == 'icon':
                return self._icon(order_id, identifier(payload.get('application_id')), order)
            if action == 'status':
                if order_id in self.data['closed']:
                    done = self.data['closed'][order_id]['complete']
                    return {
                        'order_id': order_id,
                        'operation_id': payload.get('operation_id'),
                        'generation': payload.get('generation'),
                        'state': 'cleaned' if done else 'unknown',
                        'error_code': None if done else 'cleanup_pending',
                        'applications': [],
                    }
                if order is None:
                    return {'state': 'idle', 'error_code': None, 'applications': []}
                if payload.get('operation_id') and (
                    payload['operation_id'] != order['operation_id'] or payload.get('generation') != order['generation']
                ):
                    return {
                        'order_id': order_id,
                        'operation_id': payload['operation_id'],
                        'generation': payload.get('generation'),
                        'state': 'interrupted',
                        'error_code': 'stale_operation',
                        'applications': [],
                    }
                return self._public(order)
            operation_id = identifier(payload.get('operation_id'))
            generation = payload.get('generation')
            if not isinstance(generation, int) or isinstance(generation, bool) or generation < 1:
                raise ValueError('invalid_generation')
            if order_id in self.data['closed']:
                if action == 'cleanup':
                    if self.data['closed'][order_id]['complete']:
                        return {
                            'order_id': order_id,
                            'operation_id': operation_id,
                            'generation': generation,
                            'state': 'cleaned',
                            'error_code': None,
                            'applications': [],
                        }
                    return self._cleanup(order_id, operation_id, generation)
                raise Conflict('closed_order')
            if order and generation < order['generation']:
                raise Conflict('stale_generation')
            if action == 'cancel':
                if order and generation == order['generation'] and operation_id != order['operation_id']:
                    raise Conflict('stale_operation')
                if order is None or generation > order['generation']:
                    if (self.thread and self.thread.is_alive()) or any(oid != order_id for oid in self.data['orders']):
                        raise Conflict('worker_busy')
                    if any(not record['complete'] for record in self.data['closed'].values()):
                        raise Conflict('cleanup_pending')
                    kind = payload.get('kind')
                    if kind not in {'login', 'download', 'prepare', 'auth_cleanup'}:
                        raise ValueError('invalid_cancel_kind')
                    if order is None:
                        order = {
                            'order_id': order_id,
                            'applications': [],
                            'authenticated_at': None,
                            'auth_expires_at': None,
                        }
                        self.data['orders'][order_id] = order
                    # A cancel may arrive before its original submission. Persist
                    # the same operation identity so a late retry stays cancelled.
                    order.update(operation_id=operation_id, generation=generation, action=kind)
                return self._cancel_operation(order)
            if action == 'code':
                if not order or order['operation_id'] != operation_id or order['generation'] != generation:
                    raise Conflict('stale_operation')
                code = payload.get('code')
                if not isinstance(code, str) or not re.fullmatch(r'[0-9]{6}', code):
                    raise ValueError('invalid_code')
                if order['state'] != 'awaiting_2fa' or order.get('code_submitted') or order.get('cancel_requested'):
                    raise Conflict('code_not_expected')
                self.codes.put_nowait(code)
                order['code_submitted'] = True
                order['state'] = 'authenticating'
                self._save()
                return self._public(order)
            if order and order['operation_id'] == operation_id:
                if order['generation'] != generation or order.get('action') != action:
                    raise Conflict('operation_conflict')
                return self._public(order)
            if action == 'cleanup':
                if any(oid != order_id for oid in self.data['orders']):
                    raise Conflict('worker_busy')
                return self._cleanup(order_id, operation_id, generation)
            if self.thread and self.thread.is_alive():
                raise Conflict('worker_busy')
            if order and order.get('cancel_requested'):
                raise Conflict('worker_busy')
            if order and order['state'] == 'unknown':
                raise Conflict('cleanup_pending')
            if order and generation <= order['generation']:
                raise Conflict('stale_generation')
            if any(oid != order_id for oid in self.data['orders']):
                raise Conflict('worker_busy')
            if any(not record['complete'] for oid, record in self.data['closed'].items() if oid != order_id):
                raise Conflict('cleanup_pending')
            new_order = order is None
            if new_order:
                order = {'order_id': order_id, 'applications': [], 'auth_expires_at': None, 'authenticated_at': None}
            if action == 'login':
                account, password = payload.get('account'), payload.get('password')
                if (
                    not isinstance(account, str)
                    or not account.strip()
                    or len(account) > 320
                    or not isinstance(password, str)
                    or not password
                    or len(password) > 4096
                ):
                    raise ValueError('invalid_credentials_input')
                # Explicit reauthentication owns a clean isolated state directory.
                self._remove(self._order_root(order_id) / 'auth')
                order['auth_expires_at'] = None
                data = {'account': account.strip(), 'password': password}
                state, limit = 'authenticating', 600
            elif action == 'download':
                if not order.get('auth_expires_at') or self.clock() >= order['auth_expires_at']:
                    raise Conflict('auth_required')
                app_id = payload.get('app_store_id')
                app_key = identifier(payload.get('application_id'))
                if not isinstance(app_id, int) or isinstance(app_id, bool) or not 0 < app_id < 2**63:
                    raise ValueError('invalid_app_id')
                existing = next((a for a in order['applications'] if a['app_store_id'] == app_id), None)
                if existing:
                    if existing['id'] != app_key:
                        stage = self._order_root(order_id) / 'staging'
                        # Same worker-owned staging filesystem; no 4 GiB copy in an HTTP call.
                        os.link(stage / f'{existing["id"]}.ipa', stage / f'{app_key}.ipa', follow_symlinks=False)
                        existing = {**existing, 'id': app_key}
                        existing.pop('storage_key', None)
                        order['applications'].append(existing)
                    order.update(
                        operation_id=operation_id,
                        generation=generation,
                        action=action,
                        state='verified',
                        error_code=None,
                    )
                    self._save()
                    return self._public(order)
                if shutil.disk_usage(self.root).free < MAX_IPA * 2:
                    raise Conflict('insufficient_disk')
                data = {'app_store_id': app_id, 'application_id': app_key}
                state, limit = 'downloading', 3600
            elif action == 'prepare':
                return self._prepare(order, operation_id, generation, payload.get('applications'))
            elif action == 'auth_cleanup':
                self._remove(self._order_root(order_id) / 'auth')
                order.update(
                    operation_id=operation_id,
                    generation=generation,
                    action=action,
                    auth_expires_at=None,
                    state='auth_required',
                    error_code=None,
                )
                self._save()
                return self._public(order)
            else:
                raise ValueError('unknown_action')
            deadline = payload.get('deadline', self.clock() + limit)
            if not isinstance(deadline, (int, float)) or not self.clock() < deadline <= self.clock() + limit + 5:
                raise ValueError('invalid_deadline')
            order.update(
                operation_id=operation_id,
                generation=generation,
                action=action,
                state=state,
                error_code=None,
                code_submitted=False,
                cancel_requested=False,
            )
            self.data['orders'][order_id] = order
            self._save()
            self._launch(action, order, data, deadline)
            return self._public(order)

    def _cancel_operation(self, order):
        order_id, operation_id, generation = order['order_id'], order['operation_id'], order['generation']
        if order.get('state') == 'cancelled' and not order.get('cancel_requested'):
            return self._public(order)
        # Fence success and replacement operations before releasing the lock.
        order.update(state='cancelling', cancel_requested=True, error_code='cancelled')
        self.cancel.set()
        self._save()
        thread = self.thread
        self.lock.release()
        try:
            if thread:
                thread.join(timeout=5)
        finally:
            self.lock.acquire()
        if (
            order_id in self.data['closed']
            or order['operation_id'] != operation_id
            or order['generation'] != generation
        ):
            raise Conflict('stale_operation')
        if thread and thread.is_alive():
            order.update(state='unknown', error_code='cancel_pending')
            self._save()
            return self._public(order)
        try:
            if order['action'] == 'login':
                self._remove(self._order_root(order_id) / 'auth')
                order.update(authenticated_at=None, auth_expires_at=None)
        except OSError:
            order.update(state='unknown', error_code='cleanup_failed')
        else:
            order.update(state='cancelled', error_code='cancelled', cancel_requested=False)
        self._save()
        return self._public(order)

    def _launch(self, action, order, payload, deadline):
        self.running_action = action
        self.cancel = threading.Event()
        self.codes = queue.Queue(maxsize=1)
        self.thread = threading.Thread(
            target=self._execute, args=(action, order, payload, deadline, self.cancel, self.codes), daemon=True
        )
        self.thread.start()

    def _execute(self, action, order, payload, deadline, cancel, codes):
        order_id, operation_id = order['order_id'], order['operation_id']
        auth = self._order_root(order_id) / 'auth'
        stage = self._order_root(order_id) / 'staging'
        application_id = payload.pop('application_id', None)
        app_store_id = payload.get('app_store_id')
        output = stage / (f'{application_id}.ipa' if application_id else 'unused')
        machine = bytearray(hashlib.sha256(order_id.encode()).digest()[:6])
        machine[0] = (machine[0] | 2) & 254
        payload['machine'] = ':'.join(f'{b:02x}' for b in machine)

        def event(state):
            with self.lock:
                if order_id in self.data['closed'] or order['operation_id'] != operation_id or cancel.is_set():
                    raise WorkerFailure('cancelled')
                if state == 'awaiting_2fa':
                    order['state'] = state
                    self._save()

        try:
            stage.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.runner.run(action, auth, output, payload, event, cancel, codes, deadline, self.clock)

            def check():
                if cancel.is_set():
                    raise WorkerFailure('cancelled')
                if self.clock() >= deadline:
                    raise WorkerFailure('timed_out')

            metadata = verify_ipa(output, app_store_id, check=check) if action == 'download' else None
            with self.lock:
                if cancel.is_set() or order_id in self.data['closed'] or order['operation_id'] != operation_id:
                    raise WorkerFailure('cancelled')
                if action in {'login', 'check'}:
                    if action == 'login':
                        order.update(authenticated_at=int(self.clock()), auth_expires_at=int(self.clock()) + 7 * 86400)
                    order.update(state='authenticated', error_code=None)
                else:
                    order['applications'].append({'id': application_id, **metadata})
                    order.update(state='verified', error_code=None)
                self._save()
        except Exception as exc:
            code = (
                exc.code
                if isinstance(exc, WorkerFailure)
                else 'invalid_ipa'
                if isinstance(exc, InvalidIPA)
                else 'worker_failure'
            )
            with self.lock:
                if action in {'login', 'check'} or code == 'auth_required':
                    try:
                        self._remove(auth)
                    except OSError:
                        code = 'cleanup_failed'
                    order['auth_expires_at'] = None
                for path in (output, Path(str(output) + '.tmp')):
                    try:
                        path.unlink(missing_ok=True)
                    except OSError:
                        code = 'cleanup_failed'
                if order_id not in self.data['closed'] and order['operation_id'] == operation_id:
                    order.update(state='unknown' if code == 'cleanup_failed' else 'failed', error_code=code)
                    self._save()
        finally:
            payload.clear()

    def _icon(self, order_id, application_id, order):
        # Called under the same lock as close/cleanup: no late sidecar can
        # recreate an order directory after its cleanup fence is committed.
        response = {'order_id': order_id, 'application_id': application_id, 'state': 'unavailable'}
        if not order or order_id in self.data['closed']:
            return response
        metadata = next((a for a in order['applications'] if a['id'] == application_id), None)
        prepared = application_id in order.get('prepared_ids', [])
        if not metadata or (prepared and metadata.get('storage_key') != f'{order_id}/{application_id}.ipa'):
            return response
        miss = (order_id, application_id, metadata['sha256'])
        if miss in self.icon_misses:
            return response
        root_fd = folder_fd = None
        source_directories = []
        temporary = f'.{application_id}.icon.tmp'
        name = f'{application_id}.png'
        try:
            # Verified staging records may yield a protected PNG before publish.
            # Only that derivative enters /published; the IPA remains private.
            root_fd = os.open(self.published, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            if prepared:
                source_folder = os.open(order_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
                source_directories.append(source_folder)
            else:
                source_folder = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                source_directories.append(source_folder)
                for component in ('orders', order_id, 'staging'):
                    source_folder = os.open(
                        component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=source_folder
                    )
                    source_directories.append(source_folder)
            fd = os.open(f'{application_id}.ipa', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_folder)
            with os.fdopen(fd, 'rb') as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size != metadata['size']:
                    return response
                try:
                    folder_fd = os.open(order_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
                except FileNotFoundError:
                    folder_fd = None
                icon = None
                if folder_fd is None:
                    icon = extract_icon(source, metadata)
                    if icon is None:
                        self.icon_misses.add(miss)
                        return response
                    os.mkdir(order_id, 0o755, dir_fd=root_fd)
                    folder_fd = os.open(order_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
            try:
                cached = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder_fd)
            except FileNotFoundError:
                cached = None
            if cached is not None:
                with os.fdopen(cached, 'rb') as existing:
                    info = os.fstat(existing.fileno())
                    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_OUTPUT or existing.read(8) != PNG:
                        return response
            else:
                if icon is None:
                    fd = os.open(
                        f'{application_id}.ipa', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_folder
                    )
                    with os.fdopen(fd, 'rb') as source:
                        icon = extract_icon(source, metadata)
                if icon is None:
                    self.icon_misses.add(miss)
                    return response
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=folder_fd)
                with os.fdopen(fd, 'wb') as target:
                    target.write(icon)
                    target.flush()
                    os.fsync(target.fileno())
                os.replace(temporary, name, src_dir_fd=folder_fd, dst_dir_fd=folder_fd)
            response.update(state='ready', icon_storage_key=f'{order_id}/{name}')
        except (OSError, ValueError):
            pass
        finally:
            if folder_fd is not None:
                try:
                    os.unlink(temporary, dir_fd=folder_fd)
                except OSError:
                    pass
                os.close(folder_fd)
            if root_fd is not None:
                os.close(root_fd)
            for descriptor in reversed(source_directories):
                os.close(descriptor)
        return response

    def _prepare(self, order, operation_id, generation, applications):
        if not isinstance(applications, list) or not applications:
            raise ValueError('empty_publication')
        available = {a['id']: a for a in order['applications']}
        selected = []
        for item in applications:
            key = identifier(item.get('id'))
            metadata = available.get(key)
            if not metadata or item.get('sha256') != metadata['sha256'] or key in {a['id'] for a in selected}:
                raise Conflict('unverified_application')
            selected.append(metadata)
        order.update(
            operation_id=operation_id, generation=generation, action='prepare', state='preparing', error_code=None
        )
        order['prepared_ids'] = [a['id'] for a in selected]
        self._save()
        self.cancel = threading.Event()
        self.running_action = 'prepare'
        self.thread = threading.Thread(
            target=self._publish, args=(order, operation_id, selected, self.cancel), daemon=True
        )
        self.thread.start()
        return self._public(order)

    def _publish(self, order, operation_id, selected, cancel):
        order_id = order['order_id']
        target = self.published / order_id
        deadline = self.clock() + 3600

        def check():
            if cancel.is_set():
                raise WorkerFailure('cancelled')
            if self.clock() >= deadline:
                raise WorkerFailure('timed_out')

        try:
            target.mkdir(mode=0o755, exist_ok=True)
            for metadata in selected:
                check()
                source = self._order_root(order_id) / 'staging' / f'{metadata["id"]}.ipa'
                checked = verify_ipa(source, metadata['app_store_id'], check=check)
                if checked['sha256'] != metadata['sha256']:
                    raise InvalidIPA('changed_file')
                destination = target / f'{metadata["id"]}.ipa'
                temporary = target / f'.{metadata["id"]}.tmp'
                with source.open('rb') as src, temporary.open('wb') as dest:
                    while chunk := src.read(1024**2):
                        check()
                        dest.write(chunk)
                    dest.flush()
                    os.fsync(dest.fileno())
                os.chmod(temporary, 0o644)
                os.replace(temporary, destination)
            with self.lock:
                check()
                if order['operation_id'] != operation_id or order_id in self.data['closed']:
                    raise WorkerFailure('cancelled')
                for metadata in selected:
                    metadata['storage_key'] = f'{order_id}/{metadata["id"]}.ipa'
                order.update(state='prepared', error_code=None)
                self._save()
        except Exception:
            with self.lock:
                try:
                    self._remove(target)
                    state, code = 'failed', 'publication_failed'
                except OSError:
                    state, code = 'unknown', 'cleanup_failed'
                if order_id not in self.data['closed'] and order['operation_id'] == operation_id:
                    order.update(state=state, error_code=code)
                    self._save()

    def _cleanup(self, order_id, operation_id, generation):
        # Persist fence before waiting, so delayed messages cannot recreate state.
        self.data['closed'][order_id] = {'generation': generation, 'closed_at': int(self.clock()), 'complete': False}
        self.cancel.set()
        self._save()
        thread = self.thread
        # Worker completion needs this lock; release it while joining.
        self.lock.release()
        try:
            if thread:
                thread.join(timeout=5)
        finally:
            self.lock.acquire()
        if thread and thread.is_alive():
            return {'state': 'unknown', 'error_code': 'cleanup_pending'}
        try:
            self._remove(self._order_root(order_id))
            self._remove(self.published / order_id)
        except OSError:
            return {'state': 'unknown', 'error_code': 'cleanup_failed'}
        self.data['orders'].pop(order_id, None)
        self.icon_misses = {item for item in self.icon_misses if item[0] != order_id}
        self.data['closed'][order_id]['complete'] = True
        self._save()
        return {
            'order_id': order_id,
            'operation_id': operation_id,
            'generation': generation,
            'state': 'cleaned',
            'error_code': None,
            'applications': [],
        }
