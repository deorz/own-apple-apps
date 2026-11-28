"""SQLite store: the shared authority across web processes and restarts."""

import secrets
import sqlite3
import uuid
from collections.abc import Callable
from contextlib import contextmanager
from typing import Any, Protocol

from ownapps.domain.errors import AccessCodeError
from ownapps.infra.security import digest, hash_password, verify_password

Row = sqlite3.Row


class AccessCodeCipherProtocol(Protocol):
    def encrypt(self, order_id: str, generation: int, code: str) -> bytes: ...

    def decrypt(self, order_id: str, generation: int, ciphertext: bytes) -> str | None: ...


class Store:
    def __init__(
        self, path: str, clock: Callable[[], float], code_cipher: AccessCodeCipherProtocol | None = None
    ) -> None:
        self.path = path
        self.clock = clock
        self.code_cipher = code_cipher
        with self.connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    id TEXT PRIMARY KEY, state TEXT NOT NULL DEFAULT 'preparing',
                    created_at REAL NOT NULL, draft_expires_at REAL NOT NULL,
                    published_at REAL, expires_at REAL,
                    access_code_hash TEXT NOT NULL, access_generation INTEGER NOT NULL DEFAULT 1,
                    cleanup_state TEXT NOT NULL DEFAULT 'pending', revision INTEGER NOT NULL DEFAULT 1,
                    slot INTEGER UNIQUE CHECK (slot IS NULL OR slot = 1)
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    id_hash TEXT PRIMARY KEY, role TEXT NOT NULL, order_id TEXT,
                    access_generation INTEGER, expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS login_limits (
                    scope TEXT PRIMARY KEY, failures INTEGER NOT NULL, reset_at REAL NOT NULL
                );
            """
            )
            columns = {row[1] for row in db.execute('PRAGMA table_info(orders)')}
            for name, kind in {
                'auth_state': "TEXT NOT NULL DEFAULT 'none'",
                'auth_expires_at': 'REAL',
                'auth_operation_id': 'TEXT',
                'auth_generation': 'INTEGER',
                'cleanup_operation_id': 'TEXT',
                'closed_at': 'REAL',
                'error_code': 'TEXT',
                'access_code_ciphertext': 'BLOB',
            }.items():
                if name not in columns:
                    db.execute(f'ALTER TABLE orders ADD COLUMN {name} {kind}')
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY, order_id TEXT NOT NULL, kind TEXT NOT NULL,
                    application_id TEXT, generation INTEGER NOT NULL, state TEXT NOT NULL,
                    created_at REAL NOT NULL, deadline REAL NOT NULL, error_code TEXT,
                    FOREIGN KEY(order_id) REFERENCES orders(id)
                );
                CREATE TABLE IF NOT EXISTS applications (
                    id TEXT PRIMARY KEY, order_id TEXT NOT NULL, app_store_id INTEGER NOT NULL,
                    state TEXT NOT NULL DEFAULT 'selected', title TEXT, bundle_id TEXT,
                    version TEXT, build TEXT, minimum_ios TEXT, size INTEGER, sha256 TEXT,
                    storage_key TEXT, verified_at REAL, error_code TEXT,
                    UNIQUE(order_id, app_store_id), FOREIGN KEY(order_id) REFERENCES orders(id)
                );
                CREATE TABLE IF NOT EXISTS device_results (
                    application_id TEXT PRIMARY KEY, order_id TEXT NOT NULL,
                    result TEXT NOT NULL, model TEXT NOT NULL, ios TEXT NOT NULL,
                    error_code TEXT, recorded_at REAL NOT NULL
                );
            """
            )
            job_columns = {row[1] for row in db.execute('PRAGMA table_info(jobs)')}
            for name in ('worker_accepted', 'auth_phase', 'cancel_requested'):
                if name not in job_columns:
                    db.execute(f'ALTER TABLE jobs ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0')

    @contextmanager
    def connect(self) -> Any:
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA secure_delete=ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    def order(self, order_id: str) -> Row | None:
        with self.connect() as db:
            return db.execute('SELECT * FROM orders WHERE id = ?', (order_id,)).fetchone()

    def current(self) -> Row | None:
        with self.connect() as db:
            return db.execute('SELECT * FROM orders WHERE slot = 1').fetchone()

    def create_order(self) -> tuple[Row, str] | None:
        code = secrets.token_urlsafe(24)
        encoded = hash_password(code)
        order_id = str(uuid.uuid4())
        now = self.clock()
        encrypted = self.code_cipher.encrypt(order_id, 1, code) if self.code_cipher else None
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM orders WHERE slot = 1').fetchone():
                return None
            db.execute(
                """INSERT INTO orders
                (id, created_at, draft_expires_at, access_code_hash, access_code_ciphertext, slot)
                VALUES (?, ?, ?, ?, ?, 1)""",
                (order_id, now, now + 86400, encoded, encrypted),
            )
        created = self.order(order_id)
        assert created is not None
        return created, code

    def _code_order_available(self, order: Row | None) -> bool:
        return bool(
            order
            and order['state'] in ('preparing', 'published')
            and self.clock() < (order['expires_at'] or order['draft_expires_at'])
        )

    def can_reveal_access_code(self, order: Row | None) -> bool:
        if not self.code_cipher or not self._code_order_available(order):
            return False
        assert order is not None
        return bool(order['access_code_ciphertext'])

    def reveal_access_code(self, order_id: str) -> str | None:
        # Serialize with close/reissue so a stale ciphertext snapshot cannot be
        # returned after either transaction has revoked its generation.
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            order = db.execute('SELECT * FROM orders WHERE id=?', (order_id,)).fetchone()
            if not self.can_reveal_access_code(order):
                return None
            assert self.code_cipher is not None
            assert order is not None
            ciphertext = order['access_code_ciphertext']
            if not ciphertext:
                return None
            code = self.code_cipher.decrypt(order['id'], order['access_generation'], ciphertext)
            return code if code and verify_password(code, order['access_code_hash']) else None

    def reissue_access_code(self, order_id: str, expected_generation: Any) -> tuple[Row, str]:
        if not self.code_cipher:
            raise AccessCodeError('access_code_unavailable')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            order = db.execute('SELECT * FROM orders WHERE id=?', (order_id,)).fetchone()
            if not self._code_order_available(order):
                raise AccessCodeError('order_unavailable')
            if type(expected_generation) is not int or expected_generation != order['access_generation']:
                raise AccessCodeError('stale_generation')
            generation = expected_generation + 1
            code = secrets.token_urlsafe(24)
            encrypted = self.code_cipher.encrypt(order_id, generation, code)
            db.execute(
                'UPDATE orders SET access_code_hash=?,access_code_ciphertext=?,access_generation=? WHERE id=?',
                (hash_password(code), encrypted, generation, order_id),
            )
            db.execute("DELETE FROM sessions WHERE order_id=? AND role='client'", (order_id,))
            db.execute('DELETE FROM login_limits WHERE scope=?', ('order:' + order_id,))
            updated = db.execute('SELECT * FROM orders WHERE id=?', (order_id,)).fetchone()
        return updated, code

    def session(self, raw: str, role: str) -> Row | None:
        with self.connect() as db:
            return db.execute(
                'SELECT * FROM sessions WHERE id_hash = ? AND role = ? AND expires_at > ?',
                (digest(raw), role, self.clock()),
            ).fetchone()

    def new_session(self, role: str, old_raw: str = '', order: Row | None = None) -> str:
        raw = secrets.token_urlsafe(32)
        expires = self.clock() + 43200
        if order:
            expires = min(expires, order['expires_at'] or order['draft_expires_at'])
        with self.connect() as db:
            db.execute(
                'DELETE FROM sessions WHERE id_hash = ? OR expires_at <= ?',
                (digest(old_raw), self.clock()),
            )
            db.execute(
                'INSERT INTO sessions VALUES (?, ?, ?, ?, ?)',
                (
                    digest(raw),
                    role,
                    order['id'] if order else None,
                    order['access_generation'] if order else None,
                    expires,
                ),
            )
        return raw

    def logout(self, raw: str) -> None:
        with self.connect() as db:
            db.execute('DELETE FROM sessions WHERE id_hash = ?', (digest(raw),))

    def reserve_attempt(self, scope: str) -> bool:
        # Reserve before expensive hashing so simultaneous failures cannot bypass the cap.
        now = self.clock()
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM login_limits WHERE reset_at <= ?', (now,))
            row = db.execute('SELECT failures FROM login_limits WHERE scope = ?', (scope,)).fetchone()
            if row and row['failures'] >= 5:
                return False
            db.execute(
                """INSERT INTO login_limits VALUES (?, 1, ?)
                ON CONFLICT(scope) DO UPDATE SET failures = failures + 1""",
                (scope, now + 900),
            )
        return True

    def clear_attempts(self, scope: str) -> None:
        with self.connect() as db:
            db.execute('DELETE FROM login_limits WHERE scope = ?', (scope,))

    def applications(self, order_id: str) -> list[Row]:
        with self.connect() as db:
            return db.execute('SELECT * FROM applications WHERE order_id=? ORDER BY rowid', (order_id,)).fetchall()

    def jobs(self, order_id: str) -> list[Row]:
        with self.connect() as db:
            return db.execute(
                'SELECT * FROM jobs WHERE order_id=? ORDER BY created_at DESC, rowid DESC', (order_id,)
            ).fetchall()

    def results(self, order_id: str) -> list[Row]:
        with self.connect() as db:
            return db.execute('SELECT * FROM device_results WHERE order_id=?', (order_id,)).fetchall()
