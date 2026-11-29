"""Application-scoped errors vs global order errors in Lifecycle."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from ownapps.infra.storage import Store
from ownapps.services.lifecycle import Lifecycle


@pytest.fixture
def env(tmp_path: Path) -> SimpleNamespace:
    store = Store(tmp_path / 'db', lambda: 1800000000)
    lifecycle = Lifecycle(store, None, store.clock)
    order, _ = store.create_order()
    with store.connect() as db:
        db.execute("UPDATE orders SET auth_state='authenticated',auth_expires_at=?", (1800001000,))
    return SimpleNamespace(store=store, lifecycle=lifecycle, id=order['id'])


def test_license_failure_belongs_to_application_and_disappears_on_removal(env):
    env.lifecycle.select(env.id, '123')
    app = env.store.applications(env.id)[0]
    job, _ = env.lifecycle.reserve(env.id, 'download', app_id=app['id'])
    env.lifecycle.apply(job, {'state': 'failed', 'error_code': 'license_required'})
    assert env.store.applications(env.id)[0]['error_code'] == 'not_owned'
    assert env.store.order(env.id)['error_code'] is None
    env.lifecycle.select(env.id, '456')
    other = env.store.applications(env.id)[1]
    # Legacy state can survive from before this version while B is already
    # selected. Downloading B must not carry A's old global warning.
    with env.store.connect() as db:
        db.execute("UPDATE orders SET error_code='not_owned' WHERE id=?", (env.id,))
    job, _ = env.lifecycle.reserve(env.id, 'download', app_id=other['id'])
    env.lifecycle.apply(
        job,
        {
            'state': 'verified',
            'applications': [
                {
                    'id': other['id'],
                    'app_store_id': 456,
                    'title': 'Other',
                    'bundle_id': 'org.example.other',
                    'version': '1',
                    'build': '1',
                    'minimum_ios': '15',
                    'size': 100,
                    'sha256': 'a' * 64,
                }
            ],
        },
    )
    first, second = env.store.applications(env.id)
    assert first['error_code'] == 'not_owned'
    assert second['state'] == 'verified'
    assert second['error_code'] is None
    assert env.store.order(env.id)['error_code'] is None
    env.lifecycle.remove(env.id, app['id'])
    assert env.store.order(env.id)['error_code'] is None
    assert env.store.applications(env.id)[0]['error_code'] is None


@pytest.mark.parametrize(
    'code',
    [
        'not_owned',
        'download_failed',
        'verification_failed',
        'authentication_failed',
        'cleanup_failed',
        'worker_unavailable',
        'reauth_required',
    ],
)
def test_editing_selection_clears_legacy_app_error_but_preserves_global_errors(env, code):
    with env.store.connect() as db:
        db.execute('UPDATE orders SET error_code=?', (code,))
    env.lifecycle.select(env.id, '123')
    expected = None if code in ('not_owned', 'download_failed', 'verification_failed') else code
    assert env.store.order(env.id)['error_code'] == expected
    env.lifecycle.remove(env.id, env.store.applications(env.id)[0]['id'])
    assert env.store.order(env.id)['error_code'] == expected
