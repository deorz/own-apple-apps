"""Icon extraction: normalize/extract safety, worker icon endpoint authorization."""

import copy
import hashlib
import io
import os
import plistlib
import stat
import struct
import threading
import uuid
import warnings
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from PIL import Image, PngImagePlugin

from ownapps_worker.icons import MAX_INPUT, PNG, extract_icon, normalize_icon
from ownapps_worker.ipa import verify_ipa
from ownapps_worker.service import Coordinator


def image_bytes(size=(512, 512), format='PNG'):
    output = io.BytesIO()
    image = Image.new('RGB', size, (17, 83, 149))
    info = PngImagePlugin.PngInfo()
    info.add_text('Comment', 'synthetic-private-metadata')
    image.save(output, format=format, **({'pnginfo': info} if format == 'PNG' else {}))
    return output.getvalue()


def icon_ipa(path, *, icon=None, name='AppIcon60x60@3x.png', declared='AppIcon60x60', extra=None):
    app = {
        'CFBundleIdentifier': 'org.example.icon',
        'CFBundleShortVersionString': '1.0',
        'CFBundleVersion': '1',
        'MinimumOSVersion': '15.0',
        'CFBundleName': 'Icon',
        'CFBundleIcons': {'CFBundlePrimaryIcon': {'CFBundleIconFiles': [declared]}},
    }
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('Payload/Icon.app/Info.plist', plistlib.dumps(app))
        archive.writestr('iTunesMetadata.plist', plistlib.dumps({'itemId': 123}))
        archive.writestr('Payload/Icon.app/' + name, image_bytes() if icon is None else icon)
        if extra:
            archive.writestr(*extra)


def _bad_samples():
    png = image_bytes()

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xFFFFFFFF)

    return [
        b"<svg onload='bad()'/>",
        png[:-5],
        png[:20] + b'bad',
        b'x' * (MAX_INPUT + 1),
        image_bytes((1025, 1)),
        PNG + chunk(b'CgBI', b'\x00' * 4) + png[8:],
        png[:33] + chunk(b'acTL', struct.pack('>II', 2, 0)) + png[33:],
    ]


BAD_SAMPLES = _bad_samples()


@pytest.mark.parametrize('format', ['PNG', 'JPEG'])
def test_real_png_and_jpeg_are_small_clean_pngs(format):
    result = normalize_icon(image_bytes(format=format))
    assert result.startswith(PNG)
    assert b'synthetic-private-metadata' not in result
    with Image.open(io.BytesIO(result)) as image:
        image.load()
        assert image.size == (256, 256)
        assert image.format == 'PNG'
        assert image.info == {}


@pytest.mark.parametrize(
    'value',
    BAD_SAMPLES,
    ids=['svg', 'truncated', 'corrupt', 'oversized-input', 'too-wide', 'cgbi', 'animated'],
)
def test_malformed_large_animated_and_cgbi_images_fail_soft(value):
    assert normalize_icon(value) is None


def test_decoder_warning_is_silent_fallback():
    def warning(*args, **kwargs):
        warnings.warn('oversized synthetic image', Image.DecompressionBombWarning, stacklevel=2)

    with patch('ownapps_worker.icons.Image.open', warning), warnings.catch_warnings(record=True) as emitted:
        assert normalize_icon(image_bytes(format='JPEG')) is None
    assert emitted == []


def test_archive_identity_paths_member_limits_and_missing_icon(tmp_path):
    path = tmp_path / 'app.ipa'
    icon_ipa(path)
    metadata = verify_ipa(path, 123)
    with path.open('rb') as stream:
        assert extract_icon(stream, metadata).startswith(PNG)
    with path.open('rb') as stream:
        assert extract_icon(stream, {**metadata, 'app_store_id': 999}) is None
    samples = [
        {'declared': 'https://example.invalid/icon'},
        {'declared': '../AppIcon60x60'},
        {'icon': b'x' * (MAX_INPUT + 1)},
        {'extra': ('../escape', b'bad')},
        {'extra': ('Payload/Icon.app/Info.plist', b'duplicate')},
        {'icon': b'not-image'},
    ]
    for options in samples:
        icon_ipa(path, **options)
        with path.open('rb') as stream:
            assert extract_icon(stream, {**metadata, 'size': path.stat().st_size}) is None, options
    data = bytearray(path.read_bytes())
    end = data.rfind(b'PK\x05\x06')
    struct.pack_into('<I', data, end + 12, 128 * 1024**2)
    path.write_bytes(data)
    with path.open('rb') as stream:
        assert extract_icon(stream, {**metadata, 'size': len(data)}) is None


class NoAppleOperations:
    def run(self, *args, **kwargs):
        raise AssertionError('Icon derivation must never call the Apple adapter')


@pytest.fixture
def env(tmp_path: Path) -> SimpleNamespace:
    root = tmp_path
    worker = Coordinator(root / 'private', root / 'published', NoAppleOperations())
    order_id, app_id = str(uuid.uuid4()), str(uuid.uuid4())
    folder = root / 'published' / order_id
    folder.mkdir()
    ipa = folder / f'{app_id}.ipa'
    icon_ipa(ipa)
    metadata = verify_ipa(ipa, 123)
    order = {
        'order_id': order_id,
        'operation_id': str(uuid.uuid4()),
        'generation': 7,
        'state': 'prepared',
        'action': 'prepare',
        'auth_expires_at': None,
        'prepared_ids': [app_id],
        'applications': [{**metadata, 'id': app_id, 'storage_key': f'{order_id}/{app_id}.ipa'}],
    }
    worker.data['orders'][order_id] = order
    worker._save()
    env = SimpleNamespace(
        root=root, worker=worker, order_id=order_id, app_id=app_id, folder=folder, ipa=ipa, order=order
    )
    yield env
    worker.close()


def icon(env, **overrides):
    return env.worker.call('icon', {'order_id': env.order_id, 'application_id': env.app_id, **overrides})


def test_existing_publication_gets_icon_without_auth_or_publication_mutation(env):
    before = copy.deepcopy(env.order)
    digest = hashlib.sha256(env.ipa.read_bytes()).digest()
    result = icon(env)
    assert result == {
        'order_id': env.order_id,
        'application_id': env.app_id,
        'state': 'ready',
        'icon_storage_key': f'{env.order_id}/{env.app_id}.png',
    }
    assert env.order == before
    assert hashlib.sha256(env.ipa.read_bytes()).digest() == digest
    assert icon(env) == result
    assert stat.S_IMODE((env.folder / f'{env.app_id}.png').stat().st_mode) == 0o644
    assert not (env.root / 'private/orders' / env.order_id / 'auth').exists()


def test_verified_staging_icon_does_not_publish_ipa_or_change_order(env):
    stage = env.root / 'private' / 'orders' / env.order_id / 'staging'
    stage.mkdir(parents=True)
    env.ipa.rename(stage / env.ipa.name)
    env.folder.rmdir()
    env.order['prepared_ids'] = []
    env.order['applications'][0].pop('storage_key')
    env.order.update(state='verified', action='download')
    before = copy.deepcopy(env.order)
    assert icon(env)['state'] == 'ready'
    assert env.order == before
    assert [p.name for p in env.folder.iterdir()] == [f'{env.app_id}.png']
    assert (stage / env.ipa.name).is_file()
    assert icon(env)['state'] == 'ready'
    # A cached sidecar is not authority without its bound verified source.
    (stage / env.ipa.name).unlink()
    assert icon(env)['state'] == 'unavailable'


def test_staging_symlink_is_rejected_without_creating_sidecar_directory(env):
    stage = env.root / 'private' / 'orders' / env.order_id / 'staging'
    stage.parent.mkdir(parents=True)
    outside = env.root / 'outside'
    env.folder.rename(outside)
    stage.symlink_to(outside, target_is_directory=True)
    env.order['prepared_ids'] = []
    assert icon(env)['state'] == 'unavailable'
    assert not env.folder.exists()


def test_wrong_order_app_unpublished_and_symlinks_never_resolve_icon(env):
    assert icon(env, order_id=str(uuid.uuid4()))['state'] == 'unavailable'
    assert icon(env, application_id=str(uuid.uuid4()))['state'] == 'unavailable'
    with pytest.raises(ValueError):
        icon(env, application_id='../anything')
    env.order['prepared_ids'] = []
    assert icon(env)['state'] == 'unavailable'
    env.order['prepared_ids'] = [env.app_id]
    original = env.ipa.with_suffix('.original')
    env.ipa.rename(original)
    env.ipa.symlink_to(original)
    assert icon(env)['state'] == 'unavailable'
    env.ipa.unlink()
    original.rename(env.ipa)
    foreign = env.root / 'foreign.png'
    foreign.write_bytes(image_bytes())
    cached = env.folder / f'{env.app_id}.png'
    cached.symlink_to(foreign)
    assert icon(env)['state'] == 'unavailable'
    cached.unlink()
    env.ipa.rename(original)
    os.mkfifo(env.ipa)
    assert icon(env)['state'] == 'unavailable'
    env.ipa.unlink()
    original.rename(env.ipa)
    moved = env.folder.with_name('other')
    env.folder.rename(moved)
    env.folder.symlink_to(moved, target_is_directory=True)
    assert icon(env)['state'] == 'unavailable'


def test_cleanup_fences_icon_and_removes_generated_sidecar(env):
    started, proceed = threading.Event(), threading.Event()
    errors = []

    def run(function):
        try:
            function()
        except BaseException as error:
            errors.append(error)

    def delayed(*args):
        started.set()
        assert proceed.wait(2)
        return extract_icon(*args)

    with patch('ownapps_worker.service.extract_icon', delayed):
        image_thread = threading.Thread(target=lambda: run(lambda: icon(env)))
        image_thread.start()
        assert started.wait(2)
        cleanup = threading.Thread(
            target=lambda: run(
                lambda: env.worker.call(
                    'cleanup', {'order_id': env.order_id, 'operation_id': str(uuid.uuid4()), 'generation': 8}
                )
            )
        )
        cleanup.start()
        proceed.set()
        image_thread.join(2)
        cleanup.join(2)
        assert not (image_thread.is_alive() or cleanup.is_alive())
        assert errors == []
    assert not env.folder.exists()
    assert icon(env)['state'] == 'unavailable'
    assert not env.folder.exists()
