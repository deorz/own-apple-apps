import copy
import hashlib
import io
import os
import plistlib
import stat
import struct
import tempfile
import threading
import unittest
import uuid
import warnings
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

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


class IconTests(unittest.TestCase):
    def test_real_png_and_jpeg_are_small_clean_pngs(self):
        for format in ('PNG', 'JPEG'):
            result = normalize_icon(image_bytes(format=format))
            self.assertTrue(result.startswith(PNG))
            self.assertNotIn(b'synthetic-private-metadata', result)
            with Image.open(io.BytesIO(result)) as image:
                image.load()
                self.assertEqual(image.size, (256, 256))
                self.assertEqual(image.format, 'PNG')
                self.assertEqual(image.info, {})

    def test_malformed_large_animated_and_cgbi_images_fail_soft(self):
        png = image_bytes()

        def chunk(kind, data):
            return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data) & 0xFFFFFFFF)

        samples = [
            b"<svg onload='bad()'/>",
            png[:-5],
            png[:20] + b'bad',
            b'x' * (MAX_INPUT + 1),
            image_bytes((1025, 1)),
            PNG + chunk(b'CgBI', b'\x00' * 4) + png[8:],
            png[:33] + chunk(b'acTL', struct.pack('>II', 2, 0)) + png[33:],
        ]
        for value in samples:
            with self.subTest(size=len(value)):
                self.assertIsNone(normalize_icon(value))

    def test_decoder_warning_is_silent_fallback(self):
        def warning(*args, **kwargs):
            warnings.warn('oversized synthetic image', Image.DecompressionBombWarning, stacklevel=2)

        with patch('ownapps_worker.icons.Image.open', warning), warnings.catch_warnings(record=True) as emitted:
            self.assertIsNone(normalize_icon(image_bytes(format='JPEG')))
        self.assertEqual(emitted, [])

    def test_archive_identity_paths_member_limits_and_missing_icon(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'app.ipa'
            icon_ipa(path)
            metadata = verify_ipa(path, 123)
            with path.open('rb') as stream:
                self.assertTrue(extract_icon(stream, metadata).startswith(PNG))
            with path.open('rb') as stream:
                self.assertIsNone(extract_icon(stream, {**metadata, 'app_store_id': 999}))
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
                    self.assertIsNone(extract_icon(stream, {**metadata, 'size': path.stat().st_size}))
            data = bytearray(path.read_bytes())
            end = data.rfind(b'PK\x05\x06')
            struct.pack_into('<I', data, end + 12, 128 * 1024**2)
            path.write_bytes(data)
            with path.open('rb') as stream:
                self.assertIsNone(extract_icon(stream, {**metadata, 'size': len(data)}))


class NoAppleOperations:
    def run(self, *args, **kwargs):
        raise AssertionError('Icon derivation must never call the Apple adapter')


class WorkerIconTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.worker = Coordinator(self.root / 'private', self.root / 'published', NoAppleOperations())
        self.order_id, self.app_id = str(uuid.uuid4()), str(uuid.uuid4())
        self.folder = self.root / 'published' / self.order_id
        self.folder.mkdir()
        self.ipa = self.folder / f'{self.app_id}.ipa'
        icon_ipa(self.ipa)
        metadata = verify_ipa(self.ipa, 123)
        self.order = {
            'order_id': self.order_id,
            'operation_id': str(uuid.uuid4()),
            'generation': 7,
            'state': 'prepared',
            'action': 'prepare',
            'auth_expires_at': None,
            'prepared_ids': [self.app_id],
            'applications': [{**metadata, 'id': self.app_id, 'storage_key': f'{self.order_id}/{self.app_id}.ipa'}],
        }
        self.worker.data['orders'][self.order_id] = self.order
        self.worker._save()

    def tearDown(self):
        self.worker.close()
        self.temporary.cleanup()

    def icon(self, **overrides):
        return self.worker.call('icon', {'order_id': self.order_id, 'application_id': self.app_id, **overrides})

    def test_existing_publication_gets_icon_without_auth_or_publication_mutation(self):
        before = copy.deepcopy(self.order)
        digest = hashlib.sha256(self.ipa.read_bytes()).digest()
        result = self.icon()
        self.assertEqual(
            result,
            {
                'order_id': self.order_id,
                'application_id': self.app_id,
                'state': 'ready',
                'icon_storage_key': f'{self.order_id}/{self.app_id}.png',
            },
        )
        self.assertEqual(self.order, before)
        self.assertEqual(hashlib.sha256(self.ipa.read_bytes()).digest(), digest)
        self.assertEqual(self.icon(), result)
        self.assertEqual(stat.S_IMODE((self.folder / f'{self.app_id}.png').stat().st_mode), 0o644)
        self.assertFalse((self.root / 'private/orders' / self.order_id / 'auth').exists())

    def test_verified_staging_icon_does_not_publish_ipa_or_change_order(self):
        stage = self.root / 'private' / 'orders' / self.order_id / 'staging'
        stage.mkdir(parents=True)
        self.ipa.rename(stage / self.ipa.name)
        self.folder.rmdir()
        self.order['prepared_ids'] = []
        self.order['applications'][0].pop('storage_key')
        self.order.update(state='verified', action='download')
        before = copy.deepcopy(self.order)
        self.assertEqual(self.icon()['state'], 'ready')
        self.assertEqual(self.order, before)
        self.assertEqual([p.name for p in self.folder.iterdir()], [f'{self.app_id}.png'])
        self.assertTrue((stage / self.ipa.name).is_file())
        self.assertEqual(self.icon()['state'], 'ready')
        # A cached sidecar is not authority without its bound verified source.
        (stage / self.ipa.name).unlink()
        self.assertEqual(self.icon()['state'], 'unavailable')

    def test_staging_symlink_is_rejected_without_creating_sidecar_directory(self):
        stage = self.root / 'private' / 'orders' / self.order_id / 'staging'
        stage.parent.mkdir(parents=True)
        outside = self.root / 'outside'
        self.folder.rename(outside)
        stage.symlink_to(outside, target_is_directory=True)
        self.order['prepared_ids'] = []
        self.assertEqual(self.icon()['state'], 'unavailable')
        self.assertFalse(self.folder.exists())

    def test_wrong_order_app_unpublished_and_symlinks_never_resolve_icon(self):
        self.assertEqual(self.icon(order_id=str(uuid.uuid4()))['state'], 'unavailable')
        self.assertEqual(self.icon(application_id=str(uuid.uuid4()))['state'], 'unavailable')
        with self.assertRaises(ValueError):
            self.icon(application_id='../anything')
        self.order['prepared_ids'] = []
        self.assertEqual(self.icon()['state'], 'unavailable')
        self.order['prepared_ids'] = [self.app_id]
        original = self.ipa.with_suffix('.original')
        self.ipa.rename(original)
        self.ipa.symlink_to(original)
        self.assertEqual(self.icon()['state'], 'unavailable')
        self.ipa.unlink()
        original.rename(self.ipa)
        foreign = self.root / 'foreign.png'
        foreign.write_bytes(image_bytes())
        cached = self.folder / f'{self.app_id}.png'
        cached.symlink_to(foreign)
        self.assertEqual(self.icon()['state'], 'unavailable')
        cached.unlink()
        self.ipa.rename(original)
        os.mkfifo(self.ipa)
        self.assertEqual(self.icon()['state'], 'unavailable')
        self.ipa.unlink()
        original.rename(self.ipa)
        moved = self.folder.with_name('other')
        self.folder.rename(moved)
        self.folder.symlink_to(moved, target_is_directory=True)
        self.assertEqual(self.icon()['state'], 'unavailable')

    def test_cleanup_fences_icon_and_removes_generated_sidecar(self):
        started, proceed = threading.Event(), threading.Event()
        errors = []

        def run(function):
            try:
                function()
            except BaseException as error:
                errors.append(error)

        def delayed(*args):
            started.set()
            self.assertTrue(proceed.wait(2))
            return extract_icon(*args)

        with patch('ownapps_worker.service.extract_icon', delayed):
            image_thread = threading.Thread(target=lambda: run(self.icon))
            image_thread.start()
            self.assertTrue(started.wait(2))
            cleanup = threading.Thread(
                target=lambda: run(
                    lambda: self.worker.call(
                        'cleanup', {'order_id': self.order_id, 'operation_id': str(uuid.uuid4()), 'generation': 8}
                    )
                )
            )
            cleanup.start()
            proceed.set()
            image_thread.join(2)
            cleanup.join(2)
            self.assertFalse(image_thread.is_alive() or cleanup.is_alive())
            self.assertEqual(errors, [])
        self.assertFalse(self.folder.exists())
        self.assertEqual(self.icon()['state'], 'unavailable')
        self.assertFalse(self.folder.exists())
