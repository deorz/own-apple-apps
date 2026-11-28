import plistlib
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

from ownapps_worker.ipa import InvalidIPA, verify_ipa


def make_ipa(path, app_id=123, *, extra=None, metadata=None):
    info = {
        'CFBundleIdentifier': 'org.example.demo',
        'CFBundleShortVersionString': '1.2',
        'CFBundleVersion': '3',
        'MinimumOSVersion': '15.0',
        'CFBundleName': 'Demo',
    }
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('Payload/Demo.app/Info.plist', plistlib.dumps(info))
        archive.writestr(
            'iTunesMetadata.plist',
            plistlib.dumps(metadata or {'itemId': app_id, 'softwareVersionBundleId': 'org.example.demo'}),
        )
        if extra:
            archive.writestr(*extra)


class IPATests(unittest.TestCase):
    def test_verified_metadata_and_expected_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'demo.ipa'
            make_ipa(path)
            result = verify_ipa(path, 123)
            self.assertEqual(result['bundle_id'], 'org.example.demo')
            self.assertEqual(result['build'], '3')
            self.assertEqual(len(result['sha256']), 64)
            with self.assertRaises(InvalidIPA):
                verify_ipa(path, 456)

    def test_traversal_symlink_duplicate_and_ambiguous_main_rejected(self):
        link = zipfile.ZipInfo('Payload/Demo.app/link')
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        samples = [
            ('../escape', 'x'),
            ('Payload/../escape', 'x'),
            ('C:/escape', 'x'),
            (link, 'outside'),
            ('Payload/Demo.app/Info.plist', 'duplicate'),
            ('Payload/Other.app/Info.plist', 'other'),
        ]
        with tempfile.TemporaryDirectory() as directory:
            for index, sample in enumerate(samples):
                with self.subTest(sample=str(sample[0])):
                    path = Path(directory) / f'{index}.ipa'
                    make_ipa(path, extra=sample)
                    with self.assertRaises(InvalidIPA):
                        verify_ipa(path, 123)

    def test_corruption_and_size_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'demo.ipa'
            make_ipa(path)
            with self.assertRaises(InvalidIPA):
                verify_ipa(path, 123, max_size=10)
            with self.assertRaises(InvalidIPA):
                verify_ipa(path, 123, max_expanded=10)
            path.write_bytes(path.read_bytes()[:100])
            with self.assertRaises(InvalidIPA):
                verify_ipa(path, 123)

    def test_bundle_mismatch_and_file_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'demo.ipa'
            make_ipa(path, metadata={'itemId': 123, 'softwareVersionBundleId': 'other'})
            with self.assertRaises(InvalidIPA):
                verify_ipa(path, 123)
            link = Path(directory) / 'alias.ipa'
            link.symlink_to(path)
            with self.assertRaises(InvalidIPA):
                verify_ipa(link, 123)
