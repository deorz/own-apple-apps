"""IPA verification: identity binding, traversal/symlink/duplicate rejection, limits."""

import plistlib
import stat
import zipfile

import pytest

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


def test_verified_metadata_and_expected_identity(tmp_path):
    path = tmp_path / 'demo.ipa'
    make_ipa(path)
    result = verify_ipa(path, 123)
    assert result['bundle_id'] == 'org.example.demo'
    assert result['build'] == '3'
    assert len(result['sha256']) == 64
    with pytest.raises(InvalidIPA):
        verify_ipa(path, 456)


def _symlink_member():
    link = zipfile.ZipInfo('Payload/Demo.app/link')
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    return link


REJECTED_MEMBERS = [
    ('../escape', 'x'),
    ('Payload/../escape', 'x'),
    ('C:/escape', 'x'),
    (_symlink_member(), 'outside'),
    ('Payload/Demo.app/Info.plist', 'duplicate'),
    ('Payload/Other.app/Info.plist', 'other'),
]


@pytest.mark.parametrize(
    'sample',
    REJECTED_MEMBERS,
    ids=['../escape', 'Payload/../escape', 'C:/escape', 'symlink-member', 'duplicate-info', 'other-app'],
)
def test_traversal_symlink_duplicate_and_ambiguous_main_rejected(tmp_path, sample):
    path = tmp_path / 'sample.ipa'
    make_ipa(path, extra=sample)
    with pytest.raises(InvalidIPA):
        verify_ipa(path, 123)


def test_corruption_and_size_limits(tmp_path):
    path = tmp_path / 'demo.ipa'
    make_ipa(path)
    with pytest.raises(InvalidIPA):
        verify_ipa(path, 123, max_size=10)
    with pytest.raises(InvalidIPA):
        verify_ipa(path, 123, max_expanded=10)
    path.write_bytes(path.read_bytes()[:100])
    with pytest.raises(InvalidIPA):
        verify_ipa(path, 123)


def test_bundle_mismatch_and_file_symlink(tmp_path):
    path = tmp_path / 'demo.ipa'
    make_ipa(path, metadata={'itemId': 123, 'softwareVersionBundleId': 'other'})
    with pytest.raises(InvalidIPA):
        verify_ipa(path, 123)
    link = tmp_path / 'alias.ipa'
    link.symlink_to(path)
    with pytest.raises(InvalidIPA):
        verify_ipa(link, 123)
