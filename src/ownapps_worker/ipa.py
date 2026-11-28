"""Validate untrusted IPA archives without extracting their contents."""

import hashlib
import plistlib
import re
import stat
import struct
import time
import zipfile
from pathlib import Path, PurePosixPath

MAX_IPA = 4 * 1024**3
MAX_EXPANDED = 16 * 1024**3
MAX_ENTRIES = 100_000
MAX_PLIST = 8 * 1024**2


class InvalidIPA(ValueError):
    pass


def verify_ipa(path, expected_id, *, max_size=MAX_IPA, max_expanded=MAX_EXPANDED, check=lambda: None):
    path = Path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size == 0 or info.st_size > max_size:
        raise InvalidIPA('invalid_file')
    try:
        # Bound central-directory allocation before ZipFile materializes entries.
        with path.open('rb') as stream:
            stream.seek(max(0, info.st_size - 65557))
            trailer = stream.read()
            end = trailer.rfind(b'PK\x05\x06')
            if end < 0 or len(trailer) - end < 22:
                raise InvalidIPA('invalid_archive')
            count, directory_size = struct.unpack_from('<HI', trailer, end + 10)
            if count == 65535 or directory_size == 0xFFFFFFFF:
                # Accept normal ZIP64 archives, with bounds checked in their end record.
                absolute_end = info.st_size - len(trailer) + end
                if absolute_end < 20:
                    raise InvalidIPA('invalid_archive')
                stream.seek(absolute_end - 20)
                locator = stream.read(20)
                if locator[:4] != b'PK\x06\x07':
                    raise InvalidIPA('invalid_archive')
                offset = struct.unpack_from('<Q', locator, 8)[0]
                if offset > info.st_size - 56:
                    raise InvalidIPA('invalid_archive')
                stream.seek(offset)
                record = stream.read(56)
                if record[:4] != b'PK\x06\x06':
                    raise InvalidIPA('invalid_archive')
                count, directory_size = struct.unpack_from('<QQ', record, 32)
            if count > MAX_ENTRIES or directory_size > 64 * 1024**2:
                raise InvalidIPA('archive_limit')
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES or sum(x.file_size for x in entries) > max_expanded:
                raise InvalidIPA('archive_limit')
            names = set()
            for entry in entries:
                name = entry.filename
                parts = PurePosixPath(name).parts
                mode = entry.external_attr >> 16
                if (
                    not parts
                    or name.startswith('/')
                    or '\\' in name
                    or '\x00' in name
                    or any(p in ('.', '..') for p in name.rstrip('/').split('/'))
                    or re.match(r'^[A-Za-z]:', name)
                    or name in names
                    or (stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR))
                    or entry.flag_bits & 1
                ):
                    raise InvalidIPA('unsafe_archive')
                names.add(name)
            mains = [name for name in names if re.fullmatch(r'Payload/[^/]+\.app/Info\.plist', name)]
            if len(mains) != 1 or 'iTunesMetadata.plist' not in names:
                raise InvalidIPA('ambiguous_metadata')

            def plist(name):
                if archive.getinfo(name).file_size > MAX_PLIST:
                    raise InvalidIPA('metadata_limit')
                value = plistlib.loads(archive.read(name))
                if not isinstance(value, dict):
                    raise InvalidIPA('invalid_metadata')
                return value

            app = plist(mains[0])
            store = plist('iTunesMetadata.plist')
            actual_id = store.get('itemId', store.get('softwareVersionExternalIdentifier'))
            # A version identifier is never an application identifier.
            if 'itemId' not in store or isinstance(actual_id, bool) or str(actual_id) != str(expected_id):
                raise InvalidIPA('app_id_mismatch')
            fields = {
                'bundle_id': app.get('CFBundleIdentifier'),
                'version': app.get('CFBundleShortVersionString'),
                'build': app.get('CFBundleVersion'),
                'minimum_ios': app.get('MinimumOSVersion'),
            }
            if any(
                not isinstance(v, str) or not v or len(v) > 255 or any(ord(c) < 32 for c in v) for v in fields.values()
            ):
                raise InvalidIPA('invalid_metadata')
            if not re.fullmatch(r'[A-Za-z0-9.-]+', fields['bundle_id']):
                raise InvalidIPA('invalid_bundle')
            if not re.fullmatch(r'\d+(?:\.\d+){0,3}', fields['minimum_ios']):
                raise InvalidIPA('invalid_ios')
            if store.get('softwareVersionBundleId', fields['bundle_id']) != fields['bundle_id']:
                raise InvalidIPA('bundle_mismatch')
            # ZipExtFile verifies CRC while reading; keep bounded memory and permit cancellation.
            for entry in entries:
                with archive.open(entry) as stream:
                    while stream.read(1024**2):
                        check()
    except (zipfile.BadZipFile, RuntimeError, OSError, ValueError, EOFError, OverflowError) as exc:
        if isinstance(exc, InvalidIPA):
            raise
        raise InvalidIPA('invalid_archive') from None
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1024**2):
            check()
            digest.update(chunk)
    checksum = digest.hexdigest()
    title = app.get('CFBundleDisplayName') or app.get('CFBundleName') or fields['bundle_id']
    if not isinstance(title, str) or len(title) > 255 or any(ord(c) < 32 for c in title):
        title = fields['bundle_id']
    return {
        **fields,
        'app_store_id': int(expected_id),
        'size': info.st_size,
        'sha256': checksum,
        'title': title,
        'verified_at': int(time.time()),
    }
