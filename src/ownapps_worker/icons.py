"""Optional, local-only icon derivation from an already verified order IPA."""

import io
import os
import plistlib
import re
import stat
import struct
import time
import warnings
import zipfile
import zlib
from pathlib import PurePosixPath

from PIL import Image

MAX_INPUT = 2 * 1024**2
MAX_OUTPUT = 256 * 1024
MAX_PIXELS = 1024**2
PNG = b'\x89PNG\r\n\x1a\n'


def _clean_png(data):
    """Discard metadata before decoding; never inflate text/profile chunks."""
    if not data.startswith(PNG):
        return None
    output, offset, chunks = bytearray(PNG), 8, 0
    while offset + 12 <= len(data):
        size = struct.unpack_from('>I', data, offset)[0]
        kind = data[offset + 4 : offset + 8]
        end = offset + size + 12
        if end > len(data) or chunks >= 1024:
            return None
        payload = data[offset + 8 : end - 4]
        if zlib.crc32(kind + payload) & 0xFFFFFFFF != struct.unpack_from('>I', data, end - 4)[0]:
            return None
        if chunks == 0:
            if kind != b'IHDR' or size != 13:
                return None
            width, height = struct.unpack_from('>II', payload)
            if not 1 <= width <= 1024 or not 1 <= height <= 1024 or width * height > MAX_PIXELS:
                return None
        if kind in {b'CgBI', b'acTL', b'fcTL', b'fdAT'}:
            return None
        if kind in {b'IHDR', b'PLTE', b'tRNS', b'IDAT', b'IEND'}:
            output.extend(data[offset:end])
        elif not kind or not (kind[0] & 32):
            return None
        chunks += 1
        offset = end
        if kind == b'IEND':
            return bytes(output) if size == 0 and offset == len(data) else None
    return None


def normalize_icon(data):
    if not data or len(data) > MAX_INPUT:
        return None
    try:
        if data.startswith(PNG):
            data = _clean_png(data)
            if data is None:
                return None
            formats = ['PNG']
        elif data.startswith(b'\xff\xd8\xff'):
            formats = ['JPEG']
        else:
            return None
        with warnings.catch_warnings():
            warnings.simplefilter('error', Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data), formats=formats) as original:
                if (
                    not 1 <= original.width <= 1024
                    or not 1 <= original.height <= 1024
                    or original.width * original.height > MAX_PIXELS
                    or getattr(original, 'n_frames', 1) != 1
                ):
                    return None
                original.load()
                rgba = original.convert('RGBA')
                rgba.thumbnail((256, 256), Image.Resampling.LANCZOS)
                # A new image carries no source text, EXIF, ICC profile or filename.
                clean = Image.new('RGBA', rgba.size)
                clean.paste(rgba)
                result = io.BytesIO()
                clean.save(result, format='PNG')
                value = result.getvalue()
                return value if len(value) <= MAX_OUTPUT else None
    except (
        OSError,
        ValueError,
        SyntaxError,
        struct.error,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
    ):
        return None


def _bounded_directory(stream, size):
    stream.seek(max(0, size - 65557))
    trailer = stream.read(65557)
    end = trailer.rfind(b'PK\x05\x06')
    if end < 0 or len(trailer) - end < 22:
        return False
    count, length = struct.unpack_from('<HI', trailer, end + 10)
    if count == 65535 or length == 0xFFFFFFFF:
        absolute = size - len(trailer) + end
        if absolute < 20:
            return False
        stream.seek(absolute - 20)
        locator = stream.read(20)
        if locator[:4] != b'PK\x06\x07':
            return False
        offset = struct.unpack_from('<Q', locator, 8)[0]
        if offset > size - 56:
            return False
        stream.seek(offset)
        record = stream.read(56)
        if record[:4] != b'PK\x06\x06':
            return False
        count, length = struct.unpack_from('<QQ', record, 32)
    return count <= 100_000 and length <= 64 * 1024**2


def extract_icon(stream, metadata):
    """Return bounded fresh PNG bytes or None; no extraction, URL fetch or auth."""
    deadline = time.monotonic() + 3

    def check():
        if time.monotonic() >= deadline:
            raise ValueError('icon_deadline')

    try:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size != metadata['size']
            or not _bounded_directory(stream, info.st_size)
        ):
            return None
        with zipfile.ZipFile(stream) as archive:
            entries = archive.infolist()
            names = set()
            for entry in entries:
                check()
                name = entry.filename
                if (
                    name in names
                    or name.startswith('/')
                    or '\\' in name
                    or '\x00' in name
                    or any(p in ('', '.', '..') for p in name.rstrip('/').split('/'))
                    or re.match(r'^[A-Za-z]:', name)
                    or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR)
                    or entry.flag_bits & 1
                ):
                    return None
                names.add(name)
            mains = [name for name in names if re.fullmatch(r'Payload/[^/]+\.app/Info\.plist', name)]
            if len(mains) != 1 or 'iTunesMetadata.plist' not in names:
                return None

            def read(name, limit):
                entry = archive.getinfo(name)
                if entry.file_size > limit or entry.compress_size > limit:
                    raise ValueError('icon_member_limit')
                check()
                with archive.open(entry) as source:
                    value = source.read(limit + 1)
                if len(value) > limit:
                    raise ValueError('icon_member_limit')
                return value

            app = plistlib.loads(read(mains[0], MAX_INPUT))
            store = plistlib.loads(read('iTunesMetadata.plist', MAX_INPUT))
            if (
                not isinstance(app, dict)
                or not isinstance(store, dict)
                or app.get('CFBundleIdentifier') != metadata['bundle_id']
                or str(store.get('itemId')) != str(metadata['app_store_id'])
            ):
                return None
            declared = []
            for icons in (
                app,
                app.get('CFBundleIcons', {}).get('CFBundlePrimaryIcon', {}),
                app.get('CFBundleIcons~ipad', {}).get('CFBundlePrimaryIcon', {}),
            ):
                if not isinstance(icons, dict):
                    continue
                values = icons.get('CFBundleIconFiles', [])
                declared.extend(values if isinstance(values, list) else [])
                declared.append(icons.get('CFBundleIconFile'))
            directory = str(PurePosixPath(mains[0]).parent) + '/'
            candidates = []
            for value in declared[:32]:
                check()
                if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.@~-]{1,120}', value):
                    continue
                stem = value[:-4] if value.lower().endswith('.png') else value
                pattern = re.compile(re.escape(directory + stem) + r'(?:@[123]x)?(?:~(?:iphone|ipad))?\.png')
                candidates.extend(sorted((name for name in names if pattern.fullmatch(name)), reverse=True))
            candidates.extend(name for name in ('iTunesArtwork@2x', 'iTunesArtwork') if name in names)
            for name in dict.fromkeys(candidates[:20]):
                check()
                try:
                    icon = normalize_icon(read(name, MAX_INPUT))
                except (ValueError, OSError, RuntimeError, zipfile.BadZipFile):
                    continue
                check()
                if icon:
                    return icon
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        EOFError,
        OverflowError,
        RuntimeError,
        zipfile.BadZipFile,
    ):
        pass
    return None
