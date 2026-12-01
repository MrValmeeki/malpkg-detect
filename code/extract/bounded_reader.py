"""In-memory static ZIP/TAR reader. No extraction, imports, or execution of samples.

The CLI worker is intended to be called with a parent wall-clock timeout.
Use read_archive() for trusted synthetic fixtures; use isolated_read() for samples.
"""
import codecs
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import resource
import struct
import subprocess
import sys
import tarfile
import zipfile

POLICY_VERSION = 'static-reader-v3'
LIMITS = dict(archive_bytes=5_000_000, file_bytes=300_000, text_bytes=3_000_000,
              expanded_bytes=30_000_000, members=5_000, directory_bytes=2_000_000,
              name_chars=1024, compression_ratio=200, wall_seconds=15,
              cpu_seconds=10, memory_bytes=512 * 1024 * 1024)
TEXT_EXT = {'.py', '.txt', '.cfg', '.toml', '.json', '.md', '.rst', '.ini',
            '.yml', '.yaml', '.sh', '.js'}
TEXT_NAMES = {'PKG-INFO', 'METADATA', 'setup.py', 'setup.cfg', 'pyproject.toml'}


class LimitExceeded(Exception):
    pass


class StrictTarInfo(tarfile.TarInfo):
    """Allow zero padding, but never let ignore_zeros suppress broken headers."""
    @classmethod
    def fromtarfile(cls, archive):
        try:
            return super().fromtarfile(archive)
        except (tarfile.InvalidHeaderError, tarfile.TruncatedHeaderError) as error:
            raise tarfile.ReadError('invalid or truncated TAR header') from error


class BudgetStream:
    """Bound every decompressed read, including skipped TAR bodies and headers."""
    def __init__(self, stream, limit):
        self.stream, self.limit, self.consumed = stream, limit, 0
        self.tail = b''

    def read(self, size=-1):
        if size < 0:
            size = self.limit - self.consumed + 1
        data = self.stream.read(min(size, self.limit - self.consumed + 1))
        self.consumed += len(data)
        self.tail = (self.tail + data)[-1024:]
        if self.consumed > self.limit:
            raise LimitExceeded('expanded_bytes')
        return data


def safe_name(name, limit):
    if len(name) > limit or '\x00' in name or '\\' in name:
        return None
    path = PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or re.match(r'^[A-Za-z]:', name):
        return None
    canonical = str(path)
    return canonical if canonical not in ('', '.') else None


def zip_preflight(stream, size, limits):
    """Bound central-directory allocation before ZipFile parses entries.

    Deliberately reject ZIP64/multidisk archives rather than infer safe limits.
    """
    stream.seek(max(0, size - 65_557))
    tail = stream.read(65_557)
    pos = tail.rfind(b'PK\x05\x06')
    if pos < 0 or len(tail) - pos < 22:
        raise zipfile.BadZipFile('missing end record')
    _, disk, start_disk, disk_count, count, length, offset, comment = struct.unpack(
        '<4s4H2LH', tail[pos:pos + 22])
    if pos + 22 + comment != len(tail):
        raise zipfile.BadZipFile('ambiguous end record')
    if disk or start_disk or disk_count != count:
        raise LimitExceeded('multidisk_zip')
    if count == 65535 or length == 0xffffffff or offset == 0xffffffff:
        raise LimitExceeded('zip64_not_supported')
    if count > limits['members']:
        raise LimitExceeded('members')
    if length > limits['directory_bytes']:
        raise LimitExceeded('directory_bytes')
    # zipfile can adjust its central directory offset for prepended data. Require
    # the simple layout here to prevent a forged EOCD bypassing the size check.
    end_position = size - len(tail) + pos
    if offset + length != end_position:
        raise zipfile.BadZipFile('noncanonical central directory layout')
    stream.seek(offset)
    directory = stream.read(length)
    cursor, actual = 0, 0
    while cursor < length:
        if cursor + 46 > length or directory[cursor:cursor + 4] != b'PK\x01\x02':
            raise zipfile.BadZipFile('invalid central directory')
        names, extra, comments = struct.unpack_from('<3H', directory, cursor + 28)
        if names > limits['name_chars'] * 4:
            raise LimitExceeded('name_bytes')
        cursor += 46 + names + extra + comments
        actual += 1
        if actual > limits['members']:
            raise LimitExceeded('members')
    if cursor != length or actual != count:
        raise zipfile.BadZipFile('central directory count mismatch')
    stream.seek(0)


def multiset_hash(hashes):
    """Length-framed multiset of SHA-256 bytes; ignores filenames and order."""
    if not hashes:
        return None
    digest = hashlib.sha256()
    digest.update(b'static-reader-v1:raw-content-multiset\0')
    digest.update(len(hashes).to_bytes(8, 'big'))
    for value in sorted(hashes):
        digest.update(bytes.fromhex(value))
    return digest.hexdigest()


def read_archive(path, limits=None, include_text=False):
    """Return coverage and member fingerprints. Text is opt-in and memory-only.

    Fingerprints describe the accepted subset, never an entire archive. Regular
    selected files over limits are skipped whole, not truncated silently.
    """
    limits = dict(LIMITS if limits is None else limits)
    result = dict(policy_version=POLICY_VERSION, status='ok', format='unknown',
                  stop_reason=None, error_type=None, members=[], text_bytes=0,
                  n_chars=0, replacement_chars=0, expanded_bytes_observed=0)
    seen, texts, expanded = set(), {}, 0

    def accept(name, size, kind, opener, compressed_size=None):
        nonlocal expanded
        if len(result['members']) >= limits['members']:
            raise LimitExceeded('members')
        canonical = safe_name(name, limits['name_chars'])
        base = PurePosixPath(canonical or '').name
        selected = base in TEXT_NAMES or PurePosixPath(base).suffix.lower() in TEXT_EXT
        item = dict(name_json=json.dumps(name[:limits['name_chars']], ensure_ascii=True),
                    name_truncated=len(name) > limits['name_chars'],
                    declared_bytes=size, selected=selected, outcome=None, read_bytes=0,
                    raw_sha256=None, text_sha256=None, n_chars=0,
                    replacement_chars=0, invalid_utf8=False, is_python=base.lower().endswith('.py'),
                    is_metadata=base in {'PKG-INFO', 'METADATA'})
        result['members'].append(item)
        if canonical is None:
            item['outcome'] = 'unsafe_name'
        elif canonical in seen:
            item['outcome'] = 'duplicate_name'
        else:
            seen.add(canonical)
            if kind != 'regular':
                item['outcome'] = kind
            elif not selected:
                item['outcome'] = 'unselected_extension'
            elif size < 0:
                raise ValueError('negative file size')
            elif size > limits['file_bytes']:
                item['outcome'] = 'file_limit'
            elif result['text_bytes'] + size > limits['text_bytes']:
                item['outcome'] = 'text_budget'
            elif compressed_size is not None and size > limits['compression_ratio'] * max(1, compressed_size):
                item['outcome'] = 'compression_ratio'
            elif expanded + size > limits['expanded_bytes']:
                raise LimitExceeded('expanded_bytes')
            else:
                item['outcome'] = 'read_error'
                with opener() as member:
                    data = member.read(min(size + 1, limits['file_bytes'] + 1))
                expanded += len(data)
                if len(data) != size:
                    raise ValueError('member size mismatch')
                try:
                    text = data.decode('utf-8', errors='strict')
                except UnicodeDecodeError:
                    item['invalid_utf8'] = True
                    inserted = 0

                    def replacement(error):
                        nonlocal inserted
                        inserted += 1
                        return '\ufffd', error.end

                    codecs.register_error('malpkg_count_replacements', replacement)
                    text = data.decode('utf-8', errors='malpkg_count_replacements')
                replacements = inserted if item['invalid_utf8'] else 0
                item.update(outcome='accepted', read_bytes=len(data),
                            raw_sha256=hashlib.sha256(data).hexdigest(),
                            text_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
                            n_chars=len(text), replacement_chars=replacements)
                result['text_bytes'] += len(data)
                result['n_chars'] += len(text)
                result['replacement_chars'] += replacements
                if include_text:
                    texts[canonical] = text

    try:
        size = Path(path).stat().st_size
        if size > limits['archive_bytes']:
            raise LimitExceeded('archive_bytes')
        with open(path, 'rb') as raw:
            magic = raw.read(4)
            raw.seek(0)
            if magic.startswith((b'PK\x03\x04', b'PK\x05\x06')):
                result['format'] = 'zip'
                zip_preflight(raw, size, limits)
                with zipfile.ZipFile(raw) as archive:
                    infos = archive.infolist()
                    if sum(i.file_size for i in infos) > limits['expanded_bytes']:
                        raise LimitExceeded('declared_expanded_bytes')
                    for info in infos:
                        mode = info.external_attr >> 16
                        file_type = mode & 0o170000
                        kind = 'directory' if info.is_dir() or file_type == 0o040000 else 'regular'
                        if file_type not in (0, 0o100000, 0o040000):
                            kind = 'special_or_link'
                        # ZipInfo.filename drops everything after a NUL; validate
                        # orig_filename so that ambiguity cannot look complete.
                        accept(info.orig_filename, info.file_size, kind,
                               lambda i=info: archive.open(i, pwd=b'infected'), info.compress_size)
            else:
                # TAR magic is checked before tarfile parses variable-size metadata.
                compressed = magic.startswith(b'\x1f\x8b')
                stream = gzip.GzipFile(fileobj=raw) if compressed else raw
                try:
                    budget = BudgetStream(stream, min(limits['expanded_bytes'],
                                                      max(1, size) * limits['compression_ratio']))
                    first = budget.read(512)
                    if len(first) != 512 or (first[257:262] != b'ustar' and first != bytes(512)):
                        raise ValueError('unsupported archive format')
                    result['format'] = 'tar.gz' if compressed else 'tar'

                    class Replay:
                        def __init__(self):
                            self.prefix = io.BytesIO(first)

                        def read(self, count):
                            prefix = self.prefix.read(count)
                            return prefix + budget.read(count - len(prefix)) if len(prefix) < count else prefix

                    # Continue through padding/end markers, so concatenated TAR
                    # streams cannot hide selected files after an early marker.
                    with tarfile.open(fileobj=Replay(), mode='r|', ignore_zeros=True,
                                      tarinfo=StrictTarInfo) as archive:
                        for info in archive:
                            kind = 'regular' if info.isfile() and not info.issparse() else (
                                'directory' if info.isdir() else 'special_or_link')
                            accept(info.name, info.size, kind, lambda i=info: archive.extractfile(i))
                    # Validate gzip trailers and require the standard TAR zero-block
                    # terminator. Draining is subject to the same expansion budget.
                    while budget.read(65_536):
                        pass
                    if len(budget.tail) < 1024 or budget.tail != bytes(1024):
                        raise ValueError('missing TAR zero-block terminator')
                finally:
                    if 'budget' in locals():
                        result['expanded_bytes_observed'] = budget.consumed
                    if compressed:
                        stream.close()
    except LimitExceeded as error:
        result.update(status='limit', stop_reason=str(error))
    except Exception as error:
        result.update(status='error', error_type=type(error).__name__)
    if result['format'] == 'zip':
        result['expanded_bytes_observed'] = expanded
    accepted = [m for m in result['members'] if m['outcome'] == 'accepted']
    source = [m for m in accepted if not m['is_metadata']]
    python = [m for m in accepted if m['is_python']]
    unsafe = {'unsafe_name', 'duplicate_name', 'special_or_link'}
    result['selected_text_complete'] = result['status'] == 'ok' and not any(
        (m['selected'] and m['outcome'] != 'accepted' and m['outcome'] != 'directory')
        or m['outcome'] in unsafe for m in result['members'])
    result.update(n_files=len(accepted), source_files=len(source), python_files=len(python),
                  source_chars=sum(m['n_chars'] for m in source),
                  python_chars=sum(m['n_chars'] for m in python),
                  selected_content_sha256=multiset_hash([m['raw_sha256'] for m in accepted]),
                  source_content_sha256=multiset_hash([m['raw_sha256'] for m in source]),
                  python_content_sha256=multiset_hash([m['raw_sha256'] for m in python]))
    result['no_text_reason'] = None
    if not result['n_chars']:
        result['no_text_reason'] = ('reader_incomplete' if result['status'] != 'ok' else
            'no_non_directory_members' if not any(m['outcome'] != 'directory' for m in result['members']) else
            'no_selected_files' if not any(m['selected'] for m in result['members']) else
            'empty_selected_text' if accepted else 'all_selected_files_skipped')
    if include_text:
        result['texts'] = texts
    return result


def isolated_read(path, limits=None):
    limits = dict(LIMITS if limits is None else limits)
    try:
        process = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                  '--worker', str(Path(path).resolve()), json.dumps(limits)],
                                 capture_output=True, text=True, timeout=limits['wall_seconds'])
    except subprocess.TimeoutExpired:
        return dict(status='timeout', stop_reason='wall_seconds', members=[],
                    selected_text_complete=False)
    if process.returncode:
        return dict(status='worker_error', stop_reason=f'exit_{process.returncode}',
                    members=[], selected_text_complete=False)
    return json.loads(process.stdout)


if __name__ == '__main__':
    if len(sys.argv) != 4 or sys.argv[1] != '--worker':
        raise SystemExit('Use the preprocessing driver; worker requires path and JSON limits')
    policy = json.loads(sys.argv[3])
    resource.setrlimit(resource.RLIMIT_AS, (policy['memory_bytes'], policy['memory_bytes']))
    resource.setrlimit(resource.RLIMIT_CPU, (policy['cpu_seconds'], policy['cpu_seconds']))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    os.umask(0o077)
    print(json.dumps(read_archive(sys.argv[2], policy), ensure_ascii=True))
