"""Synthetic archive safety/coverage regressions. No archived code is executed."""
import gzip
import io
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'extract'))
from bounded_reader import LIMITS, BudgetStream, LimitExceeded, isolated_read, read_archive


class ReaderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def zip(self, entries, name='sample.zip'):
        path = self.root / name
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', UserWarning)
            with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                for key, value in entries:
                    archive.writestr(key, value)
        return path

    def tar(self, entries, name='sample.tar.gz'):
        path = self.root / name
        with tarfile.open(path, 'w:gz') as archive:
            for key, value in entries:
                info = tarfile.TarInfo(key)
                if isinstance(value, bytes):
                    info.size = len(value)
                    archive.addfile(info, io.BytesIO(value))
                else:
                    info.type = value['type']
                    info.linkname = '../../outside'
                    archive.addfile(info)
        return path

    def test_zip_tar_parity_and_inert_payload(self):
        payload = b"raise RuntimeError('ARCHIVE CONTENT MUST NEVER RUN')\n"
        entries = [('root/setup.py', payload), ('root/README.md', b'description'),
                   ('root/PKG-INFO', b'metadata'), ('root/payload.bin', b'\x00\x01')]
        a = read_archive(self.zip(entries), include_text=True)
        b = read_archive(self.tar(entries), include_text=True)
        for key in ['selected_content_sha256', 'source_content_sha256', 'python_content_sha256',
                    'n_files', 'n_chars', 'text_bytes', 'selected_text_complete', 'texts']:
            self.assertEqual(a[key], b[key], key)
        self.assertEqual(a['status'], 'ok')
        self.assertEqual(b['status'], 'ok')
        self.assertEqual(a['n_files'], 3)
        self.assertEqual(a['python_files'], 1)
        self.assertEqual(a['source_files'], 2)

    def test_fingerprints_ignore_wrapper_and_order_but_preserve_multiplicity(self):
        a = read_archive(self.zip([('a/m.py', b'x=1\n'), ('a/n.py', b'y=2\n')], 'a.zip'))
        b = read_archive(self.tar([('b/n.py', b'y=2\n'), ('b/m.py', b'x=1\n')]))
        c = read_archive(self.zip([('m.py', b'x=1\n'), ('n.py', b'y=2\n'),
                                   ('copy.py', b'x=1\n')], 'c.zip'))
        self.assertEqual(a['source_content_sha256'], b['source_content_sha256'])
        self.assertNotEqual(a['source_content_sha256'], c['source_content_sha256'])

    def test_file_and_total_text_limits(self):
        path = self.zip([('large.py', b'abcde'), ('a.py', b'1234'), ('b.py', b'5678')])
        result = read_archive(path, dict(LIMITS, file_bytes=4, text_bytes=5))
        self.assertEqual([m['outcome'] for m in result['members']],
                         ['file_limit', 'accepted', 'text_budget'])
        self.assertFalse(result['selected_text_complete'])
        self.assertEqual(result['text_bytes'], 4)

    def test_traversal_duplicate_and_special_members(self):
        path = self.zip([('../outside.py', b'x'), ('/absolute.py', b'x'),
                         ('C:/drive.py', b'x'), ('back\\slash.py', b'x'),
                         ('ok.py', b'first'), ('./ok.py', b'second')])
        result = read_archive(path)
        self.assertEqual([m['outcome'] for m in result['members']],
                         ['unsafe_name'] * 4 + ['accepted', 'duplicate_name'])
        self.assertFalse(result['selected_text_complete'])
        tar = read_archive(self.tar([('link.py', {'type': tarfile.SYMTYPE}),
                                    ('hard.py', {'type': tarfile.LNKTYPE}),
                                    ('device.py', {'type': tarfile.CHRTYPE})]))
        self.assertEqual([m['outcome'] for m in tar['members']], ['special_or_link'] * 3)
        self.assertEqual(tar['n_files'], 0)
        self.assertFalse((self.root / 'outside.py').exists())

    def test_zip_symlink(self):
        path = self.root / 'symlink.zip'
        info = zipfile.ZipInfo('link.py')
        info.create_system = 3
        info.external_attr = (0o120777 << 16)
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr(info, '../../outside')
        self.assertEqual(read_archive(path)['members'][0]['outcome'], 'special_or_link')

    def test_zip_embedded_nul_is_not_silently_shortened(self):
        path = self.zip([('evil.pyZsuffix', b'x=1')])
        path.write_bytes(path.read_bytes().replace(b'evil.pyZsuffix', b'evil.py\0suffix'))
        result = read_archive(path)
        self.assertEqual(result['members'][0]['outcome'], 'unsafe_name')
        self.assertFalse(result['selected_text_complete'])
        self.assertEqual(result['n_files'], 0)
        self.assertIn('\\u0000', result['members'][0]['name_json'])

    def test_member_and_directory_preflight_limits(self):
        path = self.zip([('a.py', b'a'), ('b.py', b'b')])
        self.assertEqual(read_archive(path, dict(LIMITS, members=1))['stop_reason'], 'members')
        self.assertEqual(read_archive(path, dict(LIMITS, directory_bytes=1))['stop_reason'], 'directory_bytes')
        data = bytearray(path.read_bytes())
        offset = data.rfind(b'PK\x05\x06')
        struct.pack_into('<H', data, offset + 8, 0)
        struct.pack_into('<H', data, offset + 10, 0)
        path.write_bytes(data)
        self.assertEqual(read_archive(path)['status'], 'error')

    def test_archive_and_expansion_limits(self):
        path = self.zip([('a.py', b'x' * 1000)])
        self.assertEqual(read_archive(path, dict(LIMITS, archive_bytes=1))['stop_reason'], 'archive_bytes')
        self.assertEqual(read_archive(path, dict(LIMITS, expanded_bytes=10))['stop_reason'], 'declared_expanded_bytes')
        result = read_archive(path, dict(LIMITS, compression_ratio=1))
        self.assertEqual(result['members'][0]['outcome'], 'compression_ratio')
        tar = self.tar([('huge.bin', b'x' * 20_000), ('a.py', b'a')])
        result = read_archive(tar, dict(LIMITS, expanded_bytes=5000))
        self.assertEqual(result['status'], 'limit')
        self.assertEqual(result['stop_reason'], 'expanded_bytes')
        self.assertFalse(result['selected_text_complete'])
        budget = BudgetStream(io.BytesIO(b'123456'), 5)
        with self.assertRaises(LimitExceeded):
            budget.read(100)

    def test_decoding_counts_only_inserted_replacement_characters(self):
        result = read_archive(self.zip([('a.py', '\ufffd'.encode() + b'\xff')]))
        self.assertEqual(result['replacement_chars'], 1)
        self.assertTrue(result['members'][0]['invalid_utf8'])
        self.assertEqual(result['n_chars'], 2)

    def test_no_text_and_unsupported_formats(self):
        self.assertEqual(read_archive(self.zip([]))['no_text_reason'], 'no_non_directory_members')
        result = read_archive(self.zip([('binary.bin', b'\x00')], 'binary.zip'))
        self.assertEqual(result['no_text_reason'], 'no_selected_files')
        self.assertIsNone(result['source_content_sha256'])
        path = self.root / 'bad.tar.gz'
        path.write_bytes(b'not an archive')
        self.assertEqual(read_archive(path)['status'], 'error')

    def test_magic_detection_and_truncated_gzip(self):
        path = self.tar([('a.py', b'x=1')], 'wrong.zip')
        self.assertEqual(read_archive(path)['format'], 'tar.gz')
        path.write_bytes(path.read_bytes()[:-8])
        self.assertEqual(read_archive(path)['status'], 'error')

    def test_concatenated_tar_members_are_not_silently_omitted(self):
        def blob(name):
            stream = io.BytesIO()
            with tarfile.open(fileobj=stream, mode='w') as archive:
                info = tarfile.TarInfo(name)
                info.size = 3
                archive.addfile(info, io.BytesIO(b'x=1'))
            return stream.getvalue()

        path = self.root / 'concatenated.tar.gz'
        path.write_bytes(gzip.compress(blob('first.py') + blob('second.py')))
        result = read_archive(path)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['n_files'], 2)
        self.assertTrue(result['selected_text_complete'])

    def test_corrupt_zip_member_does_not_produce_complete_fingerprint(self):
        path = self.root / 'corrupt.zip'
        with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_STORED) as archive:
            archive.writestr('a.py', b'unique-content')
        path.write_bytes(path.read_bytes().replace(b'unique-content', b'broken-content'))
        result = read_archive(path)
        self.assertEqual(result['status'], 'error')
        self.assertFalse(result['selected_text_complete'])
        self.assertIsNone(result['source_content_sha256'])

    def test_corrupt_tar_header_is_not_skipped_as_padding(self):
        path = self.tar([('a.py', b'x=1')])
        data = bytearray(gzip.decompress(path.read_bytes()))
        data[0] ^= 1  # Change a name without updating the header checksum.
        path.write_bytes(gzip.compress(data))
        result = read_archive(path)
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['error_type'], 'ReadError')
        self.assertFalse(result['selected_text_complete'])

    def test_tar_member_count_and_long_names(self):
        result = read_archive(self.tar([('a.py', b'a'), ('b.py', b'b')]), dict(LIMITS, members=1))
        self.assertEqual(result['stop_reason'], 'members')
        result = read_archive(self.zip([('very_long_name.py', b'a')]), dict(LIMITS, name_chars=4))
        self.assertFalse(result['selected_text_complete'])

    def test_worker_isolation_and_parent_timeout(self):
        path = self.zip([('a.py', b'never executed')])
        self.assertEqual(isolated_read(path)['status'], 'ok')
        self.assertEqual(isolated_read(path, dict(LIMITS, wall_seconds=.00001))['status'], 'timeout')

    @unittest.skipUnless(shutil.which('zip'), 'Synthetic ZipCrypto fixture needs system zip')
    def test_password_protected_zip(self):
        text = self.root / 'a.py'
        text.write_bytes(b'pass # inert fixture')
        path = self.root / 'encrypted.zip'
        subprocess.run(['zip', '-q', '-j', '-P', 'infected', str(path), str(text)],
                       check=True, timeout=5)
        result = isolated_read(path)
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['n_files'], 1)


if __name__ == '__main__':
    unittest.main()
