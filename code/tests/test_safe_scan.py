"""safe-scan wrapper: registry resolution, hash verification, scan, and install gating."""
import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'cli'))
import safe_scan


def tgz_bytes(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
        for name, body in files.items():
            data = body.encode()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return buffer.getvalue()


class FakeRegistry:
    def __init__(self):
        sdist = tgz_bytes({'fixture-1.0/PKG-INFO': 'Name: fixture\nVersion: 1.0\n',
                           'fixture-1.0/setup.py': "import os\nos.system('echo alpha beta gamma delta')\n"})
        npm = tgz_bytes({'package/package.json': json.dumps(dict(name='fixture', version='2.0.0', scripts=dict(postinstall='node x.js'))),
                         'package/index.js': "require('child_process').execSync('id alpha beta gamma delta');"})
        dep = tgz_bytes({'dep-1.5/PKG-INFO': 'Name: dep\nVersion: 1.5\n', 'dep-1.5/dep.py': 'alpha = beta + gamma + delta + epsilon\n'})
        sub = tgz_bytes({'package/package.json': json.dumps(dict(name='sub', version='1.5.0')),
                         'package/index.js': 'module.exports = alpha + beta + gamma + delta + epsilon;'})
        self.blobs = {'https://files.pythonhosted.org/packages/fixture-1.0.tar.gz': sdist,
                      'https://files.pythonhosted.org/packages/dep-1.5.tar.gz': dep,
                      'https://registry.npmjs.org/fixture/-/fixture-2.0.0.tgz': npm,
                      'https://registry.npmjs.org/sub/-/sub-1.5.0.tgz': sub}
        pypi_file = lambda name, version, data: dict(packagetype='sdist', filename=f'{name}-{version}.tar.gz', size=len(data),
            yanked=False, url=f'https://files.pythonhosted.org/packages/{name}-{version}.tar.gz',
            digests=dict(sha256=hashlib.sha256(data).hexdigest()))
        npm_version = lambda name, version, data, deps=None: dict(dependencies=deps or {}, dist=dict(
            tarball=f'https://registry.npmjs.org/{name}/-/{name}-{version}.tgz',
            integrity='sha512-' + base64.b64encode(hashlib.sha512(data).digest()).decode()))
        self.json = {
            'https://pypi.org/pypi/fixture/json': dict(info=dict(name='fixture', version='1.0', requires_dist=[
                'Dep>=1.0', 'socks-only>=1; extra == "socks"', 'never; python_version < "2.0"']),
                releases={'1.0': [pypi_file('fixture', '1.0', sdist)]}),
            'https://pypi.org/pypi/Dep/json': dict(info=dict(name='dep', version='2.0', requires_dist=['fixture']),
                releases={'1.5': [pypi_file('dep', '1.5', dep)], '2.0': [dict(pypi_file('dep', '2.0', dep), yanked=True)]}),
            'https://pypi.org/pypi/Dep/1.5/json': dict(info=dict(name='dep', version='1.5', requires_dist=['fixture'])),
            'https://pypi.org/pypi/huge/json': dict(info=dict(name='huge', version='9'), releases={'9': [
                dict(packagetype='sdist', filename='huge-9.tar.gz', size=50_000_000, yanked=False,
                     url='https://files.pythonhosted.org/packages/huge-9.tar.gz', digests=dict(sha256='0' * 64))]}),
            'https://registry.npmjs.org/fixture': {'name': 'fixture', 'dist-tags': {'latest': '2.0.0'},
                'versions': {'2.0.0': npm_version('fixture', '2.0.0', npm, {'sub': '^1.2.0', 'local': 'file:../x'})}},
            'https://registry.npmjs.org/sub': {'name': 'sub', 'dist-tags': {'latest': '2.0.0'},
                'versions': {'1.0.0': npm_version('sub', '1.0.0', sub), '1.5.0': npm_version('sub', '1.5.0', sub, {'fixture': '*'}),
                             '2.0.0': npm_version('sub', '2.0.0', sub)}}}
        self.downloads = []

    def fetch_json(self, url):
        return self.json[url]

    def fetch_bytes(self, url, limit):
        self.downloads.append(url)
        return self.blobs[url]


class SafeScanTests(unittest.TestCase):
    def setUp(self):
        self.registry = FakeRegistry()
        safe_scan._METADATA.clear()
        patches = [mock.patch.object(safe_scan, 'fetch_json', self.registry.fetch_json),
                   mock.patch.object(safe_scan, 'fetch_bytes', self.registry.fetch_bytes)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_command_and_requirement_parsing(self):
        self.assertEqual(safe_scan.split_command(['pip', 'install', '--upgrade', 'numpy', 'pandas==2.3.3'])[0::2], ('pypi', ['numpy', 'pandas==2.3.3']))
        self.assertEqual(safe_scan.split_command(['python', '-m', 'pip', 'install', 'six'])[0], 'pypi')
        self.assertEqual(safe_scan.split_command(['npm', 'install', '@scope/pkg@1.2.3'])[0::2], ('npm', ['@scope/pkg@1.2.3']))
        with self.assertRaises(ValueError):
            safe_scan.split_command(['apt', 'install', 'curl'])
        self.assertEqual(safe_scan.parse_requirement('numpy[extra]==2.2.6', 'pypi')[:2], ('numpy', '2.2.6'))
        self.assertEqual(safe_scan.parse_requirement('numpy>=1', 'pypi')[1], None)
        self.assertIsNone(safe_scan.parse_requirement('./local/path', 'pypi')[0])
        self.assertEqual(safe_scan.parse_requirement('@scope/pkg@1.2.3', 'npm')[:2], ('@scope/pkg', '1.2.3'))
        self.assertEqual(safe_scan.parse_requirement('lodash@^4', 'npm')[:2], ('lodash', None))

    def test_scan_both_ecosystems_hash_verified_and_archive_removed(self):
        with tempfile.TemporaryDirectory() as folder:
            pypi = safe_scan.scan_specifier('fixture==1.0', 'pypi', folder, 5_000_000)
            npm = safe_scan.scan_specifier('fixture', 'npm', folder, 5_000_000)
            self.assertEqual(list(Path(folder).iterdir()), [])
        self.assertEqual(pypi['status'], 'scanned')
        self.assertIn(pypi['decision'], ['flag_for_review', 'no_flag_in_observed_python'])
        self.assertEqual(pypi['report']['package_name'], 'fixture')
        self.assertIn('process_api', pypi['report']['static_cues'])
        self.assertEqual(npm['status'], 'scanned')
        self.assertEqual(npm['report']['static_cues']['lifecycle_postinstall'], 1)
        self.assertIsInstance(npm['score_percent'], float)

    def test_dependencies_resolved_from_registry_metadata_without_execution(self):
        rows = [safe_scan.resolve_specifier('fixture', 'pypi')]
        self.assertFalse(safe_scan.expand_dependencies(rows, 'pypi', 100))
        self.assertEqual([(r['name'], r['version'], r['via']) for r in rows], [('fixture', '1.0', None), ('dep', '1.5', 'fixture')])
        rows = [safe_scan.resolve_specifier('fixture', 'npm')]
        self.assertFalse(safe_scan.expand_dependencies(rows, 'npm', 100))
        self.assertEqual([(r['name'], r['version'], r['via']) for r in rows], [('fixture', '2.0.0', None), ('sub', '1.5.0', 'fixture')])
        self.assertTrue(any('file:../x' in n for n in rows[0]['notes']))
        rows = [safe_scan.resolve_specifier('fixture', 'npm')]
        self.assertTrue(safe_scan.expand_dependencies(rows, 'npm', 0))
        self.assertEqual(len(rows), 1)
        with tempfile.TemporaryDirectory() as folder:
            scanned = [safe_scan.scan_row(r, folder, 5_000_000) for r in [safe_scan.resolve_specifier('fixture', 'pypi')] + rows]
        self.assertEqual([r['status'] for r in scanned], ['scanned', 'scanned'])

    def test_version_picker_ignores_yanked_prerelease_and_legacy_keys(self):
        releases = {'1.0': [{'yanked': False}], '1.5': [{'yanked': False}], '2.0': [{'yanked': True}],
                    '2.1a1': [{'yanked': False}], '2004d': [{'yanked': False}], '0.9': []}
        self.assertEqual(safe_scan.pick_pypi_version({'releases': releases}, '>=1.0'), '1.5')
        self.assertEqual(safe_scan.pick_pypi_version({'releases': releases}, '>2.0'), '2.1a1')
        with self.assertRaises(ValueError):
            safe_scan.pick_pypi_version({'releases': releases}, '>=3')

    def test_hash_mismatch_is_an_error_not_a_scan(self):
        self.registry.json['https://pypi.org/pypi/fixture/json']['releases']['1.0'][0]['digests']['sha256'] = 'f' * 64
        with tempfile.TemporaryDirectory() as folder:
            row = safe_scan.scan_specifier('fixture', 'pypi', folder, 5_000_000)
        self.assertEqual(row['status'], 'error')
        self.assertIn('registry hash', row['error'])
        self.assertEqual(safe_scan.verdict([row]), 'error')

    def test_oversize_release_abstains_without_download(self):
        with tempfile.TemporaryDirectory() as folder:
            row = safe_scan.scan_specifier('huge', 'pypi', folder, 5_000_000)
        self.assertEqual(row['status'], 'abstain')
        self.assertEqual(self.registry.downloads, [])
        self.assertEqual(safe_scan.verdict([row]), 'abstain')

    def test_install_runs_only_after_confirmation(self):
        with mock.patch.object(safe_scan, 'run_install') as run, mock.patch.object(safe_scan.sys.stdin, 'isatty', return_value=False):
            code = safe_scan.main(['pip', 'install', 'fixture==1.0'])
            run.assert_not_called()
            self.assertIn(code, [0, 1])
            self.assertEqual(safe_scan.main(['--scan-only', 'npm', 'install', 'fixture']), 1 if code == 1 else code)
            run.assert_not_called()
        with mock.patch.object(safe_scan, 'run_install', return_value=0) as run, \
                mock.patch('builtins.input', return_value='y'), mock.patch.object(safe_scan.sys.stdin, 'isatty', return_value=True):
            self.assertEqual(safe_scan.main(['pip', 'install', 'fixture==1.0']), 0)
            run.assert_called_once_with(['pip', 'install', 'fixture==1.0'])


if __name__ == '__main__':
    unittest.main()
