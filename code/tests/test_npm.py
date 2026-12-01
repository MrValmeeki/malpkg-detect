import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
from inspect_npm import isolated_inspect
from collect_extension import verify_npm_bytes, choose_release


class NpmTests(unittest.TestCase):
    def test_static_js_cjs_and_lifecycle_are_observed_but_never_run(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sentinel = root / 'NEVER_CREATE'
            fixture = root / 'archive.tgz'
            files = {'package/index.cjs': f"require('fs').writeFileSync({str(sentinel)!r}, 'bad');",
                     'package/module.mjs': 'export const alpha = function beta(gamma) { return gamma + 1; };',
                     'package/package.json': json.dumps(dict(name='fixture', scripts=dict(postinstall=f'touch {sentinel}')))}
            with tarfile.open(fixture, 'w:gz') as archive:
                for name, body in files.items():
                    data = body.encode()
                    member = tarfile.TarInfo(name)
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))
            result = isolated_inspect(fixture)
            self.assertEqual(result['status'], 'ok')
            self.assertTrue(result['selected_text_complete'])
            self.assertGreater(result['view']['shingle_count'], 0)
            self.assertEqual(result['cues'], {'lifecycle_postinstall': 1})
            self.assertFalse(sentinel.exists())
            self.assertNotIn('writeFileSync', json.dumps(result))

    def test_invalid_manifest_and_limits_explicit(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder) / 'archive.zip'
            with zipfile.ZipFile(fixture, 'w') as stream:
                stream.writestr('package/package.json', '{broken')
                stream.writestr('package/main.js', 'alpha beta gamma delta epsilon zeta')
            result = isolated_inspect(fixture)
            self.assertEqual(result['invalid_root_manifests'], 1)
            self.assertEqual(isolated_inspect(fixture, wall_seconds=.00001)['status'], 'timeout')

    def test_provider_wrapper_does_not_hide_root_lifecycle_scripts(self):
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder) / 'archive.zip'
            with zipfile.ZipFile(fixture, 'w') as stream:
                stream.writestr('var/tmp/wrapper/package_info-fixture.json', '{"private_provider_label":"malicious"}')
                stream.writestr('var/tmp/wrapper/package/package.json', json.dumps(dict(scripts=dict(postinstall='node alpha beta gamma delta epsilon'))))
                stream.writestr('var/tmp/wrapper/package/node_modules/dep/package.json', json.dumps(dict(scripts=dict(preinstall='not a root script'))))
            result = isolated_inspect(fixture)
            self.assertEqual(result['root_manifests'], 1)
            self.assertEqual(result['cues'], {'lifecycle_postinstall': 1})
            self.assertGreater(result['view']['shingle_count'], 0)
            other = Path(folder) / 'other.zip'
            with zipfile.ZipFile(fixture) as source, zipfile.ZipFile(other, 'w') as destination:
                for member in source.infolist():
                    data = source.read(member)
                    if 'package_info-' in member.filename:
                        data = b'{"private_provider_label":"clean","unrelated_registry_metadata":true}'
                    destination.writestr(member.filename, data)
            changed = isolated_inspect(other)
            self.assertEqual(result['view'], changed['view'])
            self.assertEqual(result['code_content_sha256'], changed['code_content_sha256'])

    def test_registry_integrity_requires_correct_sha512(self):
        data = b'inert archive bytes'
        integrity = 'sha512-' + base64.b64encode(hashlib.sha512(data).digest()).decode()
        self.assertEqual(verify_npm_bytes(data, {'integrity': integrity}), (True, 'sha512_sri'))
        self.assertFalse(verify_npm_bytes(data + b'x', {'integrity': integrity})[0])
        self.assertFalse(verify_npm_bytes(data, {})[0])

    def test_release_policy_uses_assigned_year_not_future_or_deprecated_versions(self):
        import random
        metadata = dict(time={'1': '2025-02-01', '2': '2026-09-01'},
                        versions={'1': {'dist': {'tarball': 'https://registry.npmjs.org/a.tgz'}},
                                  '2': {'dist': {'tarball': 'https://registry.npmjs.org/b.tgz'}}})
        self.assertEqual(choose_release('npm', metadata, 2025, random.Random(0))[0], '1')
        self.assertIsNone(choose_release('npm', metadata, 2026, random.Random(0)))


if __name__ == '__main__':
    unittest.main()
