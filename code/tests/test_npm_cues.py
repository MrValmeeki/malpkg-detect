"""npm review cues: isolated, lexical, presentation-only; never executed or modeled."""
import io
import json
from pathlib import Path
import random
import string
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
sys.path.insert(0, str(ROOT / 'cli'))
from npm_cues import inspect_text, isolated_cues, MAX_SIGNALS
import detect_npm
from detect import scan


def write_tgz(path, files):
    with tarfile.open(path, 'w:gz') as archive:
        for name, body in files.items():
            data = body.encode()
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))


class NpmCueTests(unittest.TestCase):
    def test_cues_have_line_evidence_and_no_source_bodies(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sentinel = root / 'NEVER_CREATE'
            fixture = root / 'archive.tgz'
            code = '\n'.join([
                "const cp = require('child_process');",
                f"cp.execSync('touch {sentinel}');",
                "fetch('https://example.invalid/collect');",
                "eval(atob('aGk='));",
                "const m = require(moduleName);",
                "const home = process.env.HOME;",
                f"require('fs').writeFileSync('{sentinel}', 'x');",
                "const blob = '" + 'Q' * 250 + "';",
                "const safe = require('path');",
            ])
            write_tgz(fixture, {'package/index.js': code, 'package/README.md': 'eval( should not count outside code',
                                'package/package.json': json.dumps(dict(name='fixture', version='1.0.0'))})
            result = isolated_cues(fixture)
            self.assertEqual(result['status'], 'ok')
            self.assertFalse(sentinel.exists())
            self.assertEqual(result['files_scanned'], 1)
            lines = {(s['tag'], s['line']) for s in result['files'][0]['signals']}
            self.assertEqual(lines, {('process_api', 1), ('process_api', 2), ('network_api', 3), ('url_literal', 3),
                                     ('dynamic_code_api', 4), ('decode_api', 4), ('dynamic_import_api', 5),
                                     ('environment_api', 6), ('file_write_mode_literal', 7),
                                     ('long_base64_alphabet_literal', 8)})
            serialized = json.dumps(result)
            for secret in ['execSync', 'example.invalid', 'QQQQ', str(sentinel), 'moduleName']:
                self.assertNotIn(secret, serialized)

    def test_signal_cap_and_bounded_runtime_on_large_encoded_text(self):
        signals, truncated = inspect_text('\n'.join(['eval(x)'] * (MAX_SIGNALS + 5)))
        self.assertEqual(len(signals), MAX_SIGNALS)
        self.assertTrue(truncated)
        signals, _ = inspect_text('A' * 290_000)
        self.assertEqual(signals, [])
        signals, _ = inspect_text('"' + 'A' * 290_000 + '"')
        self.assertEqual([s['tag'] for s in signals], ['long_base64_alphabet_literal'])
        with tempfile.TemporaryDirectory() as folder:
            fixture = Path(folder) / 'large.tgz'
            # Poorly compressible so the reader's compression-ratio guard does not trigger.
            blob = ''.join(random.Random(0).choices(string.ascii_letters + string.digits + '+/', k=250_000))
            write_tgz(fixture, {'package/blob.js': 'x = "' + blob + '";'})
            self.assertEqual(isolated_cues(fixture)['status'], 'ok')
            write_tgz(fixture.with_name('many.tgz'), {'package/a.js': '\n'.join(['eval(x)'] * (MAX_SIGNALS + 5))})
            capped = scan(fixture.with_name('many.tgz'), ecosystem='npm')
            self.assertEqual(capped['static_cues']['dynamic_code_api'], MAX_SIGNALS)
            self.assertIn('lower bounds', capped['summary']['count_note'])
            self.assertEqual(isolated_cues(fixture, wall_seconds=.00001)['status'], 'timeout')

    def test_scan_shows_npm_locations_and_survives_cue_worker_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            fixture = root / 'archive.tgz'
            write_tgz(fixture, {'package/index.js': "const cp = require('child_process'); cp.execSync('id alpha beta gamma');",
                                'package/package.json': json.dumps(dict(name='fixture', version='1.0.0',
                                                                        scripts=dict(postinstall='node index.js')))})
            result = scan(fixture, ecosystem='npm')
            self.assertEqual(result['review_cue_scan']['status'], 'ok')
            self.assertEqual(result['static_cues']['lifecycle_postinstall'], 1)
            self.assertEqual(result['static_cues']['process_api'], 2)
            cue = next(c for c in result['summary']['observed_indicators'] if c['tag'] == 'process_api')
            self.assertEqual(cue['locations'][0]['file_json'], '"package/index.js"')
            self.assertEqual(cue['locations'][0]['line'], 1)
            with mock.patch.object(detect_npm, 'isolated_cues', return_value=dict(status='timeout', inspection_version='x', files=[], cue_counts={})):
                degraded = scan(fixture, ecosystem='npm')
            self.assertEqual(degraded['review_cue_scan']['status'], 'timeout')
            self.assertEqual(degraded['model_score'], result['model_score'])
            self.assertEqual(degraded['decision'], result['decision'])
            self.assertEqual(degraded['static_cues'], {'lifecycle_postinstall': 1})
            self.assertEqual(degraded['model_sha256'], result['model_sha256'])


if __name__ == '__main__':
    unittest.main()
