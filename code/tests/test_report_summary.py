"""User-facing summaries without changing inference or executing package metadata."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'cli'))
from report_summary import add_summary, format_summary, filename_identity, package_identity
from detect import scan


class SummaryTests(unittest.TestCase):
    def test_score_is_percent_not_calibrated_probability_and_threshold_can_be_below_half(self):
        original = dict(decision='flag_for_review', model_score=.4586775, threshold=.3411169,
                        reason='Original reason', static_cues={'process_api': 3, 'network_api': 1, 'packaging_setup_api': 1})
        result = add_summary(dict(original), 'unused.zip', 'pypi',
            identity={'package_name': 'adanbu', 'package_version': '92.6',
                      'identity_source': 'package_metadata', 'identity_note': 'Unverified metadata claim.'})
        for key, value in original.items():
            self.assertEqual(result[key], value)
        summary = result['summary']
        self.assertEqual(summary['maliciousness_score_percent'], 45.87)
        self.assertEqual(summary['review_threshold_percent'], 34.11)
        self.assertIn('not a verified probability', summary['score_note'])
        self.assertIn('at or above', summary['decision_explanation'])
        self.assertEqual({c['tag'] for c in summary['observed_indicators']}, {'process_api', 'network_api', 'packaging_setup_api'})
        self.assertIn('not proof', format_summary(result))

    def test_abstention_has_no_invented_likelihood(self):
        result = add_summary(dict(decision='abstain', model_score=None, threshold=.3,
            reason='No usable code', static_cues={}), 'empty.zip', 'pypi',
            identity={'package_name': 'empty', 'identity_note': 'Filename estimate'})
        self.assertIsNone(result['summary']['maliciousness_score_percent'])
        self.assertIn('No usable code', format_summary(result))
        self.assertIn('Unavailable', format_summary(result))

    def test_no_flag_is_not_a_safety_verdict(self):
        result = add_summary(dict(decision='no_flag_in_observed_python', model_score=.1, threshold=.3,
            reason='original', static_cues={}), 'plain.zip', 'pypi',
            identity={'package_name': 'plain', 'identity_note': 'Filename estimate'})
        self.assertIn('does not establish', result['summary']['decision_explanation'])
        self.assertIn('No additional review cues', format_summary(result))

    def test_file_line_evidence_is_limited_and_contains_no_payload(self):
        file = dict(name_json='"package/main.py"', raw_sha256='a' * 64,
                    signals=[dict(tag='network_api', line=i + 1, column=0) for i in range(5)])
        result = add_summary(dict(decision='flag_for_review', model_score=.9, threshold=.5,
            reason='original', static_cues={'network_api': 5}), 'test.zip', 'pypi',
            identity={'package_name': 'test', 'identity_note': 'Claimed'}, inspection={'files': [file]})
        locations = result['summary']['observed_indicators'][0]['locations']
        self.assertEqual(len(locations), 3)
        self.assertEqual(locations[0]['line'], 1)
        self.assertIn('main.py', format_summary(result))

    def test_filename_fallback_is_explicit(self):
        for filename in ['2024-11-12-adanbu-v92.6.zip', 'adanbu__92.6.tar.gz', 'adanbu-92.6.tar.gz']:
            with self.subTest(filename=filename):
                result = filename_identity(filename)
                self.assertEqual(result['package_name'], 'adanbu')
                self.assertEqual(result['package_version'], '92.6')
                self.assertIn('estimate', result['identity_source'])

    def test_metadata_is_inert_and_not_a_classifier_feature(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sentinel = root / 'MUST_NOT_EXIST'
            archive = root / 'wrong-filename.zip'
            with zipfile.ZipFile(archive, 'w') as stream:
                stream.writestr('root/PKG-INFO', 'Metadata-Version: 2.1\nName: claimed-package\nVersion: 1.2.3\n\n')
                stream.writestr('root/setup.py', f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('bad')\n")
            result = scan(archive)
            self.assertFalse(sentinel.exists())
            self.assertEqual(result['package_name'], 'claimed-package')
            self.assertEqual(result['package_version'], '1.2.3')
            self.assertEqual(result['package_identity']['identity_source'], 'package_metadata')
            copy = root / 'different-name.zip'
            shutil.copyfile(archive, copy)
            other = scan(copy)
            self.assertEqual(result['model_score'], other['model_score'])
            self.assertEqual(result['decision'], other['decision'])

    def test_scoped_npm_name_and_lifecycle_explanation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sentinel = root / 'MUST_NOT_EXIST'
            archive = root / 'wrong-name.zip'
            with zipfile.ZipFile(archive, 'w') as stream:
                stream.writestr('package/package.json', json.dumps(dict(name='@scope/example', version='2.0',
                    scripts=dict(postinstall=f'touch {sentinel}'))))
                stream.writestr('package/index.js', "export const alpha = 'beta gamma delta epsilon';")
            result = scan(archive, ecosystem='npm')
            self.assertFalse(sentinel.exists())
            self.assertEqual(result['package_name'], '@scope/example')
            cue = next(c for c in result['summary']['observed_indicators'] if c['tag'] == 'lifecycle_postinstall')
            self.assertIn('did not run', cue['description'])

    def test_conflicting_metadata_falls_back_instead_of_claiming_verified_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / 'unknown.zip'
            with zipfile.ZipFile(archive, 'w') as stream:
                stream.writestr('a/PKG-INFO', 'Name: first\nVersion: 1\n')
                stream.writestr('b/PKG-INFO', 'Name: second\nVersion: 2\n')
            result = package_identity(archive, 'pypi')
            self.assertEqual(result['metadata_status'], 'conflicting_metadata')
            self.assertEqual(result['identity_source'], 'archive_filename_estimate')

    def test_cli_summary_is_additional_and_json_output_still_exists(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            archive = root / 'example.zip'
            with zipfile.ZipFile(archive, 'w') as stream:
                stream.writestr('PKG-INFO', 'Name: example\nVersion: 1.0\n')
                stream.writestr('main.py', "alpha = 'beta gamma delta epsilon zeta'\n")
            output = root / 'report.json'
            result = subprocess.run([str(ROOT / '.venv/bin/python'), '-B', str(ROOT / 'cli/detect.py'),
                str(archive), '--summary', '--output', str(output)], capture_output=True, text=True)
            self.assertIn(result.returncode, [0, 1])
            self.assertIn('Package: example', result.stdout)
            printed = json.loads(result.stdout.split('Full JSON report:\n', 1)[1])
            self.assertEqual(printed, json.loads(output.read_text()))
            self.assertIn('model_score', printed)
            self.assertIn('summary', printed)


if __name__ == '__main__':
    unittest.main()
