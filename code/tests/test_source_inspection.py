"""Synthetic inert-source regressions and representative-selection controls."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
from inspect_source import inspect_python, signature, jaccard, isolated_inspect
from review_sources import select_records

OUTPUT = ROOT / 'reports/preprocessing/source_review_v1'


class SourceInspectionTests(unittest.TestCase):
    def test_alias_calls_are_syntax_only(self):
        source = "from os import system as run\nimport requests as rq\nrun('inert')\nrq.get('https://example.invalid')\n"
        result = inspect_python(source)
        self.assertEqual(result['parse_status'], 'ok')
        cues = {(s['tag'], s['line']) for s in result['signals']}
        self.assertIn(('process_api', 3), cues)
        self.assertIn(('network_api', 4), cues)
        self.assertIn(('url_literal', 4), cues)

    def test_comments_and_quoted_calls_are_not_actual_call_nodes(self):
        result = inspect_python('# exec("danger")\nx = "eval(hidden)"\n')
        self.assertEqual(result['signals'], [])

    def test_encoded_literals_are_not_evaluated(self):
        result = inspect_python('payload = ' + repr('A' * 400) + '\n')
        self.assertEqual([s['tag'] for s in result['signals']], ['long_base64_alphabet_literal'])
        self.assertNotIn('payload', result)

    def test_parse_failures_and_signal_caps_are_explicit(self):
        self.assertEqual(inspect_python('def broken(')['parse_status'], 'SyntaxError')
        with patch('inspect_source.MAX_SIGNALS', 2):
            result = inspect_python('exec(a)\nexec(b)\nexec(c)')
            self.assertEqual(len(result['signals']), 2)
            self.assertTrue(result['signals_truncated'])
        with patch('inspect_source.MAX_NODES', 2):
            self.assertEqual(inspect_python('x = 1')['parse_status'], 'node_limit')

    def test_signature_prefix_limits_and_missing_similarity(self):
        a = signature('one two three four five six')
        b = signature('one two three four five seven')
        self.assertEqual(a['shingle_count'], 2)
        self.assertAlmostEqual(jaccard(a['shingles'], b['shingles']), 1 / 3)
        self.assertIsNone(jaccard([], []))
        self.assertIsNone(jaccard(a['shingles'], []))
        with patch('inspect_source.MAX_CHARS', 5):
            self.assertTrue(signature('longer than five')['chars_truncated'])
        with patch('inspect_source.MAX_TOKENS', 3):
            value = signature('one two three four five')
            self.assertEqual(value['tokens_used'], 3)
            self.assertTrue(value['tokens_truncated'])

    def test_isolated_worker_never_runs_archived_code(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sentinel = root / 'MUST_NOT_EXIST'
            source = f"open({str(sentinel)!r}, 'w').write('bad')\nraise RuntimeError('never run')\n"
            archive = root / 'fixture.zip'
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('root/setup.py', source)
                z.writestr('root/module.py', 'value = 1\n')
            result = isolated_inspect(archive)
            self.assertEqual(result['status'], 'ok')
            self.assertFalse(sentinel.exists())
            self.assertEqual(len(result['files']), 2)
            self.assertNotIn('texts', result)
            self.assertNotIn(str(sentinel), json.dumps(result))
            self.assertLess(result['views']['python_without_setup']['chars'], result['views']['python']['chars'])
            self.assertTrue(any(s['tag'] == 'file_write_mode_literal' for f in result['files'] for s in f['signals']))
            self.assertEqual(isolated_inspect(archive, wall_seconds=.00001)['status'], 'timeout')

    def test_selection_is_stable_and_never_uses_partial_candidates(self):
        rows = pd.DataFrame([dict(record_id=f'r{i}', normalized_package=f'p{i}', status='ok',
            selected_text_complete=i != 1, source_chars=10, c80='0', c95='0',
            date=f'2023-01-0{i + 1}', dataset='malicious') for i in range(4)])
        review = pd.DataFrame([dict(scope='python', canonical_packages=4, legacy_c80_groups=1,
                                   content_sha256='hash', record_ids_json=json.dumps(rows.record_id.tolist()))])
        a = select_records(rows, review)
        b = select_records(rows.iloc[::-1], review)
        self.assertEqual(a, b)
        self.assertNotIn('r1', {m['record_id'] for m in a[1]})

    def test_driver_refuses_existing_output(self):
        result = subprocess.run([str(ROOT / '.venv/bin/python'), '-B',
            str(ROOT / 'extract/review_sources.py'), '--output', str(ROOT / 'reports/preprocessing')],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Choose a NEW directory', result.stderr)

    @unittest.skipUnless((OUTPUT / 'run.json').exists(), 'Run representative inspection first')
    def test_final_evidence_hashes_and_baseline_content_consistency(self):
        run = json.loads((OUTPUT / 'run.json').read_text())
        self.assertEqual(run['status'], 'complete')
        self.assertEqual(run['failed_records'], [])
        for relative, expected in {**run['input_sha256'], **run['code_sha256']}.items():
            self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(), expected)
        for name, expected in run['output_sha256'].items():
            self.assertEqual(hashlib.sha256((OUTPUT / name).read_bytes()).hexdigest(), expected)
        selection = pd.read_csv(OUTPUT / 'selection.csv')
        records = pd.read_csv(OUTPUT / 'archive_inspection.csv')
        self.assertEqual(set(selection.record_id), set(records.record_id))
        self.assertLessEqual(len(records), 100)
        self.assertTrue(records.status.eq('ok').all())
        self.assertTrue(records.selected_text_complete.all())
        base = pd.read_csv(ROOT / 'reports/preprocessing/static_v3_final/coverage.csv')
        joined = records.merge(base[['record_id', 'source_content_sha256', 'python_content_sha256']], on='record_id')
        for key in ['source_content_sha256', 'python_content_sha256']:
            self.assertTrue(joined[key + '_x'].fillna('').eq(joined[key + '_y'].fillna('')).all())
        files = pd.read_csv(OUTPUT / 'file_inspection.csv')
        signals = pd.read_csv(OUTPUT / 'signal_evidence.csv')
        by_file = files.set_index(['record_id', 'raw_sha256'])
        for signal in signals.itertuples(index=False):
            self.assertIn((signal.record_id, signal.raw_sha256), by_file.index)
            self.assertGreater(signal.line, 0)
        pairs = pd.read_csv(OUTPUT / 'sampled_pairwise.csv')
        values = pairs.hashed_fivegram_jaccard.dropna()
        self.assertTrue(values.between(0, 1).all())


if __name__ == '__main__':
    unittest.main()
