"""Validate final derived coverage and fingerprints against member-level evidence."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from collections import defaultdict

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
from bounded_reader import LIMITS, multiset_hash

RUN = ROOT / 'reports/preprocessing/static_v3_final'


def rows(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


class PipelineOutputTests(unittest.TestCase):
    @unittest.skipUnless((RUN / 'coverage.csv').exists(), 'Run shared preprocessing first')
    def test_coverage_hashes_and_fingerprints(self):
        run = json.loads((RUN / 'run.json').read_text())
        self.assertEqual(run['status'], 'complete')
        self.assertTrue(run['source_csvs_unchanged'])
        self.assertTrue(run['archive_hashes_unchanged'])
        coverage = rows(RUN / 'coverage.csv')
        self.assertEqual(len(coverage), 2664)
        self.assertEqual(len({r['path'] for r in coverage}), 2664)
        for name, expected in run['output_sha256'].items():
            self.assertEqual(hashlib.sha256((RUN / name).read_bytes()).hexdigest(), expected)
        for name, expected in run['code_sha256'].items():
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), expected)
            self.assertEqual(hashlib.sha256((RUN / 'code_snapshot' / Path(name).name).read_bytes()).hexdigest(), expected)
        members = defaultdict(list)
        for member in rows(RUN / 'members.csv'):
            members[member['record_id']].append(member)
            self.assertIsInstance(json.loads(member['name_json']), str)
            if member['outcome'] == 'accepted':
                self.assertLessEqual(int(member['read_bytes']), LIMITS['file_bytes'])
        for record in coverage:
            entries = members[record['record_id']]
            self.assertEqual(len(entries), int(record['observed_members']))
            accepted = [m for m in entries if m['outcome'] == 'accepted']
            self.assertEqual(sum(int(m['read_bytes']) for m in accepted), int(record.get('text_bytes') or 0))
            self.assertLessEqual(int(record.get('text_bytes') or 0), LIMITS['text_bytes'])
            self.assertEqual(len(accepted), int(record.get('n_files') or 0))
            if record['selected_text_complete'] == 'True':
                self.assertEqual(record['status'], 'ok')
                self.assertFalse(any(m['outcome'] in ['unsafe_name', 'duplicate_name', 'special_or_link'] for m in entries))
            for scope in ['selected', 'source', 'python']:
                selected = [m for m in accepted if scope == 'selected' or
                            (scope == 'source' and m['is_metadata'] == 'False') or
                            (scope == 'python' and m['is_python'] == 'True')]
                self.assertEqual(record.get(scope + '_content_sha256') or None,
                                 multiset_hash([m['raw_sha256'] for m in selected]))

    def test_driver_refuses_existing_output(self):
        result = subprocess.run([str(ROOT / '.venv/bin/python'), '-B',
                                 str(ROOT / 'extract/preprocess_static.py'), '--output',
                                 str(ROOT / 'reports/preprocessing')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Output directory already exists', result.stderr)


if __name__ == '__main__':
    unittest.main()
