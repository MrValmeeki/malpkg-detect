"""Regression and integrity checks for the generated audit; no sample code is run.

Run after the audit and EDA notebook:
    .venv/bin/python -B -m unittest discover -s tests -v
"""
import hashlib
import json
import subprocess
import unittest
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


class AuditRegressionTests(unittest.TestCase):
    def test_monthly_index_alignment(self):
        notebook = json.loads((ROOT / 'notebooks/01_dataset_audit.ipynb').read_text())
        cell = next(''.join(c['source']) for c in notebook['cells']
                    if c['cell_type'] == 'code' and
                    ''.join(c['source']).startswith('# Monthly counts'))
        # Execute only the trusted repository cell's aggregation, before plotting/writes.
        source = cell.split('\nif not monthly.empty:\n    monthly.index')[0]
        self.assertNotIn('savefig', source)
        cases = [
            ({'malicious_inventory': pd.DataFrame({'date': ['2023-01-01', '2023-03-01']}),
              'benign_inventory': pd.DataFrame({'date': ['2023-02-01', '2023-04-01', None]})}, 4, [2, 2]),
            ({'malicious_inventory': pd.DataFrame({'date': ['2023-01-01', '2023-03-01']}),
              'benign_inventory': pd.DataFrame({'date': []})}, 3, [2]),
            ({}, 0, []),
        ]
        for frames, months, totals in cases:
            with self.subTest(months=months):
                env = {'pd': pd, 'dfs': frames}
                exec(compile(source, 'notebook_monthly_aggregation', 'exec'), env)
                self.assertEqual(len(env['monthly']), months)
                self.assertEqual(env['monthly'].sum().tolist(), totals)

    def test_audit_checks_and_artifact_hashes(self):
        run = json.loads((ROOT / 'reports/eda/data_quality_run.json').read_text())
        checks = pd.read_csv(ROOT / 'reports/eda/data_quality_checks.csv')
        self.assertTrue(checks.passed.all())
        for item in run['inputs']:
            self.assertEqual(digest(ROOT / item['path']), item['sha256'], item['path'])
        for name, expected in run['output_sha256'].items():
            self.assertEqual(digest(ROOT / 'reports/eda' / name), expected, name)

    def test_notebook_outputs_and_totals(self):
        notebook = json.loads((ROOT / 'notebooks/01_dataset_audit.ipynb').read_text())
        cells = [c for c in notebook['cells'] if c['cell_type'] == 'code']
        self.assertEqual([c['execution_count'] for c in cells], list(range(1, 8)))
        self.assertFalse(any(o['output_type'] == 'error' for c in cells for o in c['outputs']))
        table = pd.read_csv(ROOT / 'reports/eda/monthly_collection_counts.csv')
        self.assertEqual(len(table), 44)
        self.assertEqual(table.iloc[:, 1:].sum().tolist(), [2530, 134])

    def test_existing_outputs_are_protected(self):
        log = ROOT / 'results/logs/data_quality_audit.txt'
        before = digest(log)
        result = subprocess.run([str(ROOT / '.venv/bin/python'), '-B',
                                 str(ROOT / 'extract/audit_data_quality.py')],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Derived outputs already exist', result.stderr)
        self.assertEqual(digest(log), before)

    def test_raw_archive_integrity(self):
        table = pd.read_csv(ROOT / 'reports/eda/archive_manifest.csv')
        self.assertEqual(len(table), 2664)
        for row in table.itertuples(index=False):
            self.assertEqual(digest(Path(row.path)), row.sha256, row.path)


if __name__ == '__main__':
    unittest.main()
