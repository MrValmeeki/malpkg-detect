"""Validate experiment accounting and independently recompute reported metrics."""
import json
from pathlib import Path
import sys
import unittest
import os
import subprocess

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'cli'))
from pilot import sha256, metrics
from detect import scan


class PilotOutputTests(unittest.TestCase):
    def test_experiment_hashes_and_configuration_count(self):
        output = ROOT / 'results/pilot_v1'
        run = json.loads((output / 'run.json').read_text())
        self.assertEqual(run['status'], 'complete')
        for name, digest in run['input_and_code_sha256'].items():
            self.assertEqual(sha256(ROOT / name), digest)
        for name, digest in run['output_sha256'].items():
            self.assertEqual(sha256(output / name), digest)
        self.assertEqual(run['configurations'], 3 * 5 * (4 * 11 + 2))

    def test_label_report_and_paper_artifact_integrity(self):
        label_path = ROOT / 'reports/provenance/label_review_v2'
        run = json.loads((label_path / 'run.json').read_text())
        self.assertEqual(run['status'], 'complete')
        self.assertEqual(sha256(ROOT / 'extract/review_label_evidence.py'), run['code_sha256'])
        for name, digest in run['input_sha256'].items():
            self.assertEqual(sha256(ROOT / name), digest)
        for name, digest in run['output_sha256'].items():
            self.assertEqual(sha256(label_path / name), digest)
        records = pd.read_csv(label_path / 'negative_evidence.csv')
        self.assertEqual(len(records), 134)
        self.assertTrue(records.pilot_eligible.all())
        self.assertTrue(records.artifact_status.eq('hash_and_date_match').all())
        self.assertTrue(records.osv_complete.all())
        self.assertTrue(records.malware_advisory_ids_json.eq('[]').all())
        for directory in ['results/pilot_report_v1', 'paper']:
            path = ROOT / directory
            name = 'render_run.json' if directory == 'paper' else 'run.json'
            run = json.loads((path / name).read_text())
            self.assertEqual(run['status'], 'complete')
            for relative, digest in run.get('source_sha256', run.get('input_and_code_sha256', {})).items():
                self.assertEqual(sha256(ROOT / relative), digest)
            for relative, digest in run['output_sha256'].items():
                self.assertEqual(sha256(path / relative), digest)

    def test_all_metrics_recompute_and_query_history_never_touches_evaluation(self):
        output = ROOT / 'results/pilot_v1'
        measured = pd.read_csv(output / 'metrics.csv')
        predictions = pd.read_csv(output / 'predictions.csv')
        queries = pd.read_csv(output / 'queries.csv')
        splits = pd.read_csv(ROOT / 'reports/experiments/pilot_splits_v1/splits.csv')
        keys = ['target_group', 'seed', 'strategy', 'budget']
        lookup = measured.set_index(keys)
        for key, rows in predictions.groupby(keys):
            result = metrics(rows.label.to_numpy(), rows.probability.to_numpy(), rows.threshold.iloc[0], rows.is_target.to_numpy())
            actual = lookup.loc[key]
            for metric, value in result.items():
                self.assertAlmostEqual(actual[metric], value, places=10)
        for (target, seed), frame in splits.groupby(['target_group', 'seed']):
            reference = frame.set_index('record_id')
            logs = queries[queries.target_group.eq(target) & queries.seed.eq(seed)]
            expected_eval = set(frame[frame.partition.eq('evaluation')].record_id)
            predicted = predictions[predictions.target_group.eq(target) & predictions.seed.eq(seed)]
            for _, rows in predicted.groupby(['strategy', 'budget']):
                self.assertEqual(set(rows.record_id), expected_eval)
                np.testing.assert_equal(rows.label.to_numpy(), reference.loc[rows.record_id, 'label'].to_numpy())
            for _, rows in logs.groupby('strategy'):
                self.assertFalse(rows.record_id.duplicated().any())
                self.assertTrue(reference.loc[rows.record_id, 'partition'].eq('pool').all())
                np.testing.assert_equal(rows.acquired_label.to_numpy(), reference.loc[rows.record_id, 'label'].to_numpy())
                for budget in range(5, 51, 5):
                    self.assertEqual(int(rows.budget.le(budget).sum()), budget)

    def test_app_static_scan_never_executes_and_abstains_on_no_python(self):
        import tempfile
        import zipfile
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sentinel = root / 'must_not_exist'
            archive = root / 'sample.zip'
            with zipfile.ZipFile(archive, 'w') as z:
                z.writestr('setup.py', f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('executed')\n")
            result = scan(archive)
            self.assertFalse(sentinel.exists())
            self.assertIn(result['decision'], ['flag_for_review', 'no_flag_in_observed_python'])
            self.assertGreaterEqual(result['model_score'], 0)
            self.assertLessEqual(result['model_score'], 1)
            with zipfile.ZipFile(root / 'empty.zip', 'w') as z:
                z.writestr('README.md', 'No Python here.')
            self.assertEqual(scan(root / 'empty.zip')['decision'], 'abstain')

    def test_app_abstains_on_partial_or_truncated_observation(self):
        import tempfile
        import zipfile
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with zipfile.ZipFile(root / 'partial.zip', 'w') as z:
                z.writestr('large.py', '# inert\n' * 50000)
                z.writestr('small.py', 'import os\nvalue = os.getenv("TEST")\n')
            self.assertEqual(scan(root / 'partial.zip')['decision'], 'abstain')
            with zipfile.ZipFile(root / 'prefix.zip', 'w') as z:
                z.writestr('long.py', 'alpha beta gamma delta epsilon zeta\n' * 4000)
            result = scan(root / 'prefix.zip')
            self.assertEqual(result['decision'], 'abstain')
            self.assertTrue(result['view_coverage']['chars_truncated'])

    def test_gui_headless_failure_is_explained_and_cli_output_is_protected(self):
        result = subprocess.run([str(ROOT / '.venv/bin/python'), '-B', str(ROOT / 'cli/detect.py'), '--gui'],
                                capture_output=True, text=True, env=dict(os.environ, DISPLAY=''))
        self.assertEqual(result.returncode, 3)
        self.assertIn('CLI', result.stderr)
        result = subprocess.run([str(ROOT / '.venv/bin/python'), '-B', str(ROOT / 'cli/detect.py'),
                                 'unused.zip', '--output', str(ROOT / 'README.md')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Output already exists', result.stderr)


if __name__ == '__main__':
    unittest.main()
