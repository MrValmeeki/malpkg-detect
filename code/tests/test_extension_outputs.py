import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
for directory in ['models', 'cli']:
    sys.path.insert(0, str(ROOT / directory))
from pilot import sha256, metrics
from detect import scan


class ExtensionOutputTests(unittest.TestCase):
    def test_output_hashes_models_paper_and_desktop_evidence(self):
        for folder in ['results/extension_v1', 'results/extension_app_v1', 'results/extension_report_v1']:
            path = ROOT / folder
            run = json.loads((path / 'run.json').read_text())
            self.assertEqual(run['status'], 'complete')
            for relative, digest in run.get('input_sha256', {}).items():
                self.assertEqual(sha256(ROOT / relative), digest)
            for filename, digest in run['output_sha256'].items():
                self.assertEqual(sha256(path / filename), digest)
        run = json.loads((ROOT / 'paper/extended_render_run.json').read_text())
        self.assertEqual(run['status'], 'complete')
        for filename, digest in run['source_sha256'].items():
            self.assertEqual(sha256(ROOT / filename), digest)
        self.assertEqual(sha256(ROOT / 'paper/EXTENDED_STUDY.pdf'), run['output_sha256']['EXTENDED_STUDY.pdf'])
        for folder in ['desktop_pypi_v3', 'desktop_npm_v1']:
            path = ROOT / 'reports/ui' / folder
            run = json.loads((path / 'run.json').read_text())
            self.assertEqual(run['status'], 'complete')
            self.assertTrue(run['real_display'] and run['real_worker'])
            self.assertIn('file_picker_scan_and_json_export', run['events'])
            self.assertIn('empty_python_abstention', run['events'])
            # Historical UI evidence belongs to its exact preserved source, not a
            # later UI enhancement. Current summary behavior has separate tests.
            archived = ROOT / 'reports/ui/app_before_summary_v1/cli/detect.py'
            self.assertEqual(sha256(archived), run['app_sha256'])
            self.assertIn(json.loads((path / 'export.json').read_text())['decision'], ['flag_for_review', 'no_flag_in_observed_python', 'no_flag_in_observed_npm'])

    def test_all_metrics_and_pool_label_accounting_independently_recompute(self):
        path = ROOT / 'results/extension_v1'
        measured = pd.read_csv(path / 'metrics.csv')
        predictions = pd.read_csv(path / 'predictions.csv')
        queries = pd.read_csv(path / 'queries.csv')
        splits = pd.read_csv(ROOT / 'reports/extension_v1/experiment_inputs_v2/splits.csv')
        keys = ['experiment', 'seed', 'strategy', 'budget']
        reference = measured.set_index(keys)
        self.assertEqual(len(measured), 1880)
        self.assertEqual(len(queries), 8000)
        self.assertTrue(reference.index.is_unique)
        for key, rows in predictions.groupby(keys):
            recalculated = metrics(rows.label.to_numpy(), rows.probability.to_numpy(), rows.threshold.iloc[0], rows.is_target.to_numpy())
            for metric, value in recalculated.items():
                self.assertAlmostEqual(reference.loc[key, metric], value, places=10)
        for (experiment, seed), frame in splits.groupby(['experiment', 'seed']):
            index = frame.set_index('record_id')
            expected = set(frame[frame.partition.eq('evaluation')].record_id)
            observed = predictions[predictions.experiment.eq(experiment) & predictions.seed.eq(seed)]
            for _, rows in observed.groupby(['strategy', 'budget']):
                self.assertEqual(set(rows.record_id), expected)
                np.testing.assert_equal(rows.label.to_numpy(), index.loc[rows.record_id, 'label'].to_numpy())
            logs = queries[queries.experiment.eq(experiment) & queries.seed.eq(seed)]
            for _, rows in logs.groupby('strategy'):
                self.assertFalse(rows.record_id.duplicated().any())
                self.assertTrue(index.loc[rows.record_id, 'partition'].eq('pool').all())
                np.testing.assert_equal(rows.acquired_label.to_numpy(), index.loc[rows.record_id, 'label'].to_numpy())
                self.assertEqual(len(rows), 50)
                for budget in range(5, 51, 5):
                    self.assertEqual(int(rows.budget.le(budget).sum()), budget)

    def test_npm_app_uses_separate_model_and_does_not_run_hooks(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sentinel = root / 'MUST_NOT_EXIST'
            path = root / 'fixture.zip'
            with zipfile.ZipFile(path, 'w') as stream:
                stream.writestr('package/package.json', json.dumps(dict(name='inert-test', scripts=dict(postinstall=f'touch {sentinel}'))))
                stream.writestr('package/main.mjs', "export function alpha(beta) { return beta + 'gamma delta epsilon'; }")
            result = scan(path, ecosystem='npm')
            self.assertFalse(sentinel.exists())
            self.assertIn(result['decision'], ['flag_for_review', 'no_flag_in_observed_npm'])
            self.assertTrue(result['no_execution'])
            self.assertEqual(result['static_cues']['lifecycle_postinstall'], 1)
            with self.assertRaisesRegex(ValueError, 'npm-trained'):
                scan(path, ROOT / 'results/extension_app_v1/pypi_model.npz', ecosystem='npm')

    def test_npm_app_abstains_on_invalid_manifest_and_truncation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, manifest, text in [('invalid', '{bad', 'alpha beta gamma delta epsilon'),
                                         ('truncated', '{}', 'alpha beta gamma delta epsilon zeta\n' * 4000)]:
                path = root / (name + '.zip')
                with zipfile.ZipFile(path, 'w') as stream:
                    stream.writestr('package/package.json', manifest)
                    stream.writestr('package/main.js', text)
                self.assertEqual(scan(path, ecosystem='npm')['decision'], 'abstain')


if __name__ == '__main__':
    unittest.main()
