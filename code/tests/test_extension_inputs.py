import json
from pathlib import Path
import sys
import unittest

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
for directory in ['models', 'eval']:
    sys.path.insert(0, str(ROOT / directory))
from pilot import sha256
from prepare_extension import validate


class ExtensionInputTests(unittest.TestCase):
    def test_all_source_inputs_and_static_artifact_hashes(self):
        root = ROOT / 'reports/extension_v1'
        for relative in ['acquisition', 'historical_controls', 'preprocessing_v2', 'campaign_review', 'historical_availability', 'experiment_inputs_v2']:
            path = root / relative
            run = json.loads((path / 'run.json').read_text())
            self.assertEqual(run['status'], 'complete')
            for filename, digest in run.get('output_sha256', {}).items():
                self.assertEqual(sha256(path / filename), digest)
            if relative == 'experiment_inputs_v2':
                for filename, digest in run['input_sha256'].items():
                    self.assertEqual(sha256(ROOT / filename), digest)
        blobs = pd.read_csv(root / 'datadog_verified_blob_history.csv')
        self.assertEqual(len(blobs), 2530)
        self.assertTrue(blobs.raw_archive_matches_source_blob.all())
        self.assertFalse(blobs.independent_public_receipt_verified.any())

    def test_all_partitions_identity_chronology_campaign_and_class_support(self):
        path = ROOT / 'reports/extension_v1/experiment_inputs_v2'
        config = json.loads((path / 'protocol.json').read_text())
        rows = pd.read_csv(path / 'splits.csv', keep_default_na=False)
        self.assertEqual(rows.groupby(['experiment', 'seed']).ngroups, 40)
        for (experiment, seed), frame in rows.groupby(['experiment', 'seed']):
            validate(frame, frame.target_component.iloc[0] or None)
            if experiment.startswith('pypi:'):
                positives = frame[frame.label.eq(1)]
                self.assertTrue(positives[positives.partition.eq('train')].effective_date.lt(config['pypi_history_end']).all())
                validation = positives[positives.partition.eq('validation')]
                self.assertTrue(validation.effective_date.ge(config['pypi_history_end']).all())
                self.assertTrue(validation.effective_date.lt(config['pypi_validation_end']).all())
                self.assertFalse(frame[frame.partition.isin(['train', 'validation'])].is_target.any())
                self.assertTrue(frame[frame.partition.eq('train') & frame.label.eq(0)].stratum.eq('independent_2023_random_benchmark_control').all())
                for part in ['pool', 'evaluation']:
                    self.assertTrue(frame[frame.partition.eq(part)].is_target.any())
        targets = pd.read_csv(path / 'target_feasibility.csv')
        self.assertEqual(int(targets.selected.sum()), 7)


if __name__ == '__main__':
    unittest.main()
