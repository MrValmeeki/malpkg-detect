import json
from pathlib import Path
import sys
import tempfile
import unittest

import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix
from sklearn.linear_model import SGDClassifier

ROOT = Path(__file__).resolve().parents[1]
for directory in ['models', 'eval', 'extract']:
    sys.path.insert(0, str(ROOT / directory))
from pilot import (feature_matrix, historical_idf, transform, choose_batch, Oracle,
                   validation_threshold, metrics, save_model, load_model, numeric_probability)
from prepare_pilot import assert_split
from review_label_evidence import release_match


class PilotTests(unittest.TestCase):
    def test_artifact_evidence_requires_exact_hash_and_date(self):
        record = dict(archive_sha256='abc', date='2025-01-01')
        response = dict(urls=[dict(digests=dict(sha256='abc'), upload_time_iso_8601='2025-01-01T00:00:00Z', yanked=False)])
        self.assertEqual(release_match(record, response)['artifact_status'], 'hash_and_date_match')
        self.assertEqual(release_match(record, None)['artifact_status'], 'metadata_unavailable')
        self.assertEqual(release_match(dict(record, archive_sha256='other'), response)['artifact_status'], 'hash_not_in_release_metadata')
        self.assertEqual(release_match(dict(record, date='2024-01-01'), response)['artifact_status'], 'hash_match_date_discrepancy')

    def test_features_binary_collisions_explicit_and_idf_training_only(self):
        x = feature_matrix([['abcd' + '0' * 60, 'abcd' + '1' * 60], ['ffff' + '0' * 60]])
        self.assertEqual(x.shape, (2, 65536))
        self.assertEqual(x.nnz, 2)
        self.assertTrue((x.data == 1).all())
        fitted = historical_idf(x[:1])
        self.assertEqual(fitted[int('abcd', 16)], 1)
        self.assertGreater(fitted[int('ffff', 16)], 1)
        np.testing.assert_allclose(np.asarray(transform(x, fitted).multiply(transform(x, fitted)).sum(axis=1)).ravel(), 1)

    def test_oracle_charges_all_labels_and_rejects_repeated_or_foreign_ids(self):
        oracle = Oracle({'a': 0, 'b': 1})
        np.testing.assert_equal(oracle.reveal(['a', 'b']), [0, 1])
        self.assertEqual(len(oracle.queried), 2)
        for keys in [['a'], ['outside'], ['b', 'b']]:
            with self.assertRaises(ValueError):
                oracle.reveal(keys)

    def test_selector_uses_only_features_and_ids_and_diversity_covers_new_direction(self):
        class Model:
            def predict_proba(self, x):
                return np.tile([.5, .5], (x.shape[0], 1))
        pool = csr_matrix([[1., 0.], [0., 1.], [.8, .6]])
        labeled = csr_matrix([[1., 0.]])
        for strategy in ['random', 'uncertainty', 'diversity', 'hybrid']:
            first = choose_batch(strategy, Model(), pool, labeled, ['a', 'b', 'c'], 2, np.random.default_rng(4))
            second = choose_batch(strategy, Model(), pool, labeled, ['a', 'b', 'c'], 2, np.random.default_rng(4))
            self.assertEqual(first, second)
            self.assertEqual(len(set(first)), 2)
        self.assertEqual(choose_batch('diversity', Model(), pool, labeled, ['a', 'b', 'c'], 1, np.random.default_rng(4)), [1])

    def test_threshold_never_exceeds_validation_fpr_and_metrics_denominators(self):
        y = np.array([0, 0, 1, 1])
        p = np.array([.1, .9, .5, .95])
        threshold = validation_threshold(y, p, 0.)
        self.assertGreater(threshold, .9)
        result = metrics(y, p, threshold, np.array([False, False, True, True]))
        self.assertEqual(result['fpr'], 0)
        self.assertEqual(result['target_recall'], .5)

    def test_numeric_model_roundtrip_matches_sklearn_without_pickle(self):
        x = feature_matrix([['0001' + '0' * 60], ['0002' + '0' * 60]] * 4)
        y = np.array([0, 1] * 4)
        idf = historical_idf(x)
        model = SGDClassifier(loss='log_loss', random_state=0).fit(transform(x, idf), y)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'model.npz'
            save_model(path, model, idf, .5, {'scope': 'test'})
            loaded, _ = load_model(path)
            np.testing.assert_allclose(numeric_probability(x, loaded), model.predict_proba(transform(x, idf))[:, 1])
            path.write_bytes(path.read_bytes() + b'changed')
            with self.assertRaisesRegex(ValueError, 'checksum'):
                load_model(path)

    def test_real_manifests_enforce_leakage_and_periods(self):
        p = ROOT / 'reports/experiments/pilot_splits_v1/splits.csv'
        rows = pd.read_csv(p)
        for _, frame in rows.groupby(['target_group', 'seed']):
            assert_split(frame, '2024-01-01', '2025-01-01')
        frame = next(iter(rows.groupby(['target_group', 'seed'])))[1].copy()
        frame.loc[frame.partition.eq('train'), 'date'] = '2026-01-01'
        with self.assertRaisesRegex(ValueError, 'Future record'):
            assert_split(frame, '2024-01-01', '2025-01-01')


if __name__ == '__main__':
    unittest.main()
