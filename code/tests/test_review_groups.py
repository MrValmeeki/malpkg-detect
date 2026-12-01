"""Grouping regressions, particularly missing keys and excluded bridge records."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'extract'))
from review_groups import components, known_literal
import hashlib
import json
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'reports/preprocessing/group_review_v2'


def record(key, name, fingerprint='', complete=True, cluster=''):
    return dict(record_id=key, normalized_package=name, source_content_sha256=fingerprint,
                selected_text_complete=complete, status='ok', source_chars=10, c80=cluster)


class GroupingTests(unittest.TestCase):
    def test_literal_identification_requires_exact_hash(self):
        self.assertEqual(known_literal(hashlib.sha256(b'\n').hexdigest()), 'single_LF')
        self.assertEqual(known_literal(hashlib.sha256(b'not a known literal').hexdigest()), 'not_identified')
    def test_transitive_identity_and_content_constraints(self):
        rows = [record('a', 'one', 'hash'), record('b', 'two', 'hash'),
                record('c', 'two', 'other'), record('d', 'three', 'third')]
        result = components(rows, ['normalized_package', 'source_content_sha256'])
        self.assertEqual(result, {'a': 'a', 'b': 'a', 'c': 'a', 'd': 'd'})
        self.assertEqual(result, components(list(reversed(rows)), ['normalized_package', 'source_content_sha256']))

    def test_missing_labels_do_not_merge_unknown_records(self):
        rows = [record('a', 'one'), record('b', 'two')]
        self.assertEqual(components(rows, ['source_content_sha256', 'c80']), {'a': 'a', 'b': 'b'})

    def test_partial_empty_and_failed_fingerprints_do_not_create_edges(self):
        rows = [record('a', 'one', 'hash'), record('b', 'two', 'hash', complete=False),
                record('c', 'three', 'hash'), record('d', 'four', 'hash')]
        rows[2]['source_chars'] = 0
        rows[3]['status'] = 'error'
        result = components(rows, ['source_content_sha256'])
        self.assertEqual(len(set(result.values())), 4)

    def test_excluded_bridge_preserves_full_corpus_constraints(self):
        rows = [record('a', 'one', cluster='1'), record('b', 'two', cluster='1'),
                record('c', 'two', cluster='2')]
        full = components(rows, ['normalized_package', 'c80'])
        # Removing partial/excluded b first incorrectly separates a and c.
        restricted = {key: full[key] for key in ['a', 'c']}
        self.assertEqual(restricted['a'], restricted['c'])
        rebuilt = components([rows[0], rows[2]], ['normalized_package', 'c80'])
        self.assertNotEqual(rebuilt['a'], rebuilt['c'])

    def test_distinct_key_names_are_namespaced(self):
        rows = [record('a', 'one', 'same', cluster='1'),
                record('b', 'two', 'different', cluster='same')]
        self.assertEqual(len(set(components(rows, ['source_content_sha256', 'c80']).values())), 2)

    @unittest.skipUnless((OUTPUT / 'run.json').exists(), 'Run grouping review first')
    def test_saved_groups_preserve_identity_and_cohort_constraints(self):
        assignments = pd.read_csv(OUTPUT / 'candidate_assignments.csv')
        records = pd.read_csv(OUTPUT / 'record_review_index.csv', keep_default_na=False)
        self.assertFalse(assignments.duplicated(['cohort', 'rule', 'record_id']).any())
        full = assignments[assignments.cohort.eq('all_records')]
        for name, group in full.groupby('rule'):
            with self.subTest(rule=name):
                self.assertEqual(len(group), len(records))
                joined = group.merge(records[['record_id', 'normalized_package']], on='record_id', validate='one_to_one')
                self.assertEqual(joined.groupby('normalized_package').candidate_group.nunique().max(), 1)
                others = assignments[assignments.rule.eq(name) & ~assignments.cohort.eq('all_records')]
                expected = group.set_index('record_id').candidate_group
                self.assertTrue((others.record_id.map(expected) == others.candidate_group).all())
        # Raising legacy similarity threshold must refine, never combine, prior groups.
        for lower, higher in [('c70', 'c80'), ('c80', 'c90'), ('c90', 'c95')]:
            lo = full[full.rule.eq('identity_source_' + lower)].set_index('record_id').candidate_group
            hi = full[full.rule.eq('identity_source_' + higher)].set_index('record_id').candidate_group
            relation = pd.DataFrame({'lower': lo, 'higher': hi})
            self.assertEqual(relation.groupby('higher').lower.nunique().max(), 1)

    @unittest.skipUnless((OUTPUT / 'run.json').exists(), 'Run grouping review first')
    def test_review_input_and_output_integrity(self):
        run = json.loads((OUTPUT / 'run.json').read_text())
        self.assertEqual(run['status'], 'complete')
        for relative, expected in run['input_sha256'].items():
            self.assertEqual(hashlib.sha256((ROOT / relative).read_bytes()).hexdigest(), expected)
        for name, expected in run['output_sha256'].items():
            self.assertEqual(hashlib.sha256((OUTPUT / name).read_bytes()).hexdigest(), expected)
        self.assertEqual(hashlib.sha256((ROOT / 'extract/review_groups.py').read_bytes()).hexdigest(), run['code_sha256'])
        self.assertEqual(hashlib.sha256((OUTPUT / 'review_groups.py').read_bytes()).hexdigest(), run['code_sha256'])


if __name__ == '__main__':
    unittest.main()
