"""Sparse similarity must agree with exhaustive sets; bridges must be cut edges."""
import itertools
import hashlib
import json
import random
import subprocess
from pathlib import Path
import sys
import unittest

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'extract'))
from inspect_source import jaccard
from review_similarity import sparse_pairs, graph_diagnostics


class SimilarityTests(unittest.TestCase):
    def test_sparse_matches_exhaustive_including_empty_and_duplicate_tokens(self):
        rng = random.Random(713)
        signatures = [[], [], ['a', 'a'], ['a'], ['b']]
        signatures += [rng.sample(list('abcdefghijklmnop'), rng.randrange(17)) for _ in range(40)]
        for threshold in (0.01, 0.5, 0.8, 0.95, 1):
            expected = {}
            for a, b in itertools.combinations(range(len(signatures)), 2):
                value = jaccard(signatures[a], signatures[b])
                if value is not None and value >= threshold:
                    expected[a, b] = value
            self.assertEqual({(a, b): s for a, b, s in sparse_pairs(signatures, threshold, 3)}, expected)
        self.assertEqual(list(sparse_pairs([[], []])), [])

    def test_intersections_above_byte_range_do_not_overflow(self):
        signature = [str(i) for i in range(9000)]
        self.assertEqual(list(sparse_pairs([signature, signature])), [(0, 1, 1.0)])

    def test_existing_output_is_protected(self):
        root = Path(__file__).resolve().parents[1]
        result = subprocess.run([str(root / '.venv/bin/python'), '-B',
            str(root / 'extract/review_similarity.py'), '--output',
            str(root / 'reports/preprocessing')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Choose a NEW directory', result.stderr)

    def test_bridge_detection_cycles_chains_and_isolates(self):
        edges = [('a', 'b'), ('b', 'c'), ('c', 'a'), ('c', 'd'), ('d', 'e')]
        components, bridges = graph_diagnostics(list('abcdef'), edges)
        self.assertEqual(components, [list('abcde'), ['f']])
        self.assertEqual(bridges, {('c', 'd'), ('d', 'e')})
        for edge in edges:
            after, _ = graph_diagnostics(list('abcdef'), [e for e in edges if e != edge])
            self.assertEqual(len(after) > len(components), tuple(sorted(edge)) in bridges)

    def test_large_chain_uses_no_python_recursion(self):
        ids = [str(i) for i in range(3000)]
        components, bridges = graph_diagnostics(ids, list(zip(ids, ids[1:])))
        self.assertEqual(len(components), 1)
        self.assertEqual(len(bridges), 2999)

    def test_corpus_outputs_integrity_and_coverage(self):
        root = Path(__file__).resolve().parents[1]
        output = root / 'reports/preprocessing/similarity_review_v1'
        run = json.loads((output / 'run.json').read_text())
        self.assertEqual(run['status'], 'complete')
        for relative, expected in run['input_and_code_sha256'].items():
            self.assertEqual(hashlib.sha256((root / relative).read_bytes()).hexdigest(), expected)
        for name, expected in run['output_sha256'].items():
            self.assertEqual(hashlib.sha256((output / name).read_bytes()).hexdigest(), expected)
        index = pd.read_csv(root / 'reports/preprocessing/group_review_v2/record_review_index.csv')
        archives = pd.read_csv(output / 'archive_coverage.csv')
        self.assertEqual(set(index.record_id), set(archives.record_id))
        joined = index.merge(archives, on='record_id', validate='one_to_one')
        for key in ('status', 'selected_text_complete'):
            self.assertTrue(joined[key + '_x'].eq(joined[key + '_y']).all())
        coverage = pd.read_csv(output / 'view_coverage.csv')
        self.assertEqual(len(coverage), 3 * len(index))
        components = pd.read_csv(output / 'components.csv')
        reported_bridges = pd.read_csv(output / 'bridges.csv')
        for view in ('mixed', 'python', 'python_without_setup'):
            eligible = set(coverage[coverage.view.eq(view) & coverage.graph_eligible].record_id)
            positive = coverage[coverage.view.eq(view) & coverage.graph_eligible]
            self.assertTrue(positive.shingle_count.gt(0).all())
            self.assertFalse(positive.chars_truncated.any() or positive.tokens_truncated.any())
            edges = pd.read_csv(output / f'{view}_edges.csv')
            self.assertTrue(edges.jaccard.between(.5, 1).all())
            self.assertFalse(edges.duplicated(['left_record', 'right_record']).any())
            for threshold in (.5, .8, .95):
                graph = edges[edges.graph_eligible & edges.jaccard.ge(threshold)]
                actual, bridges = graph_diagnostics(eligible, list(zip(graph.left_record, graph.right_record)))
                rows = components[components.view.eq(view) & components.threshold.eq(threshold)]
                self.assertEqual([json.loads(s) for s in rows.record_ids_json], actual)
                rows = reported_bridges[reported_bridges.view.eq(view) & reported_bridges.threshold.eq(threshold)]
                self.assertEqual(set(zip(rows.left_record, rows.right_record)), bridges)


if __name__ == '__main__':
    unittest.main()
