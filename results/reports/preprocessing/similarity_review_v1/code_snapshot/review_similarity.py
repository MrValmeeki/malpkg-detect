"""Full-corpus bounded fivegram diagnostics, never campaign labels or splits."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix

from inspect_source import isolated_inspect, MAX_CHARS, MAX_TOKENS, SHINGLE_WIDTH
from review_sources import ROOT, REVIEW, STATIC, sha256

VIEWS = ('mixed', 'python', 'python_without_setup')
THRESHOLDS = (0.5, 0.8, 0.95)


def sparse_pairs(signatures, threshold=0.5, block_size=32):
    """Exact Jaccard for nonempty sets; bounded sparse products, no dense NxN."""
    vocabulary, indices, offsets = {}, [], [0]
    for signature in signatures:
        for token in sorted(set(signature)):
            if token not in vocabulary:
                vocabulary[token] = len(vocabulary)
            indices.append(vocabulary[token])
        offsets.append(len(indices))
    matrix = csr_matrix((np.ones(len(indices), dtype=np.int32), indices, offsets),
                        shape=(len(signatures), len(vocabulary)))
    sizes = np.diff(matrix.indptr)
    for start in range(0, len(signatures), block_size):
        overlap = (matrix[start:start + block_size] @ matrix.T).tocoo()
        for local, right, common in zip(overlap.row, overlap.col, overlap.data):
            left = start + int(local)
            right = int(right)
            if left >= right:
                continue
            score = int(common) / int(sizes[left] + sizes[right] - common)
            if score >= threshold:
                yield left, right, score


def graph_diagnostics(ids, edges):
    """Connected components and true cut edges via iterative Tarjan DFS."""
    adjacency = {key: [] for key in ids}
    for left, right in edges:
        adjacency[left].append(right)
        adjacency[right].append(left)
    discovered, low, parent, bridges, components = {}, {}, {}, set(), []
    clock = 0
    for root in sorted(ids):
        if root in discovered:
            continue
        discovered[root] = low[root] = clock
        clock += 1
        members = [root]
        stack = [(root, iter(sorted(adjacency[root])))]
        while stack:
            node, neighbors = stack[-1]
            neighbor = next(neighbors, None)
            if neighbor is None:
                stack.pop()
                if node in parent:
                    ancestor = parent[node]
                    low[ancestor] = min(low[ancestor], low[node])
                    if low[node] > discovered[ancestor]:
                        bridges.add(tuple(sorted((node, ancestor))))
                continue
            if neighbor not in discovered:
                parent[neighbor] = node
                discovered[neighbor] = low[neighbor] = clock
                clock += 1
                members.append(neighbor)
                stack.append((neighbor, iter(sorted(adjacency[neighbor]))))
            elif parent.get(node) != neighbor:
                low[node] = min(low[node], discovered[neighbor])
        components.append(sorted(members))
    return components, bridges


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists() or not output.is_relative_to(ROOT / 'reports/preprocessing'):
        parser.error('Choose a NEW directory under reports/preprocessing')
    inputs = [REVIEW / 'run.json', REVIEW / 'record_review_index.csv', STATIC / 'run.json']
    for directory, names in [(REVIEW, ['record_review_index.csv']), (STATIC, [])]:
        manifest = json.loads((directory / 'run.json').read_text())
        if manifest['status'] != 'complete':
            raise ValueError('Preceding run incomplete')
        for name in names:
            if sha256(directory / name) != manifest['output_sha256'][name]:
                raise ValueError('Preceding output hash mismatch')
    baseline = json.loads((STATIC / 'run.json').read_text())
    if sha256(ROOT / 'extract/bounded_reader.py') != baseline['code_sha256']['extract/bounded_reader.py']:
        raise ValueError('Reader policy changed')
    code = [Path(__file__).resolve(), ROOT / 'extract/inspect_source.py',
            ROOT / 'extract/review_sources.py', ROOT / 'extract/bounded_reader.py']
    expected = {str(p.relative_to(ROOT)): sha256(p) for p in inputs + code}
    index = pd.read_csv(REVIEW / 'record_review_index.csv', keep_default_na=False,
                        dtype={'version': str, 'c80': str, 'c95': str}).sort_values('record_id')
    if not index.record_id.is_unique:
        raise ValueError('Duplicate record IDs')
    output.mkdir(parents=True, exist_ok=False)
    (output / 'code_snapshot').mkdir()
    for path in code:
        (output / 'code_snapshot' / path.name).write_bytes(path.read_bytes())
    run = dict(status='running', command=[sys.executable, *sys.argv], seed=None,
               utc_started=datetime.now(timezone.utc).isoformat(), input_and_code_sha256=expected,
               python=sys.version, numpy=np.__version__, pandas=pd.__version__,
               thresholds=THRESHOLDS, block_size=32,
               chars_per_view=MAX_CHARS, tokens_per_view=MAX_TOKENS, shingle_width=SHINGLE_WIDTH,
               graph_policy='complete archive selected text; untruncated nonempty view only',
               no_training=True, no_campaign_labels=True)
    manifest_path = output / 'run.json'
    manifest_path.write_text(json.dumps(run, indent=2) + '\n')
    coverage, archives = [], []
    try:
        with gzip.open(output / 'signatures.jsonl.gz', 'wt') as spool:
            for number, record in enumerate(index.itertuples(index=False), 1):
                path = Path(record.path).resolve()
                allowed = [ROOT / 'data/benign', ROOT / 'data/malicious-software-packages-dataset/samples/pypi']
                if not any(path.is_relative_to(p.resolve()) for p in allowed):
                    raise ValueError('Archive outside expected roots')
                if sha256(path) != record.archive_sha256:
                    raise ValueError('Archive hash mismatch')
                result = isolated_inspect(path)
                if sha256(path) != record.archive_sha256:
                    raise ValueError('Archive changed during reading')
                if result['status'] in ('timeout', 'worker_error'):
                    raise ValueError(f'Inspection failure: {record.record_id}')
                for key in ('selected_content_sha256', 'source_content_sha256', 'python_content_sha256'):
                    if (result.get(key) or '') != getattr(record, key):
                        raise ValueError(f'Fingerprint mismatch: {record.record_id} {key}')
                if result['status'] != record.status or result['selected_text_complete'] != record.selected_text_complete:
                    raise ValueError('Reader coverage changed')
                archives.append(dict(record_id=record.record_id, status=result['status'],
                                     selected_text_complete=result['selected_text_complete']))
                spool.write(json.dumps(dict(record_id=record.record_id, views=result['views'])) + '\n')
                for view in VIEWS:
                    data = result['views'].get(view, {})
                    eligible = bool(result['selected_text_complete'] and data.get('shingle_count', 0)
                                    and not data.get('chars_truncated') and not data.get('tokens_truncated'))
                    coverage.append(dict(record_id=record.record_id, view=view, graph_eligible=eligible,
                                         **{k: v for k, v in data.items() if k != 'shingles'}))
                if number % 100 == 0 or number == len(index):
                    message = f'Inspected {number}/{len(index)}'
                    print(message, flush=True)
                    with (output / 'progress.log').open('a') as stream:
                        stream.write(message + '\n')
        pd.DataFrame(archives).to_csv(output / 'archive_coverage.csv', index=False)
        coverage = pd.DataFrame(coverage)
        coverage.to_csv(output / 'view_coverage.csv', index=False)
        metadata = index.set_index('record_id').to_dict('index')
        component_rows, bridge_rows = [], []
        for view in VIEWS:
            ids, signatures = [], []
            with gzip.open(output / 'signatures.jsonl.gz', 'rt') as spool:
                for line in spool:
                    row = json.loads(line)
                    ids.append(row['record_id'])
                    signatures.append(row['views'].get(view, {}).get('shingles', []))
            eligible = set(coverage[coverage.view.eq(view) & coverage.graph_eligible].record_id)
            pairs = []
            for left, right, score in sparse_pairs(signatures):
                a, b = ids[left], ids[right]
                pairs.append(dict(left_record=a, right_record=b, jaccard=score,
                                  graph_eligible=a in eligible and b in eligible,
                                  cross_class=metadata[a]['dataset'] != metadata[b]['dataset'],
                                  same_c80=bool(metadata[a]['c80'] and metadata[a]['c80'] == metadata[b]['c80']),
                                  same_canonical_name=metadata[a]['normalized_package'] == metadata[b]['normalized_package']))
            pd.DataFrame(pairs, columns=['left_record', 'right_record', 'jaccard', 'graph_eligible',
                'cross_class', 'same_c80', 'same_canonical_name']).to_csv(output / f'{view}_edges.csv', index=False)
            for threshold in THRESHOLDS:
                edges = [(p['left_record'], p['right_record']) for p in pairs
                         if p['graph_eligible'] and p['jaccard'] >= threshold]
                components, bridges = graph_diagnostics(eligible, edges)
                for number, members in enumerate(components):
                    counts = Counter(metadata[key]['dataset'] for key in members)
                    component_rows.append(dict(view=view, threshold=threshold, component=number,
                        records=len(members), malicious=counts['malicious'], presumed_benign=counts['presumed_benign'],
                        canonical_names=len({metadata[key]['normalized_package'] for key in members}),
                        record_ids_json=json.dumps(members)))
                scores = {(p['left_record'], p['right_record']): p['jaccard'] for p in pairs}
                for a, b in sorted(bridges):
                    bridge_rows.append(dict(view=view, threshold=threshold, left_record=a,
                                            right_record=b, jaccard=scores[(a, b)]))
            print(f'{view}: {len(pairs)} observed pairs >= 0.5; {len(eligible)} graph-eligible records', flush=True)
            del signatures, pairs
        pd.DataFrame(component_rows).to_csv(output / 'components.csv', index=False)
        pd.DataFrame(bridge_rows, columns=['view', 'threshold', 'left_record', 'right_record', 'jaccard']).to_csv(output / 'bridges.csv', index=False)
        if any(sha256(ROOT / name) != digest for name, digest in expected.items()):
            raise ValueError('Inputs or code changed')
        run.update(status='complete', records=len(index), archive_hashes_unchanged=True,
                   output_sha256={p.name: sha256(p) for p in output.iterdir() if p.suffix in ('.csv', '.gz')})
    except BaseException as error:
        run.update(status='failed', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        run['utc_finished'] = datetime.now(timezone.utc).isoformat()
        manifest_path.write_text(json.dumps(run, indent=2) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
