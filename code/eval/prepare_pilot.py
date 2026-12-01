"""Freeze label/coverage-reviewed retrospective proxy splits before model fitting."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
sys.path.insert(0, str(ROOT / 'models'))
from review_groups import components
from review_similarity import graph_diagnostics
from pilot import sha256

SIMILARITY = ROOT / 'reports/preprocessing/similarity_review_v1'
REVIEW = ROOT / 'reports/preprocessing/group_review_v2'
LABELS = ROOT / 'reports/provenance/label_review_v2'
PROTOCOL = ROOT / 'reports/experiments/PILOT_PROTOCOL.json'


def partition_keys(keys, fraction, rng):
    keys = sorted(set(keys))
    if len(keys) < 2:
        raise ValueError('Partition needs at least two independent units')
    order = rng.permutation(len(keys))
    count = max(1, min(len(keys) - 1, int(len(keys) * fraction)))
    return {keys[i] for i in order[:count]}


def group_index(index, mixed, python, threshold):
    rows = index.to_dict('records')
    unit = components(rows, ['normalized_package', 'source_content_sha256', 'python_content_sha256'])
    legacy = components(rows, ['normalized_package', 'source_content_sha256', 'python_content_sha256', 'c80'])
    edges = [(k, v) for k, v in legacy.items() if k != v]
    for frame in (mixed, python):
        selected = frame[frame.jaccard.ge(threshold)]
        edges.extend(zip(selected.left_record, selected.right_record))
    groups, _ = graph_diagnostics(index.record_id.tolist(), edges)
    proxy = {key: min(group) for group in groups for key in group}
    return unit, proxy


def assert_split(frame, history_end, validation_end):
    active = frame[frame.partition.isin(['train', 'validation', 'pool', 'evaluation'])]
    if active.record_id.duplicated().any():
        raise ValueError('A record appears in multiple partitions')
    for key in ['normalized_package', 'archive_sha256', 'identity_unit']:
        if active.groupby(key).partition.nunique().gt(1).any():
            raise ValueError('Forbidden identity/content overlap: ' + key)
    for _, rows in active.groupby('proxy_group'):
        partitions = set(rows.partition)
        if len(partitions) > 1 and not (partitions <= {'pool', 'evaluation'} and rows.is_target.all()):
            raise ValueError('Proxy group overlaps forbidden partitions')
    for partition in ['train', 'validation', 'pool', 'evaluation']:
        part = active[active.partition.eq(partition)]
        if set(part.label) != {0, 1}:
            raise ValueError('Partition requires two classes: ' + partition)
    if not active[active.partition.eq('train')].date.lt(history_end).all():
        raise ValueError('Future record in training')
    validation = active[active.partition.eq('validation')]
    if not (validation.date.ge(history_end) & validation.date.lt(validation_end)).all():
        raise ValueError('Validation date violation')
    if not active[active.partition.isin(['pool', 'evaluation'])].date.ge(validation_end).all():
        raise ValueError('Adaptation/test record predates adaptation period')
    for partition in ['pool', 'evaluation']:
        if not active[active.partition.eq(partition)].is_target.any():
            raise ValueError('No target examples in ' + partition)


def build_splits(index, config):
    first = index.groupby('proxy_group').date.min()
    last_dataset_count = index.groupby('proxy_group').dataset.nunique()
    eligible = index[index.eligible].copy()
    candidates = []
    for key, group in eligible[eligible.dataset.eq('malicious')].groupby('proxy_group'):
        candidates.append(dict(proxy_group=key, records=len(group), identity_units=group.identity_unit.nunique(),
            first_observed=first[key], selected=bool(first[key] >= config['validation_end'] and
            last_dataset_count[key] == 1 and group.identity_unit.nunique() >= config['target_min_identity_units'] and
            len(group) >= config['target_min_records'])))
    target_keys = [r['proxy_group'] for r in candidates if r['selected']]
    if not target_keys:
        raise ValueError('No feasible unseen-group pilot targets')
    splits, summary = [], []
    for target in target_keys:
        for seed in config['seeds']:
            rng = np.random.default_rng(seed)
            frame = index.copy()
            frame['partition'] = 'excluded'
            frame['reason'] = np.where(frame.eligible, 'recurring_group_or_outside_period', 'coverage_or_negative_evidence')
            frame['is_target'] = frame.proxy_group.eq(target)
            # Evaluator groups are constructed over ALL rows before any restriction.
            train = frame.eligible & frame.date.lt(config['history_end'])
            validation = frame.eligible & frame.date.ge(config['history_end']) & frame.date.lt(config['validation_end']) & frame.proxy_group.map(first).ge(config['history_end'])
            frame.loc[train, ['partition', 'reason']] = ['train', 'historical_record']
            frame.loc[validation, ['partition', 'reason']] = ['validation', 'new_historical_validation_group']
            future = frame.eligible & frame.date.ge(config['validation_end']) & frame.proxy_group.map(first).ge(config['validation_end'])
            target_rows = frame[future & frame.is_target]
            target_pool = partition_keys(target_rows.identity_unit, config['pool_fraction'], rng)
            # Background is stratified by provider label by the evaluator only.
            background_pool = set()
            for label in [0, 1]:
                keys = frame[future & ~frame.is_target & frame.label.eq(label)].proxy_group
                background_pool |= partition_keys(keys, config['pool_fraction'], rng)
            pool = future & ((frame.is_target & frame.identity_unit.isin(target_pool)) |
                             (~frame.is_target & frame.proxy_group.isin(background_pool)))
            frame.loc[future, ['partition', 'reason']] = ['evaluation', 'fixed_future_evaluation']
            frame.loc[pool, ['partition', 'reason']] = ['pool', 'labels_hidden_until_queried']
            frame['target_group'] = target
            frame['seed'] = seed
            assert_split(frame, config['history_end'], config['validation_end'])
            if int(pool.sum()) < max(config['budgets']):
                raise ValueError('Frozen label budget exceeds pool size')
            for part, rows in frame.groupby('partition'):
                summary.append(dict(target_group=target, seed=seed, partition=part, records=len(rows),
                    malicious=int(rows.label.sum()), presumed_benign=int(rows.label.eq(0).sum()),
                    target_records=int(rows.is_target.sum()), identity_units=rows.identity_unit.nunique()))
            splits.append(frame)
    return pd.concat(splits, ignore_index=True), pd.DataFrame(candidates), pd.DataFrame(summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists() or not output.is_relative_to(ROOT / 'reports/experiments'):
        parser.error('Choose a NEW directory under reports/experiments')
    paths = [PROTOCOL, REVIEW / 'record_review_index.csv', REVIEW / 'run.json',
             SIMILARITY / 'run.json', SIMILARITY / 'view_coverage.csv',
             SIMILARITY / 'mixed_edges.csv', SIMILARITY / 'python_edges.csv',
             LABELS / 'run.json', LABELS / 'negative_evidence.csv', Path(__file__), ROOT / 'models/pilot.py']
    expected = {str(p.relative_to(ROOT)): sha256(p) for p in paths}
    for directory, names in [(REVIEW, ['record_review_index.csv']), (SIMILARITY, ['view_coverage.csv', 'mixed_edges.csv', 'python_edges.csv']), (LABELS, ['negative_evidence.csv'])]:
        run = json.loads((directory / 'run.json').read_text())
        if run['status'] != 'complete':
            raise ValueError('Incomplete upstream run')
        for name in names:
            if sha256(directory / name) != run['output_sha256'][name]:
                raise ValueError('Upstream hash mismatch')
    index = pd.read_csv(REVIEW / 'record_review_index.csv', keep_default_na=False, dtype={'version': str, 'c80': str})
    if not index.record_id.is_unique:
        raise ValueError('Duplicate record IDs')
    config = json.loads(PROTOCOL.read_text())
    unit, proxy = group_index(index, pd.read_csv(SIMILARITY / 'mixed_edges.csv'),
                              pd.read_csv(SIMILARITY / 'python_edges.csv'), config['group_similarity_threshold'])
    index['identity_unit'] = index.record_id.map(unit)
    index['proxy_group'] = index.record_id.map(proxy)
    index['label'] = index.dataset.eq('malicious').astype(int)
    coverage = pd.read_csv(SIMILARITY / 'view_coverage.csv')
    valid = set(coverage[coverage.view.eq('python') & coverage.graph_eligible].record_id)
    negatives = pd.read_csv(LABELS / 'negative_evidence.csv')
    screened = set(negatives[negatives.pilot_eligible].record_id)
    index['eligible'] = index.record_id.isin(valid) & (index.label.eq(1) | index.record_id.isin(screened))
    manifests, targets, summary = build_splits(index, config)
    output.mkdir(parents=True, exist_ok=False)
    columns = ['record_id', 'dataset', 'package', 'normalized_package', 'version', 'archive_sha256',
               'date', 'identity_unit', 'proxy_group', 'label', 'eligible', 'partition', 'reason', 'is_target', 'target_group', 'seed']
    manifests[columns].to_csv(output / 'splits.csv', index=False)
    targets.to_csv(output / 'target_feasibility.csv', index=False)
    summary.to_csv(output / 'split_summary.csv', index=False)
    (output / 'protocol.json').write_bytes(PROTOCOL.read_bytes())
    for name, digest in expected.items():
        if sha256(ROOT / name) != digest:
            raise ValueError('Input or source changed')
    (output / 'run.json').write_text(json.dumps(dict(status='complete', command=[sys.executable, *sys.argv],
        utc=datetime.now(timezone.utc).isoformat(), input_and_code_sha256=expected,
        target_groups=targets[targets.selected].proxy_group.tolist(),
        no_training=True, retrospective_only=True,
        output_sha256={p.name: sha256(p) for p in output.iterdir()}), indent=2) + '\n')
    print(summary[summary.partition.ne('excluded')].to_string(index=False))


if __name__ == '__main__':
    main()
