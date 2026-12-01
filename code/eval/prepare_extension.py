"""Freeze expanded corpus, source-aware partitions, and label-blind feature inputs."""
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).resolve().parents[1]
for directory in ['extract', 'models', 'eval']:
    sys.path.insert(0, str(ROOT / directory))
from pilot import sha256
from review_similarity import sparse_pairs
from prepare_pilot import partition_keys


class Union:
    def __init__(self, ids):
        self.parent = dict(zip(ids, ids))

    def find(self, key):
        while self.parent[key] != key:
            self.parent[key] = self.parent[self.parent[key]]
            key = self.parent[key]
        return key

    def join(self, a, b):
        a, b = self.find(a), self.find(b)
        self.parent[max(a, b)] = min(a, b)


def equality_links(frame):
    unit = Union(frame.record_id)
    first = {}
    for row in frame.to_dict('records'):
        keys = [('name', row['ecosystem'], row['name'])]
        if row['selected_text_complete'] and row['code_content_sha256'] and row['code_chars'] > 0:
            keys.append(('code', row['ecosystem'], row['code_content_sha256']))
        if row['selected_text_complete'] and row['source_content_sha256'] and row['code_chars'] > 0:
            keys.append(('source', row['ecosystem'], row['source_content_sha256']))
        for key in keys:
            if key in first:
                unit.join(row['record_id'], first[key])
            else:
                first[key] = row['record_id']
    return unit


def validate(frame, target_component=None):
    active = frame[frame.partition.isin(['train', 'validation', 'pool', 'evaluation'])]
    if active.record_id.duplicated().any():
        raise ValueError('Repeated record assignment')
    for key in ['name', 'archive_sha256', 'identity_unit']:
        if active.groupby(key).partition.nunique().gt(1).any():
            raise ValueError('Forbidden split overlap: ' + key)
    for key, group in active.groupby('proxy_group'):
        parts = set(group.partition)
        if len(parts) > 1 and not (key == target_component and parts <= {'pool', 'evaluation'}):
            raise ValueError('Group crosses forbidden partitions')
    for partition in ['train', 'validation', 'pool', 'evaluation']:
        if set(active[active.partition.eq(partition)].label) != {0, 1}:
            raise ValueError('Partition lacks both classes: ' + partition)


def main():
    base = ROOT / 'reports/extension_v1'
    preprocessing = base / 'preprocessing_v2'
    output = base / 'experiment_inputs_v2'
    if output.exists():
        raise FileExistsError(output)
    previous = json.loads((preprocessing / 'run.json').read_text())
    if previous['status'] != 'complete':
        raise ValueError('New preprocessing incomplete')
    for name, digest in previous['output_sha256'].items():
        if sha256(preprocessing / name) != digest:
            raise ValueError('Preprocessing output changed')
    config = json.loads((base / 'EXTENSION_PROTOCOL.json').read_text())
    old_index = ROOT / 'reports/preprocessing/group_review_v2/record_review_index.csv'
    old = pd.read_csv(old_index, keep_default_na=False, dtype={'version': str, 'c80': str})
    views = pd.read_csv(ROOT / 'reports/preprocessing/similarity_review_v1/view_coverage.csv')
    valid = set(views[views.view.eq('python') & views.graph_eligible].record_id)
    history = pd.read_csv(base / 'datadog_verified_blob_history.csv')
    available = dict(zip(history.record_id, pd.to_datetime(history.label_available_commit_time, utc=True).dt.strftime('%Y-%m-%d')))
    old['ecosystem'] = 'pypi'
    old['name'] = old.normalized_package
    old['label'] = old.dataset.eq('malicious').astype(int)
    old['eligible'] = old.record_id.isin(valid) & old.label.eq(1)
    old['code_content_sha256'] = old.python_content_sha256
    old['code_chars'] = old.python_chars
    old['stratum'] = np.where(old.label.eq(1), 'frozen_datadog_positive', 'original_control_not_reused')
    old['availability_date'] = old.record_id.map(available).fillna('')
    old['effective_date'] = [max(date, available.get(key, date)) for key, date in zip(old.record_id, old.date)]
    new = pd.read_csv(preprocessing / 'coverage.csv', keep_default_na=False, dtype={'version': str})
    new['code_chars'] = pd.to_numeric(new.chars, errors='coerce').fillna(0).astype(int)
    new['c80'] = ''
    new['effective_date'] = new.date
    new['availability_date'] = ''
    columns = ['record_id', 'ecosystem', 'name', 'version', 'label', 'eligible', 'date', 'effective_date',
               'availability_date', 'archive_sha256', 'selected_text_complete', 'code_content_sha256',
               'source_content_sha256', 'code_chars', 'stratum', 'c80']
    index = pd.concat([old[columns], new[columns]], ignore_index=True)
    if not index.record_id.is_unique:
        raise ValueError('Record ID collision')
    unit = equality_links(index)
    index['identity_unit'] = index.record_id.map(unit.find)
    proxy = Union(index.record_id)
    for row in index.itertuples(index=False):
        proxy.join(row.record_id, row.identity_unit)
    first = {}
    for row in old[old.c80.ne('')].itertuples(index=False):
        if row.c80 in first:
            proxy.join(row.record_id, first[row.c80])
        else:
            first[row.c80] = row.record_id
    annotations = pd.read_csv(base / 'campaign_review/campaign_annotations.csv', keep_default_na=False)
    accepted = annotations[annotations.campaign_eligible].copy()
    if accepted.groupby('record_id').campaign_id.nunique().gt(1).any():
        raise ValueError('Ambiguous source campaign assignments need review')
    index['campaign_id'] = index.record_id.map(dict(zip(accepted.record_id, accepted.campaign_id))).fillna('')
    for _, group in accepted.groupby('campaign_id'):
        keys = sorted(set(group.record_id))
        for key in keys[1:]:
            proxy.join(keys[0], key)
    signatures = {}
    with gzip.open(ROOT / 'reports/preprocessing/similarity_review_v1/signatures.jsonl.gz', 'rt') as stream:
        for line in stream:
            row = json.loads(line)
            signatures[row['record_id']] = row['views'].get('python', {}).get('shingles', [])
    with gzip.open(preprocessing / 'signatures.jsonl.gz', 'rt') as stream:
        for line in stream:
            row = json.loads(line)
            signatures[row['record_id']] = row['shingles']
    output.mkdir(exist_ok=False)
    edge_rows = []
    for ecosystem, rows in index.groupby('ecosystem'):
        keys = sorted(rows.record_id)
        for left, right, score in sparse_pairs([signatures[k] for k in keys], config['group_similarity_threshold']):
            proxy.join(keys[left], keys[right])
            edge_rows.append(dict(ecosystem=ecosystem, left_record=keys[left], right_record=keys[right], jaccard=score))
        print(f'Grouped {ecosystem}: {len(keys)} records', flush=True)
    mixed = pd.read_csv(ROOT / 'reports/preprocessing/similarity_review_v1/mixed_edges.csv')
    for row in mixed[mixed.jaccard.ge(config['group_similarity_threshold'])].itertuples(index=False):
        proxy.join(row.left_record, row.right_record)
    index['proxy_group'] = index.record_id.map(proxy.find)
    pd.DataFrame(edge_rows).to_csv(output / 'code_edges.csv', index=False)
    index.to_csv(output / 'index.csv', index=False)
    with gzip.open(output / 'signatures.jsonl.gz', 'wt') as stream:
        for key in sorted(signatures):
            stream.write(json.dumps(dict(record_id=key, shingles=signatures[key])) + '\n')
    del signatures
    assignments, summaries, targets = [], [], []
    pypi = index[index.ecosystem.eq('pypi')].copy()
    eligible = pypi[pypi.eligible]
    for campaign, rows in eligible[eligible.campaign_id.ne('')].groupby('campaign_id'):
        first_date = pypi[pypi.campaign_id.eq(campaign)].effective_date.min()
        chosen = len(rows) >= 5 and rows.identity_unit.nunique() >= 4 and first_date >= config['pypi_validation_end']
        targets.append(dict(campaign_id=campaign, records=len(rows), identity_units=rows.identity_unit.nunique(),
                            first_effective_date=first_date, selected=chosen))
    first_positive = pypi[pypi.label.eq(1)].groupby('proxy_group').effective_date.min()
    def save(frame, experiment, seed, target_component=None):
        validate(frame, target_component)
        frame['experiment'] = experiment
        frame['seed'] = seed
        frame['target_component'] = target_component or ''
        for part, group in frame.groupby('partition'):
            summaries.append(dict(experiment=experiment, seed=seed, partition=part, records=len(group),
                                  positives=int(group.label.sum()), negatives=int(group.label.eq(0).sum()), target_records=int(group.is_target.sum())))
        assignments.append(frame)
    for target in [r['campaign_id'] for r in targets if r['selected']]:
        component = pypi[pypi.campaign_id.eq(target)].proxy_group.iloc[0]
        for seed in config['seeds']:
            rng = np.random.default_rng(seed)
            frame = pypi.copy()
            frame['partition'] = 'excluded'
            frame['is_target'] = frame.campaign_id.eq(target)
            safe = frame.eligible & frame.proxy_group.ne(component)
            historical_controls = frame[safe & frame.stratum.eq('independent_2023_random_benchmark_control')]
            control_training_groups = partition_keys(historical_controls.proxy_group, .8, rng)
            h_train = safe & frame.stratum.eq('independent_2023_random_benchmark_control') & frame.proxy_group.isin(control_training_groups)
            h_validation = safe & frame.stratum.eq('independent_2023_random_benchmark_control') & ~frame.proxy_group.isin(control_training_groups)
            train = safe & frame.label.eq(1) & frame.effective_date.lt(config['pypi_history_end'])
            validation = safe & frame.label.eq(1) & frame.effective_date.ge(config['pypi_history_end']) & frame.effective_date.lt(config['pypi_validation_end']) & frame.proxy_group.map(first_positive).ge(config['pypi_history_end'])
            # Historical control groups are held out whole even if a positive was
            # linked to them. Do not silently allow train/validation identity overlap.
            reserved = set(frame.loc[h_validation | validation, 'proxy_group'])
            train &= ~frame.proxy_group.isin(reserved)
            h_train &= ~frame.proxy_group.isin(reserved)
            frame.loc[train | h_train, 'partition'] = 'train'
            frame.loc[validation | h_validation, 'partition'] = 'validation'
            future_positive = frame.eligible & frame.label.eq(1) & frame.effective_date.ge(config['pypi_validation_end']) & frame.proxy_group.map(first_positive).ge(config['pypi_validation_end'])
            future_control = frame.eligible & frame.label.eq(0) & ~frame.stratum.eq('independent_2023_random_benchmark_control') & frame.date.ge(config['pypi_validation_end'])
            future = (future_positive | future_control | (frame.eligible & frame.proxy_group.eq(component) & frame.effective_date.ge(config['pypi_validation_end']))) & ~frame.proxy_group.isin(reserved | set(frame.loc[frame.partition.eq('train'), 'proxy_group']))
            target_units = partition_keys(frame[future & frame.is_target].identity_unit, config['pypi_pool_fraction'], rng)
            target_other = set(frame[future & frame.proxy_group.eq(component) & ~frame.is_target].identity_unit) - set(frame[frame.is_target].identity_unit)
            extra_pool = {k for k in sorted(target_other) if rng.random() < .6}
            pool_groups = set()
            for label in [0, 1]:
                keys = frame[future & frame.proxy_group.ne(component) & frame.label.eq(label)].proxy_group
                pool_groups |= partition_keys(keys, .6, rng)
            pool = future & ((frame.proxy_group.eq(component) & frame.identity_unit.isin(target_units | extra_pool)) | (frame.proxy_group.ne(component) & frame.proxy_group.isin(pool_groups)))
            frame.loc[future, 'partition'] = 'evaluation'
            frame.loc[pool, 'partition'] = 'pool'
            if not frame[frame.partition.eq('evaluation')].is_target.any() or not frame[pool].is_target.any():
                raise ValueError('Empty target partition')
            save(frame, 'pypi:' + target, seed, component)
    npm = index[index.ecosystem.eq('npm')].copy()
    positions = np.flatnonzero(npm.eligible.to_numpy())
    for seed in config['seeds']:
        frame = npm.copy()
        frame['partition'] = 'excluded'
        frame['is_target'] = frame.label.eq(1)
        selected = frame.iloc[positions]
        folds = list(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed).split(selected, selected.label, selected.proxy_group))
        for fold, (_, local) in enumerate(folds):
            frame.loc[selected.iloc[local].index, 'partition'] = ['evaluation', 'validation', 'pool', 'train', 'train'][fold]
        save(frame, 'npm:group_heldout_pool_updating', seed)
    pd.concat(assignments, ignore_index=True).to_csv(output / 'splits.csv', index=False)
    pd.DataFrame(summaries).to_csv(output / 'split_summary.csv', index=False)
    pd.DataFrame(targets).to_csv(output / 'target_feasibility.csv', index=False)
    (output / 'protocol.json').write_bytes((base / 'EXTENSION_PROTOCOL.json').read_bytes())
    paths = [Path(__file__).resolve(), base / 'EXTENSION_PROTOCOL.json', preprocessing / 'run.json', preprocessing / 'coverage.csv',
             base / 'campaign_review/run.json', base / 'datadog_verified_blob_history.csv', old_index]
    (output / 'run.json').write_text(json.dumps(dict(status='complete', utc=datetime.now(timezone.utc).isoformat(),
        input_sha256={str(p.relative_to(ROOT)): sha256(p) for p in paths},
        output_sha256={p.name: sha256(p) for p in output.iterdir()}), indent=2) + '\n')
    print(pd.DataFrame(targets)[lambda f: f.selected].to_string(index=False))
    print(pd.DataFrame(summaries).query('partition == "evaluation"').to_string(index=False))


if __name__ == '__main__':
    main()
