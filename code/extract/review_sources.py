"""Deterministic representative static inspection; no training or campaign labels.

Run with --output reports/preprocessing/source_review_v1 (must be a NEW directory).
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
from itertools import combinations
import json
from pathlib import Path
import sys

import pandas as pd

from inspect_source import (LIMITS, MAX_CHARS, MAX_TOKENS, SHINGLE_WIDTH, MAX_NODES,
                            MAX_SIGNALS, VERSION, isolated_inspect, jaccard)

ROOT = Path(__file__).resolve().parents[1]
REVIEW = ROOT / 'reports/preprocessing/group_review_v2'
STATIC = ROOT / 'reports/preprocessing/static_v3_final'
MAX_SAMPLE = 100
MAX_PER_FINGERPRINT = 12


def sha256(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def select_records(index, review):
    """Predeclared metadata-only selection, independent of AST findings."""
    eligible = index[index.status.eq('ok') & index.selected_text_complete & index.source_chars.gt(0)]
    targets, memberships = [], []

    def add(target, kind, original, chosen):
        targets.append(dict(target=target, kind=kind, total_rows=len(original), eligible_rows=int(original.record_id.isin(eligible.record_id).sum()),
                            sampled_rows=len(chosen), selection_status='selected' if len(chosen) else 'no_complete_candidates'))
        memberships.extend(dict(target=target, kind=kind, record_id=key) for key in chosen.record_id)

    wanted = review[(review.scope.eq('source') & review.canonical_packages.gt(1)) |
                    (review.scope.eq('python') & (review.canonical_packages.gt(1) | review.legacy_c80_groups.gt(1)))]
    for row in wanted.sort_values(['scope', 'content_sha256']).itertuples(index=False):
        original = index[index.record_id.isin(json.loads(row.record_ids_json))]
        chosen = eligible[eligible.record_id.isin(original.record_id)].sort_values('record_id')
        chosen = chosen.drop_duplicates(['normalized_package', 'c80']).head(MAX_PER_FINGERPRINT)
        add(f'fingerprint:{row.scope}:{row.content_sha256}', 'fingerprint', original, chosen)
    for column, top in [('c80', 3), ('c95', 1)]:
        present = index[index[column].ne('')]
        counts = present.groupby(column).size()
        labels = sorted(counts.index, key=lambda key: (-counts[key], int(key)))[:top]
        for label in labels:
            original = index[index[column].eq(label)]
            chosen = eligible[eligible[column].eq(label)].sort_values(['date', 'normalized_package', 'record_id'])
            positions = sorted({0, len(chosen) // 2, len(chosen) - 1}) if len(chosen) else []
            add(f'legacy:{column}:{label}', 'legacy_component', original, chosen.iloc[positions])
    controls = eligible[eligible.dataset.eq('presumed_benign')].sort_values(['date', 'normalized_package', 'record_id'])
    positions = sorted({0, len(controls) // 2, len(controls) - 1}) if len(controls) else []
    add('controls:presumed_benign', 'presumed_benign_control',
        index[index.dataset.eq('presumed_benign')], controls.iloc[positions])
    if len({row['record_id'] for row in memberships}) > MAX_SAMPLE:
        raise ValueError('Deterministic selection exceeds global sample ceiling')
    return targets, memberships


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to((ROOT / 'reports/preprocessing').resolve()) or output.exists():
        parser.error('Choose a NEW directory under reports/preprocessing')
    paths = [REVIEW / n for n in ['run.json', 'record_review_index.csv', 'duplicate_review.csv']]
    paths += [STATIC / 'run.json', STATIC / 'members.csv']
    inputs = {str(p.relative_to(ROOT)): sha256(p) for p in paths}
    review_run = json.loads((REVIEW / 'run.json').read_text())
    static_run = json.loads((STATIC / 'run.json').read_text())
    if review_run['status'] != 'complete' or static_run['status'] != 'complete':
        raise ValueError('Preceding run incomplete')
    for name in ['record_review_index.csv', 'duplicate_review.csv']:
        if sha256(REVIEW / name) != review_run['output_sha256'][name]:
            raise ValueError(f'Review hash mismatch: {name}')
    if sha256(ROOT / 'extract/bounded_reader.py') != static_run['code_sha256']['extract/bounded_reader.py']:
        raise ValueError('Archive reader differs from authoritative preprocessing policy')
    if sha256(STATIC / 'members.csv') != static_run['output_sha256']['members.csv']:
        raise ValueError('Baseline member report changed')
    index = pd.read_csv(REVIEW / 'record_review_index.csv', keep_default_na=False,
                        dtype={'version': str, 'c80': str, 'c95': str})
    review = pd.read_csv(REVIEW / 'duplicate_review.csv', keep_default_na=False)
    if not index.record_id.is_unique:
        raise ValueError('Record IDs not unique')
    targets, memberships = select_records(index, review)
    selected_ids = sorted({row['record_id'] for row in memberships})
    selected = index[index.record_id.isin(selected_ids)].sort_values('record_id')
    code_paths = [Path(__file__).resolve(), ROOT / 'extract/inspect_source.py', ROOT / 'extract/bounded_reader.py']
    code_hashes = {str(p.relative_to(ROOT)): sha256(p) for p in code_paths}
    output.mkdir(parents=True, exist_ok=False)
    (output / 'code_snapshot').mkdir()
    for path in code_paths:
        (output / 'code_snapshot' / path.name).write_bytes(path.read_bytes())
    selection = pd.DataFrame(memberships).merge(selected[['record_id', 'package', 'version', 'dataset', 'path', 'archive_sha256']],
                                               on='record_id', validate='many_to_one')
    selection.to_csv(output / 'selection.csv', index=False)
    pd.DataFrame(targets).to_csv(output / 'target_summary.csv', index=False)
    run = dict(status='running', utc_started=datetime.now(timezone.utc).isoformat(), command=[sys.executable, *sys.argv],
               inspection_version=VERSION, python=sys.version, pandas=pd.__version__, seed=None,
               input_sha256=inputs, code_sha256=code_hashes, archive_limits=LIMITS,
               inspection_limits=dict(chars_per_view=MAX_CHARS, tokens_per_view=MAX_TOKENS,
                                      shingle_width=SHINGLE_WIDTH, ast_nodes_per_file=MAX_NODES,
                                      signals_per_file=MAX_SIGNALS, max_sample=MAX_SAMPLE,
                                      max_per_fingerprint=MAX_PER_FINGERPRINT),
               selection='lexical first per canonical-name/c80 cell; earliest/median/latest component and control records',
               no_execution=True, no_extraction=True, no_payload_persistence=True, no_payload_decoding=True,
               no_training=True, no_campaign_labels=True)
    manifest = output / 'run.json'
    manifest.write_text(json.dumps(run, indent=2) + '\n')
    all_files, evidence, archives, view_rows, pair_rows, results = [], [], [], [], [], {}
    try:
        for count, record in enumerate(selected.itertuples(index=False), start=1):
            path = Path(record.path).resolve()
            allowed = [ROOT / 'data/benign', ROOT / 'data/malicious-software-packages-dataset/samples/pypi']
            if not any(path.is_relative_to(root.resolve()) for root in allowed):
                raise ValueError('Selected path outside expected archive directories')
            if sha256(path) != record.archive_sha256:
                raise ValueError(f'Archive differs from audited snapshot: {record.record_id}')
            result = isolated_inspect(path)
            if sha256(path) != record.archive_sha256:
                raise ValueError(f'Archive changed during inspection: {record.record_id}')
            results[record.record_id] = result
            if result['status'] == 'ok':
                for key in ['selected_content_sha256', 'source_content_sha256', 'python_content_sha256']:
                    if (result.get(key) or '') != getattr(record, key):
                        raise ValueError(f'Content fingerprint mismatch for {record.record_id}: {key}')
                if not result['selected_text_complete']:
                    raise ValueError('Previously complete source became incomplete')
            archive = dict(record_id=record.record_id, package=record.package, dataset=record.dataset,
                           archive_sha256=record.archive_sha256, status=result['status'],
                           selected_text_complete=result['selected_text_complete'],
                           source_content_sha256=result.get('source_content_sha256'),
                           python_content_sha256=result.get('python_content_sha256'),
                           files=len(result['files']), python_files=sum(f['is_python'] for f in result['files']))
            counts = Counter()
            for file in result['files']:
                signals = file['signals']
                base = {k: v for k, v in file.items() if k != 'signals'}
                all_files.append(dict(record_id=record.record_id, **base))
                for signal in signals:
                    evidence.append(dict(record_id=record.record_id, name_json=file['name_json'],
                                         raw_sha256=file['raw_sha256'], parse_status=file['parse_status'], **signal))
                    counts[signal['tag']] += 1
            archive['signal_counts_json'] = json.dumps(dict(sorted(counts.items())))
            archives.append(archive)
            for view, data in result['views'].items():
                view_rows.append(dict(record_id=record.record_id, view=view,
                                      **{k: v for k, v in data.items() if k != 'shingles'}))
            message = f'Inspected {count}/{len(selected)}: {record.record_id} status={result["status"]}'
            print(message, flush=True)
            with (output / 'progress.log').open('a') as stream:
                stream.write(message + '\n')
        for target in targets:
            ids = sorted({m['record_id'] for m in memberships if m['target'] == target['target']})
            for left, right in combinations(ids, 2):
                for view in ['mixed', 'python', 'python_without_setup']:
                    a = results[left]['views'].get(view)
                    b = results[right]['views'].get(view)
                    if a is None or b is None:
                        score, reason = None, 'inspection_failed'
                    else:
                        score = jaccard(a['shingles'], b['shingles'])
                        reason = 'measured_bounded_prefix' if score is not None else 'empty_or_short_view'
                    pair_rows.append(dict(target=target['target'], kind=target['kind'],
                                          left_record=left, right_record=right, view=view,
                                          hashed_fivegram_jaccard=score, reason=reason,
                                          either_view_truncated=bool(a and b and any(a[k] or b[k] for k in
                                              ['chars_truncated', 'tokens_truncated']))))
        tables = {'archive_inspection.csv': pd.DataFrame(archives), 'file_inspection.csv': pd.DataFrame(all_files),
                  'signal_evidence.csv': pd.DataFrame(evidence, columns=['record_id', 'name_json', 'raw_sha256',
                                      'parse_status', 'tag', 'line', 'column']),
                  'view_coverage.csv': pd.DataFrame(view_rows), 'sampled_pairwise.csv': pd.DataFrame(pair_rows)}
        for name, frame in tables.items():
            frame.to_csv(output / name, index=False)
        if any(sha256(ROOT / p) != h for p, h in {**inputs, **code_hashes}.items()):
            raise ValueError('Input metadata or source changed during inspection')
        failures = [row['record_id'] for row in archives if row['status'] != 'ok']
        run.update(status='complete' if not failures else 'inspection_failures',
                   inspected_records=len(selected), targets=len(targets), failed_records=failures,
                   input_hashes_unchanged=True, sampled_archive_hashes_unchanged=True,
                   output_sha256={p.name: sha256(p) for p in sorted(output.glob('*.csv'))})
    except BaseException as error:
        run.update(status='failed', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        run['utc_finished'] = datetime.now(timezone.utc).isoformat()
        manifest.write_text(json.dumps(run, indent=2) + '\n')
    print(f'{run["status"]}: {len(selected)} records, {len(all_files)} non-metadata files, {len(evidence)} static cues')
    return 0 if run['status'] == 'complete' else 1


if __name__ == '__main__':
    raise SystemExit(main())
