"""Metadata-only duplicate review and grouping sensitivity; no archive reads/training.

Usage: .venv/bin/python -B extract/review_groups.py --output reports/preprocessing/group_review_v1
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / 'reports/preprocessing/static_v3_final'


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def known_literal(digest):
    # Compare only explicit inert literals; do not infer unknown contents from names.
    for label, data in [('single_LF', b'\n'), ('single_CRLF', b'\r\n'), ('single_space', b' ')]:
        if hashlib.sha256(data).hexdigest() == digest:
            return label
    return 'not_identified'


def components(records, keys):
    """Union nonempty equality keys; fingerprint edges require complete reads.

    Stable component ID is its smallest record ID, independent of row order.
    Existing cXX labels are evaluator-only legacy metadata, never fitted features.
    """
    parent = {r['record_id']: r['record_id'] for r in records}

    def find(item):
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    first = {}
    for row in records:
        for key in keys:
            value = row.get(key, '')
            if value is None or value == '':
                continue
            if key.endswith('_content_sha256'):
                scope = key.split('_')[0]
                chars = row.get('python_chars' if scope == 'python' else 'source_chars', 0)
                if not row.get('selected_text_complete') or row.get('status') != 'ok' or chars <= 0:
                    continue
            token = (key, value)
            if token in first:
                a, b = find(row['record_id']), find(first[token])
                parent[max(a, b)] = min(a, b)
            else:
                first[token] = row['record_id']
    return {record: find(record) for record in parent}


def views():
    base = ['normalized_package', 'source_content_sha256']
    return {'identity': ['normalized_package'], 'identity_source': base,
            'identity_source_python_diagnostic': base + ['python_content_sha256'],
            **{f'identity_source_{c}': base + [c] for c in ['c70', 'c80', 'c90', 'c95']}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to((ROOT / 'reports/preprocessing').resolve()) or output.exists():
        parser.error('Choose a NEW directory under reports/preprocessing')
    paths = [STATIC / n for n in ['run.json', 'coverage.csv', 'members.csv', 'content_duplicate_groups.csv']]
    paths.append(ROOT / 'data/clusters.csv')
    inputs = {str(p.relative_to(ROOT)): sha256(p) for p in paths}
    previous = json.loads((STATIC / 'run.json').read_text())
    if previous['status'] != 'complete':
        raise ValueError('Preprocessing run is not complete')
    for name in ['coverage.csv', 'members.csv', 'content_duplicate_groups.csv']:
        if sha256(STATIC / name) != previous['output_sha256'][name]:
            raise ValueError(f'Preprocessing output hash mismatch: {name}')
    coverage = pd.read_csv(STATIC / 'coverage.csv', keep_default_na=False)
    clusters = pd.read_csv(ROOT / 'data/clusters.csv', dtype=str, keep_default_na=False)
    members = pd.read_csv(STATIC / 'members.csv', keep_default_na=False)
    duplicates = pd.read_csv(STATIC / 'content_duplicate_groups.csv', keep_default_na=False)
    if not coverage.record_id.is_unique or not coverage.path.is_unique or not clusters.path.is_unique:
        raise ValueError('Duplicate record IDs/paths')
    if not set(clusters.path) <= set(coverage.path):
        raise ValueError('Legacy cluster paths absent from current coverage')
    merged = coverage.merge(clusters[['path', 'c70', 'c80', 'c90', 'c95']], on='path',
                            how='left', validate='one_to_one').fillna('')
    accepted = members[members.outcome.eq('accepted')].copy()
    accepted['basename'] = accepted.name_json.map(lambda name: PurePosixPath(json.loads(name)).name)
    python = accepted[accepted.is_python]
    packaging = python.groupby('record_id').basename.apply(lambda names: all(n == 'setup.py' for n in names))
    merged['python_only_setup_filename'] = merged.record_id.map(lambda key: bool(packaging.get(key, False)))
    joined = duplicates.merge(merged, on='record_id', suffixes=('_duplicate', ''), validate='many_to_one')
    review = []
    for (scope, digest), group in joined.groupby(['scope', 'content_sha256'], sort=True):
        complete = group.selected_text_complete & group.status.eq('ok')
        keys = set(group.normalized_package)
        versions = set(group.version) - {''}
        relation = ('multiple_canonical_packages' if len(keys) > 1 else
                    'same_package_unknown_versions' if group.version.eq('').any() else
                    'same_package_multiple_versions' if len(versions) > 1 else
                    'same_package_same_known_version')
        review.append(dict(scope=scope, content_sha256=digest, rows=len(group),
            complete_rows=int(complete.sum()), incomplete_rows=int((~complete).sum()),
            canonical_packages=len(keys), literal_names=group.package.nunique(),
            known_versions=len(versions), unknown_version_rows=int(group.version.eq('').sum()),
            relation=relation, legacy_c80_groups=group.loc[group.c80.ne(''), 'c80'].nunique(),
            missing_legacy_cluster_rows=int(group.c80.eq('').sum()),
            all_python_is_setup_filename=bool(group.python_only_setup_filename.all()),
            min_python_files=int(group.python_files.min()), max_python_files=int(group.python_files.max()),
            first_recorded_date=group.date.min(), last_recorded_date=group.date.max(),
            packages_json=json.dumps(sorted(group.package.unique().tolist())),
            record_ids_json=json.dumps(sorted(group.record_id.tolist())),
            review_status='requires_content_or_external_evidence',
            comment='Filename patterns and byte matches do not establish benignness, payload identity, or campaigns'))
    review_frame = pd.DataFrame(review)
    fragmented = []
    for package, group in merged[merged.c80.ne('')].groupby('normalized_package'):
        ids = sorted(group.c80.unique().tolist(), key=int)
        if len(ids) > 1:
            fragmented.append(dict(normalized_package=package, records=len(group), c80_groups=len(ids),
                                   cluster_ids_json=json.dumps(ids), record_ids_json=json.dumps(sorted(group.record_id))))

    # Review individual cross-class file hashes without opening or exporting payloads.
    nonempty = accepted[accepted.read_bytes.gt(0)]
    cross_rows = []
    for digest, group in nonempty.groupby('raw_sha256'):
        if group.dataset.nunique() < 2:
            continue
        if group.read_bytes.nunique() != 1:
            raise ValueError('Same file hash associated with inconsistent byte counts')
        bases = sorted(group.basename.unique().tolist())
        kind = ('metadata_names' if all(n in {'PKG-INFO', 'METADATA'} for n in bases) else
                'setup_filename' if bases == ['setup.py'] else
                'python_filenames' if all(n.lower().endswith('.py') for n in bases) else
                'documentation_filenames' if all(PurePosixPath(n).suffix.lower() in {'.txt', '.md', '.rst'} for n in bases)
                else 'mixed_or_other_filenames')
        cross_rows.append(dict(raw_sha256=digest, archives=group.record_id.nunique(),
                               file_bytes=int(group.read_bytes.iloc[0]), verified_literal=known_literal(digest),
                               malicious_archives=group[group.dataset.eq('malicious')].record_id.nunique(),
                               presumed_benign_archives=group[group.dataset.eq('presumed_benign')].record_id.nunique(),
                               basename_pattern=kind, basenames_json=json.dumps(bases),
                               record_ids_json=json.dumps(sorted(group.record_id.unique().tolist())),
                               interpretation='shared_bytes_only_not_label_conflict_or_campaign'))

    summary, assignments, details, temporal = [], [], [], []
    cohort_masks = {'all_records': pd.Series(True, index=merged.index),
                    'readable_positive': merged.status.eq('ok') & merged.source_chars.gt(0),
                    'complete_positive': merged.status.eq('ok') & merged.selected_text_complete & merged.source_chars.gt(0)}
    # Preserve grouping constraints via excluded records: form all-record components,
    # then restrict membership to each cohort. Rebuilding on retained records alone
    # can incorrectly sever transitive links through excluded/partial records.
    for name, keys in views().items():
        mapping = components(merged.to_dict('records'), keys)
        for cohort, mask in cohort_masks.items():
            frame = merged.loc[mask].copy()
            frame['candidate_group'] = frame.record_id.map(mapping)
            sizes = frame.groupby('candidate_group').size()
            summary.append(dict(cohort=cohort, rule=name, rows=len(frame), groups=len(sizes),
                                singletons=int(sizes.eq(1).sum()), largest=int(sizes.max()),
                                largest_fraction=float(sizes.max() / len(frame)),
                                rows_with_legacy_cluster=int(frame.c80.ne('').sum())))
            for row in frame.itertuples(index=False):
                assignments.append(dict(cohort=cohort, rule=name, record_id=row.record_id,
                                        candidate_group=row.candidate_group))
            for label, group in frame.groupby('candidate_group'):
                details.append(dict(cohort=cohort, rule=name, candidate_group=label, rows=len(group),
                                    canonical_packages=group.normalized_package.nunique(),
                                    malicious_rows=int(group.dataset.eq('malicious').sum()),
                                    presumed_benign_rows=int(group.dataset.eq('presumed_benign').sum()),
                                    first_recorded_date=group.date.min(), last_recorded_date=group.date.max()))
            # Malicious discovery dates only: benign upload dates are a different event.
            malicious = frame[frame.dataset.eq('malicious')]
            for cutoff in ['2024-01-01', '2025-01-01', '2026-01-01']:
                older = set(malicious.loc[malicious.date < cutoff, 'candidate_group'])
                later = malicious[malicious.date >= cutoff]
                crossing = later[later.candidate_group.isin(older)]
                temporal.append(dict(cohort=cohort, rule=name, discovery_cutoff=cutoff,
                                     older_rows=int((malicious.date < cutoff).sum()), later_rows=len(later),
                                     cross_cutoff_groups=crossing.candidate_group.nunique(),
                                     later_rows_in_old_groups=len(crossing),
                                     later_rows_in_new_groups=len(later) - len(crossing)))
    if any(sha256(ROOT / path) != digest for path, digest in inputs.items()):
        raise ValueError('Input changed during review')
    output.mkdir(parents=True, exist_ok=False)
    tables = {'duplicate_review.csv': review_frame, 'package_cluster_fragmentation.csv': pd.DataFrame(fragmented),
              'cross_class_shared_files.csv': pd.DataFrame(cross_rows),
              'group_sensitivity.csv': pd.DataFrame(summary), 'candidate_assignments.csv': pd.DataFrame(assignments),
              'candidate_group_details.csv': pd.DataFrame(details), 'discovery_cutoff_diagnostics.csv': pd.DataFrame(temporal),
              'record_review_index.csv': merged}
    policy = merged[['record_id', 'dataset', 'category', 'status', 'stop_reason',
                     'source_chars', 'selected_text_complete', 'no_text_reason']].copy()
    policy['proposed_role'] = policy.apply(lambda r:
        'unsupported_abstain' if r.status != 'ok' else
        'no_text_no_prediction' if r.source_chars <= 0 else
        'primary_candidate' if r.selected_text_complete else 'partial_sensitivity_candidate', axis=1)
    policy['decision_status'] = 'proposal_not_final_dataset_selection'
    tables['coverage_decisions.csv'] = policy
    for name, frame in tables.items():
        frame.to_csv(output / name, index=False)
    (output / 'review_groups.py').write_bytes(Path(__file__).read_bytes())
    run = dict(status='complete', utc=datetime.now(timezone.utc).isoformat(), command=[sys.executable, *sys.argv],
               python=sys.version, pandas=pd.__version__,
               input_sha256=inputs, code_sha256=sha256(Path(__file__)), seed=None,
               rules=views(), grouping_scope='all records first, then cohort restriction',
               fingerprint_edge_policy='complete ok positive source/python text only',
               similarity_policy='existing malicious-only cluster labels; no similarities recomputed',
               output_sha256={name: sha256(output / name) for name in tables},
               no_archive_reads=True, no_training=True, no_final_splits=True)
    (output / 'run.json').write_text(json.dumps(run, indent=2) + '\n')
    print(f'Complete: {len(merged)} records; {len(review)} fingerprint groups; '
          f'{len(fragmented)} fragmented identities; {len(cross_rows)} cross-class file groups')
    print(pd.DataFrame(summary).to_string(index=False))


if __name__ == '__main__':
    main()
