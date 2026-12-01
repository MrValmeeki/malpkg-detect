"""Audit existing CSVs and inert archive bytes; never extract or execute samples.

Run: .venv/bin/python -B extract/audit_data_quality.py
Outputs are derived files only. Existing outputs require --overwrite-derived.
"""
import argparse
import hashlib
import importlib.metadata
import json
import platform
import re
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, train_test_split

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = {
    'pypi_inventory': ['category', 'package', 'version', 'layout', 'date', 'size_kb', 'path'],
    'readability': ['path', 'status', 'n_files', 'has_setup', 'n_chars'],
    'clusters': ['category', 'package', 'version', 'layout', 'date', 'size_kb', 'path',
                 'status', 'n_chars', 'c70', 'c80', 'c90', 'c95'],
    'benign_inventory': ['package', 'version', 'source', 'date', 'size_kb', 'path'],
}
TEXT_EXT = {'.py', '.txt', '.cfg', '.toml', '.json', '.md', '.rst', '.ini', '.yml', '.yaml', '.sh', '.js'}
TEXT_NAMES = {'PKG-INFO', 'METADATA', 'setup.py', 'setup.cfg', 'pyproject.toml'}


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def normalized(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def git_info(path, *args):
    # Prevent partial-clone lazy fetching and Git's optional index writes.
    import os
    env = dict(os.environ, GIT_NO_LAZY_FETCH='1', GIT_OPTIONAL_LOCKS='0')
    result = subprocess.run(['git', '-C', str(path), *args], capture_output=True,
                            text=True, env=env, check=False)
    return {'exit_code': result.returncode, 'stdout': result.stdout.strip(),
            'stderr': result.stderr.strip()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--overwrite-derived', action='store_true')
    args = parser.parse_args()
    report = ROOT / 'reports/eda'
    log = ROOT / 'results/logs/data_quality_audit.txt'
    outputs = ['missingness_by_column.csv', 'cluster_exclusion_reasons.csv',
               'duplicate_package_versions.csv', 'archive_manifest.csv',
               'excluded_archive_metadata.csv', 'category_coverage.csv',
               'split_identity_overlap.csv', 'label_manifest_checks.csv',
               'data_quality_checks.csv', 'package_name_aliases.csv',
               'cluster_size_summary.csv', 'data_quality_run.json']
    existing = [p for p in [*(report / n for n in outputs), log] if p.exists()]
    if existing and not args.overwrite_derived:
        parser.error('Derived outputs already exist; preserve them or use --overwrite-derived: '
                     + ', '.join(str(p) for p in existing))
    report.mkdir(parents=True, exist_ok=True)
    log.parent.mkdir(parents=True, exist_ok=True)
    frames, inputs, checks = {}, [], []

    def check(name, ok, detail):
        checks.append(dict(check=name, passed=bool(ok), detail=str(detail)))

    def save(name, data):
        pd.DataFrame(data).to_csv(report / name, index=False)

    for name, columns in SCHEMAS.items():
        path = ROOT / 'data' / f'{name}.csv'
        # Strings preserve release identifiers; empty cells alone denote missing data.
        frame = pd.read_csv(path, dtype='string', keep_default_na=False, na_values=[''])
        if list(frame.columns) != columns:
            raise ValueError(f'Unexpected schema in {path}: {list(frame.columns)}')
        frames[name] = frame
        inputs.append(dict(path=str(path.relative_to(ROOT)), sha256=sha256(path)))
        check(f'{name}:unique_paths', frame.path.is_unique, len(frame))
        check(f'{name}:no_exact_duplicate_rows', not frame.duplicated().any(), frame.duplicated().sum())
        if 'date' in frame:
            check(f'{name}:valid_dates', pd.to_datetime(frame.date, errors='coerce').notna().all(),
                  'Syntactic validity only; date semantics differ across classes')
    save('missingness_by_column.csv', [dict(dataset=n, column=c, rows=len(d),
          missing=int(d[c].isna().sum())) for n, d in frames.items() for c in d])
    inv, rd, cl, benign = (frames[n] for n in SCHEMAS)
    joined = inv.merge(rd, on='path', how='left', validate='one_to_one')
    check('readability_path_set', set(inv.path) == set(rd.path), 'Inventory versus readability')
    expected = joined.status.eq('ok') & pd.to_numeric(joined.n_chars).gt(0)
    check('cluster_filter_membership', set(joined.loc[expected, 'path']) == set(cl.path),
          'status=ok and n_chars>0')
    common = inv.merge(cl, on='path', suffixes=('_inventory', '_cluster'), validate='one_to_one')
    for c in SCHEMAS['pypi_inventory'][:-1]:
        check(f'cluster_metadata:{c}', common[f'{c}_inventory'].fillna('')
              .equals(common[f'{c}_cluster'].fillna('')), 'Compare retained inventory metadata')
    excluded = joined.loc[~joined.path.isin(cl.path)].copy()
    excluded['reason'] = np.select([
        excluded.status.isna().to_numpy(dtype=bool),
        excluded.status.eq('skipped_large').fillna(False).to_numpy(dtype=bool),
        excluded.status.ne('ok').fillna(False).to_numpy(dtype=bool),
        pd.to_numeric(excluded.n_chars).eq(0).fillna(False).to_numpy(dtype=bool)],
        ['missing_readability', 'skipped_large', 'other_non_ok', 'zero_readable_characters'],
        default='readable_but_absent')
    save('cluster_exclusion_reasons.csv', excluded)
    check('exclusion_count', len(excluded) == len(inv) - len(cl), len(excluded))
    check('no_readable_but_absent', not excluded.reason.eq('readable_but_absent').any(),
          excluded.reason.value_counts().to_dict())
    previous = report / 'inventory_excluded_from_clusters.csv'
    if previous.exists():
        check('existing_exclusion_report', set(pd.read_csv(previous).path) == set(excluded.path),
              'Compare exact excluded paths')
    coverage = inv.groupby('category').size().rename('inventory_rows').to_frame()
    coverage['cluster_rows'] = cl.groupby('category').size()
    coverage['excluded_rows'] = coverage.inventory_rows - coverage.cluster_rows.fillna(0)
    coverage['excluded_fraction'] = coverage.excluded_rows / coverage.inventory_rows
    save('category_coverage.csv', coverage.reset_index())

    archive_rows = []
    for dataset, frame, allowed in [('malicious', inv, ROOT / 'data/malicious-software-packages-dataset/samples/pypi'),
                                    ('benign_pilot', benign, ROOT / 'data/benign')]:
        for row in frame.itertuples(index=False):
            path = Path(row.path).resolve()
            if not path.is_relative_to(allowed.resolve()):
                raise ValueError(f'Path outside expected raw directory: {path}')
            exists = path.is_file()
            with path.open('rb') as stream:
                magic = stream.read(4)
            archive_rows.append(dict(dataset=dataset, path=row.path, package=row.package,
                normalized_package=normalized(row.package), version=row.version,
                exists=exists, bytes=path.stat().st_size, sha256=sha256(path),
                size_matches=abs(path.stat().st_size / 1024 - float(row.size_kb)) < 1e-6,
                magic_hex=magic.hex(), format_hint='zip' if magic.startswith(b'PK') else
                'gzip' if magic.startswith(b'\x1f\x8b') else 'other'))
    archives = pd.DataFrame(archive_rows)
    save('archive_manifest.csv', archives)
    aliases = archives[['dataset', 'package', 'normalized_package']].drop_duplicates()
    counts = aliases.groupby(['dataset', 'normalized_package']).package.transform('size')
    save('package_name_aliases.csv', aliases.loc[counts > 1])
    check('archive_sizes', archives.size_matches.all(), 'Compared against CSV size_kb')
    raw = {str(p.resolve()) for p in (ROOT / 'data/malicious-software-packages-dataset/samples/pypi').rglob('*.zip')}
    check('raw_pypi_coverage', raw == set(inv.path), len(raw))
    check('benign_directory_coverage', set(str(p.resolve()) for p in (ROOT / 'data/benign').iterdir()
                                       if p.is_file()) == set(benign.path), len(benign))
    dup = inv.loc[inv.duplicated(['package', 'version'], keep=False)].copy()
    dup['version_known'] = dup.version.notna()
    dup = dup.merge(archives[['path', 'sha256']], on='path', validate='one_to_one')
    save('duplicate_package_versions.csv', dup)

    # Central-directory inspection only, and only archives already accepted by the old size gate.
    # No member is opened or decompressed. Large archives remain uninspected.
    metadata = []
    for row in excluded.itertuples(index=False):
        item = dict(path=row.path, category=row.category, exclusion_reason=row.reason,
                    inspection='not_inspected_large', members=None, eligible_text_members=None,
                    within_file_limit=None, max_member_bytes=None, duplicate_names=None,
                    error=None)
        if Path(row.path).stat().st_size <= 5_000_000:
            try:
                with zipfile.ZipFile(row.path) as archive:
                    members = [i for i in archive.infolist() if not i.is_dir()]
                    eligible = [i for i in members if i.filename.rsplit('/', 1)[-1] in TEXT_NAMES
                                or Path(i.filename.rsplit('/', 1)[-1]).suffix.lower() in TEXT_EXT]
                    item.update(inspection='central_directory_only', members=len(members),
                        eligible_text_members=len(eligible),
                        within_file_limit=sum(i.file_size <= 300_000 for i in eligible),
                        max_member_bytes=max((i.file_size for i in members), default=0),
                        duplicate_names=len(members) - len({i.filename for i in members}))
            except (OSError, zipfile.BadZipFile, ValueError) as error:
                item.update(inspection='metadata_error', error=type(error).__name__)
        metadata.append(item)
    save('excluded_archive_metadata.csv', metadata)

    idx = np.arange(len(cl))
    splits = {'random_70_30': train_test_split(idx, test_size=.3, random_state=0),
        'discovery_time_2024': (idx[cl.date < '2024-01-01'], idx[cl.date >= '2024-01-01']),
        'c80_group_shuffle': next(GroupShuffleSplit(n_splits=1, test_size=.3, random_state=0)
                                 .split(idx, groups=pd.to_numeric(cl.c80)))}
    overlap = []
    for name, (tr, te) in splits.items():
        a, b = cl.iloc[tr], cl.iloc[te]
        overlap.append(dict(split=name, seed=0, train=len(tr), test=len(te),
            shared_normalized_packages=len(set(a.package.map(normalized)) & set(b.package.map(normalized))),
            shared_c80=len(set(a.c80) & set(b.c80))))
    save('split_identity_overlap.csv', overlap)
    cluster_summary = []
    for column in ['c70', 'c80', 'c90', 'c95']:
        sizes = cl.groupby(column).size()
        cluster_summary.append(dict(grouping=column, groups=len(sizes),
                                    singletons=int(sizes.eq(1).sum()), largest=int(sizes.max())))
    save('cluster_size_summary.csv', cluster_summary)

    label_rows = []
    source_manifest = ROOT / 'reports/provenance/pypi_manifest_6bb9b630.json'
    if source_manifest.exists():
        source = json.loads(source_manifest.read_text())
        labels = {}
        for key, value in source.items():
            canonical = normalized(key)
            if value is not None and not isinstance(value, list):
                raise ValueError('Unexpected label manifest value schema')
            if canonical in labels and labels[canonical] != value:
                raise ValueError(f'Conflicting labels for canonical name {canonical}')
            labels[canonical] = value
        for dataset, frame in [('malicious', inv), ('benign_pilot', benign)]:
            for row in frame.itertuples(index=False):
                key = normalized(row.package)
                if key not in labels:
                    status = 'absent_inconclusive'
                elif labels[key] is None:
                    status = 'listed_all_versions_malicious'
                elif pd.isna(row.version):
                    status = 'listed_package_version_unknown'
                else:
                    status = 'listed_affected_version' if row.version in labels[key] else 'listed_other_version_inconclusive'
                label_rows.append(dict(dataset=dataset, package=row.package, version=row.version,
                                       path=row.path, manifest_status=status))
        inputs.append(dict(path=str(source_manifest.relative_to(ROOT)), sha256=sha256(source_manifest)))
        statuses = pd.DataFrame(label_rows)
        positive = statuses.loc[statuses.dataset.eq('malicious'), 'manifest_status']
        check('malicious_manifest_support', positive.isin([
            'listed_all_versions_malicious', 'listed_affected_version']).all(),
            positive.value_counts().to_dict())
    else:
        label_rows.append(dict(dataset='unavailable', manifest_status='source_manifest_not_available'))
    save('label_manifest_checks.csv', label_rows)
    # Verify CSV inputs did not change during this audit.
    for item in inputs:
        check('input_unchanged:' + item['path'], sha256(ROOT / item['path']) == item['sha256'], '')
    save('data_quality_checks.csv', checks)
    versions = {n: importlib.metadata.version(n) for n in
                ['pandas', 'numpy', 'scikit-learn', 'scipy', 'tqdm', 'requests', 'nbconvert', 'ipykernel']}
    run = dict(utc=datetime.now(timezone.utc).isoformat(), argv=sys.argv, root=str(ROOT),
        python=platform.python_version(), dependencies=versions, inputs=inputs,
        audit_script_sha256=sha256(Path(__file__)), seed=0, trained_models=False,
        archive_policy='stream hashes and ZIP central-directory metadata only; no member decompression',
        source_revision=git_info(ROOT / 'data/malicious-software-packages-dataset', 'rev-parse', 'HEAD'),
        project_git_status=git_info(ROOT, 'status', '--short', '--branch'),
        output_sha256={name: sha256(report / name) for name in outputs
                       if name != 'data_quality_run.json'},
        outputs=outputs + [str(log.relative_to(ROOT))])
    (report / 'data_quality_run.json').write_text(json.dumps(run, indent=2) + '\n')
    failed = [c for c in checks if not c['passed']]
    message = '\n'.join([
        f"UTC: {run['utc']}", f'Invocation: {sys.executable} ' + ' '.join(sys.argv),
        'No package code executed; no models trained; raw inputs preserved.',
        f'Rows: malicious={len(inv)}, clusters={len(cl)}, readability={len(rd)}, benign={len(benign)}',
        'Exclusions: ' + str(excluded.reason.value_counts().to_dict()),
        f'Duplicate package/unknown-version rows: {len(dup)}; known versions: {int(dup.version_known.sum())}',
        f'Checks: {len(checks)}; failed: {len(failed)}',
        *[str(c) for c in failed],
        'Outputs: reports/eda/*.csv, reports/eda/data_quality_run.json',
    ]) + '\n'
    log.write_text(message)
    print(message, end='')
    return 1 if failed else 0


if __name__ == '__main__':
    raise SystemExit(main())
