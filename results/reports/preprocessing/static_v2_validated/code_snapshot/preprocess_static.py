"""Generate new coverage/fingerprint reports; never write raw data or legacy CSVs.

Example: .venv/bin/python -B extract/preprocess_static.py --output reports/preprocessing/static_v2_validated
"""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import re
import sys
import time

from bounded_reader import LIMITS, POLICY_VERSION, isolated_read

ROOT = Path(__file__).resolve().parents[1]


def sha256(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def load_csv(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


def write_csv(path, rows, columns):
    with path.open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if not output.is_relative_to((ROOT / 'reports/preprocessing').resolve()):
        parser.error('Output must be a new directory under reports/preprocessing')
    if output.exists():
        parser.error('Output directory already exists; select a new run directory')
    inventories = [(ROOT / 'data/pypi_inventory.csv', 'malicious',
                    ROOT / 'data/malicious-software-packages-dataset/samples/pypi'),
                   (ROOT / 'data/benign_inventory.csv', 'presumed_benign', ROOT / 'data/benign')]
    input_hashes = {str(path.relative_to(ROOT)): sha256(path) for path, _, _ in inventories}
    baseline_path = ROOT / 'reports/eda/archive_manifest.csv'
    baseline_hash = sha256(baseline_path)
    baseline = {r['path']: r['sha256'] for r in load_csv(baseline_path)}
    records = []
    for inventory, label, allowed in inventories:
        for row in load_csv(inventory):
            path = Path(row['path']).resolve()
            if not path.is_relative_to(allowed.resolve()) or not path.is_file():
                raise ValueError(f'Invalid input path: {path}')
            if str(path) not in baseline:
                raise ValueError(f'Input missing from audit archive manifest: {path}')
            row.update(dataset=label, inventory=str(inventory.relative_to(ROOT)), path=str(path))
            records.append(row)
    if len({r['path'] for r in records}) != len(records):
        raise ValueError('Duplicate input paths')
    output.mkdir(parents=True, exist_ok=False)
    snapshot = output / 'code_snapshot'
    snapshot.mkdir()
    for source in [Path(__file__).resolve(), ROOT / 'extract/bounded_reader.py']:
        (snapshot / source.name).write_bytes(source.read_bytes())
    started = datetime.now(timezone.utc).isoformat()
    run = dict(status='running', started_utc=started, policy_version=POLICY_VERSION,
               limits=LIMITS, seed=None, deterministic_selection='archive member order; whole-file skips',
               command=[sys.executable, *sys.argv], python=platform.python_version(),
               input_csv_sha256=input_hashes, audit_archive_manifest_sha256=baseline_hash,
               code_sha256={str(p.relative_to(ROOT)): sha256(p) for p in
                            [Path(__file__).resolve(), ROOT / 'extract/bounded_reader.py']},
               no_package_execution=True, no_extraction=True, no_training=True,
               source_csvs_unchanged=None, archive_hashes_unchanged=None)
    manifest_path = output / 'run.json'
    manifest_path.write_text(json.dumps(run, indent=2) + '\n')
    progress_path = output / 'progress.log'
    progress_path.write_text('Command: ' + json.dumps(run['command']) + '\n'
                             + 'Started UTC: ' + started + '\n')

    def progress(message):
        print(message, flush=True)
        with progress_path.open('a') as stream:
            stream.write(message + '\n')
    coverage, fingerprints, file_index = [], defaultdict(list), defaultdict(list)
    member_columns = ['record_id', 'dataset', 'archive_sha256', 'name_json', 'name_truncated',
                      'declared_bytes', 'selected', 'outcome', 'read_bytes', 'raw_sha256',
                      'text_sha256', 'n_chars', 'replacement_chars', 'invalid_utf8',
                      'is_python', 'is_metadata']
    member_count = 0
    try:
        with (output / 'members.csv').open('x', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=member_columns)
            writer.writeheader()
            for index, record in enumerate(records):
                path = Path(record['path'])
                archive_hash = sha256(path)
                if archive_hash != baseline[record['path']]:
                    raise ValueError(f'Archive differs from audited snapshot: {path}')
                before = time.monotonic()
                result = isolated_read(path)
                elapsed = time.monotonic() - before
                if sha256(path) != archive_hash:
                    raise ValueError(f'Archive changed during read: {path}')
                members = result.pop('members')
                counts = Counter(m['outcome'] for m in members)
                record_id = f'r{index:05d}'
                row = dict(record_id=record_id, dataset=record['dataset'],
                           package=record['package'], normalized_package=re.sub(r'[-_.]+', '-', record['package']).lower(),
                           version=record['version'], category=record.get('category', ''),
                           source=record.get('source', ''), date=record['date'], path=record['path'],
                           archive_sha256=archive_hash, elapsed_seconds=round(elapsed, 6),
                           **result, observed_members=len(members),
                           outcomes_json=json.dumps(dict(sorted(counts.items()))))
                coverage.append(row)
                for member in members:
                    writer.writerow(dict(record_id=record_id, dataset=record['dataset'],
                                         archive_sha256=archive_hash, **member))
                    member_count += 1
                    if member['outcome'] == 'accepted' and member['read_bytes'] > 0:
                        file_index[member['raw_sha256']].append((record_id, record['dataset']))
                for scope in ['selected', 'source', 'python']:
                    digest = row.get(f'{scope}_content_sha256')
                    chars = row.get({'selected': 'n_chars', 'source': 'source_chars', 'python': 'python_chars'}[scope], 0)
                    if digest and chars:
                        fingerprints[(scope, digest)].append(row)
                if (index + 1) % 100 == 0 or index + 1 == len(records):
                    progress(f'Processed {index + 1}/{len(records)} archives')
        columns = list(dict.fromkeys(k for row in coverage for k in row))
        write_csv(output / 'coverage.csv', coverage, columns)
        duplicate_rows = []
        for (scope, digest), rows in sorted(fingerprints.items()):
            if len(rows) < 2:
                continue
            for row in rows:
                duplicate_rows.append(dict(scope=scope, content_sha256=digest,
                    group_size=len(rows), cross_class=len({r['dataset'] for r in rows}) > 1,
                    record_id=row['record_id'], dataset=row['dataset'], package=row['package'],
                    version=row['version'], reader_status=row['status'],
                    selected_text_complete=row['selected_text_complete']))
        write_csv(output / 'content_duplicate_groups.csv', duplicate_rows,
                  ['scope', 'content_sha256', 'group_size', 'cross_class', 'record_id',
                   'dataset', 'package', 'version', 'reader_status', 'selected_text_complete'])
        shared_files = [dict(raw_sha256=digest, occurrences=len(rows),
                            archives=len({r[0] for r in rows}),
                            cross_class=len({r[1] for r in rows}) > 1)
                        for digest, rows in sorted(file_index.items()) if len({r[0] for r in rows}) > 1]
        write_csv(output / 'shared_file_hashes.csv', shared_files,
                  ['raw_sha256', 'occurrences', 'archives', 'cross_class'])
        summary = Counter((r['dataset'], r['category'], r['status'], r.get('stop_reason') or '',
                           r['selected_text_complete']) for r in coverage)
        write_csv(output / 'coverage_summary.csv',
                  [dict(dataset=k[0], category=k[1], status=k[2], stop_reason=k[3],
                        selected_text_complete=k[4], rows=n) for k, n in sorted(summary.items())],
                  ['dataset', 'category', 'status', 'stop_reason', 'selected_text_complete', 'rows'])
        unchanged = all(sha256(ROOT / p) == expected for p, expected in input_hashes.items())
        if not unchanged or sha256(baseline_path) != baseline_hash:
            raise ValueError('Input CSV changed during run')
        if any(sha256(ROOT / path) != expected for path, expected in run['code_sha256'].items()):
            raise ValueError('Reader or driver source changed during run')
        run.update(status='complete', finished_utc=datetime.now(timezone.utc).isoformat(),
                   rows=len(coverage), member_rows=member_count, source_csvs_unchanged=True,
                   archive_hashes_unchanged=True,
                   status_counts=dict(Counter(r['status'] for r in coverage)),
                   output_sha256={p.name: sha256(p) for p in sorted(output.glob('*.csv'))})
    except BaseException as error:
        run.update(status='failed', error_type=type(error).__name__, error=str(error),
                   finished_utc=datetime.now(timezone.utc).isoformat())
        raise
    finally:
        manifest_path.write_text(json.dumps(run, indent=2) + '\n')
    progress(json.dumps({k: run[k] for k in ['status', 'rows', 'member_rows', 'status_counts']}, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
