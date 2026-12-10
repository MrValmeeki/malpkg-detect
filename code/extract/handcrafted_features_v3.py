"""Hand-crafted static features (Amalfi/MalGuard-style) for every PyPI record used by extension v3.

Each archive is read by the existing isolated inspector (extract/inspect_source.py, hash-pinned,
run in a resource-limited subprocess). Nothing is installed, imported, extracted to disk or
executed. From the inspector's per-file AST signals we derive interpretable counts:

* sensitive-API call counts by category (process, network, socket, decode, dynamic code,
  dynamic import, environment, setup call), literal URLs, long base64-alphabet literals and
  write-mode open() calls, each counted over all Python files and separately inside setup.py
  (install-time code, the hook most PyPI malware uses);
* structure: number of files, Python files, presence of setup.py, Python characters, AST nodes,
  files that fail to parse, and whether the signal list was truncated.

These mirror the feature families of Amalfi (Sejfia & Schaefer, ICSE 2022) and the sensitive-API
features of MalGuard (Gao et al., 2025). They are not those tools' exact feature sets: metadata,
maintainer and registry features are not used, so the comparison isolates code representation.

Inputs: reports/extension_v3/records_v1_pypi.csv (r/x/h records) and
        reports/extension_v3/controls_local_paths.csv (v records, from redownload_controls_v3.py)
Output: reports/extension_v3/handcrafted_features.csv (appended) and handcrafted_features_runs.jsonl
Usage:  python extract/handcrafted_features_v3.py [--workers 8]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
from inspect_source import isolated_inspect  # noqa: E402

REPORT = ROOT / 'reports/extension_v3'
TAGS = ['process_api', 'network_api', 'socket_api', 'decode_api', 'dynamic_code_api', 'dynamic_import_api',
        'environment_api', 'packaging_setup_api', 'url_literal', 'long_base64_alphabet_literal',
        'file_write_mode_literal']
COLUMNS = (['record_id', 'status'] + [f'n_{t}' for t in TAGS] + [f'setup_{t}' for t in TAGS]
           + ['n_files', 'n_python_files', 'has_setup_py', 'python_chars', 'ast_nodes', 'parse_failures',
              'signals_truncated', 'n_distinct_tags'])


def needed_ids():
    """Record ids that appear in any v3 or v3-ablation split (train/validation/pool/evaluation)."""
    ids = set()
    for d in [ROOT / 'results/extension_v3', ROOT / 'results/extension_v3_ablation_s0', ROOT / 'results/extension_v3_ablation_s1']:
        ids |= {r['record_id'] for r in csv.DictReader(open(d / 'base_splits.csv'))}
        with gzip.open(d / 'splits.csv.gz', 'rt') as fh:
            ids |= {r['record_id'] for r in csv.DictReader(fh)}
    return ids


def features(record_id, path):
    result = isolated_inspect(path)
    row = dict.fromkeys(COLUMNS, 0)
    row.update(record_id=record_id, status=result.get('status', 'unknown'))
    files = result.get('files', [])
    seen = set()
    for f in files:
        row['n_files'] += 1
        if f.get('is_python'):
            row['n_python_files'] += 1
            row['python_chars'] += f.get('n_chars', 0)
            row['ast_nodes'] += f.get('node_count', 0)
            if f.get('parse_status') not in ('ok', 'not_python'):
                row['parse_failures'] += 1
        if f.get('is_setup_filename'):
            row['has_setup_py'] = 1
        row['signals_truncated'] = max(row['signals_truncated'], int(bool(f.get('signals_truncated'))))
        for s in f.get('signals', []):
            tag = s['tag']
            if tag in TAGS:
                row[f'n_{tag}'] += 1
                seen.add(tag)
                if f.get('is_setup_filename'):
                    row[f'setup_{tag}'] += 1
    row['n_distinct_tags'] = len(seen)
    return row


def main():
    """Incremental: computes features for needed records that have a local archive and are not yet
    in the output, and appends them. Re-run after more archives arrive."""
    ap = argparse.ArgumentParser()
    ap.add_argument('--workers', type=int, default=8)
    args = ap.parse_args()
    out = REPORT / 'handcrafted_features.csv'
    done = {r['record_id'] for r in csv.DictReader(open(out))} if out.exists() else set()
    paths = {r['record_id']: r['path'] for r in csv.DictReader(open(REPORT / 'records_v1_pypi.csv'))}
    local = REPORT / 'controls_local_paths.csv'
    if local.exists():
        for r in csv.DictReader(open(local)):
            if r['local_path']:
                paths[r['record_id']] = r['local_path']
    need = sorted(needed_ids())
    todo = [k for k in need if k not in done and k in paths and Path(paths[k]).exists()]
    missing = [k for k in need if k not in done and k not in todo]
    started = datetime.now(timezone.utc).isoformat()
    with ThreadPoolExecutor(args.workers) as pool:
        rows = list(pool.map(lambda k: features(k, paths[k]), todo))
    new = not out.exists()
    with open(out, 'a', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        if new:
            w.writeheader()
        w.writerows(rows)
    status = {}
    for r in rows:
        status[r['status']] = status.get(r['status'], 0) + 1
    code = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
            for p in ['extract/handcrafted_features_v3.py', 'extract/inspect_source.py', 'extract/bounded_reader.py']}
    entry = dict(utc_started=started, utc_finished=datetime.now(timezone.utc).isoformat(), added=len(rows),
                 total=len(done) + len(rows), still_missing=len(missing), status=status, code_sha256=code,
                 output_sha256=hashlib.sha256(out.read_bytes()).hexdigest())
    with open(REPORT / 'handcrafted_features_runs.jsonl', 'a') as fh:
        fh.write(json.dumps(entry) + '\n')
    print(json.dumps(dict(added=len(rows), still_missing=len(missing), status=status)))


if __name__ == '__main__':
    main()
