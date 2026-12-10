"""Rebuild reports/extension_v3/controls_signatures.jsonl.gz (not part of the handover) from the
hash-verified local control archives, without touching the recorded controls_coverage.csv.

Same reader, view and eligibility as extract/preprocess_controls_v3.py (isolated, bounded, static;
nothing installed, extracted to disk or executed).  Paths come from controls_local_paths.csv
(extract/redownload_controls_v3.py).  Every rebuilt row is checked against the recorded coverage:
eligibility, code-content SHA-256 and shingle count must match, otherwise the run aborts and the
signatures file is not written.

Outputs: reports/extension_v3/controls_signatures.jsonl.gz, controls_signatures_rebuild.json
Usage:   python -B extract/rebuild_control_signatures_v3.py [--workers 4]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import sys

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'extract'))
from pilot import sha256  # noqa: E402
from inspect_source import isolated_inspect as inspect_python  # noqa: E402

REPORT = ROOT / 'reports/extension_v3'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--workers', type=int, default=4)
    args = ap.parse_args()
    target = REPORT / 'controls_signatures.jsonl.gz'
    if target.exists():
        sys.exit(f'{target} exists; refusing to overwrite')
    started = datetime.now(timezone.utc).isoformat()
    inv = pd.read_csv(REPORT / 'controls_inventory.csv', keep_default_na=False, dtype=str)
    inv = inv[inv.status.eq('downloaded')]
    local = pd.read_csv(REPORT / 'controls_local_paths.csv', keep_default_na=False, dtype=str)
    path_of = dict(zip(local.record_id, local.local_path))
    cov = pd.read_csv(REPORT / 'controls_coverage.csv', keep_default_na=False, dtype=str).set_index('record_id')

    def inspect(row):
        path = ROOT / path_of[row['record_id']] if not Path(path_of[row['record_id']]).is_absolute() else Path(path_of[row['record_id']])
        if sha256(path) != row['expected_sha256']:
            raise ValueError(f"{row['record_id']}: archive hash differs from inventory")
        result = inspect_python(path)
        view = result.get('views', {}).get('python', {})
        eligible = (result['status'] == 'ok' and result['selected_text_complete'] and view.get('shingle_count', 0) > 0
                    and not view.get('chars_truncated') and not view.get('tokens_truncated'))
        return row['record_id'], bool(eligible), result.get('python_content_sha256') or '', view.get('shingle_count', 0), view.get('shingles', [])

    rows = inv.to_dict('records')
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        out = list(pool.map(inspect, rows))
    mismatches = []
    for rid, eligible, content, count, _ in out:
        rec = cov.loc[rid]
        same = (str(eligible) == rec.eligible and content == rec.code_content_sha256
                and (not eligible or str(count) == str(rec.get('shingle_count', count))))
        if not same:
            mismatches.append(rid)
    summary = dict(utc_started=started, utc_finished=datetime.now(timezone.utc).isoformat(), records=len(out),
                   eligible=sum(o[1] for o in out), mismatches_vs_recorded_coverage=len(mismatches),
                   mismatch_examples=mismatches[:20])
    if mismatches:
        (REPORT / 'controls_signatures_rebuild.json').write_text(json.dumps(summary, indent=2) + '\n')
        sys.exit(f'{len(mismatches)} records differ from the recorded coverage; signatures not written')
    with gzip.open(target, 'wt') as fh:
        for rid, _, _, _, shingles in out:
            fh.write(json.dumps(dict(record_id=rid, ecosystem='pypi', shingles=shingles)) + '\n')
    summary.update(output_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
                   code_sha256={p: sha256(ROOT / p) for p in ['extract/rebuild_control_signatures_v3.py',
                                                              'extract/inspect_source.py', 'extract/bounded_reader.py']})
    (REPORT / 'controls_signatures_rebuild.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps({k: v for k, v in summary.items() if k != 'code_sha256'}))


if __name__ == '__main__':
    main()
