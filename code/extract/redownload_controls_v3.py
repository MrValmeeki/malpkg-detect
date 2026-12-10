"""Re-download the exact extension-v3 clean-control archives recorded in
reports/extension_v3/controls_inventory.csv and verify each against its recorded SHA-256.

Why not re-run collect_controls_v3.py: that script samples from the live PyPI simple index,
which changes daily, so it would select a different set of packages. This script reproduces the
recorded sample byte-for-byte instead.

Static only: archives are written to data/extension_v3/controls/ as opaque bytes and are never
extracted, installed, imported or executed. Only files.pythonhosted.org is contacted.
The recorded inventory is read, never modified; local paths go to a separate CSV.

Usage:  python extract/redownload_controls_v3.py [--workers 8]
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / 'reports/extension_v3/controls_inventory.csv'
OUT_DIR = ROOT / 'data/extension_v3/controls'
LOCAL = ROOT / 'reports/extension_v3/controls_local_paths.csv'
ALLOWED_HOST = 'files.pythonhosted.org'
MAX_BYTES = 5 * 1024 * 1024  # the bounded reader's archive cap; recorded archives are within it


def fetch(row):
    url = row['artifact_url']
    if urllib.parse.urlparse(url).hostname != ALLOWED_HOST:
        return row['record_id'], '', 'refused_host'
    target = OUT_DIR / Path(row['path']).name
    if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == row['expected_sha256']:
        return row['record_id'], str(target), 'already_present'
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'malpkg-research-static-scan'})
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = resp.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                return row['record_id'], '', 'too_large'
            if hashlib.sha256(data).hexdigest() != row['expected_sha256']:
                return row['record_id'], '', 'hash_mismatch'
            tmp = target.with_suffix(target.suffix + '.part')
            tmp.write_bytes(data)
            tmp.replace(target)
            return row['record_id'], str(target), 'downloaded'
        except Exception as exc:  # network errors: retry with backoff
            error = type(exc).__name__
            time.sleep(2 ** attempt)
    return row['record_id'], '', f'error:{error}'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--workers', type=int, default=8)
    args = ap.parse_args()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows = [r for r in csv.DictReader(open(INVENTORY)) if r['status'] == 'downloaded']
    started = datetime.now(timezone.utc).isoformat()
    results = {}
    with ThreadPoolExecutor(args.workers) as pool:
        futures = [pool.submit(fetch, r) for r in rows]
        for i, fut in enumerate(as_completed(futures), 1):
            rid, path, status = fut.result()
            results[rid] = (path, status)
            if i % 250 == 0:
                print(f'{i}/{len(rows)}', flush=True)
    with open(LOCAL, 'w', newline='') as fh:
        w = csv.writer(fh)
        w.writerow(['record_id', 'local_path', 'status'])
        for r in rows:
            w.writerow([r['record_id'], *results[r['record_id']]])
    counts = {}
    for _, status in results.values():
        counts[status] = counts.get(status, 0) + 1
    summary = dict(utc_started=started, utc_finished=datetime.now(timezone.utc).isoformat(),
                   inventory_sha256=hashlib.sha256(INVENTORY.read_bytes()).hexdigest(),
                   records=len(rows), counts=counts)
    (ROOT / 'reports/extension_v3/controls_redownload_run.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(counts))


if __name__ == '__main__':
    main()
