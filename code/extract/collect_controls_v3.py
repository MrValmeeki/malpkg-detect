"""Collect a large random sample of presumed-clean PyPI source distributions (extension v3).

Population: every project name on the PyPI simple index at collection time, sampled uniformly
with a fixed seed.  Each sampled project contributes at most ONE archive, assigned to exactly one
period, so a project identity never appears on both sides of the temporal split:

* historical: a source distribution uploaded before 2024-01-01 (training / validation controls)
* recent:     a source distribution uploaded on or after 2024-07-01 (pool / evaluation controls)

Screening (OSV is not reachable from the collection host, so we use PyPI's own JSON API, whose
``vulnerabilities`` field is populated from OSV): a release is skipped when PyPI lists any advisory
for it.  Presence on PyPI at collection time also means the release was not removed as malware.
These remain *presumed* negatives.  Archives are downloaded and hash-checked only; nothing is
installed, extracted or executed.
"""
import argparse
import csv
import hashlib
import json
import random
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HIST_END = '2024-01-01'
RECENT_START = '2024-07-01'
MAX_BYTES = 5_000_000
UA = {'User-Agent': 'malpkg-detect research (static analysis only)'}


def get(url, accept=None, timeout=60):
    headers = dict(UA)
    if accept:
        headers['Accept'] = accept
    for attempt in range(3):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=timeout).read()
        except Exception:
            if attempt == 2:
                raise
            time.sleep(2 * (attempt + 1))


def candidates(meta, period):
    out = []
    for version, files in meta.get('releases', {}).items():
        for f in files:
            if f.get('packagetype') != 'sdist' or f.get('yanked') or f.get('size', 0) > MAX_BYTES:
                continue
            day = f['upload_time_iso_8601'][:10]
            if (period == 'historical' and day < HIST_END) or (period == 'recent' and day >= RECENT_START):
                out.append((version, f, day))
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--per-period', type=int, default=3000)
    parser.add_argument('--seed', type=int, default=20261205)
    parser.add_argument('--sample', type=int, default=14000)
    args = parser.parse_args()
    out_dir = ROOT / 'data/extension_v3/controls'
    report = ROOT / 'reports/extension_v3'
    out_dir.mkdir(parents=True, exist_ok=True)
    report.mkdir(parents=True, exist_ok=True)

    index_bytes = get('https://pypi.org/simple/', accept='application/vnd.pypi.simple.v1+json', timeout=300)
    (report / 'pypi_simple_index_sha256.txt').write_text(hashlib.sha256(index_bytes).hexdigest() + '\n')
    names = sorted(p['name'] for p in json.loads(index_bytes)['projects'])
    # Exclude every project name that appears in the malicious corpus or earlier control sets.
    known = set()
    for path, column in [(ROOT / 'data/pypi_inventory.csv', 'package'), (ROOT / 'data/benign_inventory.csv', 'package'),
                         (ROOT / 'reports/extension_v1/acquisition/inventory.csv', 'name'),
                         (ROOT / 'reports/extension_v1/historical_controls/inventory.csv', 'name')]:
        known |= {r[column].lower().replace('_', '-') for r in csv.DictReader(open(path))}
    names = [n for n in names if n.lower().replace('_', '-') not in known]
    rng = random.Random(args.seed)
    sample = rng.sample(names, args.sample)
    periods = {name: rng.choice(['historical', 'recent']) for name in sample}

    def fetch(name):
        row = dict(name=name, period=periods[name], status='', version='', date='', artifact_url='',
                   expected_sha256='', archive_bytes='', path='', vulnerabilities='[]', error='')
        try:
            meta = json.loads(get(f'https://pypi.org/pypi/{name}/json'))
            options = candidates(meta, row['period'])
            if not options:
                row['status'] = 'no_release_in_period'
                return row
            version, f, day = random.Random(f'{args.seed}:{name}').choice(sorted(options, key=lambda o: (o[0], o[1]['filename'])))
            vmeta = json.loads(get(f'https://pypi.org/pypi/{name}/{version}/json'))
            vulns = [v.get('id') for v in vmeta.get('vulnerabilities', [])]
            row.update(version=version, date=day, artifact_url=f['url'], expected_sha256=f['digests']['sha256'],
                       vulnerabilities=json.dumps(vulns))
            if vulns:
                row['status'] = 'skipped_advisory'
                return row
            data = get(f['url'], timeout=120)
            if hashlib.sha256(data).hexdigest() != f['digests']['sha256']:
                row['status'] = 'hash_mismatch'
                return row
            suffix = '.zip' if f['filename'].endswith('.zip') else '.tar.gz' if f['filename'].endswith('.tar.gz') else Path(f['filename']).suffix
            path = out_dir / (hashlib.sha256(f'{name}=={version}'.encode()).hexdigest()[:16] + suffix)
            path.write_bytes(data)
            row.update(status='downloaded', path=str(path), archive_bytes=len(data))
        except Exception as error:
            row.update(status='error', error=f'{type(error).__name__}: {str(error)[:120]}')
        return row

    rows, counts = [], {'historical': 0, 'recent': 0}
    with ThreadPoolExecutor(16) as pool:
        for row in pool.map(fetch, sample):
            if row['status'] == 'downloaded':
                if counts[row['period']] >= args.per_period:
                    row['status'] = 'over_quota'
                else:
                    counts[row['period']] += 1
            rows.append(row)
            if len(rows) % 500 == 0:
                print(len(rows), counts, flush=True)
    for n, row in enumerate(rows):
        row['record_id'] = f'v{n:05d}'
    with open(report / 'controls_inventory.csv', 'w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=['record_id'] + [k for k in rows[0] if k != 'record_id'])
        writer.writeheader()
        writer.writerows(rows)
    (report / 'controls_run.json').write_text(json.dumps(dict(
        utc_finished=datetime.now(timezone.utc).isoformat(), seed=args.seed, sample=args.sample,
        per_period=args.per_period, counts=counts, population=len(names)), indent=2) + '\n')
    print('done', counts)


if __name__ == '__main__':
    main()
