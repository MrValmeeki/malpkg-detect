"""Prospective (live) test of the shipped PyPI detector on new uploads.

Three subcommands, meant to be run on a schedule for 4-8 weeks:

  collect    Read PyPI's two public RSS feeds (newest projects, latest releases), and for every
             release not seen before download its source distribution (<= 5 MB) from
             files.pythonhosted.org, verify the SHA-256 that PyPI's JSON API lists, scan it with
             the shipped detector (cli/detect.py: bounded, isolated, static; nothing installed,
             imported, extracted to disk or executed), record the result and DELETE the archive.
             Only hashes and scores are kept, so no live malware accumulates on disk.
  followup   For observations at least --min-age-days old, record whether the release is still on
             PyPI (a 404 means it was removed, for any reason) and whether OSV lists a MAL- advisory.
             These are proxy labels: removal is not proof of malice, presence is not proof of safety.
  summary    Print flag rate, and precision / recall of the flag against the proxy labels.

Outputs (append-only): results/live_test_v3/observations.csv, followup.csv, collect_log.jsonl
Suggested schedule (crontab -e), from the repository root:
  */30 * * * *  cd /path/to/malpkg-detect && .venv/bin/python -B eval/live_test_v3.py collect
  15 3 * * *    cd /path/to/malpkg-detect && .venv/bin/python -B eval/live_test_v3.py followup
Run it on an isolated research machine. The feeds list only the newest ~40 items each, so a
30-minute poll samples the upload stream; it does not capture every upload.
"""
import argparse
import csv
from datetime import datetime, timezone, timedelta
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'cli'))
from detect import scan  # noqa: E402  (shipped detector, same code path as the app and safe-scan)

OUT = ROOT / 'results/live_test_v3'
WORK = ROOT / 'data/live_test_v3/tmp'
FEEDS = ['https://pypi.org/rss/packages.xml', 'https://pypi.org/rss/updates.xml']
FILE_HOST = 'files.pythonhosted.org'
MAX_BYTES = 5 * 1024 * 1024
UA = {'User-Agent': 'malpkg-research-live-test (static scan only)'}
OBS_COLS = ['utc', 'name', 'version', 'feed', 'upload_time', 'filename', 'archive_sha256', 'archive_bytes', 'status',
            'decision', 'model_score', 'threshold', 'static_cues', 'error']
FU_COLS = ['utc', 'name', 'version', 'age_days', 'on_pypi', 'osv_mal_ids', 'error']


def get(url, timeout=60, limit=None, attempts=4):
    """GET with retries on network errors; HTTP errors (e.g. 404) are raised at once."""
    for attempt in range(attempts):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read(limit + 1 if limit else -1)
        except urllib.error.HTTPError:
            raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == attempts - 1:
                raise
            time.sleep(2 ** attempt * 3)


def append(path, cols, rows):
    new = not path.exists()
    with open(path, 'a', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        if new:
            w.writeheader()
        w.writerows(rows)


def read(path):
    return list(csv.DictReader(open(path))) if path.exists() else []


def feed_items():
    items = []
    for feed in FEEDS:
        root = ET.fromstring(get(feed))
        for item in root.iter('item'):
            link = (item.findtext('link') or '').rstrip('/')
            parts = urllib.parse.urlparse(link).path.strip('/').split('/')
            if len(parts) >= 2 and parts[0] == 'project':
                version = parts[2] if len(parts) >= 3 else ''
                items.append((parts[1], version, Path(feed).stem))
    return items


def observe(name, version, feed):
    row = dict.fromkeys(OBS_COLS, '')
    row.update(utc=datetime.now(timezone.utc).isoformat(), name=name, version=version, feed=feed)
    try:
        url = f'https://pypi.org/pypi/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json' if version \
            else f'https://pypi.org/pypi/{urllib.parse.quote(name)}/json'
        meta = json.loads(get(url))
        row['version'] = meta['info']['version']
        sdists = [u for u in meta.get('urls', []) if u.get('packagetype') == 'sdist']
        if not sdists:
            row['status'] = 'no_sdist'
            return row
        f = sdists[0]
        row.update(upload_time=f.get('upload_time_iso_8601', ''), filename=f['filename'], archive_bytes=f.get('size', ''))
        if urllib.parse.urlparse(f['url']).hostname != FILE_HOST:
            row['status'] = 'refused_host'
            return row
        if f.get('size') and int(f['size']) > MAX_BYTES:
            row['status'] = 'too_large'
            return row
        data = get(f['url'], limit=MAX_BYTES)
        if len(data) > MAX_BYTES:
            row['status'] = 'too_large'
            return row
        digest = hashlib.sha256(data).hexdigest()
        if digest != f['digests']['sha256']:
            row['status'] = 'hash_mismatch'
            return row
        row['archive_sha256'] = digest
        WORK.mkdir(parents=True, exist_ok=True)
        tmpdir = Path(tempfile.mkdtemp(dir=WORK))
        try:
            suffix = '.zip' if f['filename'].endswith('.zip') else '.tar.gz'
            path = tmpdir / f'archive{suffix}'
            path.write_bytes(data)
            result = scan(path)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)  # never keep the archive
        row.update(status='scanned', decision=result['decision'], model_score=result['model_score'],
                   threshold=result['threshold'], static_cues=json.dumps(result.get('static_cues', {}), sort_keys=True))
    except Exception as exc:
        row.update(status='error', error=f'{type(exc).__name__}: {str(exc)[:200]}')
    return row


def collect(args):
    OUT.mkdir(parents=True, exist_ok=True)
    seen = {(r['name'].lower(), r['version']) for r in read(OUT / 'observations.csv')}
    rows = []
    for name, version, feed in feed_items():
        if (name.lower(), version) in seen:
            continue
        row = observe(name, version, feed)
        seen.add((name.lower(), row['version']))
        seen.add((name.lower(), version))
        rows.append(row)
        if args.limit and len(rows) >= args.limit:
            break
        time.sleep(args.delay)
    append(OUT / 'observations.csv', OBS_COLS, rows)
    counts = {}
    for r in rows:
        counts[r['status']] = counts.get(r['status'], 0) + 1
    with open(OUT / 'collect_log.jsonl', 'a') as fh:
        fh.write(json.dumps(dict(utc=datetime.now(timezone.utc).isoformat(), new=len(rows), status=counts)) + '\n')
    print(json.dumps(dict(new=len(rows), status=counts)))


def osv_mal(name, version):
    body = json.dumps(dict(package=dict(name=name, ecosystem='PyPI'), version=version)).encode()
    req = urllib.request.Request('https://api.osv.dev/v1/query', data=body, headers={**UA, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=60) as resp:
        vulns = json.loads(resp.read()).get('vulns', [])
    return [v['id'] for v in vulns if v['id'].startswith('MAL-')]


def followup(args):
    done = {(r['name'], r['version']) for r in read(OUT / 'followup.csv')
            if float(r['age_days'] or 0) >= args.min_age_days and not r['error']}
    now = datetime.now(timezone.utc)
    rows = []
    for r in read(OUT / 'observations.csv'):
        if r['status'] != 'scanned' or (r['name'], r['version']) in done:
            continue
        age = (now - datetime.fromisoformat(r['utc'])).total_seconds() / 86400
        if age < args.min_age_days:
            continue
        row = dict(utc=now.isoformat(), name=r['name'], version=r['version'], age_days=round(age, 2), on_pypi='', osv_mal_ids='', error='')
        try:
            try:
                get(f"https://pypi.org/pypi/{urllib.parse.quote(r['name'])}/{urllib.parse.quote(r['version'])}/json")
                row['on_pypi'] = 'yes'
            except urllib.error.HTTPError as e:
                row['on_pypi'] = 'no' if e.code == 404 else f'http_{e.code}'
            row['osv_mal_ids'] = ';'.join(osv_mal(r['name'], r['version']))
        except Exception as exc:
            row['error'] = f'{type(exc).__name__}: {str(exc)[:200]}'
        rows.append(row)
        time.sleep(args.delay)
    append(OUT / 'followup.csv', FU_COLS, rows)
    print(json.dumps(dict(checked=len(rows))))


def summary(args):
    obs = [r for r in read(OUT / 'observations.csv') if r['status'] == 'scanned']
    fu = {(r['name'], r['version']): r for r in read(OUT / 'followup.csv') if not r['error']}
    flagged = [r for r in obs if r['decision'] == 'flag_for_review']
    print(f'scanned {len(obs)}  flagged {len(flagged)} ({len(flagged) / max(len(obs), 1):.1%})  '
          f'abstained {sum(r["decision"] == "abstain" for r in obs)}')
    labelled = [(r, fu[(r['name'], r['version'])]) for r in obs if (r['name'], r['version']) in fu]
    for proxy, test in [('removed from PyPI', lambda f: f['on_pypi'] == 'no'), ('OSV MAL advisory', lambda f: bool(f['osv_mal_ids'])),
                        ('removed or MAL', lambda f: f['on_pypi'] == 'no' or bool(f['osv_mal_ids']))]:
        pos = [r for r, f in labelled if test(f)]
        tp = sum(r['decision'] == 'flag_for_review' for r in pos)
        fl = sum(r['decision'] == 'flag_for_review' for r, _ in labelled)
        print(f'{proxy:>18}: {len(pos)} of {len(labelled)} followed up; recall of flag {tp}/{len(pos)}; '
              f'precision of flag {tp}/{fl}')


def main():
    global OUT
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', type=Path, default=ROOT / 'results/live_test_v3', help='output folder (default results/live_test_v3)')
    sub = ap.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('collect')
    c.add_argument('--limit', type=int, default=0, help='stop after this many new releases (0 = all in the feeds)')
    c.add_argument('--delay', type=float, default=0.5)
    f = sub.add_parser('followup')
    f.add_argument('--min-age-days', type=float, default=7)
    f.add_argument('--delay', type=float, default=0.2)
    sub.add_parser('summary')
    args = ap.parse_args()
    OUT = args.out
    dict(collect=collect, followup=followup, summary=summary)[args.cmd](args)


if __name__ == '__main__':
    main()
