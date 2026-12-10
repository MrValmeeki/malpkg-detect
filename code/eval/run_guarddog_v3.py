"""Rule-based baseline: DataDog GuardDog source-code rules on every eligible PyPI record (extension v3).

GuardDog scans a directory of source files.  Archives are unpacked into a private temporary
directory inside the isolated analysis container, scanned, and deleted; nothing is installed,
imported or executed.  Only source-code rules run (no registry metadata), so the comparison with
the shingle model uses the same evidence: the package's files.

Output: reports/extension_v3/guarddog_scores.csv with, per record, the number of distinct
``threat-*`` rules and ``capability-*`` rules that fired.
"""
import os
import argparse
import csv
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARDDOG = os.environ.get('GUARDDOG', 'guarddog')  # path to a GuardDog 3.2.0 executable
MAX_MEMBER = 2_000_000


def unpack(path, dest):
    """Copy archive members into dest; strip absolute and parent paths; skip links and huge members."""
    def safe(name):
        parts = [p for p in Path(name).parts if p not in ('..', '/', '')]
        return Path(*parts) if parts else None

    def write(name, data):
        target = safe(name)
        if target is None:
            return
        out = dest / target
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)

    def from_bytes(name, data):
        if name.endswith(('.tar.gz', '.tgz', '.tar')):
            with tarfile.open(fileobj=io.BytesIO(data)) as t:
                for m in t.getmembers():
                    if m.isfile() and m.size <= MAX_MEMBER:
                        write(m.name, t.extractfile(m).read())
        elif name.endswith(('.zip', '.whl')):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for i in z.infolist():
                    if not i.is_dir() and i.file_size <= MAX_MEMBER:
                        write(i.filename, z.read(i, pwd=b'infected'))
        else:
            write(name, data)

    path = Path(path)
    if path.suffix == '.zip':
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                if i.is_dir() or i.file_size > MAX_MEMBER or i.filename.endswith('package_info-' + '') :
                    continue
                if Path(i.filename).name.startswith('package_info-'):
                    continue  # DataDog's own metadata file, not package content
                from_bytes(i.filename, z.read(i, pwd=b'infected'))
    else:
        from_bytes(path.name, path.read_bytes())


def scan(row):
    out = dict(record_id=row['record_id'], status='', threat_rules=0, capability_rules=0, rules='')
    tmp = Path(tempfile.mkdtemp(prefix='gd_'))
    try:
        unpack(row['path'], tmp)
        res = subprocess.run([GUARDDOG, 'pypi', 'scan', str(tmp), '--output-format', 'json'],
                             capture_output=True, text=True, timeout=300)
        start = res.stdout.find('{')
        data = json.loads(res.stdout[start:]) if start >= 0 else {}
        fired = sorted(k for k, v in data.get('results', {}).items() if v)
        out.update(status='ok' if 'results' in data else 'no_output',
                   threat_rules=sum(r.startswith('threat') for r in fired),
                   capability_rules=sum(r.startswith('capability') for r in fired),
                   rules=';'.join(fired))
    except Exception as error:
        out['status'] = f'error:{type(error).__name__}'
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--records', required=True, type=Path, help='CSV with record_id,path')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--workers', type=int, default=2)
    args = parser.parse_args()
    rows = list(csv.DictReader(open(args.records)))
    done = set()
    if args.output.exists():
        done = {r['record_id'] for r in csv.DictReader(open(args.output))}
    rows = [r for r in rows if r['record_id'] not in done]
    new = not args.output.exists()
    with open(args.output, 'a', newline='') as stream, ThreadPoolExecutor(args.workers) as pool:
        writer = csv.DictWriter(stream, fieldnames=['record_id', 'status', 'threat_rules', 'capability_rules', 'rules'])
        if new:
            writer.writeheader()
        for n, result in enumerate(pool.map(scan, rows), 1):
            writer.writerow(result)
            if n % 200 == 0:
                stream.flush()
                print(n, '/', len(rows), flush=True)


if __name__ == '__main__':
    main()
