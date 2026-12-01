"""Acquire exact releases named by an independently published historical control list."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import random
import subprocess
import sys
from urllib.parse import quote

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
from collect_extension import get_json, bounded_get, MAX_BYTES, normalize


def main():
    output = ROOT / 'reports/extension_v1/historical_controls'
    raw = ROOT / 'data/extension_v1/historical_controls'
    if output.exists() or raw.exists():
        raise FileExistsError('Historical control acquisition already exists')
    output.mkdir(exist_ok=False)
    raw.mkdir(exist_ok=False)
    repo = ROOT / 'data/extension_v1/historical_benchmark'
    commit = 'f01e5116537dc44277bcc5f1283125c030f6c1ab'
    body = subprocess.run(['git', '-C', str(repo), 'show', commit + ':packages_names/random-packages.csv'], capture_output=True, check=True).stdout
    (output / 'source_random_controls.csv').write_bytes(body)
    population = pd.read_csv(io.BytesIO(body), dtype=str).fillna('')
    population = population[['package', 'version']].drop_duplicates('package').sort_values(['package', 'version'])
    selected = population.sample(n=min(400, len(population)), random_state=20261111).to_dict('records')
    for n, row in enumerate(selected):
        row['record_id'] = f'h{n:05d}'
    (output / 'candidates.json').write_text(json.dumps(selected, indent=2) + '\n')
    known = json.loads((ROOT / 'reports/extension_v1/acquisition/pypi_malicious_manifest.json').read_text())

    def collect(candidate):
        row = dict(record_id=candidate['record_id'], ecosystem='pypi', label=0,
                   name=normalize(candidate['package'], 'pypi'), version=candidate['version'],
                   stratum='independent_2023_random_benchmark_control', status='unavailable',
                   label_confidence='independent_source_presumed_benign_not_clean_proof',
                   label_source_url='https://github.com/lyvd/taming-bad-python-packages-blog-post/blob/' + commit + '/packages_names/random-packages.csv',
                   historical_label_publication_upper_bound='2023-08-23',
                   retrieval_utc=datetime.now(timezone.utc).isoformat())
        try:
            if row['name'] in known:
                row['status'] = 'excluded_known_report'
                return row
            url = f'https://pypi.org/pypi/{quote(row["name"], safe="")}/{quote(row["version"], safe="")}/json'
            metadata_path = raw / (row['record_id'] + '.json')
            metadata = get_json(url, metadata_path)
            candidates = sorted([f for f in metadata.get('urls', []) if f['packagetype'] == 'sdist' and not f.get('yanked') and f.get('size', MAX_BYTES + 1) <= MAX_BYTES], key=lambda f: f['filename'])
            if not candidates:
                row['status'] = 'no_eligible_sdist'
                return row
            artifact = candidates[0]
            if not artifact['url'].startswith('https://files.pythonhosted.org/'):
                raise ValueError('Artifact outside registry')
            data = bounded_get(artifact['url'], MAX_BYTES)
            digest = hashlib.sha256(data).hexdigest()
            if digest != artifact['digests']['sha256']:
                raise ValueError('Registry hash mismatch')
            path = raw / (row['record_id'] + '.tar.gz')
            with path.open('xb') as stream:
                stream.write(data)
            row.update(status='downloaded', path=str(path), archive_sha256=digest,
                       archive_bytes=len(data), date=artifact['upload_time_iso_8601'][:10],
                       artifact_url=artifact['url'], metadata_sha256=hashlib.sha256(metadata_path.read_bytes()).hexdigest(),
                       historical_artifact_hash_available=False)
        except (requests.RequestException, ValueError, KeyError) as error:
            row.update(status='retrieval_error', error_type=type(error).__name__)
        return row

    rows = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        for number, row in enumerate(pool.map(collect, selected), 1):
            rows.append(row)
            if number % 100 == 0:
                print(f'Historical controls attempted {number}/{len(selected)}', flush=True)
    frame = pd.DataFrame(rows)
    frame.to_csv(output / 'attempts.csv', index=False)
    frame[frame.status.eq('downloaded')].to_csv(output / 'inventory.csv', index=False)
    (output / 'run.json').write_text(json.dumps(dict(status='complete', source_commit=commit,
        publication_url='https://www.chainguard.dev/unchained/taming-bad-python-packages-assessing-python-malware-detectors-with-a-benchmark-dataset',
        independent_publication_date='2023-08-23', historical_hash_identity_unverified=True,
        acquired=int(frame.status.eq('downloaded').sum()), utc=datetime.now(timezone.utc).isoformat(),
        code_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        output_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in output.iterdir()}), indent=2) + '\n')
    print(frame.status.value_counts().to_string())


if __name__ == '__main__':
    main()
