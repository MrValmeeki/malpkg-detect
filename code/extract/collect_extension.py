"""Frozen, bounded research acquisition. Download inert archives, never install them."""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import re
import sys
from urllib.parse import quote, urlparse

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / 'reports/extension_v1/acquisition'
RAW = ROOT / 'data/extension_v1/acquisition'
REVISION = '6bb9b6307576c3a987f26ed301358dbab8216589'
SEED = 20261111
MAX_BYTES = 5_000_000


def bounded_get(url, limit, path=None):
    with requests.get(url, timeout=(10, 35), stream=True, headers={'User-Agent': 'malpkg-research-static/extension-v1'}) as response:
        response.raise_for_status()
        data = bytearray()
        for block in response.iter_content(65536):
            data.extend(block)
            if len(data) > limit:
                raise ValueError('HTTP byte ceiling exceeded')
    if path is not None:
        with path.open('xb') as stream:
            stream.write(data)
    return bytes(data)


def get_json(url, path):
    data = bounded_get(url, 12_000_000, path)
    return json.loads(data)


def normalize(name, ecosystem):
    return re.sub(r'[-_.]+', '-', name.lower()) if ecosystem == 'pypi' else name.lower()


def choose_release(ecosystem, metadata, year, rng):
    candidates = []
    if ecosystem == 'pypi':
        for version, files in metadata.get('releases', {}).items():
            for artifact in files:
                date = artifact.get('upload_time_iso_8601', '')[:10]
                if artifact.get('packagetype') == 'sdist' and not artifact.get('yanked') and artifact.get('size', MAX_BYTES + 1) <= MAX_BYTES and date.startswith(str(year)) and date <= '2026-06-30':
                    candidates.append((version, artifact, date))
    else:
        for version, artifact in metadata.get('versions', {}).items():
            date = metadata.get('time', {}).get(version, '')[:10]
            if date.startswith(str(year)) and date <= '2026-06-30' and not artifact.get('deprecated') and artifact.get('dist', {}).get('tarball'):
                candidates.append((version, artifact, date))
    return rng.choice(sorted(candidates, key=lambda x: (x[2], x[0]))) if candidates else None


def verify_npm_bytes(data, dist):
    integrity = dist.get('integrity', '')
    for token in integrity.split():
        if token.startswith('sha512-'):
            return hashlib.sha512(data).digest() == base64.b64decode(token[7:], validate=True), 'sha512_sri'
    return False, 'missing_sha512_sri'


def main():
    if REPORT.exists() or RAW.exists():
        raise FileExistsError('Preserve existing acquisitions; select a new version in code')
    REPORT.mkdir(parents=True, exist_ok=False)
    RAW.mkdir(parents=True, exist_ok=False)
    (RAW / 'metadata').mkdir()
    rng = random.Random(SEED)
    popular = get_json('https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json', REPORT / 'pypi_population.json')
    names = sorted({normalize(r['project'], 'pypi') for r in popular['rows']})
    old = pd.read_csv(ROOT / 'data/benign_inventory.csv')
    names = sorted(set(names) - {normalize(n, 'pypi') for n in old.package})
    picks = rng.sample(names, min(1200, len(names)))
    candidates = [dict(ecosystem='pypi', name=name, year=2022 + i % 5, label=0,
                       stratum='current_popularity_challenge') for i, name in enumerate(picks)]
    npm_names = set()
    for index, term in enumerate(['react', 'cli', 'util', 'server', 'test', 'library', 'data', 'node']):
        query = f'https://registry.npmjs.org/-/v1/search?text={quote(term)}&size=250&quality=0&popularity=1&maintenance=0'
        population = get_json(query, REPORT / f'npm_population_{index}.json')
        npm_names.update(row['package']['name'] for row in population.get('objects', []))
    picks = rng.sample(sorted(npm_names), min(800, len(npm_names)))
    candidates += [dict(ecosystem='npm', name=name, year=2022 + i % 5, label=0,
                        stratum='current_registry_search_challenge') for i, name in enumerate(picks)]
    manifests = {}
    for ecosystem in ['pypi', 'npm']:
        manifests[ecosystem] = get_json(f'https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/{REVISION}/samples/{ecosystem}/manifest.json', REPORT / f'{ecosystem}_malicious_manifest.json')
    # Complete git tree names, not the truncated GitHub recursive tree response.
    paths = []
    for line in (ROOT / 'reports/extension_v1/npm_git_tree_names.txt').read_text().splitlines():
        header, path = line.split('\t', 1)
        if path.endswith('.zip'):
            parts = path.split('/')
            filename = parts[-1]
            match = re.match(r'(20\d\d-\d\d-\d\d)-', filename)
            if match:
                name = parts[3]
                if name.startswith('@'):
                    name = '@' + name[1:].replace('@', '/', 1)
                version = parts[4] if len(parts) >= 6 else ''
                date = match.group(1)
                if '2022-01-01' <= date <= '2026-06-30':
                    paths.append(dict(ecosystem='npm', name=name, version=version, date=date,
                        source_path=path, expected_git_blob=header.split()[2], label=1, stratum=parts[2], year=int(date[:4])))
    selected, used = [], set()
    # Freeze stratified attempted positives; no outcome-dependent replacements.
    for year in range(2022, 2027):
        for category in ['malicious_intent', 'compromised_lib']:
            pool = sorted([r for r in paths if r['year'] == year and r['stratum'] == category], key=lambda r: r['source_path'])
            rng.shuffle(pool)
            count = 0
            for row in pool:
                if row['name'] in used:
                    continue
                selected.append(row)
                used.add(row['name'])
                count += 1
                if count == (70 if category == 'malicious_intent' else 30):
                    break
    candidates += selected
    for i, candidate in enumerate(candidates):
        candidate['record_id'] = f'x{i:05d}'
    (REPORT / 'candidates.json').write_text(json.dumps(candidates, indent=2) + '\n')
    campaign_files = json.loads((ROOT / 'reports/extension_v1/campaign_files.json').read_text())
    known_pypi = set()
    for entry in campaign_files:
        if '/packages/' in entry['source_path'] and '/json/' in entry['source_path']:
            item = json.loads((ROOT / 'reports/extension_v1/campaign_metadata' / entry['file']).read_text())
            known_pypi.add(normalize(item['name'], 'pypi'))

    def collect(candidate):
        row = dict(candidate, status='unavailable', retrieval_utc=datetime.now(timezone.utc).isoformat())
        try:
            ecosystem, name = row['ecosystem'], row['name']
            if row['label'] == 1:
                affected = manifests[ecosystem].get(name, 'not_present')
                if affected == 'not_present' or (isinstance(affected, list) and row['version'] not in affected):
                    row['status'] = 'unreconciled_positive_manifest'
                    return row
            if row['label'] == 0 and (name in manifests[ecosystem] or (ecosystem == 'pypi' and name in known_pypi)):
                row['status'] = 'excluded_known_report'
                return row
            if row['label'] == 0:
                url = f'https://pypi.org/pypi/{quote(name, safe="")}/json' if ecosystem == 'pypi' else f'https://registry.npmjs.org/{quote(name, safe="")}'
                metadata_path = RAW / 'metadata' / (row['record_id'] + '.json')
                metadata = get_json(url, metadata_path)
                release = choose_release(ecosystem, metadata, row['year'], random.Random(SEED + int(row['record_id'][1:])))
                row.update(metadata_sha256=hashlib.sha256(metadata_path.read_bytes()).hexdigest(), metadata_url=url)
                if release is None:
                    row['status'] = 'no_eligible_release_in_frozen_year'
                    return row
                version, artifact, date = release
                row.update(version=version, date=date)
                if ecosystem == 'pypi':
                    artifact_url = artifact['url']
                    expected = artifact['digests']['sha256']
                    provenance = metadata.get('info', {}).get('project_urls') or {}
                else:
                    artifact_url = artifact['dist']['tarball']
                    provenance = artifact.get('repository') or {}
                row['repository_metadata_json'] = json.dumps(provenance)
                allowed = 'files.pythonhosted.org' if ecosystem == 'pypi' else 'registry.npmjs.org'
                if urlparse(artifact_url).scheme != 'https' or urlparse(artifact_url).hostname != allowed:
                    raise ValueError('Artifact URL outside registry allowlist')
            else:
                artifact_url = f'https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/{REVISION}/{quote(row["source_path"], safe="/")}'
            row['artifact_url'] = artifact_url
            data = bounded_get(artifact_url, MAX_BYTES)
            if row['label'] == 1:
                verified = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest() == row['expected_git_blob']
                row['integrity_method'] = 'frozen_git_blob_sha1_plus_observed_sha256'
            elif ecosystem == 'pypi':
                verified = hashlib.sha256(data).hexdigest() == expected
                row['expected_sha256'] = expected
                row['integrity_method'] = 'registry_sha256'
            else:
                verified, row['integrity_method'] = verify_npm_bytes(data, artifact['dist'])
                row['registry_integrity'] = artifact['dist'].get('integrity', '')
            if not verified:
                row['status'] = 'integrity_mismatch_or_missing'
                return row
            path = RAW / (row['record_id'] + ('.zip' if row['label'] else '.tar.gz'))
            with path.open('xb') as stream:
                stream.write(data)
            row.update(status='downloaded', path=str(path), archive_sha256=hashlib.sha256(data).hexdigest(), archive_bytes=len(data),
                       label_confidence='provider_malicious' if row['label'] else 'presumed_negative_not_independently_clean')
        except (requests.RequestException, ValueError, KeyError, TypeError) as error:
            row.update(status='retrieval_error', error_type=type(error).__name__, error=str(error)[:180])
        return row

    rows = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for number, row in enumerate(pool.map(collect, candidates), 1):
            rows.append(row)
            if number % 100 == 0 or number == len(candidates):
                print(f'Acquired attempt {number}/{len(candidates)}', flush=True)
    frame = pd.DataFrame(rows)
    frame.to_csv(REPORT / 'attempts.csv', index=False)
    frame[frame.status.eq('downloaded')].to_csv(REPORT / 'inventory.csv', index=False)
    manifest = dict(status='complete', seed=SEED, revision=REVISION, utc=datetime.now(timezone.utc).isoformat(),
                    attempts=len(frame), acquired=int(frame.status.eq('downloaded').sum()),
                    no_install=True, no_execution=True, negative_clean_labels_verified=False,
                    max_archive_bytes=MAX_BYTES,
                    code_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    output_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in REPORT.iterdir()})
    (REPORT / 'run.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(frame.groupby(['ecosystem', 'label', 'status']).size().to_string())


if __name__ == '__main__':
    main()
