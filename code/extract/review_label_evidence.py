"""Read-only current metadata screening of presumed negatives, not clean labels."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import quote

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / 'reports/preprocessing/group_review_v2/record_review_index.csv'
MAX_RESPONSE = 8_000_000


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch_json(url, destination, payload=None):
    method = 'POST' if payload is not None else 'GET'
    evidence = dict(url=url, method=method, utc=datetime.now(timezone.utc).isoformat())
    try:
        with requests.request(method, url, json=payload, timeout=(10, 30), stream=True,
                              headers={'User-Agent': 'malpkg-detect-research/label-audit'}) as response:
            evidence['http_status'] = response.status_code
            response.raise_for_status()
            body = bytearray()
            for block in response.iter_content(65536):
                body.extend(block)
                if len(body) > MAX_RESPONSE:
                    raise ValueError('Metadata response over byte limit')
            value = json.loads(body)
            destination.write_bytes(body)
            evidence.update(status='ok', response_file=destination.name, sha256=digest(destination))
            return value, evidence
    except (requests.RequestException, ValueError) as error:
        evidence.update(status='unavailable', error_type=type(error).__name__)
        return None, evidence


def release_match(record, response):
    """Match exact artifact bytes, never package-name existence alone."""
    if response is None:
        return dict(artifact_status='metadata_unavailable', upload_time='', yanked='')
    matches = [f for f in response.get('urls', [])
               if f.get('digests', {}).get('sha256') == record['archive_sha256']]
    if not matches:
        return dict(artifact_status='hash_not_in_release_metadata', upload_time='', yanked='')
    dates = {f.get('upload_time_iso_8601', '')[:10] for f in matches}
    status = 'hash_and_date_match' if dates == {record['date']} else 'hash_match_date_discrepancy'
    return dict(artifact_status=status, upload_time=matches[0].get('upload_time_iso_8601', ''),
                yanked=any(f.get('yanked', False) for f in matches))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--cache', type=Path, help='Previously fetched inert JSON metadata directory')
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists() or not output.is_relative_to(ROOT / 'reports/provenance'):
        parser.error('Choose a NEW directory under reports/provenance')
    index_hash = digest(INDEX)
    index = pd.read_csv(INDEX, keep_default_na=False, dtype={'version': str})
    records = index[index.dataset.eq('presumed_benign')].sort_values('record_id').to_dict('records')
    output.mkdir(parents=True, exist_ok=False)
    cache = args.cache.resolve() if args.cache else None
    def retrieve(url, destination, payload=None):
        if cache is None:
            return fetch_json(url, destination, payload)
        source = cache / destination.name
        if not source.is_file():
            return None, dict(url=url, status='unavailable', transport='cached_metadata', response_file=source.name)
        body = source.read_bytes()
        if len(body) > MAX_RESPONSE:
            raise ValueError('Cached metadata exceeds byte limit')
        value = json.loads(body)
        destination.write_bytes(body)
        return value, dict(url=url, status='ok', transport='cached_metadata',
                          response_file=source.name, sha256=digest(source))
    manifest = dict(status='running', command=[sys.executable, *sys.argv],
                    utc_started=datetime.now(timezone.utc).isoformat(),
                    input_sha256={str(INDEX.relative_to(ROOT)): index_hash},
                    code_sha256=digest(Path(__file__)), clean_labels_established=False,
                    current_metadata_only=True, max_response_bytes=MAX_RESPONSE)
    (output / 'run.json').write_text(json.dumps(manifest, indent=2) + '\n')
    evidence, reviews = [], []
    try:
        queries = []
        for record in records:
            package = dict(name=record['normalized_package'], ecosystem='PyPI')
            queries.extend([dict(package=package, version=record['version']), dict(package=package)])
        payload = dict(queries=queries)
        (output / 'osv_request.json').write_text(json.dumps(payload, indent=2) + '\n')
        osv, item = retrieve('https://api.osv.dev/v1/querybatch', output / 'osv_batch.json', payload)
        evidence.append(item)
        if osv is not None and len(osv.get('results', [])) != len(queries):
            raise ValueError('OSV response count mismatch')
        # Paginated lookups are explicitly uncertain; never read as absence.
        malware_ids = sorted({v['id'] for r in (osv or {}).get('results', [])
                              for v in r.get('vulns', []) if v['id'].startswith('MAL-')})
        advisories = {}
        for advisory_id in malware_ids:
            if not re.fullmatch(r'MAL-[0-9-]+', advisory_id):
                raise ValueError('Unexpected advisory ID')
            data, item = retrieve('https://api.osv.dev/v1/vulns/' + advisory_id,
                                    output / (advisory_id + '.json'))
            evidence.append(item)
            advisories[advisory_id] = data

        def inspect(record):
            url = 'https://pypi.org/pypi/' + quote(record['normalized_package'], safe='') + '/' + quote(record['version'], safe='') + '/json'
            response, item = retrieve(url, output / (record['record_id'] + '_pypi.json'))
            return record, response, item

        with ThreadPoolExecutor(max_workers=4) as pool:
            for position, (record, response, item) in enumerate(pool.map(inspect, records)):
                evidence.append(item)
                results = (osv or {}).get('results', [])
                matches = results[2 * position:2 * position + 2]
                ids = sorted({v['id'] for r in matches for v in r.get('vulns', [])})
                active_malware = [key for key in ids if key.startswith('MAL-') and
                                  (advisories.get(key) is None or not advisories[key].get('withdrawn'))]
                complete = osv is not None and not any(r.get('next_page_token') for r in matches)
                match = release_match(record, response)
                usable = complete and not active_malware and match['artifact_status'] == 'hash_and_date_match' and not match['yanked']
                reviews.append(dict(record_id=record['record_id'], package=record['package'],
                    version=record['version'], archive_sha256=record['archive_sha256'],
                    **match, osv_complete=complete, advisory_ids_json=json.dumps(ids),
                    malware_advisory_ids_json=json.dumps(active_malware), pilot_eligible=usable,
                    confidence='presumed_negative_screened_not_verified_clean' if usable else 'unresolved_exclude_from_pilot'))
        pd.DataFrame(reviews).to_csv(output / 'negative_evidence.csv', index=False)
        (output / 'retrievals.json').write_text(json.dumps(evidence, indent=2) + '\n')
        if cache:
            (output / 'transport.json').write_bytes((cache / 'transport.json').read_bytes())
        if digest(INDEX) != index_hash or digest(Path(__file__)) != manifest['code_sha256']:
            raise ValueError('Input or code changed')
        manifest.update(status='complete', records=len(records), pilot_eligible=sum(r['pilot_eligible'] for r in reviews),
                        output_sha256={p.name: digest(p) for p in output.iterdir() if p.name != 'run.json'})
    except BaseException as error:
        manifest.update(status='failed', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        manifest['utc_finished'] = datetime.now(timezone.utc).isoformat()
        (output / 'run.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps({k: manifest[k] for k in ['status', 'records', 'pilot_eligible']}))


if __name__ == '__main__':
    main()
