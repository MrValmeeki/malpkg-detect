"""Screen new controls against OSV and derive bounded static signatures safely."""
from concurrent.futures import ThreadPoolExecutor
import argparse
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import sys

import pandas as pd
import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import sha256
from inspect_source import isolated_inspect as inspect_python
from inspect_npm import isolated_inspect as inspect_npm


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'reports/extension_v1/preprocessing_v2')
    args = parser.parse_args()
    acquisition = ROOT / 'reports/extension_v1/acquisition'
    output = args.output.resolve()
    if output.exists() or not output.is_relative_to(ROOT / 'reports/extension_v1'):
        raise FileExistsError(output)
    acquisition_run = json.loads((acquisition / 'run.json').read_text())
    if acquisition_run['status'] != 'complete' or sha256(acquisition / 'inventory.csv') != acquisition_run['output_sha256']['inventory.csv']:
        raise ValueError('Acquisition incomplete or changed')
    frame = pd.read_csv(acquisition / 'inventory.csv', keep_default_na=False, dtype={'version': str})
    historical = ROOT / 'reports/extension_v1/historical_controls'
    historical_run = json.loads((historical / 'run.json').read_text())
    if historical_run['status'] != 'complete' or sha256(historical / 'inventory.csv') != historical_run['output_sha256']['inventory.csv']:
        raise ValueError('Historical control acquisition incomplete or changed')
    historical_hash = sha256(historical / 'inventory.csv')
    frame = pd.concat([frame, pd.read_csv(historical / 'inventory.csv', keep_default_na=False, dtype={'version': str})], ignore_index=True).fillna('')
    output.mkdir(exist_ok=False)
    run = dict(status='running', utc_started=datetime.now(timezone.utc).isoformat(),
               input_sha256=sha256(acquisition / 'inventory.csv'),
               historical_input_sha256=historical_hash,
               code_sha256={str(p.relative_to(ROOT)): sha256(p) for p in [Path(__file__).resolve(), ROOT / 'extract/inspect_npm.py', ROOT / 'extract/inspect_source.py', ROOT / 'extract/bounded_reader.py']})
    (output / 'run.json').write_text(json.dumps(run, indent=2) + '\n')
    (output / 'code_snapshot').mkdir()
    for name in run['code_sha256']:
        (output / 'code_snapshot' / Path(name).name).write_bytes((ROOT / name).read_bytes())
    negatives = frame[frame.label.eq(0)].to_dict('records')
    screening = {}
    for start in range(0, len(negatives), 100):
        batch = negatives[start:start + 100]
        queries = []
        for row in batch:
            package = dict(name=row['name'], ecosystem='PyPI' if row['ecosystem'] == 'pypi' else 'npm')
            queries.extend([dict(package=package, version=row['version']), dict(package=package)])
        request = dict(queries=queries)
        (output / f'osv_request_{start}.json').write_text(json.dumps(request))
        try:
            response = requests.post('https://api.osv.dev/v1/querybatch', json=request, timeout=(10, 60))
            response.raise_for_status()
            (output / f'osv_response_{start}.json').write_bytes(response.content)
            results = response.json()['results']
            if len(results) != len(queries):
                raise ValueError('OSV response count mismatch')
            for i, record in enumerate(batch):
                entries = results[2 * i:2 * i + 2]
                ids = sorted({v['id'] for entry in entries for v in entry.get('vulns', [])})
                complete = not any(e.get('next_page_token') for e in entries)
                screening[record['record_id']] = dict(osv_complete=complete, osv_ids_json=json.dumps(ids),
                    no_known_malware=complete and not any(key.startswith('MAL-') for key in ids))
        except (requests.RequestException, KeyError, ValueError) as error:
            (output / f'osv_error_{start}.json').write_text(json.dumps(dict(type=type(error).__name__, message=str(error)[:200])))
            for record in batch:
                screening[record['record_id']] = dict(osv_complete=False, no_known_malware=False, osv_ids_json='[]')

    def inspect(row):
        path = Path(row['path'])
        if sha256(path) != row['archive_sha256']:
            raise ValueError('Acquired archive changed')
        result = inspect_python(path) if row['ecosystem'] == 'pypi' else inspect_npm(path)
        if sha256(path) != row['archive_sha256']:
            raise ValueError('Archive changed during inspection')
        view = result.get('views', {}).get('python', {}) if row['ecosystem'] == 'pypi' else result.get('view', {})
        eligible = result['status'] == 'ok' and result['selected_text_complete'] and view.get('shingle_count', 0) > 0 and not view.get('chars_truncated') and not view.get('tokens_truncated')
        if row['label'] == 0:
            eligible = eligible and screening[row['record_id']]['no_known_malware']
        if row['ecosystem'] == 'npm':
            eligible = eligible and result.get('invalid_root_manifests', 0) == 0
        coverage = dict(row, reader_status=result['status'], selected_text_complete=result['selected_text_complete'],
            eligible=bool(eligible), code_content_sha256=result.get('python_content_sha256' if row['ecosystem'] == 'pypi' else 'code_content_sha256') or '',
            source_content_sha256=result.get('source_content_sha256') or '',
            **{k: v for k, v in view.items() if k != 'shingles'},
            **screening.get(row['record_id'], dict(osv_complete=False, no_known_malware=False, osv_ids_json='[]')))
        return coverage, dict(record_id=row['record_id'], ecosystem=row['ecosystem'], shingles=view.get('shingles', []))

    rows = []
    try:
        with gzip.open(output / 'signatures.jsonl.gz', 'wt') as spool, ThreadPoolExecutor(max_workers=4) as pool:
            for number, (coverage, signature) in enumerate(pool.map(inspect, frame.to_dict('records')), 1):
                rows.append(coverage)
                spool.write(json.dumps(signature) + '\n')
                if number % 100 == 0 or number == len(frame):
                    print(f'Inspected new archive {number}/{len(frame)}', flush=True)
        pd.DataFrame(rows).to_csv(output / 'coverage.csv', index=False)
        if sha256(acquisition / 'inventory.csv') != run['input_sha256'] or sha256(historical / 'inventory.csv') != historical_hash or any(sha256(ROOT / p) != h for p, h in run['code_sha256'].items()):
            raise ValueError('Inputs or source changed')
        run.update(status='complete', records=len(rows), eligible=sum(r['eligible'] for r in rows),
                   output_sha256={p.name: sha256(p) for p in output.iterdir() if p.is_file() and p.name != 'run.json'})
    except BaseException as error:
        run.update(status='failed', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        run['utc_finished'] = datetime.now(timezone.utc).isoformat()
        (output / 'run.json').write_text(json.dumps(run, indent=2) + '\n')
    print(pd.DataFrame(rows).groupby(['ecosystem', 'label', 'eligible']).size().to_string())


if __name__ == '__main__':
    main()
