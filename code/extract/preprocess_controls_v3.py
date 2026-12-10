"""Bounded static reading of the extension-v3 clean controls, with the same reader, view and
eligibility rules as preprocess_extension.py (PyPI branch).  Writes coverage and shingle
signatures for downloaded controls only.  Nothing is installed, extracted to disk or executed.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import sys

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'extract'))
from pilot import sha256
from inspect_source import isolated_inspect as inspect_python


def main():
    report = ROOT / 'reports/extension_v3'
    inventory = pd.read_csv(report / 'controls_inventory.csv', keep_default_na=False, dtype=str)
    frame = inventory[inventory.status.eq('downloaded')].copy()

    def inspect(row):
        path = Path(row['path'])
        if sha256(path) != row['expected_sha256']:
            raise ValueError('Control archive changed')
        result = inspect_python(path)
        view = result.get('views', {}).get('python', {})
        eligible = (result['status'] == 'ok' and result['selected_text_complete'] and view.get('shingle_count', 0) > 0
                    and not view.get('chars_truncated') and not view.get('tokens_truncated'))
        coverage = dict(record_id=row['record_id'], name=row['name'], version=row['version'], date=row['date'],
                        period=row['period'], reader_status=result['status'],
                        selected_text_complete=result['selected_text_complete'], eligible=bool(eligible),
                        code_content_sha256=result.get('python_content_sha256') or '',
                        source_content_sha256=result.get('source_content_sha256') or '',
                        **{k: v for k, v in view.items() if k != 'shingles'})
        return coverage, dict(record_id=row['record_id'], ecosystem='pypi', shingles=view.get('shingles', []))

    rows = []
    started = datetime.now(timezone.utc).isoformat()
    with gzip.open(report / 'controls_signatures.jsonl.gz', 'wt') as spool, ThreadPoolExecutor(max_workers=2) as pool:
        for number, (coverage, signature) in enumerate(pool.map(inspect, frame.to_dict('records')), 1):
            rows.append(coverage)
            if coverage['eligible']:
                spool.write(json.dumps(signature) + '\n')
            if number % 500 == 0 or number == len(frame):
                print(f'Inspected control {number}/{len(frame)}', flush=True)
    pd.DataFrame(rows).to_csv(report / 'controls_coverage.csv', index=False)
    (report / 'controls_preprocess_run.json').write_text(json.dumps(dict(
        utc_started=started, utc_finished=datetime.now(timezone.utc).isoformat(), records=len(rows),
        eligible=sum(r['eligible'] for r in rows),
        code_sha256={p: sha256(ROOT / p) for p in ['extract/preprocess_controls_v3.py', 'extract/inspect_source.py', 'extract/bounded_reader.py']},
        output_sha256={p.name: sha256(p) for p in [report / 'controls_coverage.csv', report / 'controls_signatures.jsonl.gz']}), indent=2) + '\n')
    print(pd.DataFrame(rows).groupby(['period', 'eligible']).size().to_string())


if __name__ == '__main__':
    main()
