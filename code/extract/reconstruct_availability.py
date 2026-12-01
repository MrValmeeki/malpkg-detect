"""Find first version/campaign assignment in fetched source history, without executing code."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import sha256


def main():
    source = ROOT / 'reports/extension_v1'
    output = source / 'historical_availability'
    if output.exists():
        raise FileExistsError(output)
    repo = ROOT / 'data/extension_v1/campaign_history'
    revision = json.loads((source / 'kam193_revision.json').read_text())['sha']
    annotations = pd.read_csv(source / 'campaign_review/campaign_annotations.csv', keep_default_na=False, dtype={'version': str})
    output.mkdir(exist_ok=False)
    cache = {}
    for row in json.loads((source / 'campaign_files.json').read_text()):
        cache[row['file']] = row['source_path']

    def inspect(record):
        path = cache[record['source_file']]
        result = dict(record_id=record['record_id'], campaign_id=record['campaign_id'], version=record['version'],
                      source_path=path, first_matching_commit='', committer_time='',
                      evidence_level='git_committer_timestamp_proxy_not_independent_publication_receipt')
        log = subprocess.run(['git', '-C', str(repo), 'log', '--reverse', '--format=%H\t%cI', revision, '--', path],
                             capture_output=True, text=True, check=True).stdout
        for line in log.splitlines():
            commit, timestamp = line.split('\t')
            content = subprocess.run(['git', '-C', str(repo), 'show', f'{commit}:{path}'], capture_output=True)
            if content.returncode:
                continue
            try:
                value = json.loads(content.stdout)
            except ValueError:
                continue
            if value.get('campaign') == record['campaign_id'] and record['version'] and record['version'] in (value.get('affected_versions') or []):
                result.update(first_matching_commit=commit, committer_time=timestamp,
                              commit_url=f'https://github.com/kam193/package-campaigns/commit/{commit}')
                break
        return result

    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(inspect, annotations.to_dict('records')))
    frame = pd.DataFrame(rows)
    frame.to_csv(output / 'campaign_assignment_history.csv', index=False)
    paths = [source / 'campaign_review/campaign_annotations.csv', source / 'kam193_revision.json', Path(__file__).resolve()]
    (output / 'run.json').write_text(json.dumps(dict(status='complete', utc=datetime.now(timezone.utc).isoformat(),
        rows=len(frame), matched=int(frame.first_matching_commit.ne('').sum()),
        independent_public_availability_verified=False,
        input_sha256={str(p.relative_to(ROOT)): sha256(p) for p in paths},
        output_sha256={p.name: sha256(p) for p in output.iterdir()}), indent=2) + '\n')
    print('Version/campaign assignments located in public source history:', int(frame.first_matching_commit.ne('').sum()), '/', len(frame))


if __name__ == '__main__':
    main()
