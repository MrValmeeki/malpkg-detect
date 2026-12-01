"""Track identical archive blobs across path moves, preserving timestamp assumptions."""
import hashlib
from pathlib import Path
import subprocess

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]


def main():
    output = ROOT / 'reports/extension_v1/datadog_verified_blob_history.csv'
    if output.exists():
        raise FileExistsError(output)
    source = ROOT / 'reports/extension_v1'
    first, commit, timestamp = {}, '', ''
    for line in (source / 'datadog_blob_additions.log').read_text().splitlines():
        if line.startswith('@@'):
            commit, timestamp = line[2:].split(' ', 1)
        elif line.startswith(':'):
            header, path = line.split('\t', 1)
            first.setdefault(header.split()[3], (commit, timestamp, path))
    tree = {}
    for line in (source / 'pypi_source_tree.txt').read_text().splitlines():
        header, path = line.split('\t', 1)
        tree[path] = header.split()[2]
    index = pd.read_csv(ROOT / 'reports/preprocessing/group_review_v2/record_review_index.csv')
    rows = []
    for record in index[index.dataset.eq('malicious')].to_dict('records'):
        path = Path(record['path'])
        relative = record['path'].split('malicious-software-packages-dataset/')[-1]
        digest = hashlib.sha1(b'blob ' + str(path.stat().st_size).encode() + b'\0')
        with path.open('rb') as stream:
            for part in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(part)
        blob = digest.hexdigest()
        if blob != tree[relative]:
            raise ValueError('Local archive differs from frozen public-source Git blob')
        commit, timestamp, old_path = first[blob]
        rows.append(dict(record_id=record['record_id'], git_blob=blob, raw_archive_matches_source_blob=True,
            first_source_commit=commit, label_available_commit_time=timestamp, first_source_path=old_path,
            source_url='https://github.com/DataDog/malicious-software-packages-dataset/commit/' + commit,
            discovery_date=record['date'], evidence_level='exact_archive_public_git_history_committer_time_proxy',
            independent_public_receipt_verified=False))
    pd.DataFrame(rows).to_csv(output, index=False)
    print(f'Verified {len(rows)} raw archive Git blobs and traced first source additions')


if __name__ == '__main__':
    main()
