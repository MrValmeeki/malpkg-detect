"""Reconcile independent source-reported campaigns and public-history timestamp proxies."""
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import sha256


def normalize(name):
    return re.sub(r'[-_.]+', '-', name.lower())


def main():
    source = ROOT / 'reports/extension_v1'
    output = source / 'campaign_review'
    if output.exists():
        raise FileExistsError(output)
    files = json.loads((source / 'campaign_files.json').read_text())
    revision = json.loads((source / 'kam193_revision.json').read_text())['sha']
    first, commit, timestamp = {}, '', ''
    for line in (source / 'campaign_first_additions.log').read_text().splitlines():
        if line.startswith('@@'):
            commit, timestamp = line[2:].split(' ', 1)
        elif line.strip():
            first.setdefault(line, (commit, timestamp))
    packages, campaigns = {}, {}
    for entry in files:
        data = json.loads((source / 'campaign_metadata' / entry['file']).read_text())
        if sha256(source / 'campaign_metadata' / entry['file']) != entry['sha256']:
            raise ValueError('Campaign metadata changed')
        if '/packages/malicious/json/' in entry['source_path']:
            packages.setdefault(normalize(data['name']), []).append((data, entry))
        elif '/campaigns/malicious/' in entry['source_path']:
            campaigns[data['name']] = (data, entry)
    index = pd.read_csv(ROOT / 'reports/preprocessing/group_review_v2/record_review_index.csv', keep_default_na=False, dtype={'version': str})
    rows = []
    for record in index[index.dataset.eq('malicious')].to_dict('records'):
        found = packages.get(record['normalized_package'], [])
        for package, entry in found:
            campaign_id = package['campaign']
            campaign, campaign_entry = campaigns.get(campaign_id, ({}, {}))
            versions = package.get('affected_versions')
            if not record['version']:
                support = 'unknown_local_version'
            elif versions and record['version'] in versions:
                support = 'exact_version_match'
            elif not versions:
                support = 'name_only_source_all_versions_assumption'
            else:
                support = 'version_not_listed'
            package_first = first.get(entry['source_path'], ('', ''))
            campaign_first = first.get(campaign_entry.get('source_path'), ('', ''))
            # A current assignment may have changed after either file first existed.
            # Assignment dates are source assertions, not proof of public availability.
            rows.append(dict(record_id=record['record_id'], package=record['package'], version=record['version'],
                campaign_id=campaign_id, source_category=campaign.get('category', ''),
                version_support=support, generic_campaign=campaign_id.upper().startswith('GENERIC'),
                source_reported_campaign=True, independently_adjudicated=False,
                campaign_eligible=support == 'exact_version_match' and bool(campaign) and not campaign_id.upper().startswith('GENERIC'),
                campaign_assigned_at=package.get('campaign_assigned_at', ''),
                package_first_commit=package_first[0], package_first_commit_time=package_first[1],
                campaign_first_commit=campaign_first[0], campaign_first_commit_time=campaign_first[1],
                historical_assignment_verified=False,
                source_url=f'https://github.com/kam193/package-campaigns/blob/{revision}/{entry["source_path"]}',
                references_json=json.dumps(campaign.get('references', [])),
                description=campaign.get('description', ''),
                source_file=entry['file'], source_sha256=entry['sha256']))
    frame = pd.DataFrame(rows)
    output.mkdir(exist_ok=False)
    frame.to_csv(output / 'campaign_annotations.csv', index=False)
    frame.groupby(['campaign_id', 'campaign_eligible']).agg(records=('record_id', 'size'), packages=('package', 'nunique')).reset_index().to_csv(output / 'campaign_summary.csv', index=False)
    frame[['record_id', 'package_first_commit', 'package_first_commit_time', 'campaign_first_commit', 'campaign_first_commit_time', 'campaign_assigned_at', 'historical_assignment_verified']].to_csv(output / 'historical_evidence.csv', index=False)
    paths = [source / 'campaign_files.json', source / 'campaign_first_additions.log', source / 'kam193_revision.json',
             ROOT / 'reports/preprocessing/group_review_v2/record_review_index.csv', Path(__file__).resolve()]
    (output / 'run.json').write_text(json.dumps(dict(status='complete', utc=datetime.now(timezone.utc).isoformat(), revision=revision,
        source_reconciliation_only=True, confirmed_ground_truth=False,
        input_sha256={str(p.relative_to(ROOT)): sha256(p) for p in paths},
        output_sha256={p.name: sha256(p) for p in output.iterdir()}), indent=2) + '\n')
    print('Matched rows', len(frame), 'campaign IDs', frame.campaign_id.nunique(), 'eligible exact-version rows', int(frame.campaign_eligible.sum()))


if __name__ == '__main__':
    main()
