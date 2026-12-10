"""Merge the sharded extension-v3 runs into results/extension_v3."""
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
shards = sorted(ROOT.glob('results/extension_v3_s*'))
out = ROOT / 'results/extension_v3'
out.mkdir(exist_ok=True)
for name in ['metrics.csv', 'queries.csv', 'scenarios.csv', 'novelty.csv', 'splits.csv.gz']:
    pd.concat([pd.read_csv(s / name) for s in shards]).to_csv(out / name, index=False)
for name in ['targets.csv', 'families.csv', 'base_splits.csv']:
    (out / name).write_bytes((shards[0] / name).read_bytes())
runs = [json.loads((s / 'run.json').read_text()) for s in shards]
assert all(r['status'] == 'complete' for r in runs), [r['status'] for r in runs]
merged = dict(runs[0], shards=[str(s.name) for s in shards], evaluations=sum(r['evaluations'] for r in runs),
              utc_finished=max(r['utc_finished'] for r in runs))
merged.pop('output_sha256', None)
(out / 'run.json').write_text(json.dumps(merged, indent=2, default=str) + '\n')
print('merged', len(shards), 'shards,', merged['evaluations'], 'evaluations')
