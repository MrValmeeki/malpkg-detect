"""Score bands below the review threshold for the frozen models (presentation evidence only).

Reads results/extension_v1/predictions.csv (hash-checked against run.json) and counts
evaluation rows by label in score/threshold bands. Rows repeat across seeds and
scenarios and evaluation sets are mostly malicious, so counts are not real-world rates.
"""
import json
from pathlib import Path
import sys
import pandas as pd
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import sha256
run = ROOT / 'results/extension_v1'
assert sha256(run / 'predictions.csv') == json.loads((run / 'run.json').read_text())['output_sha256']['predictions.csv']
p = pd.read_csv(run / 'predictions.csv', usecols=['ecosystem', 'strategy', 'label', 'probability', 'threshold'])
f = p[p.strategy.eq('frozen') & (p.probability < p.threshold)].copy()
f['band'] = pd.cut(f.probability / f.threshold, [0, .25, .5, .75, 1], right=False,
                   labels=['0.00-0.25', '0.25-0.50', '0.50-0.75', '0.75-1.00'])
out = f.groupby(['ecosystem', 'band'], observed=False).label.agg(malicious='sum', rows='size').reset_index()
out['clean'] = out.rows - out.malicious
out[['ecosystem', 'band', 'malicious', 'clean']].to_csv(Path(__file__).with_name('below_threshold_bands.csv'), index=False)
print(out[['ecosystem', 'band', 'malicious', 'clean']].to_string(index=False))
