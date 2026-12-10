"""Evaluate the GuardDog rule baseline on exactly the extension-v3 splits and thresholds; appends to metrics.csv."""
from pathlib import Path
import sys

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'eval'))
from pilot import validation_threshold  # noqa: E402
from run_extension_v3 import FPR_POINTS, operating_metrics  # noqa: E402

run = ROOT / 'results/extension_v3'
g = pd.read_csv(ROOT / 'reports/extension_v3/guarddog_scores.csv', dtype={'record_id': str}).drop_duplicates('record_id').set_index('record_id')
print('guarddog status:', g.status.value_counts().to_dict())
score = (g.threat_rules + 0.1 * g.capability_rules).where(g.status.eq('ok'))
index = pd.read_csv(ROOT / 'reports/extension_v1/experiment_inputs_v2/index.csv', dtype=str, keep_default_na=False)
positives = set(index[index.label == '1'].record_id)
splits = pd.read_csv(run / 'splits.csv.gz')
base = pd.read_csv(run / 'base_splits.csv')
fam = pd.read_csv(run / 'families.csv', dtype=str)
targets = pd.read_csv(run / 'targets.csv', dtype=str)
source = dict(zip(targets.name, targets.source))
val = list(base[base.partition == 'validation'].record_id)
rows, missing = [], set()
for (target, seed), frame in splits.groupby(['target', 'seed']):
    ev = list(frame[frame.partition == 'evaluation'].record_id)
    members = set(fam[fam.target == target].record_id)
    s_val, s_ev = score.reindex(val), score.reindex(ev)
    missing |= set(s_val[s_val.isna()].index) | set(s_ev[s_ev.isna()].index)
    keep_v, keep_e = s_val.notna().to_numpy(), s_ev.notna().to_numpy()
    yv = np.array([int(k in positives) for k in val])[keep_v]
    ye = np.array([int(k in positives) for k in ev])[keep_e]
    mask = np.array([k in members for k in ev])[keep_e]
    th = {k: validation_threshold(yv, s_val.to_numpy()[keep_v], v) for k, v in FPR_POINTS.items()}
    rows.append(dict(target=target, target_source=source[target], seed=seed, model='guarddog', strategy='frozen', budget=0,
                     acquired=0, **operating_metrics(ye, s_ev.to_numpy()[keep_e], mask, th)))
    # Fixed rule: flag when any threat rule fires.
    any_threat = (g.threat_rules.reindex(ev).fillna(0).to_numpy() > 0)[keep_e].astype(float)
    rows.append(dict(target=target, target_source=source[target], seed=seed, model='guarddog_any_threat', strategy='frozen',
                     budget=0, acquired=0, **operating_metrics(ye, any_threat, mask, {'fpr10': 0.5, 'fpr01': 0.5})))
print('records without a GuardDog score:', len(missing))
m = pd.read_csv(run / 'metrics.csv')
m = m[~m.model.isin(['guarddog', 'guarddog_any_threat'])]
pd.concat([m, pd.DataFrame(rows)]).to_csv(run / 'metrics.csv', index=False)
print(pd.DataFrame(rows).groupby('model')[['fpr01_recall', 'fpr01_fpr', 'fpr10_recall', 'fpr10_fpr', 'tpr_at_eval_fpr01', 'fpr01_target_recall']].mean().round(3))
