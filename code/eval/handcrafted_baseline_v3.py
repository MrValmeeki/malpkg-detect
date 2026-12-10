"""Hand-crafted-feature baseline on the exact extension-v3 protocol.

Same 155 scenarios (31 target families x 5 seeds), same train/validation/pool/evaluation splits,
same label sets acquired by random and diversity sampling at 100 labels (read from
results/extension_v3/queries.csv; both strategies are model-independent, so their label sets are
valid for any classifier), same validation-selected thresholds at 1% and 10% FPR and the same
metric function as eval/run_extension_v3.py. Only the representation and classifier change.

Models on reports/extension_v3/handcrafted_features.csv (log1p-transformed counts):
* handcrafted_rf:  random forest (300 trees, balanced class weights), as in Amalfi/MalGuard;
* handcrafted_lr:  standardised logistic regression (interpretable linear reference).

Output: results/extension_v3_handcrafted/{metrics.csv, run.json}
Usage:  python eval/handcrafted_baseline_v3.py [--run extension_v3|ablation] [--features all|nosize] [--jobs 8]
        (--features nosize writes to <output folder>_nosize and suffixes model names with _nosize)
"""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'eval'))
from pilot import validation_threshold  # noqa: E402
from run_extension_v3 import FPR_POINTS, operating_metrics  # noqa: E402

RUNS = {  # setting -> (input folders written by run_extension_v3.py, output folder)
    'extension_v3': ([ROOT / 'results/extension_v3'], ROOT / 'results/extension_v3_handcrafted'),
    'ablation': ([ROOT / 'results/extension_v3_ablation_s0', ROOT / 'results/extension_v3_ablation_s1'],
                 ROOT / 'results/extension_v3_ablation_handcrafted'),
}
BUDGET = 100
# Explicit size/volume descriptors. The 'nosize' feature set drops them so that the classifier
# must rely on the behavioural API/literal counts (which still grow with package size).
SIZE_COLS = ['n_files', 'n_python_files', 'python_chars', 'ast_nodes', 'parse_failures', 'signals_truncated']


def models(seed, jobs, suffix=''):
    return {k + suffix: v for k, v in _models(seed, jobs).items()}


def _models(seed, jobs):
    return {
        'handcrafted_rf': RandomForestClassifier(n_estimators=300, class_weight='balanced', min_samples_leaf=1,
                                                 random_state=seed, n_jobs=jobs),
        'handcrafted_lr': make_pipeline(StandardScaler(), LogisticRegression(class_weight='balanced', max_iter=2000,
                                                                            C=1.0)),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--jobs', type=int, default=8)
    ap.add_argument('--run', choices=list(RUNS), default='extension_v3',
                    help='extension_v3: full uniform clean population; ablation: only the 565 conference controls')
    ap.add_argument('--features', choices=['all', 'nosize'], default='all',
                    help='nosize: drop the explicit size descriptors (SIZE_COLS)')
    args = ap.parse_args()
    dirs, OUT = RUNS[args.run]
    suffix = '' if args.features == 'all' else '_' + args.features
    OUT = OUT.with_name(OUT.name + suffix)
    if (OUT / 'metrics.csv').exists():
        sys.exit(f'{OUT}/metrics.csv exists; refusing to overwrite')
    OUT.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()

    feat = pd.read_csv(ROOT / 'reports/extension_v3/handcrafted_features.csv').set_index('record_id')
    cols = [c for c in feat.columns if c != 'status' and not (args.features == 'nosize' and c in SIZE_COLS)]
    X_all = np.log1p(feat[cols].astype(float))
    label = pd.Series((feat.index.str.startswith('r')).astype(int), index=feat.index)  # r = malicious

    rows = []
    for d in dirs:
        base = pd.read_csv(d / 'base_splits.csv')
        train_ids = base[base.partition.eq('train')].record_id.tolist()
        val_ids = base[base.partition.eq('validation')].record_id.tolist()
        with gzip.open(d / 'splits.csv.gz', 'rt') as fh:
            splits = pd.read_csv(fh)
        queries = pd.read_csv(d / 'queries.csv')
        queries = queries[queries.budget.le(BUDGET) & queries.strategy.isin(['random', 'diversity'])]
        scen = pd.read_csv(d / 'scenarios.csv').set_index(['target', 'seed'])
        # Target-family membership comes from the family table written by run_extension_v3
        # (families.csv: record_id -> family); the rebuilt counts are checked against scenarios.csv.
        fam = pd.read_csv(d / 'targets.csv')
        families = pd.read_csv(d / 'families.csv')
        rec_family = dict(zip(families.record_id, families.family))
        name_to_family = dict(zip(fam.name, fam.family))

        Xv, yv = X_all.loc[val_ids].to_numpy(), label.loc[val_ids].to_numpy()
        for (target, seed), part in splits.groupby(['target', 'seed'], sort=True):
            pool_ids = part[part.partition.eq('pool')].record_id.tolist()
            eval_ids = part[part.partition.eq('evaluation')].record_id.tolist()
            Xe, ye = X_all.loc[eval_ids].to_numpy(), label.loc[eval_ids].to_numpy()
            tfam = name_to_family[target]
            mask = np.array([rec_family.get(k) == tfam for k in eval_ids])
            expected = int(scen.loc[(target, seed), 'eval_targets'])
            if int(mask.sum()) != expected:
                raise ValueError(f'{target}/{seed}: rebuilt {mask.sum()} target records, recorded {expected}')
            settings = {'frozen': (train_ids, 0)}
            for strat in ('random', 'diversity'):
                q = queries[(queries.target == target) & (queries.seed == seed) & (queries.strategy == strat)]
                if len(q) != BUDGET:
                    raise ValueError(f'{target}/{seed}/{strat}: {len(q)} queries')
                if not (label.loc[q.record_id].to_numpy() == q.label.to_numpy()).all():
                    raise ValueError('recorded query labels disagree with record ids')
                settings[strat] = (train_ids + q.record_id.tolist(), BUDGET)
            settings['all_pool'] = (train_ids + pool_ids, len(pool_ids))
            for strategy, (ids, budget) in settings.items():
                Xt, yt = X_all.loc[ids].to_numpy(), label.loc[ids].to_numpy()
                for name, model in models(seed, args.jobs, suffix).items():
                    model.fit(Xt, yt)
                    vs, es = model.predict_proba(Xv)[:, 1], model.predict_proba(Xe)[:, 1]
                    th = {k: validation_threshold(yv, vs, v) for k, v in FPR_POINTS.items()}
                    rows.append(dict(target=target, seed=seed, model=name, strategy=strategy, budget=budget,
                                     acquired=budget, **operating_metrics(ye, es, mask, th)))
            print(f'{datetime.now():%H:%M:%S} {target} seed={seed}', flush=True)
    pd.DataFrame(rows).to_csv(OUT / 'metrics.csv', index=False)
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
    (OUT / 'run.json').write_text(json.dumps(dict(
        utc_started=started, utc_finished=datetime.now(timezone.utc).isoformat(), budget=BUDGET,
        feature_set=args.features, features=cols, models=list(models(0, 1, suffix)),
        run=args.run, input_sha256={str(p.relative_to(ROOT)): sha(p) for p in
                                    [ROOT / 'reports/extension_v3/handcrafted_features.csv']
                                    + [d / f for d in dirs for f in ('splits.csv.gz', 'base_splits.csv', 'queries.csv')]},
        code_sha256={p: sha(ROOT / p) for p in ['eval/handcrafted_baseline_v3.py', 'eval/run_extension_v3.py', 'models/pilot.py']},
        output_sha256=dict(metrics=sha(OUT / 'metrics.csv'))), indent=2) + '\n')


if __name__ == '__main__':
    main()
