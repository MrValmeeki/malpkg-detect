"""Optional extension-v3 experiments requested in the handover: 20-bit hashing, score calibration and a
semi-supervised (self-training) variant.

Everything re-uses the recorded v3 protocol: the splits, label sets and target families written by
eval/run_extension_v3.py (results/extension_v3), the shingle signatures, the frozen SGD logistic
configuration, train-only IDF, validation-selected thresholds and the same metric function. Only the
listed factor changes.

1. Representation width.  'logreg16' rebuilds the 65,536-column (16-bit) features exactly as
   models/pilot.py does and must reproduce the recorded logreg metrics (checked, run aborts otherwise);
   'logreg20' uses the first 20 bits of each shingle hash (1,048,576 columns).  Settings: frozen,
   random@100 and diversity@100 (recorded label sets, which do not depend on the model) and all-pool.
2. Calibration (16-bit, frozen and random@100).  Brier score and expected calibration error (10 equal-
   width bins) on the evaluation set for the raw SGD probabilities and after Platt scaling or isotonic
   regression fitted on the validation set.  Both maps are monotone, so recall at the validation
   thresholds is unchanged; the question is whether scores can be read as probabilities.
3. Self-training (16-bit).  The unlabelled pool is scored once; pool packages scoring at or above the
   validation threshold for 1% FPR are added as pseudo-malicious and those below the pool median as
   pseudo-clean, and the model is refitted ('selftrain').  'selftrain_random' does the same on top of
   the 100 random labels (true labels for those, pseudo-labels for the rest of the pool).

Static only: reads the recorded signatures; no archive is opened.
Output: results/extension_v3_optional/{metrics.csv, calibration.csv, run.json}
Usage:  python -B eval/optional_v3.py [--jobs 4]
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
from joblib import Parallel, delayed
from scipy.sparse import csr_matrix, vstack
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'eval'))
from pilot import fit_model, historical_idf, transform, validation_threshold  # noqa: E402
from run_extension_v3 import CONFIG, FPR_POINTS, operating_metrics  # noqa: E402

V3 = ROOT / 'results/extension_v3'
OUT = ROOT / 'results/extension_v3_optional'
BUDGET = 100
BITS = {'logreg16': 4, 'logreg20': 5}  # hex characters of the shingle hash -> 16 or 20 bits
TOL = 1e-9


def matrix(signatures, hex_chars):
    indices, offsets = [], [0]
    for signature in signatures:
        indices.extend(sorted({int(token[:hex_chars], 16) for token in signature}))
        offsets.append(len(indices))
    return csr_matrix((np.ones(len(indices)), indices, offsets), shape=(len(signatures), 16 ** hex_chars))


def ece(y, p, bins=10):
    edges = np.linspace(0, 1, bins + 1)
    which = np.clip(np.digitize(p, edges[1:-1]), 0, bins - 1)
    return float(sum(abs(p[which == b].mean() - y[which == b].mean()) * (which == b).mean()
                     for b in range(bins) if (which == b).any()))


def scenario(target, seed, parts, mask, acquired, M, label):
    rows, cal = [], []
    PARTS = ('train', 'validation', 'pool', 'evaluation')
    Y = {p: np.array([label[k] for k in parts[p]]) for p in PARTS}

    def record(model, strategy, budget, fitted, X):
        vs, es = fitted.predict_proba(X['validation'])[:, 1], fitted.predict_proba(X['evaluation'])[:, 1]
        th = {k: validation_threshold(Y['validation'], vs, v) for k, v in FPR_POINTS.items()}
        rows.append(dict(target=target, seed=seed, model=model, strategy=strategy, budget=budget,
                         **operating_metrics(Y['evaluation'], es, mask, th)))
        return vs, es, th

    with threadpool_limits(limits=1):
        for name, m in M.items():
            raw = {p: m[parts[p]] for p in PARTS}
            idf = historical_idf(raw['train'])
            X = {p: transform(x, idf) for p, x in raw.items()}
            pos = {k: n for n, k in enumerate(parts['pool_ids'])}
            frozen = fit_model(X['train'], Y['train'], seed, CONFIG)
            outs = {'frozen': record(name, 'frozen', 0, frozen, X)}
            for strat in ('random', 'diversity'):
                idx = [pos[k] for k in acquired[strat]]
                xs = vstack([X['train'], X['pool'][idx]], format='csr')
                ys = np.r_[Y['train'], Y['pool'][idx]]
                outs[strat] = record(name, strat, BUDGET, fit_model(xs, ys, seed, CONFIG), X)
            xs = vstack([X['train'], X['pool']], format='csr')
            record(name, 'all_pool', len(parts['pool_ids']), fit_model(xs, np.r_[Y['train'], Y['pool']], seed, CONFIG), X)
            if name != 'logreg16':
                continue
            # --- calibration -------------------------------------------------------------
            for strat in ('frozen', 'random'):
                vs, es, _ = outs[strat]
                yv, ye = Y['validation'], Y['evaluation']
                platt = LogisticRegression(C=1e6, max_iter=1000).fit(np.log(vs / (1 - vs + 1e-12) + 1e-12)[:, None], yv)
                p_platt = platt.predict_proba(np.log(es / (1 - es + 1e-12) + 1e-12)[:, None])[:, 1]
                p_iso = IsotonicRegression(out_of_bounds='clip', y_min=0, y_max=1).fit(vs, yv).predict(es)
                for method, p in (('raw', es), ('platt', p_platt), ('isotonic', p_iso)):
                    cal.append(dict(target=target, seed=seed, strategy=strat, method=method,
                                    brier=float(np.mean((p - ye) ** 2)), ece=ece(ye, p),
                                    mean_score=float(p.mean()), eval_prevalence=float(ye.mean()),
                                    mean_score_clean=float(p[ye == 0].mean()), mean_score_malicious=float(p[ye == 1].mean())))
            # --- self-training -------------------------------------------------------------
            for strat, base_idx in (('selftrain', []), ('selftrain_random', [pos[k] for k in acquired['random']])):
                _, _, th = outs['frozen' if strat == 'selftrain' else 'random']
                start = frozen if strat == 'selftrain' else fit_model(
                    vstack([X['train'], X['pool'][base_idx]], format='csr'), np.r_[Y['train'], Y['pool'][base_idx]], seed, CONFIG)
                ps = start.predict_proba(X['pool'])[:, 1]
                rest = np.setdiff1d(np.arange(len(ps)), base_idx)
                hi = rest[ps[rest] >= th['fpr01']]
                lo = rest[ps[rest] < np.median(ps[rest])]
                idx = list(base_idx) + list(hi) + list(lo)
                ys = np.r_[Y['train'], Y['pool'][base_idx], np.ones(len(hi), int), np.zeros(len(lo), int)]
                fitted = fit_model(vstack([X['train'], X['pool'][idx]], format='csr'), ys, seed, CONFIG)
                record(name, strat, len(base_idx), fitted, X)
                rows[-1].update(pseudo_pos=len(hi), pseudo_pos_true=int(Y['pool'][hi].sum()),
                                pseudo_neg=len(lo), pseudo_neg_true_clean=int((Y['pool'][lo] == 0).sum()))
    return rows, cal


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--jobs', type=int, default=4)
    args = ap.parse_args()
    if (OUT / 'metrics.csv').exists():
        sys.exit(f'{OUT}/metrics.csv exists; refusing to overwrite')
    OUT.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat()

    base = pd.read_csv(V3 / 'base_splits.csv')
    with gzip.open(V3 / 'splits.csv.gz', 'rt') as fh:
        splits = pd.read_csv(fh)
    queries = pd.read_csv(V3 / 'queries.csv')
    queries = queries[queries.budget.le(BUDGET) & queries.strategy.isin(['random', 'diversity'])]
    scen = pd.read_csv(V3 / 'scenarios.csv').set_index(['target', 'seed'])
    fam = pd.read_csv(V3 / 'families.csv')
    members = {t: set(g.record_id) for t, g in fam.groupby('target')}
    ids = sorted(set(splits.record_id) | set(base.record_id))
    need = set(ids)
    sig = {}
    for p in [ROOT / 'reports/extension_v1/experiment_inputs_v2/signatures.jsonl.gz',
              ROOT / 'reports/extension_v3/controls_signatures.jsonl.gz']:
        with gzip.open(p, 'rt') as fh:
            for line in fh:
                r = json.loads(line)
                if r['record_id'] in need:
                    sig[r['record_id']] = r['shingles']
    assert need <= set(sig), 'missing signatures'
    label = {k: int(k.startswith('r')) for k in ids}
    full = {name: matrix([sig[k] for k in ids], h) for name, h in BITS.items()}
    row = {k: n for n, k in enumerate(ids)}

    tasks = []
    train = base[base.partition.eq('train')].record_id.tolist()
    val = base[base.partition.eq('validation')].record_id.tolist()
    for (target, seed), part in splits.groupby(['target', 'seed'], sort=True):
        pool = part[part.partition.eq('pool')].record_id.tolist()
        ev = part[part.partition.eq('evaluation')].record_id.tolist()
        mask = np.array([k in members[target] for k in ev])
        assert int(mask.sum()) == int(scen.loc[(target, seed), 'eval_targets'])
        acq = {s: queries[(queries.target == target) & (queries.seed == seed) & (queries.strategy == s)].record_id.tolist()
               for s in ('random', 'diversity')}
        assert all(len(v) == BUDGET for v in acq.values())
        parts = dict(train=train, validation=val, pool=pool, evaluation=ev)
        rid = {p: [row[k] for k in v] for p, v in parts.items()}
        tasks.append((target, seed, parts, mask, acq, rid))

    def run(t):
        target, seed, parts, mask, acq, rid = t
        P = dict(rid, pool_ids=parts['pool'])
        lab = {}
        for p in ('train', 'validation', 'pool', 'evaluation'):
            lab.update({row[k]: label[k] for k in parts[p]})
        out = scenario(target, seed, P, mask, acq, full, lab)
        print(f'{datetime.now():%H:%M:%S} {target} seed={seed}', flush=True)
        return out

    results = Parallel(n_jobs=args.jobs, backend='loky')(delayed(run)(t) for t in tasks)
    metrics = pd.DataFrame([r for rows, _ in results for r in rows])
    cal = pd.DataFrame([r for _, c in results for r in c])

    # Replication check: 16-bit logistic regression must equal the recorded v3 logreg metrics.
    rec = pd.read_csv(V3 / 'metrics.csv')
    rec = rec[rec.model.eq('logreg') & (rec.strategy.isin(['frozen', 'all_pool']) | rec.budget.eq(BUDGET))]
    ours = metrics[metrics.model.eq('logreg16') & metrics.strategy.isin(['frozen', 'random', 'diversity', 'all_pool'])]
    keys = ['target', 'seed', 'strategy']
    cmp = rec.merge(ours, on=keys, suffixes=('_rec', '_new'))
    cols = ['fpr01_target_recall', 'fpr10_target_recall', 'tpr_at_eval_fpr01', 'pauc01', 'average_precision']
    worst = max(float((cmp[c + '_rec'] - cmp[c + '_new']).abs().max()) for c in cols)
    metrics.to_csv(OUT / 'metrics.csv', index=False)
    cal.to_csv(OUT / 'calibration.csv', index=False)
    sha = lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest()  # noqa: E731
    (OUT / 'run.json').write_text(json.dumps(dict(
        utc_started=started, utc_finished=datetime.now(timezone.utc).isoformat(), budget=BUDGET, config=CONFIG,
        replication=dict(rows_compared=len(cmp), expected=len(ours), max_abs_difference=worst, ok=bool(len(cmp) == len(ours) and worst < TOL)),
        input_sha256={str(p.relative_to(ROOT)): sha(p) for p in [V3 / 'splits.csv.gz', V3 / 'base_splits.csv', V3 / 'queries.csv']},
        code_sha256={p: sha(ROOT / p) for p in ['eval/optional_v3.py', 'eval/run_extension_v3.py', 'models/pilot.py']},
        output_sha256=dict(metrics=sha(OUT / 'metrics.csv'), calibration=sha(OUT / 'calibration.csv'))), indent=2) + '\n')
    print(f'replication: {len(cmp)}/{len(ours)} rows, max |diff| {worst:.2e}')
    if not (len(cmp) == len(ours) and worst < TOL):
        sys.exit('16-bit replication FAILED; do not use these results')


if __name__ == '__main__':
    main()
