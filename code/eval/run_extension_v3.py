"""Extension v3: campaign-held-out active learning with a realistic clean population.

Changes from extension v1 (which is reproduced unchanged by run_extension.py):

* Clean controls: + several thousand uniformly sampled PyPI projects (collect_controls_v3.py),
  historical ones (< 2024) for training/validation and recent ones (>= 2024-07) for pool/evaluation.
  Controls near-duplicate (Jaccard >= 0.8) to any malicious record are dropped as suspect.
* Targets: every malicious family that first appears on or after 2024-07-01, has >= 3 eligible
  records and >= 2 identity units, where a family is the union of catalogue campaign,
  identity, proxy group and 0.8-Jaccard similarity component.  Families are never split across
  temporal partitions.
* Operating points: validation-selected thresholds at FPR <= 10% (as v1) and FPR <= 1%;
  threshold-free TPR at 1% evaluation FPR, standardised partial AUC (FPR <= 1%), and precision at
  an assumed 1% malicious prevalence.
* Query strategies: v1's random, uncertainty, diversity, hybrid, plus density-weighted
  uncertainty, BADGE-style gradient k-means++ and k-means representatives.
* Extra classifiers (naive Bayes, linear SVM, LightGBM) refitted on the same acquired labels for
  the model-independent selectors (random, diversity), and the frozen GuardDog rule baseline.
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
from scipy.sparse import csr_matrix, vstack
from sklearn.cluster import KMeans
from sklearn.metrics import average_precision_score, roc_auc_score, roc_curve
from sklearn.naive_bayes import MultinomialNB
from threadpoolctl import threadpool_limits

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import (Oracle, choose_batch, feature_matrix, fit_model, historical_idf, sha256,  # noqa: E402
                   transform, validation_threshold)

HIST_END, VAL_END = '2024-01-01', '2024-07-01'
CONFIG = dict(model={'family': 'SGDClassifier', 'loss': 'log_loss', 'alpha': 0.0001, 'max_iter': 1000,
                     'tol': 0.0001, 'class_weight': 'balanced', 'average': False})
STRATEGIES = ['random', 'uncertainty', 'diversity', 'hybrid', 'density_uncertainty', 'badge', 'kmeans']
BUDGETS = list(range(0, 101, 10))
BATCH = 10
SEEDS = [0, 1, 2, 3, 4]
FPR_POINTS = {'fpr10': 0.10, 'fpr01': 0.01}
PREVALENCE = 0.01


class UnionFind:
    def __init__(self, keys):
        self.parent = {k: k for k in keys}

    def find(self, k):
        while self.parent[k] != k:
            self.parent[k] = self.parent[self.parent[k]]
            k = self.parent[k]
        return k

    def join(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def stable_hash(*parts):
    return hashlib.sha256(':'.join(map(str, parts)).encode()).hexdigest()


def fine_matrix(signatures):
    """2^20-column binary shingle matrix used only for grouping (fewer collisions than 2^16)."""
    indices, offsets = [], [0]
    for s in signatures:
        indices.extend(sorted({int(t[:5], 16) for t in s}))
        offsets.append(len(indices))
    return csr_matrix((np.ones(len(indices)), indices, offsets), shape=(len(signatures), 1 << 20))


def jaccard_pairs(a, b, threshold, same=False, block=1000):
    """All (i, j) with Jaccard(a_i, b_j) >= threshold, computed blockwise on binary matrices."""
    na, nb = np.asarray(a.sum(1)).ravel(), np.asarray(b.sum(1)).ravel()
    out = []
    for start in range(0, a.shape[0], block):
        inter = (a[start:start + block] @ b.T).tocoo()
        i, j, v = inter.row + start, inter.col, inter.data
        jac = v / (na[i] + nb[j] - v)
        keep = jac >= threshold
        if same:
            keep &= i < j
        out.extend(zip(i[keep], j[keep], jac[keep]))
    return out


def split_units(units, fraction, seed, salt):
    """Deterministic split of unit keys: about `fraction` to the first part, both parts non-empty."""
    order = sorted(set(units), key=lambda u: stable_hash(salt, seed, u))
    k = min(max(1, round(fraction * len(order))), len(order) - 1) if len(order) > 1 else len(order)
    return set(order[:k]), set(order[k:])


def tpr_at_fpr(y, score, fpr):
    f, t, _ = roc_curve(y, score)
    return float(np.interp(fpr, f, t))


def operating_metrics(y, score, target_mask, thresholds):
    out = dict(records=len(y), positives=int(y.sum()), negatives=int((y == 0).sum()),
               target_records=int(target_mask.sum()),
               average_precision=float(average_precision_score(y, score)),
               tpr_at_eval_fpr01=tpr_at_fpr(y, score, 0.01),
               target_tpr_at_eval_fpr01=tpr_at_fpr(np.r_[np.ones(target_mask.sum()), np.zeros((y == 0).sum())],
                                                   np.r_[score[target_mask], score[y == 0]], 0.01),
               pauc01=float(roc_auc_score(y, score, max_fpr=0.01)))
    for name, threshold in thresholds.items():
        pred = score >= threshold
        recall = float(pred[y == 1].mean())
        fpr = float(pred[y == 0].mean())
        out[f'{name}_threshold'] = float(threshold)
        out[f'{name}_recall'] = recall
        out[f'{name}_fpr'] = fpr
        out[f'{name}_target_recall'] = float(pred[target_mask].mean()) if target_mask.any() else None
        denom = recall * PREVALENCE + fpr * (1 - PREVALENCE)
        out[f'{name}_precision_at_1pct'] = float(recall * PREVALENCE / denom) if denom else 0.
    return out


def select(strategy, model, pool_x, labeled_x, ids, n, rng, seed):
    if strategy in ('random', 'uncertainty', 'diversity', 'hybrid'):
        return choose_batch(strategy, model, pool_x, labeled_x, ids, n, rng)
    n = min(n, len(ids))
    p = np.clip(model.predict_proba(pool_x)[:, 1], 1e-15, 1 - 1e-15)
    if strategy == 'density_uncertainty':
        # Settles & Craven information density: entropy x mean cosine similarity to the pool.
        entropy = -p * np.log(p) - (1 - p) * np.log(1 - p)
        centroid = np.asarray(pool_x.mean(axis=0)).ravel()
        density = pool_x @ centroid
        score = entropy * density
        return sorted(range(len(ids)), key=lambda i: (-score[i], ids[i]))[:n]
    if strategy == 'badge':
        # Gradient embedding of logistic loss under the predicted label: (p - yhat) * x; k-means++ seeding.
        g = pool_x.multiply((p - (p >= 0.5)).reshape(-1, 1)).tocsr()
        sq = np.asarray(g.multiply(g).sum(1)).ravel()
        dist = lambda c: np.maximum(sq + sq[c] - 2 * np.asarray((g @ g[c].T).todense()).ravel(), 0)  # noqa: E731
        chosen = [int(np.argmax(sq))]
        d2 = dist(chosen[0])
        while len(chosen) < n:
            if d2.sum() <= 1e-12:
                rest = [i for i in sorted(range(len(ids)), key=lambda i: ids[i]) if i not in chosen]
                chosen.extend(rest[:n - len(chosen)])
                break
            nxt = int(rng.choice(len(ids), p=d2 / d2.sum()))
            if nxt in chosen:
                d2[nxt] = 0
                continue
            chosen.append(nxt)
            d2 = np.minimum(d2, dist(nxt))
            d2[chosen] = 0
        return chosen
    if strategy == 'kmeans':
        # Representative sampling: k-means on the pool, take the member nearest each centre.
        km = KMeans(n_clusters=n, n_init=1, random_state=seed, max_iter=50).fit(pool_x)
        chosen = []
        for c in range(n):
            members = np.flatnonzero(km.labels_ == c)
            if not len(members):
                continue
            sims = np.asarray(pool_x[members] @ km.cluster_centers_[c]).ravel()
            chosen.append(int(members[np.argmax(sims)]))
        rest = [i for i in sorted(range(len(ids)), key=lambda i: ids[i]) if i not in chosen]
        return (chosen + rest)[:n]
    raise ValueError(strategy)


class ColumnSubset:
    """Wrap a model so it sees only the k training-chi2-best columns (LightGBM speed); fitted on training rows only."""
    def __init__(self, model, x, y, k=2048):
        from sklearn.feature_selection import chi2
        score = np.nan_to_num(chi2(x, y)[0])
        self.columns = np.sort(np.argsort(-score, kind='stable')[:k])
        self.model = model.fit(x[:, self.columns].astype(np.float32).toarray(), y)

    def predict_proba(self, x):
        return self.model.predict_proba(x[:, self.columns].astype(np.float32).toarray())


def other_models(x_train, y_train, seed):
    import lightgbm as lgb
    from sklearn.linear_model import SGDClassifier
    return {
        'multinomial_nb': MultinomialNB(alpha=1.).fit(x_train, y_train),
        'linear_svm': SGDClassifier(loss='hinge', alpha=1e-4, class_weight='balanced', max_iter=1000, tol=1e-4,
                                    random_state=seed).fit(x_train, y_train),
        'lightgbm': ColumnSubset(lgb.LGBMClassifier(n_estimators=300, learning_rate=0.05, num_leaves=31, min_child_samples=5,
                                                    colsample_bytree=0.5, class_weight='balanced', random_state=seed,
                                                    n_jobs=1, verbose=-1), x_train, y_train),
    }


def score_of(model, x):
    if hasattr(model, 'predict_proba'):
        return model.predict_proba(x)[:, 1]
    return model.decision_function(x)


def load_data(out_dir):
    v1 = ROOT / 'reports/extension_v1/experiment_inputs_v2'
    v3 = ROOT / 'reports/extension_v3'
    index = pd.read_csv(v1 / 'index.csv', keep_default_na=False, dtype=str)
    index = index[(index.ecosystem == 'pypi') & (index.eligible == 'True')].copy()
    controls = pd.read_csv(v3 / 'controls_coverage.csv', keep_default_na=False, dtype=str)
    controls = controls[controls.eligible == 'True'].copy()
    need = set(index.record_id) | set(controls.record_id)
    sig = {}
    for path in [v1 / 'signatures.jsonl.gz', v3 / 'controls_signatures.jsonl.gz']:
        with gzip.open(path, 'rt') as stream:
            for line in stream:
                row = json.loads(line)
                if row['record_id'] in need:
                    sig[row['record_id']] = row['shingles']
    missing = need - set(sig)
    if missing:
        raise ValueError(f'{len(missing)} records lack signatures')

    # --- Clean-control frame -------------------------------------------------------------
    old_neg = index[index.label == '0']
    neg = pd.concat([
        pd.DataFrame(dict(record_id=old_neg.record_id, name=old_neg.name, date=old_neg.date, content=old_neg.code_content_sha256,
                          period=np.where(old_neg.stratum.eq('independent_2023_random_benchmark_control'), 'historical', 'recent'),
                          source=old_neg.stratum)),
        pd.DataFrame(dict(record_id=controls.record_id, name=controls.name, date=controls.date, content=controls.code_content_sha256,
                          period=controls.period, source='v3_random_pypi_' + controls.period)),
    ], ignore_index=True)
    pos = index[index.label == '1'].copy()

    # --- Similarity: drop controls that look like malicious code; group controls ---------------
    fm_neg = fine_matrix([sig[k] for k in neg.record_id])
    fm_pos = fine_matrix([sig[k] for k in pos.record_id])
    suspect = {neg.record_id.iloc[i] for i, _, _ in jaccard_pairs(fm_neg, fm_pos, 0.8)}
    uf = UnionFind(list(neg.record_id))
    for i, j, _ in jaccard_pairs(fm_neg, fm_neg, 0.8, same=True):
        uf.join(neg.record_id.iloc[i], neg.record_id.iloc[j])
    by_content, by_name = {}, {}
    for rid, content, name in zip(neg.record_id, neg.content, neg.name.str.lower().str.replace('_', '-')):
        if content:
            uf.join(rid, by_content.setdefault(content, rid))
        uf.join(rid, by_name.setdefault(name, rid))
    neg['group'] = [uf.find(r) for r in neg.record_id]
    # A group with members in both periods would leak across time: keep its majority period only.
    neg = neg[~neg.record_id.isin(suspect)].copy()
    period_of = neg.groupby('group').period.agg(lambda s: s.value_counts().index[0])
    neg = neg[neg.period.eq(neg.group.map(period_of))].copy()

    # --- Malicious families -------------------------------------------------------------
    ufp = UnionFind(list(pos.record_id))
    for column in ['identity_unit', 'proxy_group', 'c80', 'campaign_id', 'code_content_sha256']:
        first = {}
        for rid, value in zip(pos.record_id, pos[column]):
            if value:
                ufp.join(rid, first.setdefault(value, rid))
    pos['family'] = [ufp.find(r) for r in pos.record_id]
    fam = pos.groupby('family').agg(first=('effective_date', 'min'), n=('record_id', 'size'),
                                    units=('identity_unit', 'nunique'),
                                    campaign=('campaign_id', lambda s: ','.join(sorted({x for x in s if x}))))
    fam['period'] = np.where(fam['first'] < HIST_END, 'historical', np.where(fam['first'] < VAL_END, 'validation', 'future'))
    pos['period'] = pos.family.map(fam.period)
    targets = fam[(fam.period == 'future') & (fam.n >= 3) & (fam.units >= 2)].copy()
    targets['name'] = [(c.split(',')[0] if c else f'family-{f}') for f, c in zip(targets.index, targets.campaign)]
    targets['source'] = np.where(targets.campaign.ne(''), 'catalogue', 'similarity_family')

    summary = dict(controls_total=len(controls) + len(old_neg), controls_suspect_dropped=len(suspect),
                   controls_used=len(neg), control_groups=int(neg.group.nunique()),
                   controls_by_period=neg.period.value_counts().to_dict(),
                   positives=len(pos), positive_families=int(pos.family.nunique()),
                   positives_by_period=pos.period.value_counts().to_dict(), targets=len(targets),
                   targets_by_source=targets.source.value_counts().to_dict())
    targets.to_csv(out_dir / 'targets.csv')
    fm = pos[pos.family.isin(targets.index)][['record_id', 'family']].copy()
    fm['target'] = fm.family.map(targets.name)
    fm.to_csv(out_dir / 'families.csv', index=False)
    return sig, neg, pos, targets, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'results/extension_v3')
    parser.add_argument('--strategies', nargs='*', default=STRATEGIES)
    parser.add_argument('--max-targets', type=int, default=0)
    parser.add_argument('--seeds', type=int, nargs='*', default=SEEDS)
    parser.add_argument('--v1-controls-only', action='store_true', help='ablation: use only the 565 conference-study controls')
    parser.add_argument('--no-other-models', action='store_true')
    parser.add_argument('--shard', default='0/1', help='i/n: run targets whose sorted position %% n == i')
    args = parser.parse_args()
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    run = dict(status='running', utc_started=datetime.now(timezone.utc).isoformat(),
               budgets=BUDGETS, batch=BATCH, seeds=SEEDS, strategies=args.strategies, fpr_points=FPR_POINTS,
               code_sha256={p: sha256(ROOT / p) for p in ['eval/run_extension_v3.py', 'models/pilot.py']})
    sig, neg, pos, targets, summary = load_data(out)
    if args.v1_controls_only:
        neg = neg[~neg.source.str.startswith('v3_')].copy()
        summary['ablation'] = dict(v1_controls_only=True, controls_used=len(neg), by_period=neg.period.value_counts().to_dict())
    run['data'] = summary
    (out / 'run.json').write_text(json.dumps(run, indent=2, default=str) + '\n')
    print(json.dumps(summary, default=str), flush=True)

    guard = pd.read_csv(ROOT / 'reports/extension_v3/guarddog_scores.csv', dtype={'record_id': str}) \
        if (ROOT / 'reports/extension_v3/guarddog_scores.csv').exists() else pd.DataFrame(columns=['record_id'])
    guard = guard[guard.status.eq('ok')].set_index('record_id') if len(guard) else guard
    all_ids = list(pos.record_id) + list(neg.record_id)
    pos_set = set(pos.record_id)
    label = {k: int(k in pos_set) for k in all_ids}
    matrix = feature_matrix([sig[k] for k in all_ids])
    row = {k: n for n, k in enumerate(all_ids)}

    hist_groups = sorted(neg[neg.period == 'historical'].group.unique())
    train_g, val_g = split_units(hist_groups, 0.8, 0, 'controls')
    base_train = list(pos[pos.period == 'historical'].record_id) + list(neg[neg.group.isin(train_g)].record_id)
    base_val = list(pos[pos.period == 'validation'].record_id) + list(neg[neg.group.isin(val_g)].record_id)
    future_pos = pos[pos.period == 'future']
    recent_neg = neg[neg.period == 'recent']

    measured, queries, scenarios, novelty, splits = [], [], [], [], []
    target_list = targets.sort_values('first')
    if args.max_targets:
        target_list = target_list.head(args.max_targets)
    shard, shards = map(int, args.shard.split('/'))
    target_list = target_list.iloc[[i for i in range(len(target_list)) if i % shards == shard]]
    with threadpool_limits(limits=1):
        for family, t in target_list.iterrows():
            for seed in args.seeds:
                tgt = future_pos[future_pos.family == family]
                t_pool_u, t_eval_u = split_units(tgt.identity_unit, 0.6, seed, f'target:{family}')
                other = future_pos[future_pos.family != family]
                o_pool_f, _ = split_units(other.family, 0.6, seed, 'background_pos')
                n_pool_g, _ = split_units(recent_neg.group, 0.6, seed, 'background_neg')
                pool_ids = sorted(list(tgt[tgt.identity_unit.isin(t_pool_u)].record_id) + list(other[other.family.isin(o_pool_f)].record_id)
                                  + list(recent_neg[recent_neg.group.isin(n_pool_g)].record_id))
                eval_ids = sorted(list(tgt[tgt.identity_unit.isin(t_eval_u)].record_id) + list(other[~other.family.isin(o_pool_f)].record_id)
                                  + list(recent_neg[~recent_neg.group.isin(n_pool_g)].record_id))
                tgt_ids = set(tgt.record_id)
                parts = dict(train=base_train, validation=base_val, pool=pool_ids, evaluation=eval_ids)
                assert not (set(pool_ids) & set(eval_ids))
                raw = {p: matrix[[row[k] for k in ids]] for p, ids in parts.items()}
                idf = historical_idf(raw['train'])
                X = {p: transform(x, idf) for p, x in raw.items()}
                Y = {p: np.array([label[k] for k in ids]) for p, ids in parts.items()}
                mask = np.array([k in tgt_ids for k in eval_ids])
                scen = dict(target=t['name'], family=family, target_source=t.source, seed=seed,
                            train=len(base_train), validation=len(base_val), pool=len(pool_ids),
                            pool_positives=int(Y['pool'].sum()), pool_targets=int(sum(k in tgt_ids for k in pool_ids)),
                            evaluation=len(eval_ids), eval_positives=int(Y['evaluation'].sum()),
                            eval_negatives=int((Y['evaluation'] == 0).sum()), eval_targets=int(mask.sum()))
                scenarios.append(scen)
                for part, ids in parts.items():
                    if part in ('pool', 'evaluation'):
                        splits.extend(dict(target=t['name'], seed=seed, partition=part, record_id=k) for k in ids)
                # Novelty of the target relative to the historical training data (cosine, TF-IDF space).
                tx = X['evaluation'][mask]
                nearest = (tx @ X['train'].T).max(axis=1).toarray().ravel()
                novelty.append(dict(target=t['name'], seed=seed, novelty=float(1 - nearest.mean())))

                def record(model_name, strategy, budget, acquired, val_score, eval_score):
                    th = {k: validation_threshold(Y['validation'], val_score, v) for k, v in FPR_POINTS.items()}
                    measured.append(dict(target=t['name'], target_source=t.source, seed=seed, model=model_name,
                                         strategy=strategy, budget=budget, acquired=acquired,
                                         **operating_metrics(Y['evaluation'], eval_score, mask, th)))

                initial = fit_model(X['train'], Y['train'], seed, CONFIG)
                record('logreg', 'frozen', 0, 0, initial.predict_proba(X['validation'])[:, 1], initial.predict_proba(X['evaluation'])[:, 1])
                for name, m in ({} if args.no_other_models else other_models(X['train'], Y['train'], seed)).items():
                    record(name, 'frozen', 0, 0, score_of(m, X['validation']), score_of(m, X['evaluation']))
                if len(guard):
                    def gscore(ids):
                        g = guard.reindex(ids)
                        return (g.threat_rules.fillna(0) + 0.1 * g.capability_rules.fillna(0)).to_numpy(float)
                    if guard.index.isin(eval_ids).sum() == len(eval_ids):
                        record('guarddog', 'frozen', 0, 0, gscore(base_val), gscore(eval_ids))
                opaque = [stable_hash(seed, k) for k in pool_ids]
                for strategy in args.strategies:
                    t_start = datetime.now()
                    oracle = Oracle(dict(zip(pool_ids, Y['pool'])))
                    rng = np.random.default_rng(seed)
                    model, acquired, acquired_y = initial, [], []
                    for budget in BUDGETS:
                        if budget:
                            remaining = [n for n in range(len(pool_ids)) if n not in set(acquired)]
                            labeled = vstack([X['train'], X['pool'][acquired]], format='csr')
                            chosen = select(strategy, model, X['pool'][remaining], labeled,
                                            [opaque[n] for n in remaining], BATCH, rng, seed)
                            picked = [remaining[n] for n in chosen]
                            answers = oracle.reveal([pool_ids[n] for n in picked])
                            for n, a in zip(picked, answers):
                                queries.append(dict(target=t['name'], seed=seed, strategy=strategy, budget=budget,
                                                    record_id=pool_ids[n], label=int(a), is_target=pool_ids[n] in tgt_ids))
                            acquired.extend(picked)
                            acquired_y.extend(answers.tolist())
                            assert len(acquired) == budget == len(oracle.queried)
                            model = fit_model(vstack([X['train'], X['pool'][acquired]], format='csr'),
                                              np.r_[Y['train'], acquired_y], seed, CONFIG)
                        record('logreg', strategy, budget, budget, model.predict_proba(X['validation'])[:, 1],
                               model.predict_proba(X['evaluation'])[:, 1])
                    print(f'    {strategy} {(datetime.now() - t_start).total_seconds():.1f}s', flush=True)
                    if strategy in ('random', 'diversity') and not args.no_other_models:
                        xs = vstack([X['train'], X['pool'][acquired]], format='csr')
                        ys = np.r_[Y['train'], acquired_y]
                        for name, m in other_models(xs, ys, seed).items():
                            record(name, strategy, BUDGETS[-1], BUDGETS[-1], score_of(m, X['validation']), score_of(m, X['evaluation']))
                xs = vstack([X['train'], X['pool']], format='csr')
                ys = np.r_[Y['train'], Y['pool']]
                allm = fit_model(xs, ys, seed, CONFIG)
                record('logreg', 'all_pool', len(pool_ids), len(pool_ids), allm.predict_proba(X['validation'])[:, 1],
                       allm.predict_proba(X['evaluation'])[:, 1])
                for name, m in ({} if args.no_other_models else other_models(xs, ys, seed)).items():
                    record(name, 'all_pool', len(pool_ids), len(pool_ids), score_of(m, X['validation']), score_of(m, X['evaluation']))
                msg = f"{datetime.now():%H:%M:%S} {t['name']} seed={seed} pool={len(pool_ids)} pool_targets={scen['pool_targets']} eval_targets={scen['eval_targets']} eval_neg={scen['eval_negatives']}"
                print(msg, flush=True)
                pd.DataFrame(measured).to_csv(out / 'metrics.csv', index=False)
    pd.DataFrame(queries).to_csv(out / 'queries.csv', index=False)
    pd.DataFrame(scenarios).to_csv(out / 'scenarios.csv', index=False)
    pd.DataFrame(novelty).to_csv(out / 'novelty.csv', index=False)
    pd.DataFrame(splits).to_csv(out / 'splits.csv.gz', index=False)
    pd.DataFrame(dict(partition=['train'] * len(base_train) + ['validation'] * len(base_val), record_id=base_train + base_val)).to_csv(out / 'base_splits.csv', index=False)
    run.update(status='complete', utc_finished=datetime.now(timezone.utc).isoformat(), evaluations=len(measured),
               output_sha256={p.name: sha256(p) for p in out.iterdir() if p.is_file() and p.name != 'run.json'})
    (out / 'run.json').write_text(json.dumps(run, indent=2, default=str) + '\n')


if __name__ == '__main__':
    main()
