"""Tables, statistics and figures for extension v3 (reads results/extension_v3, writes results/extension_v3_report)."""
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from scipy import stats  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / 'results/extension_v3'
OUT = ROOT / 'results/extension_v3_report'
STRATS = ['random', 'uncertainty', 'diversity', 'hybrid', 'density_uncertainty', 'badge', 'kmeans']
LABEL = dict(random='Random', uncertainty='Uncertainty', diversity='Diversity', hybrid='Hybrid',
             density_uncertainty='Density-weighted unc.', badge='BADGE', kmeans='k-means repr.',
             frozen='Frozen (0 labels)', all_pool='All-pool')
METRICS = ['fpr01_target_recall', 'fpr10_target_recall', 'target_tpr_at_eval_fpr01', 'tpr_at_eval_fpr01', 'pauc01',
           'fpr01_fpr', 'fpr10_fpr', 'fpr01_precision_at_1pct', 'average_precision']
rng = np.random.default_rng(20261205)


def holm(p):
    p = np.asarray(p, float)
    order = np.argsort(p)
    adj = np.empty_like(p)
    running = 0.
    for rank, i in enumerate(order):
        running = max(running, min(1., (len(p) - rank) * p[i]))
        adj[i] = running
    return adj


def boot_ci(x, n=10000):
    x = np.asarray(x, float)
    means = rng.choice(x, (n, len(x)), replace=True).mean(1)
    return float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    m = pd.read_csv(RUN / 'metrics.csv')
    run = json.loads((RUN / 'run.json').read_text())
    scen = pd.read_csv(RUN / 'scenarios.csv')
    nov = pd.read_csv(RUN / 'novelty.csv').groupby('target').novelty.mean()
    final_budget = max(b for b in m[m.strategy.isin(STRATS)].budget.unique())
    m.loc[m.strategy.eq('all_pool'), 'budget'] = -1  # pool size varies by seed; one row per target
    lr = m[m.model == 'logreg']
    # Per-target means over seeds (the unit of statistical analysis is the target family).
    per_target = lr.groupby(['target', 'strategy', 'budget'])[METRICS].mean().reset_index()

    def at(strategy, budget=None, frame=per_target):
        sub = frame[frame.strategy == strategy]
        if budget is not None:
            sub = sub[sub.budget == budget]
        return sub.set_index('target')

    summary = {}
    rows = []
    for s in ['frozen'] + STRATS + ['all_pool']:
        sub = at(s, final_budget if s in STRATS else None)
        row = dict(strategy=LABEL[s], budget=final_budget if s in STRATS else ('0' if s == 'frozen' else 'pool'))
        for k in METRICS:
            row[k] = sub[k].mean()
        row['fpr01_target_recall_ci'] = boot_ci(sub['fpr01_target_recall'].dropna())
        rows.append(row)
    main_table = pd.DataFrame(rows)
    main_table.to_csv(OUT / 'main_table.csv', index=False)

    # Area under the target-recall learning curve (normalised over budgets 0..final).
    auc_rows = []
    for s in STRATS:
        sub = per_target[per_target.strategy == s].pivot(index='target', columns='budget', values='fpr01_target_recall')
        auc_rows.append(dict(strategy=LABEL[s], nauc=float(np.trapezoid(sub.mean(0).values, sub.columns) / final_budget)))
    pd.DataFrame(auc_rows).to_csv(OUT / 'learning_curve_auc.csv', index=False)

    # Paired tests over targets: diversity vs every other strategy at the final budget, Holm-adjusted.
    tests = []
    for metric in ['fpr01_target_recall', 'fpr10_target_recall', 'target_tpr_at_eval_fpr01']:
        div = at('diversity', final_budget)[metric]
        ps, rec = [], []
        for s in [x for x in STRATS if x != 'diversity'] + ['frozen']:
            other = at(s, final_budget if s in STRATS else None)[metric].reindex(div.index)
            d = (div - other).dropna()
            if (d != 0).sum() == 0:
                p = 1.0
                w = np.nan
            else:
                w, p = stats.wilcoxon(d, zero_method='wilcox', alternative='two-sided')
            nz = d[d != 0]
            r_rb = float(((nz > 0).sum() - (nz < 0).sum()) / len(nz)) if len(nz) else 0.
            rec.append(dict(metric=metric, comparison=f'diversity vs {s}', n_targets=len(d), mean_diff=float(d.mean()),
                            median_diff=float(d.median()), ci95=boot_ci(d), wins=int((d > 0).sum()), losses=int((d < 0).sum()),
                            ties=int((d == 0).sum()), wilcoxon_W=w, p=p, sign_balance=r_rb))
            ps.append(p)
        for r, a in zip(rec, holm(ps)):
            r['p_holm'] = float(a)
        tests.extend(rec)
    pd.DataFrame(tests).to_csv(OUT / 'wilcoxon_tests.csv', index=False)

    # Friedman test and mean ranks across the seven strategies at the final budget.
    wide = per_target[(per_target.budget == final_budget) & per_target.strategy.isin(STRATS)].pivot(
        index='target', columns='strategy', values='fpr01_target_recall').dropna()
    fr = stats.friedmanchisquare(*[wide[s] for s in STRATS])
    ranks = wide.rank(axis=1, ascending=False).mean().sort_values()
    k, n = len(STRATS), len(wide)
    cd = 2.949 * np.sqrt(k * (k + 1) / (6 * n))  # Nemenyi critical difference, alpha=0.05, k=7 (q=2.949)
    summary['friedman'] = dict(statistic=float(fr.statistic), p=float(fr.pvalue), n_targets=n,
                               mean_ranks={LABEL[s]: float(v) for s, v in ranks.items()}, nemenyi_cd=float(cd))

    # Novelty versus diversity gain.
    gain = (at('diversity', final_budget)['fpr01_target_recall'] - at('random', final_budget)['fpr01_target_recall'])
    frozen_rec = at('frozen')['fpr01_target_recall']
    df = pd.DataFrame(dict(novelty=nov, gain=gain, frozen=frozen_rec)).dropna()
    rho, p_rho = stats.spearmanr(df.novelty, df.gain)
    rho2, p_rho2 = stats.spearmanr(df.novelty, df.frozen)
    summary['novelty'] = dict(spearman_gain=float(rho), p_gain=float(p_rho), spearman_frozen=float(rho2), p_frozen=float(p_rho2), n=len(df))
    df.to_csv(OUT / 'novelty_vs_gain.csv')

    # Fraction of the budget spent on target-family records, per strategy (where labels went).
    q = pd.read_csv(RUN / 'queries.csv')
    spent = q.groupby('strategy').agg(target_share=('is_target', 'mean'), malicious_share=('label', 'mean'))
    spent.to_csv(OUT / 'query_composition.csv')

    # Model comparison: frozen / random@final / diversity@final / all_pool for every model, + GuardDog.
    mc = m[(m.strategy.isin(['frozen', 'all_pool'])) | (m.strategy.isin(['random', 'diversity']) & (m.budget == final_budget))]
    mc = mc.groupby(['model', 'strategy', 'target'])[METRICS].mean().groupby(['model', 'strategy']).mean().reset_index()
    mc.to_csv(OUT / 'model_comparison.csv', index=False)

    # Per-target table.
    pt = pd.DataFrame(dict(
        source=lr.groupby('target').target_source.first(),
        eval_targets=scen.groupby('target').eval_targets.mean(), pool_targets=scen.groupby('target').pool_targets.mean(),
        novelty=nov, frozen=frozen_rec, random=at('random', final_budget)['fpr01_target_recall'],
        diversity=at('diversity', final_budget)['fpr01_target_recall'], uncertainty=at('uncertainty', final_budget)['fpr01_target_recall'],
        all_pool=at('all_pool')['fpr01_target_recall']))
    pt.index = pt.index.str.strip()  # one source family name carries a trailing space
    pt.sort_values('novelty').to_csv(OUT / 'per_target.csv')

    summary.update(final_budget=int(final_budget), scenarios=len(scen), targets=int(scen.target.nunique()),
                   pool_size_range=[int(scen.pool.min()), int(scen.pool.max())],
                   eval_negatives_range=[int(scen.eval_negatives.min()), int(scen.eval_negatives.max())],
                   data=run.get('data'))
    (OUT / 'summary.json').write_text(json.dumps(summary, indent=2, default=str) + '\n')

    # ---- Figures -----------------------------------------------------------------------
    plt.rcParams.update({'font.size': 8, 'axes.spines.top': False, 'axes.spines.right': False})
    colors = dict(random='#4C72B0', uncertainty='#DD8452', diversity='#C44E52', hybrid='#8172B3',
                  density_uncertainty='#937860', badge='#55A868', kmeans='#DA8BC3')
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.6))
    for ax, metric, title in [(axes[0], 'fpr01_target_recall', 'Target-family recall (threshold at val. FPR ≤ 1%)'),
                              (axes[1], 'tpr_at_eval_fpr01', 'All-malicious TPR at 1% evaluation FPR')]:
        for s in STRATS:
            c = per_target[per_target.strategy == s].groupby('budget')[metric].mean()
            ax.plot(c.index, c.values, marker='o', ms=2.5, lw=1.2 if s != 'diversity' else 2, color=colors[s], label=LABEL[s])
        ax.axhline(at('frozen')[metric].mean(), color='grey', ls=':', lw=1)
        ax.axhline(at('all_pool')[metric].mean(), color='black', ls='--', lw=1)
        ax.set_xlabel('Added labels')
        ax.set_title(title, fontsize=8)
        ax.set_ylim(0, 1)
    axes[0].set_ylabel('Mean over target families')
    axes[1].legend(fontsize=6, frameon=False, loc='lower right')
    fig.tight_layout()
    fig.savefig(OUT / 'fig_v3_learning_curves.pdf')
    fig.savefig(OUT / 'fig_v3_learning_curves.png', dpi=200)

    fig, ax = plt.subplots(figsize=(3.4, 2.6))
    ax.scatter(df.novelty, df.gain, s=14, color='#C44E52')
    ax.axhline(0, color='grey', lw=0.8)
    ax.set_xlabel('Target novelty (1 − mean max cosine to training)')
    ax.set_ylabel(f'Diversity − random recall @{final_budget}')
    ax.set_title(f'Spearman ρ = {rho:.2f} (p = {p_rho:.3f}, n = {len(df)})', fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / 'fig_v3_novelty_gain.pdf')
    fig.savefig(OUT / 'fig_v3_novelty_gain.png', dpi=200)

    fig, ax = plt.subplots(figsize=(3.4, 1.9))
    order = list(ranks.index)
    ax.hlines(0, 1, k, color='black', lw=0.8)
    for i, s in enumerate(order):
        ax.plot(ranks[s], 0, 'o', color=colors[s])
        ax.annotate(LABEL[s], (ranks[s], 0), xytext=(0, 8 + 10 * (i % 3)), textcoords='offset points', ha='center', fontsize=6, rotation=0)
    ax.errorbar(ranks.iloc[0] + cd / 2, -0.15, xerr=cd / 2, color='black', capsize=3, lw=1)
    ax.text(ranks.iloc[0] + cd / 2, -0.3, f'CD = {cd:.2f}', ha='center', fontsize=6)
    ax.set_xlim(1, k)
    ax.set_ylim(-0.5, 0.6)
    ax.set_yticks([])
    ax.set_xlabel('Mean rank (1 = best), target recall at final budget')
    ax.spines['left'].set_visible(False)
    fig.tight_layout()
    fig.savefig(OUT / 'fig_v3_ranks.pdf')
    fig.savefig(OUT / 'fig_v3_ranks.png', dpi=200)
    print(json.dumps(summary, indent=1, default=str))
    print(main_table.round(3).to_string())


if __name__ == '__main__':
    main()
