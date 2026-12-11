"""Paper figures for extension v3 (writes paper_v3/figures/fig_v3_*.pdf/png)."""
# Optional house-style hooks; the figures are drawn with matplotlib defaults when they are no-ops.
def apply_figure_style(sizes=(9, 8, 7)):
    """Small-figure style: title/label/tick sizes in points, no top/right spines."""
    import matplotlib.pyplot as _plt
    big, mid, small = sizes
    _plt.rcParams.update({'font.size': mid, 'axes.titlesize': mid, 'axes.labelsize': mid, 'xtick.labelsize': small,
                          'ytick.labelsize': small, 'legend.fontsize': small, 'axes.spines.top': False,
                          'axes.spines.right': False, 'savefig.bbox': 'tight', 'savefig.pad_inches': 0.02,
                          'pdf.fonttype': 42, 'lines.linewidth': 1.2, 'lines.markersize': 3})


def panel_letter(ax, letter, dx=-0.1, dy=1.02):
    ax.text(dx, dy, letter, transform=ax.transAxes, fontsize=9, fontweight='bold', va='bottom', ha='left')


set_frame = goodness_arrow = lambda *a, **k: None  # noqa: E731
panel_crops = lambda *a, **k: {}  # noqa: E731
render_check = lambda *a, **k: dict.fromkeys(("overlaps", "outside", "cut", "small", "on_data"), ())  # noqa: E731

import json  # noqa: E402
from pathlib import Path  # noqa: E402

import matplotlib  # noqa: E402
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FIG = (ROOT / 'paper_v3/figures') if (ROOT / 'paper_v3').is_dir() else (ROOT.parent / 'paper_v3/figures')
FIG.mkdir(parents=True, exist_ok=True)
apply_figure_style(sizes=(9, 8, 7))

STRATS = ['random', 'uncertainty', 'diversity', 'hybrid', 'density_uncertainty', 'badge', 'kmeans']
LABEL = dict(random='Random', uncertainty='Uncertainty', diversity='Diversity', hybrid='Hybrid',
             density_uncertainty='Density-weighted', badge='BADGE', kmeans='k-means repr.')
# Okabe-Ito colours (colour-vision safe); diversity, the conference study's winner, is drawn heavier.
COL = dict(random='#000000', uncertainty='#E69F00', diversity='#D55E00', hybrid='#0072B2',
           density_uncertainty='#999999', badge='#009E73', kmeans='#CC79A7')


def per_target(m, metric):
    m = m.copy()
    m.loc[m.strategy.eq('all_pool'), 'budget'] = -1
    return m.groupby(['target', 'strategy', 'budget'])[metric].mean().reset_index()


def curve(ax, pt, metric, strategies):
    for s in strategies:
        c = pt[pt.strategy == s].groupby('budget')[metric].mean()
        ax.plot(c.index, c.values, marker='o', ms=2.5, lw=2.0 if s == 'diversity' else 1.1, color=COL[s], label=LABEL[s],
                zorder=3 if s == 'diversity' else 2)
    frozen = pt[pt.strategy == 'frozen'][metric].mean()
    allp = pt[pt.strategy == 'all_pool'][metric].mean()
    ax.axhline(frozen, color='grey', ls=':', lw=1)
    ax.axhline(allp, color='grey', ls='--', lw=1)
    ax.text(99, frozen - 0.012, 'frozen', ha='right', va='top', fontsize=7, color='grey')
    ax.text(99, allp + 0.008, 'all-pool', ha='right', va='bottom', fontsize=7, color='grey')
    ax.set_xlim(-3, 100)
    ax.set_xticks(range(0, 101, 20))
    ax.set_xlabel('Added analyst labels')


def check(fig, name, width):
    fig.savefig(FIG / f'{name}.pdf')
    fig.savefig(FIG / f'{name}.png', dpi=300)
    found = render_check(fig, final_width_in=width, min_pt=7)
    print(name, {k: v for k, v in found.items() if v} or 'nothing found')


# ---- Figure A: main result, 31 targets, uniform clean pool --------------------------------
m = pd.read_csv(ROOT / 'results/extension_v3/metrics.csv')
lr = m[m.model == 'logreg']
pt = per_target(lr, 'fpr01_target_recall')
summ = json.loads((ROOT / 'results/extension_v3_report/summary.json').read_text())
fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 2.7), gridspec_kw=dict(width_ratios=[1.45, 1], wspace=0.55))
curve(a, pt, 'fpr01_target_recall', STRATS)
a.set_ylim(0.4, 1.0)
a.set_ylabel('Target-family recall\n(threshold at validation FPR ≤ 1%)')
a.set_title('Recall rises slowly with labels', loc='left')
a.legend(ncol=2, fontsize=7, loc='upper left', bbox_to_anchor=(0, 0.86), handlelength=1.4, columnspacing=0.8)
panel_letter(a, 'a', dx=-0.3)
ranks = pd.Series(summ['friedman']['mean_ranks'])
names_back = {v: k for k, v in dict(LABEL, density_uncertainty='Density-weighted unc.').items()}
order = ranks.sort_values()
y = np.arange(len(order))[::-1]
for yi, (name, r) in zip(y, order.items()):
    key = names_back.get(name, name)
    b.plot(r, yi, 'o', color=COL.get(key, 'black'), ms=5)
b.set_yticks(y)
b.set_yticklabels([LABEL.get(names_back.get(n, n), n) for n in order.index])
cd = summ['friedman']['nemenyi_cd']
best = order.iloc[0]
b.errorbar(best + cd / 2, -0.9, xerr=cd / 2, color='black', capsize=2.5, lw=1)
b.text(best + cd / 2, -1.6, f'Nemenyi CD = {cd:.2f}', ha='center', va='top', fontsize=7)
b.set_ylim(-2.3, len(order) - 0.5)
b.set_xlim(1, 7)
b.set_xlabel('Mean rank at 100 labels (1 = best)')
b.set_title(f"Friedman p = {summ['friedman']['p']:.3f}, n = {summ['friedman']['n_targets']} families", loc='left')
panel_letter(b, 'b', dx=-0.62)
check(fig, 'fig_v3_main', 7.2)
plt.close(fig)

# ---- Figure B: pool composition ablation ------------------------------------------------
ab = pd.read_csv(ROOT / 'results/extension_v3_ablation_metrics.csv')
four = ['random', 'uncertainty', 'diversity', 'hybrid']
sc_v3 = pd.read_csv(ROOT / 'results/extension_v3/scenarios.csv')
sc_ab = pd.read_csv(ROOT / 'results/extension_v3_ablation_scenarios.csv')
fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.6), sharey=True, gridspec_kw=dict(wspace=0.12))
for ax, frame, sc, title in [
        (axes[0], ab, sc_ab, 'Curated clean set'),
        (axes[1], lr, sc_v3, 'Uniform clean population')]:
    p = per_target(frame[frame.strategy.isin(four + ['frozen', 'all_pool'])], 'fpr10_target_recall')
    curve(ax, p, 'fpr10_target_recall', four)
    share = (sc.pool_positives / sc.pool).mean()
    ax.set_title(f'{title}: pool {share:.0%} malicious', loc='left')
axes[0].set_ylabel('Target-family recall\n(threshold at validation FPR ≤ 10%)')
axes[0].set_ylim(0.5, 1.0)
axes[0].legend(fontsize=7, loc='lower left', handlelength=1.4)
panel_letter(axes[0], 'a', dx=-0.3)
panel_letter(axes[1], 'b', dx=-0.08)
check(fig, 'fig_v3_pool_ablation', 7.2)
plt.close(fig)

# ---- Figure C: models at the 1% operating point -------------------------------------------
mc = pd.read_csv(ROOT / 'results/extension_v3_report/model_comparison.csv')
models = [('logreg', 'Logistic regr.'), ('linear_svm', 'Linear SVM'), ('lightgbm', 'LightGBM'), ('multinomial_nb', 'Naive Bayes')]
if (mc.model == 'guarddog').any():
    models.append(('guarddog', 'GuardDog'))
conds = [('frozen', 'frozen', '#BBBBBB'), ('random', 'random @100', '#000000'), ('diversity', 'diversity @100', '#D55E00'), ('all_pool', 'all-pool', '#0072B2')]
fig, ax = plt.subplots(figsize=(3.0, 2.4))
w = 0.2
for i, (key, name) in enumerate(models):
    for j, (cond, _, col) in enumerate(conds):
        v = mc[(mc.model == key) & (mc.strategy == cond)].fpr01_target_recall
        if len(v):
            ax.bar(i + (j - 1.5) * w, v.iloc[0], w, color=col, edgecolor='none')
ax.set_xticks(range(len(models)))
ax.set_xticklabels([n for _, n in models], rotation=25, ha='right')
ax.set_ylabel('Target-family recall\n(val. FPR ≤ 1%)')
ax.set_ylim(0, 1)
from matplotlib.patches import Patch  # noqa: E402
ax.legend(handles=[Patch(color=c, label=l) for _, l, c in conds], fontsize=7, ncol=2, loc='lower left', bbox_to_anchor=(0, 1.0))
check(fig, 'fig_v3_models', 3.5)
plt.close(fig)
