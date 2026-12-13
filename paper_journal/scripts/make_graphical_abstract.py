"""Graphical abstract for the IEEE Access submission.

IEEE Author Center still-image spec: 660 x 295 px, labels only (no sentences), sans-serif >= 16 px,
file name "gagraphic", plus a caption. Writes figures/gagraphic.png (660 x 295) and
figures/gagraphic_highres.png (same layout at 3x), and prints every number it draws.

Three steps, all numbers read from the result files (logistic regression, family means over the 31 targets):
  1. Pilot claim (v1, reported in the paper): diversity sampling 0.70 -> 0.99.
  2. Realistic re-test at the 1% validation-FPR threshold: frozen, range over the seven strategies at
     100 labels, all-pool.
  3. Pool-composition ablation at the 10% validation-FPR threshold (as in the ablation figure):
     diversity vs random at 100 labels, curated vs uniform pool.
Run from the repository root:  python paper_v3/scripts/make_graphical_abstract.py
"""
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / 'results'
FIG = Path(__file__).resolve().parents[1] / 'figures'
STRATS = ['random', 'uncertainty', 'diversity', 'hybrid', 'density_uncertainty', 'badge', 'kmeans']


def fam_mean(frame, metric, strategy, budget=None):
    f = frame[frame.strategy == strategy]
    if budget is not None:
        f = f[f.budget == budget]
    return f.groupby('target')[metric].mean().mean()


m = pd.read_csv(RES / 'extension_v3/metrics.csv')
uniform = m[m.model == 'logreg']
curated = pd.read_csv(RES / 'extension_v3_ablation_metrics.csv')
sc_u = pd.read_csv(RES / 'extension_v3/scenarios.csv')
sc_c = pd.read_csv(RES / 'extension_v3_ablation_scenarios.csv')
n_fam = uniform.target.nunique()

M1 = 'fpr01_target_recall'
frozen = fam_mean(uniform, M1, 'frozen')
at100 = {s: fam_mean(uniform, M1, s, 100) for s in STRATS}
allpool = fam_mean(uniform, M1, 'all_pool')
lo, hi = min(at100.values()), max(at100.values())

M10 = 'fpr10_target_recall'
share_c = (sc_c.pool_positives / sc_c.pool).mean()
share_u = (sc_u.pool_positives / sc_u.pool).mean()
abl = {'curated': (fam_mean(curated, M10, 'diversity', 100), fam_mean(curated, M10, 'random', 100)),
       'uniform': (fam_mean(uniform, M10, 'diversity', 100), fam_mean(uniform, M10, 'random', 100))}

print('families', n_fam, '| 1% FPR: frozen', round(frozen, 3), 'range@100', round(lo, 3), round(hi, 3),
      'all_pool', round(allpool, 3))
print('10% FPR ablation (diversity, random):', {k: tuple(round(x, 3) for x in v) for k, v in abl.items()},
      '| pool malicious share', round(share_c, 3), round(share_u, 3))

DIV, RND, INK, GREY, BOX, BLUE = '#D55E00', '#555555', '#1a1a1a', '#9a9a9a', '#EEF3F8', '#0072B2'
plt.rcParams.update({'font.family': 'DejaVu Sans'})
FS = 16 * 0.72  # 16 px at 100 dpi, in points
BIG = 20 * 0.72


def draw(scale, out):
    fig = plt.figure(figsize=(6.6, 2.95), dpi=100 * scale)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 660)
    ax.set_ylim(0, 295)
    ax.axis('off')
    t = dict(ha='center', va='center', color=INK, fontsize=FS)

    # 1. Pilot
    ax.add_patch(FancyBboxPatch((6, 40), 140, 215, boxstyle='round,pad=0,rounding_size=10', fc=BOX, ec='none'))
    ax.text(76, 272, '1  Pilot', **{**t, 'weight': 'bold'})
    ax.text(76, 225, '54 clean', **t)
    ax.text(76, 185, 'Diversity', **{**t, 'color': DIV, 'weight': 'bold'})
    ax.text(76, 150, '0.70→0.99', **{**t, 'fontsize': BIG, 'weight': 'bold'})
    ax.text(76, 117, 'recall', **t)
    ax.text(76, 72, '10% FPR', **{**t, 'color': GREY})

    ax.add_patch(FancyArrowPatch((150, 150), (172, 150), arrowstyle='-|>', mutation_scale=16, lw=1.8, color=INK))

    # 2. Realistic re-test, 1% FPR
    x0, base, top = 176, 48, 205
    yv = lambda r: base + r * (top - base)  # noqa: E731  (bars start at recall 0)
    ax.text(x0 + 112, 272, '2  Realistic re-test', **{**t, 'weight': 'bold'})
    ax.text(x0 + 112, 245, f'4,988 clean · {n_fam} families', **t)
    ax.text(x0 + 112, 222, '1% FPR', **{**t, 'color': GREY})
    bars = [('0', frozen, None, GREY), ('100', hi, lo, BLUE), ('all', allpool, None, INK)]
    for i, (lab, v, vlo, c) in enumerate(bars):
        x = x0 + 22 + i * 70
        if vlo is None:
            ax.add_patch(Rectangle((x, base), 48, yv(v) - base, fc=c, ec='none'))
            ax.text(x + 24, yv(v) + 3, f'{v:.2f}', **{**t, 'va': 'bottom', 'weight': 'bold'})
        else:  # range over the seven strategies: solid to the lowest, light band up to the highest
            ax.add_patch(Rectangle((x, base), 48, yv(vlo) - base, fc=c, ec='none'))
            ax.add_patch(Rectangle((x, yv(vlo)), 48, yv(v) - yv(vlo), fc=c, alpha=0.35, ec='none'))
            ax.text(x + 24, yv(v) + 3, f'{vlo:.2f}–{v:.2f}', **{**t, 'va': 'bottom', 'weight': 'bold'})
        ax.text(x + 24, base - 6, lab, **{**t, 'va': 'top'})
    ax.plot([x0 + 12, x0 + 212], [base, base], color=INK, lw=1)
    ax.text(x0 + 112, 12, 'analyst labels', **{**t, 'color': GREY})

    ax.add_patch(FancyArrowPatch((402, 150), (424, 150), arrowstyle='-|>', mutation_scale=16, lw=1.8, color=INK))

    # 3. Why: pool composition, 10% FPR
    x0 = 428
    ax.text(x0 + 115, 272, '3  Pool decides', **{**t, 'weight': 'bold'})
    ax.text(x0 + 60, 245, 'Diversity', **{**t, 'color': DIV, 'weight': 'bold'})
    ax.text(x0 + 172, 245, 'Random', **{**t, 'color': RND, 'weight': 'bold'})
    ax.text(x0 + 115, 222, '10% FPR', **{**t, 'color': GREY})
    for j, (key, share) in enumerate([('curated', share_c), ('uniform', share_u)]):
        px = x0 + 10 + j * 115
        for i, (v, c) in enumerate(zip(abl[key], (DIV, RND))):
            x = px + i * 50
            ax.add_patch(Rectangle((x, base), 44, yv(v) - base, fc=c, ec='none'))
            ax.text(x + 22, yv(v) + 3, f'{v:.2f}', **{**t, 'va': 'bottom', 'weight': 'bold'})
        ax.text(px + 47, base - 6, f'{share:.0%} mal.', **{**t, 'va': 'top'})
    ax.plot([x0 + 4, x0 + 228], [base, base], color=INK, lw=1)
    ax.text(x0 + 115, 12, 'pool composition', **{**t, 'color': GREY})
    fig.savefig(out, dpi=100 * scale)
    plt.close(fig)


draw(1, FIG / 'gagraphic.png')
draw(3, FIG / 'gagraphic_highres.png')
print('wrote', FIG / 'gagraphic.png', FIG / 'gagraphic_highres.png')
