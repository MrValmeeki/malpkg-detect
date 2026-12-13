"""Graphical abstract for the IEEE Access submission.

IEEE Author Center still-image spec: 660 x 295 px, labels only (no sentences), sans-serif >= 16 px,
file name "gagraphic", plus a caption. Writes figures/gagraphic.png (660 x 295) and
figures/gagraphic_highres.png (same layout at 3x), and prints the numbers it plots.

All numbers are read from the result files (logistic regression, family means over the 31 targets,
budget 100, threshold at validation FPR <= 10%, as in the pool-ablation figure).
Run from the repository root:  python paper_v3/scripts/make_graphical_abstract.py
"""
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
RES = ROOT / 'results'
FIG = Path(__file__).resolve().parents[1] / 'figures'
METRIC = 'fpr10_target_recall'


def at100(frame, strategy):
    f = frame[(frame.strategy == strategy) & (frame.budget == 100)]
    return f.groupby('target')[METRIC].mean().mean()


m = pd.read_csv(RES / 'extension_v3/metrics.csv')
uniform = m[m.model == 'logreg']
curated = pd.read_csv(RES / 'extension_v3_ablation_metrics.csv')
sc_u = pd.read_csv(RES / 'extension_v3/scenarios.csv')
sc_c = pd.read_csv(RES / 'extension_v3_ablation_scenarios.csv')
share_c = (sc_c.pool_positives / sc_c.pool).mean()
share_u = (sc_u.pool_positives / sc_u.pool).mean()
vals = {
    'curated': (at100(curated, 'diversity'), at100(curated, 'random')),
    'uniform': (at100(uniform, 'diversity'), at100(uniform, 'random')),
}
print({k: tuple(round(x, 3) for x in v) for k, v in vals.items()},
      'pool malicious share', round(share_c, 3), round(share_u, 3))

DIV, RND, INK, BOX = '#D55E00', '#555555', '#1a1a1a', '#EEF3F8'
plt.rcParams.update({'font.family': 'DejaVu Sans', 'pdf.fonttype': 42})


def draw(scale, out):
    px = 1 / 100  # figure units: 1 unit = 1 px at scale 1
    fig = plt.figure(figsize=(6.6, 2.95), dpi=100 * scale)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 660)
    ax.set_ylim(0, 295)
    ax.axis('off')
    fs = 16 * 0.72  # 16 px at 100 dpi = 11.5 pt
    big = 22 * 0.72

    # Left: the pilot claim
    ax.add_patch(FancyBboxPatch((10, 70), 170, 175, boxstyle='round,pad=0,rounding_size=10', fc=BOX, ec='none'))
    ax.text(95, 222, 'Pilot', ha='center', va='center', fontsize=fs, weight='bold', color=INK)
    ax.text(95, 192, '54 clean pkgs', ha='center', va='center', fontsize=fs, color=INK)
    ax.text(95, 150, 'Diversity AL', ha='center', va='center', fontsize=fs, color=DIV, weight='bold')
    ax.text(95, 112, '0.70 → 0.99', ha='center', va='center', fontsize=big, color=INK, weight='bold')
    ax.text(95, 84, 'recall', ha='center', va='center', fontsize=fs, color=INK)

    # Arrow: re-evaluation
    ax.add_patch(FancyArrowPatch((186, 157), (236, 157), arrowstyle='-|>', mutation_scale=22, lw=2, color=INK))

    # Right: two pools, diversity vs random at 100 labels
    panels = [('curated', f'Curated pool\n{share_c:.0%} malicious', 250),
              ('uniform', f'Realistic pool\n{share_u:.0%} malicious', 460)]
    base, top = 70, 215  # bars start at recall 0 (no truncated axis)
    to_y = lambda r: base + r * (top - base)  # noqa: E731
    for key, title, x0 in panels:
        d, r = vals[key]
        ax.text(x0 + 95, 262, title, ha='center', va='center', fontsize=fs, color=INK, linespacing=1.1)
        for i, (v, c, lab) in enumerate([(d, DIV, 'Diversity'), (r, RND, 'Random')]):
            x = x0 + 25 + i * 85
            ax.add_patch(plt.Rectangle((x, base), 60, to_y(v) - base, fc=c, ec='none'))
            ax.text(x + 30, to_y(v) + 4, f'{v:.2f}', ha='center', va='bottom', fontsize=fs, color=INK, weight='bold')
            ax.text(x + 30, base - 8, lab, ha='center', va='top', fontsize=fs, color=c, weight='bold')
        ax.plot([x0 + 10, x0 + 180], [base, base], color=INK, lw=1)
    ax.text(450, 18, 'New-family recall after 100 labels', ha='center', va='center', fontsize=fs, color=INK, style='italic')
    ax.plot([446, 446], [40, 250], color='#bbbbbb', lw=1, ls=':')
    fig.savefig(out, dpi=100 * scale)
    plt.close(fig)


draw(1, FIG / 'gagraphic.png')
draw(3, FIG / 'gagraphic_highres.png')
print('wrote', FIG / 'gagraphic.png', FIG / 'gagraphic_highres.png')
