"""Pipeline figure (Fig. 2) for the v3 manuscript. Adapted from the pilot figure script
(paper/scripts/make_figures.py in the submission repository); only the active-learning text changes
to the v3 protocol (batches of 10 up to 100 labels, both thresholds re-selected).

Run from the repository root:  python paper_v3/scripts/make_pipeline_figure.py
"""
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

OUT = Path(__file__).resolve().parents[1] / 'figures'
plt.rcParams.update({'font.family': 'serif', 'font.serif': ['Liberation Serif', 'Times New Roman', 'DejaVu Serif'],
                     'font.size': 8, 'axes.titlesize': 8, 'axes.labelsize': 8, 'legend.fontsize': 7, 'xtick.labelsize': 7,
                     'ytick.labelsize': 7, 'axes.spines.top': False, 'axes.spines.right': False, 'pdf.fonttype': 42,
                     'savefig.bbox': 'tight', 'savefig.pad_inches': 0.02})

# Fig. 1: static pipeline and active-learning loop --------------------------------------------
fig, ax = plt.subplots(figsize=(7.16, 1.75))
ax.set_xlim(0, 100); ax.set_ylim(0, 26); ax.axis('off')
steps = ['Package\narchive', 'Bounded\nstatic reader', 'Five-token\nshingles', '65,536 hashed\nfeatures + IDF',
         'Logistic\nregression', 'Validation\nthreshold']
w, gap, y0, h = 13.2, 3.3, 14.5, 9
for i, label in enumerate(steps):
    x = 1 + i * (w + gap)
    ax.add_patch(FancyBboxPatch((x, y0), w, h, boxstyle='round,pad=0.3,rounding_size=1.2', fc='#F2F2F2' if i else '#FFFFFF', ec='black', lw=0.8))
    ax.text(x + w / 2, y0 + h / 2, label, ha='center', va='center', fontsize=7.5)
    if i < len(steps) - 1:
        ax.add_patch(FancyArrowPatch((x + w + 0.4, y0 + h / 2), (x + w + gap - 0.4, y0 + h / 2), arrowstyle='-|>', mutation_scale=8, lw=0.8))
ax.text(1 + 1.5 * (w + gap) - gap / 2, y0 + h + 1.6, 'resource-limited subprocess; never installs, extracts or executes', ha='center', fontsize=6.5, style='italic')
outs = [('Flag for review', '#D55E00'), ('No flag', '#0072B2'), ('Abstain', '#7F7F7F')]
xd = 1 + 5 * (w + gap) + w / 2
for j, (label, col) in enumerate(outs):
    x = 52 + j * 16
    ax.add_patch(FancyBboxPatch((x, 1.5), 14, 6, boxstyle='round,pad=0.3,rounding_size=1.2', fc='white', ec=col, lw=1.1))
    ax.text(x + 7, 4.5, label, ha='center', va='center', fontsize=7.5, color=col)
    ax.add_patch(FancyArrowPatch((xd, y0 - 0.4), (x + 7, 8.0), arrowstyle='-|>', mutation_scale=7, lw=0.6, color='0.35',
                                 connectionstyle='arc3,rad=0.0'))
ax.add_patch(FancyBboxPatch((1, 1.5), 44, 6, boxstyle='round,pad=0.3,rounding_size=1.2', fc='white', ec='black', lw=0.8, ls='--'))
ax.text(23, 4.5, 'Active learning: select 10 pool packages, oracle labels them,\nrefit, re-select both thresholds; repeat to 100 labels',
        ha='center', va='center', fontsize=6.8)
xl = 1 + 4 * (w + gap) + 2.5
ax.plot([38, 38, xl], [7.9, 11.4, 11.4], color='black', lw=0.6, ls='--')
ax.add_patch(FancyArrowPatch((xl, 11.4), (xl, y0 - 0.4), arrowstyle='-|>', mutation_scale=7, lw=0.6, ls='--'))
ax.text(39, 12.0, 'refit with acquired labels', fontsize=6.3, style='italic')
fig.savefig(OUT / 'fig_pipeline.pdf')
print('wrote fig_pipeline.pdf')
