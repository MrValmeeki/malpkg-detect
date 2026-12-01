"""Regenerate the paper figures from the recorded MalPkg result files. Read-only on the repository.

Run from the repository root:  python paper/scripts/make_figures.py
Inputs are hash-checked against the run manifests before plotting.
"""
import json
from pathlib import Path
import shutil
import sys

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import pandas as pd

REPO = Path(__file__).resolve().parents[2] / 'code'  # code/results and code/reports link to the top-level folders
OUT = Path(__file__).resolve().parents[1] / 'figures'
sys.path.insert(0, str(REPO / 'models'))
from pilot import sha256

RUN = REPO / 'results/extension_v1'
REPORT = REPO / 'results/extension_report_v1'
manifest = json.loads((RUN / 'run.json').read_text())
assert sha256(RUN / 'metrics.csv') == manifest['output_sha256']['metrics.csv'], 'metrics.csv changed'

plt.rcParams.update({'font.family': 'serif', 'font.serif': ['Liberation Serif', 'Times New Roman', 'DejaVu Serif'],
                     'font.size': 8, 'axes.titlesize': 8, 'axes.labelsize': 8, 'legend.fontsize': 7, 'xtick.labelsize': 7,
                     'ytick.labelsize': 7, 'axes.spines.top': False, 'axes.spines.right': False, 'pdf.fonttype': 42,
                     'savefig.bbox': 'tight', 'savefig.pad_inches': 0.02})
COL = 3.5  # IEEE single-column width in inches
STRAT = {'diversity': ('Diversity', '#D55E00', '-'), 'random': ('Random', '#0072B2', '--'),
         'hybrid': ('Hybrid', '#009E73', '-.'), 'uncertainty': ('Uncertainty', '#7F7F7F', ':')}
measured = pd.read_csv(RUN / 'metrics.csv')


def save(fig, name):
    fig.savefig(OUT / f'{name}.pdf')
    plt.close(fig)
    print('wrote', name)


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
ax.text(23, 4.5, 'Active learning: select 5 pool packages, oracle labels them,\nrefit and re-threshold; repeat to 50 labels',
        ha='center', va='center', fontsize=6.8)
xl = 1 + 4 * (w + gap) + 2.5
ax.plot([38, 38, xl], [7.9, 11.4, 11.4], color='black', lw=0.6, ls='--')
ax.add_patch(FancyArrowPatch((xl, 11.4), (xl, y0 - 0.4), arrowstyle='-|>', mutation_scale=7, lw=0.6, ls='--'))
ax.text(39, 12.0, 'refit with acquired labels', fontsize=6.3, style='italic')
save(fig, 'fig_pipeline')

# Fig. 2: malicious archives by source-addition year ------------------------------------------
fig, ax = plt.subplots(figsize=(COL, 1.6))
years, counts = ['2023', '2024', '2025', '2026'], [1397, 523, 366, 244]
bars = ax.bar(years, counts, color='0.25', width=0.6)
for b, c in zip(bars, counts):
    ax.text(b.get_x() + b.get_width() / 2, c + 25, f'{c:,}', ha='center', va='bottom', fontsize=7)
ax.set_ylabel('Archives'); ax.set_ylim(0, 1600)
save(fig, 'fig_years')

# Fig. 3: PyPI and npm learning curves --------------------------------------------------------
fig, axes = plt.subplots(1, 2, figsize=(7.16, 2.2), sharex=True)
for ax, eco, title in zip(axes, ['pypi', 'npm'], ['PyPI: mean target-campaign recall (7 campaigns x 5 seeds)', 'npm: mean malicious recall (5 seeds)']):
    rows = measured[measured.ecosystem.eq(eco)]
    curves = rows[rows.strategy.isin(STRAT) & rows.budget.le(50)].groupby(['strategy', 'budget']).target_recall.mean().unstack(0)
    for key, (label, col, ls) in STRAT.items():
        ax.plot(curves.index, curves[key], ls, color=col, lw=1.4 if key == 'diversity' else 1.0, label=label)
    frozen = rows[rows.strategy.eq('frozen')].target_recall.mean()
    allpool = rows[rows.strategy.eq('all_pool')].target_recall.mean()
    ax.axhline(frozen, color='black', lw=0.6, ls=(0, (1, 2)))
    ax.axhline(allpool, color='black', lw=0.6, ls=(0, (4, 2)))
    ax.text(50.5, frozen, 'frozen', fontsize=6, va='center'); ax.text(50.5, allpool, 'all-pool', fontsize=6, va='center')
    ax.set_title(title); ax.set_xlabel('Added labels'); ax.set_xticks(range(0, 51, 10)); ax.set_xlim(0, 50)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0)); ax.grid(axis='y', color='0.9', lw=0.5)
axes[0].set_ylim(0.6, 1.02); axes[1].set_ylim(0.55, 0.75); axes[0].set_ylabel('Recall')
axes[0].legend(loc='upper left', frameon=False, ncol=2)
fig.tight_layout(w_pad=2.5)
save(fig, 'fig_learning_curves')

# Fig. 4: per-campaign target recall at 50 labels ---------------------------------------------
per = pd.read_csv(REPORT / 'per_experiment_final.csv')
per = per[per.experiment.str.startswith('pypi')]
names = sorted(per.experiment.unique())
short = [n.split(':', 1)[1] for n in names]
fig, ax = plt.subplots(figsize=(COL, 2.4))
for k, (key, (label, col, _)) in enumerate(STRAT.items()):
    vals = [per[(per.experiment == n) & (per.strategy == key)].target_recall.iloc[0] for n in names]
    ax.scatter(vals, [i + (k - 1.5) * 0.16 for i in range(len(names))], s=14, color=col, label=label, zorder=3,
               marker='o' if key == 'diversity' else 's')
ax.set_yticks(range(len(names))); ax.set_yticklabels(short, fontsize=6.3); ax.invert_yaxis()
ax.set_xlim(-0.03, 1.05); ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0))
ax.set_xlabel('Target-campaign recall at 50 added labels (mean of 5 seeds)'); ax.grid(axis='x', color='0.9', lw=0.5)
ax.legend(loc='upper center', bbox_to_anchor=(0.35, -0.2), frameon=False, fontsize=6.5, ncol=4)
save(fig, 'fig_per_campaign')

# Fig. 5: npm recall and false-alarm rate -----------------------------------------------------
final = pd.read_csv(REPORT / 'final_comparison.csv')
npm = final[final.ecosystem.eq('npm')].set_index('strategy')
order = ['frozen', 'multinomial_nb', 'random', 'uncertainty', 'diversity', 'hybrid', 'all_pool']
labels = ['Frozen', 'NB', 'Random', 'Uncert.', 'Divers.', 'Hybrid', 'All-pool']
fig, ax = plt.subplots(figsize=(COL, 1.9))
xs = range(len(order))
ax.bar([x - 0.19 for x in xs], [npm.loc[o, 'recall'] for o in order], 0.38, color='0.3', label='Recall')
ax.bar([x + 0.19 for x in xs], [npm.loc[o, 'fpr'] for o in order], 0.38, color='#D55E00', label='Empirical FPR')
ax.axhline(0.10, color='#D55E00', lw=0.6, ls='--', label='10% design ceiling')
ax.set_xticks(list(xs)); ax.set_xticklabels(labels, fontsize=6.5); ax.set_ylim(0, 0.8)
ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0, decimals=0)); ax.legend(frameon=False, ncol=3, loc='upper left', fontsize=6.3)
save(fig, 'fig_npm')

# Fig. 6: application screenshot (real capture of the desktop UI on a synthetic demo archive) ---
shutil.copy(REPO / 'reports/ui/guidance_desktop_v1/screenshots/result.png', OUT / 'fig_app.png')
print('copied fig_app.png')

# Fig. 7: safe-scan terminal output (verbatim excerpt of the recorded live run) ---------------
# Source log: results/logs/guidance_live_v1.txt, produced by
#   ./safe-scan --scan-only --no-deps pip install six tzdata ; ./safe-scan --scan-only --no-deps npm install ms
log = (REPO / 'results/logs/guidance_live_v1.txt').read_text().splitlines()
runs = [i for i, l in enumerate(log) if l.startswith('safe-scan: resolving')]
assert len(runs) == 2, 'unexpected log layout'
commands = ['$ ./safe-scan --scan-only --no-deps pip install six tzdata',
            '$ ./safe-scan --scan-only --no-deps npm install ms']
keep_prefix = ('[', 'Result:', 'Maliciousness model score:', 'Review threshold:', 'What this means:', 'Overall:', 'Look first:')
shown = []  # (text, style)
for k, start in enumerate(runs):
    end = runs[k + 1] if k + 1 < len(runs) else len(log)
    shown.append((commands[k], 'cmd'))
    shown.append((log[start], 'dim'))
    for i in range(start + 1, end):
        line = log[i]
        if line.startswith(keep_prefix):
            if line.startswith('['):
                shown.append((line, 'pkg'))
            elif line.startswith(('What this means:', 'Overall:', 'Look first:')):
                tone = 'flag' if ('FLAG' in line or 'Review before' in line) else 'warn' if ('Close to' in line or 'Look first' in line) else 'ok'
                shown.append((line, tone))
            else:
                shown.append((line, 'txt'))
    if k == 0:
        shown.append(('', 'txt'))


def wrap(text, width=66):
    out, cur = [], text
    while len(cur) > width:
        cut = cur.rfind(' ', 0, width)
        cut = cut if cut > 20 else width
        out.append(cur[:cut]); cur = '    ' + cur[cut:].lstrip()
    return out + [cur]


lines = [(seg, style) for text, style in shown for seg in wrap(text)]
colors = {'cmd': '#FFFFFF', 'dim': '#9AA5B1', 'pkg': '#7FB8FF', 'txt': '#D6DCE2', 'ok': '#8FD19E', 'warn': '#F2C56B', 'flag': '#FF9E7A'}
lh = 0.112
fig = plt.figure(figsize=(COL, 0.18 + lh * len(lines)))
ax = fig.add_axes([0, 0, 1, 1]); ax.axis('off'); ax.set_xlim(0, 1); ax.set_ylim(0, 1)
ax.add_patch(FancyBboxPatch((0.005, 0.005), 0.99, 0.99, boxstyle='round,pad=0,rounding_size=0.015', fc='#161B22', ec='#161B22',
                            transform=ax.transAxes))
H = 0.18 + lh * len(lines)
for j, (seg, style) in enumerate(lines):
    ax.text(0.03, 1 - (0.09 + lh * (j + 0.75)) / H, seg, family='monospace', fontsize=5.4, color=colors[style],
            fontweight='bold' if style in ('cmd', 'flag') else 'normal', transform=ax.transAxes)
fig.savefig(OUT / 'fig_safescan.pdf', bbox_inches=None, pad_inches=0)
plt.close(fig)
print('wrote fig_safescan')
