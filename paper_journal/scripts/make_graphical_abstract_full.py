"""Detailed graphical abstract (poster style, five panels plus a process strip), following the layout of the
co-author's reference graphical abstract. Writes figures/graphical_abstract_full.png (2000 x 1200 px) and .pdf.

Every number is read from the result files or is a fixed fact of the study design stated in the paper:
  1% FPR recall: logistic regression, family means over the 31 targets (results/extension_v3/metrics.csv)
  mean ranks and Friedman p: results/extension_v3_report/summary.json
  pool ablation (10% FPR): results/extension_v3_ablation_metrics.csv and the scenario files
  UniXcoder frozen recall: results/extension_v3_codemodel/microsoft__unixcoder-base/metrics.csv
Run from the repository root:  python paper_v3/scripts/make_graphical_abstract_full.py
"""
import json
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


def fam(frame, metric, strategy, budget=None):
    f = frame[frame.strategy == strategy]
    if budget is not None:
        f = f[f.budget == budget]
    return f.groupby('target')[metric].mean().mean()


m = pd.read_csv(RES / 'extension_v3/metrics.csv')
lr = m[m.model == 'logreg']
frozen = fam(lr, 'fpr01_target_recall', 'frozen')
at100 = {s: fam(lr, 'fpr01_target_recall', s, 100) for s in STRATS}
allpool = fam(lr, 'fpr01_target_recall', 'all_pool')
lo, hi = min(at100.values()), max(at100.values())
summ = json.load(open(RES / 'extension_v3_report/summary.json'))['friedman']
ranks = summ['mean_ranks']
cur = pd.read_csv(RES / 'extension_v3_ablation_metrics.csv')
sc_u = pd.read_csv(RES / 'extension_v3/scenarios.csv')
sc_c = pd.read_csv(RES / 'extension_v3_ablation_scenarios.csv')
share_c, share_u = (sc_c.pool_positives / sc_c.pool).mean(), (sc_u.pool_positives / sc_u.pool).mean()
abl = [('curated', share_c, fam(cur, 'fpr10_target_recall', 'diversity', 100), fam(cur, 'fpr10_target_recall', 'random', 100)),
       ('uniform', share_u, fam(lr, 'fpr10_target_recall', 'diversity', 100), fam(lr, 'fpr10_target_recall', 'random', 100))]
ux = pd.read_csv(RES / 'extension_v3_codemodel/microsoft__unixcoder-base/metrics.csv')
ux_frozen = fam(ux[ux.budget == 0], 'fpr01_target_recall', 'frozen')
div_rank = sorted(ranks.values()).index(ranks['Diversity']) + 1
print(f'frozen {frozen:.3f} | 100 labels {lo:.3f}-{hi:.3f} | all-pool {allpool:.3f} | Friedman p {summ["p"]:.3f} '
      f'| diversity rank {div_rank}/7 | ablation {[(k, round(s, 3), round(d, 3), round(r, 3)) for k, s, d, r in abl]} '
      f'| UniXcoder frozen {ux_frozen:.3f}')

NAVY, GREEN, PURPLE, ORANGE, RED = '#1F3A68', '#2E7D4F', '#6A3D9A', '#D98A1C', '#C0392B'
DIV, RND, INK, GREY, BLUE = '#D55E00', '#555555', '#1a1a1a', '#8a8a8a', '#0072B2'
plt.rcParams.update({'font.family': 'DejaVu Sans'})
W, H = 2000, 1200


def box(ax, x, y, w, h, fc='white', ec='#cfcfcf', lw=1.5, r=14):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f'round,pad=0,rounding_size={r}', fc=fc, ec=ec, lw=lw))


def header(ax, x, y, w, n, title, color):
    box(ax, x, y, w, 70, fc=color, ec=color, r=8)
    ax.add_patch(plt.Circle((x + 34, y + 35), 19, color='white', alpha=0.25))
    ax.text(x + 34, y + 35, str(n), ha='center', va='center', color='white', fontsize=17, weight='bold')
    ax.text(x + 62, y + 35, title, ha='left', va='center', color='white', fontsize=15, weight='bold', linespacing=1.05)


def step(ax, x, y, w, h, text, fc, fs=12.5, weight='bold'):
    box(ax, x, y, w, h, fc=fc, ec='none', r=8)
    ax.text(x + w / 2, y + h / 2, text, ha='center', va='center', fontsize=fs, weight=weight, color=INK, linespacing=1.15)


def down(ax, x, y0, y1):
    ax.add_patch(FancyArrowPatch((x, y0), (x, y1), arrowstyle='-|>', mutation_scale=16, lw=1.5, color='#666666'))


def bullets(ax, x, y, items, fs=13, gap=30, width_chars=30, color=INK):
    import textwrap
    for it in items:
        lines = textwrap.wrap(it, width_chars)
        ax.text(x, y, '•', fontsize=fs, va='top', color=color)
        ax.text(x + 18, y, '\n'.join(lines), fontsize=fs, va='top', color=color, linespacing=1.3)
        y -= gap + 22 * len(lines)
    return y


fig = plt.figure(figsize=(W / 100, H / 100), dpi=100)
ax = fig.add_axes([0, 0, 1, 1])
ax.set_xlim(0, W)
ax.set_ylim(0, H)
ax.axis('off')

# Title banner
box(ax, 20, 1040, 1960, 140, fc=NAVY, ec=NAVY, r=12)
ax.text(1000, 1110, 'Does Active Learning Help Malicious-Package Detectors Adapt to\nNew Attack Families? A Re-evaluation on PyPI',
        ha='center', va='center', color='white', fontsize=27, weight='bold', linespacing=1.25)

top, bot = 1020, 250
cols = [(20, 370), (402, 370), (784, 380), (1176, 430), (1618, 362)]
for (x, w) in cols:
    box(ax, x, bot, w, top - bot)

# 1 Problem
x, w = cols[0]
header(ax, x + 14, top - 86, w - 28, 1, 'PROBLEM', NAVY)
y = bullets(ax, x + 22, top - 110, ['Malicious PyPI and npm packages run attacker code at install time',
                                    'New attack families appear faster than analysts can label them',
                                    'Can a detector adapt to an unseen family with a few labels?'], width_chars=31)
box(ax, x + 18, bot + 22, w - 36, 250, fc='#EEF3F8', ec='none', r=10)
ax.text(x + w / 2, bot + 238, 'Earlier pilot (v1)', ha='center', va='center', fontsize=14, weight='bold', color=NAVY)
ax.text(x + w / 2, bot + 198, '54 clean packages per test set', ha='center', va='center', fontsize=12.5, color=INK)
ax.text(x + w / 2, bot + 155, 'Diversity sampling', ha='center', va='center', fontsize=14, weight='bold', color=DIV)
ax.text(x + w / 2, bot + 105, '0.70 → 0.99', ha='center', va='center', fontsize=30, weight='bold', color=INK)
ax.text(x + w / 2, bot + 58, 'recall with 50 labels (10% FPR)', ha='center', va='center', fontsize=12.5, color=GREY)

# 2 Benchmark
x, w = cols[1]
header(ax, x + 14, top - 86, w - 28, 2, 'REALISTIC\nBENCHMARK', GREEN)
items = [('2,530 malicious PyPI archives\n(DataDog dataset)', '#DDEFE3'),
         ('31 attack families first\nseen after June 2024', '#DDEFE3'),
         ('4,988 presumed-clean packages\n(4,428 uniform from PyPI)', '#DDEFE3'),
         ('Group-aware temporal splits\n31 families × 5 seeds = 155', '#DDEFE3'),
         ('Thresholds at 1% and 10%\nvalidation false-positive rate', '#F7E7C8')]
y = top - 112
for i, (t, c) in enumerate(items):
    step(ax, x + 22, y - 92, w - 44, 92, t, c, fs=12.5)
    if i < len(items) - 1:
        down(ax, x + w / 2, y - 94, y - 116)
    y -= 122

# 3 Pipeline and protocol
x, w = cols[2]
header(ax, x + 14, top - 86, w - 28, 3, 'STATIC PIPELINE\n& PROTOCOL', PURPLE)
items = ['Bounded in-memory reader\nno package code is ever run',
         'Five-token shingles hashed\nto 65,536 features',
         'Logistic regression; also 3 more\nclassifiers, hand-crafted,\nUniXcoder and GuardDog',
         'Analyst labels: 10 per round,\nup to 100; refit, re-threshold',
         '7 query strategies, family-level\nWilcoxon / Friedman tests']
y = top - 112
for i, t in enumerate(items):
    hh = 112 if '\n' in t and t.count('\n') == 2 else 92
    box(ax, x + 22, y - hh, w - 44, hh, fc='white', ec=PURPLE, lw=1.5, r=8)
    ax.text(x + w / 2, y - hh / 2, t, ha='center', va='center', fontsize=12.5, weight='bold', color=INK, linespacing=1.15)
    if i < len(items) - 1:
        down(ax, x + w / 2, y - hh - 2, y - hh - 22)
    y -= hh + 30

# 4 Results: three mini charts
x, w = cols[3]
header(ax, x + 14, top - 86, w - 28, 4, 'RESULTS', ORANGE)


def panel(px, py, pw, ph, title):
    box(ax, px, py, pw, ph, fc='white', ec='#dddddd', lw=1.2, r=8)
    ax.text(px + 12, py + ph - 14, title, ha='left', va='top', fontsize=12.5, weight='bold', color=PURPLE)


# (a) recall at 1% FPR
px, pw = x + 18, w - 36
py, ph = 700, 220
panel(px, py, pw, ph, '(a) New-family recall at 1% FPR')
base, top_y = py + 38, py + ph - 52
yv = lambda r: base + r * (top_y - base)  # noqa: E731
for i, (lab, v, vlo, c) in enumerate([('no labels', frozen, None, GREY), ('100 labels', hi, lo, BLUE), ('all pool', allpool, None, INK)]):
    bx = px + 40 + i * 128
    if vlo is None:
        ax.add_patch(Rectangle((bx, base), 80, yv(v) - base, fc=c, ec='none'))
        txt = f'{v:.2f}'
    else:
        ax.add_patch(Rectangle((bx, base), 80, yv(vlo) - base, fc=c, ec='none'))
        ax.add_patch(Rectangle((bx, yv(vlo)), 80, yv(v) - yv(vlo), fc=c, alpha=0.35, ec='none'))
        txt = f'{vlo:.2f}–{v:.2f}'
    ax.text(bx + 40, yv(v) + 4, txt, ha='center', va='bottom', fontsize=12, weight='bold', color=INK)
    ax.text(bx + 40, base - 6, lab, ha='center', va='top', fontsize=11.5, color=INK)
ax.plot([px + 25, px + pw - 25], [base, base], color=INK, lw=1)

# (b) mean ranks
py, ph = 470, 215
panel(px, py, pw, ph, '(b) Mean rank of the 7 query strategies')
order = sorted(ranks.items(), key=lambda kv: kv[1])
lx0, lx1 = px + 175, px + pw - 25
xr = lambda r: lx0 + (r - 3) / 2 * (lx1 - lx0)  # noqa: E731  ranks shown on 3..5
for j, (name, r) in enumerate(order):
    yy = py + ph - 46 - j * 21
    c = DIV if name == 'Diversity' else '#444444'
    ax.text(lx0 - 10, yy, name.replace(' unc.', ''), ha='right', va='center', fontsize=10.5, color=c,
            weight='bold' if name == 'Diversity' else 'normal')
    ax.plot([lx0, lx1], [yy, yy], color='#eeeeee', lw=0.8, zorder=0)
    ax.plot(xr(r), yy, 'o', ms=7, color=c)
ax.text(px + pw / 2, py + 8, f'lower rank = better; Friedman p = {summ["p"]:.3f}', ha='center',
        va='bottom', fontsize=10.5, color=GREY)

# (c) pool composition
py, ph = 262, 200
panel(px, py, pw, ph, '(c) Pool composition decides (10% FPR)')
base, top_y = py + 36, py + ph - 66
yv = lambda r: base + r * (top_y - base)  # noqa: E731
for j, (key, share, d, r) in enumerate(abl):
    gx = px + 40 + j * 190
    for i, (v, c) in enumerate(((d, DIV), (r, RND))):
        bx = gx + i * 70
        ax.add_patch(Rectangle((bx, base), 60, yv(v) - base, fc=c, ec='none'))
        ax.text(bx + 30, yv(v) + 3, f'{v:.2f}', ha='center', va='bottom', fontsize=11.5, weight='bold', color=INK)
    ax.text(gx + 65, base - 6, f'pool {share:.0%} malicious', ha='center', va='top', fontsize=11, color=INK)
ax.plot([px + 25, px + pw - 25], [base, base], color=INK, lw=1)
ax.add_patch(Rectangle((px + 14, py + ph - 52), 14, 14, fc=DIV, ec='none'))
ax.text(px + 34, py + ph - 45, 'Diversity', ha='left', va='center', fontsize=11, color=DIV, weight='bold')
ax.add_patch(Rectangle((px + 120, py + ph - 52), 14, 14, fc=RND, ec='none'))
ax.text(px + 140, py + ph - 45, 'Random', ha='left', va='center', fontsize=11, color=RND, weight='bold')

# 5 Key findings
x, w = cols[4]
header(ax, x + 14, top - 86, w - 28, 5, 'KEY FINDINGS', RED)
y = bullets(ax, x + 22, top - 112,
            [f'100 labels help modestly: {frozen:.2f} → {lo:.2f}–{hi:.2f} at 1% FPR (all pool: {allpool:.2f})',
             f'No strategy reliably best; diversity ranks {div_rank}th of 7',
             'Pilot gain appears to depend on mostly-malicious pools',
             f'Frozen UniXcoder strongest without labels ({ux_frozen:.2f})'], fs=12.5, gap=16, width_chars=29)
box(ax, x + 16, bot + 20, w - 32, 290, fc=NAVY, ec=NAVY, r=10)
ax.text(x + 32, bot + 285, 'PRACTICAL IMPACT', ha='left', va='top', fontsize=14, weight='bold', color='white')
bullets(ax, x + 32, bot + 245, ['Report a realistic clean population', 'Evaluate at low false-positive rates',
                                'Open, static, replicable pipeline and data (Zenodo)'], fs=12.5, gap=12, width_chars=27, color='white')

# Process strip
box(ax, 20, 20, 1960, 205)
steps = ['Package\narchives', 'Bounded static\nreader', 'Shingle\nfeatures', 'Detector\n(frozen)', 'Analyst labels\n(≤100)',
         'Refit and\nre-threshold', 'Triage at\n1% FPR']
n = len(steps)
for i, s in enumerate(steps):
    cx = 120 + i * (1760 / (n - 1))
    ax.add_patch(plt.Circle((cx, 150), 30, color=[NAVY, GREEN, GREEN, PURPLE, ORANGE, ORANGE, RED][i]))
    ax.text(cx, 150, str(i + 1), ha='center', va='center', color='white', fontsize=15, weight='bold')
    ax.text(cx, 88, s, ha='center', va='center', fontsize=13, weight='bold', color=INK, linespacing=1.15)
    if i < n - 1:
        ax.add_patch(FancyArrowPatch((cx + 45, 150), (cx + 1760 / (n - 1) - 45, 150), arrowstyle='-|>',
                                     mutation_scale=18, lw=1.6, color='#888888'))

fig.savefig(FIG / 'graphical_abstract_full.png', dpi=100)
fig.savefig(FIG / 'graphical_abstract_full_highres.png', dpi=200)
fig.savefig(FIG / 'graphical_abstract_full.pdf')
plt.close(fig)
print('wrote', FIG / 'graphical_abstract_full.png')
