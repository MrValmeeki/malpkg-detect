"""Expanded results and editable paper addendum, grounded in recorded predictions."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.stats import beta

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import sha256
from report_pilot import markdown_table


def main():
    experiment = ROOT / 'results/extension_v1'
    source = ROOT / 'reports/extension_v1'
    output = ROOT / 'results/extension_report_v1'
    paper = ROOT / 'paper/EXTENDED_STUDY.md'
    if output.exists() or paper.exists():
        raise FileExistsError('Preserve existing reports')
    run = json.loads((experiment / 'run.json').read_text())
    if run['status'] != 'complete':
        raise ValueError('Experiment incomplete')
    for filename, digest in run['output_sha256'].items():
        if sha256(experiment / filename) != digest:
            raise ValueError('Experiment output changed')
    measured = pd.read_csv(experiment / 'metrics.csv')
    scenarios = pd.read_csv(experiment / 'scenarios.csv')
    splits = pd.read_csv(source / 'experiment_inputs_v2/splits.csv')
    coverage = pd.read_csv(source / 'preprocessing_v2/coverage.csv')
    output.mkdir(exist_ok=False)
    summary = measured.groupby(['ecosystem', 'strategy', 'budget'], as_index=False)[['target_recall', 'recall', 'fpr', 'precision', 'average_precision', 'brier']].mean()
    summary.to_csv(output / 'macro_learning_curves.csv', index=False)
    final = measured[measured.budget.eq(50) | measured.strategy.isin(['frozen', 'multinomial_nb', 'all_pool'])].groupby(['ecosystem', 'strategy'], as_index=False)[['target_recall', 'recall', 'fpr', 'average_precision', 'brier']].mean()
    final.to_csv(output / 'final_comparison.csv', index=False)
    per_target = measured[measured.budget.eq(50)].groupby(['experiment', 'strategy'], as_index=False)[['target_recall', 'recall', 'fpr']].mean()
    per_target.to_csv(output / 'per_experiment_final.csv', index=False)
    coverage.groupby(['ecosystem', 'label', 'stratum', 'eligible']).size().rename('records').reset_index().to_csv(output / 'coverage_by_stratum.csv', index=False)
    paired = []
    rng = np.random.default_rng(20261111)
    for budget in range(0, 51, 5):
        group = measured[measured.ecosystem.eq('pypi') & measured.budget.eq(budget) & measured.strategy.isin(['random', 'uncertainty', 'diversity', 'hybrid'])].groupby(['experiment', 'strategy']).target_recall.mean().unstack()
        for strategy in ['uncertainty', 'diversity', 'hybrid']:
            delta = (group[strategy] - group['random']).to_numpy()
            boot = rng.choice(delta, size=(2000, len(delta)), replace=True).mean(axis=1)
            paired.append(dict(ecosystem='pypi', strategy=strategy, budget=budget, campaigns=len(delta),
                paired_recall_difference=float(delta.mean()), descriptive_low=float(np.quantile(boot, .025)), descriptive_high=float(np.quantile(boot, .975))))
    pd.DataFrame(paired).to_csv(output / 'paired_campaign_differences.csv', index=False)
    bounds = measured.copy()
    bounds['one_sided_95_fpr_upper'] = [1. if tn == 0 else float(beta.ppf(.95, fp + 1, tn)) for fp, tn in zip(bounds.fp, bounds.tn)]
    bounds.to_csv(output / 'metrics_with_fpr_bounds.csv', index=False)
    controls = measured[measured.strategy.eq('frozen')][['experiment', 'ecosystem', 'seed', 'records', 'positives', 'negatives']].copy()
    controls['constant_positive_ap'] = controls.positives / controls.records
    controls.to_csv(output / 'prevalence_controls.csv', index=False)
    attainment, areas = [], []
    for (case, ecosystem, seed, strategy), rows in measured[measured.strategy.isin(['random', 'uncertainty', 'diversity', 'hybrid'])].groupby(['experiment', 'ecosystem', 'seed', 'strategy']):
        rows = rows.sort_values('budget')
        success = rows[rows.target_recall.ge(.8) & rows.fpr.le(.1)]
        attainment.append(dict(experiment=case, ecosystem=ecosystem, seed=seed, strategy=strategy,
                               reached=bool(len(success)), first_budget=int(success.budget.min()) if len(success) else None,
                               censoring_budget=int(rows.budget.max())))
        areas.append(dict(experiment=case, ecosystem=ecosystem, seed=seed, strategy=strategy,
            normalized_target_aulc=float(np.trapezoid(rows.target_recall, rows.budget) / rows.budget.max())))
    pd.DataFrame(attainment).to_csv(output / 'labels_to_target.csv', index=False)
    pd.DataFrame(areas).to_csv(output / 'curve_areas.csv', index=False)
    plt.rcParams.update({'font.size': 10, 'axes.spines.top': False, 'axes.spines.right': False, 'savefig.dpi': 180})
    colors = dict(random='#64748b', uncertainty='#2563eb', diversity='#059669', hybrid='#d97706')
    fig, axes = plt.subplots(2, 2, figsize=(11, 7), constrained_layout=True)
    for row, ecosystem in enumerate(['pypi', 'npm']):
        for strategy in colors:
            points = summary[summary.ecosystem.eq(ecosystem) & summary.strategy.eq(strategy)]
            axes[row, 0].plot(points.budget, points.target_recall, color=colors[strategy], marker='o', markersize=3, label=strategy)
            axes[row, 1].plot(points.budget, points.fpr, color=colors[strategy], marker='o', markersize=3, label=strategy)
        initial = measured[measured.ecosystem.eq(ecosystem) & measured.strategy.eq('frozen')]
        axes[row, 0].axhline(initial.target_recall.mean(), linestyle=':', color='black', label='frozen')
        axes[row, 1].axhline(.1, linestyle='--', color='black', label='validation design ceiling')
        axes[row, 0].set_ylabel('Campaign recall' if ecosystem == 'pypi' else 'Overall malicious recall')
        axes[row, 1].set_ylabel('Empirical test FPR')
        axes[row, 0].set_title('PyPI: 7 source-reported campaigns' if ecosystem == 'pypi' else 'npm: grouped pool updating, no campaign labels')
        for ax in axes[row]:
            ax.set(xlabel='Added labels', ylim=(-.02, 1.02))
            ax.grid(alpha=.15)
        axes[row, 0].legend(fontsize=8, ncol=3, loc='lower right')
    fig.suptitle('Expanded retrospective study; presumed controls, five seeds')
    for extension in ['png', 'svg', 'pdf']:
        fig.savefig(output / ('learning_curves.' + extension))
    plt.close(fig)
    counts = scenarios.groupby('ecosystem').evaluation_negatives.agg(['min', 'max'])
    primary = final[final.strategy.isin(['random', 'uncertainty', 'diversity', 'hybrid', 'frozen', 'multinomial_nb', 'all_pool'])]
    text = f'''# Expanded study: PyPI campaigns, stronger controls, availability and npm

Completed {run['utc_finished']}. {run['evaluations']} evaluations in {run['scenarios']}
scenarios; 8,000 charged strategy queries. Original pilot results are preserved.
This study reports source-corroborated campaigns and presumed controls, not an
independently adjudicated gold benchmark or a validated security product.

## Measured comparison

Adaptive strategies use 50 added labels below. Frozen and multinomial NB use zero
added labels; all-pool uses every available pool label and its costs are recorded
per scenario. npm target_recall means overall malicious recall, not campaign recall.

{markdown_table(primary)}

![Learning curves](learning_curves.png)

Diversity has the largest final mean campaign recall in this PyPI condition. npm
does not exhibit the same ordering: random has the largest final recall among
query strategies, with mean FPR above the 10% validation-design ceiling. The NB
baseline is competitive in npm. Validation threshold selection does not guarantee
the same FPR on held-out data. No strategy is declared universally best and no
SOTA or general percentage label-saving claim is made.

## What was implemented and checked

- Real desktop event-loop tests cover file selection, background scanning, JSON
  export and empty-code abstention. Final runs are in reports/ui/desktop_pypi_v3
  and desktop_npm_v1. File chooser paths are injected, not a claim of manual human
  testing. X screenshot capture was unavailable, separately from interaction.
- npm archive support covers JS/CJS/MJS/JSX/TS/TSX and root lifecycle scripts as
  inert JSON strings. Provider package_info metadata is excluded from features.
  It never runs npm, Node, package scripts or untrusted code. A wrapped-root
  regression fixed missed lifecycle scripts before fitting; v1 preprocessing is
  preserved and superseded by preprocessing_v2.
- New acquisition: 605 PyPI challenge controls, 343 historical research controls,
  407 npm challenge controls and 220 provider positives. Frozen candidates include
  every failed attempt, registry integrity and metadata provenance. Complete OSV
  screening is recorded. Eligible new records comprise 565 PyPI controls, 225 npm
  controls and 153 npm positives. Coverage loss and candidate-population bias remain.
- Independent campaign catalogue matches 402 local records in 59 source-reported
  IDs. Of these, 378 have exact affected-version and non-generic malicious-record
  support. Only seven campaigns meet the frozen experiment feasibility rule;
  these span seven distinct conservative constraint components.
- Availability reconciliation verifies all 2,530 original archive Git blob IDs
  and traces identical blobs through earlier paths. Source additions occur in
  2023 (1,397), 2024 (523), 2025 (366) and 2026 (244). A current-path-only diagnostic
  incorrectly reflects directory moves and must not be used as first availability.
  Matching version/campaign assignments are also located in source history for
  389 of the 402 name matches. Source timestamps are proxies, not independent
  proof of a first public receipt or analyst label time.

## Design

The protocol was frozen before fitting new models. A metadata-only initial
late-2023 validation proposal had no unseen positives under the conservative
constraints; it failed before any fitting. The documented feasibility amendment
uses historical positives available before 2024 and new-group validation from
January--June 2024. Target campaigns first appear locally from July 2024 onward.
Historical positives use max(discovery date, identical-blob source addition date).
Targets and linked groups are quarantined from historical partitions. Current
campaign knowledge/grouping is evaluator-only and uses the full corpus retrospectively.

Historical negative train/validation controls come from an independently published
random benchmark linked in 2023, with whole groups split 80/20. Its exact release
identities provide earlier presumed-negative assertions; original historical byte
hashes are not provided. Current retrieved bytes match registry integrity. New
background controls are registry releases in the future period, screened today.
This does not reconstruct what an analyst actually knew then.

Seven source-reported PyPI campaigns each have five seeded pool/test partitions.
Target component sharing between pool/test is deliberate, but canonical and exact
code units cannot cross. Other background groups remain disjoint. npm is evaluated
separately with five seeded stratified group-fold partitions: 40% training and
20% each validation/pool/test. It is a pool-updating experiment without npm campaign
ground truth or temporal availability claims.

The same fixed historical/training-only IDF representation, SGD logistic family,
four strategies and query schedules are compared within each scenario. A fixed
multinomial NB supplies an additional baseline. Query ties use opaque hashes rather
than source-correlated ID prefixes. Evaluation records never enter the oracle.
App models are predetermined first-seed baselines, not outcome-selected winners.

## Uncertainty and unresolved evidence

PyPI has {int(counts.loc['pypi','min'])} presumed negatives per evaluation; npm has
{int(counts.loc['npm','min'])}--{int(counts.loc['npm','max'])}. At zero false positives,
the one-sided 95% binomial upper bound with 54 independent clean examples is
{1 - .05 ** (1 / 54):.4f}; this remains far above a very-low-FPR deployment target.
Labels and within-group dependence make an IID interpretation optimistic. Reused
seeds/backgrounds are not additional independent observations. Per-scenario bounds,
prevalence controls, learning-curve areas and censored labels-to-target are retained.
Paired campaign bootstrap intervals use seven component-level target means after
seed averaging, and are descriptive rather than confirmatory.

Campaign labels are independently sourced relative to DataDog, but not newly
adjudicated by multiple analysts here. The catalogue itself documents subjectivity
and version variation. Registry presence, popularity and advisory absence do not
prove clean code. Historical Git timestamps and version-to-byte continuity retain
assumptions. npm lacks independently reconciled campaign labels. These remaining
scientific limits cannot be removed by adding implementation code or backdating
new analyst decisions. No online, ecosystem-prevalence, novelty or production
guarantee follows from this extension.

## Reproduction and deliverables

Protocol/method review and all evidence: reports/extension_v1/. Source scripts:
extract/collect_extension.py, collect_historical_controls.py, reconcile_campaigns.py,
reconstruct_availability.py, reconstruct_blob_history.py, inspect_npm.py and
preprocess_extension.py; eval/prepare_extension.py, run_extension.py and report_extension.py.
Raw archives live only in ignored data/extension_v1. Existing raw inputs and prior
reports were preserved. Models/metrics/predictions/queries are in results/extension_v1;
default application exports in results/extension_app_v1. Use new run directories
for future reproductions. Fixed v1 collection entry points deliberately refuse
existing output paths; edit versioned destinations for a new acquisition.

Sources: [campaign catalogue](https://bad-packages.kam193.eu/),
[frozen campaign data](https://github.com/kam193/package-campaigns/tree/f025ac124cc85f80b3a10f9fd32bd51216994ca6),
[historical control publication](https://www.chainguard.dev/unchained/taming-bad-python-packages-assessing-python-malware-detectors-with-a-benchmark-dataset),
[DataDog source](https://github.com/DataDog/malicious-software-packages-dataset/tree/6bb9b6307576c3a987f26ed301358dbab8216589),
[OSV lookup](https://google.github.io/osv.dev/post-v1-querybatch/),
[npm registry](https://docs.npmjs.com/cli/v11/using-npm/registry/).
'''
    (output / 'REPORT.md').write_text(text)
    paper_text = text.replace('# Expanded study: PyPI campaigns, stronger controls, availability and npm',
        '# Extended research draft: label-efficient PyPI campaign adaptation and npm package detection', 1)
    paper_text = paper_text.replace('![Learning curves](learning_curves.png)', '![Expanded learning curves](../results/extension_report_v1/learning_curves.png)')
    paper_text = paper_text.replace('## What was implemented and checked', '## Evidence and implementation')
    paper_text = paper_text.replace('## Reproduction and deliverables', '## Reproducibility and source references')
    paper_text = paper_text.replace('Completed ', '**Draft extension to DRAFT.md; measured results and scope supersede its PyPI-only implementation status.**\n\nCompleted ', 1)
    paper.write_text(paper_text)
    paths = [Path(__file__).resolve(), experiment / 'run.json', experiment / 'metrics.csv', experiment / 'scenarios.csv',
             source / 'experiment_inputs_v2/splits.csv', source / 'preprocessing_v2/coverage.csv']
    (output / 'run.json').write_text(json.dumps(dict(status='complete', utc=datetime.now(timezone.utc).isoformat(),
        input_sha256={str(p.relative_to(ROOT)): sha256(p) for p in paths}, paper_sha256=sha256(paper),
        output_sha256={p.name: sha256(p) for p in output.iterdir()}), indent=2) + '\n')
    print(primary.to_string(index=False))


if __name__ == '__main__':
    main()
