"""Recompute pilot summaries, paired target bootstrap, and standalone figures."""
import argparse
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


def markdown_table(frame, decimals=4):
    columns = list(frame.columns)
    lines = ['| ' + ' | '.join(columns) + ' |', '| ' + ' | '.join(['---'] * len(columns)) + ' |']
    for row in frame.itertuples(index=False, name=None):
        lines.append('| ' + ' | '.join(f'{x:.{decimals}f}' if isinstance(x, float) else str(x) for x in row) + ' |')
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--splits', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output, run_path, split_path = args.output.resolve(), args.run.resolve(), args.splits.resolve()
    if output.exists() or not output.is_relative_to(ROOT / 'results'):
        parser.error('Choose a NEW directory under results')
    manifest = json.loads((run_path / 'run.json').read_text())
    if manifest['status'] != 'complete':
        raise ValueError('Experiment incomplete')
    for name, digest in manifest['output_sha256'].items():
        if sha256(run_path / name) != digest:
            raise ValueError('Experiment output changed')
    config = json.loads((run_path / 'protocol.json').read_text())
    measured = pd.read_csv(run_path / 'metrics.csv')
    queries = pd.read_csv(run_path / 'queries.csv')
    splits = pd.read_csv(split_path / 'splits.csv')
    output.mkdir(parents=True, exist_ok=False)
    summary = measured.groupby(['strategy', 'budget'], as_index=False)[['target_recall', 'fpr', 'recall', 'precision', 'average_precision', 'brier']].mean()
    summary.to_csv(output / 'macro_metrics.csv', index=False)
    final_budget = max(config['budgets'])
    by_target = measured[measured.budget.eq(final_budget)].groupby(['target_group', 'strategy'], as_index=False)[['target_recall', 'fpr']].mean()
    by_target.to_csv(output / 'per_target_final.csv', index=False)
    bootstrap = []
    rng = np.random.default_rng(config['bootstrap_seed'])
    for budget in config['budgets']:
        target_mean = measured[measured.budget.eq(budget) & measured.strategy.isin(config['strategies'])].groupby(['target_group', 'strategy']).target_recall.mean().unstack()
        for strategy in config['strategies']:
            if strategy == 'random':
                continue
            delta = (target_mean[strategy] - target_mean['random']).to_numpy()
            draws = rng.choice(delta, size=(config['bootstrap_replicates'], len(delta)), replace=True).mean(axis=1)
            bootstrap.append(dict(strategy=strategy, budget=budget, paired_target_recall_delta=float(delta.mean()),
                descriptive_bootstrap_low=float(np.quantile(draws, .025)), descriptive_bootstrap_high=float(np.quantile(draws, .975)),
                target_groups=len(delta)))
    pd.DataFrame(bootstrap).to_csv(output / 'paired_differences.csv', index=False)
    attainment, areas = [], []
    for (target, seed, strategy), rows in measured[measured.strategy.isin(config['strategies'])].groupby(['target_group', 'seed', 'strategy']):
        rows = rows.sort_values('budget')
        success = rows[rows.target_recall.ge(config['recall_target']) & rows.fpr.le(config['success_fpr_ceiling'])]
        attainment.append(dict(target_group=target, seed=seed, strategy=strategy, reached=bool(len(success)),
                               first_budget=int(success.budget.min()) if len(success) else None, censoring_budget=final_budget))
        areas.append(dict(target_group=target, seed=seed, strategy=strategy,
                          normalized_target_recall_aulc=float(np.trapezoid(rows.target_recall, rows.budget) / final_budget)))
    pd.DataFrame(attainment).to_csv(output / 'labels_to_target.csv', index=False)
    pd.DataFrame(areas).to_csv(output / 'learning_curve_areas.csv', index=False)
    evidence = queries.merge(splits[['target_group', 'seed', 'record_id', 'is_target', 'partition']],
                             on=['target_group', 'seed', 'record_id'], validate='many_to_one')
    if not evidence.partition.eq('pool').all():
        raise ValueError('Query outside pool')
    evidence.groupby(['strategy', 'target_group', 'seed'], as_index=False).agg(
        acquired_labels=('record_id', 'size'), target_queries=('is_target', 'sum'), positive_queries=('acquired_label', 'sum')).to_csv(output / 'query_yield.csv', index=False)
    # Bounds are per scenario. Repeated seeds/backgrounds are never pooled as IID negatives.
    bounds = measured.copy()
    bounds['fpr_one_sided_95_upper'] = [1. if tn == 0 else float(beta.ppf(.95, fp + 1, tn)) for fp, tn in zip(bounds.fp, bounds.tn)]
    bounds.to_csv(output / 'metrics_with_fpr_bounds.csv', index=False)
    controls = measured[measured.strategy.eq('frozen')][['target_group', 'seed', 'records', 'positives', 'negatives']].copy()
    controls['always_positive_average_precision'] = controls.positives / controls.records
    controls['always_positive_recall'] = 1.
    controls['always_positive_fpr'] = 1.
    controls.to_csv(output / 'constant_predictor_controls.csv', index=False)
    plt.rcParams.update({'font.size': 11, 'axes.spines.top': False, 'axes.spines.right': False,
                         'figure.dpi': 140, 'savefig.dpi': 180})
    colors = dict(random='#64748b', uncertainty='#2563eb', diversity='#059669', hybrid='#d97706')
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.3), constrained_layout=True)
    for strategy in config['strategies']:
        rows = summary[summary.strategy.eq(strategy)]
        axes[0].plot(rows.budget, rows.target_recall, marker='o', markersize=3, label=strategy, color=colors[strategy])
        axes[1].plot(rows.budget, rows.fpr, marker='o', markersize=3, label=strategy, color=colors[strategy])
    frozen = measured[measured.strategy.eq('frozen')]
    all_pool = measured[measured.strategy.eq('all_pool')]
    axes[0].axhline(frozen.target_recall.mean(), color='#111827', linestyle=':', label='frozen')
    axes[0].axhline(all_pool.target_recall.mean(), color='#111827', linestyle='--', label='all-pool reference')
    for ax, ylabel in zip(axes, ['Mean target recall', 'Mean empirical false-positive rate']):
        ax.set(xlabel='Added package labels', ylabel=ylabel, ylim=(-.02, 1.02))
        ax.grid(alpha=.15)
    axes[0].legend(fontsize=8, ncol=2, loc='lower right')
    fig.suptitle('Retrospective pilot: 3 similarity groups, 5 seeds; 13 presumed negatives per evaluation')
    for extension in ['png', 'svg', 'pdf']:
        fig.savefig(output / ('learning_curves.' + extension))
    plt.close(fig)
    fig, axes = plt.subplots(1, len(manifest['target_groups']), figsize=(12, 3.8), sharey=True, constrained_layout=True)
    for ax, target in zip(axes, manifest['target_groups']):
        for strategy in config['strategies']:
            rows = measured[measured.target_group.eq(target) & measured.strategy.eq(strategy)].groupby('budget').target_recall.mean()
            ax.plot(rows.index, rows, color=colors[strategy], label=strategy)
        ax.set(title=target, xlabel='Added labels', ylim=(-.02, 1.02))
        ax.grid(alpha=.15)
    axes[0].set_ylabel('Target recall, mean over seeds')
    axes[-1].legend(fontsize=8, loc='lower right')
    for extension in ['png', 'svg', 'pdf']:
        fig.savefig(output / ('per_target_curves.' + extension))
    plt.close(fig)
    final = summary[summary.budget.eq(final_budget)]
    controls_ap = controls.always_positive_average_precision.mean()
    paired = pd.DataFrame(bootstrap)
    paired = paired[paired.budget.eq(final_budget)]
    text = f'''# Retrospective PyPI adaptation pilot: measured results

Completed {manifest['utc_finished']}. Experiment status: complete. There are
{manifest['configurations']} evaluation configurations, three target similarity
groups, five seeds, four query strategies, and frozen/all-pool references.
The experiment is a pilot; it does not answer the original unseen-campaign question.

## Results at {final_budget} added labels

{markdown_table(final)}

Frozen historical target recall: {frozen.target_recall.mean():.4f}; all-pool reference:
{all_pool.target_recall.mean():.4f}. All-pool uses every adaptation label, with costs
recorded in metrics.csv; it is a reference, not a guaranteed performance upper bound.
The initial historical model already uses 1,237 labels. Added-label counts measure
simulated package labels, not analyst time.

{markdown_table(paired)}

These intervals resample just three target-group means after averaging paired seeds.
They describe this small pilot; independence and population representativeness are
not established. Seed repetitions are not additional independent campaigns. Shared
background packages across scenarios further limit inference. No confirmatory
significance, general label-savings, or novelty claim follows.

## Interpretation and limits

Diversity has the largest observed mean target recall at the final budget under
this frozen protocol. Aggregate detection recall is substantially lower than target
recall; inspect both in macro_metrics.csv. Target-specific curves expose heterogeneity.
Success and censoring are recorded per scenario in labels_to_target.csv; unreached
conditions retain missing first budgets rather than fabricated label savings.

Every evaluation uses only 13 presumed negatives. At zero observed false positives,
the one-sided 95% binomial upper FPR bound is {1 - .05 ** (1 / 13):.4f}, even assuming
independent clean negatives. See metrics_with_fpr_bounds.csv. The empirical validation
FPR ceiling is 10%, selected on 21 validation negatives. Neither validation nor
evaluation establishes a deployable low FPR. Probabilities are uncalibrated.

Evaluation prevalence is deliberately enriched: the mean always-positive AP is
{controls_ap:.4f}. High AP here is partly attributable to that prevalence and cannot
be compared with deployment AP. Constant-predictor controls have recall 1 and FPR 1.
The presumed negatives passed current PyPI artifact checks and OSV screening, but
absence of advisories is not clean-label verification.

Train records precede 2024. Validation contains new groups observed in 2024.
Pool/evaluation contain new groups from 2025 onward; their partition is contemporaneous
and constrained by canonical identity and exact selected-content units. Pool and
test intentionally share the target proxy group; their identities/exact-content
units are disjoint. No target proxy group appears in history. Proxy grouping uses
the full corpus retrospectively and includes legacy c80 and observed lexical links.
That future-data use is evaluator-only, not an online grouping claim.

Dates are malicious discovery dates versus negative upload dates, and historical
label availability is unknown. Campaigns have not been independently annotated.
Coverage excludes partial/empty/truncated Python observations from modeling, while
all records remain in manifests with exclusion reasons and grouping constraints.
Similarity unseen beyond bounded observation can remain undetected. Raw data,
old reports, labels and legacy cluster files were preserved.

## Artifacts

![Learning curves](learning_curves.png)

![Per-target curves](per_target_curves.png)

Tables include per-configuration metrics, immutable test predictions, charged query
logs, paired differences, normalized learning-curve areas, success/censoring,
query yield, constant controls, and per-scenario FPR bounds. CSV, source and model
hashes are recorded in run manifests. The app model is the seed-zero historical
baseline, chosen by protocol rather than evaluation outcomes. It is a research
prototype and abstains on incomplete or truncated observations.

Next scientific work: independently adjudicated negatives and campaigns, a much
larger negative evaluation sample, historical label dates, and a confirmatory
protocol with more independent targets. These require additional evidence; this
pilot must not be represented as a finished campaign-level or deployment study.
'''
    (output / 'REPORT.md').write_text(text)
    input_paths = [run_path / 'run.json', run_path / 'metrics.csv', run_path / 'queries.csv',
                   split_path / 'splits.csv', Path(__file__).resolve()]
    (output / 'run.json').write_text(json.dumps(dict(status='complete', utc=datetime.now(timezone.utc).isoformat(),
        command=[sys.executable, *sys.argv], input_and_code_sha256={str(p.relative_to(ROOT)): sha256(p) for p in input_paths},
        output_sha256={p.name: sha256(p) for p in output.iterdir()}), indent=2) + '\n')
    print(final.to_string(index=False))


if __name__ == '__main__':
    main()
