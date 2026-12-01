# Retrospective PyPI adaptation pilot: measured results

Completed 2026-11-11T11:31:16.650128+00:00. Experiment status: complete. There are
690 evaluation configurations, three target similarity
groups, five seeds, four query strategies, and frozen/all-pool references.
The experiment is a pilot; it does not answer the original unseen-campaign question.

## Results at 50 added labels

| strategy | budget | target_recall | fpr | recall | precision | average_precision | brier |
| --- | --- | --- | --- | --- | --- | --- | --- |
| diversity | 50 | 0.9178 | 0.0410 | 0.4723 | 0.9939 | 0.9909 | 0.0769 |
| hybrid | 50 | 0.7348 | 0.0410 | 0.4042 | 0.9934 | 0.9905 | 0.0819 |
| random | 50 | 0.6037 | 0.0410 | 0.4380 | 0.9940 | 0.9913 | 0.0664 |
| uncertainty | 50 | 0.6259 | 0.0359 | 0.3899 | 0.9937 | 0.9906 | 0.0890 |

Frozen historical target recall: 0.2889; all-pool reference:
0.9326. All-pool uses every adaptation label, with costs
recorded in metrics.csv; it is a reference, not a guaranteed performance upper bound.
The initial historical model already uses 1,237 labels. Added-label counts measure
simulated package labels, not analyst time.

| strategy | budget | paired_target_recall_delta | descriptive_bootstrap_low | descriptive_bootstrap_high | target_groups |
| --- | --- | --- | --- | --- | --- |
| uncertainty | 50 | 0.0222 | -0.2667 | 0.4000 | 3 |
| diversity | 50 | 0.3141 | -0.0444 | 0.5867 | 3 |
| hybrid | 50 | 0.1311 | -0.0667 | 0.4000 | 3 |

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
the one-sided 95% binomial upper FPR bound is 0.2058, even assuming
independent clean negatives. See metrics_with_fpr_bounds.csv. The empirical validation
FPR ceiling is 10%, selected on 21 validation negatives. Neither validation nor
evaluation establishes a deployable low FPR. Probabilities are uncalibrated.

Evaluation prevalence is deliberately enriched: the mean always-positive AP is
0.9313. High AP here is partly attributable to that prevalence and cannot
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
