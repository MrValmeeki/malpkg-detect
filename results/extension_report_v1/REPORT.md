# Expanded study: PyPI campaigns, stronger controls, availability and npm

Completed 2026-11-11T13:12:32.406813+00:00. 1880 evaluations in 40
scenarios; 8,000 charged strategy queries. Original pilot results are preserved.
This study reports source-corroborated campaigns and presumed controls, not an
independently adjudicated gold benchmark or a validated security product.

## Measured comparison

Adaptive strategies use 50 added labels below. Frozen and multinomial NB use zero
added labels; all-pool uses every available pool label and its costs are recorded
per scenario. npm target_recall means overall malicious recall, not campaign recall.

| ecosystem | strategy | target_recall | recall | fpr | average_precision | brier |
| --- | --- | --- | --- | --- | --- | --- |
| npm | all_pool | 0.6694 | 0.6694 | 0.1190 | 0.8524 | 0.1984 |
| npm | diversity | 0.6546 | 0.6546 | 0.1127 | 0.8514 | 0.2128 |
| npm | frozen | 0.6417 | 0.6417 | 0.0690 | 0.8481 | 0.2177 |
| npm | hybrid | 0.6546 | 0.6546 | 0.1065 | 0.8513 | 0.2128 |
| npm | multinomial_nb | 0.6771 | 0.6771 | 0.0688 | 0.8788 | 0.2006 |
| npm | random | 0.6842 | 0.6842 | 0.1065 | 0.8522 | 0.1990 |
| npm | uncertainty | 0.6694 | 0.6694 | 0.0877 | 0.8523 | 0.1966 |
| pypi | all_pool | 0.9982 | 0.8402 | 0.0360 | 0.9944 | 0.1394 |
| pypi | diversity | 0.9930 | 0.8118 | 0.0413 | 0.9936 | 0.2190 |
| pypi | frozen | 0.6988 | 0.8018 | 0.0704 | 0.9922 | 0.2747 |
| pypi | hybrid | 0.7495 | 0.8144 | 0.0608 | 0.9930 | 0.2005 |
| pypi | multinomial_nb | 0.5024 | 0.5302 | 0.0228 | 0.9906 | 0.1117 |
| pypi | random | 0.7596 | 0.8160 | 0.0540 | 0.9932 | 0.2067 |
| pypi | uncertainty | 0.7070 | 0.8134 | 0.0646 | 0.9926 | 0.2111 |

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

PyPI has 54 presumed negatives per evaluation; npm has
31--32. At zero false positives,
the one-sided 95% binomial upper bound with 54 independent clean examples is
0.0540; this remains far above a very-low-FPR deployment target.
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
