# Decision: execute a limited retrospective pilot

Date: 2026-11-11. User requested experiments, report, paper draft, and a working
detector application. The original campaign-level research question and title are
unchanged. Its confirmatory experiment remains unready. The separately scoped
pilot below is authorized implementation work, not a claim those evidence gaps
have been closed.

Reviewed before corpus training:

- Data quality: existing audited archive/inventory hashes and corrected EDA.
- Reader: static-reader-v3, shared isolated worker, bounded in-memory inspection.
- Labels: provider-supported positives; 134 negatives have current exact PyPI
  artifact hash/date matches, are not yanked, and complete OSV name/version queries
  return no MAL advisories. They remain **presumed negatives**, without independent
  clean-label adjudication. The initial requests-based retrieval failed DNS; its
  outputs remain at label_review_v1. Successful curl retrieval and cached analysis
  are recorded at label_transport_v2 and label_review_v2.
- Coverage: full selected text, positive fivegrams, no Python view prefix caps.
  All excluded records and reasons are retained in each split manifest.
- Leakage: canonical identity plus complete source/Python fingerprints define
  identity units; legacy c80 plus mixed/Python observed Jaccard >=0.8 define a
  conservative retrospective proxy union. Construct over all records first.
  Partial/truncated observations may add observed constraints; absence cannot
  establish independence. Unknown similarity outside observation remains a limit.
- Time: train before 2024, validation from new groups observed in 2024; adaptation
  and fixed evaluation from new groups observed from 2025 onward. Dates have
  different meanings across classes. Pool/test are contemporaneous partitions,
  not sequential arrivals. No online or strictly historical availability claim.
- Target feasibility: all groups with >=8 eligible records and >=6 identity units
  first observed from 2025. Exactly three groups qualify. This is a label-enriched
  retrospective design, not registry prevalence. Target group membership is known
  only to the evaluator. No target proxy group crosses into historical partitions.
- Frozen model, thresholds, budgets, seeds and statistical summaries are in
  PILOT_PROTOCOL.json, hashed into immutable split/run manifests. No tuning on
  evaluation outcomes. The app exports the seed-zero historical baseline rather
  than choosing the best evaluation strategy.
- Prior art: targeted current primary-source review in PRIOR_ART_REVIEW_2026_11_11.md;
  no novelty, comparative SOTA, or systematic-review claims.

The suite passes focused tests for artifact identity, feature folding/IDF isolation,
oracle accounting, query determinism, validation thresholding, numeric model loading,
and split chronology/identity leakage before corpus fitting. Synthetic fitting in
tests is not a corpus experiment.

The pilot has only 21 historical negatives, 21 validation negatives, and 13
evaluation negatives per scenario. These counts cannot establish a low operational
FPR. Even zero false positives in 13 independent negatives has a one-sided exact
95% upper bound of 1 - 0.05**(1/13), approximately 20.6%. Reused negatives and
correlated versions reduce effective information further. The 10% empirical FPR
criterion is a pilot diagnostic, not a deployment guarantee.

Main-study gates remain: campaign corroboration, independently adjudicated and
expanded negative sample, historical label availability, broader literature review,
and a confirmatory design with enough independent targets. The pilot and local app
must not be presented as completing those scientific claims.
