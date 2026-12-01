# Proposed PyPI data and evaluation protocol

Status: reviewable proposal, not a registered or executed experiment. Training is
blocked until the gates below pass. The existing working title and PyPI scope are
unchanged. Similarity groups must not be called campaigns without independent evidence.

## 1. Research target and claim boundaries

Question: can a detector adapt to a previously unseen malicious-package campaign
with fewer newly annotated packages than conventional updating?

Primary comparison: random versus uncertainty, diversity, and hybrid querying,
under the same initial model, available pool, label budget, and retraining schedule.
The narrower novelty hypothesis requires a current primary-source literature
review. No claim of novelty is established here. No previously named paper in the
handover has been accepted as verified by this implementation task.

If campaign ground truth cannot be obtained, evaluate **unseen similarity-group
adaptation** and state that this is a proxy. Do not change the research question
silently or claim that proxy results answer the campaign question fully.

## 2. Identity and preprocessing rules

- Preserve raw archives and the four source CSVs. SHA-256 identifies exact archive
  bytes, not an independent package or unique source tree.
- Normalize package names by lowercasing and collapsing `[-_.]+` to `-`.
  Keep original names too. Unknown versions remain missing.
- Before training, derive bounded file/content fingerprints with recorded selection
  and decoding rules; investigate identical content across differing ZIP wrappers.
- Never use category directory names, archive paths, dataset origin, discovery-date
  filename prefixes, or archive wrapper metadata as model features.
- Define the target as static text-observable PyPI artifacts if binary/oversized
  samples cannot be processed. Report coverage and excluded categories separately.
  An abstention/unsupported outcome is not a benign prediction.
- Use equal selection rules and resource limits across malicious and benign inputs.
  Detect ZIP versus gzip/tar from contents, not suffix alone. TAR readers must
  stream regular files only, reject links/devices, never extract, and bound archive
  bytes, member count, per-member bytes, total bytes, and processing time.
- Implement these protections and verify them with synthetic archives before
  processing new archive formats. Existing `safe_reader.py` is unchanged by this
  phase; its accepted-text limits are not complete archive-resource protections.
- Record skipped members, decoding replacements, duplicate names, truncation,
  effective source-character counts after metadata exclusion, and error reasons.

## 3. Benign acquisition redesign

The current 134 records are a pilot of presumed negatives. They cannot support
final low-false-positive evaluation or establish clean labels merely by being on PyPI.

Proposed acquisition unit: one canonical package/release artifact, with repeated
versions permitted only under an explicitly grouped longitudinal design.

1. Freeze a candidate population and timestamped project-list snapshot. Separate
   an ecosystem sample from a popularity-based challenge stratum; report both.
   A present-day list introduces survivorship bias into historical evaluation.
2. Deduplicate canonical names before selection. Persist sorted candidates,
   inclusion/exclusion rules, seed, selected release candidates, and source strata.
3. Select releases within predeclared time strata. Use upload dates only after
   distinguishing their semantics from malicious discovery dates. Do not match
   classes on a supposed common publication timeline until that metadata exists.
4. Screen against the frozen malicious manifest and other independently verified
   advisories. Manifest absence remains inconclusive. Store evidence URLs,
   timestamps, reviewer decision, and label confidence per release. Keep uncertain
   cases separate; audit a reproducibly sampled negative subset manually.
5. Log every attempt, including no eligible artifact, yanked release, HTTP status,
   timeout, hash mismatch, unsupported format, and size exclusion. Check HTTP
   responses and stream downloads with a hard byte ceiling independent of metadata.
6. Persist expected/observed hashes, original filename, URL, actual format, byte
   count, release upload time, retrieval time, API response hash, and code version.
   Use new output directories; never overwrite the pilot or existing raw data.
7. Treat the current 2 MB ceiling as a pilot restriction. Evaluate sensitivity to
   size/format/readability and decide a common processing policy before expansion.
   Do not force size matching as the primary design: size may reflect real behavior.
   Use matched subsets as sensitivity analyses alongside a declared target population.
8. Determine sample size from evaluation precision, not a convenient class ratio.
   As an illustration, zero false positives among 134 independent negatives gives
   an approximate one-sided 95% upper bound of 3/134, about 2.2%; dependence makes
   the effective sample smaller. Very-low-FPR claims require many more negatives.

Acquisition code and downloads are intentionally deferred until this design and
negative-label evidence are reviewed. This document replaces no existing collector.

## 4. Similarity and identity grouping

Build leakage-control groups from the union of canonical package identity,
exact-content duplication, and a validated similarity relation. Connected components
of that union prevent a package split across similarity IDs from crossing partitions.
Inspect merged group sizes: transitive chains can make this evaluation infeasible.

Validate candidate grouping against representative high-similarity pairs, weak
bridges, large components, and independently sourced campaign evidence. Vary the
existing 0.70/0.80/0.90/0.95 thresholds and representation (source-only versus mixed
text) without choosing the winner on final detection performance. Report whether
shared packaging code, vendored code, or payloads drive grouping.

Whole-corpus grouping may be used by the evaluator as a retrospective contamination
audit, with no labels exposed to the learner. Its future-data use must be disclosed.
It must not supply fitted TF-IDF vocabulary/IDF, query features, hyperparameters, or
campaign knowledge to the model. Fit learned predictive preprocessing only on the
permitted training data; any pool-aware/transductive variant is a separate condition.

## 5. Temporal and adaptation partitions

Choose cutoffs using coverage and feasibility summaries before examining model
performance. The old 2024 cutoff is a diagnostic, not an approved final cutoff.

For each independently defined emerging target campaign/group:

1. Historical training: older, label-available data, excluding target-group identity
   links. Validation: later historical groups, separate from training and target.
2. Adaptation pool: target-period labeled examples hidden behind a simulated oracle,
   mixed with realistic presumed negatives and other eligible threats. Pool membership
   and class prevalence must be declared; knowing the target campaign alone is an
   artificial enrichment condition and must be labeled as such.
3. Evaluation: separate unqueried packages from the target and background groups,
   preferably later in time. The same emerging campaign may occur in query pool
   and evaluation by design; it must be absent from historical training. Exact
   duplicates and canonical package identities may not cross pool/evaluation.
4. Historical groups spanning cutoffs cannot be moved wholesale into training,
   because that would import future records. Quarantine their later records from
   the primary unseen-group test and report them as a separate recurring-group case.
5. For a realistic online variant, query only already-arrived artifacts and evaluate
   future arrivals; record label delay and availability. If those timestamps are
   unavailable, report a retrospective simulation and avoid operational claims.

Keep a fixed evaluation set for learning curves; do not improve scores by querying
and removing hard evaluation examples. Do not require target-campaign isolation
between adaptation pool and target test: that would test another unseen campaign,
not adaptation to the target one. Distinguish binary detection from campaign identification.

Save per-record split assignments, exclusion reasons, canonical identities, hashes,
dates, group IDs, and seeds. Assert no forbidden identity/content overlap, correct
chronology, two-class support, and no evaluation-label access before training.

## 6. Active-learning comparison

Provisional grid for feasibility review: seeds 0–9; added-label budgets
0, 5, 10, 20, 50, 100; batches of 5. Use only feasible shared budgets and choose
final budgets before running models. Report all skipped groups and reasons.

- Baselines: frozen historical model; random-query updating; all-pool-label
  updating as a retrospective reference using the same model family.
- Uncertainty: predictive entropy, with calibration fitted on allowed validation
  data only. Specify binary entropy, tie-breaking, and refit schedule.
- Diversity: farthest-first selection in a fixed historical-trained representation,
  initialized from existing labeled examples, with deterministic tie-breaking.
- Hybrid: select a diverse batch from an uncertainty shortlist (proposed shortlist
  of five times batch size). Fix this rule on validation data, not target evaluation.
- Charge every new oracle response to the budget, including benign and duplicate
  discoveries. Record existing-label cost separately. Simulated package counts
  measure label efficiency, not analyst minutes; timed review is a separate study.
- Share initial labels and pools across strategies per seed. Retrain on identical
  schedules with equal model-selection and compute allowances. Never access hidden
  pool labels to choose a strategy, batch, stop point, or hyperparameter.

## 7. Metrics and uncertainty

Primary outcomes proposed: target-threat recall and background false-positive rate
against added labels; labels required to reach a validation-selected recall target
while respecting a validation-selected FPR ceiling. Thresholds and target values
remain open until sample-size feasibility is reviewed. Report unreached targets
as censored outcomes, not successful label savings.

Also report average precision, precision/recall, confusion counts, calibration,
and area under the learning curve over the shared budget range. Precision and AP
depend on sampled prevalence; report that prevalence and avoid deployment claims.
Use campaign/group-level macro averages alongside record-level values. Report paired
strategy differences and uncertainty across target groups and seeds; do not treat
many correlated versions or repeated seeds as independent campaigns. Specify a
group-level bootstrap with a fixed seed before results are inspected.

## 8. Gates and next implementation order

1. Provenance definitions: verified; historical label availability remains open.
2. Quality audit and EDA correction: executed; see DATA_QUALITY_AUDIT.md.
3. Shared bounded ZIP/TAR reader and synthetic safety/coverage checks: implemented;
   see `../preprocessing/STATIC_READER_METHOD.md` and the final coverage report.
   Partial coverage and unsupported archives remain explicit limitations.
4. Exact selected-content fingerprints: generated by shared preprocessing.
   Metadata candidate review, identity constraints, coverage-role proposals, and
   legacy-threshold grouping sensitivity: executed; see
   `../preprocessing/GROUP_REVIEW_REPORT.md`. Representative isolated AST/source
   inspection and sampled lexical comparisons: executed; see
   `../preprocessing/SOURCE_REVIEW_REPORT.md`. This is static evidence, not confirmed
   behavioral/campaign annotation. Full pairwise/bridge validation and independent
   campaign evidence remain pending. Retain setup.py in candidate representations.
5. Negative-label policy, sampling population, sample size: pending review.
6. Discovery-cutoff metadata diagnostics: generated; these are not final splits.
   Feasible temporal/group split manifests and leakage assertions: pending.
7. Current prior-art review and finalized hypotheses: pending.
8. Predeclared model family, thresholds, budgets, metrics, and seeds: pending.
9. Only after gates 3–8: baseline training, followed by adaptation experiments.

No actual split manifests or training-ready dataset have been generated. There is
insufficient campaign/availability evidence to produce defensible final splits now.
