# Expanded study review before new detector fitting

The user authorized npm support, desktop validation, stronger controls, campaign
corroboration, availability evidence and broader evaluation. Existing pilot outputs
are preserved. This extension remains a research study with explicit source and
sampling assumptions, not an independently adjudicated gold benchmark.

## Source evidence

The independent [campaign catalogue](https://bad-packages.kam193.eu/) states that
packages are manually checked and grouped into campaigns, but warns its categories
are subjective and descriptions may vary across versions. Its frozen revision is
f025ac124cc85f80b3a10f9fd32bd51216994ca6. Reconciliation matches 402 local records
to 59 reported campaign IDs; 378 rows have exact affected-version support and a
non-generic malicious campaign record. Version misses, unknown versions, generic
groups and missing records are retained as unresolved rather than relabeled.
These are externally source-reported annotations, not our independent analyst verdicts.

Source history locates matching version/campaign assignments for 389 of the 402
name matches. A version/campaign entry in a Git commit is observable evidence;
committer timestamps are not independent proof of when GitHub first published it.
Current campaign labels may postdate first file creation, so those events are stored
separately. No old discovery timestamp is silently reused as label availability.

All 2,530 original malicious archive bytes were checked against the frozen DataDog
Git blob IDs. The first addition of each identical blob is traced through earlier
filenames, rather than treating the 2025 category-directory move as first publication.
1,397 current blobs first appear in 2023, 523 in 2024, 366 in 2025 and 244 in 2026.
The resulting committer-date proxies constrain the positive training cohort. An
initial path-only diagnostic is superseded for availability purposes.

## Controls and acquisition

Freeze seed 20261111, per-name release-year assignment 2022--2026, and no replacement
after acquisition failures. The current-popularity PyPI challenge attempted 1,200
new canonical names, acquiring 605 artifacts. The npm registry-search challenge
attempted 800 names from eight frozen search queries, acquiring 407 controls.
Provider-source positive sampling attempted 274 npm artifacts, acquiring 220.
All outcomes, expected/observed integrity, dates and metadata hashes are retained.
PyPI bytes match registry SHA-256; npm controls require SHA-512 SRI; positives match
Git blob identity at the frozen provider revision. Archives are never installed.

An independent [2023 publication](https://www.chainguard.dev/unchained/taming-bad-python-packages-assessing-python-malware-detectors-with-a-benchmark-dataset)
links the historical random PyPI control list. Of 400 frozen exact package/version
attempts, 343 artifacts were acquired. The list supplies an independent earlier
presumed-negative assertion, not an original archive hash or universal clean-label
proof. The study uses 2023-08-23 as a publication upper bound for that assertion.
Current retrieved hashes match current registry metadata; historical byte identity
with the original benchmark remains an assumption. Current popularity/search
cohorts retain survivorship and selection bias and are not ecosystem prevalence.

Complete current OSV name/version screening is recorded for every acquired control.
Advisory absence remains inconclusive. Any known MAL match, incomplete/paginated
lookup or retrieval failure prevents eligibility. No adverse lookup is silently
converted into a clean result. Independent full-code clean-label adjudication is
still absent and must not be implied by the larger sample.

## Observation and evaluation

Original PyPI reader and model representation are unchanged. The separate npm
worker extends accepted code suffixes to JS/CJS/MJS/JSX/TS/TSX and includes inert
root package.json script mappings. Root means minimum non-node_modules manifest
depth, accommodating deep provider ZIP wrappers; package_info provider metadata
never enters model features. npm preprocessing v1 missed deeper lifecycle scripts,
was superseded before model fitting, and is preserved with source snapshots.

Authoritative preprocessing_v2 inspects 1,575 new archives. Eligible controls:
565 PyPI (including 278 historical research controls) and 225 npm; eligible npm
positives: 153. Coverage is complete selected text and a nonempty untruncated code
view, with valid npm root manifest JSON. All omitted and unsupported rows remain
in source and exclusion tables. Lexical inspection does not establish runtime intent.

EXTENSION_PROTOCOL.json is frozen before fitting. It predeclares five seeds,
four querying strategies, shared feasible five-label budgets through 50, SGD logistic
loss, a separate multinomial NB baseline, frozen historical IDF, and validation-only
thresholds at empirical FPR <=0.10. No parameter or grouping rule is selected using
new evaluation outcomes. Selectors use feature vectors and opaque hashed tie IDs,
not source-correlated record prefixes, labels or campaign annotations.

The PyPI condition uses all feasible exact-version source-reported campaigns with
>=5 records and >=4 identity units, first locally available from 2024. Historical
positives require availability and discovery before 2024; new groups in the first
half of 2024 comprise positive validation. A proposed late-2023 validation window
was infeasible because it had no unseen positive groups. This amendment used only
metadata, before new model fitting; the failed preparation and old protocol are
preserved. Future campaigns begin locally from July 2024. Independent historical controls
are split 80/20 by whole groups into train/validation. Their older release dates are
valid background controls, not an invented new upload timeline. All target-linked
groups are quarantined from those partitions. Pool/test share the target component
by design but cannot share canonical or exact-code units. Background groups are
held whole. The evaluation is retrospective, with contemporaneous pool/test, and
current screening of future controls; it is not an online label-delay experiment.

npm is a separate five-fold grouped pool-updating experiment, not verified campaign
adaptation or chronological availability evaluation: 40% train and 20% each for
validation/pool/test, with whole identity/exact-code/similarity groups. Its results
must be reported separately from PyPI campaign recall. Exported models are predefined
first-seed baselines rather than winners selected on evaluation.

## Desktop

Real Tk event-loop testing passed file-picker callbacks, scan, JSON export and
empty-code abstention. File chooser paths were injected deterministically; no human
manual-interaction claim is made. Screenshot capture encountered an X image error.
The same test will run against both final ecosystem models after model export.

## Remaining scientific limits

Source-reported campaigns are corroboration, not infallible independent ground truth.
More controls improve FPR resolution, but do not prove low operational FPR or clean
labels. Git times and historical release identity retain assumptions. No present-day
process can retroactively create independent timestamps or analyst labels that were
never recorded. The report must state these unresolved facts rather than mark every
main-study gate as conclusively passed.
