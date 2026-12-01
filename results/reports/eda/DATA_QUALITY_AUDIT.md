# Data-quality audit: verified findings and remaining limits

Date: 2026-11-05. No models trained. No raw archive or source CSV changed.

## Deliverables and reproduction

From the repository root, using existing dependencies:

```bash
.venv/bin/python -B extract/audit_data_quality.py
```

The script refuses existing audit outputs (exit 2). For an intentional refresh of
derived outputs, preserve the previous run and use `--overwrite-derived`.
The final executed command used that flag after development corrections and
completed with exit 0: **31 checks, zero failures**.

Outputs include column missingness, record-level exclusion reasons, duplicate-key
rows, category coverage, streamed archive hashes, excluded ZIP directory metadata,
canonical-name aliases, source-manifest comparisons, cluster-size summaries, split
identity overlap, a check table, and a run manifest under `reports/eda/`.
`results/logs/data_quality_audit.txt` records the final invocation and summary.
This is a structural consistency audit, not a certification of labels or safety.

The corrected EDA was executed with:

```bash
JUPYTER_CONFIG_DIR=/tmp/malpkg-jupyter-config \
JUPYTER_DATA_DIR=/tmp/malpkg-jupyter-data \
JUPYTER_RUNTIME_DIR=/tmp/malpkg-jupyter-runtime \
IPYTHONDIR=/tmp/malpkg-ipython MPLCONFIGDIR=/tmp/malpkg-matplotlib \
.venv/bin/python -B -m nbconvert --to notebook --execute --inplace \
  notebooks/01_dataset_audit.ipynb --ExecutePreprocessor.timeout=180
```

Exit 0; seven code cells executed with no error outputs. The initial invocation
without temporary configuration failed with exit 1 because Jupyter attempted a
write to a read-only home configuration directory. The successful run required
approved execution outside the command sandbox. It read project CSVs only.

Regression and integrity verification:

```bash
.venv/bin/python -B -m unittest discover -s tests -v
```

Exit 0; five tests passed. Tests cover disjoint-month alignment, an empty class,
no datasets, corrected totals, executed notebook outputs, generated report hashes,
unchanged input hashes, existing-output protection, and all 2,664 archive hashes.
The guard's expected exit 2 is verified inside the successful test suite.

Development history: an initial audit run exited 1 on nullable Boolean conversion;
that was corrected. A later validation correctly stopped on duplicate canonical
manifest names; the two aliases have identical labels, so consistent aliases are
now accepted and conflicting labels still fail. An intermediate integrity check
against the preceding run manifest failed before the final successful audit.
No failed run is presented as a completed audit.

## Inventory and identity

| Dataset | Rows | Columns | Original names | Missing versions |
|---|---:|---:|---:|---:|
| Malicious inventory | 2,530 | 7 | 1,832 | 259 |
| Clusters | 2,458 | 13 | 1,808 | 255 |
| Readability | 2,530 | 5 | — | — |
| Benign pilot | 134 | 6 | 134 | 0 |

The malicious inventory covers exactly the existing 2,530 PyPI ZIP paths. All
inventoried paths exist and sizes match. The benign directory covers its 134 paths.
There are no exact duplicate CSV rows and all recorded dates parse successfully.
Date parsing says nothing about event semantics; see `../provenance/PROVENANCE.md`.

The malicious inventory has **1,831 canonical package names** after lowercasing
and collapsing runs of `-`, `_`, and `.`. `Roblox.-com` and `roblox-com` are aliases;
both also occur with identical null labels in the source manifest.

All ten repeated package/version keys contain missing versions. The twenty rows
are listed in `duplicate_package_versions.csv`; their different archive discovery
dates do not prove distinct releases. All 2,664 inventoried archives have distinct
SHA-256 values, including across classes. Different ZIP wrappers can still contain
identical source: content-level deduplication remains pending.

## Missingness and exclusions

Missing malicious versions correspond to the three-component directory layout.
The 255 missing cluster versions are inherited from those records, not introduced
by a faulty merge. The three missing readability fields in each of 44 rows mean
processing was skipped; they must not be imputed as zero.

Exactly 72 rows are excluded from clustering, matching the existing exclusion
report and the clustering filter. There are no positive-character readable rows
unexpectedly absent.

| Category | Inventory | Clustered | Excluded | Excluded fraction |
|---|---:|---:|---:|---:|
| malicious_intent | 2,502 | 2,444 | 58 | 2.3% |
| compromised_lib | 28 | 14 | 14 | 50.0% |

44 exclusions are the size gate: 30 malicious-intent and 14 compromised-library
archives. Large archives were hashed as bytes but their member directories and
contents were not inspected. No resource limits were weakened.

All 28 remaining exclusions are malicious-intent ZIPs with **no non-directory
members** according to their central directories. This explains why the reader
found no text; it is not evidence of benignness. Inspection did not open/decompress
members, extract archives, or run code. Header metadata is untrusted and does not
establish the original published artifact's completeness.

All benign pilot archives have gzip magic bytes despite the collector's unconditional
`.tar.gz` naming. Magic bytes are a format hint, not verification of a complete TAR
stream. The current ZIP reader still cannot process them equivalently.

## EDA correction

The original monthly table fixed its index to malicious months, losing four benign
records from September and December 2023. Aggregation now takes the union of months,
fills missing calendar months, and asserts totals before plotting.

The corrected table has **44 months, 2,530 malicious and 134 benign records**.
The plot explicitly distinguishes discovery dates from upload dates. Size plots
now use logarithmic bins and axes so the bulk is visible. The original notebook,
reports, and figures are preserved with hashes in `pre_correction_snapshot/`.

## Grouping and split diagnostics

| Grouping | Groups | Singleton groups | Largest group |
|---|---:|---:|---:|
| c70 | 447 | 156 | 517 |
| c80 | 593 | 273 | 517 |
| c90 | 855 | 529 | 515 |
| c95 | 1,091 | 800 | 515 |

The largest groups require manual validation for boilerplate and transitive chaining.
No campaign labels or new clusters were generated.

Reproducing existing split indices with seed 0 and **numeric** c80 IDs gives:

| Diagnostic split | Train | Test | Shared canonical names | Shared c80 |
|---|---:|---:|---:|---:|
| Random 70/30 | 1,720 | 738 | 146 | 207 |
| Discovery date before/after 2024 | 1,407 | 1,051 | 1 | 5 |
| c80 group shuffle | 1,357 | 1,101 | 32 | 0 |

Numeric group IDs matter: reading IDs as strings changes sorted group order and
therefore seed-based assignments. The audit explicitly converts them to numeric
to reproduce `leakage.py`. The original read-only report counted 145 random-split
overlapping *literal* names; canonicalization adds one alias overlap.

These are metadata overlap diagnostics, not classifier results. TF-IDF and archive
text were not recomputed, so the handover's historical similarity percentages
remain unverified. Cluster isolation at the grouping threshold is partly guaranteed
by construction and does not independently demonstrate campaign isolation.

## Training readiness

Training remains on hold. The source manifest supports all 2,530 malicious labels,
but all 134 presumed negatives remain unconfirmed. Reader parity, content-level
deduplication, campaign validity, historical label availability, final partition
manifests, and negative evaluation sample size are unresolved. See
`../experiments/PRETRAINING_PROTOCOL.md` for concrete proposed rules and gates.
