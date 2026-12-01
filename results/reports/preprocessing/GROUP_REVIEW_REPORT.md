# Duplicate and grouping review

Date: 2026-11-05. Authoritative metadata review: `group_review_v2/`.
This is a structural review of existing fingerprints, identities, and legacy
similarity labels, not campaign annotation or a final split design.

## Reproduction and verification

Executed successfully, exit 0:

```bash
.venv/bin/python -B extract/review_groups.py --output reports/preprocessing/group_review_v2
.venv/bin/python -B -m unittest discover -s tests -v
```

All **32 tests passed**, with no skips. Actual output is retained in
`results/logs/group_review_validation.txt`. Tests include input/output/code hashes,
canonical identity isolation within candidate components, stable component IDs,
threshold-partition nesting, and preservation of transitive constraints through
records omitted from a diagnostic cohort. Earlier audit and preprocessing checks,
including all 2,664 raw archive hashes, still pass.

The review script reads only existing CSVs/JSON; it never opens archive members or
fits TF-IDF/models. The verification suite rehashes raw archives as inert bytes and
uses synthetic fixtures for reader tests. No data dropped, labels changed, raw data
modified, dependencies installed, or commits made. Original clustering remains intact.

The output directory must be NEW. `run.json` records exact invocation, Python/pandas
versions, rule definitions, input/output hashes, and source hash; the script itself
is copied beside the outputs. `group_review_v1/` is a superseded initial metadata
pass, retained for provenance. v2 adds literal-content hash checks, explicit coverage
proposals, and runtime versions; the core component counts are unchanged.

## 1. What the duplicate candidates establish

| Fingerprint scope | Same canonical package, multiple known versions | Same package, at least one unknown version | Multiple canonical packages |
|---|---:|---:|---:|
| Selected text including metadata | 0 | 12 | 1 |
| Selected non-metadata text | 23 | 12 | 1 |
| Python only | 27 | 12 | 10 |

Groups overlap across scopes; these are not independent campaigns. Distinct release
identifiers sharing selected bytes do not prove that the complete releases are
identical. Unknown release versions remain unknown.

The sole non-metadata-text group spanning canonical package identities contains
`urllib` and `urlllib`, on recorded discovery date 2022-11-07. Both have complete
selected-text coverage, two accepted Python files, and the same legacy c80 group.
One version is unknown. This supports an exact selected-content link, not an
attribution/campaign assertion. It is the only additional identity merge produced
by complete non-metadata fingerprints beyond canonical names alone.

Three non-metadata-text candidate groups include incomplete reads. They are retained
in the review queue, but incomplete fingerprints do not create candidate grouping
edges. The same exclusion applies to Python-only fingerprints from partial reads.

Six Python-only fingerprint groups span multiple c80 labels:

- Three same-package groups: `bytedtrace` (35 records), `just4testlm` (5),
  `poppo213` (7). Canonical identity already links them.
- Three cross-package groups: `inkpy-jinja`/`lightgboost`/`pxz` (3 records);
  eight names including `pylint-redis`, `trove4j`, and `bytedance-chat` (8);
  `coloroma`/`randomized` (2).

All six groups have complete selected-text coverage. Python equality does not imply
equality of shell/JS/configuration/other selected text, nor a shared campaign. The
queue records file counts, packaging-filename flags, record IDs, dates, and scope.
No payload-level semantic review was performed here; that remains necessary.

## 2. Shared files can be misleading grouping evidence

Eleven nonempty file hashes span classes. One matches **exactly a single LF byte**:
its SHA-256 equals the explicit inert literal `b'\n'`, and every occurrence has
recorded length one. It occurs in **2,096 archives**: 2,009 malicious and 87 presumed
benign, under assorted filenames including metadata and Python modules.

Therefore a rule connecting archives on *any* identical file would merge at least
78.7% of the entire corpus from this file alone. This is a verified trivial-content
example; it must not be interpreted as malware payload sharing or label conflict.

The remaining cross-class shared hashes have filename patterns including setup
configuration, Python modules, dependency lists, and documentation. Their exact
bytes were not semantically inspected. Filename patterns are triage clues only:
`setup.py` can contain malicious code, and a shared module can be vendored code.
Do not automatically classify unknown contents as harmless boilerplate.

## 3. Identity constraints change similarity grouping

**57 canonical package names span multiple legacy c80 labels.** An unmodified c80
split therefore does not isolate package identities. `package_cluster_fragmentation.csv`
lists the affected identities, c80 IDs, and record IDs.

Candidate rules union canonical identity with complete positive-text fingerprint
matches, and optionally one existing threshold's labels. Missing cluster labels
never connect records. The Python-only rule is diagnostic, not the default proposal.

| Rule | Groups, all 2,664 records | Groups, complete positive-text cohort (2,487 records) | Largest component in complete cohort |
|---|---:|---:|---:|
| Canonical identity | 1,965 | 1,865 | 41 |
| Identity + complete non-metadata fingerprint | 1,964 | 1,864 | 41 |
| Above + Python-only fingerprint (diagnostic) | 1,944 | 1,844 | 41 |
| Identity + non-metadata fingerprint + legacy c70 | 570 | 506 | 517 |
| Identity + non-metadata fingerprint + legacy c80 | 672 | 590 | 517 |
| Identity + non-metadata fingerprint + legacy c90 | 826 | 737 | 515 |
| Identity + non-metadata fingerprint + legacy c95 | 952 | 859 | 515 |

The largest component accounts for about 20.8% of the complete mixed-class cohort.
Threshold changes substantially affect group counts but barely affect its size.
That is a reason for representative content inspection, not proof of a campaign or
of transitive chaining. Pairwise similarities, weakest bridges, and component
diameters cannot be recovered from cluster IDs alone. No similarities were refitted.

Graphs are built over all records first and then restricted to each diagnostic
cohort. Building the graph after exclusion could sever an identity/similarity chain
through a partial record and permit unwanted cross-partition overlap. Component
IDs may consequently refer to a record outside a displayed cohort. This is an
evaluator-side retrospective contamination control, not a learner input.

Legacy similarity labels cover malicious records only. These group counts do not
establish cross-class or benign-to-benign near-duplicate isolation. Whole-corpus
grouping also uses future information retrospectively and must be disclosed; it
does not reconstruct online group knowledge at a historical cutoff.

## 4. Discovery cutoff diagnostics are not final splits

For the complete positive-text cohort under identity + non-metadata fingerprints +
c80, considering malicious discovery dates only:

| Discovery cutoff | Earlier malicious records | Later records | Groups crossing cutoff | Later records linked to earlier groups |
|---|---:|---:|---:|---:|
| 2024-01-01 | 1,340 | 1,028 | 5 | 17 |
| 2025-01-01 | 1,856 | 512 | 4 | 12 |
| 2026-01-01 | 2,170 | 198 | 2 | 6 |

These dates were selected for metadata sensitivity, not model performance. Benign
upload dates were excluded from these calculations because they measure a different
event. Availability of historical labels remains unverified. No cutoffs selected
as final, training/test assignment made, or future records moved into training.

## 5. Proposed coverage handling, requiring methodological review

`coverage_decisions.csv` assigns proposed roles to every record without removing it:

- **Primary candidates:** 2,368 malicious and 119 presumed benign, with complete
  positive selected non-metadata text. This is a candidate observable-text subset,
  not an approved training dataset or proof of valid negative labels.
- **Partial-coverage sensitivity candidates:** 87 malicious and 15 presumed benign.
  Keep coverage/omission reports and evaluate sensitivity before using them.
- **No-text/no-prediction cases:** 28 malicious directory-only/empty archives.
- **Unsupported/abstain cases:** 47 malicious archives beyond processing limits.

Only five compromised-library records qualify for the complete candidate cohort.
This severe subtype selection effect must remain explicit. Report conditional
performance on processed records alongside coverage; never count unsupported or
no-text outcomes silently as benign predictions.

## 6. Next work and unresolved gates

1. Perform bounded representative source review of the cross-package fingerprint
   groups and large legacy components. Record file-hash evidence and distinguish
   packaging/vendored text from actual payload overlap; do not execute contents.
2. Design comparable source representations, then inspect pairwise/bridge evidence
   and grouping sensitivity without tuning on final detector results. Legacy c80
   alone is insufficient, and no final similarity threshold is selected here.
3. Review the proposed coverage policy and negative-label evidence. The 134 pilot
   negatives remain presumed; sampling expansion and historical availability are
   still required for a defensible evaluation.
4. Only after those decisions, generate versioned split manifests with canonical
   identity/content constraints, separate historical train/validation/query/evaluation
   sets, explicit crossing-group policy, and leakage assertions.

Campaign validation, a full prior-art review, final budgets/metrics, and training
remain open as described in `../experiments/PRETRAINING_PROTOCOL.md`.
