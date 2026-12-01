# Provenance and label interpretation

Recorded 2026-11-05. Scope: PyPI only. No model results or novelty claims.

## Evidence

The local dataset remote is `https://github.com/DataDog/malicious-software-packages-dataset.git`.
Its checked-out revision is `6bb9b6307576c3a987f26ed301358dbab8216589` (2026-10-07).
The PyPI archive paths match all 2,530 inventory records. This does not mean that
the local sparse/partial checkout contains the entire upstream dataset.

The [README at that revision](https://github.com/DataDog/malicious-software-packages-dataset/blob/6bb9b6307576c3a987f26ed301358dbab8216589/README.md)
and [PyPI manifest](https://github.com/DataDog/malicious-software-packages-dataset/blob/6bb9b6307576c3a987f26ed301358dbab8216589/samples/pypi/manifest.json)
were retrieved as inert documents, saved beside this file, and hashed in
`retrieval_manifest.json`. The README documents:

- Filename dates are discovery dates, not necessarily publication dates.
- Categories distinguish compromised versions of otherwise benign packages from
  packages published primarily to deliver malware.
- A null manifest value designates malicious intent across versions; a list names
  affected versions of a compromised package. Absence is inconclusive.
- The provider reports human triage of every included sample. This is a provider
  statement, not an independent relabeling performed by this project.
- Most samples were identified with GuardDog, and the provider warns of ruleset
  selection bias. Similarity/campaign ground truth is not supplied by this README.
- The dataset is Apache-2.0 with attribution; legitimate code inside samples may
  retain its own license. Review redistribution requirements before publication.

## Local reconciliation

`reports/eda/label_manifest_checks.csv` records each checked archive:

- 2,502 malicious-intent rows match null manifest entries.
- 28 compromised-library rows match affected versions in the manifest.
- All 134 benign-pilot package names are absent. This is **inconclusive**, not a
  verification that the pilot is benign.

Name matching lowercases and collapses runs of `-`, `_`, and `.` to `-`.
Version membership is literal; no semantic version equivalence is assumed.
Unknown versions remain unknown. Missing release identity must not be imputed
from archive discovery dates.

## Timestamp interpretation and consequences

`inventory.py` parses malicious discovery dates from ZIP filenames.
`fetch_benign.py` records the chosen artifact's PyPI `upload_time_iso_8601` date.
These represent different events. The corrected EDA labels this difference.

A discovery-date holdout can describe adaptation to newly discovered threats,
provided historical availability is established. It cannot establish release-time
generalization. Labels in the current manifest are retrospective; label-availability
timestamps at historical cutoffs are not presently recorded. Today’s source list
does not reconstruct which benign packages were available or regarded as clean
at those cutoffs.

Before a strict historical simulation, obtain trustworthy publication and label
availability metadata or explicitly describe a retrospective discovery-ordered
benchmark. Do not infer discovery delay or realistic operational availability from
these CSVs alone.

## Reproducibility evidence

- `reports/eda/archive_manifest.csv`: streamed SHA-256, sizes, normalized names,
  and four-byte format hints for every inventoried archive.
- `reports/eda/data_quality_run.json`: CSV hashes, invocation, Python/dependency
  versions, seed, local revision, and Git state.
- `environment.freeze.txt`: observed installed distribution versions. This is an
  environment inventory, not a tested portable installation lockfile.
- `reports/eda/pre_correction_snapshot/`: previous notebook, four EDA tables,
  four figures, and their hashes.

The existing requirements file is left untouched. It includes unrelated ROS
packages and does not fully specify the notebook environment. A minimal tested
research environment remains future implementation work; no dependencies were
installed for this audit.

## Remaining provenance questions

1. Independent corroboration and confidence for negative labels.
2. Publication and label-availability dates for historical simulation.
3. External campaign evidence and campaign annotation policy.
4. Acquisition attempt logs and source-list snapshots for the old benign run;
   the historical claim of 200 attempts cannot currently be reconstructed.
5. Completeness of the upstream sample population and collection coverage; do
   not interpret the available corpus as ecosystem prevalence.
