# Representative static source inspection

Date: 2026-11-05. Authoritative output: `source_review_v1/`.
Status: automated source inspection completed; behavioral interpretation and
independent campaign validation remain pending. This is not a detector evaluation.

## Implementation and execution

New files:

- `extract/inspect_source.py`: isolated worker reusing the unchanged
  `static-reader-v3` archive policy, with Python AST parsing and bounded lexical views.
- `extract/review_sources.py`: deterministic sample selection, hash validation,
  evidence reporting, and within-target sampled pair comparisons.
- `tests/test_source_inspection.py`: inert-source, selection, isolation, limit,
  output-protection, and evidence-integrity regressions.

Executed commands, both exit 0:

```bash
.venv/bin/python -B extract/review_sources.py --output reports/preprocessing/source_review_v1
.venv/bin/python -B -m unittest discover -s tests -v
```

All **41 tests passed**, no skips. Actual full-suite output is saved in
`results/logs/source_review_validation.txt`; a nonfatal pandas indexing-performance
warning appeared during the evidence check. The initial synthetic run passed eight
tests and deferred its corpus-output test until the corpus run existed.

All 51 selected archive hashes matched the preceding snapshot before and after
inspection. Selected/non-metadata/Python fingerprints were recomputed in memory
and matched the existing preprocessing results. All 2,664 raw archive hashes and
earlier audit outputs also passed the full regression suite. Input metadata and
code hashes remained unchanged during the run. Exact commands, versions, parameters,
source snapshots, timestamps, and CSV hashes are in `source_review_v1/run.json`.

No package code imported, executed, installed, or evaluated. No archives extracted
to disk. Base64/hex/marshal payloads were not decoded. Text decoding for static
inspection uses the existing reader policy. No raw member bodies, decoded payloads,
URLs, or string-literal values are persisted in these reports. No data dropped,
labels changed, models trained, dependencies installed, or Git commits made.

## Sample design and coverage

Selection was fixed from metadata before inspecting syntax:

- 14 fingerprint targets: cross-canonical non-metadata matches, and Python matches
  spanning canonical identities or legacy c80 IDs. Choose the lexical first record
  per canonical-name/c80 cell, capped at 12 records per target.
- The three largest legacy c80 components and the largest c95 component: earliest,
  median-position, and latest complete positive-text records, ordered by recorded
  date, canonical name, and record ID.
- Three presumed-benign controls selected by the same temporal-position rule.
- Global ceiling: 100 unique archives. No random seed is used; selection is deterministic.

The resulting 19 targets contain 55 target memberships and **51 unique archives**:
48 malicious and three presumed benign. There is overlap between targets. Every
inspected archive has complete selected-text coverage under the bounded policy;
partial archives remain outside this inspection sample, not relabeled or discarded.
This purposive sample is not representative of corpus or ecosystem prevalence.

There were **559 accepted non-metadata files**, of which **256 were Python**.
All 256 parsed successfully under Python 3.10; no AST node or signal cap was reached.
The 303 non-Python files contribute lexical views but have no language-semantic
inspection here. No failures/timeouts occurred among the selected archives.

## Static evidence: what it does and does not establish

Reports contain 464 syntax-level cues across the sample, including direct/aliased
process, network, decoding, dynamic-code, environment, and packaging API names;
write-mode literals; URL literals; and long base64-alphabet literals. These are
descriptive counts in a targeted sample, not maliciousness scores or prevalence.

Python is parsed into an AST only. Each reported cue has archive record ID, member
name, original raw-file SHA-256, line (one-based), and AST column offset (zero-based
UTF-8 byte offset). String literals and comments containing API spellings do not
become call-node cues. URL/encoding-alphabet literals are separate literal cues.

Import-alias resolution is syntactic. It does not resolve scopes, variable rebinding,
dynamic attributes, indirect calls, data/control flow, or runtime reachability.
Function bodies and unreachable branches can contain cues. Dynamic-code cues include
`compile`, which has legitimate uses. Pattern absence does not imply benignness.

The presumed-benign controls were `trello-api-wrapper`, `novaxvoice`, and
`nilmtk_s14pe`. The last contains dynamic-code, network, and write-mode cues.
That neither confirms a clean label nor proves maliciousness. It illustrates why
these cues cannot replace negative-label corroboration or manual source review.
Likewise, selected `just4testlm` representatives have no recognized cues; this
does not overturn their provider labels or establish absence of malicious behavior.

## Largest components: representation matters

| Legacy component | Sampled records | Mixed-text fivegram Jaccard range | Python-only range | Python excluding setup.py range |
|---|---:|---:|---:|---:|
| c80:0 (517 corpus records) | 3 | 0.564–0.584 | 0.761–0.770 | Missing: no qualifying shingles |
| c80:1 (81 records) | 3 | 0.518–0.584 | 0.805–0.906 | 0.938–1.000 |
| c80:16 (75 records) | 3 | 0.476–0.520 | 0.669–0.867 | 0.607–0.898 |
| c95:0 (515 records) | 3 | 0.564–0.584 | 0.761–0.770 | Missing: no qualifying shingles |

The c80:0 samples are `esqultracc`, `selfpywkillgui`, and `selfpyintpaypal`.
The c95:0 selection overlaps two of those and adds `selfpyverint`. All four unique
records have accepted Python code **only in setup.py**, each with a process-API
call cue as well as a packaging setup cue. Therefore, automatically dropping every
setup.py as boilerplate would erase relevant observed code. These cues still do
not prove execution or independently validate all 517 records as one campaign.

The c80:1 representatives (`adanbu`, `byteqs`, `zero123`) contain non-setup Python
network, decoding, and process-API cues. Their non-setup lexical similarity is high.
The c80:16 representatives (`babetmf`, `cryostar`, `uuss`) contain non-setup network
cues with more variable lexical similarity. This supports reviewing representation
and source scope, rather than assuming all high similarity is innocuous packaging.

## Exact matches versus lexical diagnostics

Every sampled record retained its previous raw-byte multiset fingerprints. This
reconfirms the selected-content matches, including `urllib`/`urlllib`, without
asserting whole-package identity or campaign attribution. Cross-package Python
targets include both cue-bearing and cue-free code; none were automatically
accepted as benign boilerplate or as campaign ground truth.

The three lexical views are mixed selected text excluding `PKG-INFO`/`METADATA`,
Python only, and Python excluding exact basename `setup.py`. Files are ordered by
canonical archive name and joined with newlines. The last view is a sensitivity
diagnostic, not a recommended exclusion rule.

Each view uses at most 100,000 characters and 10,000 tokens. Tokens follow
`[A-Za-z_][A-Za-z0-9_]+`, lowercase; one-character names and numeric literals are
omitted. Five-token shingles are hashed with SHA-256, then compared as sets using
Jaccard. File names, order-dependent joining, boilerplate, and prefix truncation can
affect scores. Token multiplicity is ignored; this is distinct from the exact
raw-file multiset fingerprints and from legacy TF-IDF cosine similarity.

There are 222 within-target pair/view rows. Eight scores are missing because at
least one view has no five-token shingles. Empty views are never assigned perfect
similarity. Three records (`tlask`, `rlask`, `nilmtk_s14pe`) hit the character-prefix
limit in all views; the first two also hit the token limit. Flags are recorded per
view and pair. Archive completeness and diagnostic-prefix completeness are different.
AST inspection covered full accepted Python files, independently of those prefixes.

These sampled pairs cannot recover the weakest bridges, graph diameters, all
cross-class leakage, or full within-component similarity distribution. They do
not verify the historical 72.4%/1.3%/0% cosine figures. No new threshold was selected,
TF-IDF fitted, similarity clusters regenerated, or final splits constructed.

## Output guide

- `selection.csv`, `target_summary.csv`: exact sample, membership, and eligibility.
- `archive_inspection.csv`: record-level status, hashes, and bounded cue counts.
- `file_inspection.csv`: file-hash evidence, parse status, and cap flags.
- `signal_evidence.csv`: fixed cue categories and file/line/column evidence.
- `view_coverage.csv`: prefix sizes, token counts, and truncation flags.
- `sampled_pairwise.csv`: per-target/per-view diagnostic values and missing reasons.
- `run.json`, `progress.log`, `code_snapshot/`: reproducibility and execution record.

## Decisions supported and remaining gates

1. Retain setup.py in candidate static representations; compare source scopes
   explicitly. Do not remove packaging files solely by filename.
2. Keep generic shared-file matches, lexical cue counts, and these sampled scores
   separate from confirmed duplicate/campaign annotations. No label changes follow.
3. Review high-priority cue-bearing and cue-free examples with independent evidence,
   especially presumed negatives. Establish historical label availability and an
   acquisition/negative-label policy before expanding the pilot.
4. Next implementation: full-corpus bounded representation and sparse pair/bridge
   diagnostics, with explicit treatment of partial files, boilerplate, and observation
   limits. Choose grouping rules before examining detector performance.
5. Training stays on hold until campaign/proxy definitions, negative labels, coverage
   policy, temporal splits, and current prior-art claims are defensible.
