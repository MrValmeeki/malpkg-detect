# Shared static reader: method and interpretation

Scope: static PyPI ZIP and TAR/gzip input; no package installation, execution,
filesystem extraction, or model training. Legacy `safe_reader.py` and its outputs
remain historical artifacts; this pipeline is implemented separately in
`extract/bounded_reader.py` and `extract/preprocess_static.py`.

## Policy

Both inventories use the same policy, detected archive format, and text allowlist.
The original 5,000,000-byte archive, 300,000-byte member, and 3,000,000-byte accepted
text limits are retained. Additional limits are 5,000 visible members, 2,000,000
ZIP directory bytes, 1,024 name characters, 30,000,000 expanded bytes, compression
ratio 200, 15 wall-clock seconds, 10 CPU seconds, and 512 MiB virtual memory per
archive worker. ZIP64, multidisk ZIPs, and noncanonical central-directory layouts
are unsupported. These are conservative processing choices, not maliciousness tests.

Each sample is read in a fresh Python subprocess with isolated import paths and
Linux resource limits. The parent enforces wall-clock timeout and kills a timed-out
worker. No archive content is imported, interpreted, compiled, or sent to a shell.
Workers open regular selected members in memory; no member is written to disk.
ZIP members use the dataset password. TAR is read sequentially, with a decompressed
stream budget that also charges skipped bodies and extended headers. Links,
devices, sparse files, unsafe paths, and duplicate canonical member names are
skipped and reported. Traversal continues past zero padding to include concatenated
TAR members; a strict TarInfo parser rejects invalid/truncated headers rather than
silently skipping them. TAR gzip trailers are checked by bounded draining, and a
standard zero-block TAR terminator is required.

ZIP preflight parses its bounded central directory before `zipfile` constructs
objects. The declared expanded-size ceiling covers all ZIP entries; actual selected
member reads remain individually bounded. The ZIP expanded-bytes-observed field
counts selected data actually read; the TAR field counts expanded stream bytes,
including headers/padding/skipped content. They are different observability measures
and must not be used as comparable predictive features.

Compression checks necessarily use format-specific observations: ZIP checks each
selected member's declared expansion/compressed-size ratio; gzip/TAR caps the
expanded stream at the lesser of 30 MB and 200 times the compressed archive size.
The common file/text/archive ceilings and allowlist are class-independent, but
these ratio/stream-accounting checks are not numerically identical across formats.
Their effect must be included in coverage sensitivity analyses before modeling.

Selection includes `.py`, `.txt`, `.cfg`, `.toml`, `.json`, `.md`, `.rst`, `.ini`,
`.yml`, `.yaml`, `.sh`, `.js`, and the existing special metadata/config filenames.
An over-limit selected member is skipped whole; it is never silently clipped to
a prefix. The accepted-text budget is allocated in archive member order, a
documented potential ordering bias. A full-coverage fingerprint is order-invariant;
a partial-coverage fingerprint may depend on which files fit first.

UTF-8 is decoded strictly first. Invalid sequences are replaced, counted, and
flagged. File hashes separately cover original bytes and decoded UTF-8 text.
Member names are stored as JSON-escaped strings (`name_json`), preserving control
characters visibly rather than placing them literally in report cells. Code,
text payloads, passwords from contents, and decoded document corpora are not
stored in the generated reports. Reports contain names, sizes, hashes, and counts.

## Fingerprints and duplicate candidates

The final reader policy is `static-reader-v3`; the unchanged fingerprint algorithm
uses the `static-reader-v1:raw-content-multiset` domain separator. Each fingerprint
is a domain-separated SHA-256 of a count-framed, sorted multiset
of raw accepted-file SHA-256 values. Multiplicity matters; filename, order, and
archive root directory do not. No whitespace, variable, newline, or code-semantic
normalization is performed.

- `selected_content_sha256`: all accepted selected files, including metadata.
- `source_content_sha256`: selected text excluding basenames `PKG-INFO` and
  `METADATA`; despite the short field name, this includes documentation/configuration.
- `python_content_sha256`: accepted `.py` files only.

Empty/no-character scopes are excluded from duplicate-group reports. Groups include
reader status and coverage flags. A matching fingerprint establishes matching
selected byte multisets only. It does not establish identical packages, malicious
behavior, shared attribution, or a campaign. Binary payloads, unsupported files,
oversized members, and omitted archives may differ. Python-only equality can be
caused by commonplace packaging scripts, especially in small packages.

`selected_text_complete` means the entire archive traversal finished and no selected
file or unsafe/ambiguous entry was omitted under this policy. It does not mean all
files were read or all behavior is observable. Limits/errors/timeouts are never
treated as benign labels. Fingerprints from incomplete runs/subsets are candidates
for review only and must not be silently used to collapse records.

## Output and reproducibility

The driver requires a **new** directory below `reports/preprocessing/` and refuses
existing directories. Each run records parameters, input CSV hashes, audit archive
manifest hash, code hashes, timestamps, progress, and output hashes. Archive hashes
must match the existing audit snapshot before reading and again after reading.
The source inventories and earlier audit are preserved. Source snapshots accompany
each validated run, and mid-run source changes cause the run to fail. Interrupted/failed runs
are not complete datasets. Consult the final run report for authoritative paths,
observed counts, command exit status, and regression outcomes.

No model features, new similarity clusters, final split assignments, or expanded
benign acquisitions are generated by this stage. Content fingerprint review and
cluster validation precede any new partitioning.

## Reproduction

Run from the repository root using the existing environment:

```bash
.venv/bin/python -B -m unittest discover -s tests -p test_bounded_reader.py -v
.venv/bin/python -B extract/preprocess_static.py --output reports/preprocessing/NEW_RUN_NAME
.venv/bin/python -B -m unittest discover -s tests -v
```

Choose a new run name; do not reuse or delete an existing run. The corpus-output
regression test targets the recorded final run `static_v3_final`; point its `RUN`
constant at a deliberately selected replacement only when reviewing a new run.
The older tests also validate the earlier audit snapshot and EDA outputs.

The `static_v1`, `static_v1_validated`, and `static_v2_validated` directories are
superseded development passes. Their source snapshots and SUPERSEDED.md files
explain the successive embedded-NUL, concatenated-TAR, and corrupt-header fixes.
Their directory names do not establish validation. Use only `static_v3_final`
with the final validation log for this stage's reported results.
