# Shared static preprocessing: final coverage and duplicate candidates

Date: 2026-11-05. Authoritative run: `static_v3_final/`, policy `static-reader-v3`.
No package code executed, no archive extracted, no model trained, and no raw
archive or existing data CSV modified. Legacy reader and clustering scripts were
not changed or rerun. No dependency installed or Git commit made.

## Execution and evidence

Final corpus command (exit 0):

```bash
.venv/bin/python -B extract/preprocess_static.py --output reports/preprocessing/static_v3_final
```

Final validation command (exit 0, **24 tests passed**, no skips):

```bash
.venv/bin/python -B -m unittest discover -s tests -v
```

Actual validation output is retained in `results/logs/static_reader_validation.txt`.
The corpus processed **2,664 archives and 73,303 visible member records**. Input
archive hashes matched the prior audit before and after reads; the full test suite
also rechecked all archive hashes and the earlier audit/EDA inputs. Final CSV,
code, and source-snapshot hashes passed validation, and fingerprints were recomputed
from the member reports. Existing-output guards were verified.

`static_v3_final/run.json` contains the exact command, limits, timestamps, code
hashes, source CSV hashes, audit manifest hash, archive-integrity flags, and output
hashes. `progress.log` retains progress and the final status summary. The complete
method and its limitations are in `STATIC_READER_METHOD.md`.

## Coverage

`status=ok` means traversal completed, not that every selected file was read.
There were 2,617 ok traversals, 47 limit stops, and no errors, worker failures,
or wall-clock timeouts in this corpus run.

| Mutually exclusive outcome | Malicious | Presumed benign |
|---|---:|---:|
| Positive non-metadata text, complete selected-text coverage | 2,368 | 119 |
| Positive non-metadata text, partial selected-text coverage | 87 | 15 |
| No non-directory members | 28 | 0 |
| Archive exceeds 5 MB policy | 44 | 0 |
| Declared expanded size exceeds 30 MB policy | 3 | 0 |
| Total | 2,530 | 134 |

Thus 2,455 malicious and 134 presumed-benign archives yield non-metadata text.
2,378 malicious and 133 presumed-benign archives yield positive accepted Python
text. Readability is neither maliciousness nor negative-label confirmation.

The three additional size exclusions relative to the legacy clustering input are
`spellcheckers` versions `1.3.0`, `1.4.0`, and `1.5.0`. Their small ZIP sizes do not
bound declared expansion. The policy was not relaxed to recover them.

Compromised-library coverage remains 14 of 28 records; all 14 exclusions hit the
archive-size ceiling. Of the 14 readable records, nine have partial selected-text
coverage: **only five of all 28 compromised-library records have complete coverage
under this policy**. Malicious-intent coverage has 2,469 completed traversals
and 33 size-limit stops, with the 28 empty/directory-only archives among completed
traversals. Category/source selection effects must be reported in any later study.

Member-level omissions:

| Member outcome | Malicious | Presumed benign |
|---|---:|---:|
| Accepted selected files | 30,463 | 9,167 |
| Selected file over 300 KB | 90 | 16 |
| Selected file omitted by 3 MB accepted-text budget | 4 | 2,990 |
| Special/link entries skipped | 0 | 2 |
| Other extensions outside the allowlist | 5,225 | 1,891 |

These are file counts, not package counts. The many benign text-budget omissions
are concentrated in 15 partially observed archives. Different archive ordering can
affect the accepted subset. Invalid UTF-8 occurred in 33 malicious file reads and
zero benign file reads; replacement counts and original byte hashes are retained.

## Exact-content candidates

Fingerprints ignore wrapper filenames, member names, and order, but preserve the
multiset of accepted raw file bytes, including multiplicity. They do not normalize
code semantics. Empty/no-character scopes are not grouped.

| Fingerprint scope | Matching groups | Archive memberships |
|---|---:|---:|
| All selected text, including metadata | 13 | 26 |
| Selected non-metadata text | 36 | 104 |
| Python files only | 49 | 174 |

All these groups are within the malicious inventory; none span the two classes.
Some contain partial reads: inspect `reader_status` and `selected_text_complete`
before interpreting a match. Even a complete selected-text match does not prove
an identical whole package: binaries, unsupported extensions, and omitted material
may differ. Python-only matches may reflect ordinary packaging code.

There are 2,245 nonempty file-hash groups shared by multiple archives; **11 span
the classes**. That can reflect shared legitimate code or documentation and does
not, by itself, establish contradictory labels or malicious campaigns. Conversely,
absence of full-scope cross-class matches does not establish leakage-free splits.

No record was dropped, merged, relabeled, or assigned a campaign by this stage.
Do not use every shared file as a grouping edge: ubiquitous files can collapse
unrelated packages into giant components.

## Files to inspect

- `static_v3_final/coverage.csv`: one row per archive; identities, hashes, statuses,
  coverage flags, source/Python counts, and three content fingerprints.
- `static_v3_final/members.csv`: accepted/skipped member outcomes, JSON-escaped
  names, sizes, decoding flags, and file hashes. No member payload text is stored.
- `static_v3_final/content_duplicate_groups.csv`: repeated fingerprints with
  coverage flags and record IDs for joining to coverage.
- `static_v3_final/shared_file_hashes.csv`: nonempty hashes shared across archives;
  join the hash to members.csv to inspect individual memberships.
- `static_v3_final/coverage_summary.csv`: category/status/stop-reason counts.
- `static_v3_final/code_snapshot/`: exact reader and driver used in this run.

## Development and limitations

Three earlier passes completed with exit 0 and are retained as superseded evidence,
not approved experiment inputs. Synthetic regressions exposed embedded-NUL ZIP
name shortening, early termination on concatenated TARs, and invalid-header
suppression when scanning past TAR padding. The final reader addresses all three.
Their SUPERSEDED.md files and source snapshots retain the differences. The initial
special-member fixture test also failed because the fixture builder treated TAR
type constants as byte payloads; the fixture was corrected before corpus processing.

Resource limits and coverage flags constrain static observation, not package
behavior. ZIP/TAR expansion accounting differs as documented in the method note.
No campaign validation, temporal label-availability reconstruction, new similarity
clustering, or final split construction has occurred. The presumed negatives still
require a defensible label and sampling policy.

## Next milestone

Review exact-content candidates alongside canonical package identity and existing
similarity groups. Distinguish repeated releases, package-name aliases, packaging
boilerplate, and payload similarity. Then evaluate group-size/chaining sensitivity
before defining leakage-control groups. Decide how partial/unsupported archives
will be handled and reported before creating any training/evaluation split.
