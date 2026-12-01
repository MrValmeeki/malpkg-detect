# Full-corpus bounded lexical similarity diagnostics

Date: 2026-11-11. Authoritative run: `similarity_review_v1/`, status complete,
command exit 0. All 2,664 archives matched baseline hashes, three content
fingerprints, reader statuses, and selected-text completeness.

## Verified results

| View | Graph-eligible records | Observed pairs >= 0.5 | Components at 0.5 / 0.8 / 0.95 | Largest component at 0.5 / 0.8 / 0.95 | Bridges at 0.5 / 0.8 / 0.95 |
|---|---:|---:|---|---|---|
| Mixed | 2,270 | 145,147 | 689 / 1,759 / 2,102 | 517 / 63 / 18 | 128 / 154 / 80 |
| Python | 2,238 | 150,613 | 507 / 816 / 1,795 | 517 / 347 / 63 | 78 / 154 / 91 |
| Python excluding setup.py | 1,157 | 12,346 | 355 / 451 / 605 | 87 / 81 / 64 | 38 / 44 / 50 |

Observed pair counts include ineligible observations; component and bridge counts
use eligible records only. All thresholds use Jaccard, not legacy cosine.
No cross-class observed pair reaches 0.5 in any view. This does not establish
independence below that threshold, for missing scopes, or under other representations.
It does not corroborate negative labels. View character-prefix caps affect 254,
243, and 231 records respectively; token caps affect 119, 95, and 94 records.
Flags overlap. The 1,157-record setup-excluding graph has a substantially different
eligible population, so its smaller components are not a controlled demonstration
that setup.py is boilerplate. The prior source review found cue-bearing setup.py.

Representation sensitivity is substantial: at 0.8 the largest mixed-text component
is 63 records while the Python component is 347. Neither is a confirmed campaign.
Review bridge endpoints and large-component content with independent evidence
before deciding grouping rules; a graph without bridges can still chain weak links.

Full regression command exited 0: **47 tests passed, no skips**. Actual log from
the repository root: `results/logs/similarity_review_validation.txt`.
Checks include exhaustive-versus-
sparse synthetic scores, empty views, >127 intersections, cycles/chains/isolates,
nonrecursive large graphs, output protection, corpus coverage and output hashes,
and all preceding raw-data integrity and static-reader tests.

## Method

`extract/review_similarity.py` reuses the unchanged isolated source-inspection
worker and static-reader-v3 limits. Package code is never executed, imported,
installed, or evaluated, and archive members are never extracted to disk. AST
inspection runs inside the existing worker but this driver retains only coverage
and lexical signatures, not its source cues or raw text. Archives are checked
against audited SHA-256 values before and after reading. All three raw-content
fingerprints and reader coverage must match the preceding authoritative run.

The mixed, Python, and Python-excluding-setup.py views use the exact same
lowercased five-token SHA-256 shingle sets as the representative source review:
100,000 characters and 10,000 tokens per view. Files are ordered by canonical
member name. The setup.py exclusion is a sensitivity diagnostic; setup.py remains
in the other two views. Prefix limits can change similarity and are explicit.

Binary sparse int32 incidence matrices yield exact set intersections in blocks of
32 rows. Jaccard is intersection divided by union; no IDF is fitted, no hash-space
bucket projection or approximate neighbor search is used, and no dense corpus-wide
pairwise matrix is allocated. Shared tokens cannot overflow an int8 accumulator.
All observed pairs with Jaccard >= 0.5 are saved, including partial or truncated
observations. Absent pairs are either below 0.5 or unmeasurable because a view is
empty/short; they must not all be interpreted as zero similarity. Coverage tables
distinguish these cases. Hash collision risk is that of SHA-256.

Graphs at 0.5, 0.8, and 0.95 include only nonempty, untruncated views from archives
with complete selected-text coverage. Every eligible vertex is retained, including
isolates. These thresholds are diagnostic sensitivity settings, not validated
campaign or split thresholds. These graphs deliberately omit partial observations;
they do not establish safe split constraints through omitted records. Identity and
exact-content constraints from prior reports remain separate and must be considered
across all records before restricting any future evaluation cohort.

Iterative Tarjan traversal reports actual graph bridges: removing one disconnects
its current component. Bridges are lexical review priorities, not proof that either
endpoint is mislabeled or belongs to a different campaign. Dense components can
chain without containing any individual cut edge. These diagnostics neither recover
legacy cosine edges nor validate historical leakage percentages. `same_c80` compares
existing group membership only, not a legacy direct edge.

## Artifacts and reproducibility

- `archive_coverage.csv`: all archive statuses and selected-text completeness.
- `view_coverage.csv`: prefix counts, truncation, shingle counts, graph eligibility.
- `signatures.jsonl.gz`: hashed bounded signatures only; no source bodies.
- `mixed_edges.csv`, `python_edges.csv`, `python_without_setup_edges.csv`: observed
  pairs >= 0.5, eligibility, cross-class and canonical/legacy identity diagnostics.
- `components.csv`, `bridges.csv`: graph membership and cut edges at each threshold.
- `run.json`, `progress.log`, `code_snapshot/`: command, parameters, hashes, status.

No random selection is used. Existing environment includes SciPy 1.15.3. Commands:

```bash
.venv/bin/python -B extract/review_similarity.py --output reports/preprocessing/similarity_review_v1
.venv/bin/python -B -m unittest discover -s tests -v
```

Choose a new output directory for reproduction. Existing runs are protected.
No labels, raw data, prior reports, legacy groups, or evaluation splits are changed.
Training remains on hold pending negative-label corroboration, historical label
availability, independent campaign evidence, final coverage/split policy, and
current prior-art review. Lexical agreement alone resolves none of those gates.
