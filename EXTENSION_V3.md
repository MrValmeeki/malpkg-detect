# Extension v3 (journal version): how to reproduce

This adds a larger clean population, more attack families, low-FPR operating points, more query
strategies and more baselines on top of the conference study. The conference (v1) pipeline is
unchanged and still reproduces bit-for-bit.

All steps are static: no package is installed, imported or executed. Run them only in an isolated
research environment.

## 0. Layout note

The scripts expect `code/data`, `code/results` and `code/reports` to be real folders (with the
top-level `data/` and `results/` as links into `code/`), because the output-folder checks compare
resolved paths. The original repository had the links the other way round, which makes
`review_similarity.py` refuse to write.

## 1. Reproduce the conference results (RQ1)

```bash
cd code && source .venv/bin/activate
# raw archives: DataDog dataset at commit 6bb9b630... under code/data/malicious-software-packages-dataset,
# controls re-downloaded from the URLs and SHA-256 digests in reports/extension_v1/*/inventory.csv
python extract/review_similarity.py --output reports/preprocessing/similarity_regen      # then copy signatures.jsonl.gz
python extract/preprocess_extension.py --output reports/extension_v1/preprocessing_regen  # OSV answers can be replayed from preprocessing_v2/osv_response_*.json
python eval/prepare_extension.py
python eval/run_extension.py
```

Result on 2026-12-05: `index.csv`, `split_summary.csv`, `target_feasibility.csv`, `code_edges.csv`,
`view_coverage.csv`, `mixed_edges.csv` and the preprocessing `coverage.csv` are byte-identical to the
recorded ones, and all 1,880 rows of `metrics.csv` match to within 1.1e-16. Only the gzip headers of
the two `signatures.jsonl.gz` files differ (timestamps), so their recorded hashes were updated.

## 2. Extension v3

```bash
python extract/collect_controls_v3.py            # 14,000 uniformly sampled PyPI projects -> 3,000 historical + 3,000 recent sdists
python extract/preprocess_controls_v3.py         # bounded reading, same eligibility rules
python eval/run_guarddog_v3.py --records reports/extension_v3/records_guarddog_needed.csv \
       --output reports/extension_v3/guarddog_scores.csv     # rule baseline (needs `pip install guarddog`)
python eval/run_extension_v3.py --shard 0/2 --output results/extension_v3_s0 &
python eval/run_extension_v3.py --shard 1/2 --output results/extension_v3_s1 &
python eval/merge_extension_v3.py                # merges the shards into results/extension_v3
python eval/guarddog_eval_v3.py                  # GuardDog metrics on the same splits
python eval/report_extension_v3.py               # tables, tests and figures -> results/extension_v3_report
```

## 3. Pretrained code-model baseline (needs a GPU and HuggingFace access)

```bash
pip install torch transformers
python eval/codemodel_baseline_v3.py --model microsoft/unixcoder-base --device cuda
python eval/codemodel_baseline_v3.py --model microsoft/codebert-base --device cuda
```

It reuses the v3 splits and the label sets acquired by random and diversity sampling, and runs
uncertainty sampling in embedding space. Outputs go to `results/extension_v3_codemodel/`.

## 4. Additions after the handover (2026-12-08)

This working copy uses the flat layout (`extract/`, `eval/`, `results/`, `reports/` at the repository root),
so run the commands below from the repository root instead of `code/`.

**Environment.** Ubuntu 26.04 ships only Python 3.14, so the 3.10 venv was rebuilt with uv:

```bash
uv python install 3.10 && uv venv --python 3.10 .venv && uv pip install --python .venv/bin/python -r requirements.txt
```

**Re-download the exact v3 clean controls.** `collect_controls_v3.py` samples from the live PyPI index,
which changes daily, so re-running it selects different packages. This script instead fetches the
6,000 archives listed in `reports/extension_v3/controls_inventory.csv` and verifies each SHA-256
(about 0.94 GB; only files.pythonhosted.org is contacted). It skips files already present, so it can be re-run.

```bash
python extract/redownload_controls_v3.py --workers 2     # -> data/extension_v3/controls/, reports/extension_v3/controls_local_paths.csv
```

**Hand-crafted-feature baseline (Amalfi/MalGuard-style).** About 30 interpretable static features per
package (sensitive-API call counts by category overall and inside setup.py, URL and long base64
literals, write-mode open() calls, file/AST/size statistics) taken from the hash-pinned isolated
inspector; random forest and logistic regression on the same splits, label sets, thresholds and metrics.

```bash
python extract/handcrafted_features_v3.py               # incremental; re-run after more archives arrive
python eval/handcrafted_baseline_v3.py --run ablation   # 565 conference controls (data already local)
python eval/handcrafted_baseline_v3.py --run extension_v3   # full uniform population (needs the re-download)
```

**Live (prospective) test.** Polls PyPI's two RSS feeds, scans each new source distribution with the
shipped detector, keeps only hashes and scores (the archive is deleted), and later records whether the
release was removed from PyPI or received an OSV `MAL-` advisory. Run on an isolated machine for 4-8 weeks:

```bash
# crontab -e
*/30 * * * *  cd /path/to/malpkg-detect && .venv/bin/python -B eval/live_test_v3.py collect
15 3 * * *    cd /path/to/malpkg-detect && .venv/bin/python -B eval/live_test_v3.py followup
# at the end
.venv/bin/python -B eval/live_test_v3.py summary
```

**Code-model baseline.** `codemodel_baseline_v3.py` now prefers the local re-downloaded control paths.
It needs `torch` and `transformers` and the model weights from HuggingFace.

### 4.x Hand-crafted baseline, full run (2026-12-10)

All 6,000 controls re-downloaded and hash-verified (`controls_local_paths.csv`: 5,987 downloaded, 13 already present);
hand-crafted features for all 7,152 records (`handcrafted_features_runs.jsonl`, 0 failures).

```bash
python -B eval/handcrafted_baseline_v3.py --run extension_v3 --jobs 10                      # results/extension_v3_handcrafted
python -B eval/handcrafted_baseline_v3.py --run extension_v3 --features nosize --jobs 10     # results/extension_v3_handcrafted_nosize
python -B eval/handcrafted_baseline_v3.py --run ablation --features nosize --jobs 10         # results/extension_v3_ablation_handcrafted_nosize
```

`--features nosize` drops n_files, n_python_files, python_chars, ast_nodes, parse_failures, signals_truncated (24 features left).
Family-mean target recall at 1% FPR (frozen / random@100 / diversity@100 / all-pool):
hand-crafted RF 0.670 / 0.732 / 0.714 / 0.901; RF no size 0.517 / 0.612 / 0.534 / 0.804;
hand-crafted LR 0.653 / 0.642 / 0.652 / 0.720 (shingle LR 0.514 / 0.589 / 0.617 / 0.930).
Reported in the paper as Table `tab:handcrafted` (Results, RQ2) with the size caveat; GuardDog "more than any learned model"
claims were narrowed to "shingle-based model".

### 4.y Optional variants and rebuilt signatures (2026-12-10)

`controls_signatures.jsonl.gz` was not in the handover; it is rebuilt from the local archives without touching the
recorded coverage, and every row is checked against `controls_coverage.csv` (6,000 records, 4,428 eligible, 0 mismatches):

```bash
python -B extract/rebuild_control_signatures_v3.py --workers 3   # reports/extension_v3/controls_signatures.jsonl.gz (674 MB, not in Git)
python -B eval/optional_v3.py --jobs 3                            # results/extension_v3_optional/{metrics,calibration}.csv
```

`optional_v3.py` first rebuilds the 16-bit logistic model and aborts unless it reproduces the recorded logreg metrics
(620/620 rows, max |diff| 1.1e-16). Family means, target recall at 1% FPR: 20-bit 0.522 / 0.608 / 0.622 / 0.954
(frozen / random / diversity / all-pool; 16-bit 0.514 / 0.589 / 0.617 / 0.930); self-training 0.587 (from frozen) and
0.682 (on random@100), with realised FPR 1.4% / 1.6%; calibration ECE 0.14 raw, 0.07 Platt or isotonic.

Live test checked end to end on 5 new releases (collect, followup, summary). Code model: CPU run in a separate venv:

```bash
uv venv .venv-codemodel --python 3.10 && VIRTUAL_ENV=.venv-codemodel uv pip install -r requirements.txt \
  && VIRTUAL_ENV=.venv-codemodel uv pip install "torch>=2.6" --index-url https://download.pytorch.org/whl/cpu \
  && VIRTUAL_ENV=.venv-codemodel uv pip install "transformers>=4.46,<5"
.venv-codemodel/bin/python -B eval/codemodel_baseline_v3.py --model microsoft/unixcoder-base --device cpu
```

### 4.z UniXcoder baseline, full run (2026-12-10/11)

Command (CPU, about 2 h 25 min on the laptop; started 22:12 IST, metrics written 00:36 IST):

```bash
.venv-codemodel/bin/python -B eval/codemodel_baseline_v3.py --model microsoft/unixcoder-base --device cpu
```

Outputs:
- `results/extension_v3_codemodel/microsoft__unixcoder-base/metrics.csv` (775 rows = 155 scenarios × 5 strategies; sha256 prefix 88f2a5a50f0ab392).
- `embeddings.npz` (7,152 × 768; not pushed).

Scenario counts (records, positives, target records) match `results/extension_v3/metrics.csv` exactly.

Family means, target recall at the 1% FPR threshold:

| Setting | Recall |
|---|---|
| Frozen | 0.730 |
| Random@100 | 0.745 |
| Diversity@100 | 0.730 |
| Uncertainty@100 (in embedding space) | 0.788 |
| All pool | 0.847 |

At the 10% FPR threshold: 0.827 frozen, 0.878 uncertainty@100. Realised FPR at the 1% threshold: 0.8% frozen.

Wilcoxon tests over 31 families:
- Frozen, against shingle LR 0.514: p = 0.005 (15 better, 1 worse).
- Frozen, against linear SVM 0.611: p = 0.10.
- Frozen, against the hand-crafted forest 0.670: p = 0.080.
- All pool, against LR 0.930: p = 0.068.
- All pool, against SVM 0.969: p = 0.018.
- Uncertainty against frozen: +0.058, p = 0.11.

These numbers are in the paper: Table `tab:handcrafted`, the RQ2 paragraph "Pretrained code model", and the method, discussion, threats, abstract and conclusion.

### 4.w Faculty corrections before submission (2026-12-11)

- **Figure 2:** `paper_v3/scripts/make_pipeline_figure.py` regenerates `fig_pipeline.pdf` with the v3 loop: batches of 10 up to 100 labels, both thresholds re-selected.
- **Friedman p in Fig. 4b:**
  - `eval/make_figures_v3.py` now prints p with three decimals (0.065).
  - The removed style helper was replaced by a small local style (sizes, spines, panel letters).
  - Only `fig_v3_main` was regenerated. `fig_v3_models` and `fig_v3_pool_ablation` are unchanged.
- **Trailing space in a family name:** `eval/report_extension_v3.py` strips target names in `per_target.csv`, where the name was `"2025-02-tiksing "`.
  - The report was re-run into a temporary folder. Every other report file is byte-identical to the recorded one, so only `per_target.csv` was replaced.
  - The trailing space remains in the upstream run files (`results/extension_v3/*.csv`). They were not rewritten, so their manifest hashes stay valid.
- **Precision definition:** it uses recall on all malicious evaluation records (`fpr01_recall`, not target recall) with the realised FPR, computed per scenario and then averaged. See `run_extension_v3.operating_metrics`.
