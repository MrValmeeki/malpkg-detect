# MalPkg: catching malicious packages before you install them

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25076256.svg)](https://doi.org/10.5281/zenodo.25076256)

**Label-efficient adaptation of malicious package detectors to emerging attack campaigns in PyPI and npm via active learning**

Team: Atharv Babu (BL.EN.U4RAE24065) and Rajuri Pranav (BL.EN.U4RAE24046)

## What the project does

Malicious packages on PyPI (Python) and npm (JavaScript) can run code the moment they are installed.
Attackers release them in waves called *campaigns*, so a detector trained on older attacks can miss a new one.

This project does three things:

1. **Detects malicious packages without running them.** A bounded, in-memory static reader opens a package
   archive, never installs, extracts or executes it, and turns the code into TF-IDF-weighted, hashed
   five-token shingle features (65,536 columns). A logistic-regression model (SGD) scores the package, and a
   threshold chosen on validation data (at most 10% false alarms) decides *flag*, *no flag* or *abstain*.
2. **Studies active learning for new campaigns.** When a new campaign appears, which few packages should an
   analyst label? We compare random, uncertainty, diversity and hybrid selection under the same 50-label
   budget on 7 held-out PyPI campaigns (5 seeds each) and 5 npm scenarios. Splits are leakage-controlled:
   near-duplicates are grouped, splits are time-ordered, and every label query costs budget.
3. **Ships tools.** A desktop app, a JSON command-line scanner, and `safe-scan`, which checks a package and its
   dependencies before `pip` or `npm` installs them.

## Repository layout

| Folder / file | Contents |
|---|---|
| `README.md` | This file |
| `PROJECT_INFO.docx` | Filled-in project information form |
| `requirements.txt` | Python libraries used |
| `code/` | All `.py` files and the notebook: `extract/` (safe reader, data collection), `models/` (detector), `eval/` (experiments and reports), `cli/` (app, scanner, safe-scan), `tests/`, `notebooks/` |
| `data/` | Small data samples (inventories) and `DATASETS.md` with links to the full datasets |
| `results/` | Metric tables, learning curves, figures, logs, screenshots; `results/reports/` holds data-quality, provenance and preprocessing evidence |
| `paper/` | Draft paper (added separately) |
| `paper_journal/` | Journal manuscript (v3 re-evaluation): LaTeX source and PDFs in IEEE and Elsevier layouts |
| `EXTENSION_V3.md` | Commands, parameters and outputs of the v3 re-evaluation |
| `CITATION.cff` | How to cite this repository |
| `slides/` | Presentation (`.pptx` and `.pdf`) |

`code/data`, `code/results` and `code/reports` are links to the top-level folders, so the scripts find their
inputs. Clone the repository with Git (not as a ZIP on Windows) to keep these links.

## Install

Python 3.10 on Linux (tested on Ubuntu 22.04). The desktop app also needs the OS package `python3-tk`.

```bash
python3 -m venv code/.venv
source code/.venv/bin/activate
pip install -r requirements.txt
```

## Run

Show the main results (reads the recorded result files and checks their SHA-256 hashes):

```bash
python code/eval/show_metrics.py --run extension   # main study: 7 PyPI campaigns + npm
python code/eval/show_metrics.py --run pilot       # earlier pilot study
```

Scan a package archive (static only, nothing is installed or run):

```bash
python code/cli/detect.py path/to/package.tar.gz            # JSON result
python code/cli/detect.py --ecosystem npm path/to/pkg.tgz   # npm package
./code/launch_app.sh                                        # desktop app
./code/safe-scan pip install six                            # scan before installing
```

Run the automated tests with `python -m unittest discover -s code/tests` from inside the virtual environment.
Six tests need `code/.venv` to exist, so create it as shown above. A handful of tests also need the raw
archives or large intermediate files (over 25 MB) that are not in this repository, so those tests fail with
`FileNotFoundError`.

### Reproducing the experiments from scratch

The raw package archives are **not** in this repository. They are live malware, and they are far over the 25 MB limit.
`data/DATASETS.md` lists every source with a link and the exact frozen commit.

The pipeline entry points, in order, are:
1. `code/extract/collect_extension.py` and `code/extract/collect_historical_controls.py` download the data.
2. `code/extract/preprocess_extension.py` runs the safe static reading.
3. `code/eval/prepare_extension.py` builds the splits.
4. `code/eval/run_extension.py` runs the experiments.
5. `code/eval/report_extension.py` writes the tables and curves.

Every run writes a `run.json` manifest with its seeds, parameters and output hashes. Only use these scripts in an
isolated research environment, and never install or run the downloaded packages.

## Main results (v1 pilot)

Recall on the new (held-out) PyPI campaign after 50 added labels. These are means over 7 campaigns × 5 seeds,
from `results/extension_report_v1/final_comparison.csv`:

| Strategy | New-campaign recall | Overall recall | False-positive rate |
|---|---|---|---|
| **Diversity** | **99.3%** | 81.2% | 4.1% |
| Random | 76.0% | 81.6% | 5.4% |
| Hybrid | 74.9% | 81.4% | 6.1% |
| Uncertainty | 70.7% | 81.3% | 6.5% |
| Frozen (no new labels) | 69.9% | 80.2% | 7.0% |
| Naive Bayes baseline | 50.2% | 53.0% | 2.3% |
| All-pool reference | 99.8% | 84.0% | 3.6% |

- Diversity − random = +23.3 points, with a descriptive 95% bootstrap interval of [0.0, 51.4] over 7 campaigns.
  Most of the gain comes from 2 of the 7 campaigns.
- npm (no campaign labels): no strategy is clearly better. Random reaches 68.4% recall at a 10.6% false-positive
  rate, and Naive Bayes reaches 67.7% at 6.9%.

**Limitations:**
- Clean controls are *presumed* clean, not proven clean.
- The clean test sets are small (54 per PyPI scenario).
- The model reads code as text, so it does not observe behaviour.

## Journal re-evaluation (v3)

The pilot results above use a small curated clean set. The journal manuscript in `paper_journal/` re-evaluates
the same question on PyPI only (npm was dropped because it has no family ground truth):

- 4,988 presumed-clean packages, 4,428 of them drawn uniformly from the PyPI index;
- 31 attack families first seen after June 2024, each held out in turn, 5 seeds each (155 scenarios);
- thresholds chosen on validation data at 1% and 10% false-positive rate;
- family-level Wilcoxon and Friedman tests.

Target-family recall at the 1% FPR threshold, mean over 31 families (from `results/extension_v3*`):

| Model | Frozen | Random, 100 labels | Diversity, 100 labels | All pool labelled |
|---|---|---|---|---|
| Shingles, logistic regression | 0.514 | 0.589 | 0.617 | 0.930 |
| Shingles, linear SVM | 0.611 | 0.706 | 0.710 | 0.969 |
| Hand-crafted features, random forest | 0.670 | 0.732 | 0.714 | 0.901 |
| Hand-crafted, random forest, no size features | 0.517 | 0.612 | 0.534 | 0.804 |
| UniXcoder embeddings, logistic regression | 0.730 | 0.745 | 0.730 | 0.847 |
| GuardDog rules (frozen) | 0.663 | – | – | – |

- 100 labels help modestly. No query strategy is reliably better than another (Friedman p = 0.065), and
  diversity sampling ranks sixth of seven.
- The pilot's diversity advantage returns only when the adaptation pool is mostly malicious, as with the small
  curated clean set (pool-composition ablation).
- The hand-crafted forest's advantage comes mostly from package size.
- Frozen UniXcoder embeddings are the best detector without labels but gain little from 100 labels.

Every run writes a `run.json` manifest; `EXTENSION_V3.md` lists the commands.

