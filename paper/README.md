# Paper

| File | Contents |
|---|---|
| `MalPkg_IEEE_Paper.pdf` | Compiled paper (IEEE conference format) |
| `main.tex` | LaTeX source, using the IEEEtran conference class |
| `refs.bib` | Bibliography |
| `figures/` | Figures used in the paper, including `fig_safescan.pdf` (terminal output of safe-scan) |
| `scripts/make_figures.py` | Regenerates the PDF figures from the recorded results in `results/` |

To compile, upload `main.tex`, `refs.bib` and `figures/` to Overleaf, or run `pdflatex` → `bibtex` → `pdflatex` ×2.

All numbers in the paper come from `results/extension_report_v1/` and `results/extension_v1/`. You can print them with
`python code/eval/show_metrics.py --run extension`.
