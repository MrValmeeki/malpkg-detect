# Journal manuscript

"Does Active Learning Help Malicious-Package Detectors Adapt to New Attack Families? A Re-evaluation on PyPI"

| File | Contents |
|---|---|
| `MalPkg_Journal_IEEE.pdf` | Compiled manuscript, IEEE journal layout (`main.tex`, IEEEtran) |
| `MalPkg_Journal_Elsevier.pdf` | Same manuscript in the Elsevier layout (`main_elsevier.tex`, elsarticle) for Computers & Security / JSS |
| `sections/` | Text shared by both versions (abstracts, sections, highlights, declarations) |
| `figures/` | Figures; `code/eval/make_figures_v3.py` regenerates the v3 figures from `results/` |
| `refs.bib`, `guarddog_numbers.tex` | Bibliography and GuardDog result text |

Compile with `pdflatex main.tex` → `bibtex main` → `pdflatex` ×2 (likewise for `main_elsevier.tex`), or upload the folder to Overleaf.

Every number comes from the result files in `results/extension_v3*` and `results/reports/extension_v3/`;
the commands that produce them are listed in `EXTENSION_V3.md` at the repository root.
