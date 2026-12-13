# Journal manuscript

"Does Active Learning Help Malicious-Package Detectors Adapt to New Attack Families? A Re-evaluation on PyPI"

| File | Contents |
|---|---|
| `MalPkg_Journal_IEEE.pdf` | Compiled manuscript, IEEE journal layout (`main.tex`, IEEEtran) |
| `MalPkg_Journal_IEEEAccess.pdf` | Same manuscript in the IEEE Access layout (`main_access.tex`, ieeeaccess class) |
| `MalPkg_Journal_IEEEAccess_review.docx` | Word copy of the IEEE Access version for review and comments (pandoc conversion, `scripts/build_docx.sh`); the LaTeX build is authoritative |
| `MalPkg_Journal_Manuscript.docx` | Word manuscript in the co-author's two-column IEEE Word layout (`scripts/build_docx_faculty.sh`) |
| `figures/graphical_abstract_full.png` | Detailed graphical abstract (`scripts/make_graphical_abstract_full.py`); caption in `graphical_abstract/caption.pdf` |
| `figures/gagraphic.png` | Graphical abstract (660 x 295 px; caption in `figures/gagraphic_caption.txt`; `scripts/make_graphical_abstract.py`) |
| `MalPkg_Journal_Elsevier.pdf` | Same manuscript in the Elsevier layout (`main_elsevier.tex`, elsarticle) for Computers & Security / JSS |
| `sections/` | Text shared by both versions (abstracts, sections, highlights, declarations) |
| `figures/` | Figures; `code/eval/make_figures_v3.py` regenerates the v3 figures from `results/` |
| `refs.bib`, `guarddog_numbers.tex` | Bibliography and GuardDog result text |

The IEEE Access class and its fonts are not redistributed here: download the official template from
https://ieeeaccess.ieee.org/authors/preparing-your-article/ and copy its `.cls`, `.sty`, font, map and logo files
into `ieeeaccess_template/` (or next to `main_access.tex`); `scripts/build_access.sh` then assembles an upload folder.

Compile with `pdflatex main.tex` → `bibtex main` → `pdflatex` ×2 (likewise for `main_elsevier.tex` and `main_access.tex`), or upload the folder to Overleaf.

Every number comes from the result files in `results/extension_v3*` and `results/reports/extension_v3/`;
the commands that produce them are listed in `EXTENSION_V3.md` at the repository root.
