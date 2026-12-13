#!/usr/bin/env bash
# Word manuscript in the co-author's reference layout (plain IEEE two-column Word style; see
# scripts/docx/faculty_format.py). Same text as main_access.tex. Needs pandoc 3.x, ieee.csl, poppler,
# and a prior scripts/build_access.sh run (main_access.aux supplies section/figure/table numbers).
# Usage: scripts/build_docx_faculty.sh PANDOC IEEE_CSL [OUT.docx]
set -euo pipefail
P="$(cd "$(dirname "$0")/.." && pwd)"
PANDOC="$1"; CSL="$2"; OUT="${3:-$P/MalPkg_Manuscript.docx}"
B="$(mktemp -d)"
cp -r "$P/sections" "$P/figures" "$P/refs.bib" "$P/guarddog_numbers.tex" "$P/main_access.tex" "$P/main_access.aux" "$B/"
for f in fig_pipeline fig_years; do pdftoppm -r 300 -png -singlefile "$B/figures/$f.pdf" "$B/figures/$f"; done
"$PANDOC" -o "$B/default_ref.docx" --print-default-data-file reference.docx
python3 -I "$P/scripts/docx/faculty_format.py" ref "$B/default_ref.docx" "$B/ref.docx"
(cd "$B" && python3 -I "$P/scripts/docx/flatten.py" --number && python3 -I "$P/scripts/docx/front_json.py" \
  && "$PANDOC" paper_docx.tex -f latex -t docx --lua-filter="$P/scripts/docx/refs_here.lua" --citeproc \
     --bibliography=refs.bib --csl="$CSL" --reference-doc=ref.docx -o raw.docx \
  && python3 -I "$P/scripts/docx/faculty_format.py" post raw.docx "$OUT" front.json)
rm -rf "$B"; echo "wrote $OUT"
