#!/usr/bin/env bash
# Word copy of the IEEE Access manuscript, for co-author review and comments. NOT the submission source:
# the LaTeX build (scripts/build_access.sh) is authoritative; this conversion is close but not identical.
# Needs: pandoc 3.x, the IEEE Access Word template, ieee.csl (citation-style-language/styles), poppler (pdftoppm),
# and a prior scripts/build_access.sh run (for main_access.aux, which supplies section/figure/table numbers).
# Usage: scripts/build_docx.sh PANDOC ACCESS_WORD_TEMPLATE.docx IEEE_CSL [OUT.docx]
set -euo pipefail
P="$(cd "$(dirname "$0")/.." && pwd)"
PANDOC="$1"; TPL="$2"; CSL="$3"; OUT="${4:-$P/MalPkg_IEEEAccess_review.docx}"
B="$(mktemp -d)"
cp -r "$P/sections" "$P/figures" "$P/refs.bib" "$P/guarddog_numbers.tex" "$P/main_access.tex" "$P/main_access.aux" "$B/"
for f in fig_pipeline fig_years; do pdftoppm -r 300 -png -singlefile "$B/figures/$f.pdf" "$B/figures/$f"; done
"$PANDOC" -o "$B/default_ref.docx" --print-default-data-file reference.docx
python3 -I "$P/scripts/docx/make_reference_docx.py" "$TPL" "$B/default_ref.docx" "$B/ref_access.docx"
(cd "$B" && python3 -I "$P/scripts/docx/flatten.py" && "$PANDOC" paper_docx.tex -f latex -t docx \
   --lua-filter="$P/scripts/docx/refs_here.lua" --citeproc --bibliography=refs.bib --csl="$CSL" \
   --reference-doc=ref_access.docx -o "$OUT")
rm -rf "$B"; echo "wrote $OUT"
