#!/usr/bin/env bash
# Assemble a flat IEEE Access upload folder (official template files + paper sources) and build the PDF.
# IEEE compiles with pdfLaTeX. This local build uses Tectonic (XeTeX), which cannot run the class's
# pdfTeX-only font-map and spot-colour code, so a build-only copy of ieeeaccess.cls gets two small
# shims. The upload folder always keeps the official, unmodified class.
# Usage: scripts/build_access.sh [OUT_DIR]   (default: paper_v3/access_submission)
set -euo pipefail
P="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$P/access_submission}"
TECTONIC="${TECTONIC:-$HOME/.local/share/tectonic/tectonic}"
rm -rf "$OUT"; mkdir -p "$OUT/sections" "$OUT/figures"
cp "$P"/ieeeaccess_template/* "$OUT/"; rm -f "$OUT/README.txt"
cp "$P/main_access.tex" "$P/refs.bib" "$P/guarddog_numbers.tex" "$OUT/"
cp "$P"/sections/*.tex "$OUT/sections/"; cp "$P"/figures/* "$OUT/figures/"; rm -f "$OUT"/figures/gagraphic* "$OUT"/figures/graphical_abstract_full*
B="$(mktemp -d)"; cp -r "$OUT"/. "$B/"
python3 - "$B/ieeeaccess.cls" <<'PY'
import sys, re
p = sys.argv[1]; s = open(p).read()
s = s.replace('\\ifpdf\n \\pdfmapfile', '\\AtBeginDocument{\\special{pdf:mapfile t1-times.map}\\special{pdf:mapfile t1-formata.map}\\special{pdf:mapfile t1-giovannistd.map}}\n\\ifpdf\n \\pdfmapfile', 1)
old = s[s.index('  \\RequirePackage{spotcolor}'):s.index('  \\definecolor{greycolor}{cmyk}{0,0,0,.8}')]
s = s.replace(old, '  \\definecolor{accessblue}{cmyk}{1,0.3,0,0.2}%\n', 1)
open(p, 'w').write(s)
PY
(cd "$B" && "$TECTONIC" -X compile --keep-logs --keep-intermediates main_access.tex >/dev/null)
cp "$B/main_access.pdf" "$B/main_access.bbl" "$OUT/"; cp "$B/main_access.log" "$B/main_access.aux" "$P/"
cp "$B/main_access.pdf" "$P/main_access.pdf"
rm -rf "$B"
echo "built $P/main_access.pdf; upload folder $OUT"
