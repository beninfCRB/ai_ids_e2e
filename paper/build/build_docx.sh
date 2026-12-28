#!/usr/bin/env bash
# Build the Indonesian article (artikel_id.docx) in IEEE two-column layout.
#
# Requires pandoc >= 3.x and python3 (standard library only).
# Run from the paper/ directory:   bash build/build_docx.sh
set -euo pipefail
cd "$(dirname "$0")/.."

pandoc artikel_id.md \
  --citeproc \
  --bibliography=refs.bib \
  --reference-doc=build/reference_id.docx \
  --lua-filter=build/number_captions.lua \
  -o artikel_id.docx

python3 build/fix_layout.py artikel_id.docx
echo "wrote artikel_id.docx"
