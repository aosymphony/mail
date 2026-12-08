#!/usr/bin/env bash
# Thin delegator — this repo's office twins (docs/md + README → docs/docx,
# docs/pdf; why-we-win → docs/pptx) are built by THE shared office builder of
# the docs family, office/build-docx.sh; outputs land here as before.
#   docs/build-docx.sh [STEM]          (or: aoex docs office <repo> [--doc STEM])
# AO_DOCS_ROOT overrides where ao-docs is (default: the sibling checkout —
# op/docs from op/<x>, a flat fleet's docs — else op/docs from cl/<x>, in/<x>).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="${AO_DOCS_ROOT:-$here/../../docs}"
[ -n "${AO_DOCS_ROOT:-}" ] || [ -f "$root/office/build-docx.sh" ] || root="$here/../../../op/docs"
exec bash "$root/office/build-docx.sh" --docs-dir "$here" "$@"
