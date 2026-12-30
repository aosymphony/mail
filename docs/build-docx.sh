#!/usr/bin/env bash
# Thin delegator — this repo's office twins (docs/md + README → docs/docx,
# docs/pdf; why-we-win → docs/pptx) are built by THE shared office builder of
# the docu family, office/build-docx.sh; outputs land here as before.
#   docs/build-docx.sh [STEM]          (or: aoex docu office <repo> [--doc STEM])
# AO_DOCU_ROOT overrides where ao-docu is (default: the sibling checkout —
# op/docu from op/<x>, a flat fleet's docu — else op/docu from cl/<x>, in/<x>).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="${AO_DOCU_ROOT:-$here/../../docu}"
[ -n "${AO_DOCU_ROOT:-}" ] || [ -f "$root/office/build-docx.sh" ] || root="$here/../../../op/docu"
exec bash "$root/office/build-docx.sh" --docs-dir "$here" "$@"
