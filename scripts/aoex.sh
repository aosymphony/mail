#!/usr/bin/env bash
# Thin delegator — THE entry point for this family, over every developer verb:
# run, install/uninstall/verify, generate, list, example, test. The shared
# fleet driver in $AO_AO_ROOT/scripts does the work; this repo identifies
# itself via the internal AO_REPO_ROOT seam and all arguments pass through
# (--help for the surface).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export AO_REPO_ROOT="$here/.."
# ao is a sibling checkout (op/<fam>, or a flat fleet), else ../op/ao (from
# cl/<fam> or in/<fam>: the fleet keeps its checkouts under op/ cl/ in/).
export AO_AO_ROOT="${AO_AO_ROOT:-$(cd "$here/../../ao" 2>/dev/null && pwd || { cd "$here/../../../op/ao" 2>/dev/null && pwd; } || echo "$here/../../ao")}"
exec "${AO_FLEET_SCRIPTS:-$AO_AO_ROOT/scripts}/aoex.sh" "$@"
