#!/usr/bin/env bash
# delete route.sh — standalone shell form of ../../../specs/run/wf/atomic/delete.route.yaml.
# A recipient domain's route taken away: its mail goes the delivery's
# way again (a dry run unless --dry-run false)
# 1 step(s).
# Required (export as environment variables): DOMAIN
# Optional (--flag, or environment variable): --workflow, --workload,
# --dry-run, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${DOMAIN:?required — set the DOMAIN environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
DRY_RUN="${DRY_RUN:-true}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: route"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail delete route --domain "${DOMAIN}" --dry-run "${DRY_RUN}"

log "delete route complete."
