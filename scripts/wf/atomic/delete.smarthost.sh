#!/usr/bin/env bash
# delete smarthost.sh — standalone shell form of ../../../specs/run/wf/atomic/delete.smarthost.yaml.
# A further smarthost taken out of the order (a dry run unless --dry-
# run false); the provider itself is `set delivery`'s
# 1 step(s).
# Required (export as environment variables): HOST
# Optional (--flag, or environment variable): --workflow, --workload,
# --port, --dry-run, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${HOST:?required — set the HOST environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
PORT="${PORT:-0}"
DRY_RUN="${DRY_RUN:-true}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: smarthost"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail delete smarthost --host "${HOST}" --port "${PORT}" --dry-run "${DRY_RUN}"

log "delete smarthost complete."
