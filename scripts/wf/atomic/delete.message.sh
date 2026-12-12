#!/usr/bin/env bash
# delete message.sh — standalone shell form of ../../../specs/run/wf/atomic/delete.message.yaml.
# A message taken out of the queue for good, its body with it (a dry
# run unless --dry-run false)
# 1 step(s).
# Required (export as environment variables): ID
# Optional (--flag, or environment variable): --workflow, --workload,
# --dry-run, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${ID:?required — set the ID environment variable}"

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

log "Step 1/1: message"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail delete message --id "${ID}" --dry-run "${DRY_RUN}"

log "delete message complete."
