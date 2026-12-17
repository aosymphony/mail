#!/usr/bin/env bash
# delete policy.sh — standalone shell form of ../../../specs/run/wf/atomic/delete.policy.yaml.
# Delete a policy — where it is used first; restorable for 30 days
# 1 step(s).
# Required (export as environment variables): NAME
# Optional (--flag, or environment variable): --workflow, --workload,
# --command, --confirm, --dry-run, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${NAME:?required — set the NAME environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
COMMAND="${COMMAND:-}"
CONFIRM="${CONFIRM:-false}"
DRY_RUN="${DRY_RUN:-false}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --command) COMMAND="$2"; shift 2 ;;
    --confirm) CONFIRM="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: policy"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail delete policy --name "${NAME}" --command "${COMMAND}" --confirm "${CONFIRM}" --dry-run "${DRY_RUN}"

log "delete policy complete."
