#!/usr/bin/env bash
# set policy.sh — standalone shell form of ../../../specs/run/wf/atomic/set.policy.yaml.
# Set a parameter policy as its next version
# 1 step(s).
# Required (export as environment variables): COMMAND, NAME
# Optional (--flag, or environment variable): --workflow, --workload,
# --dry-run, --description, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${COMMAND:?required — set the COMMAND environment variable}"
: "${NAME:?required — set the NAME environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
DRY_RUN="${DRY_RUN:-false}"
DESCRIPTION="${DESCRIPTION:-}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --description) DESCRIPTION="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: policy"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail set policy --command "${COMMAND}" --name "${NAME}" --dry-run "${DRY_RUN}" --description "${DESCRIPTION}"

log "set policy complete."
