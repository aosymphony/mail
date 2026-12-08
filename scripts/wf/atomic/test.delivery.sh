#!/usr/bin/env bash
# test delivery.sh — standalone shell form of ../../../specs/run/wf/atomic/test.delivery.yaml.
# A test mail through the delivery now: queued, delivered at once, the
# outcome said (delivered, deferred with the reason, failed)
# 1 step(s).
# Required (export as environment variables): TO
# Optional (--flag, or environment variable): --workflow, --workload,
# --from, --via, --wait-for, --probe-port-25, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${TO:?required — set the TO environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
FROM="${FROM:-}"
VIA="${VIA:-now}"
WAIT_FOR="${WAIT_FOR:-30}"
PROBE_PORT_25="${PROBE_PORT_25:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;
    --via) VIA="$2"; shift 2 ;;
    --wait-for) WAIT_FOR="$2"; shift 2 ;;
    --probe-port-25) PROBE_PORT_25="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: delivery"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail test delivery --to "${TO}" --from "${FROM}" --via "${VIA}" --wait-for "${WAIT_FOR}" --probe-port-25 "${PROBE_PORT_25}" --output "${OUTPUT}"

log "test delivery complete."
