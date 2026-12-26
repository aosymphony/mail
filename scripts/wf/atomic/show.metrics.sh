#!/usr/bin/env bash
# show metrics.sh — standalone shell form of ../../../specs/run/wf/atomic/show.metrics.yaml.
# The delivery metrics the running relay serves on its health listener
# (`/metrics`, the Prometheus text obsv and moni scrape)
# 1 step(s).
# Optional (--flag, or environment variable): --workflow, --workload,
# --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: metrics"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail show metrics

log "show metrics complete."
