#!/usr/bin/env bash
# rotate key.sh — standalone shell form of ../../../specs/run/wf/atomic/rotate.key.yaml.
# A new DKIM key for the sender domain under a new selector: its
# record to publish now, the switch to it after --switch-after hours,
# the old record removed after --overlap hours more
# 1 step(s).
# Required (export as environment variables): DOMAIN, SELECTOR
# Optional (--flag, or environment variable): --workflow, --workload,
# --algorithm, --switch-after, --overlap, --dry-run, --output, --time-
# limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${DOMAIN:?required — set the DOMAIN environment variable}"
: "${SELECTOR:?required — set the SELECTOR environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
ALGORITHM="${ALGORITHM:-rsa}"
SWITCH_AFTER="${SWITCH_AFTER:-48}"
OVERLAP="${OVERLAP:-168}"
DRY_RUN="${DRY_RUN:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --algorithm) ALGORITHM="$2"; shift 2 ;;
    --switch-after) SWITCH_AFTER="$2"; shift 2 ;;
    --overlap) OVERLAP="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: key"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail rotate key --domain "${DOMAIN}" --algorithm "${ALGORITHM}" --selector "${SELECTOR}" --switch-after "${SWITCH_AFTER}" --overlap "${OVERLAP}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "rotate key complete."
