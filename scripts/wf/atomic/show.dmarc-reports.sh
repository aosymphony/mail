#!/usr/bin/env bash
# show dmarc-reports.sh — standalone shell form of ../../../specs/run/wf/atomic/show.dmarc-reports.yaml.
# What receivers report of the mail that names a sender domain (DMARC
# aggregate reports): messages, passed, failed, put aside, refused,
# and the addresses whose mail failed
# 1 step(s).
# Required (export as environment variables): FROM
# Optional (--flag, or environment variable): --workflow, --workload,
# --domain, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${FROM:?required — set the FROM environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
DOMAIN="${DOMAIN:-}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: dmarc-reports"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail show dmarc-reports --from "${FROM}" --domain "${DOMAIN}" --output "${OUTPUT}"

log "show dmarc-reports complete."
