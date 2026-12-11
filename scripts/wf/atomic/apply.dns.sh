#!/usr/bin/env bash
# apply dns.sh — standalone shell form of ../../../specs/run/wf/atomic/apply.dns.yaml.
# The records a sender domain lacks (show dns: missing, writable)
# written through dnsm — `aoex dnsm create record` per record, a dry
# run unless --dry-run false
# 1 step(s).
# Required (export as environment variables): DOMAIN
# Optional (--flag, or environment variable): --workflow, --workload,
# --zone, --changes-approval, --dry-run, --output, --time-limit,
# --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${DOMAIN:?required — set the DOMAIN environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
ZONE="${ZONE:-}"
CHANGES_APPROVAL="${CHANGES_APPROVAL:-}"
DRY_RUN="${DRY_RUN:-true}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --zone) ZONE="$2"; shift 2 ;;
    --changes-approval) CHANGES_APPROVAL="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: dns"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail apply dns --domain "${DOMAIN}" --zone "${ZONE}" --changes-approval "${CHANGES_APPROVAL}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "apply dns complete."
