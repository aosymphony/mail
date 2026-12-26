#!/usr/bin/env bash
# set route.sh — standalone shell form of ../../../specs/run/wf/atomic/set.route.yaml.
# A recipient domain's own way: direct, or through a smarthost of its
# own (or the delivery's smarthosts) — whatever the delivery's mode
# 1 step(s).
# Required (export as environment variables): DOMAIN, MODE
# Optional (--flag, or environment variable): --workflow, --workload,
# --provider, --host, --port, --starttls, --ssl, --smtp-user,
# --password-ref, --dry-run, --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

: "${DOMAIN:?required — set the DOMAIN environment variable}"
: "${MODE:?required — set the MODE environment variable}"

WORKFLOW="${WORKFLOW:-wfen}"
WORKLOAD="${WORKLOAD:-wlen}"
PROVIDER="${PROVIDER:-}"
HOST="${HOST:-}"
PORT="${PORT:-0}"
STARTTLS="${STARTTLS:-true}"
SSL="${SSL:-false}"
SMTP_USER="${SMTP_USER:-}"
PASSWORD_REF="${PASSWORD_REF:-}"
DRY_RUN="${DRY_RUN:-false}"
OUTPUT="${OUTPUT:-text}"
TIME_LIMIT="${TIME_LIMIT:-}"
MEMORY_LIMIT="${MEMORY_LIMIT:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --workflow) WORKFLOW="$2"; shift 2 ;;
    --workload) WORKLOAD="$2"; shift 2 ;;
    --provider) PROVIDER="$2"; shift 2 ;;
    --host) HOST="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --starttls) STARTTLS="$2"; shift 2 ;;
    --ssl) SSL="$2"; shift 2 ;;
    --smtp-user) SMTP_USER="$2"; shift 2 ;;
    --password-ref) PASSWORD_REF="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: route"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail set route --domain "${DOMAIN}" --mode "${MODE}" --provider "${PROVIDER}" --host "${HOST}" --port "${PORT}" --starttls "${STARTTLS}" --ssl "${SSL}" --smtp-user "${SMTP_USER}" --password-ref "${PASSWORD_REF}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "set route complete."
