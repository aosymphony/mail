#!/usr/bin/env bash
# set delivery.sh — standalone shell form of ../../../specs/run/wf/atomic/set.delivery.yaml.
# How the relay delivers: direct (to the recipients' exchangers) or
# provider (a smarthost) — the delivery file, as a whole
# 1 step(s).
# Required (export as environment variables): MODE
# Optional (--flag, or environment variable): --workflow, --workload,
# --provider, --host, --port, --starttls, --ssl, --smtp-user,
# --password-ref, --tls, --rate-per-domain, --dkim-domain, --dkim-
# selector, --dkim-key-ref, --dkim-ed25519-selector, --dkim-
# ed25519-key-ref, --rate-per-minute, --fallback-direct, --dry-run,
# --output, --time-limit, --memory-limit
# Generated from the wfen workflow by ao/gen-wf-scripts.py — edit the yaml.

set -euo pipefail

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
TLS="${TLS:-setting}"
RATE_PER_DOMAIN="${RATE_PER_DOMAIN:-0}"
DKIM_DOMAIN="${DKIM_DOMAIN:-}"
DKIM_SELECTOR="${DKIM_SELECTOR:-}"
DKIM_KEY_REF="${DKIM_KEY_REF:-}"
DKIM_ED25519_SELECTOR="${DKIM_ED25519_SELECTOR:-}"
DKIM_ED25519_KEY_REF="${DKIM_ED25519_KEY_REF:-}"
RATE_PER_MINUTE="${RATE_PER_MINUTE:-0}"
FALLBACK_DIRECT="${FALLBACK_DIRECT:-false}"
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
    --tls) TLS="$2"; shift 2 ;;
    --rate-per-domain) RATE_PER_DOMAIN="$2"; shift 2 ;;
    --dkim-domain) DKIM_DOMAIN="$2"; shift 2 ;;
    --dkim-selector) DKIM_SELECTOR="$2"; shift 2 ;;
    --dkim-key-ref) DKIM_KEY_REF="$2"; shift 2 ;;
    --dkim-ed25519-selector) DKIM_ED25519_SELECTOR="$2"; shift 2 ;;
    --dkim-ed25519-key-ref) DKIM_ED25519_KEY_REF="$2"; shift 2 ;;
    --rate-per-minute) RATE_PER_MINUTE="$2"; shift 2 ;;
    --fallback-direct) FALLBACK_DIRECT="$2"; shift 2 ;;
    --dry-run) DRY_RUN="$2"; shift 2 ;;
    --output) OUTPUT="$2"; shift 2 ;;
    --time-limit) TIME_LIMIT="$2"; shift 2 ;;
    --memory-limit) MEMORY_LIMIT="$2"; shift 2 ;;
    -h | --help) grep "^# " "$0" | sed "s/^# //"; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

log() { printf '[%s] %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }

log "Step 1/1: delivery"
${TIME_LIMIT:+timeout ${TIME_LIMIT}} aoex mail set delivery --mode "${MODE}" --provider "${PROVIDER}" --host "${HOST}" --port "${PORT}" --starttls "${STARTTLS}" --ssl "${SSL}" --smtp-user "${SMTP_USER}" --password-ref "${PASSWORD_REF}" --tls "${TLS}" --rate-per-domain "${RATE_PER_DOMAIN}" --dkim-domain "${DKIM_DOMAIN}" --dkim-selector "${DKIM_SELECTOR}" --dkim-key-ref "${DKIM_KEY_REF}" --dkim-ed25519-selector "${DKIM_ED25519_SELECTOR}" --dkim-ed25519-key-ref "${DKIM_ED25519_KEY_REF}" --rate-per-minute "${RATE_PER_MINUTE}" --fallback-direct "${FALLBACK_DIRECT}" --dry-run "${DRY_RUN}" --output "${OUTPUT}"

log "set delivery complete."
