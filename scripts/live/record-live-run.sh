#!/usr/bin/env bash
# THE RECORDED LIVE RUN of the mail relay (maturity rule "live = real
# product"): on a node with the relay installed, one test mail through the
# provider (MailerSend, as set by `aoex mail set delivery --mode provider
# --provider mailersend …`) and — when outbound port 25 is open — one
# directly to a real exchanger. It SENDS REAL MAIL: it runs only with
# MAIL_LIVE_GO=yes (the USER's go) and a recipient mailbox the operators
# read (MAIL_LIVE_TO). Nothing is changed for good: the delivery file is
# saved first and put back at the end.
#
#   MAIL_LIVE_GO=yes MAIL_LIVE_TO=ops@aomation.de scripts/live/record-live-run.sh [--direct]
#
# The record: $AO_DATA/mail/live-runs/<UTC time>.json — each step's command,
# exit code and output (addresses as their domain only), the relay's
# version, the node; the gate's live table reads it (a PASS = every step 0).
set -uo pipefail
[ "${MAIL_LIVE_GO:-}" = yes ] || { echo "record-live-run.sh: sends real mail — set MAIL_LIVE_GO=yes with the USER's go" >&2; exit 2; }
to="${MAIL_LIVE_TO:?MAIL_LIVE_TO=<a mailbox the operators read>}"
direct=false; [ "${1:-}" = --direct ] && direct=true
data="${AO_DATA:?AO_DATA}"; out="$data/mail/live-runs"; mkdir -p "$out"
at="$(date -u +%Y%m%dT%H%M%SZ)"; rec="$out/$at.json"
cfg="${AO_HOME:?AO_HOME}/config/mail/mail.yaml"; saved="$(mktemp)"; cp -p "$cfg" "$saved" 2>/dev/null || :
steps=()
step() {  # step <name> <command…>
  local name="$1"; shift
  local o rc; o="$("$@" 2>&1)"; rc=$?
  o="$(printf '%s' "$o" | sed -E 's/[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)/…@\1/g')"
  steps+=("$(python3 -c 'import json,sys; print(json.dumps({"step": sys.argv[1], "command": sys.argv[2], "rc": int(sys.argv[3]), "output": sys.argv[4]}))' "$name" "$*" "$rc" "$o")")
  echo "== $name: exit $rc"; printf '%s\n' "$o"
}
step status        aoex mail show status
step delivery      aoex mail show delivery
step provider-mail aoex mail test delivery --to "$to" --output json
step provider-dns  aoex mail show dns --domain "${MAIL_LIVE_DOMAIN:-aomation.net}"
if $direct; then
  step probe-25    aoex mail test delivery --to "$to" --probe-port-25 true --output json
  step set-direct  aoex mail set delivery --mode direct --dkim-domain "${MAIL_LIVE_DOMAIN:-aomation.net}"
  step direct-mail aoex mail test delivery --to "$to" --output json
fi
[ -s "$saved" ] && cp -p "$saved" "$cfg"; rm -f "$saved"
python3 - "$rec" "$at" "$(hostname)" "$(aoex mail --version 2>/dev/null | head -1)" "${steps[@]}" <<'PY'
import json, sys
rec, at, node, version, *steps = sys.argv[1:]
s = [json.loads(x) for x in steps]
json.dump({"at": at, "node": node, "version": version, "pass": all(x["rc"] == 0 for x in s), "steps": s}, open(rec, "w"), indent=1)
print(f"record: {rec} ({'PASS' if all(x['rc'] == 0 for x in s) else 'FAIL'})")
PY
