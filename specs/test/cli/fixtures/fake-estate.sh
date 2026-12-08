#!/usr/bin/env bash
# THE SCENARIOS' FAKE ESTATE — nothing leaves the loopback:
#   - a name server stand-in (UDP) answering the zones of state.json: example.net
#     (MX mx.example.net → 127.0.0.1, SPF v=spf1 -all, relay.example.net →
#     127.0.0.1 with its reverse name), nomail.example.net (null MX);
#   - the ClouDNS API stand-in over the same state (dnsm writes the records there);
#   - two SMTP stand-ins: the exchanger of example.net (mx/) and a provider's
#     smarthost (provider/), each keeping what it takes as files;
#   - the relay's settings: $AO_HOME/config/mail/mail.env (the listener and the
#     health address on free loopback ports, the resolver and the MX port the
#     stand-ins', the HELO name relay.example.net, the port-25 probe at
#     example.net's exchanger, no bounce notices), dnsm.yaml for dnsm;
#   - a safe stand-in, <dir>/aoex-safe, keeping secrets under $SAFE_STANDIN_DIR
#     (the scenarios point AO_SAFE_BIN at it: never the estate's OpenBao).
#
#   fake-estate.sh start <dir>   <dir> receives dns-port, api-port, mx-port,
#                                provider-port, submit-port, health-port, mx/,
#                                provider/, aoex-safe, pids
#   fake-estate.sh stop <dir>    stops exactly those processes (and a relay
#                                started into <dir>/relay-pid)
#
# A run that fails before its stop step leaves nothing behind: a guard
# stops the processes after FAKE_TTL seconds (default 900).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cmd="${1:?start|stop}"; dir="${2:?a directory}"
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
case "$cmd" in
start)
  mkdir -p "$dir/secrets" "$AO_HOME/config/mail" "$AO_HOME/config/dnsm"; chmod 700 "$dir/secrets"; dir="$(cd "$dir" && pwd)"
  ( umask 077; echo ao-dnsm-test > "$dir/secrets/cloudns-sub-auth-user"; echo 'fake-pa55' > "$dir/secrets/cloudns-auth-password" )
  cat > "$dir/state.json" <<'JSON'
{"next": 2000, "zones": {
 "example.net": {
  "1001": {"id": "1001", "type": "NS", "host": "", "record": "pns31.cloudns.net", "ttl": "3600", "status": 1},
  "1002": {"id": "1002", "type": "MX", "host": "", "record": "mx.example.net", "priority": "10", "ttl": "3600", "status": 1},
  "1003": {"id": "1003", "type": "A", "host": "mx", "record": "127.0.0.1", "ttl": "3600", "status": 1},
  "1004": {"id": "1004", "type": "TXT", "host": "", "record": "v=spf1 -all", "ttl": "3600", "status": 1},
  "1005": {"id": "1005", "type": "A", "host": "relay", "record": "127.0.0.1", "ttl": "3600", "status": 1}
 },
 "nomail.example.net": {
  "1101": {"id": "1101", "type": "MX", "host": "", "record": ".", "priority": "0", "ttl": "3600", "status": 1}
 },
 "127.in-addr.arpa": {
  "1201": {"id": "1201", "type": "PTR", "host": "1.0.0", "record": "relay.example.net", "ttl": "3600", "status": 1}
 }}}
JSON
  : > "$dir/api.log"; : > "$dir/pids"
  cp "$here/standins/aoex-safe" "$dir/aoex-safe"; chmod 755 "$dir/aoex-safe"
  setsid python3 "$here/standins/cloudns-api.py" --state "$dir/state.json" --port-file "$dir/api-port" --user ao-dnsm-test --password-file "$dir/secrets/cloudns-auth-password" --log "$dir/api.log" > "$dir/api.out" 2>&1 < /dev/null &
  echo $! >> "$dir/pids"
  setsid python3 "$here/standins/dns-standin.py" --state "$dir/state.json" --port-file "$dir/dns-port" > "$dir/dns.out" 2>&1 < /dev/null &
  echo $! >> "$dir/pids"
  setsid python3 "$here/standins/smtp-sink.py" --port-file "$dir/mx-port" --out "$dir/mx" --name mx.example.net --reject gone=550 --reject grey=451 > "$dir/mx.out" 2>&1 < /dev/null &
  echo $! >> "$dir/pids"
  setsid python3 "$here/standins/smtp-sink.py" --port-file "$dir/provider-port" --out "$dir/provider" --name smtp.provider.test > "$dir/provider.out" 2>&1 < /dev/null &
  echo $! >> "$dir/pids"
  { setsid bash -c "sleep ${FAKE_TTL:-900}; kill $(paste -sd' ' "$dir/pids") \$(cat '$dir/relay-pid' 2>/dev/null) 2>/dev/null" > /dev/null 2>&1 < /dev/null & echo $! > "$dir/guard-pid"; }
  for f in api-port dns-port mx-port provider-port; do
    for _ in $(seq 100); do [ -s "$dir/$f" ] && break; sleep 0.1; done
    [ -s "$dir/$f" ] || { echo "fake-estate.sh: a stand-in did not start ($f) — $(cat "$dir"/*.out)" >&2; exit 1; }
  done
  free_port > "$dir/submit-port"; free_port > "$dir/health-port"
  cat > "$AO_HOME/config/mail/mail.env" <<ENV
AO_MAIL_SUBMIT_LISTEN=127.0.0.1:$(cat "$dir/submit-port")
AO_MAIL_HEALTH_LISTEN=127.0.0.1:$(cat "$dir/health-port")
AO_MAIL_DNS_RESOLVER=127.0.0.1:$(cat "$dir/dns-port")
AO_MAIL_DIRECT_MX_PORT=$(cat "$dir/mx-port")
AO_MAIL_SMTP_HELO=relay.example.net
AO_MAIL_SMTP_TIMEOUT=5
AO_MAIL_DIRECT_PROBE_DOMAIN=example.net
AO_MAIL_BOUNCE_TO=none
ENV
  cat > "$AO_HOME/config/dnsm/dnsm.yaml" <<YAML
providers:
  cloudns:
    kind: cloudns
    sub_auth_user_ref: 'file:$dir/secrets/cloudns-sub-auth-user'
    auth_password_ref: 'file:$dir/secrets/cloudns-auth-password'
    api: 'http://127.0.0.1:$(cat "$dir/api-port")'
    min_interval_ms: 50
zones:
  example.net: { provider: cloudns, production: false }
YAML
  echo "fake estate: name server 127.0.0.1:$(cat "$dir/dns-port"), exchanger 127.0.0.1:$(cat "$dir/mx-port"), smarthost 127.0.0.1:$(cat "$dir/provider-port"), relay 127.0.0.1:$(cat "$dir/submit-port")"
  ;;
stop)
  [ -s "$dir/relay-pid" ] && kill "$(cat "$dir/relay-pid")" 2>/dev/null || true
  [ -s "$dir/pids" ] || exit 0
  for p in $(cat "$dir/pids"); do kill "$p" 2>/dev/null || true; done
  [ -s "$dir/guard-pid" ] && kill -- "-$(cat "$dir/guard-pid")" 2>/dev/null || true
  rm -f "$dir/pids" "$dir/guard-pid" "$dir/relay-pid"
  ;;
*) echo "fake-estate.sh: start <dir> | stop <dir>" >&2; exit 2 ;;
esac
