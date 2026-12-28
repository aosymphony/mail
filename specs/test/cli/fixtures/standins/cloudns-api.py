#!/usr/bin/env python3
"""A STAND-IN OF THE CLOUDNS API for the CLI scenarios: one process on the
loopback, the zones and their records in a JSON state file (read and written
on every call, so a scenario can look at it and a DNS stand-in can answer
from it), every call one line in a log (the method and the form's keys —
never a value of the login).

  cloudns-api.py --state FILE --port-file FILE --user NAME --password-file FILE [--log FILE]

Speaks what dnsm-cloudns calls, with ClouDNS's answer shapes: POST
/dns/list-zones.json, records.json, add-record.json, mod-record.json,
delete-record.json, is-updated.json. The login is `sub-auth-user` +
`auth-password` (a wrong one: ClouDNS's refusal words). A ttl ClouDNS does
not take is refused in its words. The state file:
  {"zones": {"<zone>": {"<id>": {"id", "type", "host", "record", "ttl", …}}}, "next": 1000}
"""
import argparse, json, os, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TTLS = {60, 300, 900, 1800, 3600, 21600, 43200, 86400, 172800, 259200, 604800, 1209600, 2592000}
a = argparse.ArgumentParser()
a.add_argument("--state", required=True)
a.add_argument("--port-file", required=True)
a.add_argument("--user", required=True)
a.add_argument("--password-file", required=True)
a.add_argument("--log", default="")
args = a.parse_args()
PASSWORD = open(args.password_file).read().strip()


def load():
    with open(args.state) as f:
        return json.load(f)


def save(s):
    tmp = args.state + ".new"
    with open(tmp, "w") as f:
        json.dump(s, f, indent=1)
    os.replace(tmp, args.state)


def failed(words):
    return {"status": "Failed", "statusDescription": words}


class H(BaseHTTPRequestHandler):
    def end_headers(self):
        # HTTP/1.0 without it: the caller may use the connection again before it sees the close
        self.send_header("Connection", "close")
        super().end_headers()

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}
        method = self.path.strip("/").removeprefix("dns/").removesuffix(".json")
        if args.log:
            with open(args.log, "a") as f:
                f.write(method + " " + " ".join(sorted(k for k in form if k not in ("auth-password", "sub-auth-user"))) + "\n")
        if form.get("sub-auth-user") != args.user or form.get("auth-password") != PASSWORD:
            return self.answer(failed("Invalid authentication, incorrect sub-auth-id, sub-auth-user or auth-password."))
        s = load()
        zone = form.get("domain-name", "")
        zones = s.setdefault("zones", {})
        if method == "list-zones":
            return self.answer([{"name": z, "type": "master", "zone": "domain", "status": "1"} for z in sorted(zones)])
        if zone not in zones:
            return self.answer(failed("You don't have permission to do that.") if zone else failed("Missing domain-name"))
        recs = zones[zone]
        if method == "records":
            return self.answer(recs if recs else [])
        if method == "is-updated":
            return self.answer(True)
        if method in ("add-record", "mod-record"):
            ttl = int(form.get("ttl", "0") or 0)
            if ttl not in TTLS:
                return self.answer(failed("Invalid TTL. Choose from the list of the values we support."))
            if method == "add-record":
                rid = str(s.get("next", 1000))
                s["next"] = int(rid) + 1
                rec = {"id": rid, "type": form.get("record-type", ""), "status": 1, "failover": "0"}
            else:
                rid = form.get("record-id", "")
                if rid not in recs:
                    return self.answer(failed("Invalid record-id."))
                rec = recs[rid]
            rec.update({"host": form.get("host", ""), "ttl": str(ttl)})
            for k in ("record", "priority", "weight", "port", "caa_flag", "caa_type", "caa_value"):
                if k in form:
                    rec[k] = form[k]
            recs[rid] = rec
            save(s)
            return self.answer({"status": "Success", "statusDescription": "The record was added successfully." if method == "add-record" else "The record was modified successfully.", "data": {"id": int(rid)}})
        if method == "delete-record":
            rid = form.get("record-id", "")
            if rid not in recs:
                return self.answer(failed("Invalid record-id."))
            del recs[rid]
            save(s)
            return self.answer({"status": "Success", "statusDescription": "The record was deleted successfully."})
        return self.answer(failed("Invalid method."))

    def answer(self, v):
        b = json.dumps(v).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
with open(args.port_file + ".new", "w") as f:
    f.write(str(srv.server_address[1]))
os.replace(args.port_file + ".new", args.port_file)
srv.serve_forever()
