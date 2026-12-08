#!/usr/bin/env python3
"""A STAND-IN AUTHORITATIVE NAME SERVER for the CLI scenarios: UDP on the
loopback, answering from the ClouDNS stand-in's state file (cloudns-api.py)
as it is at each question — so a change made through the API is answered at
once, as ClouDNS's name servers do once the zone is published.

  dns-standin.py --state FILE --port-file FILE [--stale-file FILE]

While the file named by --stale-file exists the server answers what the
state held when that file was made (a copy beside it, `<stale-file>.state`):
a name server that has not caught up yet. A, AAAA, CNAME, TXT, MX, NS, SRV,
CAA are answered; a name without records of the type: NOERROR, none.
"""
import argparse, ipaddress, json, os, socket, struct

a = argparse.ArgumentParser()
a.add_argument("--state", required=True)
a.add_argument("--port-file", required=True)
a.add_argument("--stale-file", default="")
args = a.parse_args()
TYPES = {1: "A", 28: "AAAA", 5: "CNAME", 16: "TXT", 15: "MX", 2: "NS", 33: "SRV", 257: "CAA", 12: "PTR"}


def name_wire(n):
    return b"".join(bytes([len(l)]) + l.encode() for l in n.strip(".").split(".") if l) + b"\0"


def rdata(t, r):
    v = r.get("record", "")
    if t == "A":
        return ipaddress.IPv4Address(v).packed
    if t == "AAAA":
        return ipaddress.IPv6Address(v).packed
    if t in ("CNAME", "NS", "PTR"):
        return name_wire(v)
    if t == "TXT":
        b = v.encode()
        return b"".join(bytes([len(b[i:i + 255])]) + b[i:i + 255] for i in range(0, max(len(b), 1), 255))
    if t == "MX":
        return struct.pack("!H", int(r.get("priority", 0))) + name_wire(v)
    if t == "SRV":
        return struct.pack("!HHH", int(r.get("priority", 0)), int(r.get("weight", 0)), int(r.get("port", 0))) + name_wire(v)
    if t == "CAA":
        tag = r.get("caa_type", "").encode()
        return bytes([int(r.get("caa_flag", 0)), len(tag)]) + tag + r.get("caa_value", "").encode()
    return b""


def state():
    p = args.state
    if args.stale_file and os.path.exists(args.stale_file):
        p = args.stale_file + ".state"
    with open(p) as f:
        return json.load(f)


s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
with open(args.port_file + ".new", "w") as f:
    f.write(str(s.getsockname()[1]))
os.replace(args.port_file + ".new", args.port_file)
while True:
    q, peer = s.recvfrom(1024)
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode().lower())
        i += 1 + q[i]
    qtype = struct.unpack("!H", q[i + 1:i + 3])[0]
    qname = ".".join(labels)
    answers = []
    t = TYPES.get(qtype)
    for zone, recs in state().get("zones", {}).items():
        if qname != zone and not qname.endswith("." + zone):
            continue
        host = "" if qname == zone else qname[: -len(zone) - 1]
        for r in recs.values():
            if r.get("type") == t and r.get("host", "") == host:
                answers.append((int(r.get("ttl", 60)), rdata(t, r)))
    out = q[:2] + struct.pack("!HHHHH", 0x8400, 1, len(answers), 0, 0) + q[12:i + 5]
    for ttl, rd in answers:
        out += b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, ttl, len(rd)) + rd
    s.sendto(out, peer)
