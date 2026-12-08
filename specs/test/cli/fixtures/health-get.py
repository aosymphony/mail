#!/usr/bin/env python3
"""Ask one health path of the relay; print `<code> <body>` (the body as one
line of JSON; `000 -` when nothing answers). Usage: health-get.py <port-file> <path>"""
import json
import sys
import urllib.error
import urllib.request

port = open(sys.argv[1]).read().strip()
try:
    r = urllib.request.urlopen(f"http://127.0.0.1:{port}{sys.argv[2]}", timeout=5)
    code, body = r.status, json.load(r)
except urllib.error.HTTPError as e:
    code, body = e.code, json.load(e)
except OSError:
    print("000 -")
    sys.exit(0)
print(code, json.dumps(body, separators=(",", ":")))
