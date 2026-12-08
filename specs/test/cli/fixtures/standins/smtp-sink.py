#!/usr/bin/env python3
"""A STAND-IN SMTP SERVER for the CLI scenarios: the exchanger of a
recipient domain (direct delivery) or a provider's smarthost (provider
mode) on the loopback. It keeps every message it takes as two files in
--out (<n>.eml, the message; <n>.json, its envelope) and sends nothing
anywhere.

  smtp-sink.py --port-file FILE --out DIR [--reject LOCAL=CODE ...] [--name NAME]

--reject gone=550 answers `550 5.1.1 <gone@…> no such user` to a recipient
whose local part is `gone`; --reject grey=451 answers a temporary refusal.
"""
import argparse, json, os, socket, socketserver, threading

a = argparse.ArgumentParser()
a.add_argument("--port-file", required=True)
a.add_argument("--out", required=True)
a.add_argument("--reject", action="append", default=[])
a.add_argument("--name", default="sink.test")
args = a.parse_args()
os.makedirs(args.out, exist_ok=True)
REJECT = dict(r.split("=", 1) for r in args.reject)
lock = threading.Lock()


class H(socketserver.StreamRequestHandler):
    def say(self, line):
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        self.say(f"220 {args.name} ESMTP stand-in")
        mail_from, rcpts = None, []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            up = text.upper()
            if up.startswith("EHLO"):
                self.say(f"250-{args.name}\r\n250-SIZE 10485760\r\n250 8BITMIME")
            elif up.startswith("HELO"):
                self.say(f"250 {args.name}")
            elif up.startswith("MAIL FROM:"):
                mail_from, rcpts = text[10:].strip().lstrip("<").split(">")[0], []
                self.say("250 ok")
            elif up.startswith("RCPT TO:"):
                addr = text[8:].strip().lstrip("<").split(">")[0]
                code = REJECT.get(addr.split("@")[0])
                if code:
                    self.say(f"{code} {code[0]}.1.1 <{addr}> {'no such user' if code[0] == '5' else 'try again later'}")
                else:
                    rcpts.append(addr)
                    self.say("250 ok")
            elif up == "DATA":
                self.say("354 go ahead")
                data = b""
                while True:
                    l = self.rfile.readline()
                    if not l or l == b".\r\n":
                        break
                    data += l[1:] if l.startswith(b"..") else l
                with lock:
                    n = len([f for f in os.listdir(args.out) if f.endswith(".eml")]) + 1
                    with open(os.path.join(args.out, f"{n}.eml"), "wb") as f:
                        f.write(data)
                    with open(os.path.join(args.out, f"{n}.json"), "w") as f:
                        json.dump({"from": mail_from, "rcpts": rcpts, "helo_name": args.name}, f)
                self.say("250 2.0.0 taken")
            elif up == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("250 ok")


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


srv = S(("127.0.0.1", 0), H)
with open(args.port_file + ".new", "w") as f:
    f.write(str(srv.server_address[1]))
os.replace(args.port_file + ".new", args.port_file)
srv.serve_forever()
