#!/usr/bin/env python3
"""Stand-in mail server (SMTP with STARTTLS and sign-in) and webhook receiver (HTTPS) for the alerts tests.

Usage: fake_alert_servers.py SMTP_PORT HTTPS_PORT CERT_PEM LOG_JSONL
Each message received is appended to LOG_JSONL: {"via": "smtp", "auth": ..., "tls": bool, "from", "to", "data"} or
{"via": "webhook", "path", "body"}. The webhook path /fail answers 500.
"""
import base64
import json
import socket
import socketserver
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SMTP_PORT, HTTPS_PORT, CERT, LOG = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]
CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
CTX.load_cert_chain(CERT)
_lock = threading.Lock()


def log(rec):
    with _lock, open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")


class Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        sock, tls, auth, frm, to = self.request, False, None, None, []
        rf = sock.makefile("rb")

        def say(line):
            sock.sendall((line + "\r\n").encode())

        say("220 stand-in ESMTP")
        while True:
            line = rf.readline()
            if not line:
                return
            cmd = line.decode().strip()
            up = cmd.upper()
            if up.startswith(("EHLO", "HELO")):
                sock.sendall(b"250-stand-in\r\n" + (b"" if tls else b"250-STARTTLS\r\n") + b"250 AUTH PLAIN LOGIN\r\n")
            elif up == "STARTTLS":
                say("220 go ahead")
                sock = CTX.wrap_socket(sock, server_side=True)
                rf, tls = sock.makefile("rb"), True
            elif up.startswith("AUTH PLAIN"):
                parts = base64.b64decode(cmd.split()[2]).split(b"\0")
                auth = [parts[1].decode(), parts[2].decode()]
                say("535 bad" if auth[1] == "wrong" else "235 ok")
            elif up.startswith("MAIL FROM:"):
                frm = cmd[10:].strip("<> ")
                say("250 ok")
            elif up.startswith("RCPT TO:"):
                to.append(cmd[8:].strip("<> "))
                say("250 ok")
            elif up == "DATA":
                say("354 end with .")
                data = []
                while True:
                    ln = rf.readline()
                    if ln in (b".\r\n", b".\n", b""):
                        break
                    data.append(ln.decode(errors="replace"))
                log({"via": "smtp", "tls": tls, "auth": auth, "from": frm, "to": to, "data": "".join(data)})
                to = []
                say("250 queued")
            elif up == "QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


class Hook(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        log({"via": "webhook", "path": self.path, "body": json.loads(body or b"{}")})
        self.send_response(500 if self.path == "/fail" else 200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class TS(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


threading.Thread(target=TS(("127.0.0.1", SMTP_PORT), Smtp).serve_forever, daemon=True).start()
srv = ThreadingHTTPServer(("127.0.0.1", HTTPS_PORT), Hook)
srv.socket = CTX.wrap_socket(srv.socket, server_side=True)
socket.setdefaulttimeout(30)
srv.serve_forever()
