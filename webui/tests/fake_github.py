#!/usr/bin/env python3
"""Stand-in for GitHub in tests (update checks): answers from the JSON in FAKE_GH_STATE, read at each request:
{"tested": sha, "ready": sha, "ahead": n, "messages": [...], "down": bool}. Usage: fake_github.py PORT"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        try:
            st = json.load(open(os.environ["FAKE_GH_STATE"]))
        except (OSError, ValueError):
            st = {}
        if st.get("down"):
            return self._send(503, b"{}")
        p = self.path
        if "/actions/workflows/ci.yml/runs" in p:
            runs = [{"head_sha": st["tested"], "updated_at": "2026-12-05T18:00:00Z",
                     "head_commit": {"timestamp": "2026-12-05T17:50:00Z"}}] if st.get("tested") else []
            return self._send(200, json.dumps({"workflow_runs": runs}).encode())
        if p.endswith("/releases/download/dev/wsa-dns-x86_64.commit"):
            return self._send(200, (st.get("ready", "") + "\n").encode()) if st.get("ready") else self._send(404, b"")
        if "/compare/" in p:
            msgs = st.get("messages", [])
            return self._send(200, json.dumps({"status": st.get("status", "ahead"), "ahead_by": st.get("ahead", len(msgs)),
                                               "commits": [{"commit": {"message": m, "author": {"date": "2026-12-05T17:00:00Z"}}}
                                                           for m in msgs]}).encode())
        self._send(404, b"{}")

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
