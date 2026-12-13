#!/usr/bin/env python3
"""A stand-in for the model vendor's API, over HTTPS, for the assistant tests. Never calls the real API.

Usage: fake_model_api.py PORT CERT_PEM LOG_JSONL
Every request is appended to LOG_JSONL (path, the key header, beta header, body) so tests can check what would
have left the box. Scripted by the question:
  "most data"  -> list_devices, then device_detail on the first device it got, then an answer naming it and a user
  "refuse"     -> a refusal
  "loop"       -> asks for box_status until told to stop
  anything     -> a short answer
Model "old-model" rejects the fallbacks parameter (the box must retry without it). Key "sk-test-bad-..." is refused.
"""
import json
import re
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, CERT, LOG = int(sys.argv[1]), sys.argv[2], sys.argv[3]
MODELS = [{"type": "model", "id": "test-large", "display_name": "Test Large", "created_at": "2026-01-01T00:00:00Z"},
          {"type": "model", "id": "old-model", "display_name": "Old Model", "created_at": "2025-01-01T00:00:00Z"}]
N = [0]


def msg(model, content, stop):
    N[0] += 1
    return {"id": f"msg_{N[0]}", "type": "message", "role": "assistant", "model": model, "content": content,
            "stop_reason": stop, "stop_sequence": None, "usage": {"input_tokens": 120, "output_tokens": 30}}


def tool(name, inp):
    N[0] += 1
    return {"type": "tool_use", "id": f"toolu_{N[0]}", "name": name, "input": inp}


def answer(body):
    model, msgs = body["model"], body["messages"]
    qi = max(i for i, m in enumerate(msgs) if m["role"] == "user" and isinstance(m["content"], str))
    q = msgs[qi]["content"]
    results = [b for m in msgs[qi + 1:] if m["role"] == "user" and isinstance(m["content"], list)
               for b in m["content"] if b.get("type") == "tool_result"]
    rounds = len([m for m in msgs[qi + 1:] if m["role"] == "user"])
    if str(body.get("system", "")).startswith("You write a short summary"):
        first = q.splitlines()[0]
        return msg(model, [{"type": "text", "text": "A steady day. " + first + " Tools: " + str(len(body.get("tools") or []))}], "end_turn")
    if "refuse" in q:
        return msg(model, [], "refusal")
    if "loop" in q:
        if any(r.get("is_error") for r in results):
            return msg(model, [{"type": "text", "text": "Stopped after the lookup limit."}], "end_turn")
        return msg(model, [{"type": "text", "text": "Checking."}, tool("box_status", {})], "tool_use")
    if "most data" in q:
        if rounds == 0:
            return msg(model, [tool("list_devices", {"hours": 24})], "tool_use")
        if rounds == 1:
            devs = json.loads(results[0]["content"])
            first = devs[0]["ip"]
            return msg(model, [tool("device_detail", {"device": first, "hours": 24})], "tool_use")
        detail = json.loads(results[-1]["content"])
        users = sorted(set(re.findall(r"\buser-\d+\b|jsmith", json.dumps([r["content"] for r in results]))))
        text = (f"**{detail.get('ip')}** ({detail.get('name') or 'no name'}) used the most data today.\n\n"
                f"- Signed in: {', '.join(users) or 'nobody'}\n- Lookups: {detail.get('lookups')}, "
                f"blocked: {detail.get('blocks')}\n- Based on {len(results)} lookups on the box")
        return msg(model, [{"type": "text", "text": text}], "end_turn")
    return msg(model, [{"type": "text", "text": "Hello from the stand-in."}], "end_turn")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("request-id", "req_test")
        self.end_headers()
        self.wfile.write(b)

    def _key(self):
        a = self.headers.get("authorization") or ""
        return self.headers.get("x-api-key") or (a[7:] if a.startswith("Bearer ") else None)

    def _log(self, body):
        with open(LOG, "a") as f:
            f.write(json.dumps({"path": self.path, "key": self._key(),
                                "beta": self.headers.get("anthropic-beta"), "body": body}) + "\n")

    def _auth(self):
        if (self._key() or "").startswith("sk-test-bad"):
            self._send(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
            return False
        return True

    def do_GET(self):
        self._log(None)
        if not self._auth():
            return
        if self.path.startswith("/v1/models"):
            return self._send(200, {"data": MODELS, "has_more": False, "first_id": MODELS[0]["id"],
                                    "last_id": MODELS[-1]["id"]})
        self._send(404, {"type": "error", "error": {"type": "not_found_error", "message": "no"}})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        self._log(body)
        if not self._auth():
            return
        if not self.path.startswith("/v1/messages"):
            return self._send(404, {"type": "error", "error": {"type": "not_found_error", "message": "no"}})
        if body.get("model") == "old-model" and "fallbacks" in body:
            return self._send(400, {"type": "error", "error": {"type": "invalid_request_error",
                                                               "message": "fallbacks: not supported for this model"}})
        self._send(200, answer(body))


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT)
srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
