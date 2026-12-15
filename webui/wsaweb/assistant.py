"""Assistant: questions about the network in plain language, answered by a hosted model through the vendor's API.

Off by default and admin-only. The organisation brings its own API key (an API key, separate from chat
subscriptions); the model is chosen from the list the API offers for that key, never fixed in code.

How a question is answered: the model gets the question and a set of read-only lookups on this box (activity,
devices, reports, users, policy, intrusion alerts, status). It asks for the lookups it needs; the box runs them and
sends back only those results. Raw logs never leave the box. Every lookup is shown with the answer, with a link to
the same view in the web UI, so nothing has to be taken on trust.

"Hide names and addresses" (on by default) replaces user names, device names and local addresses with
placeholders (user-1, device-1, addr-1) before anything is sent, and puts the real ones back in the answer shown
here. Public addresses and site names are sent as they are (they are what the questions are about).

The client library (the vendor's official SDK) is installed by install.sh into the web UI's own Python
environment; without it the page says so and everything else keeps working.
"""
import ipaddress
import json
import os
import re
import secrets
import ssl
import threading
import time
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, current_user

CONF = os.environ.get("WSA_ASSISTANT_CONF", "/etc/wsa/assistant.json")
SPEND = os.path.join(STATE_DIR, "assistant-spend.json")  # this month's tokens (for the rough cost on the page)
CACHED_SHARE = 0.1  # cached input is billed at about a tenth of the input price (the rough cost only)
API_URL = os.environ.get("WSA_ASSISTANT_URL") or None       # tests: a stand-in API
API_CA = os.environ.get("WSA_ASSISTANT_CA") or None         # tests: the stand-in's certificate (still verified)
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
MAX_LOOKUPS = 12
MAX_ROWS = 100
MAX_RESULT = 40000
JOB_TTL = 3600
EFFORTS = ("", "low", "medium", "high")
# Server-side fallback when a model declines (sent where the API accepts it; dropped for models that do not)
FALLBACK_BETA = "server-side-fallback-2026-07-01"

router = APIRouter(prefix="/api/assistant")
_LOCK = threading.Lock()
_JOBS: dict[str, dict] = {}
_NO_FALLBACK: set[str] = set()
_NO_EFFORT: set[str] = set()


def sdk():
    """The vendor SDK, or None when it is not installed."""
    try:
        import anthropic
        return anthropic
    except ImportError:
        return None


# ---- settings (/etc/wsa/assistant.json, 0600; the key is never sent back to the browser) ----
def _load() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    return {"enabled": bool(d.get("enabled")), "key": str(d.get("key", "")), "model": str(d.get("model", "")),
            "effort": d.get("effort", "medium") if d.get("effort", "medium") in EFFORTS else "medium",
            "mask": d.get("mask", True) is not False,
            # $ per million tokens, typed in by an administrator from the vendor's price list (0: no cost shown)
            "price_in": _price(d.get("price_in")), "price_out": _price(d.get("price_out"))}


def _price(v) -> float:
    try:
        v = float(v)
    except (TypeError, ValueError):
        return 0.0
    return v if 0 <= v <= 1000 else 0.0


def cost(u: dict, d: dict) -> float | None:
    """Rough dollars for these tokens, from the prices typed in (None when there are none)."""
    if not d["price_in"] and not d["price_out"]:
        return None
    return ((u.get("input", 0) + u.get("cached", 0) * CACHED_SHARE) * d["price_in"] + u.get("output", 0) * d["price_out"]) / 1e6


def _month() -> dict:
    m = time.strftime("%Y-%m")
    try:
        with open(SPEND) as f:
            s = json.load(f)
        if isinstance(s, dict) and s.get("month") == m:
            return s
    except (OSError, ValueError):
        pass
    return {"month": m, "questions": 0, "input": 0, "cached": 0, "output": 0}


def _add_spend(u: dict) -> None:
    with _SPEND_LOCK:
        s = _month()
        s["questions"] += 1
        for k in ("input", "cached", "output"):
            s[k] += int(u.get(k, 0))
        try:
            os.makedirs(STATE_DIR, exist_ok=True)
            with open(SPEND + ".new", "w") as f:
                json.dump(s, f)
            os.replace(SPEND + ".new", SPEND)
        except OSError:
            pass


_SPEND_LOCK = threading.Lock()


def _save(d: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(CONF)), exist_ok=True)
    tmp = CONF + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, CONF)


def _audit(user: str, what: dict) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "assistant", **what}) + "\n")
    except OSError:
        pass


def _public(d: dict) -> dict:
    return {"installed": sdk() is not None, "enabled": d["enabled"], "has_key": bool(d["key"]),
            "key_hint": ("…" + d["key"][-4:]) if len(d["key"]) >= 8 else "", "model": d["model"],
            "effort": d["effort"], "mask": d["mask"], "price_in": d["price_in"], "price_out": d["price_out"],
            "month": {**_month(), "cost": cost(_month(), d)}}


def _client(key: str):
    a = sdk()
    kw = {"api_key": key, "max_retries": 2, "timeout": 120.0}
    if API_URL:
        kw["base_url"] = API_URL
    if API_CA:   # verification stays on; only the trusted certificate changes
        kw["http_client"] = a.DefaultHttpxClient(verify=ssl.create_default_context(cafile=API_CA))
    return a.Anthropic(**kw)


def _api_error(e) -> str:
    a = sdk()
    if isinstance(e, a.AuthenticationError):
        return "The API key was refused. Check it, or make a new one."
    if isinstance(e, a.PermissionDeniedError):
        return "This API key may not use that model."
    if isinstance(e, a.NotFoundError):
        return "The API does not know that model. Choose another one under Settings."
    if isinstance(e, a.RateLimitError):
        return "The API is busy or the key's limit is reached. Try again in a minute."
    if isinstance(e, a.APIStatusError):
        return f"The API returned an error ({e.status_code}): {getattr(e, 'message', '')}"[:400]
    if isinstance(e, a.APIConnectionError):
        return "Could not reach the API. The box needs outbound HTTPS to it."
    return str(e)[:400]


# ---- hiding names and addresses ----
_IP4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IP6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{1,4}:){1,7}:?[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{1,4}){0,6}(?![\w:])")
_PH = re.compile(r"\b(addr|user|device)-(\d+)\b")
_USER_KEYS = {"user", "by", "account", "username"}
_NAME_KEYS = {"name", "admin_name", "auto_name", "hostname", "device_name"}


def _local_ip(s: str) -> bool:
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return False
    return a.is_private or a.is_link_local or a.is_loopback or (a.version == 4 and a in _CGNAT)


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


class Masker:
    """Real names and local addresses <-> placeholders, for one question."""

    def __init__(self, on: bool, users=(), names=()):
        self.on = on
        self.fwd: dict[str, str] = {}
        self.back: dict[str, str] = {}
        self.count = {"addr": 0, "user": 0, "device": 0}
        self._rx = None
        for u in users:
            self.add(u, "user")
        for n in names:
            self.add(n, "device")

    def add(self, real, kind: str) -> None:
        if not self.on or not isinstance(real, str):
            return
        real = real.strip()
        if len(real) < 2 or real in self.fwd or _PH.fullmatch(real):
            return
        self.count[kind] += 1
        ph = f"{kind}-{self.count[kind]}"
        self.fwd[real], self.back[ph] = ph, real
        self._rx = None

    def _names_rx(self):
        if self._rx is None:
            words = sorted((k for k in self.fwd if not _local_ip(k)), key=len, reverse=True)
            self._rx = re.compile("|".join(r"(?<![\w.-])" + re.escape(w) + r"(?![\w-])" for w in words)) if words else False
        return self._rx

    def text(self, s: str) -> str:
        if not self.on or not s:
            return s
        rx = self._names_rx()
        if rx:
            s = rx.sub(lambda m: self.fwd[m[0]], s)

        def ip(m):
            v = m[0]
            if not _local_ip(v):
                return v
            self.add(v, "addr")
            return self.fwd.get(v, v)
        return _IP6.sub(ip, _IP4.sub(ip, s))

    def learn(self, obj, key: str = "") -> None:
        """Register user and device names found in a lookup result (by the field they are in)."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                self.learn(v, k)
        elif isinstance(obj, list):
            for v in obj:
                self.learn(v, key)
        elif isinstance(obj, str) and obj and not _local_ip(obj):
            if key in _USER_KEYS:
                self.add(obj, "user")
            elif key in _NAME_KEYS and (" " in obj or "." not in obj):   # not a site name
                self.add(obj, "device")

    def obj(self, o):
        if not self.on:
            return o
        if isinstance(o, dict):
            return {self.text(str(k)): self.obj(v) for k, v in o.items()}
        if isinstance(o, list):
            return [self.obj(v) for v in o]
        if isinstance(o, str):
            return self.text(o)
        return o

    def real(self, s):
        """Placeholders back to the real values (answers shown here, and the lookups the model asks for)."""
        if isinstance(s, dict):
            return {k: self.real(v) for k, v in s.items()}
        if isinstance(s, list):
            return [self.real(v) for v in s]
        if not self.on or not isinstance(s, str):
            return s
        return _PH.sub(lambda m: self.back.get(m[0], m[0]), s)


def _seed_names() -> tuple[list[str], list[str]]:
    from . import devices, users
    try:
        binds = users.bindings()
        us = [b.get("user") for b in binds.values() if b.get("user")]
    except Exception:  # noqa: BLE001 - best effort
        us = []
    try:
        admin, auto = devices.Ident().name_maps()
        ns = list(admin.values()) + list(auto.values()) + list(devices.load_saved().values())
    except Exception:  # noqa: BLE001
        ns = []
    return us, ns


# ---- lookups the model may ask for (read-only; the same functions the web UI's pages use) ----
def _int(v, lo: int, hi: int, default: int) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def _s(v, n: int = 253) -> str:
    return str(v or "").strip()[:n]


def _q(**kw) -> str:
    from urllib.parse import urlencode
    return urlencode({k: v for k, v in kw.items() if v not in ("", None, 0)})


TOOLS = [
    {"name": "activity_summary", "description":
        "Totals for the whole network over the last N hours: lookups, blocks, data used, top blocked categories and "
        "sites, busiest devices, sites and devices using the most data, latest blocks. Covers up to about 31 days "
        "of recent activity held in memory.",
     "input_schema": {"type": "object", "properties": {"hours": {"type": "integer", "minimum": 1, "maximum": 744}},
                      "required": ["hours"], "additionalProperties": False}},
    {"name": "search_activity", "description":
        "Individual events, newest first: DNS lookups (kind dns: result pass or block), connections (kind conn: "
        "result allow or block) and finished connections with data used (kind end: bytes_up, bytes_down, seconds). "
        "Filter by device address, part of a site name, result and kind. Times are Unix seconds.",
     "input_schema": {"type": "object", "properties": {
         "hours": {"type": "integer", "minimum": 1, "maximum": 744},
         "device": {"type": "string", "description": "Device address exactly, or empty"},
         "site": {"type": "string", "description": "Part of the site name, or empty"},
         "result": {"type": "string", "enum": ["", "pass", "allow", "block", "end"]},
         "kind": {"type": "string", "enum": ["", "dns", "conn", "end"]},
         "limit": {"type": "integer", "minimum": 1, "maximum": MAX_ROWS}},
         "required": ["hours"], "additionalProperties": False}},
    {"name": "list_devices", "description":
        "Devices the box has seen: address, names (given by the admin, or detected), maker, who is signed in, "
        "first and last seen, lookups, blocks and data in the last N hours.",
     "input_schema": {"type": "object", "properties": {
         "hours": {"type": "integer", "minimum": 1, "maximum": 744},
         "seen_within_days": {"type": "integer", "minimum": 0, "maximum": 3650,
                              "description": "0 for all known devices"}},
         "required": ["hours"], "additionalProperties": False}},
    {"name": "device_detail", "description":
        "One device: names, maker, signed-in user, policy group, top sites, blocks, data and a timeline of "
        "what it did over the last N hours.",
     "input_schema": {"type": "object", "properties": {
         "device": {"type": "string", "description": "Device address"},
         "hours": {"type": "integer", "minimum": 1, "maximum": 744}},
         "required": ["device", "hours"], "additionalProperties": False}},
    {"name": "history_report", "description":
        "Long-term reports (kept for months, per hour): top sites, categories, devices and users with lookups, "
        "blocks and data, over the last N days, optionally for one device, user, site or category, or only "
        "blocked or only warn-page continues.",
     "input_schema": {"type": "object", "properties": {
         "days": {"type": "integer", "minimum": 1, "maximum": 3660},
         "device": {"type": "string"}, "user": {"type": "string"}, "site": {"type": "string"},
         "category": {"type": "string"}, "only": {"type": "string", "enum": ["", "blocked", "continued"]}},
         "required": ["days"], "additionalProperties": False}},
    {"name": "signed_in_users", "description":
        "Who is signed in at which address (from the domain controllers), with their policy group, and the "
        "domain controllers reporting logons.",
     "input_schema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "policy", "description":
        "The filtering policy: mode (block, warn or audit only) and the groups: who each covers (subnets, domain "
        "groups), blocked categories, protection switches, Always allow and Always block lists.",
     "input_schema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "intrusion_alerts", "description":
        "Intrusion detection alerts (if it is turned on) over the last N hours: rule, severity (1 high, 2 medium, "
        "3 low), device on our network, the other side, ports.",
     "input_schema": {"type": "object", "properties": {
         "hours": {"type": "integer", "minimum": 1, "maximum": 168},
         "device": {"type": "string"},
         "severity": {"type": "integer", "minimum": 0, "maximum": 3, "description": "0 for all"}},
         "required": ["hours"], "additionalProperties": False}},
    {"name": "box_status", "description":
        "The box itself: services running, bridge and ports, block lists and when they were updated, "
        "CPU, memory and disk.",
     "input_schema": {"type": "object", "properties": {}, "additionalProperties": False}},
]
_TOOL_NAMES = {t["name"] for t in TOOLS}
LABELS = {"activity_summary": "Activity summary", "search_activity": "Activity search", "list_devices": "Devices",
          "device_detail": "Device", "history_report": "Reports", "signed_in_users": "Signed-in users",
          "policy": "Policy", "intrusion_alerts": "Intrusion alerts", "box_status": "Box status"}


def _cap(o, depth: int = 0):
    """At most MAX_ROWS items in any list (the model gets the size)."""
    if isinstance(o, list):
        out = [_cap(v, depth + 1) for v in o[:MAX_ROWS]]
        if len(o) > MAX_ROWS:
            out.append(f"... {len(o) - MAX_ROWS} more not shown")
        return out
    if isinstance(o, dict):
        return {k: _cap(v, depth + 1) for k, v in o.items()}
    return o


def run_tool(name: str, inp: dict, user: str) -> tuple[object, str]:
    """(result, link to the same view in the web UI)."""
    from . import activity, devices, history, ids, policy, status, users
    inp = inp if isinstance(inp, dict) else {}
    if name == "activity_summary":
        h = _int(inp.get("hours"), 1, 744, 24)
        return activity.get_summary(hours=h, user=user), "#/dashboard"
    if name == "search_activity":
        h = _int(inp.get("hours"), 1, 744, 24)
        dev, site = _s(inp.get("device"), 64), _s(inp.get("site"))
        res = _s(inp.get("result"), 8)
        kind = _s(inp.get("kind"), 8)
        rows = activity.search(activity.STORE.snapshot(), int(time.time()) - h * 3600, dev, site,
                               res if res in ("pass", "allow", "block", "end") else "",
                               kind if kind in ("dns", "conn", "end") else "",
                               _int(inp.get("limit"), 1, MAX_ROWS, 50))
        return {"events": rows, "count": len(rows)}, "#/activity?" + _q(client=dev, site=site, hours=h)
    if name == "list_devices":
        h = _int(inp.get("hours"), 1, 744, 168)
        return devices.get_devices(hours=h, within=_int(inp.get("seen_within_days"), 0, 3650, 0), away=0,
                                   ca="", user=user), "#/devices"
    if name == "device_detail":
        dev = _s(inp.get("device"), 64)
        return devices.get_device(addr=dev, hours=_int(inp.get("hours"), 1, 744, 24), tl_page=0, tl_until=0, user=user), \
            "#/device?" + _q(ip=dev)
    if name == "history_report":
        d = _int(inp.get("days"), 1, 3660, 7)
        f = {"client": _s(inp.get("device"), 64), "user": _s(inp.get("user"), 260), "site": _s(inp.get("site")),
             "category": _s(inp.get("category"), 40),
             "only": _s(inp.get("only"), 10) if inp.get("only") in ("blocked", "continued") else ""}
        return history.get_report(days=d, since=0, until=0, u=user, **f), "#/reports?" + _q(days=d, **f)
    if name == "signed_in_users":
        return users.get_users(user=user), "#/users"
    if name == "policy":
        p = policy.get_policy(user=user)
        return {k: v for k, v in p.items() if k != "version"}, "#/policy"
    if name == "intrusion_alerts":
        sev = _int(inp.get("severity"), 0, 3, 0)
        dev = _s(inp.get("device"), 64)
        return ids.get_alerts(hours=_int(inp.get("hours"), 1, 168, 24), device=dev or None, sev=sev or None,
                              quiet=True, limit=MAX_ROWS, user=user), "#/intrusions"
    if name == "box_status":
        return status.get_status(user=user), "#/status"
    raise ValueError(f"no such lookup: {name}")


SYSTEM = """You answer questions from the administrator of a network web filter (a transparent bridge that filters \
DNS and connections for an organisation's network) about what happens on that network.

Use the lookups to find the facts; do not guess. Look up only what the question needs, and prefer narrow lookups \
(one device, one site, a short time) to broad ones. Device addresses are what most lookups filter on: find a \
device's address by its name with list_devices first. Recent activity (search_activity, activity_summary) covers \
about the last month in detail; history_report covers months per hour.

Answer in plain language for a busy administrator: start with the direct answer in one or two sentences, then the \
few facts that support it (counts, times, sites, devices). Use short paragraphs or a short list, no tables, no \
headings. Give times in the box's local time shown with the question. Say plainly when the data cannot answer the \
question (for example, page contents and searches are not visible, only which sites were used). Names such as \
user-1, device-1 or addr-1 are placeholders for real names and addresses: use them exactly as written. You cannot \
change anything on the box."""


def _create(client, cfg: dict, messages: list, system: str = SYSTEM, tools: list | None = TOOLS):
    a = sdk()
    model = cfg["model"]
    kw = {"model": model, "max_tokens": 16000, "system": system, "messages": messages,
          "cache_control": {"type": "ephemeral"}}
    if tools:
        kw["tools"] = tools
    if cfg["effort"] and model not in _NO_EFFORT:
        kw["output_config"] = {"effort": cfg["effort"]}
    if model not in _NO_FALLBACK:
        kw["betas"], kw["fallbacks"] = [FALLBACK_BETA], "default"
    for _ in range(3):
        try:
            return client.beta.messages.create(**kw)
        except a.BadRequestError as e:
            msg = str(getattr(e, "message", e)).lower()
            if "fallback" in msg and "fallbacks" in kw:
                _NO_FALLBACK.add(model)
                kw.pop("fallbacks")
                kw.pop("betas")
            elif ("effort" in msg or "output_config" in msg) and "output_config" in kw:
                _NO_EFFORT.add(model)
                kw.pop("output_config")
            else:
                raise
    return client.beta.messages.create(**kw)


def _run(job: dict, cfg: dict, question: str, history: list, user: str) -> None:
    us, ns = _seed_names()
    m = Masker(cfg["mask"], us, ns)
    lookups = []
    try:
        client = _client(cfg["key"])
        msgs = []
        for h in history:
            msgs.append({"role": "user", "content": m.text(h["q"])})
            msgs.append({"role": "assistant", "content": m.text(h["a"]) or "(no answer)"})
        now = datetime.now().astimezone()
        msgs.append({"role": "user", "content": f"Box local time now: {now:%Y-%m-%d %H:%M %Z} (UTC{now:%z}). "
                     f"Unix time now: {int(now.timestamp())}.\n\nQuestion: {m.text(question)}"})
        text = ""
        while True:
            r = _create(client, cfg, msgs)
            u = r.usage
            job["usage"]["input"] += (u.input_tokens or 0) + (getattr(u, "cache_creation_input_tokens", 0) or 0)
            job["usage"]["cached"] += getattr(u, "cache_read_input_tokens", 0) or 0
            job["usage"]["output"] += u.output_tokens or 0
            job["model"] = r.model
            text = "".join(b.text for b in r.content if b.type == "text")
            if r.stop_reason == "refusal":
                job["error"] = "The model declined to answer this question."
                break
            if r.stop_reason == "pause_turn":
                msgs.append({"role": "assistant", "content": r.content})
                continue
            calls = [b for b in r.content if b.type == "tool_use"]
            if r.stop_reason != "tool_use" or not calls:
                if r.stop_reason == "max_tokens":
                    text += "\n\n(The answer was cut short.)"
                break
            msgs.append({"role": "assistant", "content": r.content})
            results = []
            for c in calls:
                inp = m.real(c.input if isinstance(c.input, dict) else {})
                step = {"tool": c.name, "label": LABELS.get(c.name, c.name), "input": inp, "link": "", "rows": None}
                job["steps"].append(step)
                if len(lookups) >= MAX_LOOKUPS:
                    results.append({"type": "tool_result", "tool_use_id": c.id, "is_error": True,
                                    "content": "No more lookups for this question. Answer with what you have."})
                    step["error"] = "limit reached"
                    continue
                lookups.append(c.name)
                try:
                    if c.name not in _TOOL_NAMES:
                        raise ValueError("no such lookup")
                    out, step["link"] = run_tool(c.name, inp, user)
                    out = _cap(json.loads(json.dumps(out, default=str)))
                    m.learn(out)
                    body = json.dumps(m.obj(out), separators=(",", ":"))
                    if len(body) > MAX_RESULT:
                        body = body[:MAX_RESULT] + " ... (cut: ask for a narrower lookup)"
                    step["rows"] = _rows(out)
                    results.append({"type": "tool_result", "tool_use_id": c.id, "content": body})
                except HTTPException as e:
                    step["error"] = str(e.detail)
                    results.append({"type": "tool_result", "tool_use_id": c.id, "is_error": True,
                                    "content": m.text(str(e.detail))})
                except Exception as e:  # noqa: BLE001 - reported to the model and shown with the step
                    step["error"] = str(e)[:200]
                    results.append({"type": "tool_result", "tool_use_id": c.id, "is_error": True,
                                    "content": "The lookup failed: " + m.text(str(e)[:200])})
            msgs.append({"role": "user", "content": results})
        job["answer"] = m.real(text).strip()
    except Exception as e:  # noqa: BLE001 - shown on the page
        job["error"] = _api_error(e) if sdk() else str(e)
    job["status"] = "error" if job.get("error") and not job.get("answer") else "done"
    job["done"] = int(time.time())
    job["cost"] = cost(job["usage"], cfg)
    _add_spend(job["usage"])
    _audit(user, {"what": "question", "question": question[:500], "lookups": lookups, "model": job.get("model"),
                  "tokens": job["usage"], "hidden": cfg["mask"], "error": job.get("error"),
                  **({"via": job["via"]} if job.get("via") else {})})


def _rows(out) -> int | None:
    if isinstance(out, list):
        return len(out)
    if isinstance(out, dict):
        for k in ("events", "alerts", "users", "devices", "sites", "groups"):
            if isinstance(out.get(k), list):
                return len(out[k])
    return None


# ---- API ----
@router.get("")
def get_settings(user: str = Depends(current_user)):
    return _public(_load())


class Settings(BaseModel):
    enabled: bool
    key: str = Field("", max_length=300)          # empty: keep the saved key
    model: str = Field("", max_length=100)
    effort: str = Field("medium", max_length=10)
    mask: bool = True
    forget_key: bool = False
    price_in: float = Field(0, ge=0, le=1000)   # $ per million tokens (0: no cost shown)
    price_out: float = Field(0, ge=0, le=1000)


@router.put("")
def put_settings(body: Settings, user: str = Depends(current_user)):
    d = _load()
    key = body.key.strip()
    if key and not re.fullmatch(r"[A-Za-z0-9_\-]{20,300}", key):
        raise HTTPException(422, "That does not look like an API key.")
    if body.effort not in EFFORTS:
        raise HTTPException(422, "Unknown effort level.")
    if body.model and not re.fullmatch(r"[A-Za-z0-9._:@\-]{1,100}", body.model):
        raise HTTPException(422, "Unknown model name.")
    new = {**d, "enabled": body.enabled, "model": body.model.strip(), "effort": body.effort, "mask": body.mask,
           "price_in": body.price_in, "price_out": body.price_out}
    if body.forget_key:
        new["key"], new["enabled"] = "", False
    elif key:
        new["key"] = key
    if new["enabled"]:
        if not sdk():
            raise HTTPException(409, "The client library is not installed on this box. Run the installer again.")
        if not new["key"]:
            raise HTTPException(422, "Add an API key first.")
        if not new["model"]:
            raise HTTPException(422, "Choose a model first.")
    _save(new)
    changes = {k: new[k] for k in ("enabled", "model", "effort", "mask", "price_in", "price_out") if new[k] != d[k]}
    if key and key != d["key"]:
        changes["key"] = "changed"
    if body.forget_key and d["key"]:
        changes["key"] = "removed"
    if changes:
        _audit(user, {"what": "settings", **changes})
    return _public(new)


class Models(BaseModel):
    key: str = Field("", max_length=300)


@router.post("/models")
def list_models(body: Models, user: str = Depends(current_user)):
    """The models this key may use (asks the API; nothing about the network is sent)."""
    if not sdk():
        raise HTTPException(409, "The client library is not installed on this box. Run the installer again.")
    key = body.key.strip() or _load()["key"]
    if not key:
        raise HTTPException(422, "Add an API key first.")
    try:
        out = [{"id": x.id, "name": getattr(x, "display_name", None) or x.id}
               for x in _client(key).models.list(limit=100)]
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, _api_error(e))
    return {"models": out[:100]}


class Turn(BaseModel):
    q: str = Field(max_length=2000)
    a: str = Field("", max_length=20000)


class Ask(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    history: list[Turn] = Field(default_factory=list, max_length=6)


def _expire() -> None:
    cut = time.time() - JOB_TTL
    for k in [k for k, j in _JOBS.items() if j["t"] < cut and j["status"] != "running"]:
        del _JOBS[k]


@router.post("/ask")
def ask(body: Ask, user: str = Depends(current_user)):
    return start(body, user)


def _new_job(user: str, question: str, cfg: dict, via: str = "") -> dict:
    """A job for a question answered in the background (one per person at a time, three in all)."""
    if not cfg["enabled"]:
        raise HTTPException(409, "The assistant is turned off. Turn it on under Settings.")
    if not sdk():
        raise HTTPException(409, "The client library is not installed on this box. Run the installer again.")
    with _LOCK:
        _expire()
        running = [j for j in _JOBS.values() if j["status"] == "running"]
        if any(j["user"] == user for j in running):
            raise HTTPException(429, "Wait for your last question to be answered.")
        if len(running) >= 3:
            raise HTTPException(429, "Other questions are being answered. Try again in a moment.")
        jid = secrets.token_urlsafe(12)
        job = _JOBS[jid] = {"id": jid, "user": user, "t": int(time.time()), "status": "running", "question": question,
                            "steps": [], "answer": "", "error": None,
                            "usage": {"input": 0, "cached": 0, "output": 0}, "model": cfg["model"], "hidden": cfg["mask"],
                            "via": via}
    return job


SUMMARY = """You write a short summary of one person's working day on their computer, for an administrator or manager \
of a business whose staff know their work computers are monitored. You get the day's stretches: when each program, \
window or browser site was in front, how it counts for their policy group (Work, Neutral, Not work), idle and locked \
time, "kept awake" time (only mouse movement, or input made by a program, kept the computer looking used: a mouse \
jiggler), and how many keys, clicks and scrolls there were (counts only: what was typed is never recorded).

Write in plain language: first two or three sentences on the shape of the day (when it started and ended, how much \
was work, the main breaks), then a short list of what the time went on, grouped by task where the window titles \
show it (for example "quotes in Excel", "orders in the ERP"), with times and lengths, then anything worth a closer \
look (long Not work stretches, long idle or kept awake time). No headings, no tables. Be factual and neutral: \
describe, do not judge the person or guess at motives, and say when the data cannot tell (page contents are not \
visible; idle can be a meeting, a phone call or reading). Names such as user-1 or device-1 are placeholders: use \
them exactly as written."""


def summarize(text: str, user: str, what: dict) -> dict:
    """A day summary (Usage for a person, The day), written in the background from the day's stretches as text.
    what: {person, day, reason, computers} for the Admin log and the placeholders."""
    cfg = _load()
    job = _new_job(user, "Summary of the day of " + what["person"], cfg, via="day summary")
    threading.Thread(target=_run_summary, args=(job, cfg, text, user, what), daemon=True).start()
    return _out(job)


def _run_summary(job: dict, cfg: dict, text: str, user: str, what: dict) -> None:
    us, ns = _seed_names()
    m = Masker(cfg["mask"], [what["person"]] + us, list(what.get("computers") or []) + ns)
    try:
        r = _create(_client(cfg["key"]), cfg, [{"role": "user", "content": m.text(text)}], system=SUMMARY, tools=None)
        u = r.usage
        job["usage"]["input"] += (u.input_tokens or 0) + (getattr(u, "cache_creation_input_tokens", 0) or 0)
        job["usage"]["cached"] += getattr(u, "cache_read_input_tokens", 0) or 0
        job["usage"]["output"] += u.output_tokens or 0
        job["model"] = r.model
        if r.stop_reason == "refusal":
            job["error"] = "The model declined to write this summary."
        out = "".join(b.text for b in r.content if b.type == "text")
        if r.stop_reason == "max_tokens":
            out += "\n\n(The summary was cut short.)"
        job["answer"] = m.real(out).strip()
    except Exception as e:  # noqa: BLE001 - shown on the page
        job["error"] = _api_error(e) if sdk() else str(e)
    job["status"] = "error" if job.get("error") and not job.get("answer") else "done"
    job["done"] = int(time.time())
    job["cost"] = cost(job["usage"], cfg)
    _add_spend(job["usage"])
    _audit(user, {"what": "day summary", "person": what["person"], "day": what["day"], "reason": what["reason"],
                  "model": job.get("model"), "tokens": job["usage"], "hidden": cfg["mask"], "error": job.get("error")})


def start(body: Ask, user: str, via: str = "") -> dict:
    """A question, answered in the background: the Assistant page, or (via "phone: <name>") the phone app."""
    cfg = _load()
    job = _new_job(user, body.question.strip(), cfg, via)
    threading.Thread(target=_run, args=(job, cfg, body.question.strip(), [t.model_dump() for t in body.history],
                                        user), daemon=True).start()
    return _out(job)


def _out(job: dict) -> dict:
    return {k: v for k, v in job.items() if k != "user"}


@router.get("/jobs/{jid}")
def get_job(jid: str, user: str = Depends(current_user)):
    return job_for(jid, user)


def job_for(jid: str, user: str) -> dict:
    j = _JOBS.get(jid)
    if not j or j["user"] != user:
        raise HTTPException(404, "No such question (answers are kept for an hour).")
    return _out(j)
