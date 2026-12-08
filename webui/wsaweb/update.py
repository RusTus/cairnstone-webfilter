"""Updates: check for a newer tested version, say so, and install it with one click.

  Checking   every CHECK_EVERY seconds (and on "Check now"): the newest commit on the installed branch whose checks
             (CI) passed and whose programs the dev build has published. A commit still being tested is not offered.
  Telling    a pill in the top bar for administrators, and one email/webhook message per new version (the channels
             set up on the Alerts page).
  Installing the same get.sh as the install command, run as its own transient systemd unit (wsa-update), so it keeps
             going while the installer restarts the web interface. Before changing anything the installer keeps the
             installed version, and goes back to it by itself if the new one does not start.

Automatic  off by default. When an administrator turns it on, a tested version found during the night window
             (NIGHT, box time) is installed by itself, the same way as Update now, and audited as "automatic". Each
             version is tried once: if it fails (and the box goes back), it waits for an administrator.
Pattern from Cairnstone NAS's update.py (repository RusTus/cynthology).
"""
import json
import os
import re
import shlex
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, current_user

REPO = "RusTus/cairnstone-webfilter"
API = os.environ.get("WSA_GITHUB_API", "https://api.github.com")
WEB = os.environ.get("WSA_GITHUB", "https://github.com")
BUILD = os.environ.get("WSA_ROOT", "") + "/etc/wsa/build"
STATE = os.path.join(STATE_DIR, "update.json")
LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "update.log")
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
CHECK_EVERY = float(os.environ.get("WSA_UPDATE_EVERY", str(6 * 3600)))  # 0: no checks in the background (tests)
# the update: outside the web interface (it restarts this service too)
RUN = shlex.split(os.environ.get("WSA_UPDATE_RUN", "systemd-run --unit=wsa-update --collect --quiet"))
UPDATER = os.environ.get("WSA_UPDATER", "/usr/local/sbin/wsa-update")
SYSTEMCTL = os.environ.get("WSA_SYSTEMCTL", "systemctl")
SHA = re.compile(r"^[0-9a-f]{40}$")
MAX_NOTES = 30
# automatic updates: start hour - end hour, box time (when nobody is working; filtering pauses a few seconds)
NIGHT = tuple(int(x) for x in os.environ.get("WSA_UPDATE_NIGHT", "1-5").split("-", 1))

router = APIRouter(prefix="/api/update")
_LOCK = threading.Lock()
_CHECK = threading.Lock()


# ---- state ----
def build() -> dict:
    """What is installed: {branch, installed, commit} from /etc/wsa/build (written by install.sh)."""
    out = {}
    try:
        with open(BUILD) as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                if k in ("branch", "installed", "commit"):
                    out[k] = v
    except OSError:
        pass
    return out


def _state() -> dict:
    try:
        with open(STATE) as f:
            s = json.load(f)
        if isinstance(s, dict):
            s.setdefault("check", True)
            return s
    except (OSError, ValueError):
        pass
    return {"check": True}


def _save(s: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".update-")
    with os.fdopen(fd, "w") as f:
        json.dump(s, f)
    os.replace(tmp, STATE)


def _audit(user: str, what: str, **extra) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "update", "what": what, **extra}) + "\n")
    except OSError:
        pass


# ---- checking ----
def _get(url: str, raw: bool = False):
    req = urllib.request.Request(url, headers={"User-Agent": "web-filter-updates", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as r:  # certificates checked (the default context)
        body = r.read(2 << 20)
    return body.decode().strip() if raw else json.loads(body)


def _when(iso: str) -> int:
    try:
        return int(time.mktime(time.strptime(iso, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone)
    except (TypeError, ValueError):
        return 0


def look(b: dict) -> dict:
    """Ask GitHub what is newest. Returns {state, latest?, error?}; state: up_to_date | available | testing | unknown."""
    branch = b.get("branch") or ""
    if not branch or branch == "local":
        return {"state": "unknown", "error": "Installed from a local copy: update by running the installer."}
    runs = _get(f"{API}/repos/{REPO}/actions/workflows/ci.yml/runs?branch={urllib.request.quote(branch, safe='')}"
                "&status=success&event=push&per_page=1").get("workflow_runs") or []
    if not runs or not SHA.match(runs[0].get("head_sha") or ""):
        return {"state": "unknown", "error": f"No tested version of {branch} yet."}
    tested = runs[0]["head_sha"]
    latest = {"commit": tested, "t": _when(runs[0].get("head_commit", {}).get("timestamp") or runs[0].get("updated_at"))}
    if tested == b.get("commit"):
        return {"state": "up_to_date", "latest": latest}
    try:
        ready = _get(f"{WEB}/{REPO}/releases/download/dev/wsa-dns-x86_64.commit", raw=True)
    except urllib.error.HTTPError:
        ready = ""
    if ready != tested:  # (the programs on offer belong to a newer push that is still being tested)
        return {"state": "testing", "latest": latest}
    if b.get("commit") and SHA.match(b["commit"]):
        try:
            cmp = _get(f"{API}/repos/{REPO}/compare/{b['commit']}...{tested}")
            if cmp.get("status") == "behind":  # (installed is newer than anything tested: nothing to offer)
                return {"state": "up_to_date", "latest": latest}
            latest["count"] = cmp.get("ahead_by", 0)
            latest["notes"] = [{"text": (c["commit"]["message"].split("\n")[0])[:200],
                                "t": _when(c["commit"]["author"]["date"])}
                               for c in reversed(cmp.get("commits") or [])][:MAX_NOTES]
        except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError):
            pass
    return {"state": "available", "latest": latest}


def night(now: float | None = None) -> bool:
    h = time.localtime(now).tm_hour
    return NIGHT[0] <= h < NIGHT[1]


def check(force: bool = False, auto: bool = True) -> dict:
    """Check (at most once a minute unless forced) and remember the answer; tell the administrators once per version."""
    with _CHECK:
        s = _state()
        if not force and time.time() - s.get("checked", 0) < 60:
            return s
        try:
            r = look(build())
        except (urllib.error.URLError, OSError, ValueError) as e:
            r = {"state": s.get("result", {}).get("state", "unknown"), "latest": s.get("result", {}).get("latest"),
                 "error": f"Could not reach GitHub: {getattr(e, 'reason', e)}"}
        with _LOCK:
            s = _state()
            s["checked"], s["result"] = int(time.time()), r
            _save(s)
        if r["state"] == "available" and r["latest"]["commit"] != s.get("told"):
            _tell(r["latest"])
        if auto and r["state"] == "available":
            _auto(r["latest"]["commit"])
        return _state()


def _auto(commit: str) -> None:
    """Automatic updates on, at night, not already tried: install it like Update now."""
    s = _state()
    if not s.get("auto") or not night() or s.get("pending") or s.get("auto_tried") == commit or running():
        return
    with _LOCK:
        s = _state()
        s["auto_tried"] = commit
        _save(s)
    try:
        _launch(commit, "automatic")
    except HTTPException as e:
        with _LOCK:
            s = _state()
            s["last"] = {"t": int(time.time()), "ok": False, "text": f"The automatic update did not start: {e.detail}"}
            _save(s)


def _tell(latest: dict) -> None:
    """One message per new version, on the Alerts page's channels (when any is on)."""
    from . import alerts, branding
    d = alerts.load()
    if d["email"]["enabled"] or d["webhook"]["enabled"]:
        n = latest.get("count") or len(latest.get("notes") or [])
        lines = [f"A new version is ready to install{f' ({n} changes)' if n else ''}."]
        lines += [f"- {x['text']}" for x in (latest.get("notes") or [])[:15]]
        if _state().get("auto"):
            lines.append(f"It installs by itself tonight (between {NIGHT[0]}:00 and {NIGHT[1]}:00). Filtering pauses for a "
                         "few seconds while it restarts.")
        else:
            lines.append("Install it in Settings, Updates (Update now). Filtering pauses for a few seconds while it restarts.")
        errors = alerts._send(d, branding.email_subject("Update ready"), "\n".join(lines),
                              [{"id": "update", "kind": "update", "level": "info"}])
        if errors and len(errors) == int(d["email"]["enabled"]) + int(d["webhook"]["enabled"]):
            return  # nothing got through: told again at the next check
    with _LOCK:
        s = _state()
        s["told"] = latest["commit"]
        _save(s)


def _loop() -> None:
    time.sleep(min(CHECK_EVERY, 300))
    while True:
        try:
            s = _state()
            age = time.time() - s.get("checked", 0)
            # every CHECK_EVERY; with automatic updates on, also hourly during the night window
            if (s.get("check", True) and age >= CHECK_EVERY - 60) or (s.get("auto") and night() and age >= 3540):
                check(force=True)
        except Exception as e:  # noqa: BLE001 - never stop checking for good
            print(f"update check: {e}", flush=True)
        time.sleep(min(CHECK_EVERY, 900))


def after_start() -> None:
    """At startup: did an update started here finish? (The installer restarted this service at its end.)"""
    with _LOCK:
        s = _state()
        p = s.get("pending")
        if not p:
            return
        now = build().get("commit")
        if now == p["commit"]:
            s["last"] = {"t": int(time.time()), "ok": True, "text": "Updated."}
            # what was ready is now installed: up to date (until the next check says otherwise)
            s["result"] = {"state": "up_to_date", "latest": {"commit": now, "t": p.get("t")}}
            s.pop("pending", None)
            _save(s)
            return
        elif running() or time.time() - p.get("t", 0) < 60:
            return  # still going, or just started (its unit may not be active yet)
        else:
            s["last"] = {"t": int(time.time()), "ok": False,
                         "text": "The update did not finish; the installed version is unchanged (see the log below)."}
        s.pop("pending", None)
        s["checked"] = 0
        _save(s)


def start() -> None:
    after_start()
    if CHECK_EVERY > 0:
        threading.Thread(target=_loop, daemon=True, name="updates").start()


def running() -> bool:
    try:
        return subprocess.run([SYSTEMCTL, "is-active", "-q", "wsa-update"], timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _log_tail() -> str:
    try:
        with open(LOG, errors="replace") as f:
            return f.read()[-12000:]
    except OSError:
        return ""


# ---- web ----
def _public(s: dict, admin: bool) -> dict:
    r = s.get("result") or {}
    b = build()
    state = r.get("state", "unknown")
    if state == "available" and b.get("commit") and (r.get("latest") or {}).get("commit") == b.get("commit"):
        state = "up_to_date"  # (installed since that check)
    # just started: the updater's unit may not be active yet
    starting = bool(s.get("pending")) and time.time() - s["pending"].get("t", 0) < 60
    out = {"build": b, "check": s.get("check", True), "auto": bool(s.get("auto")), "night": list(NIGHT),
           "checked": s.get("checked"), "state": state,
           "latest": r.get("latest"), "error": r.get("error"), "running": running() or starting, "last": s.get("last")}
    if admin:
        out["log"] = _log_tail() if out["running"] or s.get("pending") or s.get("last") else ""
    return out


FRESH = 300   # the Updates page asks again when the last answer is older than this


@router.get("")
def get_update(fresh: bool = False, user: str = Depends(current_user)):
    """fresh (the Updates page): check again first when the last answer is over FRESH seconds old, so the page
    never says "up to date" from a check hours ago (unless checking is turned off)."""
    from .auth import role_of
    s = _state()
    if s.get("pending") and not running():
        after_start()
        s = _state()
    elif (fresh and role_of(user) == "admin" and s.get("check", True) and not running() and not s.get("pending")
          and time.time() - s.get("checked", 0) > FRESH):
        s = check(force=True, auto=False)
    return _public(s, role_of(user) == "admin")


@router.post("/check")
def check_now(user: str = Depends(admin_user)):
    return _public(check(force=True), True)


class Settings(BaseModel):
    check: bool
    auto: bool | None = None


@router.put("/settings")
def put_settings(body: Settings, user: str = Depends(admin_user)):
    with _LOCK:
        s = _state()
        s["check"] = body.check
        if body.auto is not None:
            s["auto"] = body.auto
        if s.get("auto"):
            s["check"] = True  # installing by itself needs the checks
        _save(s)
    _audit(user, "settings", check=s["check"], auto=bool(s.get("auto")))
    return _public(_state(), True)


class Run(BaseModel):
    commit: str = Field(max_length=40)


@router.post("/run")
def run_update(body: Run, user: str = Depends(admin_user)):
    s = check(force=True, auto=False)
    r = s.get("result") or {}
    if r.get("state") != "available":
        raise HTTPException(409, "No update is ready to install." + (f" {r['error']}" if r.get("error") else ""))
    if r["latest"]["commit"] != body.commit:
        raise HTTPException(409, "A newer version came out meanwhile. Look at what it changes, then press Update now again.")
    if running():
        raise HTTPException(409, "An update is already running.")
    _launch(body.commit, user)
    return {"started": True}


def _launch(commit: str, user: str) -> None:
    """Start the updater as its own systemd unit (it outlives this service's restart)."""
    branch = build().get("branch") or "main"
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        open(LOG, "w").close()
    except OSError:
        pass
    subprocess.run([SYSTEMCTL, "reset-failed", "wsa-update"], capture_output=True, timeout=10)
    cmd = [*RUN, f"--setenv=WSA_COMMIT={commit}", f"--setenv=WSA_BRANCH={branch}",
           "sh", "-c", f"exec {shlex.quote(UPDATER)} >> {shlex.quote(LOG)} 2>&1"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HTTPException(500, f"Could not start the update: {e}")
    if p.returncode != 0:
        raise HTTPException(500, "Could not start the update: " + (p.stderr.strip() or "unknown error")[-300:])
    with _LOCK:
        s = _state()
        s["pending"] = {"commit": commit, "t": int(time.time()), "user": user}
        s.pop("last", None)
        _save(s)
    _audit(user, "run", commit=commit)
