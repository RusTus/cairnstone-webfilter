"""Settings, Terminal: a root shell on the box, in the browser.

Safeguards (a shell on the box is the keys to everything):
  - off until an administrator turns it on (with their password); turning it off closes open shells
  - administrators only; the password, and the two-step code when the account has one, every time a shell opens
  - a one-use ticket (30 seconds) joins the password check to the connection; the connection must come from this
    web interface's own page (Origin) with the same signed-in administrator
  - closes after IDLE seconds with no typing (15 minutes), and after MAX_HOURS in any case; at most MAX_OPEN at once
  - every turn on/off, open, refusal and close goes in the Admin log (who, from where, how long)

The shell runs as its own transient systemd unit (systemd-run --pty), not inside this service, whose sandbox makes
most of the disk read-only. The page is /terminal (terminal.html), shown in a frame on the Settings page; it has
its own CSP because xterm.js writes its colours into a <style> element.
"""
import asyncio
import fcntl
import json
import os
import pty
import secrets
import shlex
import signal
import struct
import subprocess
import tempfile
import termios
import threading
import time

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit

router = APIRouter(prefix="/api/terminal")
FILE = os.path.join(STATE_DIR, "terminal.json")
IDLE = int(os.environ.get("WSA_TERMINAL_IDLE", "900"))
WARN = min(60, IDLE // 3)        # say so this long before closing for being idle
MAX_HOURS = 8
MAX_OPEN = 3
TICKET_SECS = 30
CMD = os.environ.get("WSA_TERMINAL_CMD", "systemd-run --pty --quiet --collect --unit={unit} "
                     "--setenv=TERM=xterm-256color --setenv=HOME=/root --working-directory=/root /bin/bash -l")
SYSTEMCTL = os.environ.get("WSA_SYSTEMCTL", "systemctl")
_LOCK = threading.Lock()
TICKETS: dict[str, dict] = {}
OPEN: dict[str, dict] = {}       # id -> {user, ip, start, last, close: callable}


def _load() -> dict:
    try:
        with open(FILE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(d: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".terminal-")
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.replace(tmp, FILE)


def enabled() -> bool:
    return bool(_load().get("enabled"))


def _ip(conn) -> str:
    return conn.client.host if conn.client else "?"


def _password(user: str, pw: str) -> bool:
    """The signed-in administrator's own password again (a local account, or a directory one)."""
    from . import auth
    if auth._password_ok(user, pw) and auth.role_of(user) == "admin":
        return True
    if "@" in user:
        from . import directory
        got = directory.sign_in(user, pw)
        return bool(got) and got[0] == user and got[1] == "admin"
    return False


def _verify(user: str, ip: str, pw: str, code: str, what: str) -> None:
    """Password (and two-step code) with the sign-in page's limit on failed attempts."""
    from . import auth, totp
    keys = (f"ip:{ip}", f"term:{user.lower()}|{ip}")
    auth._check_and_count(keys)
    if not _password(user, pw):
        audit(user, "terminal-refused", ip=ip, why="wrong password", step=what)
        time.sleep(1)
        raise HTTPException(403, "Wrong password.")
    if totp.enabled(user):
        if not code.strip():
            with auth._LOCK:  # the password was right: not a failed attempt; the code comes next
                for k in keys:
                    if auth.FAILS.get(k):
                        auth.FAILS[k].pop()
            raise HTTPException(428, "Enter the code from your phone too.")
        if not totp.check(user, code):
            audit(user, "terminal-refused", ip=ip, why="wrong code", step=what)
            time.sleep(1)
            raise HTTPException(403, "Wrong code. Use the newest code from the app.")
    with auth._LOCK:
        for k in keys:
            auth.FAILS.pop(k, None)


def _public(user: str) -> dict:
    from . import totp
    d = _load()
    now = time.time()
    with _LOCK:
        shells = [{"id": k, "user": v["user"], "ip": v["ip"], "start": int(v["start"]), "idle": int(now - v["last"]),
                   "mine": v["user"] == user} for k, v in OPEN.items()]
    return {"enabled": bool(d.get("enabled")), "by": d.get("by"), "t": d.get("t"), "idle_minutes": IDLE // 60,
            "max_hours": MAX_HOURS, "max_open": MAX_OPEN, "twostep": totp.enabled(user), "open": shells}


@router.get("")
def get_terminal(user: str = Depends(admin_user)):
    return _public(user)


class Setting(BaseModel):
    enabled: bool
    password: str = Field("", max_length=1024)
    code: str = Field("", max_length=20)


@router.put("/settings")
def put_settings(body: Setting, request: Request, user: str = Depends(admin_user)):
    ip = _ip(request)
    if body.enabled:
        _verify(user, ip, body.password, body.code, "turn on")
    with _LOCK:
        d = _load()
        d.update(enabled=body.enabled, by=user, t=int(time.time()))
        _save(d)
        closing = [v["close"] for v in OPEN.values()] if not body.enabled else []
    for c in closing:
        c("the terminal was turned off")
    audit(user, "terminal-on" if body.enabled else "terminal-off", ip=ip)
    return _public(user)


class Open(BaseModel):
    password: str = Field(min_length=1, max_length=1024)
    code: str = Field("", max_length=20)


@router.post("/open")
def open_shell(body: Open, request: Request, user: str = Depends(admin_user)):
    if not enabled():
        raise HTTPException(409, "The web terminal is off. Turn it on first.")
    with _LOCK:
        if len(OPEN) >= MAX_OPEN:
            raise HTTPException(409, f"{MAX_OPEN} terminals are open already. Close one first.")
    ip = _ip(request)
    _verify(user, ip, body.password, body.code, "open")
    t = secrets.token_urlsafe(24)
    now = time.time()
    with _LOCK:
        for k in [k for k, v in TICKETS.items() if v["exp"] < now]:
            del TICKETS[k]
        TICKETS[t] = {"user": user, "ip": ip, "exp": now + TICKET_SECS}
    return {"ticket": t}


class Close(BaseModel):
    id: str = Field(max_length=40)


@router.post("/close")
def close_shell(body: Close, user: str = Depends(admin_user)):
    with _LOCK:
        s = OPEN.get(body.id)
    if not s:
        raise HTTPException(404, "That terminal is not open.")
    s["close"](f"closed by {user}")
    return {"ok": True}


def _same_origin(ws: WebSocket) -> bool:
    origin, host = ws.headers.get("origin", ""), ws.headers.get("host", "")
    return bool(host) and origin in (f"https://{host}", f"http://{host}")


@router.websocket("/ws")
async def shell(ws: WebSocket):
    from . import auth
    ticket = ws.query_params.get("ticket", "")
    with _LOCK:
        tk = TICKETS.pop(ticket, None)
    s = auth._session(ws)  # the session cookie (sent by the browser with the connection)
    ip = _ip(ws)
    from . import webconf
    with _LOCK:
        room = len(OPEN) < MAX_OPEN
    # (the web interface's address allow-list does not see WebSocket connections: check it here, and the
    # ticket must be used from the address that asked for it)
    ok = (tk and tk["exp"] >= time.time() and s and s.get("role", "admin") == "admin" and s["user"] == tk["user"]
          and tk["ip"] == ip and webconf.allowed(ip) and room and _same_origin(ws) and enabled())
    if not ok:
        if tk or s:
            audit(s["user"] if s else tk["user"], "terminal-refused", ip=ip, why="connection check failed")
        await ws.close(code=4403)
        return
    user = tk["user"]
    await ws.accept()
    sid = secrets.token_hex(6)
    unit = f"wsa-terminal-{sid}"
    pid, fd = pty.fork()
    if pid == 0:  # the child: the shell (through systemd-run, outside this service's sandbox)
        try:
            argv = [a.replace("{unit}", unit) for a in shlex.split(CMD)]
            os.execvp(argv[0], argv)
        finally:
            os._exit(127)
    loop = asyncio.get_running_loop()
    out: asyncio.Queue = asyncio.Queue()
    done = asyncio.Event()
    why = {"text": "closed"}
    start = time.time()
    meta = {"user": user, "ip": ip, "start": start, "last": start}

    def close(reason: str) -> None:
        if not done.is_set():
            why["text"] = reason
            loop.call_soon_threadsafe(done.set)
    meta["close"] = close
    with _LOCK:
        OPEN[sid] = meta
    audit(user, "terminal-open", ip=ip, id=sid)

    def readable() -> None:
        try:
            data = os.read(fd, 65536)
        except OSError:
            data = b""
        if not data:
            loop.remove_reader(fd)
            close("the shell ended")
        else:
            out.put_nowait(data)
    loop.add_reader(fd, readable)

    async def pump_out():
        while True:
            data = await out.get()
            await ws.send_bytes(data)

    async def pump_in():
        while True:
            m = await ws.receive()
            if m["type"] == "websocket.disconnect":
                close("the page was closed")
                return
            try:
                msg = json.loads(m.get("text") or "{}")
            except ValueError:
                continue
            if "i" in msg and isinstance(msg["i"], str):
                meta["last"] = time.time()
                os.write(fd, msg["i"].encode())
            elif "r" in msg:
                try:
                    cols, rows = (max(2, min(500, int(x))) for x in msg["r"])
                    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                except (TypeError, ValueError, OSError):
                    pass

    async def watch():
        warned = False
        while True:
            await asyncio.sleep(1)
            now = time.time()
            idle = now - meta["last"]
            if idle >= IDLE:
                close(f"no typing for {IDLE // 60 or IDLE} {'minutes' if IDLE >= 60 else 'seconds'}")
                return
            if idle >= IDLE - WARN and not warned:
                warned = True
                await ws.send_text(json.dumps({"notice": f"Closing in {WARN} seconds: nothing typed for a while."}))
            elif idle < IDLE - WARN:
                warned = False
            if now - start >= MAX_HOURS * 3600:
                close(f"open for {MAX_HOURS} hours")
                return

    tasks = [asyncio.create_task(t()) for t in (pump_out, pump_in, watch)]
    stop = asyncio.create_task(done.wait())
    try:
        await asyncio.wait([stop, *tasks], return_when=asyncio.FIRST_COMPLETED)
        if not done.is_set():
            close("the connection ended")
    finally:
        for t in (*tasks, stop):
            t.cancel()
        try:
            loop.remove_reader(fd)
        except (ValueError, OSError):
            pass
        while not out.empty():  # the last output, then why it closed
            try:
                await ws.send_bytes(out.get_nowait())
            except Exception:  # noqa: BLE001 - the page may be gone
                break
        try:
            await ws.send_text(json.dumps({"closed": why["text"]}))
            await ws.close()
        except Exception:  # noqa: BLE001
            pass
        _end(pid, fd, unit)
        with _LOCK:
            OPEN.pop(sid, None)
        audit(user, "terminal-close", ip=ip, id=sid, seconds=int(time.time() - start), why=why["text"])


def _end(pid: int, fd: int, unit: str) -> None:
    try:
        os.close(fd)  # the shell sees a hang-up
    except OSError:
        pass
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGKILL):
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                break
            os.kill(pid, sig)
        except ChildProcessError:
            break
        except OSError:
            pass
        time.sleep(0.3)
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass
    if "{unit}" in CMD:  # whatever the shell started goes too
        subprocess.run([SYSTEMCTL, "stop", "--no-block", unit], capture_output=True, timeout=10)
