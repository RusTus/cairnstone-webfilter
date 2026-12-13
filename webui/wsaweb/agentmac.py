"""Settings, Agent, Mac: the Cairnstone Agent on Macs nobody manages (no MDM). See docs/PLAN-AGENT-MAC.md.

An administrator runs one Terminal command on each Mac, once:
    curl -fsSL https://<box>/api/agent/mac/install | sudo sh -s <token>
The script (no secrets in it: the token comes as its argument) fetches the program from this box with the token,
checks it against the checksum written into the script, and runs `wsa-agent install --box ... --token ...`, which sets
up a LaunchDaemon and a LaunchAgent. The program is one universal file for Apple silicon and Intel
(AGENT_DIR/wsa-agent-mac, from the box's own update, built on a Mac by CI).
"""
import hashlib
import os
import secrets
import threading

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, PlainTextResponse

from . import agent

router = APIRouter(prefix="/api/agent/mac")
_SUM: dict = {}
_SUM_LOCK = threading.Lock()


def program_file() -> str:
    return os.path.join(agent.AGENT_DIR, "wsa-agent-mac")


def program() -> dict | None:
    """{version, size, sha256} of the Mac program on this box, or None."""
    p = program_file()
    try:
        st = os.stat(p)
    except OSError:
        return None
    key = (st.st_size, int(st.st_mtime))
    with _SUM_LOCK:
        if _SUM.get("key") != key:
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""):
                    h.update(b)
            _SUM.update(key=key, sha256=h.hexdigest())
        return {"version": agent.program_version(), "size": st.st_size, "sha256": _SUM["sha256"], "signed": signing()}


def signing() -> str:
    """How CI signed the Mac program: "certificate" (our fixed one: Macs keep their permission and update themselves)
    or "ad hoc" (no certificate yet: Macs do not update themselves)."""
    try:
        with open(program_file() + ".signing") as f:
            v = f.read().strip()
        return v if v in ("certificate", "ad hoc") else ""
    except OSError:
        return ""


def _fail(text: str) -> PlainTextResponse:
    # still a script, so `curl ... | sudo sh` prints why instead of a page of HTML
    return PlainTextResponse(f"#!/bin/sh\necho 'Cairnstone Agent: {text}' >&2\nexit 1\n", media_type="text/x-shellscript")


@router.get("/install")
def install_script():
    """The Terminal install script. Public: it holds the box's address and the program's checksum, nothing secret."""
    st = agent.settings()
    if not st["enabled"] or not st["box"]:
        return _fail("the agent is turned off on the box (Settings, Agent).")
    m = program()
    if not m:
        return _fail("the box has no Mac agent yet: update the box (Settings, Updates).")
    box, sha = st["box"], m["sha256"]
    text = f"""#!/bin/sh
# Cairnstone Agent for macOS: install or update. On the Mac, in Terminal, as an administrator:
#   curl -fsSL {box}/api/agent/mac/install | sudo sh -s TOKEN
# Remove: sudo /Library/Cairnstone/Agent/wsa-agent uninstall
set -eu
BOX='{box}'
SHA='{sha}'
TOKEN="${{1:-}}"
case "$TOKEN" in
  ''|*[!A-Za-z0-9_-]*) echo "Give the enrolment token from the box: ... | sudo sh -s TOKEN" >&2; exit 1 ;;
esac
[ "$(uname -s)" = Darwin ] || {{ echo "This is for a Mac." >&2; exit 1; }}
[ "$(id -u)" = 0 ] || {{ echo "Run it with sudo." >&2; exit 1; }}
tmp=$(mktemp -d /tmp/cairnstone.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
echo "Downloading the Cairnstone Agent from $BOX ..."
curl -fsSL --proto =https --tlsv1.2 -H "X-WSA-Agent-Token: $TOKEN" -o "$tmp/wsa-agent" "$BOX/api/agent/mac/program" || {{
  echo "The download failed: check the token (Settings, Agent, on the box) and that this Mac reaches $BOX." >&2; exit 1; }}
[ "$(shasum -a 256 "$tmp/wsa-agent" | cut -d' ' -f1)" = "$SHA" ] || {{ echo "The download is damaged (checksum mismatch)." >&2; exit 1; }}
chmod 755 "$tmp/wsa-agent"
"$tmp/wsa-agent" install --box "$BOX" --token "$TOKEN"
"""
    return PlainTextResponse(text, media_type="text/x-shellscript")


@router.get("/program")
def get_program(request: Request):
    """The Mac program, for the install script: only with the enrolment token."""
    d = agent._load()
    tok = request.headers.get("x-wsa-agent-token", "")
    if not d.get("enabled") or not d.get("token") or not secrets.compare_digest(tok, d["token"]):
        raise agent.HTTPException(403, "Not accepted.")
    agent._rate("mac:" + (request.client.host if request.client else ""), 30)
    if not program():
        raise agent.HTTPException(404, "No Mac agent on this box yet.")
    return FileResponse(program_file(), media_type="application/octet-stream", filename="wsa-agent")
