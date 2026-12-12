"""Settings, Agent: the agent as an .msi, for Group Policy Software Installation or Intune.

The box builds it (wixl) around the program it hands out (signed when a code-signing certificate is uploaded), with
this box's address and enrolment token inside, and signs the package too. Installing it puts the program in
"Program Files\\Cairnstone\\Agent Setup" and runs `wsa-agent.exe install` (as SYSTEM), which installs the service
exactly as the startup script does, and never over a newer agent. Removing the package runs `uninstall --purge`.
Program updates still come from the box by themselves; the package only needs redeploying for a new token.
64-bit Intel/AMD only (wixl cannot build ARM64 packages): ARM PCs use the startup script."""
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from . import agent, agentsign
from .auth import STATE_DIR, admin_user, audit

router = APIRouter(prefix="/api/agent")
WIXL = os.environ.get("WSA_WIXL", "wixl")
OUT_DIR = os.path.join(STATE_DIR, "agent-msi")
UPGRADE_CODE = "6f1c2b0e-8d4a-4c55-9a3e-2b7f6c1d9e41"   # the same for every package: a new one replaces the old
_LOCK = threading.Lock()
TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{8,200}")

# the package's layout (also built by CI and installed for real on Windows there)
WXS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.wxs")


def msi_version(v: str) -> str:
    """A package version Windows Installer takes (major and minor up to 255, build up to 65535); 0.0.0 if not."""
    parts = (v or "").split(".")
    if len(parts) < 3 or not all(p.isdigit() for p in parts[:3]):
        return "0.0.0"
    a, b, c = (int(p) for p in parts[:3])
    return f"{a}.{b}.{c}" if a <= 255 and b <= 255 and c <= 65535 else "0.0.0"


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build() -> tuple[str, dict]:
    """The package for this box (built again when the program, the address, the token or the certificate changed)."""
    d = agent._load()
    st = agent.settings(d)
    box, token = st["box"], d.get("token", "")
    if not st["enabled"] or not box or not token:
        raise HTTPException(409, "Turn the agent on and give the box's address first.")
    if not agent.BOX_RE.fullmatch(box) or not TOKEN_RE.fullmatch(token):
        raise HTTPException(409, "The box's address or the token cannot go in a package: make a new token.")
    p = agent.program("amd64")
    if not p:
        raise HTTPException(409, "The agent program is not on this box yet: update the box first.")
    exe, det = p
    if not shutil.which(WIXL):
        raise HTTPException(503, "The package builder (wixl) is missing: update the box (Settings, Updates).")
    inf = agentsign.info()
    sign = bool(inf and not inf["expired"])
    want = {"exe": _sha(exe), "box": box, "token": hashlib.sha256(token.encode()).hexdigest(),
            "version": msi_version(det.get("version", "")), "thumbprint": inf["thumbprint"] if sign else ""}
    out = os.path.join(OUT_DIR, "cairnstone-agent.msi")
    with _LOCK:
        try:
            with open(out + ".json") as f:
                have = json.load(f)
            if all(have.get(k) == v for k, v in want.items()) and os.path.isfile(out):
                return out, have
        except (OSError, ValueError):
            pass
        os.makedirs(OUT_DIR, mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=OUT_DIR) as work:
            wxs = WXS_FILE
            built = os.path.join(work, "built.msi")
            try:
                r = subprocess.run([WIXL, "-a", "x64", "-D", f"Version={want['version']}", "-D", f"Exe={exe}",
                                    "-D", f"Box={box}", "-D", f"Token={token}", "-o", built, wxs],
                                   capture_output=True, text=True, timeout=120)
            except (OSError, subprocess.SubprocessError) as e:
                raise HTTPException(500, f"Could not build the package: {e}")
            if r.returncode != 0 or not os.path.isfile(built):
                last = (r.stderr or r.stdout).strip().splitlines()
                raise HTTPException(500, "Could not build the package: " + (last[-1] if last else f"exit {r.returncode}"))
            final, note = built, ""
            if sign:
                final = os.path.join(work, "signed.msi")
                note = agentsign._run_sign(built, final, inf["timestamp"])
                if not os.path.isfile(final) or (note and not note.startswith("signed without")):
                    raise HTTPException(500, "Could not sign the package: " + (note or "signing failed"))
            os.replace(final, out)
        meta = {**want, "signed": sign, "note": note, "size": os.path.getsize(out), "sha256": _sha(out)}
        with open(out + ".json", "w") as f:
            json.dump(meta, f)
        return out, meta


@router.get("/msi")
def download_msi(user: str = Depends(admin_user)):
    path, meta = build()
    audit(user, "agent-msi", version=meta["version"], signed=meta["signed"])
    return FileResponse(path, media_type="application/x-msi", filename="cairnstone-agent.msi",
                        headers={"Cache-Control": "no-store"})
