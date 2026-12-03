"""Backup page: download and restore the box's settings, the daily backups kept on the box, and going back to the
previous version after an update. The work is done by wsa-backup (tools/wsa-backup); this only calls it."""
import base64
import binascii
import json
import os
import re
import shlex
import socket
import subprocess
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .auth import admin_user, current_user

TOOL = shlex.split(os.environ.get("WSA_BACKUP_BIN", "/usr/local/sbin/wsa-backup"))
# going back to a previous version restarts every service, this one too: run it outside the web interface
ROLLBACK = shlex.split(os.environ.get("WSA_ROLLBACK_RUN", "systemd-run --collect --quiet --on-active=2"))
ADMIN_LOG = os.path.join(os.environ.get("WSA_LOG_DIR", "/var/log/wsa"), "admin.jsonl")
BACKUPS = os.environ.get("WSA_ROOT", "") + "/var/lib/wsa/backups"
ID = re.compile(r"^[0-9]{8}-[0-9]{6}$")
FILE = re.compile(r"^(auto|before-restore)-[0-9]{8}-[0-9]{6}\.tar\.gz$")
MAX_UPLOAD = 10 << 20

router = APIRouter(prefix="/api/backup")
_LOCK = threading.Lock()


def _audit(user: str, what: str, **extra) -> None:
    try:
        with open(ADMIN_LOG, "a") as f:
            f.write(json.dumps({"t": int(time.time()), "user": user, "action": "backup", "what": what, **extra}) + "\n")
    except OSError:
        pass


def _run(*args: str, passphrase: str = "") -> dict:
    env = {**os.environ}
    if passphrase:
        env["WSA_BACKUP_PW"] = passphrase
        args = (*args, "--passphrase-env", "WSA_BACKUP_PW")
    try:
        r = subprocess.run([*TOOL, *args], capture_output=True, text=True, env=env, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HTTPException(500, f"The backup tool did not run: {e}")
    if r.returncode == 3:
        raise HTTPException(422, (r.stderr.strip() or "Not a valid backup.").removeprefix("Error: ").capitalize())
    if r.returncode != 0:
        raise HTTPException(500, (r.stderr.strip() or "The backup tool failed.").removeprefix("Error: "))
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {}


class Passphrase(BaseModel):
    passphrase: str = Field(default="", max_length=200)


class Restore(BaseModel):
    data: str = Field(default="", max_length=MAX_UPLOAD * 4 // 3 + 8)
    id: str = Field(default="", max_length=40)
    passphrase: str = Field(default="", max_length=200)


class Version(BaseModel):
    id: str = Field(max_length=20)


@router.get("")
def get_backups(user: str = Depends(current_user)):
    return _run("list")


@router.post("/download")
def download(body: Passphrase, user: str = Depends(current_user)):
    if body.passphrase and len(body.passphrase) < 8:
        raise HTTPException(422, "Use a passphrase of at least 8 characters (or none).")
    with _LOCK, tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "backup")
        _run("create", out, passphrase=body.passphrase)
        with open(out, "rb") as f:
            data = f.read()
    host = re.sub(r"[^A-Za-z0-9-]", "", socket.gethostname())[:40] or "box"
    name = f"filter-settings-{host}-{time.strftime('%Y-%m-%d')}.tar.gz" + (".enc" if body.passphrase else "")
    _audit(user, "download", encrypted=bool(body.passphrase))
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@router.get("/file/{name}")
def download_kept(name: str, user: str = Depends(admin_user)):
    if not FILE.match(name):
        raise HTTPException(404, "No such backup.")
    try:
        with open(os.path.join(BACKUPS, name), "rb") as f:
            data = f.read()
    except OSError:
        raise HTTPException(404, "No such backup.")
    _audit(user, "download", file=name)
    return Response(data, media_type="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@router.post("/now")
def backup_now(user: str = Depends(current_user)):
    with _LOCK:
        r = _run("auto")
    _audit(user, "backup now")
    return {"id": r.get("id")}


@router.post("/restore")
def restore(body: Restore, user: str = Depends(current_user)):
    with _LOCK, tempfile.TemporaryDirectory() as d:
        if body.id:
            m = re.match(r"^(auto|before-restore)-([0-9]{8}-[0-9]{6})$", body.id)
            path = os.path.join(BACKUPS, body.id + ".tar.gz")
            if not m or not os.path.exists(path):
                raise HTTPException(404, "No such backup on the box.")
        else:
            try:
                raw = base64.b64decode(body.data, validate=True)
            except (binascii.Error, ValueError):
                raise HTTPException(422, "The file did not arrive intact. Try again.")
            if not raw or len(raw) > MAX_UPLOAD:
                raise HTTPException(422, "Choose a backup file (at most 10 MB).")
            path = os.path.join(d, "upload")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
        r = _run("restore", path, passphrase=body.passphrase)
    _audit(user, "restore", source=body.id or "uploaded file", files=len(r.get("restored", [])))
    return r


@router.post("/rollback")
def rollback(body: Version, user: str = Depends(current_user)):
    if not ID.match(body.id):
        raise HTTPException(422, "Not a version id.")
    versions = _run("list").get("versions", [])
    if not any(v["id"] == body.id for v in versions):
        raise HTTPException(404, "That version is not kept on the box.")
    _audit(user, "rollback", version=body.id)
    try:
        r = subprocess.run([*ROLLBACK, *TOOL, "rollback", body.id], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise HTTPException(500, f"Could not start going back: {e}")
    if r.returncode != 0:
        raise HTTPException(500, (r.stderr.strip() or "Going back failed.").removeprefix("Error: "))
    return {"started": True}
