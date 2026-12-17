"""The web UI: API under /api, the single-page app from static/."""
import os

from fastapi import FastAPI
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import certreject, scanners, awayblock, dnsvia, phone, signin, extension, inbound, review, sites, terminal, update  # noqa: F401 (routers)
from . import agent, agentdash, agentident, elkdns, agentmac, agentmsi, agentsign, appcat, shots, connection, worktime, needs  # noqa: F401 (routers)
from . import person, activity, adminlog, corrections, alerts, apps, detect, downloads, scan, assistant, auth, backup, bypass, branding, golive, health, limits, certs, devices, directory, explain, history, inspection, language, proxy, settings, ids, lists, policy, requests, searches, setup, siem, status, summary, sync, tempallow, quarantine, manager, allowreview, staffstatus, lansweeper, users, vpnusers, wall, webconf

STATIC = os.environ.get("WSA_STATIC", os.path.join(os.path.dirname(__file__), "..", "static"))

app = FastAPI(title="Web filter", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(auth.router)
app.include_router(person.router)
app.include_router(directory.router)
app.include_router(language.router)
app.include_router(proxy.router)
app.include_router(connection.router)
app.include_router(inspection.router)
app.include_router(searches.router)
app.include_router(apps.router)
app.include_router(downloads.router)
app.include_router(scan.router)
app.include_router(activity.router)
app.include_router(status.router)
app.include_router(policy.router)
app.include_router(devices.router)
app.include_router(wall.router)
app.include_router(vpnusers.router)
app.include_router(lists.router)
app.include_router(users.router)
app.include_router(users.logons)
app.include_router(sites.router)
app.include_router(review.router)
app.include_router(inbound.router)
app.include_router(dnsvia.router)
app.include_router(history.router)
app.include_router(certs.router)
app.include_router(sync.router)
app.include_router(ids.router)
app.include_router(scanners.router)
app.include_router(agentident.router)
app.include_router(certreject.router)
app.include_router(assistant.router)
app.include_router(backup.router)
app.include_router(alerts.router)
app.include_router(requests.router)
app.include_router(adminlog.router)
app.include_router(lansweeper.router)
app.include_router(detect.router)
app.include_router(setup.router)
app.include_router(summary.router)
app.include_router(siem.router)
app.include_router(branding.router)
app.include_router(explain.router)
app.include_router(needs.router)
app.include_router(settings.router)
app.include_router(bypass.router)
app.include_router(health.router)
app.include_router(golive.router)
app.include_router(limits.router)
app.include_router(tempallow.router)
app.include_router(corrections.router)
app.include_router(quarantine.router)
app.include_router(manager.router)
app.include_router(allowreview.router)
app.include_router(update.router)
app.include_router(terminal.router)
app.include_router(extension.router)
app.include_router(extension.public)
app.include_router(awayblock.router)
app.include_router(phone.router)
app.include_router(signin.router)
app.include_router(worktime.router)
app.include_router(agent.router)
app.include_router(agentdash.router)
app.include_router(elkdns.router)
app.include_router(agentsign.router)
app.include_router(agentmsi.router)
app.include_router(agentmac.router)
app.include_router(appcat.router)
app.include_router(shots.router)
history.start()
sync.start()
alerts.start()
summary.start()
manager.start()
siem.start()
users.start()
vpnusers.start()
limits.start()
tempallow.start()
staffstatus.start()
update.start()
awayblock.start()
phone.start()
ids.start()


# what the extension calls (with its own key or the shared one): not the web interface
EXT_PATHS = {"/api/ext/events", "/api/ext/enrol", "/api/ext/config", "/api/ext/here", "/api/ext/rules", "/api/ext/filter",
             "/api/ext/check", "/api/ext/request", "/api/agent/enrol", "/api/agent/events", "/api/agent/shot",
             "/api/agent/update/amd64", "/api/agent/update/arm64", "/api/agent/update/mac", "/api/agent/mac/install", "/api/agent/mac/program"}


@app.middleware("http")
async def security_headers(request, call_next):
    # the browser extension's download and reports come from every PC, also when only some networks may open the UI
    path = request.url.path
    ext = path.startswith("/ext/") or path in EXT_PATHS or phone.open_path(path) or path in signin.OPEN_PATHS
    if not ext and not webconf.allowed(request.client.host if request.client else ""):
        # Settings, Web interface: only some networks may open it
        response = PlainTextResponse("This address may not open the web interface of this box.", status_code=403)
    else:
        response = await call_next(request)
    h = response.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "no-referrer"
    if h.get("X-WSA-Preview") and request.url.path in ("/api/branding/preview", "/api/settings/language/preview"):
        # the block page preview: shown in a frame on the Branding page, with its own inline styles; no scripts,
        # no forms, nothing loaded from elsewhere
        del h["X-WSA-Preview"]
        h["X-Frame-Options"] = "SAMEORIGIN"
        h["Content-Security-Policy"] = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
                                        "frame-ancestors 'self'; form-action 'none'; sandbox")
    elif request.url.path == "/terminal":
        # the web terminal (Settings, Terminal): framed by the Settings page; xterm.js keeps its colours in a <style>
        h["X-Frame-Options"] = "SAMEORIGIN"
        h["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                        "script-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; "
                                        "form-action 'none'")
    elif request.url.path.startswith("/phone/"):
        # the phone app: it may also ask the box through the away port (only when allowed: phone.py)
        away = extension._load().get("away", "") if phone.away_on() else ""
        h["X-Frame-Options"] = "DENY"
        h["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
                                        f"connect-src 'self' {away}".rstrip() + "; frame-ancestors 'none'; "
                                        "base-uri 'none'; form-action 'none'")
    else:
        h["X-Frame-Options"] = "DENY"
        h["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                        "script-src 'self'; frame-ancestors 'none'; base-uri 'none'")
    if request.url.path.startswith("/api/"):
        h["Cache-Control"] = "no-store"
    elif request.url.path.startswith(("/static/", "/phone/")):  # asked again each time (a quick "not changed"): after an update the
        h["Cache-Control"] = "no-cache"            # browser never keeps running the old page
    return response


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"), headers={"Cache-Control": "no-cache"})


@app.get("/terminal")
def terminal_page():
    """The web terminal's page (see terminal.py); it opens nothing without a ticket from the Settings page."""
    return FileResponse(os.path.join(STATIC, "terminal.html"), headers={"Cache-Control": "no-cache"})


@app.get("/wall")
def wall_page():
    """The wall screen (see wall.py). The page itself holds no data; its feed checks who may see it."""
    return FileResponse(os.path.join(STATIC, "wall.html"), headers={"Cache-Control": "no-cache"})


PHONE_FILES = {"": ("index.html", "text/html"), "app.js": ("app.js", "text/javascript"),
               "store.js": ("store.js", "text/javascript"), "sw.js": ("sw.js", "text/javascript"),
               "phone.css": ("phone.css", "text/css"), "manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json"),
               "icon-192.png": ("icon-192.png", "image/png"), "icon-512.png": ("icon-512.png", "image/png"),
               "badge.png": ("badge.png", "image/png")}


@app.get("/signin")
def signin_page():
    """The sign-in page for devices the domain does not know (signin.py): any network may open it."""
    return FileResponse(os.path.join(STATIC, "signin.html"), headers={"Cache-Control": "no-cache"})


@app.get("/phone")
def phone_root():
    return RedirectResponse("/phone/")


@app.get("/phone/{name}")
@app.get("/phone/")
def phone_page(name: str = ""):
    """The phone app (phone.py): served from /phone/ so its service worker may look after just these pages."""
    if name not in PHONE_FILES:
        return PlainTextResponse("Not here.", status_code=404)
    f, kind = PHONE_FILES[name]
    return FileResponse(os.path.join(STATIC, "phone", f), media_type=kind)
