"""The web UI: API under /api, the single-page app from static/."""
import os

from fastapi import FastAPI
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import awayblock, dnsvia, extension, inbound, review, sites, terminal, update  # noqa: F401 (routers)
from . import connection  # noqa: F401 (router)
from . import activity, adminlog, corrections, alerts, apps, detect, downloads, scan, assistant, auth, backup, bypass, branding, golive, health, limits, certs, devices, directory, explain, history, inspection, language, proxy, settings, ids, lists, policy, requests, searches, setup, siem, status, summary, sync, tempallow, quarantine, manager, allowreview, staffstatus, lansweeper, users, wall, webconf

STATIC = os.environ.get("WSA_STATIC", os.path.join(os.path.dirname(__file__), "..", "static"))

app = FastAPI(title="Web filter", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(auth.router)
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
history.start()
sync.start()
alerts.start()
summary.start()
manager.start()
siem.start()
users.start()
limits.start()
tempallow.start()
staffstatus.start()
update.start()
awayblock.start()


# what the extension calls (with its own key or the shared one): not the web interface
EXT_PATHS = {"/api/ext/events", "/api/ext/enrol", "/api/ext/config", "/api/ext/here", "/api/ext/rules", "/api/ext/filter",
             "/api/ext/check", "/api/ext/request"}


@app.middleware("http")
async def security_headers(request, call_next):
    # the browser extension's download and reports come from every PC, also when only some networks may open the UI
    ext = request.url.path.startswith("/ext/") or request.url.path in EXT_PATHS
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
    else:
        h["X-Frame-Options"] = "DENY"
        h["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                        "script-src 'self'; frame-ancestors 'none'; base-uri 'none'")
    if request.url.path.startswith("/api/"):
        h["Cache-Control"] = "no-store"
    elif request.url.path.startswith("/static/"):  # asked again each time (a quick "not changed"): after an update the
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
