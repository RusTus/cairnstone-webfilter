"""The away listener (wsa-away.service, its own port): the only part of the box the internet may reach, for the
browser extension on laptops away from the office. It answers the extension's reports, its own key, its settings,
its rules for blocking while away (awayblock.py) and its updates; everything else is "not here". Never the web interface or its sign-in.

Run: uvicorn wsaweb.away:app --port 8444 --ssl-certfile /etc/wsa/web.pem (the box's certificate: laptops check it
against the box's public name, so it must be one a browser trusts, e.g. Let's Encrypt from the Status page).
"""
import time

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse

from . import awayblock, extension

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
_HITS: dict = {}
PER_MINUTE = 120  # requests from one address (a laptop sends about two a minute)


@app.middleware("http")
async def guard(request: Request, call_next):
    ip = request.client.host if request.client else ""
    now = time.time()
    hits = [t for t in _HITS.get(ip, []) if t > now - 60]
    if len(hits) >= PER_MINUTE:
        return PlainTextResponse("Too many, try later.", status_code=429)
    hits.append(now)
    _HITS[ip] = hits
    if len(_HITS) > 20000:
        for k in [k for k, v in _HITS.items() if not v or v[-1] < now - 60]:
            del _HITS[k]
    response = await call_next(request)
    h = response.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["Referrer-Policy"] = "no-referrer"
    h["X-Frame-Options"] = "DENY"
    h["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    h["Cache-Control"] = "no-store"
    return response


@app.post("/api/ext/events")
async def events(request: Request):
    return await extension.events(request, True)


@app.post("/api/ext/enrol")
def enrol(request: Request, body: extension.Enrol):
    return extension.enrol(request, body)


@app.get("/api/ext/config")
def config(request: Request):
    return extension.config(request)


@app.get("/api/ext/rules")
def rules(request: Request):
    return awayblock.rules(request, True)


@app.get("/api/ext/filter")
def filter_file(request: Request):
    return awayblock.filter_file(request, True)


@app.get("/api/ext/check")
def check(request: Request, site: str = Query(..., max_length=253)):
    return awayblock.check(request, site, True)


@app.post("/api/ext/request")
def ask(request: Request, body: awayblock.Ask):
    return awayblock.ask(request, body, True)


@app.get("/ext/update.xml")
def update_xml():
    return extension.update_xml(away=True)


@app.get("/ext/filter.crx")
def crx_file():
    return extension.crx_file()


@app.exception_handler(404)
async def not_here(request: Request, exc: HTTPException):
    return PlainTextResponse("Not here.", status_code=404)
