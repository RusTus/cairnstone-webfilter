#!/usr/bin/env python3
"""Stand-in for the Lansweeper Data API in tests: token "good-token", one site, three assets. It refuses the field
assetBasicInfo.ipLocation (like a field the real API does not have) so the left-out handling is tested.
Usage: fake_lansweeper.py PORT"""
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ASSETS = [
    {"key": "a1", "url": "https://app.example/asset/a1", "assetBasicInfo": {
        "name": "ENG-PC-07", "type": "Windows", "ipAddress": "192.0.2.41", "mac": "00:00:5E:00:53:41", "domain": "EXAMPLE",
        "userName": "jsmith", "userDomain": "EXAMPLE", "lastSeen": "2026-12-06T14:05:00Z", "description": "CAD workstation"},
     "assetCustom": {"manufacturer": "Dell Inc.", "model": "Precision 3660", "serialNumber": "TESTSERIAL1",
                     "location": "Engineering", "department": "Design", "warrantyDate": "2028-03-31T00:00:00Z"},
     "operatingSystem": {"caption": "Windows 11 Pro", "version": "23H2"}},
    {"key": "a2", "url": "https://app.example/asset/a2", "assetBasicInfo": {
        "name": "ENG-LT-02", "type": "Windows", "ipAddress": "192.0.2.77", "mac": "00:00:5E:00:53:77", "userName": "jsmith"},
     "assetCustom": {"manufacturer": "Lenovo", "model": "ThinkPad T14"}},
    {"key": "a3", "assetBasicInfo": {"name": "PRN-OFFICE", "type": "Printer", "ipAddress": "192.0.2.90",
                                     "mac": "00:00:5E:00:53:90"}},
]
PATHS = {"assetBasicInfo.ipAddress": "ipAddress", "assetBasicInfo.mac": "mac", "assetBasicInfo.userName": "userName",
         "assetBasicInfo.name": "name"}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}").get("query", "")
        if self.headers.get("Authorization") != "Token good-token":
            return self._send(401, {"errors": [{"message": "Unauthorized"}]})
        if "authorizedSites" in q:
            return self._send(200, {"data": {"authorizedSites": {"sites": [{"id": "site-1", "name": "Main office"}, {"id": "site-2", "name": "Branch"}, {"id": "site-3", "name": "Depot"}]}}})
        if '"assetBasicInfo.ipLocation"' in q:
            # like the real API: a query it cannot run is HTTP 400 with the reasons in the body
            return self._send(400, {"errors": [{"message": "Unknown field path: assetBasicInfo.ipLocation"}]})
        if '"site-2"' in q:  # a site whose assets the token may not see: an error that comes with an empty answer
            return self._send(200, {"data": {"site": {"assetResources": None}},
                                    "errors": [{"message": "Not allowed to read assets on this site"}]})
        if '"site-3"' in q and '"assetCustom.warrantyDate"' in q:
            # an error that comes with an empty answer and does not name the field
            return self._send(200, {"data": {"site": {"assetResources": {"total": 3, "items": None}}},
                                    "errors": [{"message": "Internal error resolving a field"}]})
        conds = re.findall(r'operator: (\w+), path: "([^"]+)", value: "([^"]*)"', q)
        items = [a for a in ASSETS if not conds or any(
            str(a["assetBasicInfo"].get(PATHS.get(p, ""), "")) == v for _, p, v in conds)]
        limit = int((re.search(r"limit: (\d+)", q) or [0, 10])[1])
        return self._send(200, {"data": {"site": {"assetResources": {"total": len(items), "items": items[:limit]}}}})

    def _send(self, code, d):
        b = json.dumps(d).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
