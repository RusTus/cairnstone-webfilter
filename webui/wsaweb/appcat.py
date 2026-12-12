"""The app catalogue: which kind of program each .exe (Windows) or .app (Mac) is (Office, Business, Development, Games...), so the Windows
agent's program time can be counted as Work / Neutral / Not work per policy group (worktime.py), like a site's
category. Written by us from the programs' public names, no outside data. The administrator adds or changes entries
(Settings, Agent: "erp.exe is Business"); their entries win over the built-in ones.

Saved in STATE_DIR/appcat.json: {"apps": {"name.exe" or "name.app": category}}.
"""
import json
import os
import re
import tempfile
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from .auth import STATE_DIR, admin_user, audit, current_user

router = APIRouter(prefix="/api/appcat")
FILE = os.path.join(STATE_DIR, "appcat.json")
_LOCK = threading.Lock()
APP_RE = re.compile(r"[\w .$@()+\-]{1,100}")
MAX_APPS = 2000
CATEGORIES = ("office", "business", "development", "design", "engineering", "communication", "browser", "remote",
              "system", "media", "games", "social")
NAMES = {"office": "Office", "business": "Business (ERP, accounts)", "development": "Development",
         "design": "Design", "engineering": "Engineering (CAD)", "communication": "Communication",
         "browser": "Browser", "remote": "Remote access", "system": "System and tools", "media": "Music and video",
         "games": "Games", "social": "Social and chat"}

_B = {
    "office": "excel winword powerpnt outlook onenote msaccess mspub visio winproj acrobat acrord32 foxitpdfeditor "
              "foxitphantompdf foxitreader sumatrapdf notepad notepad++ wordpad soffice swriter scalc simpress "
              "thunderbird olk",
    "business": "sage quickbooks qbw32 qbw xero dynamics.nav microsoft.dynamics.nav.client epicor syteline "
                "erp sap saplogon sapgui netsuite crm tally",
    "development": "code devenv idea64 pycharm64 webstorm64 rider64 clion64 goland64 eclipse sublime_text "
                   "windowsterminal wt powershell pwsh cmd git-bash mintty putty winscp ssms azuredatastudio "
                   "dbeaver postman docker desktop",
    "design": "photoshop illustrator indesign afterfx premiere adobe_premiere_pro lightroom gimp-2.10 inkscape "
              "figma affinity designer coreldrw paintdotnet blender",
    "engineering": "acad sldworks inventor revit fusion360 solidedge ugraf catia freecad kicad eagle mastercam "
                   "matlab labview",
    "communication": "teams ms-teams lync zoom webex ciscowebexstart slack skype 3cx 3cxphone mitel",
    "browser": "msedge chrome firefox brave opera iexplore vivaldi",
    "remote": "mstsc anydesk teamviewer rustdesk vncviewer tvnviewer screenconnect.windowsclient",
    "system": "explorer taskmgr mmc control systemsettings applicationframehost lockapp searchhost "
              "searchapp shellexperiencehost startmenuexperiencehost snippingtool mspaint calc calculatorapp "
              "regedit services msiexec setup",
    "media": "spotify vlc wmplayer music.ui video.ui itunes",
    "games": "steam steamwebhelper epicgameslauncher battle.net minecraft javaw solitaire "
             "microsoft.microsoftsolitairecollection robloxplayerbeta leagueclient",
    "social": "whatsapp telegram discord signal messenger",
}
# Mac apps, by their .app name (lower case, as the Mac agent reports them); one per line part, "|" between names
_YEARS = ("2024", "2025", "2026", "2027")
_ADOBE = ("adobe photoshop", "adobe illustrator", "adobe indesign", "adobe premiere pro", "adobe after effects")
_M = {
    "office": "microsoft excel|microsoft word|microsoft powerpoint|microsoft outlook|microsoft onenote|pages|numbers|"
              "keynote|preview|textedit|notes|adobe acrobat|adobe acrobat reader|adobe acrobat dc|libreoffice|"
              "pdf expert|thunderbird|reminders|calendar",
    "business": "quickbooks|xero|sap gui for java",
    "development": "xcode|visual studio code|terminal|iterm|intellij idea|intellij idea ce|pycharm|pycharm ce|"
                   "webstorm|android studio|sublime text|docker|postman|github desktop|sourcetree|tableplus|"
                   "dbeaver|cursor|warp",
    "design": "figma|sketch|affinity designer 2|affinity photo 2|affinity publisher 2|pixelmator pro|blender|"
              "inkscape|gimp|canva|adobe lightroom classic|adobe xd",
    "engineering": "autodesk fusion|fusion 360|freecad|kicad|sketchup|matlab|vectorworks|archicad",
    "communication": "microsoft teams|zoom.us|webex|slack|facetime|mail|skype",
    "browser": "safari|google chrome|firefox|microsoft edge|brave browser|opera|vivaldi|arc",
    "remote": "anydesk|teamviewer|rustdesk|microsoft remote desktop|windows app|screen sharing|vnc viewer",
    "system": "finder|system settings|system preferences|activity monitor|app store|installer|calculator|"
              "screenshot|loginwindow|archive utility|disk utility|keychain access|console|software update",
    "media": "spotify|music|tv|vlc|podcasts|quicktime player|photos|itunes",
    "games": "steam|minecraft|chess|battle.net|epic games launcher|roblox|roblox player|league of legends",
    "social": "whatsapp|telegram|discord|signal|messenger|messages",
}
BUILTIN = {f"{n}.exe": c for c, names in _B.items() for n in names.split()}
BUILTIN.update({f"{n}.app": c for c, names in _M.items() for n in names.split("|")})
BUILTIN.update({f"{a} {y}.app": "design" for a in _ADOBE for y in _YEARS})
BUILTIN.update({f"autocad {y}.app": "engineering" for y in _YEARS})


def _load() -> dict:
    try:
        with open(FILE) as f:
            d = json.load(f)
        apps = d.get("apps") if isinstance(d, dict) else None
        return {k: v for k, v in (apps or {}).items() if isinstance(k, str) and v in CATEGORIES}
    except (OSError, ValueError, AttributeError):
        return {}


def _save(apps: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=STATE_DIR, prefix=".appcat-")
    with os.fdopen(fd, "w") as f:
        json.dump({"apps": apps}, f)
    os.replace(tmp, FILE)


def clean(app: str) -> str:
    a = (app or "").strip().lower().rstrip("/").rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if a and "." not in a:
        a += ".exe"
    if not APP_RE.fullmatch(a or "-") or not a:
        raise HTTPException(422, f"Not a program name: {app}")
    return a


def table(yours: dict | None = None) -> dict:
    """name.exe / name.app -> category, the administrator's entries over the built-in ones."""
    return {**BUILTIN, **(yours if yours is not None else _load())}


def category_of(app: str, cat: dict | None = None) -> str:
    return (cat if cat is not None else table()).get((app or "").lower(), "")


@router.get("")
def get_appcat(days: int = 14, user: str = Depends(current_user)):
    """The categories, your entries, and the programs the agents saw lately with their time and category."""
    from . import agent
    yours = _load()
    cat = table(yours)
    since = time.time() - min(max(days, 1), 90) * 86400
    seen: dict[str, dict] = {}
    for r in agent._tail():
        a = r.get("app")
        if not a or r.get("t", 0) < since:
            continue
        x = seen.setdefault(a, {"app": a, "active": 0, "pcs": set()})
        x["active"] += r.get("active", 0)
        x["pcs"].add(r.get("pc") or r.get("ip"))
    for a in yours:
        seen.setdefault(a, {"app": a, "active": 0, "pcs": set()})
    out = []
    for x in sorted(seen.values(), key=lambda x: (-x["active"], x["app"])):
        a = x["app"]
        out.append({"app": a, "active": x["active"], "pcs": len(x["pcs"] - {None}), "category": cat.get(a, ""),
                    "source": "yours" if a in yours else "built-in" if a in BUILTIN else ""})
    return {"categories": [{"id": c, "name": NAMES[c]} for c in CATEGORIES], "apps": out[:500],
            "builtin": len(BUILTIN), "yours": len(yours)}


class Entry(BaseModel):
    app: str = Field(min_length=1, max_length=260)
    category: str = Field(max_length=20)   # "" puts it back to the built-in category (or none)


@router.put("")
def put_appcat(body: Entry, user: str = Depends(admin_user)):
    app = clean(body.app)
    if body.category and body.category not in CATEGORIES:
        raise HTTPException(422, "Not a category.")
    with _LOCK:
        yours = _load()
        if body.category and body.category != BUILTIN.get(app):
            if app not in yours and len(yours) >= MAX_APPS:
                raise HTTPException(422, f"At most {MAX_APPS} entries.")
            yours[app] = body.category
        else:
            yours.pop(app, None)
        _save(yours)
    audit(user, "appcat", app=app, category=body.category or "built-in")
    return {"app": app, "category": category_of(app, table(yours)),
            "source": "yours" if app in yours else "built-in" if app in BUILTIN else ""}
