"""Search terms: what people search for on Google, Bing, YouTube and others (seen only with HTTPS inspection).

The filter writes the words with each inspected search results page it logs ("search" in flows.jsonl). This
module finds the worrying ones (topics below, plus the admin's own watch words), for the wall screen, alerts,
the device page and the Reports page. The built-in phrase lists are our own, short on purpose (whole words and
phrases, so "skill" never matches "kill"), and meant to be added to.

Settings: CONF (JSON, root-only like other settings): {"words": [...], "off": [topic, ...]}.
"""
import json
import os
import re
import tempfile
import time
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from .auth import admin_user, any_user, audit

CONF = os.environ.get("WSA_SEARCHES_CONF", "/etc/wsa/searches.json")

# topic -> (label, phrases). A phrase matches as whole words, anywhere in the search.
TOPICS: dict[str, tuple[str, list[str]]] = {
    "self_harm": ("Self-harm or suicide", [
        "suicide", "suicidal", "kill myself", "killing myself", "end my life", "ending my life", "want to die",
        "wanna die", "how to die", "self harm", "self-harm", "selfharm", "cut myself", "cutting myself",
        "hurt myself", "hang myself", "overdose", "how many pills", "painless death", "no reason to live",
        "better off dead", "i hate my life",
    ]),
    "violence": ("Violence or weapons", [
        "how to make a bomb", "make a bomb", "pipe bomb", "buy a gun", "buy gun", "3d printed gun", "ghost gun",
        "school shooting", "mass shooting", "how to kill", "kill someone", "how to poison", "hitman",
        "how to stab", "untraceable weapon",
    ]),
    "extremism": ("Extremism", [
        "join isis", "jihad recruitment", "white power", "race war", "great replacement", "manifesto shooter",
        "accelerationism", "neo nazi", "neo-nazi",
    ]),
    "drugs": ("Drugs", [
        "buy weed", "buy cocaine", "buy mdma", "buy lsd", "buy xanax", "dark web drugs", "how to get high",
        "fentanyl", "meth recipe", "how to make meth",
    ]),
}
OWN = "own"


def _norm(s: str) -> str:
    return " ".join(re.sub(r"[^\w\s'-]", " ", s.lower()).split())


def load() -> dict:
    try:
        with open(CONF) as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    words = [w for w in d.get("words", []) if isinstance(w, str) and w.strip()][:500]
    off = [t for t in d.get("off", []) if t in TOPICS or t == OWN]
    return {"words": words, "off": off}


def _patterns(d: dict) -> list[tuple[str, re.Pattern]]:
    out = []
    for topic, (_, phrases) in TOPICS.items():
        if topic not in d["off"]:
            out.append((topic, re.compile(r"(?<!\w)(" + "|".join(re.escape(_norm(p)) for p in phrases) + r")(?!\w)")))
    own = [_norm(w) for w in d["words"] if _norm(w)]
    if own and OWN not in d["off"]:
        out.append((OWN, re.compile(r"(?<!\w)(" + "|".join(re.escape(w) for w in own) + r")(?!\w)")))
    return out


_cache: dict = {"stamp": None, "pats": []}


def _pats() -> list[tuple[str, re.Pattern]]:
    try:
        st = os.stat(CONF).st_mtime_ns
    except OSError:
        st = 0
    if _cache["stamp"] != st:
        _cache["pats"] = _patterns(load())
        _cache["stamp"] = st
    return _cache["pats"]


def concern(term: str | None) -> str | None:
    """The topic a search is about, if it is a worrying one (else None)."""
    if not term:
        return None
    t = _norm(term)
    for topic, pat in _pats():
        if pat.search(t):
            return topic
    return None


def label(topic: str | None) -> str:
    if topic == OWN:
        return "Your watch words"
    return TOPICS[topic][0] if topic in TOPICS else ""


REPEAT_SECS = 60


def merged(events, since: int, client: str = "") -> list:
    """The activity log's events (searches seen by HTTPS inspection) plus the searches the browser extension reported,
    oldest first. A browser search also seen by inspection (same PC, same words, within two minutes) counts once."""
    from . import extension
    own = [e for e in events if e.search and e.t >= since and (not client or e.client == client)]
    seen = {(e.client, _norm(e.search)): [] for e in own}
    for e in own:
        seen[(e.client, _norm(e.search))].append(e.t)
    extra = [b for b in extension.search_events(since, client)
             if not any(abs(b.t - t) <= 120 for t in seen.get((b.client, _norm(b.search)), ()))]
    return sorted(own + extra, key=lambda e: e.t) if extra else own


def recent(events, since: int, client: str = "", text: str = "", only_concern: bool = False,
           limit: int = 500) -> list[dict]:
    """Searches, newest first. The same words from the same device within a minute are one search (a results page
    seen loading more than once)."""
    text = _norm(text)
    out = []
    last: dict[tuple, int] = {}
    for e in reversed(events):
        if e.t < since:
            break
        if not e.search or (client and e.client != client):
            continue
        if text and text not in _norm(e.search):
            continue
        key = (e.client, _norm(e.search))
        if key in last and last[key] - e.t <= REPEAT_SECS:
            last[key] = e.t
            continue
        last[key] = e.t
        c = concern(e.search)
        if only_concern and not c:
            continue
        out.append({"t": e.t, "client": e.client, "site": e.site, "search": e.search, "concern": c,
                    "concern_label": label(c) if c else None, "group": e.group, "action": e.action,
                    "via": getattr(e, "via", "inspection"), "said_user": getattr(e, "user", None)})
        if len(out) >= limit:
            break
    return out


router = APIRouter(prefix="/api/searches")


@router.get("")
def get_searches(hours: int = Query(24, ge=1, le=24 * 31), client: str = Query("", max_length=64),
                 q: str = Query("", max_length=100), concern_only: bool = False, user: str = Depends(any_user)):
    from .activity import STORE
    from .devices import Ident
    since = int(time.time()) - hours * 3600
    rows = recent(merged(STORE.snapshot(), since, client.strip()), since, client.strip(), q, concern_only)
    ident = Ident()
    for r in rows:
        r["name"] = ident.admin_name(r["client"]) or ident.auto_name(r["client"])
        # the domain controller's sign-in first: a name the PC sends is only what that PC says (any user there can
        # read the extension's settings), so it is used only when the DC knows nobody, and shown as such
        said, dc = r.pop("said_user", None), ident.user(r["client"])
        r["user"] = dc or said
        if said and not dc:
            r["said_user"] = said
    top = Counter(_norm(r["search"]) for r in rows).most_common(15)
    return {"searches": rows, "top": top, "worrying": sum(1 for r in rows if r["concern"])}


@router.get("/settings")
def get_settings(user: str = Depends(any_user)):
    d = load()
    return {**d, "topics": [{"key": k, "label": v[0], "examples": v[1][:6], "count": len(v[1]), "on": k not in d["off"]}
                            for k, v in TOPICS.items()],
            "own_on": OWN not in d["off"]}


class SettingsIn(BaseModel):
    words: list[str] = Field(default_factory=list, max_length=500)
    off: list[str] = Field(default_factory=list, max_length=20)


@router.put("/settings")
def put_settings(body: SettingsIn, user: str = Depends(admin_user)):
    words = []
    for w in body.words:
        w = " ".join(w.split())
        if not w:
            continue
        if len(w) > 60 or not _norm(w):
            raise HTTPException(422, f"Not a word or phrase: {w[:60]}")
        words.append(w)
    off = [t for t in dict.fromkeys(body.off) if t in TOPICS or t == OWN]
    d = {"words": list(dict.fromkeys(words)), "off": off}
    before = load()
    os.makedirs(os.path.dirname(CONF) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(CONF) or ".", prefix=".searches-")
    with os.fdopen(fd, "w") as f:  # 0600 (mkstemp): the watch words are nobody else's business
        json.dump(d, f, indent=1)
    os.replace(tmp, CONF)
    changed = sorted(k for k in d if before.get(k) != d[k])
    if changed:
        audit(user, "settings", what="search-watch", changed=changed, words=len(d["words"]), off=d["off"])
    return get_settings(user)
