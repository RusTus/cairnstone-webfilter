"""The registrable domain of a name (example.co.uk, someone.cloudns.net), from the Public Suffix List.

Debian's publicsuffix package keeps the list at /usr/share/publicsuffix/public_suffix_list.dat (installed with the
box). Without it, a rough rule stands in (detect.base_of). Rules: "a.b" (a public suffix), "*.b" (every name one
label under b is a public suffix), "!x.b" (except this one).
"""
import os
import threading

PATH = os.environ.get("WSA_PSL", "/usr/share/publicsuffix/public_suffix_list.dat")
_lock = threading.Lock()
_rules: dict = {"key": None, "plain": set(), "wild": set(), "exc": set()}


def _load() -> dict | None:
    try:
        st = os.stat(PATH)
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size)
    with _lock:
        if _rules["key"] != key:
            plain, wild, exc = set(), set(), set()
            with open(PATH, encoding="utf-8", errors="replace") as f:
                for line in f:
                    r = line.split()[0].lower() if line.split() else ""
                    if not r or r.startswith("//"):
                        continue
                    if not r.isascii():
                        try:
                            r = ".".join(x if x in ("*",) or x.isascii() else x.encode("idna").decode() for x in r.split("."))
                        except UnicodeError:
                            continue
                    if r.startswith("!"):
                        exc.add(r[1:])
                    elif r.startswith("*."):
                        wild.add(r[2:])
                    else:
                        plain.add(r)
            _rules.update(key=key, plain=plain, wild=wild, exc=exc)
        return _rules


def suffix_len(labels: list[str], rules: dict) -> int:
    """How many labels at the end of the name are the public suffix (at least 1: an unknown top level counts)."""
    n = len(labels)
    for i in range(n):           # the longest matching rule wins: try from the longest ending
        s = ".".join(labels[i:])
        if s in rules["exc"]:
            return n - i - 1
        if s in rules["plain"]:
            return n - i
        if i + 1 < n and ".".join(labels[i + 1:]) in rules["wild"]:
            return n - i
    return 1


def registrable(name: str) -> str:
    """example.co.uk for www.example.co.uk; the name itself when it is a public suffix or shorter."""
    name = (name or "").lower().rstrip(".")
    labels = [x for x in name.split(".") if x]
    if not labels:
        return ""
    rules = _load()
    if rules is None:
        from .detect import base_of
        return base_of(name)
    k = suffix_len(labels, rules) + 1
    return ".".join(labels[-k:]) if k <= len(labels) else name
