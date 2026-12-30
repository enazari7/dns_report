"""Names that may be missing from the domain list (1.16.0).

Users ask for them often, they do not go through the proxy, and they are of
the same site as names that do: under a domain that somebody has registered
and that names of a group are under. A domain that many services share
(sources/suggest.py) says nothing about whose a name is, and gives none.

This only suggests. That a name is asked for does not mean that the game
needs it through this server, and nothing is ever added but by an admin, in
the guarded way of the domain list.

Looked for once a day, in the hour with the least to do, and when an admin
asks: in the fast days of the activity log, by a thread of the lowest
priority, which stops when the server is busy and tries again later. What it
found is in missing.json beside the log: names and numbers, no user.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time
from collections import defaultdict
from collections.abc import Callable, Collection

from . import i18n, probe
from .activity import store as log
from .activity.views import UNSURE, Cancel, Whom, _never
from .groupuse import _days
from .i18n import M, Msg
from .sources import domains as dom
from .sources import suggest

FILE = "missing.json"
DAYS = 7
MOST, MOST_COUNTED = 200, 1000
ASKED_FOR = 50              # so many are asked of the public DNS
RESOLVE_S, SILENT, RESOLVE_ALL_S = 2.0, 3, 20
BUSY = 0.7                  # load for each processor
AGAIN_S = 20 * 3600


class Listed:
    """The list, as far as it says which site is whose."""

    def __init__(self, pf: dom.ParsedFile):
        every = [*pf.entries, *pf.disabled]
        self._suffixes = {e.suffix for e in every}
        self._groups: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for e in every:
            root = suggest.registered(e.suffix)
            if e.group and root and not suggest.shared(e.suffix):
                self._groups[root].append((e.suffix, e.group))

    def has(self, name: str) -> bool:
        """On it, or switched off in it: somebody has decided already."""
        while name:
            if name in self._suffixes:
                return True
            name = name.partition(".")[2]
        return False

    def beside(self, name: str) -> bool:
        return suggest.registered(name) in self._groups

    def group_of(self, name: str) -> tuple[list[str], str, int]:
        """The groups of the names closest to it, under which domain they
        are, and how many names that is."""
        rows, at = self._groups[suggest.registered(name)], name
        while at:
            near = [g for s, g in rows if s == at or s.endswith("." + at)]
            if near:
                return sorted(set(near)), at, len(near)
            at = at.partition(".")[2]
        return [], "", 0


def look(base: str, now: float, pf: dom.ParsedFile, whom: Whom | None = None,
         cancelled: Cancel = _never) -> dict:
    """Without names the users are addresses, which change: then it is the
    most of them on one day."""
    listed, t1 = Listed(pf), int(now) + 1
    t0 = (int(now) // 86400 - DAYS + 1) * 86400     # the log's days, with today
    # name -> [asked, days, the most addresses on a day]
    seen: dict[str, list[int]] = {}
    way = log.SEEN_OURS | log.SEEN_UPSTREAM

    def names(d) -> dict[int, str]:
        out = {}
        for i, name in d.db.execute("SELECT id, name FROM name"):
            if listed.beside(name) and not listed.has(name) \
                    and dom.valid_hostname(name) and not suggest.shared(name):
                out[i] = name
        return out
    for d in _days(base, t0, t1, None, cancelled):
        with contextlib.suppress(*log.ERRORS):    # damaged
            for i, name in names(d).items():
                n, asked = d.db.execute(
                    "SELECT COUNT(*), SUM(n) FROM seen WHERE name = ? "
                    "AND hours & ? = ?", (i, way, log.SEEN_UPSTREAM)).fetchone()
                if n:
                    r = seen.setdefault(name, [0, 0, 0])
                    r[0] += asked
                    r[1] += 1
                    r[2] = max(r[2], n)
    order = sorted(seen, key=lambda x: (-seen[x][2], -seen[x][0], x))
    users = {n: (seen[n][2], 0) for n in order[:MOST_COUNTED]}
    if whom is not None:
        users = _users(base, t0, t1, users, names, whom, cancelled)
    rows = []
    for name in sorted(users, key=lambda x: (-sum(users[x]), -seen[x][0], x)
                       )[:MOST]:
        groups, under, n = listed.group_of(name)
        rows.append({"name": name, "users": users[name][0],
                     "others": users[name][1],
                     "asked": seen[name][0], "days": seen[name][1],
                     "groups": groups, "under": under, "beside": n})
    return {"v": 1, "at": now, "days": DAYS, "by_user": whom is not None,
            "found": len(seen), "names": rows}


def _users(base: str, t0: int, t1: int, of: Collection[str], names: Callable,
           whom: Whom, cancelled: Cancel) -> dict[str, tuple[int, int]]:
    """How many different users asked for each, over all the days; and how
    many addresses that nobody is known for, which are not called users: one
    user may have had many of them."""
    at: dict[tuple[str, str], int] = {}
    marks = {n: bytearray() for n in of}        # a bit for each user
    for d in _days(base, t0, t1, whom, cancelled):
        with contextlib.suppress(*log.ERRORS):    # damaged
            # An hour of which nobody can say whose it was is of no user.
            parts = {ip: [(mask, at.setdefault(who, len(at)))
                          for mask, who in d.parts(ip) if who != UNSURE]
                     for ip in d.ips}
            for i, name in names(d).items():
                mine = marks.get(name)
                if mine is None:
                    continue
                if cancelled():
                    break
                mine.extend(bytes(max(0, len(at) // 8 + 1 - len(mine))))
                for ip, hours in d.db.execute(
                        "SELECT ip, hours FROM seen WHERE name = ? "
                        "AND hours & ? = ?",
                        (i, log.SEEN_OURS | log.SEEN_UPSTREAM,
                         log.SEEN_UPSTREAM)):
                    for mask, u in parts.get(ip, ()):
                        if hours & mask:
                            mine[u >> 3] |= 1 << (u & 7)
    known = bytearray(len(at) // 8 + 1)
    for (kind, _), u in at.items():
        if kind == "user":
            known[u >> 3] |= 1 << (u & 7)
    users, out = int.from_bytes(known, "little"), {}
    for name, m in marks.items():
        got = int.from_bytes(m, "little")
        out[name] = ((got & users).bit_count(), (got & ~users).bit_count())
    return out


def resolve(got: dict, resolver: str, own: set[str],
            cancelled: Cancel = _never) -> None:
    """Do the first of them have an address now? None: nobody said."""
    silent, until = 0, time.monotonic() + RESOLVE_ALL_S
    for r in got["names"][:ASKED_FOR]:
        if cancelled() or silent >= SILENT or time.monotonic() > until:
            break
        said = probe.resolve_via(r["name"], resolver, RESOLVE_S)
        silent = silent + 1 if said["error"] else 0
        r["address"] = None if said["error"] else bool(
            set(said["addresses"]) - own)


# --------------------------------------------------------------------------
# what is kept, and what of it is still so
# --------------------------------------------------------------------------

def keep(base: str, got: dict) -> None:
    path = os.path.join(base, FILE)
    with open(path + ".new", "w", encoding="utf-8") as fh:
        json.dump(got, fh)
    os.chmod(path + ".new", 0o600)
    os.replace(path + ".new", path)


def kept(base: str) -> dict | None:
    try:
        with open(os.path.join(base, FILE), encoding="utf-8") as fh:
            got = json.load(fh)
        return got if got["v"] == 1 and isinstance(got["names"], list) \
            else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def why(row: dict) -> Msg:
    if len(row["groups"]) > 1:
        return M(f"names of {len(row['groups'])} groups are under "
                 f"{row['under']}",
                 f"نام‌های {i18n.fa(len(row['groups']))} گروه زیر "
                 f"{i18n.ltr(row['under'])} هستند")
    return i18n.suggest_domain(row["under"], row["beside"])


def view(got: dict, pf: dom.ParsedFile, dismissed: set[str]) -> dict:
    """Without what is on the list by now, and what an admin said no to."""
    listed = Listed(pf)
    rows = [{**r, "why": why(r)} for r in got["names"]
            if r["name"] not in dismissed and not listed.has(r["name"])]
    return {**{k: got[k] for k in ("at", "days", "by_user", "found")},
            # Until the first look of 1.17.1 the two are one number.
            "apart": all("others" in r for r in rows),
            "names": rows, "broader": broader(
                rows, listed, dismissed | {e.suffix for e in pf.disabled})}


def broader(rows: list[dict], listed: Listed,
            refused: Collection[str] = ()) -> list[dict]:
    """Entries that would cover several of them at once: the closest domain
    above two or more of one group. Not one under which another group has
    names, nor one that would bring back what somebody has `refused`. The
    ones that cover a whole site are the last: they cover the most."""
    of: dict[tuple[str, str], list[str]] = defaultdict(list)
    for r in rows:
        if len(r["groups"]) == 1:
            of[suggest.registered(r["name"]), r["groups"][0]].append(
                r["name"])
    out = []
    for (root, group), names in of.items():
        if len(names) < 2:
            continue
        parts = [n.split(".")[::-1] for n in names]
        same = 0
        while all(len(p) > same and p[same] == parts[0][same]
                  for p in parts):
            same += 1
        above = ".".join(parts[0][:same][::-1])
        groups, under, _ = listed.group_of(above)
        if (under == above and groups != [group]) or suggest.shared(above) \
                or any(n == above or n.endswith("." + above)
                       for n in refused):
            continue
        out.append({"name": above, "group": group,
                    "covers": sorted(names), "root": above == root})
    return sorted(out, key=lambda b: (b["root"], -len(b["covers"]),
                                      b["name"]))


def busy() -> bool:
    try:
        return os.getloadavg()[0] > BUSY * (os.cpu_count() or 1)
    except (AttributeError, OSError):
        return False


def due(base: str, now: float) -> bool:
    """Once a day, in the quietest hour, or in the next ones if the server
    was too busy then."""
    try:
        last = os.path.getmtime(os.path.join(base, FILE))
    except OSError:
        last = 0.0
    if 0 <= now - last < AGAIN_S or busy():
        return False
    try:
        hour = log.quiet_hour(base, log.days(base), log.day_of(now))
    except (*log.ERRORS, sqlite3.Error):
        return False
    return (time.localtime(now).tm_hour - hour) % 24 < 4
