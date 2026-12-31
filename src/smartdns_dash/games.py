"""How the games are: the groups of the domain list over the last minutes.

A name belongs to the group of the list entry that covers it, the most
specific one if there are several. How many connections there were, and how
many failed, is in the history; how many clients is counted in memory
(window.py). Nothing is stored for it, and nothing is worked out unless
somebody asks.
"""

from __future__ import annotations

import hashlib
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from types import MappingProxyType

from .sources import domains as dom
from .store import BUCKET_SECONDS
from .window import NO_NAME, Window

# From this share of failed connections on a tile is amber. It is red from
# the limit of the failure warning on ([alerts] problem_threshold).
AMBER = 0.05
MOST_NAMES = 20_000             # remembered with their group
MOST_SHOWN = 30                 # names and clients of one opened group
CHART_HOURS = 6
NO_KINDS: Mapping[str, str] = MappingProxyType({})


class Groups:
    """Which group a name belongs to, by the domain list as it was last
    read. The list itself is read by whoever reads it anyway (`take`)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._of: dict[str, str] = {}           # suffix of the list -> group
        self._listed: dom.ParsedFile | None = None
        self._known: dict[str, str] = {}        # name -> group
        self.mark = _mark({})
        self.regrouped: Callable[[], None] = lambda: None
        # [(was, to, was `to` not there before)] of one change of the list.
        self.moved: Callable[[list[tuple[str, str, bool]]], None] = (
            lambda moves: None)

    def take(self, listed: dom.ParsedFile) -> None:
        if listed.error or (self._listed is not None
                            and listed.sha256 == self._listed.sha256):
            return
        of: dict[str, str] = {}
        for e in listed.entries:
            of.setdefault(e.suffix, e.group or "")
        if self._listed and (moves := _moved(self._listed, listed)):
            self.moved(moves)
        with self._lock:
            first, was = self._listed is None, self._known
            self._listed, self._of, self._known = listed, of, {}
            self.mark = _mark(of)
        if not first and any(self.group(n) != g for n, g in was.items()):
            self.regrouped()

    @classmethod
    def sent(cls, of: Mapping[object, object]) -> Groups:
        """Those of the other server's list, as each_name() gave them there:
        what is asked for its page goes by them."""
        out = cls()
        out.take(dom.ParsedFile("", sha256="sent", entries=[
            dom.Entry(0, str(name), "", group=str(group))
            for name, group in of.items()]))
        return out

    def each_name(self) -> dict[str, str]:
        """{name of the list: its group}."""
        with self._lock:
            return dict(self._of)

    def group(self, name: str) -> str:
        """Or "": of none, or on no list."""
        got = self._known.get(name)
        if got is None:
            with self._lock:
                suffix = self._listed and dom.match_suffix(name, self._listed)
                got = self._of.get(suffix, "") if suffix else ""
                if len(self._known) >= MOST_NAMES:
                    self._known = {}
                self._known[name] = got
        return got

    def listed(self, name: str) -> str | None:
        """The same for very many names, which are not remembered. None: on
        no list."""
        with self._lock:
            listed, of = self._listed, self._of
        suffix = listed and dom.match_suffix(name, listed)
        return of.get(suffix, "") if suffix else None

    def names(self) -> set[str]:
        with self._lock:
            return {g for g in self._of.values() if g}

    def count(self) -> int:
        return len(self.names())

    @property
    def version(self) -> str:
        """Another one for another list."""
        return self._listed.sha256 if self._listed else ""


def _mark(of: Mapping[str, str]) -> str:
    """The same on two servers whose names are in the same groups, whatever
    else their lists say."""
    return hashlib.sha256("\n".join(
        f"{name} {group}" for name, group in sorted(of.items())
        ).encode("utf-8", "replace")).hexdigest()[:32]


def _moved(was: dom.ParsedFile, now: dom.ParsedFile
           ) -> list[tuple[str, str, bool]]:
    """The groups that are gone and whose names are all in one other group
    now: renamed, or put into that one. (was, to, is `to` a new one?) Seen in
    the list itself, whoever wrote it: this dashboard, the other server's, or
    an editor. A name of a group that went is gone, too, if all that it has
    now was another group's: two renames came at once. Names that left the
    list in the same change say nothing against a new group being the old
    one; a group that was there before is not made of one name that is left."""
    of = {e.suffix: e.group for e in (*now.entries, *now.disabled)}
    old = {e.suffix: e.group for e in (*was.entries, *was.disabled)}
    to: dict[str, set[str | None]] = {}
    for name, g in old.items():
        if g:
            to.setdefault(g, set()).add(of.get(name))
    has: dict[str | None, set[str | None]] = {}
    for name, g in of.items():
        has.setdefault(g, set()).add(old.get(name))
    went = {}
    for g, into in to.items():
        if len(into) == 2 and None in into:
            into = {x for x in into if x and x not in to} or into
        if len(into) == 1 and into != {g} \
                and not has.get(g, set()) & {None, g}:
            went[g] = next(iter(into))
    return [(g, new, new not in to or new in went)
            for g, new in went.items() if new]


def _failures(window: Window, hidden: Iterable[str],
              who: Callable[[str], str], now: float | None
              ) -> dict[str, dict[str, int]]:
    """window.failed() of what counts, by who each address is."""
    out: dict[str, dict[str, int]] = {}
    for name, of in window.failed(now).items():
        if name == NO_NAME or name in hidden:
            continue
        to = out.setdefault(name, {})
        for client, n in of.items():
            key = who(client)
            to[key] = to.get(key, 0) + n
    return out


def level(conns: int, problems: int, worst: int, least: int, limit: float,
          many: bool = True) -> str:
    """"few": under `least` connections nothing is said. `worst`: how many
    of the failures are the one client's that has the most. It is "bad" only
    if it would be without them, too. `many`: did enough clients have one?
    What only one has is that one's trouble, and not the game's: "one"."""
    if conns < least:
        return "few"
    others = conns - worst
    if many and others and (problems - worst) / others >= limit:
        return "bad"
    if problems / conns >= AMBER:
        return "warn" if many else "one"
    return "ok"


_ORDER = ("bad", "warn", "one", "ok", "few")


def sums(names: Iterable[dict], groups: Groups, hidden: Iterable[str]
         ) -> dict[str, list[int]]:
    """[connections, failures] of each group."""
    of: dict[str, list[int]] = {}
    for r in names:
        if r["sni"] == NO_NAME or r["sni"] in hidden:
            continue
        t = of.setdefault(groups.group(r["sni"]), [0, 0])
        t[0] += r["conns"]
        t[1] += r["problems"]
    return of


def tiles(names: Iterable[dict], groups: Groups, window: Window,
          hidden: Iterable[str], who: Callable[[str], str], least: int,
          limit: float, now: float | None = None,
          kinds: Mapping[str, str] = NO_KINDS, clients: int = 2
          ) -> list[dict]:
    """One for each group with traffic, the worst first. `names`: {sni,
    conns, problems} of the window, from the history. `kinds`: what an admin
    has said that a group is (choices.py). `clients`: amber and red need
    failures of so many."""
    of = sums(names, groups, hidden)
    failed: dict[str, dict[str, int]] = {}
    for name, by in _failures(window, hidden, who, now).items():
        to = failed.setdefault(groups.group(name), {})
        for key, n in by.items():
            to[key] = to.get(key, 0) + n
    users = window.users(who, now)
    out = []
    for group, (conns, problems) in of.items():
        by = failed.get(group, {})
        worst = min(problems, max(by.values(), default=0))
        # Failures that nobody knows the client of (a start a moment ago, or
        # more of them than are counted) may be of many.
        many = len(by) >= clients or sum(by.values()) < problems
        out.append({"group": group, "conns": conns, "problems": problems,
                    "users": users.get(group, 0), "failed_users": len(by),
                    "kind": kinds.get(group, ""),
                    "level": level(conns, problems, worst, least, limit,
                                   many)})
    return sorted(out, key=lambda t: (
        _ORDER.index(t["level"]), -t["problems"] / t["conns"], -t["conns"],
        t["group"]))


def failing(rows: list[dict], hits: Mapping[str, Mapping[str, int]],
            hidden: Mapping[str, dict], least: int, clients: int) -> dict:
    """What fails, whatever its group (AppState.failing). `rows`: {sni,
    conns, problems}; `hits`: window.failed()."""
    of = {r["sni"]: r for r in rows}
    found = [{**r, "clients": len(hits.get(r["sni"], ()))} for r in rows
             if r["problems"] and r["conns"] >= least
             and r["sni"] not in hidden]
    # Failures that nobody knows the client of may be of many.
    enough = [r for r in found if r["clients"] >= clients or sum(
        hits.get(r["sni"], {}).values()) < r["problems"]]
    alone, found = len(found) - len(enough), enough
    found.sort(key=lambda r: (-r["clients"], -r["problems"], r["conns"],
                              r["sni"]))
    gone = []
    for name, it in sorted(hidden.items()):
        r = of.get(name) or {"conns": 0, "problems": 0}
        gone.append({"sni": name, **it, "conns": r["conns"],
                     "problems": r["problems"],
                     # It may be shown again. That is for an admin to do.
                     "works": r["conns"] >= least and
                     r["problems"] < AMBER * r["conns"]})
    return {"failing": found[:8], "failing_more": max(0, len(found) - 8),
            "failing_least": least, "failing_clients": clients,
            "failing_alone": alone, "hidden": gone}


def opened(group: str, store, names: Iterable[dict], groups: Groups,
           window: Window, hidden: Iterable[str],
           now: float | None = None) -> dict:
    """One group: the names that fail, the addresses that it hit, and the
    last hours."""
    now = time.time() if now is None else now
    return opened_of(group, *read_group(group, store, names, groups, window,
                                        hidden, now), now)


def read_group(group: str, store, names: Iterable[dict], groups: Groups,
               window: Window, hidden: Iterable[str], now: float,
               well: bool = False) -> tuple[
                   list[dict], dict[str, dict[str, int]],
                   dict[int, list[int]], list]:
    """(the names that fail, whom each of them hit, [connections, failures]
    of each step, when nothing was counted). `well`: also the names that do
    not fail here, as they may on the other server."""
    failed = {n: by for n, by in _failures(window, hidden, str, now).items()
              if groups.group(n) == group}
    rows = [r for r in names if (well or r["problems"])
            and r["sni"] != NO_NAME
            and r["sni"] not in hidden and groups.group(r["sni"]) == group]
    steps: dict[int, list[int]] = {}
    t0 = now - CHART_HOURS * 3600
    for r in store.names_between(t0, now):
        if r["sni"] == NO_NAME or r["sni"] in hidden \
                or groups.group(r["sni"]) != group:
            continue
        s = steps.setdefault(r["bucket"], [0, 0])
        s[0] += r["conns"]
        s[1] += r["problems"]
    return rows, failed, steps, store.traffic_pauses(t0, now)


def opened_of(group: str, names: list[dict],
              failed: dict[str, dict[str, int]], steps: dict[int, list[int]],
              down: list, now: float) -> dict:
    clients: dict[str, int] = {}
    for by in failed.values():
        for ip, n in by.items():
            clients[ip] = clients.get(ip, 0) + n
    rows = [{**r, "clients": len(failed.get(r["sni"], ()))} for r in names]
    rows.sort(key=lambda r: (-r["clients"], -r["problems"], r["sni"]))
    worst = sorted(clients.items(), key=lambda e: (-e[1], e[0]))
    return {
        "group": group, "ts": now, "hours": CHART_HOURS,
        "bucket_seconds": BUCKET_SECONDS,
        "names": rows[:MOST_SHOWN], "names_more": max(
            0, len(rows) - MOST_SHOWN),
        "clients": [{"client_ip": ip, "problems": n}
                    for ip, n in worst[:MOST_SHOWN]],
        "clients_more": max(0, len(worst) - MOST_SHOWN),
        "series": [{"bucket": b, "conns": c, "problems": p}
                   for b, (c, p) in sorted(steps.items())],
        "down": down}
