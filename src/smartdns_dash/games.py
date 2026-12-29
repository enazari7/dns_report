"""How the games are: the groups of the domain list over the last minutes.

A name belongs to the group of the list entry that covers it, the most
specific one if there are several. How many connections there were, and how
many failed, is in the history; how many clients is counted in memory
(window.py). Nothing is stored for it, and nothing is worked out unless
somebody asks.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable

from .sources import domains as dom
from .store import BUCKET_SECONDS
from .window import NO_NAME, Window

# From this share of failed connections on a tile is amber. It is red from
# the limit of the failure warning on ([alerts] problem_threshold).
AMBER = 0.05
MOST_NAMES = 20_000             # remembered with their group
MOST_SHOWN = 30                 # names and clients of one opened group
CHART_HOURS = 6


class Groups:
    """Which group a name belongs to, by the domain list as it was last
    read. The list itself is read by whoever reads it anyway (`take`)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._of: dict[str, str] = {}           # suffix of the list -> group
        self._listed: dom.ParsedFile | None = None
        self._known: dict[str, str] = {}        # name -> group
        self.regrouped: Callable[[], None] = lambda: None

    def take(self, listed: dom.ParsedFile) -> None:
        if listed.error or (self._listed is not None
                            and listed.sha256 == self._listed.sha256):
            return
        of: dict[str, str] = {}
        for e in listed.entries:
            of.setdefault(e.suffix, e.group or "")
        with self._lock:
            first, was = self._listed is None, self._known
            self._listed, self._of, self._known = listed, of, {}
        if not first and any(self.group(n) != g for n, g in was.items()):
            self.regrouped()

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

    def count(self) -> int:
        return len({g for g in self._of.values() if g})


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


def level(conns: int, problems: int, worst: int, least: int, limit: float
          ) -> str:
    """"few": under `least` connections nothing is said. `worst`: how many
    of the failures are the one client's that has the most. It is "bad" only
    if it would be without them, too."""
    if conns < least:
        return "few"
    others = conns - worst
    if others and (problems - worst) / others >= limit:
        return "bad"
    return "warn" if problems / conns >= AMBER else "ok"


_ORDER = ("bad", "warn", "ok", "few")


def tiles(names: Iterable[dict], groups: Groups, window: Window,
          hidden: Iterable[str], who: Callable[[str], str], least: int,
          limit: float, now: float | None = None) -> list[dict]:
    """One for each group with traffic, the worst first. `names`: {sni,
    conns, problems} of the window, from the history."""
    of: dict[str, list[int]] = {}
    for r in names:
        if r["sni"] == NO_NAME or r["sni"] in hidden:
            continue
        t = of.setdefault(groups.group(r["sni"]), [0, 0])
        t[0] += r["conns"]
        t[1] += r["problems"]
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
        out.append({"group": group, "conns": conns, "problems": problems,
                    "users": users.get(group, 0), "failed_users": len(by),
                    "level": level(conns, problems, worst, least, limit)})
    return sorted(out, key=lambda t: (
        _ORDER.index(t["level"]), -t["problems"] / t["conns"], -t["conns"],
        t["group"]))


def opened(group: str, store, names: Iterable[dict], groups: Groups,
           window: Window, hidden: Iterable[str],
           now: float | None = None) -> dict:
    """One group: the names that fail, the addresses that it hit, and the
    last hours."""
    now = time.time() if now is None else now
    failed = {n: by for n, by in _failures(window, hidden, str, now).items()
              if groups.group(n) == group}
    clients: dict[str, int] = {}
    for by in failed.values():
        for ip, n in by.items():
            clients[ip] = clients.get(ip, 0) + n
    rows = [{**r, "clients": len(failed.get(r["sni"], ()))}
            for r in names if r["problems"] and r["sni"] != NO_NAME
            and r["sni"] not in hidden and groups.group(r["sni"]) == group]
    rows.sort(key=lambda r: (-r["clients"], -r["problems"], r["sni"]))
    worst = sorted(clients.items(), key=lambda e: (-e[1], e[0]))
    steps: dict[int, list[int]] = {}
    t0 = now - CHART_HOURS * 3600
    for r in store.names_between(t0, now):
        if r["sni"] == NO_NAME or r["sni"] in hidden \
                or groups.group(r["sni"]) != group:
            continue
        s = steps.setdefault(r["bucket"], [0, 0])
        s[0] += r["conns"]
        s[1] += r["problems"]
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
        "down": store.traffic_pauses(t0, now)}
