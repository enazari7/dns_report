"""What the Logs place shows, made from the rows of the activity log.

    ip_profile      one address: when it was active (hours x days), the names
                    it used, failures
    domain_profile  one name or site: who used it, when, how it was answered;
                    from the `seen` table alone, so a popular name over 30
                    days is still quick
    time_slice      every address in a short window
    complaint       one address around one moment: what it asked, how it was
                    answered, what failed, and what that means

Times are seconds since the epoch; days and hours shown are the server's.
Every function takes `cancelled` and `progress` and stops between days.
"""

from __future__ import annotations

import contextlib
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Protocol

from ..i18n import M, fa
from . import search, store
from .store import Query

Cancel = Callable[[], bool]
Progress = Callable[[int, int], None]
_never: Cancel = lambda: False  # noqa: E731
_quiet: Progress = lambda d, t: None  # noqa: E731

# Whose a row of an address is, from one second to another: ("user", name) if
# that is certain, ("ip", the address) if nobody is known, else UNSURE. Who
# knows that is the caller's (names_api.Whom): given one, the lists that
# count addresses count users, too.
Key = Callable[[str, int, int], tuple[str, str]]
Whom = Callable[[int, int], AbstractContextManager[Key]]
UNSURE = ("unsure", "")
USERS_SHOWN = 50
PARTS_SHOWN = 40            # addresses under one of them

NAMES_SHOWN = 500
IPS_SHOWN = 2000
COMPLAINT_ROWS = 3000
# A complaint is about a moment: this much on each side of it, by default.
COMPLAINT_WINDOW_S = 600
COMPLAINT_WINDOWS = (300, 600, 1800)
# Second-level labels under which a site is three labels long (example.co.uk).
_SECOND = {"co", "com", "net", "org", "ac", "gov", "edu", "or", "ne", "go"}


@dataclass(frozen=True)
class Filters:
    """What the chips under the search box ask for."""
    kind: str = "all"           # all | dns | conn
    side: str = "all"           # all | ours | upstream
    failed: bool = False
    # The rows without a name: "(no site name)" in a profile (1.9.6).
    no_name: bool = False

    @classmethod
    def of(cls, d: dict | None) -> Filters:
        d = d if isinstance(d, dict) else {}
        kind = d.get("kind") if d.get("kind") in ("dns", "conn") else "all"
        side = d.get("side") if d.get("side") in ("ours", "upstream") \
            else "all"
        return cls(kind, side, d.get("failed") is True,
                   d.get("no_name") is True)

    def keep(self, r: dict) -> bool:
        if self.kind != "all" and r["kind"] != self.kind:
            return False
        if self.no_name and r["name"]:
            return False
        if self.side != "all":
            # A proxied connection went through us by definition.
            ours = r["proxied"] if r["kind"] == "dns" else True
            if ours != (self.side == "ours"):
                return False
        return not self.failed or failed(r)

    def describe(self) -> str:
        return (f"kind={self.kind} side={self.side}"
                + (" failed-only" if self.failed else "")
                + (" without a name" if self.no_name else ""))


def failed(r: dict) -> bool:
    if r["kind"] == "dns":
        return r["rcode"] in ("SERVFAIL", "REFUSED")
    return r["result"] not in ("ok", "unused")


def site_of(name: str) -> str:
    """The registrable part of a name, roughly: what an operator calls the
    site. lobby.ol.epicgames.com -> epicgames.com, a.b.example.co.uk ->
    example.co.uk."""
    labels = [x for x in name.lower().strip(".").split(".") if x]
    if len(labels) <= 2:
        return ".".join(labels)
    if labels[-2] in _SECOND and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _local_day(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(ts))


def _hour(ts: float) -> int:
    return time.localtime(ts).tm_hour


def local_days(t0: int, t1: int) -> list[str]:
    """The server's calendar days the range touches, oldest first."""
    out, t = [], t0
    while t < t1:
        d = _local_day(t)
        if not out or out[-1] != d:
            out.append(d)
        t += 3600
    last = _local_day(t1 - 1)
    if out[-1] != last:
        out.append(last)
    return out


class Shares:
    """The rows of a list that counts users: what came from each address, by
    whose it was."""

    def __init__(self, *parts: str):
        self.parts = parts
        self.by: dict[tuple[str, str], dict[str, list[int]]] = {}

    def add(self, key: tuple[str, str], ip: str, *more: int) -> None:
        got = self.by.setdefault(key, {}).setdefault(ip, [0] * len(self.parts))
        for i, n in enumerate(more):
            got[i] += n

    def dump(self) -> list:
        return [[*key, of] for key, of in self.by.items()]

    def load(self, rows: list) -> None:
        for kind, value, of in rows:
            for ip, n in of.items():
                self.add((kind, value), ip, *n)

    def result(self, most: int, by: int = 1) -> dict:
        """The first `by` numbers, added up, say how big one is. `rest`: of
        those that are not among the `most`."""
        def size(n: list[int]) -> int:
            return sum(n[:by])

        def row(key: tuple[str, str]) -> dict:
            of = sorted(self.by[key].items(), key=lambda e: (-size(e[1]), e[0])
                        )[:PARTS_SHOWN]
            return {key[0]: key[1] or True, "ips": len(self.by[key]),
                    **dict(zip(self.parts, total[key], strict=True)),
                    "of": [{"ip": ip, **dict(zip(self.parts, n, strict=True))}
                           for ip, n in of]}
        total = {key: [sum(x) for x in zip(*of.values(), strict=True)]
                 for key, of in self.by.items()}
        order = sorted((k for k in total if k != UNSURE),
                       key=lambda k: (-size(total[k]), k))
        rest = [total[k] for k in order[most:]]
        return {"top_users": [row(k) for k in order[:most]],
                "users_total": sum(1 for k in order if k[0] == "user"),
                "unsure": row(UNSURE) if UNSURE in total else None,
                "rest": {"rows": len(rest), **{
                    p: sum(n[i] for n in rest)
                    for i, p in enumerate(self.parts)}}}


SPLIT = 100         # addresses of a day whose rows are read for it


def split(hd: store.HotDay, day: str, ip: str, n: int, key: Key,
          domain: str = "") -> dict[tuple[str, str], dict]:
    """The `n` rows that a day's counts have of an address, by whose each of
    them is: for one that changed hands that day the count alone does not
    say it. What the rows leave open stays UNSURE. (What came in after the
    counts were read is in the rows already: then all of it.)"""
    first = store._utc_midnight(day)
    out: dict[tuple[str, str], dict[str, dict]] = {}
    left = n
    for r in hd.rows(Query(first - 2 * 86400, first + 86400, ip, domain)):
        if not r["name"]:
            continue                    # the counts are of names
        c, dns = r.get("count", 1), r["kind"] == "dns"
        left -= c
        _merge_ip(out.setdefault(key(ip, *row_times(r)), {}), ip, {
            "first": r["t"], "last": r["t"], "n": c,
            "ours": not dns or bool(r["proxied"]),
            "upstream": dns and not r["proxied"], "failed": failed(r),
            "known": True})
    if left:
        return {}
    return {k: e[ip] for k, e in out.items()}


def row_times(r: dict) -> tuple[int, int]:
    """What a row is about: the second in which a connection began, or the
    minute of an answer."""
    return (r["t"], r["t"] + 59) if r["kind"] == "dns" else (r["t"], r["t"])


def _kinds(base: str, q: Query) -> dict:
    days = search.days_of(base, q)
    return {"days": [{"day": d, "kind": k} for d, k in days],
            "archived": sum(1 for _, k in days if k == "archive"),
            "missing": sum(1 for _, k in days if k == "missing")}


# ----------------------------------------------------------------------
# one address
# ----------------------------------------------------------------------

class Mine(Protocol):
    """One user's rows, wherever that one was (reads.Whose)."""
    user: str

    def on(self, t0: int, t1: int) -> Query: ...
    def ips(self, t0: int, t1: int) -> list[str]: ...
    def keep(self, r: dict) -> bool: ...


class Profile:
    """What an address, or a user, did: `add` each row, then `result`."""

    # Of the answer an hour of the server's, whatever its zone.
    BIN_S = 900

    def __init__(self) -> None:
        self.heat: dict[int, list[int]] = {}
        self.names: dict[str, dict] = {}
        self.tot: Counter = Counter()
        self.first: int | None = None
        self.last: int | None = None

    def add(self, r: dict) -> None:
        names, tot = self.names, self.tot
        t = r["t"]
        self.first = t if self.first is None else min(self.first, t)
        self.last = t if self.last is None else max(self.last, t)
        if r["kind"] == "conn" and r["result"] == "unused":
            tot["unused"] += 1          # in no other number
            return
        cell = self.heat.setdefault(t // self.BIN_S, [0, 0, 0])
        name = r["name"] or "(no SNI)"
        e = names.get(name)
        if e is None:
            e = names[name] = {"name": name, "dns": 0, "conn": 0, "down": 0,
                               "up": 0, "first": t, "last": t, "ours": 0,
                               "upstream": 0, "failed": 0, "rcodes": Counter(),
                               "site": site_of(name) if r["name"] else ""}
        e["first"], e["last"] = min(e["first"], t), max(e["last"], t)
        bad = failed(r)
        if r["kind"] == "dns":
            c = r["count"]
            e["dns"] += c
            e["ours" if r["proxied"] else "upstream"] += c
            e["rcodes"][r["rcode"]] += c
            cell[0] += c
            tot["dns"] += c
            tot["ours" if r["proxied"] else "upstream"] += c
            if bad:
                e["failed"] += c
                tot["failed"] += c
                tot["dns_failed"] += c
                cell[2] += c
        else:
            e["conn"] += 1
            e["down"] += r["down"]
            e["up"] += r["up"]
            cell[1] += 1
            tot["conn"] += 1
            tot["down"] += r["down"]
            tot["up"] += r["up"]
            if bad:
                e["failed"] += 1
                tot["failed"] += 1
                cell[2] += 1
                tot["no_sni" if r["result"] == "no-sni" else
                    "conn_failed"] += 1

    def dump(self) -> dict:
        """What it has added up, for one that adds more to it."""
        return {"heat": [[b, *v] for b, v in self.heat.items()],
                "names": list(self.names.values()), "tot": dict(self.tot),
                "first": self.first, "last": self.last}

    def load(self, d: dict) -> None:
        for b, *v in d["heat"]:
            cell = self.heat.setdefault(b, [0, 0, 0])
            for i, n in enumerate(v):
                cell[i] += n
        self.tot.update(d["tot"])
        ends = [t for t in (self.first, self.last, d["first"], d["last"])
                if t is not None]
        self.first, self.last = min(ends, default=None), max(ends,
                                                             default=None)
        for its in d["names"]:
            e = self.names.get(its["name"])
            if e is None:
                self.names[its["name"]] = {**its, "rcodes": Counter(
                    its["rcodes"])}
                continue
            e["first"] = min(e["first"], its["first"])
            e["last"] = max(e["last"], its["last"])
            e["rcodes"].update(its["rcodes"])
            for k in ("dns", "conn", "down", "up", "ours", "upstream",
                      "failed"):
                e[k] += its[k]

    def result(self, q: Query) -> dict:
        tot = self.tot
        heat: dict[tuple[str, int], list[int]] = {}
        for b, v in self.heat.items():
            t = b * self.BIN_S
            cell = heat.setdefault((_local_day(t), _hour(t)), [0, 0, 0])
            for i, n in enumerate(v):
                cell[i] += n
        rows = sorted(self.names.values(), key=lambda e: -(e["dns"]
                                                           + e["conn"]))
        for e in rows:
            e["rcodes"] = dict(e["rcodes"])
            e["first_when"] = search._local(e["first"])
            e["last_when"] = search._local(e["last"])
        days = local_days(q.t0, q.t1)
        return {
            "totals": {**{k: tot.get(k, 0) for k in (
                "dns", "conn", "ours", "upstream", "failed", "down", "up",
                "conn_failed", "no_sni", "unused", "dns_failed")}, "names": len(rows),
                "first_when": search._local(self.first) if self.first else "",
                "last_when": search._local(self.last) if self.last else ""},
            "heat": {"days": days, "cells": [
                [days.index(d), h, v[0], v[1], v[2]]
                for (d, h), v in sorted(heat.items()) if d in days]},
            "names": rows[:NAMES_SHOWN], "names_total": len(rows)}


def ip_profile(base: str, q: Query, f: Filters = Filters(),
               cancelled: Cancel = _never,
               progress: Progress = _quiet) -> dict:
    p = Profile()
    for r in search.rows(base, q, cancelled, progress):
        if f.keep(r):
            p.add(r)
    return {"view": "ip", "ip": q.ip, **p.result(q),
            "warnings": search.warnings(q),
            **_kinds(base, q), "cancelled": cancelled()}


# ----------------------------------------------------------------------
# one name or site
# ----------------------------------------------------------------------

def domain_profile(base: str, q: Query, f: Filters = Filters(),
                   cancelled: Cancel = _never, progress: Progress = _quiet,
                   archive: bool = False, whom: Whom | None = None,
                   raw: DomainRaw | None = None) -> dict:
    """`raw`: is given what the answer is made of, too."""
    # A connection counts in the hour in which it began, maybe a day before.
    with whom(q.t0 - 2 * 86400, q.t1 + 86400) if whom else \
            contextlib.nullcontext() as key:
        return _domain_profile(base, q, f, cancelled, progress, archive, key,
                               raw)


class DomainRaw:
    """What a domain's profile is made of, to be added up with another
    server's: `ips` as of _merge_ip, the hours of each address of each day as
    bits, the names, and all of it by whose it was."""

    def __init__(self) -> None:
        self.ips: dict[str, dict] = {}
        self.hours: dict[str, dict[str, int]] = {}      # day -> address
        self.names: Counter = Counter()
        self.name_ips: dict[str, list[int]] = {}
        self.whose: dict[tuple[str, str], tuple[dict, dict[str, int]]] = {}

    def saw(self, hours: dict[str, dict[str, int]]) -> None:
        for day, masks in hours.items():
            into = self.hours.setdefault(day, {})
            for ip, m in masks.items():
                into[ip] = into.get(ip, 0) | m

    def dump(self) -> dict:
        return {"ips": list(self.ips.values()), "hours": self.hours,
                "names": [[n, c, *self.name_ips[n]]
                          for n, c in self.names.items()],
                "whose": [[*key, list(its.values()), hours]
                          for key, (its, hours) in self.whose.items()]}

    def load(self, d: dict) -> None:
        self.saw(d["hours"])
        for e in d["ips"]:
            _merge_ip(self.ips, e["ip"], dict(e))
        for name, n, *ips in d["names"]:
            self.names[name] += n
            _of_ips(self.name_ips, name, *ips)
        for kind, value, its, hours in d["whose"]:
            mine, of = self.whose.setdefault((kind, value), ({}, {}))
            for e in its:
                _merge_ip(mine, e["ip"], dict(e))
            for day, m in hours.items():
                of[day] = of.get(day, 0) | m

    def result(self, f: Filters, by_user: bool) -> dict:
        ips = self.ips
        timeline: Counter = Counter()
        active: Counter = Counter()
        for day, masks in self.hours.items():
            first = store._utc_midnight(day)
            for h, c in enumerate(store.hour_counts(masks.values())):
                if c:
                    timeline[first + h * 3600] += c
            for ip, m in masks.items():
                active[ip] += m.bit_count()
        for ip, e in ips.items():
            e["hours"] = active[ip]
        return _domain_of(ips, self.names, self.name_ips, timeline,
                          self.whose if by_user else None, f)


def _of_ips(all_: dict[str, list[int]], name: str, most: int,
            times: int = 1) -> None:
    """How many addresses asked for a name: [the most that were seen at once,
    how often one looked]. Two days, or two servers, may have seen the same
    ones: of more than one look it is at least this many."""
    was = all_.get(name, (0, 0))
    all_[name] = [max(was[0], most), was[1] + times]


def _domain_profile(base: str, q: Query, f: Filters, cancelled: Cancel,
                    progress: Progress, archive: bool, key: Key | None,
                    raw: DomainRaw | None = None) -> dict:
    """From `seen` for the fast days; the archived days are read only when
    asked (`archive`), as they are scanned whole.

    A connection counts in the hour in which it began, wherever its file is:
    an address found in two files for one hour is one address. So the days
    are read from the newest back, and what a file says of a day before it
    waits until that day is read."""
    ips: dict[str, dict] = {}
    names: Counter = Counter()
    name_ips: dict[str, list[int]] = {}
    timeline: Counter = Counter()
    active: dict[str, int] = {}             # address -> hours it was seen in
    waiting: dict[str, dict[str, int]] = {}  # day -> address -> its hours
    asked, files = search.asked_days(base, q), search.files_of(base, q)
    todo = [(d, k) for d, k in reversed(files) if k == "hot" or archive]

    def day_done(day: str, own: dict[str, int], counts: list[int]) -> None:
        more = waiting.pop(day, {})
        extra = store.hour_counts(m & ~own.get(ip, 0)
                                  for ip, m in more.items())
        base_ts = store._utc_midnight(day)
        for h, c in enumerate(counts):
            if c + extra[h]:
                timeline[base_ts + h * 3600] += c + extra[h]
        for ip, m in own.items():
            active[ip] = active.get(ip, 0) + (
                m | more[ip] if ip in more else m).bit_count()
        for ip, m in more.items():
            if ip not in own:
                active[ip] = active.get(ip, 0) + m.bit_count()

    def from_rows(day: str, kind: str) -> dict:
        """What HotDay.who says, from the rows of a day."""
        per: dict[str, dict] = {}
        hours: dict[str, dict[str, int]] = {}
        named: Counter = Counter()
        pairs: set[tuple[str, str]] = set()
        for r in search.day_rows(base, day, kind, q, cancelled):
            if not keep.keep(r):
                continue
            ip, t, n = r["ip"], r["t"], r.get("count", 1)
            masks = hours.setdefault(store.day_of(t), {})
            masks[ip] = masks.get(ip, 0) | 1 << t // 3600 % 24
            named[r["name"]] += n
            pairs.add((r["name"], ip))
            x = per.setdefault(ip, {
                "first": t, "last": t, "n": 0, "ours": False,
                "upstream": False, "failed": False, "known": True,
                "of": row_times(r)})
            a, b = row_times(r)
            x["of"] = min(x["of"][0], a), max(x["of"][1], b)
            x["first"], x["last"] = min(x["first"], t), max(x["last"], t)
            x["n"] += n
            if r["kind"] == "dns":
                x["ours" if r["proxied"] else "upstream"] = True
            x["failed"] = x["failed"] or failed(r)
        for x in per.values():
            # Connections alone: they came through us (as `who`).
            x["ours"] = x["ours"] or not x["upstream"]
        of = Counter(name for name, _ip in pairs)
        return {"ips": per, "hours": hours,
                "counts": store.hour_counts(hours.get(day, {}).values()),
                "names": {name: (n, of[name]) for name, n in named.items()}}
    # Which addresses had such an answer is known for every day; what a
    # fast day counts per address, name and hour is everything (`seen`). So
    # these two filters pick the addresses, on an archived day too, and
    # every number is of all that was answered: `counts_all` says so.
    counts_all = f.kind == "all" and (f.side != "all" or f.failed)
    keep = Filters(kind=f.kind) if counts_all else f
    # By whose it was: what `ips` has of each address, and the hours.
    whose: dict[tuple[str, str], tuple[dict, dict[str, int]]] = {}
    for i, (day, kind) in enumerate(todo):
        if cancelled():
            break
        progress(i, len(todo))
        # `seen` does not tell a DNS answer from a connection: with that
        # filter a fast day is read row by row, as an archived one.
        try:
            if f.kind == "all" and store.kind_now(base, day, kind) == "hot":
                hd = store.HotDay(store.hot_path(base, day), day)
                try:
                    got = hd.who(q)
                    parts = _parted(hd, day, got["ips"], key, q.domain
                                    ) if key else {}
                finally:
                    hd.close()
            else:
                got, parts = from_rows(day, kind), {}
        except store.ERRORS:
            if day in asked:
                raise
            q.unread[day] = "day"
            continue
        for name, (n, k) in got["names"].items():
            names[name] += n
            _of_ips(name_ips, name, k)
        for ip, e in got["ips"].items():
            # Of which seconds the number is, asked for or not.
            of = e.pop("of")
            _merge_ip(ips, ip, e)
            if key:
                for who, x in (parts.get(ip) or {key(ip, *of): e}).items():
                    its, hours = whose.setdefault(who, ({}, {}))
                    _merge_ip(its, ip, x)
                    for d, masks in got["hours"].items():
                        # Of a part the hours from its first row to its last.
                        m = masks.get(ip, 0) & (
                            _between(d, x["first"], x["last"])
                            if ip in parts else store.HOURS)
                        if m:
                            hours[d] = hours.get(d, 0) | m
        if raw:
            raw.saw(got["hours"])
        own = got["hours"].pop(day, {})
        for before, masks in got["hours"].items():
            into = waiting.setdefault(before, {})
            for ip, m in masks.items():
                into[ip] = into.get(ip, 0) | m
        day_done(day, own, got["counts"])
    for day in list(waiting):               # its own file is not read
        day_done(day, {}, [0] * 24)
    progress(len(todo), len(todo))
    if raw:
        raw.ips = {ip: dict(e) for ip, e in ips.items()}
        raw.names, raw.name_ips = names, name_ips
        raw.whose = {k: ({ip: dict(e) for ip, e in its.items()}, hours)
                     for k, (its, hours) in whose.items()}
    for ip, e in ips.items():
        e["hours"] = active[ip]
    return {
        "view": "domain", "domain": q.domain,
        **_domain_of(ips, names, name_ips, timeline, whose if key else None,
                     f),
        "counts_all": counts_all,
        "warnings": search.warnings(q),
        "notes": search.whole_days(base, q) if f.kind == "all" else [],
        **_kinds(base, q),
        # Also one read only for connections that ended after the range.
        "archived": sum(1 for _, k in files if k == "archive"),
        "archive_read": archive,
        "cancelled": cancelled(),
    }


def _domain_of(ips: dict[str, dict], names: Counter,
               name_ips: dict[str, list[int]], timeline: Counter, whose: dict | None, f: Filters) -> dict:
    """The answer, from what all days come to."""
    if f.side != "all" or f.failed:
        ips = {ip: e for ip, e in ips.items() if not e["known"] or (
            (f.side == "all" or e[f.side]) and (not f.failed or e["failed"]))}
    listed = sorted(ips.values(), key=lambda e: -e["n"])
    for e in listed:
        e["first_when"] = search._local(e["first"])
        e["last_when"] = search._local(e["last"])
    known = [e for e in listed if e["known"]]
    return {
        **(_users_of(whose, set(ips)) if whose is not None else {}),
        "totals": {"ips": len(listed), "n": sum(e["n"] for e in listed),
                   "ours": sum(1 for e in known if e["ours"]),
                   "upstream": sum(1 for e in known if e["upstream"]),
                   "failed": sum(1 for e in known if e["failed"]),
                   "names": len(names)},
        "ips": listed[:IPS_SHOWN], "ips_total": len(listed),
        "names": [{"name": n, "n": c, "ips": name_ips[n][0],
                   "least": name_ips[n][1] > 1}
                  for n, c in names.most_common(50)],
        "timeline": sorted([ts, c] for ts, c in timeline.items())}


def _parted(hd: store.HotDay, day: str, ips: dict[str, dict], key: Key,
            domain: str) -> dict[str, dict]:
    """split() of the addresses of a day that the counts leave open, the
    biggest first."""
    open_ = sorted((ip for ip, e in ips.items()
                    if key(ip, *e["of"]) == UNSURE),
                   key=lambda ip: -ips[ip]["n"])[:SPLIT]
    got = {ip: split(hd, day, ip, ips[ip]["n"], key, domain) for ip in open_}
    return {ip: parts for ip, parts in got.items() if parts}


def _between(day: str, a: int, b: int) -> int:
    """The hours of a day from one second to another, as a mask."""
    first = store._utc_midnight(day)
    lo, hi = max(0, (a - first) // 3600), min(23, (b - first) // 3600)
    return (1 << hi + 1) - (1 << lo) if lo <= hi else 0


def _users_of(whose: dict, ips: set[str]) -> dict:
    """The addresses of a domain (those that the filters leave), by user."""
    out, unsure = [], None
    for key, (its, hours) in whose.items():
        its = {ip: e for ip, e in its.items() if ip in ips}
        if not its:
            continue
        row: dict[str, dict] = {}
        for e in its.values():
            _merge_ip(row, "", e)
        of = sorted(its.values(), key=lambda e: (-e["n"], e["ip"]))
        one = {**row[""], "ip": "", key[0]: key[1] or True, "ips": len(its),
               "hours": sum(m.bit_count() for m in hours.values()),
               "of": [dict(e) for e in of[:PARTS_SHOWN]]}
        for e in (one, *one["of"]):
            e["first_when"] = search._local(e["first"])
            e["last_when"] = search._local(e["last"])
        if key == UNSURE:
            unsure = one
        else:
            out.append(one)
    out.sort(key=lambda e: (-e["n"], e.get("user") or "", e["ip"]))
    rest = out[IPS_SHOWN:]
    return {"top_users": out[:IPS_SHOWN], "unsure": unsure,
            "users_total": sum(1 for e in out if "user" in e),
            "rest": {"rows": len(rest), "n": sum(e["n"] for e in rest)}}


def _merge_ip(ips: dict, ip: str, e: dict) -> None:
    x = ips.get(ip)
    if x is None:
        ips[ip] = {"ip": ip, **e}
        return
    x["first"], x["last"] = min(x["first"], e["first"]), max(x["last"],
                                                              e["last"])
    x["n"] += e["n"]
    for k in ("ours", "upstream", "failed", "known"):
        x[k] = x[k] or e[k]


# ----------------------------------------------------------------------
# every address, a short time
# ----------------------------------------------------------------------

class Slice:
    """What everybody did in a short window: the rows go through `counted`,
    then `result`."""

    def __init__(self) -> None:
        self.by_who = Shares("dns", "conn", "failed")
        self.by_ip: dict[str, list[int]] = {}
        self.by_name: dict[str, list[int]] = {}
        self.tot: Counter = Counter()

    def counted(self, it: Iterator[dict], f: Filters, key: Key | None
                ) -> Iterator[dict]:
        tot = self.tot
        for r in it:
            if not f.keep(r):
                continue
            if r["kind"] == "conn" and r["result"] == "unused":
                tot["rows"] += 1        # a row, and in no other number
                yield r
                continue
            n = r.get("count", 1)
            bad = failed(r)
            a = self.by_ip.setdefault(r["ip"], [0, 0, 0])
            b = self.by_name.setdefault(r["name"] or "(no SNI)", [0, 0, 0])
            i = 0 if r["kind"] == "dns" else 1
            a[i] += n
            b[i] += n
            tot[r["kind"]] += n
            tot["rows"] += 1
            if bad:
                a[2] += n
                b[2] += n
                tot["failed"] += n
            if key:
                self.by_who.add(key(r["ip"], *row_times(r)), r["ip"],
                                0 if i else n, n if i else 0, n if bad else 0)
            yield r

    def dump(self) -> dict:
        return {"by_who": self.by_who.dump(), "by_ip": self.by_ip,
                "by_name": self.by_name, "tot": dict(self.tot)}

    def load(self, d: dict) -> None:
        self.by_who.load(d["by_who"])
        self.tot.update(d["tot"])
        for mine, its in ((self.by_ip, d["by_ip"]),
                          (self.by_name, d["by_name"])):
            for k, v in its.items():
                had = mine.setdefault(k, [0, 0, 0])
                for i, n in enumerate(v):
                    had[i] += n

    def result(self, page: list[dict], links: dict, by_user: bool) -> dict:
        def top(d: dict, key: str) -> list[dict]:
            return [{key: k, "dns": v[0], "conn": v[1], "failed": v[2]}
                    for k, v in sorted(d.items(), key=lambda kv: -(
                        kv[1][0] + kv[1][1]))[:50]]
        tot = self.tot
        return {"view": "slice", "rows": [search.shown(r) for r in page],
                "total": tot["rows"], "offset": links["offset"],
                "page": search.PAGE, "next": links["next"],
                "prev": links["prev"],
                "totals": {"ips": len(self.by_ip),
                           "names": len(self.by_name), "dns": tot["dns"],
                           "conn": tot["conn"], "failed": tot["failed"]},
                "top_ips": top(self.by_ip, "ip"),
                "top_names": top(self.by_name, "name"),
                **(self.by_who.result(USERS_SHOWN, 2) if by_user else {})}


def time_slice(base: str, q: Query, f: Filters = Filters(),
               cancelled: Cancel = _never, progress: Progress = _quiet,
               offset: int | search.Paging = 0, whom: Whom | None = None
               ) -> dict:
    s = Slice()
    paging = offset if isinstance(offset, search.Paging) else \
        search.Paging(offset)
    with whom(q.t0 - 60, q.t1) if whom else contextlib.nullcontext() as key:
        page, links = paging.page(s.counted(search.rows(
            base, q, cancelled, progress), f, key))
    return {**s.result(page, links, whom is not None),
            "warnings": search.warnings(q),
            **_kinds(base, q), "cancelled": cancelled()}


# ----------------------------------------------------------------------
# a complaint
# ----------------------------------------------------------------------

def complaint_window(at: int, window: int, ip: str = "") -> Query:
    """What a complaint looks at, on the page and in its CSV: `window`
    seconds on each side of `at`, with every connection that was on at any
    moment of it. DNS rows are kept per minute, so the start is the
    minute's."""
    window = window if window in COMPLAINT_WINDOWS else COMPLAINT_WINDOW_S
    return Query(at - window, at + window + 1, ip, on=True)


# The proxy writes a connection's line when it ends.
STILL_OPEN = M(" A connection that is still open is not in the log yet: it "
               "is written when it ends.",
               " اتصالی که هنوز باز است در لاگ نیست: وقتی تمام شود نوشته "
               "می‌شود.")


def _open_too(text: dict) -> dict:
    return M(text["en"] + STILL_OPEN["en"], text["fa"] + STILL_OPEN["fa"])


def complaint(base: str, ip: str, at: int, window: int = COMPLAINT_WINDOW_S,
              site: str = "", listed: Callable[[str], bool] = lambda n: False,
              cancelled: Cancel = _never,
              progress: Progress = _quiet, gaps: Iterable = (),
              mine: Mine | None = None) -> dict:
    """What one address did around one moment, and what that suggests. With
    `mine` it is about a user, and `ip` is empty.

    `listed(name)` says whether the name is on the domain list now. `gaps`:
    of what in this window the log does not have everything, or not yet
    (overview.Gap)."""
    w = complaint_window(at, window, ip)
    if mine:
        w = mine.on(w.t0, w.t1)
    rows = [r for r in search.rows(base, w, cancelled, progress)
            if not mine or mine.keep(r)]
    return {**complaint_of(rows, ip, at, w, site, listed, gaps,
                           mine and (mine.user, mine.ips(w.t0, w.t1)),
                           search.warnings(w), lambda: _around_said(_around(
                               base, ip, at, w, cancelled, mine))),
            **_kinds(base, w), "cancelled": cancelled()}


def complaint_of(rows: list[dict], ip: str, at: int, w: Query, site: str,
                 listed: Callable[[str], bool], gaps: Iterable,
                 mine: tuple[str, list[str]] | None, lost: list[dict],
                 around: Callable[[], dict]) -> dict:
    """What the rows suggest. `mine`: (the user, that one's addresses in the
    window); `lost`: what could not be read, in words; `around`: when it was
    seen before and after."""
    rows = sorted(rows, key=lambda r: (r["t"], r["kind"] == "conn"))
    site = site.strip().lower().strip(".")
    want_site = site_of(site) if site else ""
    findings: list[dict] = []
    dns = [r for r in rows if r["kind"] == "dns"]
    conns = [r for r in rows if r["kind"] == "conn"]
    ctx = {}
    # Without all that was on, nothing is said of what is not there: only
    # what was found.
    gaps = list(gaps)
    whole = not lost and not gaps
    # Everything but some DNS answers: enough for what did work.
    known = not lost and all(g.dns_only for g in gaps)
    findings += [{"level": "warn", "code": "gap", "text": g.text,
                  "fix": g.fix} for g in gaps]
    if lost:
        findings.append({
            "level": "warn", "code": "unread",
            "text": M(*(" ".join(x[lang] for x in lost)
                        for lang in ("en", "fa"))),
            "fix": M("This is not the whole answer: what was found is below, "
                     "and what is not there may be in that file. "
                     "`smartdns-dashboard activity status` says where the "
                     "log's folder is.",
                     "این همهٔ جواب نیست: آن‌چه پیدا شد پایین است، و آن‌چه نیست "
                     "شاید در آن فایل باشد. `smartdns-dashboard activity "
                     "status` می‌گوید پوشهٔ لاگ کجاست.")})
    elif not rows and mine and not mine[1]:
        ctx = around()
        findings.append({
            "level": "warn", "code": "no_address",
            "text": M("No address is known for this user in this window.",
                      "در این بازه برای این کاربر آدرسی شناخته نیست."),
            "fix": M("Check that the user was connected then. If they were, "
                     "ask for the address and search by it: the other system "
                     "may not have written it down.",
                     "ببین کاربر آن موقع وصل بوده. اگر بوده، آدرسش را بپرس و با "
                     "آن جست‌وجو کن: شاید آن سیستم ننوشته باشدش.")})
    elif not rows and whole:
        ctx = around()
        findings.append({
            "level": "bad", "code": "silent",
            "text": _open_too(M(
                f"Nothing from this {'user' if mine else 'address'} in this "
                "window: no DNS question and no connection.",
                f"در این بازه از این {'کاربر' if mine else 'آدرس'} چیزی نیامده: "
                "نه پرسش DNS و نه اتصالی.")),
            "fix": M("Check that the address is in the MikroTik `Permited` "
                     "list, and that the device uses this server for DNS "
                     "(no Private DNS, no VPN, no DNS set by hand). If the "
                     "address was different then, search by the time alone.",
                     "ببین آدرس در فهرست `Permited` میکروتیک هست، و دستگاه برای "
                     "DNS از همین سرور استفاده می‌کند (بدون Private DNS، بدون "
                     "VPN، بدون DNS دستی). اگر آن موقع آدرس دیگری داشته، فقط با "
                     "زمان جست‌وجو کن.")})
    proxied_sites = {site_of(r["name"]) for r in dns if r["proxied"]}
    upstream = Counter()
    for r in dns:
        if r["proxied"] or r["rcode"] != "NOERROR":
            continue
        s = site_of(r["name"])
        if s in proxied_sites or (want_site and s == want_site):
            upstream[r["name"]] += r["count"]
    if upstream:
        findings.append({
            "level": "warn", "code": "upstream",
            "text": M("Answered with the real address, not ours, although "
                      "the same site goes through us: these may need to be "
                      "on the list.",
                      "با آدرس واقعی جواب داده شده، نه آدرس ما، در حالی که همان "
                      "سایت از طریق ما می‌رود: شاید این‌ها باید در فهرست باشند."),
            "fix": M("Probe the name, then add it through Domains if it "
                     "should go through us.",
                     "نام را بسنج، و اگر باید از طریق ما برود از بخش دامنه‌ها "
                     "اضافه‌اش کن."),
            "names": [{"name": n, "n": c, "listed": listed(n)}
                      for n, c in upstream.most_common(20)]})
    bad_conn = Counter(r["name"] or "(no SNI)" for r in conns
                       if r["result"] == "no-origin")
    if bad_conn:
        findings.append({
            "level": "bad", "code": "conn_failed",
            "text": M("Connections through us that failed: the proxy could "
                      "not reach the site.",
                      "اتصال‌هایی از طریق ما که ناموفق بودند: پروکسی به سایت "
                      "نرسید."),
            "fix": M("Probe the name to see whether the site answers from "
                     "this server now.",
                     "نام را بسنج تا ببینی سایت حالا از این سرور جواب می‌دهد یا "
                     "نه."),
            "names": [{"name": n, "n": c, "listed": True}
                      for n, c in bad_conn.most_common(20)]})
    no_sni = sum(1 for r in conns if r["result"] == "no-sni")
    if no_sni:
        findings.append({
            "level": "warn", "code": "no_sni", "n": no_sni,
            "text": M(f"{no_sni} connection(s) came without a name (no SNI): "
                      "the proxy cannot tell where they should go.",
                      f"{fa(no_sni)} اتصال بدون نام (بدون SNI) آمد: پروکسی نمی‌داند "
                      "باید به کجا برود."),
            "fix": M("Usually an app that connects by address, or an old "
                     "client. Not fixable by the list.",
                     "معمولاً برنامه‌ای که با آدرس وصل می‌شود، یا کلاینت قدیمی. "
                     "با فهرست درست نمی‌شود.")})
    dns_bad = Counter(r["name"] for r in dns if failed(r))
    if dns_bad:
        findings.append({
            "level": "bad", "code": "dns_failed",
            "text": M("DNS questions that failed (SERVFAIL or REFUSED).",
                      "پرسش‌های DNS که ناموفق بودند (SERVFAIL یا REFUSED)."),
            "fix": M("Look the name up from Investigate; a failing upstream "
                     "resolver shows in Health.",
                     "نام را از بخش بررسی جست‌وجو کن؛ خرابی resolver بالادستی در "
                     "سلامت دیده می‌شود."),
            "names": [{"name": n, "n": c, "listed": listed(n)}
                      for n, c in dns_bad.most_common(20)]})
    if want_site and rows and known:
        asked = [r for r in dns if site_of(r["name"]) == want_site]
        went = [r for r in conns if r["name"] and
                site_of(r["name"]) == want_site]
        if whole and not asked and not went:
            findings.append({
                "level": "warn", "code": "site_not_asked",
                "text": _open_too(M(
                    f"The {'user' if mine else 'address'} was active, but "
                    f"never asked us for {want_site} in this window.",
                    f"{'کاربر' if mine else 'آدرس'} فعال بوده، اما در این بازه "
                    f"هیچ‌وقت {want_site} "
                    "را از ما نپرسیده.")),
                "fix": M("The app may use a cached answer or its own DNS "
                         "(DoH). Try again after closing the app; widen the "
                         "window.",
                         "شاید برنامه جواب ذخیره‌شده یا DNS خودش (DoH) را به کار "
                         "می‌برد. برنامه را ببند و دوباره امتحان کن؛ بازه را "
                         "بزرگ‌تر کن.")})
        elif asked and all(r["proxied"] for r in asked) and went and all(
                r["result"] == "ok" for r in went):
            findings.append({
                "level": "ok", "code": "site_ok",
                "text": M(f"{want_site} was answered with our address and its "
                          "connections through us worked.",
                          f"{want_site} با آدرس ما جواب داده شد و اتصال‌هایش از "
                          "طریق ما کار کرد."),
                "fix": M("From this server's side it worked. The problem is "
                         "likely in the app or at the site.",
                         "از سمت این سرور کار کرده. مشکل احتمالاً در برنامه یا "
                         "در خود سایت است.")})
    if rows and whole and not findings:
        clean = M("Nothing failed in this window, and nothing that looks "
                  "like it should go through us went past us.",
                  "در این بازه چیزی ناموفق نبود، و چیزی که به نظر باید از "
                  "طریق ما می‌رفت از کنار ما رد نشد.")
        # Asked for, and no connection to it: it may still be open.
        findings.append({
            "level": "ok", "code": "clean",
            "text": _open_too(clean) if want_site and not any(
                site_of(r["name"]) == want_site for r in conns) else clean,
            "fix": M("Ask which site and when exactly; then look again with "
                     "the site.",
                     "بپرس کدام سایت و دقیقاً کی؛ بعد با نام سایت دوباره نگاه "
                     "کن.")})
    # First what the answer is without, then the worst.
    findings.sort(key=lambda f: 0 if f["code"] in ("gap", "unread") else
                  1 + ("bad", "warn", "ok").index(f["level"]))
    unused = sum(1 for r in conns if r["result"] == "unused")
    shown = [search.shown(r) for r in rows[:COMPLAINT_ROWS]]
    by_name: dict[str, list[int]] = {}
    for r in conns:
        if r["name"] and r["result"] != "unused":
            n = by_name.setdefault(r["name"], [0, 0])
            n[0] += 1
            n[1] += failed(r)
    return {
        "view": "complaint", "ip": ip, "at": at,
        **({"user": mine[0], "ips": mine[1]} if mine else {}),
        "at_when": search._local(at, True), "window": w.t1 - 1 - at,
        "from_when": search._local(w.t0), "to_when": search._local(w.t1 - 1),
        "site": want_site, "findings": findings,
        "totals": {"dns": sum(r["count"] for r in dns),
                   "ours": sum(r["count"] for r in dns if r["proxied"]),
                   "conn": len(conns) - unused, "unused": unused,
                   "failed": sum(1 for r in rows if failed(r)),
                   "conn_failed": sum(1 for r in conns if failed(r))},
        "conn_names": by_name,
        "rows": shown, "rows_total": len(rows),
        "dots": [[max(w.t0, min(r["t"], w.t1 - 1)) - at, r["kind"],
                  bool(r.get("proxied")) if r["kind"] == "dns"
                  else not failed(r), failed(r)]
                 for r in rows[:COMPLAINT_ROWS]],
        # On in the window, and begun before it.
        "conn_before": sum(1 for r in conns if r["t"] < w.t0),
        "long_s": store.LONG_S,
        "around": ctx,
    }


def _around_said(got: tuple[int | None, int | None, list[dict]]) -> dict:
    before, after, lost = got
    return {"before": search._local(before) if before else "",
            "after": search._local(after) if after else "",
            **({"warnings": lost} if lost else {})}


def _around(base: str, ip: str, at: int, w: Query, cancelled: Cancel,
            mine: Mine | None = None
            ) -> tuple[int | None, int | None, list[dict]]:
    """When the address was last seen before the window and first after it,
    the same day: it was active, just not then; or it was not here at all.
    A day that cannot be read is said, and does not fail the complaint."""
    q = Query(at - 43200, at + 43200, ip, on=True)
    if mine:
        q = mine.on(q.t0, q.t1)
    before = after = None
    for r in search.rows(base, q, cancelled, go_on=True):
        if mine and not mine.keep(r):
            continue
        if r["t"] < w.t0:
            # Last seen: a connection was on until it ended.
            last = min(int(r["t"] + r.get("seconds", 0)), w.t0 - 1)
            before = last if before is None else max(before, last)
        elif r["t"] >= w.t1:
            after = r["t"] if after is None else min(after, r["t"])
    return before, after, search.warnings(q)
