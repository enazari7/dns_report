"""How much each user asks, from the counts of asked.py.

Everything here reads and counts; nothing limits anybody. A row is a user
where users are shown instead of addresses, and else an address; an hour in
which an address changed hands, or may have, is nobody's in particular and is
said beside the table.

An hour is one of the log, which are of UTC: where the clock on the wall is
half an hour off, so are the hours, and a day here is the 24 of them that
begin on that day.

    table       each row's queries, and its busiest day, hour and minute
    spread      of all rows together: what a limit is chosen from
    what_if     how many would have been over a limit, how often, and who
    one         a user's hours, beside the others'
"""

from __future__ import annotations

import contextlib
import math
import sqlite3
import time
from array import array
from collections.abc import Callable, Iterable, Iterator

from . import asked, store
from .views import UNSURE, Cancel, Whom, _never

HOUR, DAY = 3600, 86400
WINDOWS = (1, 6, 24, 168)
PER = ("minute", "hour", "day")
WHAT_IF_DAYS = 7
MOST_OVER = 200             # who was over a limit, in the answer
PERCENTS = (("median", .5), ("p95", .95), ("p99", .99), ("most", 1.0))

Who = tuple[str, str]       # views.Key: ("user", name) or ("ip", address)


class Day:
    """The hours of one day of the log in a window, and whose each address
    was then."""

    def __init__(self, db: sqlite3.Connection, start: int, whom: Whom | None):
        ips = dict(db.execute("SELECT id, ip FROM ip"))
        self.ips: list[str] = [""] * (max(ips, default=0) + 1)
        for i, ip in ips.items():
            self.ips[i] = ip
        self._key = None
        if whom is None:
            self._who: list[Who] = [("ip", ip) for ip in self.ips]
            return
        first = start * HOUR
        with whom(first, first + DAY) as key:
            self._key = key         # what it knows is read by now
            self._who = [key(ip, first, first + DAY - 1) if ip else UNSURE
                         for ip in self.ips]

    def owners(self, hour: int, h: asked.Hour) -> list[Who]:
        """Of each address in the hour."""
        who, key = self._who, self._key
        out = [who[i] for i in h.ips]
        if key is not None:
            at = hour * HOUR
            for i, k in enumerate(out):
                if k == UNSURE:         # not one user's all day long
                    out[i] = key(self.ips[h.ips[i]], at, at + HOUR - 1)
        return out

    def each_once(self, h: asked.Hour, counts: list[int]) -> list[int]:
        """The queries of each address: here each of them has one row."""
        return counts

    def whose(self, hour: int, h: asked.Hour
              ) -> tuple[list[Who | None], dict[Who, Part]]:
        """Of each address in the hour; and the users who had several, with
        what all of them asked together: those are None in the list."""
        out: list[Who | None] = [*self.owners(hour, h)]
        return out, together(out, h) if self._key else {}


def together(out: list[Who | None], h: asked.Hour) -> dict[Who, Part]:
    """Who is in the list more than once: what all of that one's asked. In
    the list it is None then."""
    several: dict[Who, Part] = {}
    if len(set(out)) < len(out):
        seen: dict[Who, int] = {}
        for i, k in enumerate(out):
            if k is None:
                continue
            j = seen.setdefault(k, i)
            if j != i:
                if k not in several:
                    several[k] = Part()
                    several[k].add(h, j)
                    out[j] = None
                several[k].add(h, i)
                out[i] = None
    return several


# What days() gives; of several servers together it is of together.py.
Days = Iterator[tuple["Day", Iterator[tuple[int, asked.Hour]]]]


def days(base: str, t0: int, t1: int, whom: Whom | None = None,
         cancelled: Cancel = _never) -> Days:
    """Each fast day of the window, and its hours that begin in it. What is
    damaged in one is found only while it is read: whoever goes through them
    leaves the rest of that day out, and not the others."""
    first, last = -(-t0 // HOUR), (t1 - 1) // HOUR
    for day, how in sorted(store.days(base).items()):
        start = store._utc_midnight(day) // HOUR
        if how["kind"] != "hot" or start > last or start + 23 < first:
            continue
        if cancelled():
            return
        try:
            db = store.open_day(store.hot_path(base, day), write=False)
        except sqlite3.Error:
            continue
        try:
            # One state of the file for all that is read of it: an address
            # that the recorder writes in between has no number here.
            db.execute("BEGIN")
            yield Day(db, start, whom), asked.hours_in(
                db, max(first, start), min(last, start + 23))
        except store.ERRORS:
            continue                # damaged: the head of the log says so
        finally:
            db.close()


class Part:
    """Of one user in one hour, from several addresses: what they asked in
    the same minute is one number."""
    __slots__ = ("bad", "bigs", "n", "nx", "top", "top_at")

    def __init__(self) -> None:
        self.n = self.bad = self.nx = self.top = self.top_at = 0
        self.bigs: dict[int, int] = {}

    def add(self, h: asked.Hour, i: int) -> None:
        self.n += h.n[i]
        self.bad += h.bad[i]
        self.nx += h.nx[i]
        for j in range(h.start[i], h.start[i + 1]):
            m = h.big_at[j]
            self.bigs[m] = self.bigs.get(m, 0) + h.big_n[j]
        for m, n in ((h.top_at[i], h.top[i]), *self.bigs.items()):
            if n > self.top:
                self.top_at, self.top = m, n


def _day_of(hour: int) -> int:
    """The beginning of the server's day in which an hour begins."""
    t = time.localtime(hour * HOUR)
    return int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0,
                            -1)))


class Table:
    """The queries of each user or address `who[i]`: `n[i]` in all, and so
    on; `minute`, `hour` and `day` are of its busiest one, and `*_at` says
    when that began. Columns, as there may be 70,000 addresses in a week."""
    COLUMNS = ("n", "failed", "nx", "minute", "minute_at", "hour", "hour_at",
               "day", "day_at")

    def __init__(self, t0: int, t1: int, by_user: bool = False):
        self.t0, self.t1, self.hours, self.by_user = t0, t1, 0, by_user
        self.who: list[Who] = []
        self._at: dict[Who, int] = {}
        self.col = {c: array("Q") for c in (*self.COLUMNS, "_day", "_n")}
        self.unsure = 0

    def row(self, k: Who) -> int:
        r = self._at.get(k)
        if r is None:
            r = self._at[k] = len(self.who)
            self.who.append(k)
            for c in self.col.values():
                c.append(0)
        return r

    def index(self, k: Who) -> int | None:
        return self._at.get(k)

    def get(self, r: int) -> dict:
        kind, value = self.who[r]
        return {kind: value, **{c: self.col[c][r] for c in self.COLUMNS}}

    def others(self, rows: Iterable[int]) -> int:
        """How many of these rows are an address that nobody is known for:
        0 where all are addresses, since nobody was looked for then."""
        return sum(self.who[r][0] != "user" for r in rows
                   ) if self.by_user else 0

    def spread(self) -> dict:
        """Of the rows' busiest minutes, hours and days: half of them stay
        at or under `median`, and so on; and who had the most."""
        out: dict = {"of": len(self.who), "others": self.others(
            range(len(self.who)))}
        for per in PER:
            got = sorted(self.col[per])
            out[per] = {name: got[max(0, math.ceil(p * len(got)) - 1)]
                        if got else 0 for name, p in PERCENTS}
        return out


def table(base: str, t0: int, t1: int, whom: Whom | None = None,
          cancelled: Cancel = _never) -> Table:
    return table_of(days(base, t0, t1, whom, cancelled), t0, t1,
                    whom is not None, cancelled)


def table_of(read: Days, t0: int, t1: int, by_user: bool,
             cancelled: Cancel = _never) -> Table:
    out = Table(t0, t1, by_user)
    (n, failed, nx, minute, minute_at, hour_, hour_at, day_, day_at, today,
     so_far) = out.col.values()

    def add(r: int, day: int, at: int, q: int, bad: int, no: int, top: int,
            top_at: int) -> None:
        n[r] += q
        if bad:
            failed[r] += bad
        if no:
            nx[r] += no
        if q > hour_[r]:
            hour_[r], hour_at[r] = q, at
        if top > minute[r]:
            minute[r], minute_at[r] = top, at + top_at * 60
        if today[r] != day:
            today[r], so_far[r] = day, 0
        q += so_far[r]
        so_far[r] = q
        if q > day_[r]:
            day_[r], day_at[r] = q, day
    for day, hours in read:
        with contextlib.suppress(*store.ERRORS):    # damaged
            last = None
            for hour, h in hours:
                if cancelled():
                    return out
                if hour != last:
                    out.hours, last = out.hours + 1, hour
                begins, at = _day_of(hour), hour * HOUR
                whose, several = day.whose(hour, h)
                for k, *row in zip(whose, h.n, h.bad, h.nx, h.top, h.top_at,
                                   strict=True):
                    if k == UNSURE:
                        out.unsure += row[0]
                    elif k:
                        add(out.row(k), begins, at, *row)
                for k, p in several.items():
                    if k == UNSURE:
                        out.unsure += p.n
                    else:
                        add(out.row(k), begins, at, p.n, p.bad, p.nx, p.top,
                            p.top_at)
    return out


def what_if(base: str, per: str, limit: int, t0: int, t1: int,
            whom: Whom | None = None, cancelled: Cancel = _never) -> dict:
    """How it would have been with a limit of `limit` queries a minute, hour
    or day; over it is more than that. It counts, and limits nothing. Of a
    minute, `limit` is asked.BIG at least: fewer are not kept one by one."""
    return what_if_of(days(base, t0, t1, whom, cancelled), per, limit,
                      cancelled)


def what_if_of(read: Days, per: str, limit: int,
               cancelled: Cancel = _never) -> dict:
    if per not in PER or limit < (asked.BIG if per == "minute" else 1):
        raise ValueError(per)
    everybody: set[Who] = set()
    over: dict[Who, list[int]] = {}

    def note(k: Who, n: int, at: int) -> None:
        got = over.setdefault(k, [0, 0, 0, 0])
        got[0] += 1
        got[3] += n - limit
        if n > got[1]:
            got[1], got[2] = n, at
    today: dict[Who, int] = {}          # of the day that is being read
    begins = 0

    def day_is_over() -> None:
        for k, n in today.items():
            if n > limit:
                note(k, n, begins)
        today.clear()
    for day, hours in read:
        with contextlib.suppress(*store.ERRORS):    # damaged
            for hour, h in hours:
                if cancelled():
                    break
                whose, several = day.whose(hour, h)
                everybody.update(whose)
                everybody.update(several)
                at = hour * HOUR
                if per == "day" and _day_of(hour) != begins:
                    day_is_over()
                    begins = _day_of(hour)
                if per == "minute":
                    for i, top in enumerate(h.top):
                        if top > limit and (k := whose[i]) and k != UNSURE:
                            for j in range(h.start[i], h.start[i + 1]):
                                if h.big_n[j] > limit:
                                    note(k, h.big_n[j], at + h.big_at[j] * 60)
                else:
                    for i, n in enumerate(h.n):
                        if (per == "day" or n > limit) and (
                                k := whose[i]) and k != UNSURE:
                            if per == "hour":
                                note(k, n, at)
                            else:
                                today[k] = today.get(k, 0) + n
                for k, p in several.items():
                    if k == UNSURE:
                        continue
                    if per == "minute":
                        for m, n in p.bigs.items():
                            if n > limit:
                                note(k, n, at + m * 60)
                    elif per == "day":
                        today[k] = today.get(k, 0) + p.n
                    elif p.n > limit:
                        note(k, p.n, at)
    day_is_over()
    everybody -= {None, UNSURE}
    order = sorted(over.items(), key=lambda e: (-e[1][0], -e[1][1], e[0]))
    return {"per": per, "limit": limit, "of": len(everybody),
            "over": len(over), "times": sum(e[0] for e in over.values()),
            "queries": sum(e[3] for e in over.values()),
            "who": [{kind: value, "times": n, "most": most, "most_at": at,
                     "above": above}
                    for (kind, value), (n, most, at, above)
                    in order[:MOST_OVER]]}


def one(base: str, t0: int, t1: int, ips: set[str],
        mine: Callable[[str, int], bool] = lambda ip, hour: True,
        cancelled: Cancel = _never) -> dict:
    """The hours of one user, or address, beside the rest: `ips` are that
    one's, in those hours for which `mine(address, hour)` says so. Of the
    others in each hour, half asked no more than `median`, and all but one
    in twenty no more than `p95`."""
    return one_of(days(base, t0, t1, None, cancelled), t0, t1, ips, mine,
                  cancelled)


def one_of(read: Days, t0: int, t1: int, ips: set[str],
           mine: Callable[[str, int], bool], cancelled: Cancel = _never
           ) -> dict:
    out: dict[int, dict] = {}
    had: set[str] = set()
    total = dict.fromkeys(("n", "failed", "nx", "minute", "minute_at", "hour",
                           "hour_at"), 0)
    for day, hours in read:
        with contextlib.suppress(*store.ERRORS):    # damaged
            my, seen = set(), -1
            for hour, h in hours:
                if len(day.ips) != seen:
                    my = {i for i, ip in enumerate(day.ips) if ip in ips}
                    seen = len(day.ips)
                p, rest = Part(), list(h.n)
                for i in [i for i, ipid in enumerate(h.ips) if ipid in my
                          ] if my else ():
                    if mine(day.ips[h.ips[i]], hour):
                        p.add(h, i)
                        rest[i] = 0
                        had.add(day.ips[h.ips[i]])
                order = sorted(filter(None, day.each_once(h, rest)))
                at = hour * HOUR
                was = out.get(at)
                if was and was["of"] > len(order):  # what came late for it
                    was["n"] += p.n
                else:
                    out[at] = {
                        "at": at, "n": p.n + (was["n"] if was else 0),
                        "failed": p.bad, "nx": p.nx, "minute": p.top,
                        "of": len(order), **{name: order[max(0, math.ceil(
                            x * len(order)) - 1)] if order else 0
                            for name, x in PERCENTS[:2]}}
                total["n"] += p.n
                total["failed"] += p.bad
                total["nx"] += p.nx
                if out[at]["n"] > total["hour"]:
                    total["hour"], total["hour_at"] = out[at]["n"], at
                if p.top > total["minute"]:
                    total["minute"] = p.top
                    total["minute_at"] = at + p.top_at * 60
    return {"t0": t0, "t1": t1, "hours": [out[at] for at in sorted(out)],
            **total, "ips": len(had)}


def since(base: str) -> int | None:
    """From when on there are counts: the first hour of any fast day."""
    for day, how in sorted(store.days(base).items()):
        if how["kind"] != "hot":
            continue
        with contextlib.suppress(sqlite3.Error):
            db = store.open_day(store.hot_path(base, day), write=False)
            try:
                hour, = db.execute("SELECT min(hour) FROM asked").fetchone()
            finally:
                db.close()
            if hour is not None:
                return hour * HOUR
    return None
