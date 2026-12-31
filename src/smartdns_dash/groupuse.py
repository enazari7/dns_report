"""What the network is used for: the groups of the domain list, by the data
that went through the proxy.

    table     each group's data, connections and share, how much of it was
              downloads and how much play, and its data over time
    names_of  the biggest names of one group
    users     how many used each group, and each of the biggest downloads
    biggest   who had the most data with one group

The first two come from the history (sni_traffic: data per name and step), the
others from the fast days of the activity log. Nothing is stored for any of
it, and nothing is worked out unless somebody opens the page: one at a time,
at the lowest priority (usage_api.Quiet).
"""

from __future__ import annotations

import contextlib
import sqlite3
import zlib
from collections.abc import Callable, Iterable, Iterator

from . import parts
from .activity import store as log
from .activity.usage import DAY, HOUR
from .activity.views import UNSURE, Cancel, Key, Whom, _never
from .store import BUCKET_SECONDS

WINDOWS = (1, 6, 24, 168, 336)
# The connections themselves are read for this long at most: there are
# millions a day.
BIGGEST_HOURS = 24
# And how many used a group is counted over this long: with 10,000 users whose
# addresses change daily that takes ten seconds of a processor.
USERS_HOURS = 168
MOST_NAMES, MOST_USERS = 30, 15
MOST_DOWNLOADS = 15
IN_CHART = 5                    # those with a colour; the others are one

Of = Callable[[str], str | None]        # name -> its group; "" none, or no list
# (name, connections that worked, bytes down) -> (its part, the name decided)
Judge = Callable[[str, int, int], tuple[str, bool]]


def judge(download_mb: float, play_mb: float, said: dict[str, str]) -> Judge:
    """`said`: {name: part} of the admins, which goes first."""
    def of(name: str, worked: int, down: int) -> tuple[str, bool]:
        if name in said:
            return said[name], False
        return parts.part(name, worked, down, download_mb, play_mb)
    return of


def step_of(hours: int) -> int:
    return BUCKET_SECONDS if hours <= 6 else 1800


def table(rows: Iterator[tuple], hours: int, group_of: Of, part_of: Judge,
          cancelled: Cancel = _never) -> dict:
    """`rows`: (step, name, connections, failed, bytes down, bytes up)."""
    return table_of(*read_table(rows, hours, group_of, cancelled), hours,
                    part_of)


def read_table(rows: Iterator[tuple], hours: int, group_of: Of,
               cancelled: Cancel = _never
               ) -> tuple[dict[str, list], dict[str, dict[int, int]]]:
    """Of each name [connections, failed, down, up, its group, ...], and of
    each group its data in each step."""
    step = step_of(hours)
    # name -> [connections, failed, down, up, its group, the group's steps]
    known: dict[str, list] = {}
    series: dict[str, dict[int, int]] = {}
    for i, (at, name, conns, failed, down, up) in enumerate(rows):
        if not i % 5000 and cancelled():
            break
        t = known.get(name)
        if t is None:
            g = group_of(name) or ""
            t = known[name] = [0, 0, 0, 0, g, series.setdefault(g, {})]
        t[0] += conns
        t[1] += failed
        t[2] += down
        t[3] += up
        at -= at % step
        s = t[5]
        s[at] = s.get(at, 0) + down + up
    return known, series


def table_of(known: dict[str, list], series: dict[str, dict[int, int]],
             hours: int, part_of: Judge) -> dict:
    step = step_of(hours)
    # group -> [connections, failed, down, up, of it downloads, play]
    of: dict[str, list[int]] = {}
    loads: list[tuple[int, str, list]] = []
    for name, t in known.items():
        conns, failed, down, up, g = t[:5]
        sums = of.setdefault(g, [0] * 6)
        for i in range(4):
            sums[i] += t[i]
        what = part_of(name, conns - failed, down)[0]
        if what == parts.DOWNLOAD:
            sums[4] += down + up
            if down + up:
                loads.append((-down - up, name, t))
        elif what == parts.PLAY:
            sums[5] += down + up
    loads.sort(key=lambda e: e[:2])
    order = sorted(of.items(), key=lambda e: (-e[1][2] - e[1][3], e[0]))
    top, rest = [g for g, _ in order[:IN_CHART]], {}
    for g, s in series.items():
        if g not in top:
            for at, n in s.items():
                rest[at] = rest.get(at, 0) + n
    return {
        "hours": hours, "bucket_seconds": step,
        "total": {k: sum(t[i] for t in of.values()) for i, k in enumerate(
            ("conns", "problems", "from_origin", "to_origin"))},
        # What is in neither part is not clear.
        "groups": [{"group": g, "conns": c, "problems": p, "from_origin": d,
                    "to_origin": u, "download": load, "play": play}
                   for g, (c, p, d, u, load, play) in order],
        "downloads": [{"sni": name, "group": t[4], "conns": t[0],
                       "problems": t[1], "from_origin": t[2],
                       "to_origin": t[3]}
                      for _, name, t in loads[:MOST_DOWNLOADS]],
        "downloads_more": max(0, len(loads) - MOST_DOWNLOADS),
        "series": {g: sorted(series[g].items()) for g in top},
        "rest": sorted(rest.items())}


def downloads_of(names: Iterable[dict], part_of: Judge) -> list[str]:
    """The biggest downloads, as table() has them."""
    loads = [(-r["from_origin"] - r["to_origin"], r["sni"]) for r in names
             if part_of(r["sni"], r["conns"] - r["problems"],
                        r["from_origin"])[0] == parts.DOWNLOAD]
    return [name for size, name in sorted(loads)[:MOST_DOWNLOADS] if size]


def names_of(names: Iterable[dict], group: str, group_of: Of,
             part_of: Judge | None = None) -> dict:
    """`names`: {sni, conns, problems, from_origin, to_origin} of the
    window. With `part_of`, each with its part; by_name: what it is called
    decided."""
    rows = [r for r in names if (group_of(r["sni"]) or "") == group]
    rows.sort(key=lambda r: (-r["from_origin"] - r["to_origin"], r["sni"]))
    if part_of:
        rows[:MOST_NAMES] = [
            {**r, **dict(zip(("part", "by_name"), part_of(
                r["sni"], r["conns"] - r["problems"], r["from_origin"]),
                strict=True))} for r in rows[:MOST_NAMES]]
    return {"names": rows[:MOST_NAMES],
            "names_more": max(0, len(rows) - MOST_NAMES)}


class _Day:
    """A fast day of the log, and whose each address was in it."""

    def __init__(self, db: sqlite3.Connection, day: str, t0: int, t1: int,
                 whom: Whom | None):
        self.db = db
        start = log._utc_midnight(day)
        self.t0, self.t1 = max(t0, start), min(t1, start + DAY)
        self.start = start
        self.first = self.t0 // HOUR
        self.last = (self.t1 - 1) // HOUR
        self.ips = dict(db.execute("SELECT id, ip FROM ip"))
        self._key: Key | None = None
        self._all_day: dict[int, tuple[str, str]] = {}
        if whom is not None:
            with whom(self.t0, self.t1) as key:
                self._key = key         # what it knows is read in here
                self._all_day = {i: key(ip, self.t0, self.t1 - 1)
                                 for i, ip in self.ips.items()}

    def whose(self, ip: int, hour: int) -> tuple[str, str]:
        """Of the address (its number) in that hour."""
        if self._key is None:
            return "ip", self.ips[ip]
        got = self._all_day[ip]
        if got == UNSURE:               # not one user's all day long
            got = self._key(self.ips[ip], max(self.t0, hour * HOUR),
                            min(self.t1, (hour + 1) * HOUR) - 1)
        return got

    def parts(self, ip: int) -> list[tuple[int, tuple[str, str]]]:
        """Whose it was: (hours of the day as bits, who)."""
        first, key, text = self.start // HOUR, self._key, self.ips[ip]
        of: dict[tuple[str, str], int] = {}

        def split(a: int, b: int) -> None:
            """The hours from a to b, halved for as long as they are not
            one user's: an address changes hands about once a day."""
            who = ("ip", text) if key is None else key(
                text, max(self.t0, a * HOUR),
                min(self.t1, (b + 1) * HOUR) - 1)
            if who == UNSURE and a < b:
                split(a, (a + b) // 2)
                split((a + b) // 2 + 1, b)
            else:
                of[who] = of.get(who, 0) | (
                    (2 << b - a) - 1) << a - first
        split(self.first, self.last)
        return [(mask, who) for who, mask in of.items()]

    def names(self, group_of: Of) -> dict[int, str]:
        """{number: group} of the names on the list."""
        out = {}
        for i, name in self.db.execute("SELECT id, name FROM name"):
            g = group_of(name)
            if g is not None:
                out[i] = g
        return out


def _days(base: str, t0: int, t1: int, whom: Whom | None, cancelled: Cancel
          ) -> Iterator[_Day]:
    for day, how in sorted(log.days(base).items()):
        start = log._utc_midnight(day)
        if how["kind"] != "hot" or start >= t1 or start + DAY <= t0:
            continue
        if cancelled():
            return
        try:
            db = log.open_day(log.hot_path(base, day), write=False)
        except sqlite3.Error:
            continue
        try:
            db.execute("BEGIN")     # one state of it: as in activity/usage.py
            yield _Day(db, day, t0, t1, whom)
        except log.ERRORS:
            continue                # damaged: the head of the log says so
        finally:
            db.close()


def users(base: str, t0: int, t1: int, group_of: Of,
          whom: Whom | None = None, cancelled: Cancel = _never,
          also: Iterable[str] = ()) -> dict:
    """{"groups": {group: how many users, or addresses}, "all": of any,
    "names": the same of each of the names in `also`,
    "others": the same three of the addresses that nobody is known for,
    where users are counted: one user may have had many of them,
    "unsure": addresses in some hours of which nobody can say whose}. Of the
    whole hours that the window touches: the log keeps which hours an address
    used a name in."""
    return count_users(*read_users(base, t0, t1, group_of, whom, cancelled,
                                   also), whom is not None)


def read_users(base: str, t0: int, t1: int, group_of: Of, whom: Whom | None,
               cancelled: Cancel, also: Iterable[str]) -> tuple[
                   list[tuple[str, str]], dict[str, int], dict[str, int],
                   set[str]]:
    """(who came, who of them used each group as bits in this order, the same
    of the names, the addresses that are not certain)."""
    at: dict[tuple[str, str], int] = {}
    marks: dict[str, bytearray] = {}
    of_name: dict[str, bytearray] = {n: bytearray() for n in also}
    unsure: set[str] = set()
    for d in _days(base, t0, t1, whom, cancelled):
        with contextlib.suppress(*log.ERRORS):    # damaged
            whose: dict[int, list[tuple[int, int]]] = {}
            for ip in d.ips:                # each once: a name has thousands
                whose[ip] = [(mask, -1 if who == UNSURE else at.setdefault(
                    who, len(at))) for mask, who in d.parts(ip)]
                if not len(whose) % 1000 and cancelled():
                    break
            wanted = {i: of_name[n] for n in of_name for i, in d.db.execute(
                "SELECT id FROM name WHERE name = ?", (n,))}
            # A download may be on the list no more.
            for nid, group in {**dict.fromkeys(wanted), **d.names(group_of)
                               }.items():
                if cancelled():
                    break
                into = [marks.setdefault(group, bytearray())] \
                    if group is not None else []
                if nid in wanted:
                    into.append(wanted[nid])
                for m in into:
                    m.extend(bytes(len(at) - len(m)))
                for ip, hours in d.db.execute(
                        "SELECT ip, hours FROM seen WHERE name = ?", (nid,)):
                    for mask, i in whose.get(ip, ()):
                        if hours & mask:
                            if i < 0:
                                unsure.add(d.ips[ip])
                            else:
                                for m in into:
                                    m[i] = 1
    return (list(at), {g: bits(m) for g, m in marks.items()},
            {n: bits(m) for n, m in of_name.items()}, unsure)


def bits(marks: Iterable[int]) -> int:
    """Of a 0 or 1 for each: the first is the lowest bit."""
    return int(bytes(48 + m for m in marks)[::-1] or b"0", 2)


def count_users(who: list[tuple[str, str]], of_groups: dict[str, int],
                of_names: dict[str, int], unsure: set[str], by_user: bool
                ) -> dict:
    # Who is meant: the users, or while addresses are counted all of them.
    meant = {True: bits(not by_user or kind == "user" for kind, _ in who),
             False: bits(by_user and kind != "user" for kind, _ in who)}
    anybody = 0
    for used in of_groups.values():
        anybody |= used

    def count(them: int) -> dict:
        return {"groups": {g: n for g, used in of_groups.items()
                           if (n := (used & them).bit_count())},
                "names": {n: (used & them).bit_count()
                          for n, used in of_names.items()},
                "all": (anybody & them).bit_count()}
    return {**count(meant[True]), "others": count(meant[False]),
            "unsure": len(unsure)}


def biggest(base: str, t0: int, t1: int, group: str, group_of: Of,
            whom: Whom | None = None, cancelled: Cancel = _never) -> dict:
    """Who had the most data with the names of the group, of the connections
    that ended in the window."""
    return biggest_of(read_biggest(base, t0, t1, group, group_of, whom,
                                   cancelled))


def read_biggest(base: str, t0: int, t1: int, group: str, group_of: Of,
                 whom: Whom | None = None, cancelled: Cancel = _never
                 ) -> dict[tuple[str, str], list[int]]:
    """who -> [connections, down, up]."""
    of: dict[tuple[str, str], list[int]] = {}
    size, unpack = log.CONN_ROW.size, log.CONN_ROW.iter_unpack
    for d in _days(base, t0, t1, whom, cancelled):
        with contextlib.suppress(*log.ERRORS):    # damaged
            ids = {i for i, g in d.names(group_of).items() if g == group}
            ips = {ip for i in ids for ip, in d.db.execute(
                "SELECT ip FROM seen WHERE name = ?", (i,))}
            for ip, hour, blob in d.db.execute(
                    "SELECT ip, hour, rows FROM conn WHERE hour BETWEEN ? AND ?",
                    (d.first, d.last)):
                if ip not in ips:
                    continue
                if cancelled():
                    break
                raw = zlib.decompress(blob)
                conns = down = up = 0
                least = d.t0 - hour * HOUR
                for sec, sni, got, sent, _, _ in unpack(
                        raw[:len(raw) // size * size]):
                    if sni in ids and sec >= least:
                        conns += 1
                        down += got
                        up += sent
                if conns:
                    t = of.setdefault(d.whose(ip, hour), [0, 0, 0])
                    t[0] += conns
                    t[1] += down
                    t[2] += up
    return of


def biggest_of(of: dict[tuple[str, str], list[int]]) -> dict:
    unsure = of.get(UNSURE)
    order = sorted(((who, t) for who, t in of.items() if who != UNSURE),
                   key=lambda e: (-e[1][1] - e[1][2], e[0]))

    def row(t: list[int]) -> dict:
        return dict(zip(("conns", "from_origin", "to_origin"), t,
                        strict=True))
    return {"users": [{"client_ip" if kind == "ip" else kind: value, **row(t)}
                      for (kind, value), t in order[:MOST_USERS]],
            "users_more": max(0, len(order) - MOST_USERS),
            "unsure": row(unsure) if unsure else None}
