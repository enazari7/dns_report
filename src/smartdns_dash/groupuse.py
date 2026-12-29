"""What the network is used for: the groups of the domain list, by the data
that went through the proxy.

    table     each group's data, connections and share, and its data over time
    names_of  the biggest names of one group
    users     how many used each group
    biggest   who had the most data with one group

The first two come from the history (sni_traffic: data per name and step), the
others from the fast days of the activity log. Nothing is stored for any of
it, and nothing is worked out unless somebody opens the page: one at a time,
at the lowest priority (usage_api.Quiet).
"""

from __future__ import annotations

import sqlite3
import zlib
from collections.abc import Callable, Iterator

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
IN_CHART = 5                    # those with a colour; the others are one

Of = Callable[[str], str | None]        # name -> its group; "" none, or no list


def step_of(hours: int) -> int:
    return BUCKET_SECONDS if hours <= 6 else 1800


def table(rows: Iterator[tuple], hours: int, group_of: Of,
          cancelled: Cancel = _never) -> dict:
    """`rows`: (step, name, connections, failed, bytes down, bytes up)."""
    step, known = step_of(hours), {}
    of: dict[str, list[int]] = {}
    series: dict[str, dict[int, int]] = {}
    for i, (at, name, conns, failed, down, up) in enumerate(rows):
        if not i % 5000 and cancelled():
            break
        g = known.get(name)
        if g is None:
            g = known[name] = group_of(name) or ""
        t = of.setdefault(g, [0, 0, 0, 0])
        t[0] += conns
        t[1] += failed
        t[2] += down
        t[3] += up
        s = series.setdefault(g, {})
        at -= at % step
        s[at] = s.get(at, 0) + down + up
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
        "groups": [{"group": g, "conns": c, "problems": p, "from_origin": d,
                    "to_origin": u} for g, (c, p, d, u) in order],
        "series": {g: sorted(series[g].items()) for g in top},
        "rest": sorted(rest.items())}


def names_of(names: list[dict], group: str, group_of: Of) -> dict:
    """`names`: {sni, conns, problems, from_origin, to_origin} of the
    window."""
    rows = [r for r in names if (group_of(r["sni"]) or "") == group]
    rows.sort(key=lambda r: (-r["from_origin"] - r["to_origin"], r["sni"]))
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
            yield _Day(db, day, t0, t1, whom)
        except log.ERRORS:
            continue                # damaged: the head of the log says so
        finally:
            db.close()


def users(base: str, t0: int, t1: int, group_of: Of,
          whom: Whom | None = None, cancelled: Cancel = _never) -> dict:
    """{"groups": {group: how many users, or addresses}, "all": of any,
    "unsure": addresses in some hours of which nobody can say whose}. Of the
    whole hours that the window touches: the log keeps which hours an address
    used a name in."""
    at: dict[tuple[str, str], int] = {}
    marks: dict[str, bytearray] = {}
    unsure: set[str] = set()
    for d in _days(base, t0, t1, whom, cancelled):
        parts: dict[int, list[tuple[int, int]]] = {}
        for ip in d.ips:                # each once: a name has thousands
            parts[ip] = [(mask, -1 if who == UNSURE else at.setdefault(
                who, len(at))) for mask, who in d.parts(ip)]
            if not len(parts) % 1000 and cancelled():
                break
        for nid, group in d.names(group_of).items():
            if cancelled():
                break
            mine = marks.setdefault(group, bytearray())
            mine.extend(bytes(len(at) - len(mine)))
            for ip, hours in d.db.execute(
                    "SELECT ip, hours FROM seen WHERE name = ?", (nid,)):
                for mask, i in parts.get(ip, ()):
                    if hours & mask:
                        if i < 0:
                            unsure.add(d.ips[ip])
                        else:
                            mine[i] = 1
    anybody = 0                         # a bit pattern of all of them
    for m in marks.values():
        anybody |= int.from_bytes(m, "little")
    return {"groups": {g: m.count(1) for g, m in marks.items() if 1 in m},
            "all": anybody.bit_count(), "unsure": len(unsure)}


def biggest(base: str, t0: int, t1: int, group: str, group_of: Of,
            whom: Whom | None = None, cancelled: Cancel = _never) -> dict:
    """Who had the most data with the names of the group, of the connections
    that ended in the window."""
    of: dict[tuple[str, str], list[int]] = {}
    size, unpack = log.CONN_ROW.size, log.CONN_ROW.iter_unpack
    for d in _days(base, t0, t1, whom, cancelled):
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
    unsure = of.pop(UNSURE, None)
    order = sorted(of.items(), key=lambda e: (-e[1][1] - e[1][2], e[0]))

    def row(t: list[int]) -> dict:
        return dict(zip(("conns", "from_origin", "to_origin"), t,
                        strict=True))
    return {"users": [{"client_ip" if kind == "ip" else kind: value, **row(t)}
                      for (kind, value), t in order[:MOST_USERS]],
            "users_more": max(0, len(order) - MOST_USERS),
            "unsure": row(unsure) if unsure else None}
