"""What today's file of the log holds, added up once and kept: how many rows
each address and each name has, and whose the rows are of an address that
changed hands.

The page that the Logs place opens with asks for this again and again, and the
file grows all day. So each look reads only what the recorder has written since
the last one, and costs the same in the evening as in the morning. What keeps
that right:

  * A look is one read transaction: what it reads belongs together.
  * The file counts its rows itself, per half hour, in the same transaction as
    it gets them (store.add_counts). An hour whose count is as it was has
    nothing new. Of one that has, the parts after the last one read must bring
    exactly what it has more; else the hour was merged meanwhile (or rows were
    written for a time long ago), and it is read again as a whole. Nothing is
    guessed: if that does not add up either, all of it is counted anew.
  * Whose a row is can change while the row does not: the user's times are
    heard later than the connection. It is judged again when what is known of
    its address is not what it was.
"""

from __future__ import annotations

import sqlite3
import threading
import time
import zlib
from collections import Counter

from . import store, views
from .store import CONN_ROW, DNS_ROW, HOURS, KINDS, SLOT_S, SLOTS, HotDay

ROW = {"dns": DNS_ROW, "conn": CONN_ROW}
FOLLOWED = 2        # hours whose parts are followed: this one, the one before
BEFORE_S = 2 * 86400    # a connection of today began no longer ago than that
# Of so many addresses that changed hands, the busiest, the rows are told apart.
# They are read once, not at each look: more than views.SPLIT.
SPLIT = 500
KEPT_S = 900        # nobody asked for so long: it goes out of memory
Who = tuple[str, str]


class _Hour:
    """An hour that still gets rows: what has been read of it."""
    __slots__ = ("ips", "names", "part")

    def __init__(self) -> None:
        self.ips: Counter[int] = Counter()
        self.names: Counter[int] = Counter()
        self.part = dict.fromkeys(KINDS, -1)


class _Times:
    """When the rows of an address are that an hour of the file holds: of the
    answers the minute, of connections the second they began in."""
    __slots__ = ("conn", "dns", "sums")

    def __init__(self) -> None:
        self.dns: Counter[int] = Counter()
        self.conn: Counter[int] = Counter()
        # By whose they are; None: to be judged.
        self.sums: Counter[Who] | None = None


class _Open:
    """An address that is not one user's for the whole day."""
    __slots__ = ("counts", "hours", "known")

    def __init__(self) -> None:
        self.hours: dict[int, _Times] = {}
        self.counts: list | None = None     # of the file, when it was read
        self.known: object = None


class Today:
    """Of one day's file at a time. Blocking, and one look at a time."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._asked = 0.0
        self._timer: threading.Timer | None = None
        self._drop()

    def _drop(self) -> None:
        self._file: tuple | None = None
        self._counts: list[tuple[int, int]] | None = None
        self._ips: dict[int, int] = {}          # address -> its rows
        self._names: dict[int, int] = {}
        self._first: dict[int, int] = {}        # the hour its first began in
        self._hours: dict[int, _Hour] = {}
        self._open: dict[int, _Open] = {}
        self._of: dict[int, str] = {}           # the addresses, as text

    def _tick(self) -> None:
        with self._lock:
            self._timer = None
            left = self._asked + KEPT_S - time.monotonic()
            if left <= 0:
                self._drop()
            else:
                self._wake(left)

    def _wake(self, seconds: float) -> None:
        if self._timer is None:
            self._timer = threading.Timer(seconds + 1, self._tick)
            self._timer.daemon = True
            self._timer.start()

    # -- a look ----------------------------------------------------------
    def look(self, hd: HotDay, day: str, now: float, top: int | None,
             whom: views.Whom | None) -> dict:
        """`ips` and `names` as HotDay.busiest(), or with `top` None all of
        them, [it, how many]; `by`: with `whom`, a views.Shares."""
        with self._lock:
            self._asked = time.monotonic()
            self._wake(KEPT_S)
            hd.db.execute("BEGIN")
            try:
                self._count(hd)
                out = self._said(hd, top)
                if whom:
                    first = store._utc_midnight(day)
                    with whom(first - BEFORE_S, int(now)) as key:
                        out["by"] = self._shares(hd, key, int(now))
                return out
            except BaseException:
                self._drop()            # half read is not read
                raise
            finally:
                hd.db.execute("ROLLBACK")

    # -- how many ----------------------------------------------------------
    def _count(self, hd: HotDay) -> None:
        counts = _counted(hd.db)
        if hd.file != self._file:
            self._drop()
            self._file = hd.file
        was, self._counts = self._counts, counts
        if counts is None or was is None or not self._follow(hd, was, counts):
            self._anew(hd, counts)

    def _anew(self, hd: HotDay, counts: list[tuple[int, int]] | None) -> None:
        db = hd.db
        self._ips, self._first = {}, {}
        for i, n, h in db.execute(
                "SELECT ip, sum(n), min(nullif(hours & ?1 & -(hours & ?1), "
                "0)) FROM seen GROUP BY ip", (HOURS,)):
            self._ips[i] = n
            if h:
                self._first[i] = hd.base_hour + h.bit_length() - 1
        if hd.before:
            # Some of it began on a day before: from that one's beginning on.
            for i, back in db.execute(
                    "SELECT ip, max(back) FROM seen_before GROUP BY ip"):
                self._first[i] = hd.base_hour - 24 * back
        self._names = dict(db.execute(
            "SELECT name, sum(n) FROM seen GROUP BY name"))
        self._hours = {}
        last = [h for h, n in enumerate(counts or ()) if any(n)][-FOLLOWED:]
        for h in last:
            self._hours[h] = self._hour(hd, h, _Hour())[0]

    def _follow(self, hd: HotDay, was: list, counts: list) -> bool:
        """Takes in what is new; False: that did not add up."""
        new = [h for h in range(24) if counts[h] != was[h]]
        if len(new) > FOLLOWED:
            return False                # the file's own sums are quicker
        for h in new:
            have = self._hours.get(h)
            if have is None:
                if any(was[h]):
                    return False        # rows for an hour long over
                have = _Hour()
            more = tuple(b - a for a, b in zip(was[h], counts[h], strict=True))
            got, n = self._hour(hd, h, have, True)
            if n != more:               # merged since: as a whole, then
                self._add(got, -1)
                for o in self._open.values():
                    o.hours.pop(h, None)
                got, n = self._hour(hd, h, _Hour(), True)
                if n != counts[h]:
                    return False
            self._hours[h] = got
            for o in self._open.values():
                if o.counts is not None and o.counts[h] == was[h]:
                    o.counts[h] = counts[h]     # else it is read again
        for h in sorted(self._hours)[:-FOLLOWED]:
            del self._hours[h]
        return True

    def _add(self, hour: _Hour, sign: int) -> None:
        for to, of in ((self._ips, hour.ips), (self._names, hour.names)):
            for k, n in of.items():
                to[k] = to.get(k, 0) + sign * n

    def _hour(self, hd: HotDay, h: int, have: _Hour, add: bool = False
              ) -> tuple[_Hour, tuple[int, int]]:
        """Reads the parts of an hour after those that `have` has, into it;
        (it, how many answers and connections they are). `add`: into the sums
        and the open addresses, too."""
        hour = hd.base_hour + h
        number = [0, 0]
        fresh = _Hour()
        for k, kind in enumerate(KINDS):
            last = have.part[kind]
            for ipid, part, blob in hd.db.execute(
                    f"SELECT ip, part, rows FROM {kind} WHERE hour = ? AND "
                    "part > ?", (hour, last)):
                have.part[kind] = max(have.part[kind], part)
                o = self._open.get(ipid) if add else None
                times = o.hours.setdefault(h, _Times()) if o else None
                n, named, first = _read(
                    kind, blob, hour, fresh.names, times, hd.starts)
                number[k] += n
                if named:
                    fresh.ips[ipid] += named
                    if add and first < self._first.get(ipid, 1 << 60):
                        self._first[ipid] = first if first >= hd.base_hour \
                            else first - (first - hd.base_hour) % 24
        have.ips.update(fresh.ips)
        have.names.update(fresh.names)
        if add:
            self._add(fresh, 1)
        return have, (number[0], number[1])

    # -- what is said of it ----------------------------------------------------
    def _ip(self, hd: HotDay, i: int) -> str:
        ip = self._of.get(i)
        if ip is None:
            ip = self._of[i] = hd._ip(i)
        return ip

    def _said(self, hd: HotDay, top: int | None) -> dict:
        ips = [(i, n) for i, n in self._ips.items() if n > 0]
        names = [(i, n) for i, n in self._names.items() if n > 0]
        if top is None:
            of = dict(hd.db.execute("SELECT id, name FROM name"))
            return {"ips": [[self._ip(hd, i), n] for i, n in ips],
                    "names": [[of.get(i, "?"), n] for i, n in names]}
        ips.sort(key=lambda e: (-e[1], e[0]))
        names.sort(key=lambda e: (-e[1], e[0]))
        out = []
        for i, n in names[:top]:
            k, bad = hd.db.execute(
                "SELECT count(*), max(hours & ?) FROM seen WHERE name = ?",
                (store.SEEN_FAILED, i)).fetchone()
            out.append({"name": hd.name(i), "n": n, "ips": k,
                        "failed": bool(bad)})
        return {"ips": [{"ip": self._ip(hd, i), "n": n}
                        for i, n in ips[:top]], "names": out}

    # -- whose -----------------------------------------------------------------
    def _shares(self, hd: HotDay, key: views.Key, now: int) -> views.Shares:
        by, open_ = views.Shares("n"), []
        begin = hd.base_hour * 3600
        slots = dict(hd.db.execute("SELECT ip, slots FROM active"))
        for i, n in self._ips.items():
            if n <= 0:
                continue
            m = slots.get(i) or (1 << SLOTS) - 1
            a = min(begin + ((m & -m).bit_length() - 1) * SLOT_S,
                    self._first.get(i, 1 << 60) * 3600)
            who = key(self._ip(hd, i), a,
                      begin + m.bit_length() * SLOT_S - 1)
            if who == views.UNSURE:
                open_.append((n, i))
            else:
                by.add(who, self._ip(hd, i), n)
        open_.sort(key=lambda e: (-e[0], e[1]))
        split = {i for _, i in open_[:SPLIT]}
        if len(self._open) > 2 * SPLIT:
            self._open = {i: o for i, o in self._open.items() if i in split}
        for n, i in open_:
            ip = self._ip(hd, i)
            parts = self._whose(hd, i, ip, key, now) if i in split else {}
            if sum(parts.values()) != n:
                # Not what was counted: no part of it is taken.
                parts = {views.UNSURE: n}
            for who, m in parts.items():
                by.add(who, ip, m)
        return by

    def _whose(self, hd: HotDay, i: int, ip: str, key: views.Key, now: int
               ) -> Counter[Who]:
        o = self._open.get(i)
        if o is None:
            o = self._open[i] = _Open()
        self._rows_of(hd, i, o)
        # A caller that cannot say what it knows of an address is asked about
        # every row again.
        known = getattr(key, "known", lambda _ip: object())(ip)
        if known != o.known:
            for t in o.hours.values():
                t.sums = None
            o.known = known
        out: Counter[Who] = Counter()
        far = hd.base_hour * 3600 - BEFORE_S
        for h, t in o.hours.items():
            sums = t.sums
            if sums is None:
                sums = Counter()
                for a, n in t.dns.items():
                    sums[key(ip, a, a + 59)] += n
                for a, n in t.conn.items():
                    # Further back nobody was asked for.
                    sums[key(ip, a, a) if a >= far else views.UNSURE] += n
                # Of the minute that is not over yet, the end is not known.
                if now >= (hd.base_hour + h + 1) * 3600:
                    t.sums = sums
            out.update(sums)
        return out

    def _rows_of(self, hd: HotDay, i: int, o: _Open) -> None:
        """What is not in memory yet of an open address: all of it, or the
        hours that were not followed."""
        counts = self._counts
        if counts is not None and o.counts == counts:
            return
        hours = None if counts is None or o.counts is None else [
            h for h in range(24) if o.counts[h] != counts[h]]
        if hours is None:
            o.hours = {}
        else:
            for h in hours:
                o.hours.pop(h, None)
        where, args = ("", []) if hours is None else (
            f" AND hour IN {store._marks(len(hours))}",
            [hd.base_hour + h for h in hours])
        for kind in KINDS:
            for hour, blob in hd.db.execute(
                    f"SELECT hour, rows FROM {kind} WHERE ip = ?" + where,
                    (i, *args)):
                _read(kind, blob, hour, None, o.hours.setdefault(
                    hour - hd.base_hour, _Times()), hd.starts)
        o.counts = None if counts is None else list(counts)


def _counted(db: sqlite3.Connection) -> list[tuple[int, int]] | None:
    """How many answers and connections the file says that each of its hours
    has; None for one that does not count them."""
    got = store.slots_in(db)
    return got and [tuple(got[k][2 * h] + got[k][2 * h + 1]
                          for k in ("answers", "conns")) for h in range(24)]


def _read(kind: str, blob: bytes, hour: int, names: Counter[int] | None,
          times: _Times | None, starts: bool) -> tuple[int, int, int]:
    """One blob: (its rows, those with a name, the hour in which the first of
    these began). A row without a name is in no count of addresses."""
    n = named = 0
    first, base = hour, hour * 3600
    if kind == "dns":
        for nid, minute, _, _, count in DNS_ROW.iter_unpack(
                zlib.decompress(blob)):
            n += count
            if names is not None:
                names[nid] += count
            if times is not None:
                times.dns[base + minute * 60] += count
        named = n
    else:
        for sec, nid, _, _, dur, _ in CONN_ROW.iter_unpack(
                zlib.decompress(blob)):
            n += 1
            if not nid:
                continue
            named += 1
            if names is not None:
                names[nid] += 1
            t = base + sec if starts else ((base + sec) * 10 - dur) // 10
            if t < base and t // 3600 < first:
                first = t // 3600
            if times is not None:
                times.conn[t] += 1
    if times is not None:
        times.sums = None
    return n, named, first
