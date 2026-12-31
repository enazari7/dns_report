"""How much each address asks: counts per hour and per minute, no names.

The recorder counts them as it writes the answers of a minute (store.Writer),
into the table `asked` of the day's file, so they are kept for as long as the
day is one of the fast ones:

    asked (hour, part, data)    part 1, 2, ...: what one minute's writing
                                brought, per address and minute
                                part 0: the hour, once it is over

Of an hour that is over, each address has its queries, those that failed and
those for names that do not exist, its busiest minute, and every minute with
BIG queries or more. A quieter minute is only in the sum of its hour: those
are most of the minutes, and no limit is chosen among them.

What is counted are the answers that leave by UDP, those from dnsdist's cache
too (capture.py). A question that got none, one over TCP, and all of them
while nothing is recorded, are in no number here.
"""

from __future__ import annotations

import sqlite3
import struct
import zlib
from array import array
from collections import defaultdict
from collections.abc import Iterable, Iterator

BIG = 20
NXDOMAIN = 3
SCHEMA = """
CREATE TABLE IF NOT EXISTS asked (hour INTEGER NOT NULL,
    part INTEGER NOT NULL, data BLOB NOT NULL,
    PRIMARY KEY (hour, part)) WITHOUT ROWID;
"""
# (address, minute) -> [queries, failed, no such name]
Minutes = dict[tuple[int, int], list[int]]


# -- how it is stored --------------------------------------------------------

def _pack(columns: Iterable[Iterable[int]]) -> bytes:
    """Columns of numbers. The first bytes of all numbers, then the second
    ones, and so on: most are 0, and compress to nothing."""
    out = []
    for col in columns:
        a = array("I", col)
        raw = a.tobytes()
        out.append(struct.pack("<I", len(a)))
        out += [raw[i::4] for i in range(4)]
    return zlib.compress(b"".join(out), 6)


MOST_RAW = 64 * 1024 * 1024     # of an hour: a hundred times a busy one


def _unpack(data: bytes) -> list[array]:
    once = zlib.decompressobj()
    raw, at, out = once.decompress(data, MOST_RAW), 0, []
    if not once.eof:
        raise ValueError("more than an hour can have")
    while at < len(raw):
        n, = struct.unpack_from("<I", raw, at)
        at += 4
        b = bytearray(4 * n)
        for i in range(4):
            b[i::4] = raw[at + i * n:at + (i + 1) * n]
        at += 4 * n
        a = array("I")
        a.frombytes(bytes(b))
        out.append(a)
    return out


def pack_part(rows: Minutes) -> bytes:
    keys = sorted(rows)
    return _pack([[k[0] for k in keys], [k[1] for k in keys],
                  *([rows[k][i] for k in keys] for i in range(3))])


def _add_part(rows: Minutes, data: bytes) -> None:
    for ip, minute, n, bad, nx in zip(*_unpack(data), strict=True):
        got = rows.get((ip, minute))
        if got is None:
            rows[(ip, minute)] = [n, bad, nx]
        else:
            got[0] += n
            got[1] += bad
            got[2] += nx


class Hour:
    """An hour: for the i-th address `ips[i]`, `n[i]` queries, and so on;
    its big minutes are big_at[start[i]:start[i + 1]], in the order of
    time."""
    __slots__ = ("bad", "big_at", "big_n", "ips", "n", "nx", "start", "top",
                 "top_at")

    def __init__(self, ips, n, bad, nx, top_at, top, bigs, big_at, big_n):
        self.ips, self.n, self.bad, self.nx = ips, n, bad, nx
        self.top_at, self.top = top_at, top
        self.big_at, self.big_n = big_at, big_n
        self.start = array("I", [0])
        at = 0
        for k in bigs:
            at += k
            self.start.append(at)

    @classmethod
    def of(cls, rows: Minutes) -> Hour:
        cols: list[list[int]] = [[] for _ in range(9)]
        ips, n, bad, nx, top_at, top, bigs, big_at, big_n = cols
        last = -1
        for (ip, minute), (q, b, x) in sorted(rows.items()):
            if ip != last:
                last = ip
                for c, v in ((ips, ip), (n, 0), (bad, 0), (nx, 0),
                             (top_at, minute), (top, 0), (bigs, 0)):
                    c.append(v)
            n[-1] += q
            bad[-1] += b
            nx[-1] += x
            if q > top[-1]:
                top_at[-1], top[-1] = minute, q
            if q >= BIG:
                bigs[-1] += 1
                big_at.append(minute)
                big_n.append(q)
        return cls(*cols)

    def pack(self) -> bytes:
        ips = self.ips
        return _pack([
            [b - a for a, b in zip([0, *ips], ips, strict=False)], self.n,
            self.bad, self.nx, self.top_at, self.top,
            [b - a for a, b in zip(self.start, self.start[1:], strict=False)],
            self.big_at, self.big_n])

    @classmethod
    def unpack(cls, data: bytes) -> Hour:
        cols = _unpack(data)
        at = 0
        for i, d in enumerate(cols[0]):
            at += d
            cols[0][i] = at
        return cls(*cols)


def merge(db: sqlite3.Connection, hour: int) -> None:
    """The parts of an hour that is over into one, in the caller's
    transaction."""
    rows: Minutes = {}
    for data, in db.execute("SELECT data FROM asked WHERE hour = ? AND "
                            "part > 0", (hour,)):
        _add_part(rows, data)
    if rows:
        db.execute("DELETE FROM asked WHERE hour = ?", (hour,))
        db.execute("INSERT INTO asked VALUES (?, 0, ?)",
                   (hour, Hour.of(rows).pack()))


def hours_in(db: sqlite3.Connection, first: int, last: int
             ) -> Iterator[tuple[int, Hour]]:
    """The hours from `first` to `last`, both included. What came for an
    hour after it was merged (a clock set back) is another one of it."""
    try:
        have = db.execute("SELECT hour, part FROM asked WHERE hour BETWEEN ? "
                          "AND ? ORDER BY hour, part", (first, last)
                          ).fetchall()
    except sqlite3.OperationalError:        # a day of an older version
        return
    parts: dict[int, list[int]] = defaultdict(list)
    for hour, part in have:
        parts[hour].append(part)
    for hour, of in parts.items():
        rows: Minutes = {}
        for part in of:
            got = db.execute("SELECT data FROM asked WHERE hour = ? AND "
                             "part = ?", (hour, part)).fetchone()
            if got is None:                 # merged just now
                continue
            if part == 0:
                yield hour, Hour.unpack(got[0])
            else:
                _add_part(rows, got[0])
        if rows:
            yield hour, Hour.of(rows)
