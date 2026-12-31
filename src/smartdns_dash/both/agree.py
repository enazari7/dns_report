"""Where the two servers have different names for one address.

Each server names its traffic with its own copy of the names. Both copies are
fetched from the same system, so they are the same but for the last minute:
what one has not heard yet is no contradiction. Where they do contradict each
other, what the address did is said to be nobody's for certain, on both.

So before users are added up, the two compare what they know of the time in
question: a sum over each of 64 shares of the addresses, and the rows of the
shares in which it differs. Then each server gets the rows of the other for
the addresses in dispute, beside its own: with two users for one time, the
code that asks "whose was it" says "not certain" by itself (ipnames/table.py).
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import zlib
from collections.abc import Iterable

from ..ipnames import table
from ..ipnames.source import Names

SHARES = 64
MOST_ROWS = 20_000
Row = tuple[int, "int | None", str]
Rows = dict[str, list[Row]]


def _share(ip: str) -> int:
    return zlib.crc32(ip.encode()) % SHARES


def rows(names: Names, t0: int, t1: int, upto: int,
         only: Iterable[int] | None = None) -> Rows:
    """What is known here of the time, as it was at `upto`, up to when both
    have heard of every change."""
    wanted = None if only is None else set(only)
    out: Rows = {}
    for ip, times in names.table.between(t0, min(t1, upto)).items():
        if wanted is not None and _share(ip) not in wanted:
            continue
        got = [(a, None if b is None or b > upto else b, user)
               for a, b, user in times.rows if a <= upto]
        if got:
            out[ip] = got
    return out


def sums(of: Rows) -> list[str]:
    each: list[list[str]] = [[] for _ in range(SHARES)]
    for ip, its in of.items():
        each[_share(ip)].append(json.dumps([ip, sorted(
            its, key=lambda r: (r[0], r[1] or table.FOR_EVER, r[2]))]))
    return [hashlib.sha256("\n".join(sorted(e)).encode()).hexdigest()[:16]
            if e else "" for e in each]


def _apart(a: Row, b: Row) -> bool:
    """Two users in one time."""
    return a[2] != b[2] and max(a[0], b[0]) < min(
        table.FOR_EVER if r[1] is None else r[1] for r in (a, b))


def disputed(mine: Rows, theirs: Rows) -> tuple[Rows, Rows]:
    """Of the addresses with two users in one time: (what they say and we do
    not, what we say and they do not)."""
    add_here: Rows = {}
    add_there: Rows = {}
    for ip in mine.keys() & theirs.keys():
        a, b = mine[ip], theirs[ip]
        ours = [r for r in a if r not in b]
        others = [r for r in b if r not in a]
        if any(_apart(x, y) for x in ours for y in b) or any(
                _apart(x, y) for x in others for y in a):
            add_here[ip], add_there[ip] = others, ours
    return add_here, add_there


def read_rows(said: object) -> Rows:
    """What came over the line. ValueError or TypeError: not that."""
    out: Rows = {}
    if not isinstance(said, dict) or len(said) > MOST_ROWS:
        raise ValueError
    for ip, its in said.items():
        out[str(ipaddress.ip_address(ip))] = [
            (int(a), None if b is None else int(b), str(user)[:200])
            for a, b, user in its]
    return out


def mark(of: Rows) -> str:
    """Another one for other rows; "" for none."""
    return hashlib.sha256(json.dumps(sorted(of.items())).encode()
                          ).hexdigest()[:16] if of else ""


class _Table(table.Table):
    """A server's own table, and beside it what the other one says of a few
    addresses. For reading."""

    also: Rows = {}

    def _more(self, ip: str, t0: int, t1: int) -> list[Row]:
        return [r for r in self.also.get(ip, ())
                if r[0] <= t1 and (r[1] is None or r[1] >= t0)]

    def _known(self, db, ip, t0, t1):
        # A row's address may be written in more than one way.
        return [*super()._known(db, ip, t0, t1), *self._more(
            str(ipaddress.ip_address(ip)), t0, t1)]

    def between(self, t0, t1):
        got = super().between(t0, t1)
        for ip in self.also:
            if more := self._more(ip, t0, t1):
                got[ip] = self.times([*(got[ip].rows if ip in got else ()),
                                      *more])
        return got

    def now(self, since):
        owners, users, addresses = super().now(since)
        # In dispute: it is counted as an address.
        return {ip: u for ip, u in owners.items() if ip not in self.also
                }, users, addresses


def unseen(names: Names) -> Names:
    """For a role that sees no names on the page's server: none from here
    either, whatever that role may see here."""
    out = copy.copy(names)
    out.seen_by = lambda role: False        # type: ignore[method-assign]
    return out


def beside(names: Names, also: Rows) -> Names:
    """`names` as before, for reading, where the other server does not say
    something else."""
    if not also:
        return names
    out = copy.copy(names)
    out.table = _Table(names.table.path, names.table.infer)
    out.table.also = also
    return out
