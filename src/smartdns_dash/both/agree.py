"""Where the two servers have different names for one address.

Each server names its traffic with its own copy of the names. Both copies are
fetched from the same system, so they are the same but for the last minute:
what one has not heard yet is no contradiction. Where they do contradict each
other, what the address did is said to be nobody's for certain, on both.

So before users are added up, the two compare what they know of the time in
question: a sum over each of 64 shares of the addresses, of the shares in
which it differs the sums of 64 smaller ones each, and then the rows of those
that differ. With one step, some sixty differences were all rows of all
addresses. Then each server gets the rows of the other for
the addresses in dispute, beside its own: with two users for one time, the
code that asks "whose was it" says "not certain" by itself (ipnames/table.py).
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import ipaddress
import json
import sqlite3
import zlib
from collections.abc import Iterable, Iterator

from ..ipnames import table
from ..ipnames.source import Names

SHARES = 64
FINE = SHARES * 64      # each of these lies within one of the 64
FEW = 8                 # shares whose rows are asked for at once
MOST_ROWS = 20_000
Row = tuple[int, "int | None", str]
Rows = dict[str, list[Row]]


class TooMany(ValueError):
    """More addresses than one answer may bring."""


def _share(ip: bytes, of: int = SHARES) -> int:
    return zlib.crc32(ip) % of


def _as_of(names: Names, t0: int, t1: int, upto: int
           ) -> Iterator[tuple[bytes, int, int | None, str]]:
    """What is known here of the time, as it was at `upto`, up to when both
    have heard of every change."""
    with contextlib.suppress(sqlite3.Error):
        for ip, a, b, user in names.table.each(t0, min(t1, upto)):
            if a <= upto:
                yield ip, a, None if b is None or b > upto else b, user


def rows(names: Names, t0: int, t1: int, upto: int,
         only: Iterable[int], of: int = SHARES) -> Rows:
    """The rows of these shares of the addresses, of so many."""
    wanted = set(only)
    out: dict[bytes, list[Row]] = {}
    for ip, a, b, user in _as_of(names, t0, t1, upto):
        if _share(ip, of) in wanted:
            out.setdefault(ip, []).append((a, b, user))
    return {str(ipaddress.ip_address(ip)): names.table.times(its).rows
            for ip, its in out.items()}


def sums(names: Names, t0: int, t1: int, upto: int) -> list[str]:
    """Of each share one number: the same rows come to the same, in whatever
    order. Nothing is kept: it is a look at every address."""
    each = [0] * SHARES
    for ip, *row in _as_of(names, t0, t1, upto):
        each[_share(ip)] += _number(ip, *row)
    return [f"{n % 2**64:x}" for n in each]


def fine(names: Names, t0: int, t1: int, upto: int, only: Iterable[int]
         ) -> dict[str, str]:
    """The same of the smaller shares within these, where there is any row."""
    wanted = set(only)
    each: dict[int, int] = {}
    for ip, *row in _as_of(names, t0, t1, upto):
        n = _share(ip, FINE)
        if n % SHARES in wanted:
            each[n] = each.get(n, 0) + _number(ip, *row)
    return {str(k): f"{n % 2**64:x}" for k, n in each.items()}


def apart(mine: dict[str, str], theirs: object) -> list[int]:
    """Which of them differ. ValueError: that is no answer of fine()."""
    if not isinstance(theirs, dict) or len(theirs) > FINE:
        raise ValueError
    return sorted(n for k in mine.keys() | theirs.keys()
                  if mine.get(k) != theirs.get(k)
                  and 0 <= (n := int(k)) < FINE)


def _number(ip: bytes, a: int, b: int | None, user: str) -> int:
    return int.from_bytes(hashlib.blake2b(
        b"%b %d %d %b" % (ip, a, -1 if b is None else b, user.encode()),
        digest_size=8).digest(), "big")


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


def within(of: Rows, t0: int, t1: int) -> Rows:
    """What of it is of that time."""
    out = {ip: [r for r in its if r[0] <= t1 and (r[1] is None or r[1] >= t0)]
           for ip, its in of.items()}
    return {ip: its for ip, its in out.items() if its}


def read_rows(said: object) -> Rows:
    """What came over the line. ValueError or TypeError: not that."""
    out: Rows = {}
    if not isinstance(said, dict):
        raise ValueError
    if len(said) > MOST_ROWS:
        raise TooMany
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

    def each(self, t0, t1, of=None):
        yield from super().each(t0, t1, of)
        for ip in self.also:
            as_bytes = table.packed(ip)
            if of is None or as_bytes in of:
                for row in self._more(ip, t0, t1):
                    yield as_bytes, *row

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
