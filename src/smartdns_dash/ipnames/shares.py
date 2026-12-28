"""Whose the traffic in the history is.

The history counts a connection in the five minutes in which it ended, by its
address, and does not know when it began. So a step is a user's only if that
one had the address for all of it and nobody else did in the hour before,
from which a connection may come. A step that is somebody's, but not of one
for certain, is nobody's in particular (UNSURE); one that nobody is known for
stays the address's (NOBODY). Each step is one of the three: what is added up
from them is what the history has, to the byte.
"""

from __future__ import annotations

from .table import FOR_EVER, Times

CARRY_S = 3600              # a connection of the user before may end so late
UNSURE, NOBODY = None, ""


def _own(times: Times, i: int, now: int, step: int) -> list[tuple[int, int]]:
    """The steps, as (first, one after the last), that are certainly those
    of row `i`."""
    start, end, user = times.rows[i]
    a = -(-start // step) * step
    b = FOR_EVER if end is None or end >= now else (end + 1) // step * step
    if a >= b:
        return []
    parts = [(a, b)]
    # All that is near enough to spoil a step of it.
    for j in times.within(a - CARRY_S, FOR_EVER if b == FOR_EVER else b - 1):
        if times.rows[j][2] == user:
            continue
        # From the step in which that one begins to an hour after its last
        # second.
        no = times.rows[j][0] // step * step
        yes = (times.last[j] + CARRY_S) // step * step + step
        parts = [p for x, y in parts for p in (
            (x, min(y, no)), (max(x, yes), y)) if p[0] < p[1]]
        if not parts:
            break
    return parts


def pieces(times: Times, since: int, now: int, step: int
           ) -> list[tuple[int, int, str | None]]:
    """From `since`, the beginning of a step, on: (first step, one after the
    last, user | UNSURE | NOBODY), without a gap."""
    near = times.within(since - CARRY_S, FOR_EVER)
    sure = sorted((max(a, since), b, times.rows[i][2]) for i in near
                  for a, b in _own(times, i, now, step) if b > since)
    # Somebody's: from the step in which one begins to an hour after the end.
    some: list[list[int]] = []
    for i in near:
        a = max(since, times.rows[i][0] // step * step)
        b = min(FOR_EVER, (times.last[i] + CARRY_S) // step * step + step)
        if some and a <= some[-1][1]:
            some[-1][1] = max(some[-1][1], b)
        elif b > a:
            some.append([a, b])
    out: list[tuple[int, int, str | None]] = []
    at, k = since, 0
    for a, b in some:
        if a > at:
            out.append((at, a, NOBODY))
        at = a
        while k < len(sure) and sure[k][0] < b:
            x, y, user = sure[k]
            if x > at:
                out.append((at, x, UNSURE))
            out.append((x, y, user))
            at, k = y, k + 1
        if b > at:
            out.append((at, b, UNSURE))
            at = b
    if at < FOR_EVER:
        out.append((at, FOR_EVER, NOBODY))
    return out
