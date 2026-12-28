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

from collections import Counter

from .table import FOR_EVER, Times

CARRY_S = 3600              # a connection of the user before may end so late
UNSURE, NOBODY = None, ""


def pieces(times: Times, since: int, now: int, step: int,
           known: int = FOR_EVER) -> list[tuple[int, int, str | None]]:
    """From `since`, the beginning of a step, on: (first step, one after the
    last, user | UNSURE | NOBODY), without a gap. `known`: up to when the
    other system was heard; nothing is certain after that."""
    # Where somebody's begins, and where the hour after it is over.
    turns: list[tuple[int, int, str]] = []
    # Of each user the steps that lie wholly in the own time.
    own: dict[str, list[tuple[int, int]]] = {}
    for i in times.within(since - CARRY_S, FOR_EVER):
        start, end, user = times.rows[i]
        turns.append((start // step * step, 1, user))
        turns.append((min(FOR_EVER, (times.last[i] + CARRY_S) // step * step
                          + step), -1, user))
        a = max(since, -(-start // step) * step)
        b = min(FOR_EVER if end is None or end >= now else
                (end + 1) // step * step,
                FOR_EVER if known == FOR_EVER else known // step * step)
        if a < b:
            own.setdefault(user, []).append((a, b))
    turns.sort()
    out: list[tuple[int, int, str | None]] = []

    def add(a: int, b: int, who: str | None) -> None:
        if a < b:
            out.append((a, b, who))
    here: Counter = Counter()       # whose rows may be in the step
    at = since
    for t, more, user in [*turns, (FOR_EVER, 0, "")]:
        if t > at:
            if not here:
                add(at, t, NOBODY)
            elif len(here) > 1:
                add(at, t, UNSURE)
            else:
                mine = own.get(next(iter(here)), [])
                while mine and mine[0][0] < t:
                    a, b = mine[0]
                    if b > at:
                        add(at, a, UNSURE)
                        at = max(at, a)
                        add(at, min(b, t), next(iter(here)))
                        at = min(b, t)
                    if b > t:
                        break
                    mine.pop(0)
                add(at, t, UNSURE)
            at = t
        if more:
            here[user] += more
            if not here[user]:
                del here[user]
    return out
