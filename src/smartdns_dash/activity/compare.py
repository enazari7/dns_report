"""Only this user, or everybody? The first question of every complaint.

This user's connections are counted from the activity log, as the page shows
them. Everybody else's come from the history (store.py), which has how many
connections each address had in each five minutes and how many of them failed:
all of them, less this user's own. Connections that were opened and never used
are in neither number. The proxy's five minutes are whole ones, so a little
more than the window is counted for the others.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable

from ..store import Store as History
from ..store import Unreadable

LEAST = 10              # connections, or nothing is said
LEAST_OTHERS = 20
FAILS = 0.10            # from this share on, and
FAILS_LEAST = 3         # so many of them, a user's connections "fail"
OTHERS_FAIL = 0.05      # the same for everybody else, of so many addresses
OTHERS_LEAST = 3

# (address, from, to): when it was this user's.
Part = tuple[str, int, int]
Others = Callable[[int, int, Iterable[Part]], "dict | None"]


def everybody_else(history: History, retention_days: int,
                   now: Callable[[], float],
                   clients: Callable[[set[str]], object] = len) -> Others:
    """`clients`: what is said of those that had a failure; how many they
    are."""
    def ask(t0: int, t1: int, mine: Iterable[Part]) -> dict | None:
        """None: the history does not go back so far, or there is none."""
        if t0 < now() - retention_days * 86400:
            return None
        try:
            with history.reading() as read:
                got = history.everybody(t0, t1, read)
                for ip, a, b in mine:
                    for r in history.traffic_between(a, b, ip, read):
                        got["conns"] -= r["conns"] or 0
                        got["failed"] -= r["problems"] or 0
                        if r["problems"]:
                            got["clients"].discard(ip)
        except Unreadable:
            return None
        return {"conns": max(0, got["conns"]), "failed": max(
            0, got["failed"]), "clients": clients(got["clients"])}
    return ask


def verdict(conns: int, failed: int, others: dict | None) -> str:
    """"only" this user, "all" of them, "none" (nothing much fails for this
    one), or "few": too few to say."""
    if others is None or conns < LEAST or others["conns"] < LEAST_OTHERS:
        return "few"
    mine, rest = failed / conns, others["failed"] / others["conns"]
    if failed < FAILS_LEAST or mine < FAILS:
        return "none"
    if rest >= max(OTHERS_FAIL, mine / 2) and others["clients"
                                                     ] >= OTHERS_LEAST:
        return "all"
    return "only"


def result(conns: int, failed: int, others: dict | None) -> dict:
    return {"mine": {"conns": conns, "failed": failed}, "others": others,
            "verdict": verdict(conns, failed, others)}
