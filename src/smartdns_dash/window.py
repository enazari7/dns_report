"""Who came for what in the last quarter of an hour, in memory.

The history keeps how much each address did and how much went to each name,
and never which address went to which name. What the first page asks for
besides is counted here, and forgotten after twenty minutes: how many clients
used the names of a group, how many a failing name hit, and who was here in
the last five minutes. Nothing of it is written anywhere.

A connection costs a few entries in a dict. For each step of five minutes:

    groups    client -> one bit for each group that it used
    failed    name -> client -> how many of its connections there failed

A client in it is an address: whose that is, is looked up when somebody asks.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Iterator

from .store import BUCKET_SECONDS

STEPS = 4                       # the last fifteen minutes are in so many
ACTIVE_S = 300
# (name, client) pairs of failures in one step. An outage of everything on a
# busy server has more; then it is known that they are many, not how many.
MOST_PAIRS = 20_000
NO_NAME = "(none)"


class _Step:
    __slots__ = ("groups", "failed", "pairs")

    def __init__(self) -> None:
        self.groups: dict[str, int] = {}
        self.failed: dict[str, dict[str, int]] = {}
        self.pairs = 0


class Window:
    def __init__(self, group_of: Callable[[str], str]):
        """`group_of(name)`: its group, or "" for none."""
        self.group_of = group_of
        self._lock = threading.Lock()
        self._steps: dict[int, _Step] = {}
        self._bits: dict[str, int] = {}         # group -> its bit
        self._last: dict[str, float] = {}       # client -> last connection
        self.since: float | None = None         # what is before is not here
        self.groups_since: float | None = None
        self._seeded: tuple[float, bool] | None = None

    def add(self, records: Iterable[dict], now: float | None = None) -> None:
        now = time.time() if now is None else now
        oldest = self._first(now)
        with self._lock:
            if self.since is None:
                self.since = self.groups_since = now
            for r in records:
                if r["unused"] or r["ts"] < oldest:
                    continue
                at, client = int(r["ts"] // BUCKET_SECONDS), r["client_ip"]
                step = self._steps.get(at)
                if step is None:
                    self._tidy(oldest)
                    step = self._steps[at] = _Step()
                last = self._last.get(client, 0)
                # Or that was in the future: the clock was set back since.
                if r["ts"] > last or last > now + 60:
                    self._last[client] = r["ts"]
                name = r["sni"]
                if name:
                    group = self.group_of(name)
                    bit = self._bits.get(group)
                    if bit is None:
                        bit = self._bits[group] = 1 << len(self._bits)
                    step.groups[client] = step.groups.get(client, 0) | bit
                if r["problem"]:
                    of = step.failed.setdefault(name or NO_NAME, {})
                    if client in of:
                        of[client] += 1
                    elif step.pairs < MOST_PAIRS:
                        step.pairs += 1
                        of[client] = 1

    def seed(self, records: Iterable[dict], now: float | None = None
             ) -> None:
        """At the start: what the end of one of the logs still tells. It
        counts from the first record on; of several logs, from the latest of
        those that are longer than what was read of them ("cut")."""
        now = time.time() if now is None else now
        first: list[dict] = []

        def seen() -> Iterator[dict]:
            for r in records:
                if not first:
                    first.append(r)
                yield r
        self.add(seen(), now)
        if not first:
            return
        at, cut = min(now, first[0]["ts"]), first[0].get("cut", False)
        if self._seeded is None or cut > self._seeded[1]:
            since = at
        elif cut == self._seeded[1]:
            since = (max if cut else min)(at, self._seeded[0])
        else:
            return
        self._seeded = (since, cut)
        with self._lock:
            self.since = self.groups_since = since

    @staticmethod
    def _first(now: float) -> float:
        return (now // BUCKET_SECONDS - (STEPS - 1)) * BUCKET_SECONDS

    def _tidy(self, oldest: float) -> None:
        for at in [k for k in self._steps if k * BUCKET_SECONDS < oldest]:
            del self._steps[at]
        ahead = oldest + (STEPS + 1) * BUCKET_SECONDS
        for c in [c for c, t in self._last.items()
                  if not oldest <= t <= ahead]:
            del self._last[c]

    def regrouped(self) -> None:
        """Names have moved to other groups: who used which is counted from
        now on."""
        with self._lock:
            for step in self._steps.values():
                step.groups = {}
            self._bits = {}
            self.groups_since = time.time()

    def _now(self, now: float | None) -> Iterator[_Step]:
        first = self._first(time.time() if now is None else now)
        return (s for at, s in list(self._steps.items())
                if at * BUCKET_SECONDS >= first)

    # -- asked -----------------------------------------------------------
    def covers(self, minutes: float, now: float | None = None) -> bool:
        """Was it counting all that time?"""
        since = self.since
        return since is not None and since <= (
            time.time() if now is None else now) - minutes * 60

    def active(self, now: float | None = None) -> set[str]:
        """The addresses with a connection in the last five minutes."""
        now = time.time() if now is None else now
        with self._lock:
            return {c for c, t in self._last.items()
                    if now - ACTIVE_S <= t <= now + 60}

    def used(self, now: float | None = None
             ) -> tuple[dict[str, int], dict[int, str]]:
        """({client: the bits of the groups it used}, {bit: group})."""
        masks: dict[str, int] = {}
        with self._lock:
            for step in self._now(now):
                for client, mask in step.groups.items():
                    masks[client] = masks.get(client, 0) | mask
            return masks, {bit: group for group, bit in self._bits.items()}

    def users(self, who: Callable[[str], str] = str,
              now: float | None = None) -> dict[str, int]:
        """{group: how many used it}. `who(address)`: counted as this one."""
        masks, names = self.used(now)
        if who is not str:
            by: dict[str, int] = {}
            for client, mask in masks.items():
                key = who(client)
                by[key] = by.get(key, 0) | mask
            masks = by
        # Clients that used the same groups are counted together.
        same: dict[int, int] = {}
        for mask in masks.values():
            same[mask] = same.get(mask, 0) + 1
        out: dict[str, int] = {}
        for mask, n in same.items():
            while mask:
                bit = mask & -mask
                out[names[bit]] = out.get(names[bit], 0) + n
                mask ^= bit
        return out

    def failed(self, now: float | None = None) -> dict[str, dict[str, int]]:
        """{name: {address: how many of its connections there failed}};
        without a name it is NO_NAME."""
        out: dict[str, dict[str, int]] = {}
        with self._lock:
            for step in self._now(now):
                for name, of in step.failed.items():
                    to = out.setdefault(name, {})
                    for client, n in of.items():
                        to[client] = to.get(client, 0) + n
        return out
