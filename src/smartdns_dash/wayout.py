"""Is this server's way out (the tunnel) open?

Decided from what the dashboard measures already, at every look at the
status: the ping targets outside, and the connections of the last minutes. No
packet is sent for it. A target that is silent alone may itself be the one
that is gone, and connections that fail may do so for their own reasons; so
both are asked:

    down    every target outside that has ever answered is silent, and the
            connections do not say otherwise; or, without targets that could
            tell, nearly all connections of several clients to several names
            fail
    open    a target answers again, or most connections work again

Each needs two looks in a row. When it began and ended is taken from the
answers, not from the looks, and kept in the history: it is told afterwards,
perhaps by another run of the service.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterable, Iterator

from . import outbound, ping
from .alerts import Finding
from .i18n import M

KEY = "wayout"                  # in the history's meta table
SILENT_S, PROBES = 60, 6        # so long, and so many without an answer
LOOKS = 2
BACK_S = 180                    # connections count for so long
FEW = 10                        # fewer say nothing against the targets
ALONE = 5                       # so many must fail with a single target
MANY, CLIENTS, NAMES = 30, 3, 5     # without targets
NEARLY_ALL = 0.9
SAID_S = 1800                   # nothing to judge by for so long: no opinion


def conns_of(feed: Iterable[dict], now: float) -> dict:
    """`feed`: the last connections, the newest first."""
    n = bad = 0
    clients, names, first = set(), set(), None
    for r in feed:
        if r["ts"] < now - BACK_S:
            break
        if r["unused"]:
            continue
        n += 1
        if r["problem"]:
            bad += 1
            first = r["ts"]
            clients.add(r["client_ip"])
            names.add(r["sni"])
    return {"n": n, "bad": bad, "clients": len(clients), "names": len(names),
            "first": first}


class WayOut:
    def __init__(self, store, pinger: Callable[[], ping.Prober | None],
                 feed: Callable[[], Iterable[dict]]):
        self.store, self.pinger, self.feed = store, pinger, feed
        self._lock = threading.Lock()
        self._answered: dict[str, float] = {}   # target -> its last answer
        self._asked: set[str] = set()           # of the history, once each
        self._run = 0                           # looks that say otherwise
        self._known = time.time()               # when it could last be told
        self.down: float | None = None          # since then
        self.last: tuple[float, float] | None = None    # the one before
        self._loaded = False
        self.load()         # before anybody asks: a start is no end of it

    # -- what it knows ---------------------------------------------------
    def load(self) -> None:
        self._loaded = True
        try:
            got = json.loads(self.store.get_meta(KEY) or "{}")
            self.down = float(got["down"]) if got.get("down") else None
            self.last = tuple(map(float, got["last"])) if got.get(
                "last") else None
        except (ValueError, TypeError, AttributeError, KeyError):
            self.down = self.last = None

    def open(self) -> bool:
        """Is it known to be, by somebody out there that has just
        answered?"""
        now = time.time()
        return self.down is None and any(
            now - 180 < t <= now + 60 for t in list(self._answered.values()))

    def _keep(self) -> None:
        self.store.set_meta(KEY, json.dumps({"down": self.down,
                                             "last": self.last}))

    def _targets(self, now: float) -> list[tuple[float, int]]:
        """Of each target outside that has answered in the last day: when
        that was, and how many probes have got none since."""
        out, pinger = [], self.pinger()
        for t in pinger.targets if pinger else ():
            address = pinger.address.get(t.key) or t.host
            if outbound.private(address):
                continue                # inside: it says nothing about out
            if t.key not in self._asked:
                self._asked.add(t.key)
                for ts, rtts in self.store.ping_minutes(t.key, now - 86400):
                    if any(v != ping.LOST for v in memoryview(rtts).cast("H")):
                        self._answered[t.key] = max(
                            self._answered.get(t.key, 0), ts)
            lost = 0
            for at, ok in self._backwards(pinger, t.key):
                if ok:
                    self._answered[t.key] = max(
                        self._answered.get(t.key, 0), min(at, now))
                if ok or lost > 1000:
                    break
                lost += 1
            if when := self._answered.get(t.key):
                out.append((when, lost))
        return out

    # -- every look --------------------------------------------------------
    def look(self, now: float | None = None, reached: float = 0.0,
             silent: bool = False) -> None:
        """`reached`: when somebody far away last answered this server for
        another reason (Telegram). `silent`: that one does not answer now."""
        now = now or time.time()
        with self._lock:
            if not self._loaded:
                self.load()
            # The clock may have been set back.
            self.down = self.down and min(self.down, now)
            for k, at in self._answered.items():
                self._answered[k] = min(at, now)
            targets, c = self._targets(now), conns_of(self.feed(), now)
            is_down, begin = self._judge(targets, c, now, silent)
            if self.down is None:
                self._run = self._run + 1 if is_down else 0
                if self._run >= LOOKS:
                    self.down, self._run = min(begin, now), 0
                    self._known = now
                    self._keep()
                return
            back = self._back(self.down)
            works = c["n"] >= FEW and c["bad"] < 0.5 * c["n"] and not is_down
            is_open = back is not None or works or reached > max(
                self.down + SILENT_S, now - SILENT_S)
            if is_down or targets or c["n"] >= FEW:
                self._known = now
            self._run = self._run + 1 if is_open else 0
            if self._run >= LOOKS:
                self._ended(min(back or max(self.down, now - 15 * LOOKS),
                                now))
            elif now - self._known > SAID_S:
                self._ended(now)            # nobody knows any more

    def _ended(self, at: float) -> None:
        self.last, self.down, self._run = (self.down, at), None, 0
        self._keep()

    def _back(self, since: float) -> float | None:
        """From when on a target answers without a gap, after a time without
        any: one packet that came through makes no way out."""
        pinger, first = self.pinger(), None
        for t in pinger.targets if pinger else ():
            if outbound.private(pinger.address.get(t.key) or t.host):
                continue
            run = []
            for at, ok in self._backwards(pinger, t.key):
                if not ok or at <= since + 1:
                    break
                run.append(at)
            if len(run) >= 2:
                first = min(first or run[-1], run[-1])
        return first

    @staticmethod
    def _backwards(pinger: ping.Prober, key: str
                   ) -> Iterator[tuple[float, bool]]:
        """(when, was it answered) of every probe, the newest first. To
        about the second: a minute only keeps their order."""
        for m in reversed(pinger.minutes.get(key) or ()):
            for i in range(len(m.rtts) - 1, -1, -1):
                yield (m.ts + min(59, i * pinger.interval),
                       m.rtts[i] != ping.LOST)

    @staticmethod
    def _judge(targets: list[tuple[float, int]], c: dict, now: float,
               silent: bool) -> tuple[bool, float]:
        fails = c["bad"] / c["n"] if c["n"] else 0.0
        if targets:
            if not all(lost >= PROBES and now - at >= SILENT_S
                       for at, lost in targets):
                return False, now
            begin = max(at for at, _ in targets)
            if len(targets) == 1:
                # It may be that one which is gone.
                return (c["bad"] >= ALONE and fails >= 0.5
                        or silent and c["n"] < FEW), begin
            return c["n"] < FEW or fails >= 0.5, begin
        return (c["n"] >= MANY and fails >= NEARLY_ALL
                and c["clients"] >= CLIENTS and c["names"] >= NAMES
                ), c["first"] or now

    # -- asked by others -----------------------------------------------------
    def between(self, since: float, now: float
                ) -> tuple[float, float | None] | None:
        """The time without a tunnel that belongs to a time in which nothing
        could be sent: (from, to), `to` None while it goes on."""
        with self._lock:
            if self.down is not None:
                return self.down, None
            if self.last and self.last[1] >= since - 60:
                return self.last
            return None

    def over(self, now: float) -> float | None:
        """When the last one ended."""
        last = self.last
        return last[1] if last and last[1] <= now and not self.down else None

    def findings(self) -> list[Finding]:
        if self.down is None:
            return []
        return [Finding(
            fingerprint="net:tunnel", kind="network", severity="critical",
            subject="tunnel",
            detail=M("This server's way out is down: nothing outside "
                     "answers it, neither the ping targets nor the places "
                     "that the clients connect to.",
                     "راه خروج این سرور قطع است: هیچ چیزی در بیرون به آن جواب "
                     "نمی‌دهد، نه مقصدهای پینگ و نه جاهایی که کلاینت‌ها به آن‌ها "
                     "وصل می‌شوند."),
            short=M("down", "قطع است"), seen=f"{self.down:.0f}")]
