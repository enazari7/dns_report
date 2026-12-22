"""How well this server reaches up to three places that matter to it.

One small packet per target every few seconds, sent and received by the
dashboard itself: no process is started for it. The time of an answer is the
kernel's (SO_TIMESTAMPNS, TCP_INFO), not the moment Python got round to
reading it, so a busy or throttled dashboard does not look like a slow
network.

What is kept is one row per target and minute with every answer in it, two
bytes each. Average, percentiles, jitter and loss over any range are counted
from those, so they are exact and not averages of averages.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import os
import re
import socket
import struct
import time
from array import array
from collections import deque
from dataclasses import dataclass, field, replace

from .i18n import M, Msg

MAX_TARGETS = 3
INTERVAL_MIN, INTERVAL_MAX, INTERVAL = 5, 60, 10
TIMEOUT_S = 2.0
RESOLVE_S = 300
RESOLVE_RETRY_S = 60
KEEP_MINUTES = 120              # in memory
LASTS_MIN = 3                   # so long, before anybody is told
LOSS_MINUTES = 15               # loss is judged over the last so many minutes,
LOSS_SEEN = 10                  # once at least so many probes were sent in them,
LOSS_LEAST = 4                  # and is news only with at least so many lost,
                                # in LASTS_MIN different minutes or more
LOSS_ENDS = 0.5                 # a level of loss ends below this share of
LOSS_MEASURED = 10              # its limit, with so many minutes measured
DOWN_PROBES = 6                 # "no answer": all lost for LASTS_MIN minutes,
                                # and for at least so many probes
PAUSE_S = 120                   # between two minutes: more than one is missing
METHODS = ("icmp", "tcp")
STALE_S = 300                   # older than this says nothing about now
LIMIT_MS = 1900                 # below the timeout: later is lost anyway

UNIT = 10                       # a stored answer is in tenths of a ms
LOST = 0xFFFF
TOP = 0xFFFE

_SO_TIMESTAMPNS = 35
_ICMP_FILTER = 1
_MAGIC = b"sdnsping"


@dataclass(frozen=True)
class Target:
    slot: int
    host: str
    label: str = ""
    method: str = "icmp"
    port: int = 443
    source: str = ""            # empty: the kernel chooses
    enabled: bool = True
    ok_ms: float = 80
    warn_ms: float = 150
    loss_warn: float = 2
    loss_bad: float = 10

    @property
    def name(self) -> str:
        # Not its address: the read-only account sees names, not addresses.
        return self.label or f"Target {self.slot}"

    @property
    def key(self) -> str:
        """What the numbers belong to: the same on every server that probes
        the same place, but for the source after the @."""
        port = f":{self.port}" if self.method == "tcp" else ""
        return f"{self.method}:{self.host.lower()}{port}@{self.source}"


# In the order of the config file. The port has a name of its own there: the
# dashboard's is the only `port` of the file.
FIELDS = ("host", "label", "method", "port", "source", "enabled", "ok_ms",
          "warn_ms", "loss_warn", "loss_bad")
KEYS = tuple("tcp_port" if f == "port" else f for f in FIELDS)


def shown(t: Target | None, key: str) -> str:
    """A value the way the config file says it. No target: all empty."""
    if t is None:
        return ""
    v = getattr(t, "port" if key == "tcp_port" else key)
    if isinstance(v, bool):
        return "true" if v else "false"
    return f"{v:g}" if isinstance(v, float) else str(v)


_NAME = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")


def problem(t: Target) -> Msg | None:
    """What is wrong with it wherever it runs. What depends on this server
    is in pingset."""
    try:
        ip = ipaddress.ip_address(t.host)
    except ValueError:
        ip = None
    if ip is None:
        parts = t.host.split(".")
        if (len(t.host) > 253 or not all(map(_NAME.fullmatch, parts))
                or parts[-1].isdigit()):
            return M(f"{t.host[:80]!r} is not an IPv4 address or a hostname.",
                     f"{t.host[:80]!r} آدرس IPv4 یا نام دامنه نیست.")
        if t.host == "localhost":
            return M("localhost is this server itself.",
                     "localhost خود همین سرور است.")
    elif ip.version != 4:
        return M("Only IPv4 can be pinged for now.",
                 "فعلاً فقط IPv4 را می‌شود پینگ کرد.")
    elif (ip.is_loopback or ip.is_multicast or ip.is_unspecified
          or ip == ipaddress.IPv4Address("255.255.255.255")
          or t.host.startswith("0.")):
        return M(f"{t.host} is not another machine.",
                 f"{t.host} یک ماشین دیگر نیست.")
    if len(t.label) > 40 or not t.label.isprintable():
        return M("The label can have up to 40 letters.",
                 "نام می‌تواند تا ۴۰ حرف باشد.")
    if t.method not in METHODS:
        return M("The method is icmp or tcp.", "روش یا icmp است یا tcp.")
    if not 1 <= t.port <= 65535:
        return M("The port must be 1 to 65535.",
                 "پورت باید از ۱ تا ۶۵۵۳۵ باشد.")
    if t.source:
        try:
            ipaddress.IPv4Address(t.source)
        except ValueError:
            return M(f"{t.source[:40]!r} is not an IPv4 address.",
                     f"{t.source[:40]!r} آدرس IPv4 نیست.")
    if not 1 <= t.ok_ms < t.warn_ms <= LIMIT_MS:
        return M("The limits must be 1 <= normal < warning <= "
                 f"{LIMIT_MS} ms.",
                 f"حدها باید این‌طور باشند: ۱ ≤ عادی < هشدار ≤ {LIMIT_MS} "
                 "میلی‌ثانیه.")
    if not 0.1 <= t.loss_warn <= t.loss_bad <= 100:
        return M("Loss must be 0.1 <= warning <= critical <= 100%.",
                 "گم‌شدن باید این‌طور باشد: ۰٫۱ ≤ هشدار ≤ بحرانی ≤ ۱۰۰٪.")
    return None


@dataclass
class Minute:
    ts: int
    rtts: array = field(default_factory=lambda: array("H"))


# ----------------------------------------------------------------------
# packets
# ----------------------------------------------------------------------

def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def echo_request(ident: int, seq: int, token: bytes) -> bytes:
    head = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    return struct.pack("!BBHHH", 8, 0, checksum(head + token), ident,
                       seq) + token


def icmp_socket(source: str = "") -> tuple[socket.socket, bool]:
    """(socket, raw). The kernel's ping socket if it lets us, else a raw one
    that is given nothing but echo replies."""
    raw = False
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                          socket.IPPROTO_ICMP)
    except PermissionError:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                          socket.IPPROTO_ICMP)
        s.setsockopt(socket.SOL_RAW if hasattr(socket, "SOL_RAW") else 255,
                     _ICMP_FILTER, struct.pack("I", ~(1 << 0) & 0xFFFFFFFF))
        raw = True
    s.setblocking(False)
    s.setsockopt(socket.SOL_SOCKET, _SO_TIMESTAMPNS, 1)
    if source:
        try:
            s.bind((source, 0))
        except OSError:
            s.close()
            raise
    return s, raw


def kernel_time(ancdata: list) -> float | None:
    for level, kind, data in ancdata:
        if (level == socket.SOL_SOCKET and kind == _SO_TIMESTAMPNS
                and len(data) >= 16):
            sec, nsec = struct.unpack("qq", data[:16])
            return sec + nsec / 1e9
    return None


def tcp_info(s: socket.socket) -> tuple[int, int]:
    """(rtt in microseconds, packets sent again) of a new connection."""
    data = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
    if len(data) < 104:
        return 0, 0
    return (struct.unpack_from("I", data, 68)[0],
            struct.unpack_from("I", data, 100)[0])


# ----------------------------------------------------------------------
# the prober
# ----------------------------------------------------------------------

class Prober:
    """Runs in the dashboard's own event loop. `on_minute(minute, rows)` gets
    [(target, Minute)] once a minute is over."""

    def __init__(self, targets: list[Target], interval: float = INTERVAL,
                 on_minute=None, mine: set[str] = frozenset(),
                 resolver: str = ""):
        """`mine`: this server's own addresses, which a name must not lead
        to. `resolver`: asked instead when one does, because this server's
        own DNS gives its own address for every name it proxies."""
        self.interval, self.mine, self.resolver = interval, mine, resolver
        self.targets = [t for t in targets if t.enabled]
        self.on_minute = on_minute
        self.minutes: dict[str, deque[Minute]] = {
            t.key: deque(maxlen=KEEP_MINUTES) for t in self.targets}
        self.address: dict[str, str | None] = {}
        self.error: dict[str, str] = {}
        # the newest answer of each: (when, seconds or None if lost)
        self.latest: dict[str, tuple[float, float | None]] = {}
        self.sent = 0
        self._resolved: dict[str, float] = {}
        self._socks: dict[str, tuple[socket.socket, bool]] = {}
        self._waiting: dict[int, tuple[Target, float, asyncio.TimerHandle,
                                       int]] = {}
        self._seq = int.from_bytes(os.urandom(2), "big")
        self._run = os.urandom(8)
        self._tasks: list[asyncio.Task] = []
        self._kept = int(time.time() // 60 * 60) - 60

    def carry_on(self, old: Prober) -> None:
        """Take over what another one has measured of the same targets."""
        for key in self.minutes.keys() & old.minutes.keys():
            self.minutes[key] = old.minutes[key]
            if key in old.latest:
                self.latest[key] = old.latest[key]
        self._kept = old._kept

    async def start(self) -> None:
        n = max(1, len(self.targets))
        self._tasks = [asyncio.create_task(self._loop(t, i / n))
                       for i, t in enumerate(self.targets)]
        self._tasks.append(asyncio.create_task(self._flusher()))

    async def stop(self) -> None:
        """Also hands over the minutes that are over and were not yet: the
        next prober, or the next start, begins after them."""
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        loop = asyncio.get_running_loop()
        for _, _, handle, _ in self._waiting.values():
            handle.cancel()
        for s, _ in self._socks.values():
            loop.remove_reader(s.fileno())
            s.close()
        self._socks.clear()
        await self.keep()

    async def _loop(self, t: Target, phase: float) -> None:
        """At fixed times and not `interval` after the last one, each target
        in its own part of the interval."""
        await asyncio.sleep(self.interval * phase + 0.1)
        nxt = time.monotonic()
        while True:
            await self._resolve(t)
            if self.address.get(t.key):
                await self.probe(t)
            nxt += self.interval
            now = time.monotonic()
            if nxt < now:               # suspended, or the clock of a VM
                nxt = now + self.interval
            await asyncio.sleep(nxt - now)

    async def _resolve(self, t: Target) -> None:
        now = time.monotonic()
        if t.key in self._resolved and now < self._resolved[t.key]:
            return
        try:
            ipaddress.IPv4Address(t.host)
            self.address[t.key] = t.host
            self._resolved[t.key] = float("inf")
            return
        except ValueError:
            pass
        try:
            found = await self._ask(t.host)
            if not found:
                self.address[t.key] = None
                self.error[t.key] = "the name leads to this server itself"
                self._resolved[t.key] = now + RESOLVE_S
                return
            # The one in use stays while the name still has it: another
            # address may be another machine, with another distance.
            if self.address.get(t.key) not in found:
                self.address[t.key] = found[0]
            self.error.pop(t.key, None)
            self._resolved[t.key] = now + RESOLVE_S
        except OSError as exc:
            self.error[t.key] = f"cannot resolve: {exc.strerror or exc}"
            self._resolved[t.key] = now + RESOLVE_RETRY_S

    async def _ask(self, name: str) -> list[str]:
        """The addresses of a name that are not this server's own."""
        got = await asyncio.get_running_loop().getaddrinfo(
            name, None, family=socket.AF_INET, type=socket.SOCK_DGRAM)
        found = [a[4][0] for a in got]
        if self.resolver and not set(found) - set(self.mine):
            from .probe import resolve_via
            got = await asyncio.to_thread(resolve_via, name, self.resolver)
            if got.get("error") and not got["addresses"]:
                # Not an answer, so nothing is known about where it leads.
                raise OSError(f"the resolver asked instead did not answer "
                              f"({got['error']})")
            found = got["addresses"]
        return [a for a in dict.fromkeys(found) if a not in self.mine
                and not ipaddress.IPv4Address(a).is_loopback]

    async def probe(self, t: Target) -> None:
        self.sent += 1
        if t.method == "tcp":
            await self._tcp(t)
        else:
            self._icmp(t)

    # -- ICMP ----------------------------------------------------------
    def _icmp(self, t: Target) -> None:
        addr = self.address[t.key]
        seq = self._seq = (self._seq + 1) & 0xFFFF
        loop = asyncio.get_running_loop()
        try:
            if t.source not in self._socks:
                s, raw = icmp_socket(t.source)
                self._socks[t.source] = (s, raw)
                loop.add_reader(s.fileno(), self._readable, s, raw)
            s, _ = self._socks[t.source]
            data = echo_request(os.getpid() & 0xFFFF, seq, _MAGIC + self._run)
            at = time.time()
            s.sendto(data, (addr, 0))
        except OSError as exc:
            self.error[t.key] = exc.strerror or str(exc)
            self._note(t, None)
            return
        self._waiting[seq] = (t, at, loop.call_later(
            TIMEOUT_S, self._late, seq), int(at // 60 * 60))

    def _readable(self, s: socket.socket, raw: bool) -> None:
        for _ in range(8):
            try:
                data, anc, _, src = s.recvmsg(256, 64)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as exc:          # an ICMP error for a probe
                if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH,
                                 errno.ECONNREFUSED):
                    continue
                return
            if raw:
                data = data[(data[0] & 15) * 4:]
            if len(data) < 24 or data[0] != 0 or data[8:24] != (
                    _MAGIC + self._run):
                continue
            seq = int.from_bytes(data[6:8], "big")
            w = self._waiting.get(seq)
            if w is None or self.address.get(w[0].key) != src[0]:
                continue
            del self._waiting[seq]
            w[2].cancel()
            self.error.pop(w[0].key, None)
            took = (kernel_time(anc) or time.time()) - w[1]
            # Else the clock was set in between, and this is not known.
            if 0 <= took <= TIMEOUT_S * 1.5:
                self._note(w[0], took, w[3])

    def _late(self, seq: int) -> None:
        w = self._waiting.pop(seq, None)
        if w:
            self._note(w[0], None, w[3])

    # -- TCP -----------------------------------------------------------
    async def _tcp(self, t: Target) -> None:
        loop = asyncio.get_running_loop()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        minute = int(time.time() // 60 * 60)
        try:
            s.setblocking(False)
            # Closed with a reset: nothing is left waiting on either side.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                         struct.pack("ii", 1, 0))
            if t.source:
                s.bind((t.source, 0))
            t0 = time.perf_counter()
            try:
                await asyncio.wait_for(
                    loop.sock_connect(s, (self.address[t.key], t.port)),
                    TIMEOUT_S)
                rtt, again = tcp_info(s)
                # The first packet was lost, and the second one answered.
                self._note(t, None if again else
                           rtt / 1e6 or time.perf_counter() - t0, minute)
                self.error.pop(t.key, None)
            except ConnectionRefusedError:
                # It answered, if only to say no.
                self._note(t, time.perf_counter() - t0, minute)
                self.error[t.key] = f"port {t.port} is closed there"
        except (OSError, asyncio.TimeoutError) as exc:
            if isinstance(exc, OSError) and exc.strerror:
                self.error[t.key] = exc.strerror
            self._note(t, None, minute)
        finally:
            s.close()

    # -- results -------------------------------------------------------
    def _note(self, t: Target, took: float | None,
              minute: int | None = None) -> None:
        now = time.time()
        ts = minute or int(now // 60 * 60)
        rows = self.minutes[t.key]
        row = next((m for m in reversed(rows) if m.ts == ts), None)
        if row is None:
            # The clock was set back: the minutes after it are in the future
            # now. They would take every answer until it gets there again.
            while rows and rows[-1].ts > ts:
                rows.pop()
            self._kept = min(self._kept, ts - 60)
            row = Minute(ts)
            rows.append(row)
        row.rtts.append(LOST if took is None
                        else min(TOP, round(took * 1000 * UNIT)))
        self.latest[t.key] = (now, took)

    async def _flusher(self) -> None:
        while True:
            now = time.time()
            # After the last answer of that minute can have come.
            await asyncio.sleep(60 - now % 60 + TIMEOUT_S + 0.5)
            await self.keep()

    async def keep(self) -> None:
        """Hand over every minute that is over, also after a pause. Counted
        as handed over once on_minute is done with them: if it is cancelled
        on the way, they go with the next call, or with stop()."""
        over, kept = int(time.time() // 60 * 60), self._kept
        rows = [(t, m) for t in self.targets for m in self.minutes[t.key]
                if kept < m.ts < over]
        if rows and self.on_minute:
            await self.on_minute(rows)
        if self._kept == kept:          # else _note() found it must go back
            self._kept = over - 60


# ----------------------------------------------------------------------
# numbers
# ----------------------------------------------------------------------

def numbers(rtts: array | list) -> dict:
    """Of these answers, in the order they were asked for."""
    got = [r for r in rtts if r != LOST]
    out = {"sent": len(rtts), "lost": len(rtts) - len(got),
           "loss": round(100 * (len(rtts) - len(got)) / len(rtts), 2)
           if len(rtts) else None,
           "min": None, "avg": None, "med": None, "max": None, "p95": None,
           "jitter": None}
    if got:
        s = sorted(got)
        out.update(min=s[0] / UNIT, max=s[-1] / UNIT,
                   avg=round(sum(s) / len(s) / UNIT, 1),
                   med=s[len(s) // 2] / UNIT,
                   p95=s[min(len(s) - 1, -(-len(s) * 95 // 100) - 1)] / UNIT)
        if len(got) > 1:
            out["jitter"] = round(sum(
                abs(a - b) for a, b in zip(got, got[1:], strict=False))
                / (len(got) - 1) / UNIT, 1)
    return out


def _median(rtts: array) -> float | None:
    got = sorted(r for r in rtts if r != LOST)
    return got[len(got) // 2] / UNIT if got else None


RANK = {"ok": 0, "warn": 1, "bad": 2}
# Of two problems of one level, the worse one. Going up is told again.
GRADE = {"": 0, "slow": 1, "silent": 1, "loss": 2, "down": 3, "unreachable": 3}


def _news(lost: int, seen: int, warn: float) -> bool:
    """More lost than chance would lose at half the warning share: three
    standard deviations above it, and at least LOSS_LEAST. A steady random
    loss of half the warning share still crosses it in about one window of
    a hundred at 5 or 10 s (a few alerts a day). With few probes, at 30 s
    and 60 s, LOSS_LEAST is more than the warning share of the window, so a
    loss is first seen as critical (4 of 30 is 13%, 4 of 15 is 27%)."""
    m = seen * warn / 200
    return lost >= max(LOSS_LEAST, m + 3 * m ** 0.5)


class _Loss:
    """The level of the loss, minute after minute. It comes as soon as the
    last LOSS_MINUTES are news and over a limit. It goes, or steps down, once
    less than half of its own limit was lost in them: at a steady loss near
    a limit the share is on both sides of it all day, and each crossing
    would be a message. That takes LOSS_MEASURED minutes: with fewer, after a
    pause, the level stands, and `next` is what it would be by now."""

    def __init__(self, t: Target):
        self.t, self.level, self.share = t, "ok", None
        self.next: str | None = None
        self._window: deque[tuple[int, int, int]] = deque()

    def add(self, m: Minute) -> None:
        self._window.append((m.ts, len(m.rtts), m.rtts.count(LOST)))

    def judge(self, end: int) -> None:
        """Over the minutes from `end` - LOSS_MINUTES on."""
        t, rows = self.t, self._window
        while rows and rows[0][0] < end - LOSS_MINUTES * 60:
            rows.popleft()
        seen, lost = sum(r[1] for r in rows), sum(r[2] for r in rows)
        share = 100 * lost / seen if seen else 0.0
        self.share = round(share, 1) if seen else None
        self.next = None
        if (seen >= LOSS_SEEN and _news(lost, seen, t.loss_warn)
                and sum(r[2] > 0 for r in rows) >= LASTS_MIN
                and share >= t.loss_warn):
            now = "warn" if share < t.loss_bad else "bad"
            if RANK[now] >= RANK[self.level]:
                self.level = now
                return
        lower = self.level
        if lower == "bad" and share < t.loss_bad * LOSS_ENDS:
            lower = "warn"
        if lower == "warn" and share < t.loss_warn * LOSS_ENDS:
            lower = "ok"
        if len(rows) >= LOSS_MEASURED:
            self.level = lower
        elif lower != self.level:
            self.next = lower


def judge(minutes: list[Minute], t: Target, interval: float,
          now: float) -> dict:
    """{level, why, value, loss, loss_level, loss_next, grade, few}: the one
    verdict that the Overview, Health and the events all show.

    It goes through the minutes kept (KEEP_MINUTES), oldest first, and so
    knows from them alone what was a problem before: the same after a
    restart as without one.

    Latency: a level comes and goes with LASTS_MIN answered minutes in a row,
    so one slow answer is no news; `value` is the median of the last
    LASTS_MIN minutes. A minute without an answer says nothing about it: it
    neither counts nor interrupts, so slow, silent and slow again is one
    problem.
    Loss: over the last LOSS_MINUTES, whatever the interval (one lost packet
    of a minute of six is 17%), and only once LOSS_SEEN probes were sent in
    them: `loss` is its share there, `loss_level` its verdict. How it ends:
    see _Loss; `loss_next` is its `next`, None but for the first minutes
    after a pause.
    "No answer" needs LASTS_MIN minutes and DOWN_PROBES probes, all lost: at
    a long interval three minutes are only three packets. It ends with the
    first answer. `minutes` then says for how many of the minutes kept
    nothing has answered. Until there are so many, a target whose last
    LASTS_MIN minutes have no answer is "silent": not normal, and not a
    problem yet.

    The minutes on both sides of a pause (PAUSE_S: the dashboard or the
    target was off) are not in a row. What was a problem before it still is,
    until as many minutes as after any other time say otherwise.

    `grade`: the worst reason (GRADE) of the last LOSS_MINUTES, for a problem
    that goes to and fro between two reasons. `few`: fewer than LASTS_MIN
    minutes since the beginning or the last pause: too few to say that
    something is over."""
    here = int(now) // 60 * 60
    rows = [m for m in minutes
            if here - KEEP_MINUTES * 60 < m.ts <= now and m.rtts]
    if not rows or rows[-1].ts < now - STALE_S:
        return {"level": "unknown", "why": "waiting", "value": None,
                "loss": None, "loss_level": "ok", "loss_next": None,
                "grade": 0, "few": True}
    loss, level, run = _Loss(t), "ok", []       # `level`: of the latency
    down, dead, probes, row = False, 0, 0, 0
    reasons: list[tuple[int, int]] = []

    def verdict() -> tuple[str, str]:
        if down:
            return "bad", "down"
        if loss.level != "ok" and RANK[loss.level] >= RANK[level]:
            return loss.level, "loss"
        return level, "slow" if level != "ok" else ""

    for i, m in enumerate(rows):
        if i and m.ts - rows[i - 1].ts > PAUSE_S:
            run, row = [], 0
            if not down:
                dead = probes = 0
        row += 1
        mid = _median(m.rtts)
        if mid is None:
            dead, probes = dead + 1, probes + len(m.rtts)
            down = down or (dead >= LASTS_MIN and probes >= DOWN_PROBES)
        else:
            down, dead, probes = False, 0, 0
            run = [*run[1 - LASTS_MIN:], "ok" if mid <= t.ok_ms
                   else "warn" if mid <= t.warn_ms else "bad"]
            if len(run) == LASTS_MIN:
                low = min(run, key=RANK.__getitem__)
                high = max(run, key=RANK.__getitem__)
                if RANK[low] > RANK[level]:
                    level = low
                elif RANK[high] < RANK[level]:
                    level = high
        loss.add(m)
        # Not over a quarter of an hour that is no longer kept as a whole:
        # its share would be of a few minutes only.
        if m.ts + 60 - LOSS_MINUTES * 60 > here - KEEP_MINUTES * 60:
            loss.judge(m.ts + 60)
        reasons.append((m.ts + 60, GRADE[verdict()[1]]))
    loss.judge(here)
    reasons.append((here, GRADE[verdict()[1]]))

    end = {"loss": loss.share, "loss_level": loss.level,
           "loss_next": loss.next,
           "grade": max(g for at, g in reasons
                        if at > here - LOSS_MINUTES * 60),
           "few": row < LASTS_MIN}
    worst, why = verdict()
    if why == "down":
        return {"level": worst, "why": why, "value": 100.0, "minutes": dead,
                **end}
    if why == "loss":
        return {"level": worst, "why": why, "value": loss.share, **end}
    mid = _median(array("H", [r for m in rows[-min(row, LASTS_MIN):]
                              for r in m.rtts]))
    if mid is None:
        return {"level": "unknown" if worst == "ok" else worst,
                "why": "silent", "value": None, **end}
    return {"level": worst, "why": why, "value": mid, **end}


def settled(j: dict, error: str | None) -> dict:
    """A target that cannot be asked at all, a name that does not resolve
    for example, is not waiting for its first minutes: it is a warning."""
    if j["why"] == "waiting" and error:
        return {**j, "level": "warn", "why": "unreachable",
                "grade": GRADE["unreachable"]}
    return j


def buckets(rows: list[tuple[int, bytes]], start: int, end: int,
            step: int) -> list[dict]:
    """The chart's points: one per `step` seconds, empty ones left out."""
    groups: dict[int, array] = {}
    for ts, blob in rows:
        at = start + (ts - start) // step * step
        groups.setdefault(at, array("H")).frombytes(blob)
    return [{"ts": ts, **numbers(groups[ts])} for ts in sorted(groups)
            if start <= ts < end]


# hours of the chart -> seconds of a point
STEPS = {1: 60, 6: 120, 24: 600, 168: 3600}


def live_of(prober: Prober | None) -> dict[str, list[Minute]]:
    """What a prober has in memory, by target: a copy, so that another
    thread can read it while the probes go on."""
    if prober is None:
        return {}
    return {k: list(v) for k, v in list(prober.minutes.items())}


def _rows(t: Target, store, live: dict, since: float) -> list[tuple[int, bytes]]:
    """What is kept of a target since then, with the prober's minutes: the
    one that is not over yet, and all of them without a history."""
    rows = dict(store.ping_minutes(t.key, since))
    rows.update((m.ts, m.rtts.tobytes()) for m in live.get(t.key, ())
                if m.ts >= since)
    return sorted(rows.items())


OFF = {"level": "off", "why": "", "value": None, "loss": None,
       "loss_level": "ok", "loss_next": None, "grade": 0, "few": False}


def state_of(t: Target, rows: list[tuple[int, bytes]], interval: float,
             now: float, error: str | None = None) -> dict:
    """judge() over the minutes that are over: the same for the Overview and
    for the check in Health, which is also what makes the events."""
    if not t.enabled:
        return dict(OFF)
    over = int(now) // 60 * 60
    return settled(judge([Minute(ts, array("H", b)) for ts, b in rows
                          if ts < over], t, interval, now), error)


def view(cfg, store, prober: Prober | None, hours: int,
         public: bool = False, now: float | None = None) -> dict:
    """For the chart. `public`: for the read-only account, which gets the
    names and the numbers but no addresses. `label` is the one that was
    given, maybe none: the page names the target itself."""
    now = now or time.time()
    step = STEPS[hours]
    start = int(now - max(hours, 2) * 3600) // step * step
    first = int(now - hours * 3600) // step * step
    live = live_of(prober)
    out = []
    for t in cfg.ping_targets:
        rows = _rows(t, store, live, start)
        every = array("H", b"".join(b for ts, b in rows if ts >= first))
        error = prober.error.get(t.key) if prober else None
        # The newest answer, if it still says something about now.
        at, took = (prober.latest.get(t.key) if prober else None) or (0, None)
        fresh = now - at <= STALE_S
        row = {
            "slot": t.slot, "label": t.label,
            "method": t.method, "port": t.port, "enabled": t.enabled,
            "ok_ms": t.ok_ms, "warn_ms": t.warn_ms,
            "loss_warn": t.loss_warn, "loss_bad": t.loss_bad,
            "state": state_of(t, rows, cfg.ping_interval, now, error),
            "now": min(TOP, round(took * 1000 * UNIT)) / UNIT
            if fresh and took is not None else None,
            "now_age": max(0, round(now - at)) if fresh else None,
            "stats": numbers(every),
            "series": buckets(rows, first, int(now) + 60, step),
        }
        if not public:
            row.update(host=t.host, source=t.source,
                       address=prober.address.get(t.key) if prober else None,
                       error=error)
        out.append(row)
    return {"ts": now, "hours": hours, "step": step,
            "interval": cfg.ping_interval, "targets": out,
            "down": store.pauses(first, now)}


def levels(cfg, store, now: float, live: dict | None = None,
           errors: dict | None = None) -> list[tuple[Target, dict, dict]]:
    """[(target, judgement, numbers of the last hour)] from what is stored,
    and from what the prober has not handed over yet (`live`, by key; all of
    it without a history). Also for a command that runs beside the
    service."""
    out = []
    for t in cfg.ping_targets:
        if not t.enabled:
            continue
        rows = _rows(t, store, live or {}, now - KEEP_MINUTES * 60)
        hour = array("H", b"".join(b for ts, b in rows if ts > now - 3600))
        out.append((t, state_of(t, rows, cfg.ping_interval, now,
                                (errors or {}).get(t.key)), numbers(hour)))
    return out


def brief(cfg, store, now: float, live: dict | None = None) -> dict:
    """For `status --json` and `ping show`: every target with its last hour,
    in words that mean the same on every server. A page over many servers
    can put the same `method`, `host` and `port` side by side."""
    known = {t.slot: (j, n) for t, j, n in levels(cfg, store, now, live)}
    out = []
    for t in cfg.ping_targets:
        j, n = known.get(t.slot) or (dict(OFF), numbers([]))
        out.append({
            "slot": t.slot, "label": t.name, "method": t.method,
            "host": t.host, "port": t.port if t.method == "tcp" else None,
            "source": t.source, "enabled": t.enabled,
            "level": j["level"], "why": j["why"],
            "avg_ms": n["avg"], "p95_ms": n["p95"],
            "jitter_ms": n["jitter"], "loss_percent": n["loss"],
            "ok_ms": t.ok_ms, "warn_ms": t.warn_ms,
            "loss_warn": t.loss_warn, "loss_bad": t.loss_bad})
    return {"interval": cfg.ping_interval, "targets": out}


async def test(t: Target, mine: set[str] = frozenset(), resolver: str = "",
               n: int = 4, gap: float = 0.5) -> dict:
    """A few packets now, and limits that would fit what they found. Also of
    a target that is switched off: whether to switch it on is the question."""
    t = replace(t, enabled=True)
    p = Prober([t], mine=mine, resolver=resolver)
    try:
        await p._resolve(t)
        if p.address.get(t.key):
            for _ in range(n):
                await p.probe(t)
                await asyncio.sleep(gap)
            until = time.monotonic() + TIMEOUT_S + 0.5
            while p._waiting and time.monotonic() < until:
                await asyncio.sleep(0.1)
    finally:
        await p.stop()
    got = numbers([r for m in p.minutes[t.key] for r in m.rtts])
    out = {**got, "address": p.address.get(t.key),
           "error": p.error.get(t.key)}
    if got["avg"] is not None:
        ok = _round_up(got["avg"] * 1.5)
        out.update(ok_ms=ok, warn_ms=min(LIMIT_MS, max(
            ok + 10, _round_up(got["avg"] * 2.5))))
    return out


def _round_up(ms: float) -> int:
    return max(10, min(LIMIT_MS - 10, int(-(-ms // 10) * 10)))
