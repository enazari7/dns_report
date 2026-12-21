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
from dataclasses import dataclass, field

from .i18n import M, Msg

MAX_TARGETS = 3
INTERVAL_MIN, INTERVAL_MAX, INTERVAL = 5, 60, 10
TIMEOUT_S = 2.0
RESOLVE_S = 300
RESOLVE_RETRY_S = 60
KEEP_MINUTES = 120              # in memory
LASTS_MIN = 3                   # so long, before anybody is told
LOSS_PROBES = 90                # loss is judged over so many probes,
LOSS_MINUTES = 15               # and never over less time than this,
LOSS_LEAST = 4                  # if so many are lost, in LASTS_MIN minutes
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
        self._kept = old._kept

    async def start(self) -> None:
        n = max(1, len(self.targets))
        self._tasks = [asyncio.create_task(self._loop(t, i / n))
                       for i, t in enumerate(self.targets)]
        self._tasks.append(asyncio.create_task(self._flusher()))

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        loop = asyncio.get_running_loop()
        for _, _, handle, _ in self._waiting.values():
            handle.cancel()
        for s, _ in self._socks.values():
            loop.remove_reader(s.fileno())
            s.close()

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
            found = (await asyncio.to_thread(
                resolve_via, name, self.resolver))["addresses"]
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
        ts = minute or int(time.time() // 60 * 60)
        rows = self.minutes[t.key]
        if not rows or rows[-1].ts < ts:
            rows.append(Minute(ts))
        row = next((m for m in reversed(rows) if m.ts == ts), rows[-1])
        row.rtts.append(LOST if took is None
                        else min(TOP, round(took * 1000 * UNIT)))

    async def _flusher(self) -> None:
        while True:
            now = time.time()
            # After the last answer of that minute can have come.
            await asyncio.sleep(60 - now % 60 + TIMEOUT_S + 0.5)
            await self.keep()

    async def keep(self) -> None:
        """Hand over every minute that is over, also after a pause."""
        over = int(time.time() // 60 * 60)
        rows = [(t, m) for t in self.targets for m in self.minutes[t.key]
                if self._kept < m.ts < over]
        self._kept = over - 60
        if rows and self.on_minute:
            await self.on_minute(rows)


# ----------------------------------------------------------------------
# numbers
# ----------------------------------------------------------------------

def numbers(rtts: array | list) -> dict:
    """Of these answers, in the order they were asked for."""
    got = [r for r in rtts if r != LOST]
    out = {"sent": len(rtts), "lost": len(rtts) - len(got),
           "loss": round(100 * (len(rtts) - len(got)) / len(rtts), 2)
           if len(rtts) else None,
           "min": None, "avg": None, "max": None, "p95": None,
           "jitter": None}
    if got:
        s = sorted(got)
        out.update(min=s[0] / UNIT, max=s[-1] / UNIT,
                   avg=round(sum(s) / len(s) / UNIT, 1),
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


def judge(minutes: list[Minute], t: Target, interval: float,
          now: float) -> dict:
    """{level, why, value}. A level has to last LASTS_MIN minutes to come and
    to go, so one slow answer is no news. Loss is judged over the last
    LOSS_PROBES probes: in a single minute of six, one lost packet is 17%."""
    rows = [m for m in minutes
            if now - KEEP_MINUTES * 60 < m.ts <= now and m.rtts]
    if not rows or rows[-1].ts < now - STALE_S:
        return {"level": "unknown", "why": "waiting", "value": None}
    last = rows[-LASTS_MIN:]
    if (len(last) == LASTS_MIN
            and all(r == LOST for m in last for r in m.rtts)):
        return {"level": "bad", "why": "down", "value": 100.0}
    level, run = "ok", []
    for m in rows:
        mid = _median(m.rtts)
        run.append("ok" if mid is None or mid <= t.ok_ms
                   else "warn" if mid <= t.warn_ms else "bad")
        tail = run[-LASTS_MIN:]
        if len(tail) == LASTS_MIN:
            low = min(tail, key=RANK.__getitem__)
            high = max(tail, key=RANK.__getitem__)
            if RANK[low] > RANK[level]:
                level = low
            elif RANK[high] < RANK[level]:
                level = high
    span = max(LOSS_MINUTES * 60, LOSS_PROBES * interval)
    judged = [m for m in rows if m.ts >= now - span - 60]
    seen = [r for m in judged for r in m.rtts]
    hurt = sum(LOST in m.rtts for m in judged)
    lost = sum(r == LOST for r in seen)
    share = 100 * lost / len(seen) if seen else 0.0
    by_loss = ("ok" if lost < LOSS_LEAST or hurt < LASTS_MIN
               or share < t.loss_warn
               else "warn" if share < t.loss_bad else "bad")
    if RANK[by_loss] > RANK[level] or (by_loss == level != "ok"):
        return {"level": by_loss, "why": "loss", "value": round(share, 1)}
    mid = _median(array("H", [r for m in last for r in m.rtts]))
    return {"level": level, "why": "slow" if level != "ok" else "",
            "value": mid}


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


def view(cfg, store, prober: Prober | None, hours: int,
         public: bool = False, now: float | None = None) -> dict:
    """For the chart. `public`: for the read-only account, which gets the
    names and the numbers but no addresses."""
    now = now or time.time()
    step = STEPS[hours]
    start = int(now - max(hours, 2) * 3600) // step * step
    first = int(now - hours * 3600) // step * step
    out = []
    for t in cfg.ping_targets:
        live = list(prober.minutes.get(t.key, ())) if prober else []
        rows = dict(store.ping_minutes(t.key, start))
        # The minute that is not over yet, and all of them without a history.
        rows.update((m.ts, m.rtts.tobytes()) for m in live if m.ts >= start)
        rows = sorted(rows.items())
        every = array("H", b"".join(b for ts, b in rows if ts >= first))
        # Judged by the minutes that are over, like the check in Health.
        recent = [Minute(ts, array("H", b)) for ts, b in rows
                  if ts < int(now) // 60 * 60]
        last = every[-1] if every else None
        row = {
            "slot": t.slot, "label": t.name,
            "method": t.method, "port": t.port, "enabled": t.enabled,
            "ok_ms": t.ok_ms, "warn_ms": t.warn_ms,
            "loss_warn": t.loss_warn, "loss_bad": t.loss_bad,
            "state": judge(recent, t, cfg.ping_interval, now)
            if t.enabled else {"level": "off", "why": "", "value": None},
            "now": None if last in (None, LOST) else last / UNIT,
            "stats": numbers(every),
            "series": buckets(rows, first, int(now) + 60, step),
        }
        if not public:
            row.update(host=t.host, source=t.source,
                       address=prober.address.get(t.key) if prober else None,
                       error=prober.error.get(t.key) if prober else None)
        out.append(row)
    return {"ts": now, "hours": hours, "step": step,
            "interval": cfg.ping_interval, "targets": out}


def levels(cfg, store, now: float) -> list[tuple[Target, dict, dict]]:
    """[(target, judgement, numbers of the last hour)] from what is stored:
    also for a command that runs beside the service."""
    out = []
    for t in cfg.ping_targets:
        if not t.enabled:
            continue
        rows = [Minute(ts, array("H", blob)) for ts, blob in
                store.ping_minutes(t.key, now - KEEP_MINUTES * 60)]
        hour = array("H", b"".join(m.rtts.tobytes() for m in rows
                                   if m.ts > now - 3600))
        out.append((t, judge(rows, t, cfg.ping_interval, now),
                    numbers(hour)))
    return out


def brief(cfg, store, now: float) -> dict:
    """For `status --json` and `ping show`: every target with its last hour,
    in words that mean the same on every server. A page over many servers
    can put the same `method`, `host` and `port` side by side."""
    known = {t.slot: (j, n) for t, j, n in levels(cfg, store, now)}
    out = []
    for t in cfg.ping_targets:
        j, n = known.get(t.slot) or (
            {"level": "off", "why": "", "value": None}, numbers([]))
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
    """A few packets now, and limits that would fit what they found."""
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
