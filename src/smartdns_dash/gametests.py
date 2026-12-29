"""Tests of the games through this server (1.16.0): is a game broken, before
a customer calls?

An admin says what is tested: a label, a name of the domain list and a port,
and one of two kinds (choices.json, "tests"). Every few minutes each test goes
the way a user goes:

    dns     this server's DNS is asked for the name, and has to answer with
            this server's address
    proxy   a connection to this server's own proxy
    far     "tls": the handshake with that name. The proxy reads the name in
            it, looks at its list, and connects to the destination through the
            tunnel, so all of that has worked when the handshake is done.
            "tcp": without a handshake the proxy never hears a name, so a
            connection through it ends at the proxy. The destination is
            connected to directly from this server, the way the proxy would.

One attempt, nothing is sent after the handshake, and nobody is signed in.

The connections to the proxy come from slog.TEST_CLIENT, an address of this
machine alone. Its lines in the proxy's log are dropped where the log is read,
by the dashboard and by the recorder, so a test is in no count and in no log.
Only whether the proxy reached the destination is kept, for the test itself.

A test is down after two failures in a row and up again after two successes.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import threading
import time
import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from . import addresses, i18n, probe
from .i18n import M, Msg
from .sources import dnsdist
from .sources import domains as dom
from .sources import sniproxy_log as slog

MOST = 12
KINDS = ("tls", "tcp")
MINUTES_MIN, MINUTES_MAX = 1, 60
DNS_S, PROXY_S, FAR_S = 2.0, 3.0, 5.0
LOG_S = 1.5                     # until the proxy has written its line
IN_A_ROW = 2
STEPS = ("dns", "proxy", "far")
LABEL_MOST = 40
OFFER_DAYS, OFFERED = 3, 8


@dataclass(frozen=True)
class Test:
    id: str
    slot: int                   # 0 to 11: its place in the interval
    label: str
    name: str
    port: int
    kind: str
    group: str                  # as it was when the test was made
    __test__ = False            # not one of pytest's


@dataclass
class Got:
    """One run. `failed`: "" or one of STEPS. `reached`: did the proxy get a
    connection to the destination? None: it did not say."""
    ts: float
    failed: str = ""
    dns: float | None = None    # milliseconds
    proxy: float | None = None
    far: float | None = None
    reached: bool | None = None
    why: Msg | None = None


def own_addresses(cfg) -> set[str]:
    return {a for a in (*addresses.local_addresses(), cfg.spoof_ip,
                        cfg.resolved_local_ip) if a}


def why_not(label: str, name: str, port: object, kind: str) -> Msg | None:
    """What is wrong with a test that somebody wants, if anything."""
    if not label or len(label) > LABEL_MOST or not label.isprintable():
        return M(f"Give the test a label of 1 to {LABEL_MOST} characters.",
                 f"به آزمایش یک نام ۱ تا {i18n.fa(LABEL_MOST)} حرفی بده.")
    if not dom.valid_hostname(name):
        return M("That is not the name of a server.",
                 "این نام یک سرور نیست.")
    if isinstance(port, bool) or not isinstance(port, int) \
            or not 1 <= port <= 65535:
        return M("The port must be 1 to 65535.",
                 "پورت باید از ۱ تا ۶۵۵۳۵ باشد.")
    if kind not in KINDS:
        return M("There is no such kind of test.",
                 "چنین نوعی از آزمایش نیست.")
    return None


# --------------------------------------------------------------------------
# one run
# --------------------------------------------------------------------------

def _ms(since: float) -> float:
    return round(1000 * (time.monotonic() - since), 1)


def run(test: Test, servers: list[str], own: Iterable[str], proxy: str,
        resolver: str) -> Got:
    """Blocks, for ten seconds at most. `servers`: this server's DNS; none:
    nobody uses it (the role heavy-only), and that step is left out. `own`:
    this server's addresses. `proxy`: the one that the proxy listens on, where
    the answer names one that this machine does not have (NAT)."""
    got, own = Got(time.time()), set(own)
    to = proxy
    if servers:
        t = time.monotonic()
        said = dnsdist.ask(test.name, servers, timeout=DNS_S)
        got.dns = _ms(t)
        ours = [a for a in said["addresses"] if a in own]
        if not ours:
            got.failed = "dns"
            got.why = (
                M("no answer", "بی‌پاسخ") if said["rcode"] is None else
                M("the answer is not this server's address, so users go past "
                  "the proxy", "پاسخ آدرس این سرور نیست، پس کاربران از کنار "
                  "پروکسی رد می‌شوند") if said["addresses"] else
                M("the answer has no address", "پاسخ آدرسی ندارد"))
            return got
        if addresses.is_local(ours[0]):
            to = ours[0]
    if test.kind == "tls":
        return _handshake(test, to, got)
    res = probe.tcp_connect(to, test.port, PROXY_S, slog.TEST_CLIENT)
    got.proxy = res["ms"]
    if not res["open"]:
        got.failed, got.why = "proxy", i18n.plain(res["error"] or "")
        return got
    return _direct(test, own, resolver, got)


def _handshake(test: Test, to: str, got: Got) -> Got:
    seen: list[int] = []
    res = probe.tls_with_sni(to, test.name, test.port, FAR_S,
                             slog.TEST_CLIENT, seen.append)
    got.proxy = res["connect_ms"]
    if got.proxy is None:
        got.failed = "proxy"
    else:
        got.far = round(res["ms"] - got.proxy, 1)
        if not res["ok"]:
            got.failed = "far"
            got.reached = _reached(seen[0])
    if got.failed:
        got.why = i18n.plain(res["error"] or "")
    return got


def _reached(port: int) -> bool | None:
    """What the proxy's log says of the connection that came from there."""
    end = time.monotonic() + LOG_S
    while True:
        if port in slog.tested:
            return slog.tested.pop(port)
        if time.monotonic() >= end:
            return None
        time.sleep(0.1)


def _direct(test: Test, own: set[str], resolver: str, got: Got) -> Got:
    found = probe.resolve_via(test.name, resolver, DNS_S)
    there = [a for a in found["addresses"]
             if a not in own and probe._public(a)]
    if not there:
        got.failed = "far"
        got.why = i18n.plain(found["error"]) if found["error"] else M(
            "the name has no address on the internet",
            "این نام آدرسی روی اینترنت ندارد")
        return got
    res = probe.tcp_connect(there[0], test.port, FAR_S)
    got.far = res["ms"]
    if not res["open"]:
        got.failed, got.why = "far", i18n.plain(res["error"] or "")
    return got


# --------------------------------------------------------------------------
# what several of them mean
# --------------------------------------------------------------------------

@dataclass
class State:
    """Of one test, as its runs follow each other."""
    last: Got | None = None
    row: int = 0                # so many of the last, all of the same end
    down: bool = False
    since: float | None = None  # when it went down, or came up

    def take(self, got: Got) -> bool:
        """Did it go down, or come up?"""
        same = self.last is not None and (
            bool(self.last.failed) == bool(got.failed))
        self.row = self.row + 1 if same else 1
        if self.row == 1:
            self._first = got.ts
        self.last = got
        if bool(got.failed) == self.down or self.row < IN_A_ROW:
            return False
        self.down, self.since = bool(got.failed), self._first
        return True


def place(state: State, others: list[State]) -> str:
    """Where a failure is, as far as it can be told: "dns", "proxy",
    "destination", "tunnel" (or this server), "unsure" (one of the two)."""
    got = state.last
    if got is None or not got.failed:
        return ""
    if got.failed != "far":
        return got.failed
    if got.reached:
        return "destination"
    known = [s.last for s in others if s.last is not None]
    if any(not g.failed for g in known):
        return "destination"        # others come through the same tunnel
    if known and all(g.failed == "far" and not g.reached for g in known):
        return "tunnel"
    return "unsure"


PLACES = {
    "dns": M("this server's DNS", "DNS این سرور"),
    "proxy": M("the proxy of this server", "پروکسی این سرور"),
    "destination": M("the destination", "مقصد"),
    "tunnel": M("the tunnel, or this server", "تونل یا خود این سرور"),
    "unsure": M("the tunnel or the destination", "تونل یا مقصد"),
}


class Runner:
    """Runs them, each at a second of its own, and knows how they are."""

    def __init__(self, cfg, store, tests: Callable[[], list[Test]],
                 servers: Callable[[], list[str]],
                 changed: Callable[[], object] = lambda: None):
        self.cfg, self.store, self.tests = cfg, store, tests
        self.servers, self.changed = servers, changed
        self._lock = threading.Lock()
        self._states: dict[str, State] = {}
        self._begun = time.time()
        # Not the pollers' threads: one that waits for a destination would
        # hold them up.
        self._pool = concurrent.futures.ThreadPoolExecutor(
            3, thread_name_prefix="game-test")
        # Of the servers with the same tests, each at another second.
        self._phase = zlib.crc32(cfg.secret_key.encode()) % 3600

    @property
    def step(self) -> int:
        return 60 * self.cfg.tests_minutes

    def load(self) -> None:
        """How they were before this start."""
        rows = self.store.game_tests(time.time() - 14 * 86400)
        with self._lock:
            for r in rows:
                self._states.setdefault(r["test"], State()).take(Got(
                    r["ts"], STEPS[r["failed"] - 1] if r["failed"] else "",
                    r["dns"], r["proxy"], r["far"]))

    def due(self, now: float) -> list[Test]:
        """A new one at once, the others in their turn."""
        step, out = self.step, []

        def turn(t: Test, at: float) -> int:
            return int((at - self._phase - t.slot * step / MOST) // step)
        for t in self.tests():
            with self._lock:
                s = self._states.get(t.id)
            last = s.last.ts if s and s.last else 0
            if last > now:                  # the clock was put back
                last = 0
            if turn(t, now) > turn(t, last) and (
                    last or t.id not in self._waiting(now)):
                out.append(t)
        return out

    def _waiting(self, now: float) -> set[str]:
        """Never run, but not new either: at a start without a history, not
        all of them in the same second."""
        if now - self._begun >= self.step:
            return set()
        with self._lock:
            return {i for i in self._old if i not in self._states}

    async def loop(self) -> None:
        await asyncio.get_running_loop().run_in_executor(
            self._pool, self.load)
        self._old = {t.id for t in self.tests()}
        running: dict[str, asyncio.Future] = {}
        while True:
            running = {k: f for k, f in running.items() if not f.done()}
            for t in self.due(time.time()):
                if t.id not in running:
                    running[t.id] = asyncio.get_running_loop(
                        ).run_in_executor(self._pool, self._one, t)
            await asyncio.sleep(3)

    _old: frozenset | set = frozenset()

    def _one(self, t: Test) -> None:
        try:
            flipped = self.take(t, self.once(t))
            if flipped:
                self.changed()
        except Exception as exc:  # noqa: BLE001 - its next turn may work
            print(f"game test {t.id}: {type(exc).__name__}: {exc}",
                  flush=True)

    def once(self, t: Test) -> Got:
        cfg = self.cfg
        return run(t, self.servers(), own_addresses(cfg),
                   cfg.resolved_local_ip, cfg.probe_resolver)

    def take(self, t: Test, got: Got) -> bool:
        with self._lock:
            flipped = self._states.setdefault(t.id, State()).take(got)
        self.store.add_game_test(
            t.id, int(got.ts), STEPS.index(got.failed) + 1 if got.failed
            else 0, got.dns, got.proxy, got.far)
        return flipped

    def stop(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)

    # -- how they are ----------------------------------------------------
    def view(self, group_of: Callable[[str], str | None]) -> list[dict]:
        """Each test, for the page and for the check in Health."""
        now, tests = time.time(), self.tests()
        with self._lock:
            of = {t.id: self._states.get(t.id) or State() for t in tests}
        out = []
        for t in tests:
            s = of[t.id]
            got = s.last
            # After a pause of the dashboard it says nothing about now.
            old = got is not None and now - got.ts > 3 * self.step
            where = "" if old else place(
                s, [x for i, x in of.items() if i != t.id])
            out.append({
                "id": t.id, "label": t.label, "sni": t.name, "port": t.port,
                "kind": t.kind,
                "group": group if (group := group_of(t.name)) is not None
                else t.group,
                "listed": group is not None,
                "state": ("waiting" if got is None or old else
                          "down" if s.down else "ok"),
                "since": s.since if s.down else None,
                "ts": got.ts if got else None,
                "failed": got.failed if got else "", "place": where,
                "why": got.why if got and got.failed else None,
                "ms": round(sum(x or 0 for x in (got.dns, got.proxy,
                                                 got.far)), 1)
                if got and not got.failed else None,
                "steps": {k: getattr(got, k) for k in STEPS}
                if got else None})
        return out


def problems(tests: list[dict]) -> list[dict]:
    """[{key, subject, detail, short, worst}]: one for each test that is
    down, or a single one if all are. `tests`: Runner.view()."""
    judged = [t for t in tests if t["state"] != "waiting"]
    down = [t for t in judged if t["state"] == "down"]

    def reason(t: dict) -> tuple[str, str]:
        where = PLACES.get(t["place"])
        why = t["why"]
        return ((f" It fails at: {where['en']}" if where else "")
                + (f" ({i18n.pick(why)})" if why and i18n.pick(why) else "")
                + ("." if where else ""),
                (f" جای خطا: {where['fa']}" if where else "")
                + (f" ({i18n.fa_part(why)})" if why and i18n.pick(why)
                   else "") + ("." if where else ""))
    if len(down) > 1 and len(down) == len(judged):
        same = {t["place"] for t in down}
        where = PLACES[same.pop()] if len(same) == 1 and same <= {
            "dns", "proxy"} else PLACES["tunnel"]
        n = len(down)
        return [{
            "key": "all", "subject": "games", "worst": True,
            "detail": M(f"All {n} tests of the games fail: {where['en']}.",
                        f"هر {i18n.fa(n)} آزمایش بازی‌ها ناموفق است: "
                        f"{where['fa']}."),
            "short": M(f"all {n} tests fail", f"هر {i18n.fa(n)} آزمایش "
                       "ناموفق است")}]
    out = []
    for t in down:
        en, fa = reason(t)
        out.append({
            "key": t["id"], "subject": t["label"], "worst": False,
            "detail": M(f"The test of {t['label']} fails.{en}",
                        f"آزمایش {t['label']} ناموفق است.{fa}"),
            "short": M(f"{t['label']}: test fails",
                       f"{t['label']}: آزمایش ناموفق")})
    return out
