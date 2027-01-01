"""The other server of the pair: is it there, and is its way out open?

Two things, and each works without the other:

* `neighbour` in systems.json, an address in the private network: one ping a
  minute, and if that fails, its dashboard is asked for /healthz. This tells
  that the machine is off, or cut from the private network. It does not tell
  that its tunnel is down: such a server still answers inside.

* Where the two dashboards are paired (peerapi.py), each tells the other how
  its own way out is: when that changes, every minute while one of them is
  down, and else every ten minutes. The one whose way is open can then tell
  what the other cannot. When both were down, one of them tells it for both:
  the one whose name comes first, or the other one if that does not.

When both share one tunnel and it is down, nobody can tell anything; the
message comes afterwards.
"""

from __future__ import annotations

import contextlib
import http.client
import ipaddress
import os
import select
import socket
import ssl
import struct
import threading
import time
from collections.abc import Callable

from . import addresses, outbound, peerapi, ping, systems
from .alerts import Finding, recorded
from .config import Config
from .i18n import M, Msg
from .settings import SettingsError
from .sources.peer import PeerError
from .telegram import Telegram
from .wayout import WayOut

EVERY_S, FAILURES = 60, 3
ASK_S = 5                       # of its dashboard
TALK_S, TALK_DOWN_S = 600, 60
OLDER_S = 3600                  # the other one runs a version without this
RETRY_S = 15
STALE_S = 600                   # what it said of itself counts for so long
SURE_S = 30                     # it said so at least so long ago
SETTLE_S = 90                   # after this server's own way was down
NEAR_S = 90                     # two outages so close are one
CALL_S = 5


def _own() -> set[str]:
    return {*addresses.local_addresses(), *addresses.local_addresses_v6()}


def check(host: str, port: object, name: str, cfg: Config) -> dict:
    """What an admin has typed, or SettingsError."""
    host = (host or "").strip()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None or not outbound.private(host):
        raise SettingsError(
            "The neighbour is asked over the private network: give its "
            "private address, as numbers.",
            "از همسایه در شبکهٔ خصوصی پرسیده می‌شود: آدرس خصوصی‌اش را به‌صورت عدد "
            "بنویس.")
    if str(ip) in _own():
        raise SettingsError("That is this server itself.",
                            "این خود همین سرور است.")
    try:
        number = int(str(port).strip())
        if isinstance(port, bool) or not 1 <= number <= 65535:
            raise ValueError
    except ValueError:
        raise SettingsError("The port is 1 to 65535.",
                            "پورت بین ۱ و ۶۵۵۳۵ است.") from None
    name = " ".join((name or "").split())
    if not name and peerapi.paired(cfg) and cfg.peer_host == str(ip):
        name = cfg.peer_name
    if not peerapi.valid_name(name):
        raise SettingsError(
            "Give the neighbour a name of up to 60 letters, as DNS-02: "
            "messages call it so.",
            "یک نام تا ۶۰ حرف برای همسایه بگذار، مثل DNS-02: پیام‌ها با همین نام "
            "از آن می‌گویند.")
    return {"host": str(ip), "port": number, "name": name}


# ---------------------------------------------------------------------------
# is it there
# ---------------------------------------------------------------------------

def echoes(host: str, timeout: float = ping.TIMEOUT_S) -> bool:
    """One ping."""
    six = ":" in host
    if six:
        return False                    # /healthz tells
    token, ident = os.urandom(16), os.getpid() & 0xFFFF
    try:
        s, raw = ping.icmp_socket()
    except OSError:
        return False
    with contextlib.closing(s):
        try:
            s.sendto(ping.echo_request(ident, 1, token), (host, 0))
            until = time.monotonic() + timeout
            while (left := until - time.monotonic()) > 0:
                if not select.select([s], [], [], left)[0]:
                    return False
                data, src = s.recvfrom(256)
                if raw:
                    data = data[(data[0] & 15) * 4:]
                if src[0] == host and len(data) >= 24 and data[0] == 0 \
                        and data[8:24] == token:
                    return True
        except (OSError, struct.error):
            pass
    return False


def answers(host: str, port: int, timeout: float = ASK_S) -> bool:
    """Its dashboard: any answer of a web server is one. Nothing is told to
    it, so its certificate does not matter."""
    for tls in (True, False):
        try:
            with socket.create_connection((host, port), timeout) as sock:
                sock.settimeout(timeout)
                if tls:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock)
                with contextlib.closing(sock):
                    conn = http.client.HTTPConnection(host, port,
                                                      timeout=timeout)
                    conn.sock = sock
                    conn.request("GET", "/healthz", headers={
                        "Connection": "close"})
                    return conn.getresponse().status > 0
        except TimeoutError:
            return False
        except (ssl.SSLError, http.client.HTTPException, ConnectionError):
            continue
        except (OSError, ValueError):
            return False
    return False


# ---------------------------------------------------------------------------
# what the two tell each other
# ---------------------------------------------------------------------------

def _span(v: object) -> tuple[float, float] | None:
    if isinstance(v, (list, tuple)) and len(v) == 2 and all(
            type(x) in (int, float) and 0 < x < 1e11 for x in v):
        return float(v[0]), float(v[1])
    return None


def _time(v: object) -> float | None:
    return float(v) if type(v) in (int, float) and 0 < v < 1e11 else None


def said(payload: dict) -> dict:
    """What came from the other one, made safe."""
    out = {"down": _time(payload.get("down")),
           "last": _span(payload.get("last")),
           "told": _time(payload.get("told")),
           "gap": _span(payload.get("gap")),
           "tells": payload.get("tells") is True, "exit": ""}
    with contextlib.suppress(ValueError):
        out["exit"] = str(ipaddress.ip_address(str(payload.get("exit"))))
    out["id"] = str(payload.get("id") or "")[:100]
    return out


def _meet(a: tuple[float, float | None] | None, begin: float, end: float
          ) -> bool:
    return bool(a and a[0] <= end + NEAR_S
                and (a[1] or end) >= begin - NEAR_S)


class Neighbour:
    def __init__(self, cfg: Config, store=None, way: WayOut | None = None,
                 telegram: Telegram | None = None,
                 exit_address: Callable[[], str | None] = lambda: None):
        self.cfg, self.store, self.way = cfg, store, way
        self.telegram, self.exit_address = telegram, exit_address
        self.file = systems.kept(cfg.path)
        self._lock = threading.Lock()
        self._talking = threading.Lock()
        # The ping of the neighbour that is set.
        self._of: dict | None = None
        self._ping_at = 0.0             # monotonic
        self.fails = 0
        self.ok_at: float | None = None
        self.by = ""                    # "ping" or "healthz"
        # The other server of the pair.
        self.other: dict | None = None
        self.heard = 0.0
        self._down_at = 0.0             # when it was first said to be down
        self._talk_at = 0.0             # monotonic
        self._said_down: object = ()
        self.talk_error: Msg | None = None
        self.older = False
        self._stop = False
        self._began = time.monotonic()

    # -- what is set -----------------------------------------------------
    def current(self) -> dict | None:
        return self.file.get()["neighbour"]

    def set(self, host: str, port: object, name: str) -> dict:
        rec = check(host, port, name, self.cfg)
        with self.file.changing() as d:
            d["neighbour"] = rec
        return rec

    def remove(self) -> dict:
        with self.file.changing() as d:
            rec, d["neighbour"] = d["neighbour"], None
        if not rec:
            raise SettingsError("No neighbour is set.",
                                "همسایه‌ای تنظیم نشده است.")
        return rec

    def offer(self) -> dict | None:
        """The other server of the pair as the neighbour, as far as it is
        known since the pairing; `why` if it cannot be taken like that. None:
        there is nothing to offer."""
        cfg = self.cfg
        if not peerapi.paired(cfg) or self.current():
            return None
        try:
            return check(cfg.peer_host, cfg.peer_port, cfg.peer_name, cfg)
        except SettingsError as exc:
            return {"name": cfg.peer_name, "why": exc.msg}

    def talks(self) -> bool:
        """Only where somebody has asked for one of the two."""
        return peerapi.paired(self.cfg) and (
            self.telegram.on() or self.current() is not None)

    def stop(self) -> None:
        self._stop = True

    # -- every few seconds -------------------------------------------------
    def due(self) -> bool:
        now = time.monotonic()
        rec = self.current()
        if rec != self._of:
            return True
        return bool(rec) and now >= self._ping_at or (
            self.talks() and (now >= self._talk_at
                              or self.way.down != self._said_down))

    def step(self) -> None:
        """Blocks for some seconds when the other one does not answer."""
        rec, now = self.current(), time.monotonic()
        if rec != self._of:
            self._of, self.fails, self.ok_at = rec, 0, None
            self._ping_at = now
        if rec and now >= self._ping_at and not self._stop:
            self._ping_at = now + EVERY_S
            by = ("ping" if echoes(rec["host"]) else "healthz" if answers(
                rec["host"], rec["port"]) else "")
            if by:
                self.fails, self.ok_at, self.by = 0, time.time(), by
            else:
                self.fails += 1
        if self.talks() and not self._stop and (
                now >= self._talk_at or self.way.down != self._said_down):
            self.talk()

    def talk(self) -> bool:
        """Tell the other one, and hear how it is."""
        link = peerapi.link_of(self.cfg)
        if not link:
            return False
        with self._talking:
            mine = self.status()
            try:
                got = peerapi.call(link, "POST", "way", mine, timeout=CALL_S)
            except peerapi.Refused as exc:
                self._no_answer(exc.msg, exc.status in (400, 404, 405))
                return False
            except PeerError as exc:
                self._no_answer(M(f"The other server could not be told: "
                                  f"{exc}",
                                  f"به سرور دیگر نشد گفت: {exc}"),
                                "no peer API" in str(exc))
                return False
            self._said_down = mine["down"]
            self.talk_error, self.older = None, False
            self.hear(got)
            busy = mine["down"] or (self.other or {}).get("down")
            self._talk_at = time.monotonic() + (
                TALK_DOWN_S if busy else TALK_S)
            return True

    def test(self) -> dict:
        """Now, by whoever asks: does it answer, and, where the two are
        paired, does it hear what this one says? A command has nothing to
        say of this server's way out, so it leaves the second one out."""
        rec = self.current()
        paired = self.way is not None and peerapi.paired(self.cfg)
        if not rec and not paired:
            raise SettingsError("No neighbour is set.",
                                "همسایه‌ای تنظیم نشده است.")
        out: dict = {"ping": None, "web": None, "told": None, "why": None}
        if rec:
            out["ping"] = echoes(rec["host"])
            out["web"] = answers(rec["host"], rec["port"])
        if paired:
            out["told"] = self.talk()
            out["why"] = self.talk_error
        return out

    def _no_answer(self, why: Msg, older: bool) -> None:
        self.talk_error, self.older = why, older
        # It is to know of a change soon, but not at every look.
        new, self._said_down = self.way.down != self._said_down, self.way.down
        self._talk_at = time.monotonic() + (
            OLDER_S if older else RETRY_S if new
            else TALK_DOWN_S if self.way.down else TALK_S)

    def status(self) -> dict:
        """What this server says of itself."""
        other = self.other or {}
        begin = other.get("down") or (other.get("last") or (None,))[0]
        when = self.telegram.told_at("neighbour:way")
        return {"id": self._id(), "down": self.way.down,
                "last": list(self.way.last) if self.way.last else None,
                # The time without a way out, of the other one, that a
                # message here has told of, by its beginning; and one of both.
                "told": begin if begin and when and when >= begin - 5
                else None,
                "gap": self.telegram.gap_told(),
                "tells": self.telegram.tells("neighbour_way"),
                "exit": self.exit_address() or ""}

    def _id(self) -> str:
        return f"{self.cfg.display_name} {self.cfg.spoof_ip or ''}"[:100]

    def hear(self, payload: dict) -> bool:
        """What the other one says of itself. True: its way is another one
        now than it was."""
        new, now = said(payload), time.time()
        with self._lock:
            was = (self.other or {}).get("down")
            self.other, self.heard = new, now
            if new["down"] and not was:
                self._down_at = now
            return bool(new["down"]) != bool(was)

    # -- what is wrong ----------------------------------------------------
    def findings(self) -> list[Finding]:
        out, now, unsure = [], time.time(), set()
        rec = self.current()
        if rec and self._of == rec:
            if self.fails >= FAILURES:
                name = rec["name"]
                out.append(Finding(
                    fingerprint="neighbour:down", kind="network",
                    severity="critical", subject=name,
                    detail=M(f"{name} answers neither a ping nor its "
                             "dashboard, over the private network: it is "
                             "off, or cut from that network.",
                             f"{name} در شبکهٔ خصوصی نه به پینگ جواب می‌دهد و نه "
                             "داشبوردش: خاموش است، یا از آن شبکه جدا شده."),
                    short=M("does not answer", "جواب نمی‌دهد")))
            elif self.ok_at is None:
                unsure.add("neighbour:down")
        elif rec:
            unsure.add("neighbour:down")
        other = self.other
        if peerapi.paired(self.cfg):
            if other is None:
                if self.talks() and time.monotonic() - self._began < STALE_S:
                    unsure.add("neighbour:way")
            elif other["down"] and (now - self.heard > STALE_S
                                    or now - self._down_at < SURE_S):
                # It has gone silent, or this dashboard is not sure yet,
                # after a start: neither says that it is over.
                unsure.add("neighbour:way")
            elif other["down"] and self._may_say(now):
                name = self.cfg.peer_name
                out.append(Finding(
                    fingerprint="neighbour:way", kind="network",
                    severity="critical", subject=name,
                    detail=M(f"{name} says that its way out is down. It "
                             "still answers in the private network.",
                             f"{name} می‌گوید راه خروجش قطع است. در شبکهٔ خصوصی "
                             "هنوز جواب می‌دهد."),
                    short=M("its way out is down", "راه خروجش قطع است")))
        if unsure:
            out += recorded(self.store,
                            lambda ev: ev["fingerprint"] in unsure)
        return out

    def _may_say(self, now: float) -> bool:
        """Not while this server's own way is down, nor right after: then it
        is most likely the same trouble, and the other one has not noticed
        yet that it is over."""
        if self.way.down is not None:
            return False
        ended = self.way.over(now)
        if ended and (now - ended < SETTLE_S or self.heard < ended):
            return False
        return now - self._down_at >= SURE_S

    # -- who tells -----------------------------------------------------------
    def agreed(self, begin: float, end: float, last: bool = False
               ) -> dict | None:
        """This server's way was down and is open again. Who tells of it?
        {told: another message has done it, also: for whom this server tells
        it as well}. None: the other one may still, ask again. `last`: it is
        not waited for any more."""
        mine = {"told": False, "also": ""}
        if not self.talks():
            return mine
        self.talk()
        other = self.other
        if not other or time.time() - self.heard > STALE_S or self.older:
            return mine
        theirs = _meet(other["last"], begin, end)
        if other["told"] and begin - NEAR_S <= other["told"] <= end or (
                theirs and _meet(other["gap"], begin, end)):
            return {"told": True, "also": ""}
        if other["down"]:           # most likely it has not noticed yet
            return mine if last else None
        if theirs:
            mine["also"] = self.cfg.peer_name
        if last or not other["tells"] or theirs and self._id() < other["id"]:
            return mine
        return None

    # -- for the card ------------------------------------------------------
    def view(self) -> dict:
        rec, other = self.current(), self.other
        mine = self.exit_address()
        paired = peerapi.paired(self.cfg)
        return {
            "set": bool(rec), **(rec or {}),
            "state": None if not rec or self._of != rec else (
                "down" if self.fails >= FAILURES else
                "unsure" if self.fails or self.ok_at is None else "ok"),
            "by": self.by, "ok_at": self.ok_at, "every_s": EVERY_S,
            "paired": paired, "talks": self.talks(),
            "peer": self.cfg.peer_name if paired else "",
            "peer_host": self.cfg.peer_host if paired else "",
            "peer_port": self.cfg.peer_port if paired else None,
            "older": self.older, "error": self.talk_error,
            "way": self.way.down, "heard": self.heard or None,
            "other": {k: other[k] for k in ("down", "tells")}
            if other else None,
            "same_exit": bool(other and mine and other["exit"] == mine)}
