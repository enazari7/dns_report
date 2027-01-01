"""The side that asks: one other server, the line to it, and how it is.

It is asked only while somebody looks. A server that does not answer is asked
less and less often, and again by itself: for as long as a page wants it.
The connections stay open between questions (sealed.Line), and no more
requests go out than leave room for the rest of what a pair says to each
other: the other side takes 120 a minute from one address.
"""

from __future__ import annotations

import functools
import json
import math
import queue
import re
import threading
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .. import peerapi, sealed
from ..i18n import M, Msg, ltr
from ..sources.peer import PeerError
from . import agree
from .answer import LATE, PROTOCOL, UNKNOWN
from .lane import Stopped
from .questions import (
    LONG,
    MOST_S,
    NOT_WHOLE,
    QUICK,
    NotAnswered,
    Question,
)

if TYPE_CHECKING:
    from ..state import AppState

MIN_VERSION = "1.20.0"
LINES = 3
A_MINUTE = 80                   # requests, all pages together
AT_ONCE = 25                    # of them, after a quiet time
ANSWERS_IN_S = 8.0              # one request; what takes long says so
WAITS = (0, 0, 15, 30, 60, 120, 300)    # after so many failures in a row
RIGHTS_S = 15
NAMES_S = 300                   # to compare the names costs both of them
QUEUE_S = 120                   # it may wait for others over there
MOST_KEPT = 40 * 1024 * 1024    # of one answer
YEARS = 10 * 366 * 86400
UPDATING_S = 900                # no update takes longer than that
NAMES_APART = M(
    "The two servers know different users for too many addresses of this time. "
    "Look at the user system of both in Health.",
    "دو سرور برای آدرس‌های خیلی زیادی از این زمان، کاربرهای متفاوتی می‌شناسند. "
    "سیستم کاربران هر دو را در «سلامت» ببین.")
PACK = 20_000                   # a piece that is kept in memory packed

# What is the server's, and not one question's: it is left alone for a while.
ITS_OWN = frozenset({"off", "slow", "older", "closed", "updating", "sealed",
                     "refused"})


# What comes of an answer that has another shape than ours.
_WRONG = (ValueError, TypeError, KeyError, AttributeError, IndexError,
          OverflowError)


class Bucket:
    """So many requests a minute, and a few at once."""

    def __init__(self, a_minute: float, at_once: float):
        self._rate, self._most = a_minute / 60, at_once
        self._has, self._at = at_once, time.monotonic()
        self._lock = threading.Lock()

    def take(self) -> float:
        """0: go. Else in how many seconds to ask again."""
        with self._lock:
            now = time.monotonic()
            self._has = min(self._most, self._has + (
                now - self._at) * self._rate)
            self._at = now
            if self._has >= 1:
                self._has -= 1
                return 0
            return (1 - self._has) / self._rate


@dataclass
class Got:
    """The other server's part, as it arrived."""
    pieces: list = field(default_factory=list)
    by_user: bool = False
    ahead: float = 0
    name: str = ""
    # What it knows of addresses that the two disagree on, for our own part.
    disputed: agree.Rows = field(default_factory=dict)
    size: int = 0


@dataclass
class Agreed:
    """What the two say of the addresses that they name differently."""
    at: float
    role: str
    t0: int
    t1: int
    here: agree.Rows                # what it says
    there: agree.Rows               # what we say


def pack(piece: dict) -> object:
    """A long one waits packed until it is put together."""
    return _packed(piece)[0]


def _packed(piece: dict) -> tuple[object, int]:
    text = json.dumps(piece, ensure_ascii=False, separators=(",", ":")
                      ).encode()
    if len(text) <= PACK:
        return piece, len(text)
    text = zlib.compress(text, 1)
    return text, len(text)


def unpack(piece) -> dict:
    return json.loads(zlib.decompress(piece)) if isinstance(
        piece, bytes) else piece


class SlowLines:
    """What takes long never has all of the lines, so that a short question
    finds one. A search (`long`) takes none while something else waits: it
    asks for its next piece as soon as it has the last one."""

    def __init__(self, most: int):
        self._cond = threading.Condition()
        self._free, self.waiting = most, 0

    def take(self, long: bool, timeout: float) -> bool:
        with self._cond:
            self.waiting += not long
            try:
                got = self._cond.wait_for(lambda: self._free and not (
                    long and self.waiting), timeout)
                self._free -= bool(got)
            finally:
                self.waiting -= not long
            # A search may have been waiting for this one alone.
            self._cond.notify_all()
            return bool(got)

    def give(self) -> None:
        with self._cond:
            self._free += 1
            self._cond.notify_all()


class Other:
    """The paired server. Everything here blocks: from a thread."""

    def __init__(self, state: AppState):
        self.state = state
        self._lock = threading.Lock()
        self._lines: queue.LifoQueue[sealed.Line] = queue.LifoQueue()
        for _ in range(LINES):
            self._lines.put(sealed.Line())
        self._slow = SlowLines(LINES - 1)
        self._bucket = Bucket(A_MINUTE, AT_ONCE)
        self.requests = 0
        self.forget()

    def forget(self) -> None:
        """Another pairing: nothing of the last one counts."""
        self._of = self._pairing()
        self.me: dict = {}
        self.why: NotAnswered | None = None
        self.since: float | None = None     # it has not answered since then
        self.ok_at: float | None = None
        self.failed_at: float | None = None
        # The last question for its version alone: (when, why not, since).
        self.heard: tuple[float, M | None, float | None] | None = None
        self._me_at = time.monotonic()      # when it has said `me`
        self._failed_mono = -math.inf
        self._tries, self._again = 0, 0.0
        self._samples: list[tuple[float, float, float]] = []
        self._rights: dict[tuple, tuple[float, object]] = {}
        self._agreed: list[Agreed] = []

    def _pairing(self) -> tuple:
        cfg = self.state.cfg
        return cfg.peer_host, cfg.peer_port, cfg.peer_api_secret

    @property
    def pairing(self) -> tuple:
        return self._of

    @property
    def updating(self) -> bool:
        """It said so, and that was not long ago: it may have been cut off
        in the middle of it, or nobody has asked since."""
        return bool(self.me.get("updating")) and (
            time.monotonic() - self._me_at < UPDATING_S)

    @property
    def paired(self) -> bool:
        if self._of != self._pairing():
            self.forget()
        return peerapi.link_of(self.state.cfg) is not None

    @property
    def name(self) -> str:
        return self.state.cfg.peer_name

    # -- how it is ----------------------------------------------------------------
    @property
    def ahead(self) -> float:
        """Its clock against ours, in seconds: by the quickest of the last
        answers, whose time is known best."""
        if not self._samples:
            return 0
        off = min(self._samples)[1]
        return round(off) if abs(off) >= 1 else 0

    def again_in(self) -> float:
        """Seconds until it is asked again; 0: now, if somebody wants to."""
        return max(0.0, self._again - time.monotonic())

    def _worked(self) -> None:
        with self._lock:
            self.why = self.since = None
            self.ok_at, self._tries, self._again = time.time(), 0, 0.0

    def _failed(self, why: NotAnswered,
                began: float = math.inf) -> None:
        """`began`: when it was asked. A page asks several things at once:
        what was on its way when the last one failed is the same failure."""
        with self._lock:
            again = began < self._failed_mono
            self._failed_mono = time.monotonic()
            self.why = why
            self.failed_at = time.time()
            self.since = self.since or self.failed_at
            if again and self._tries:
                return
            self._tries += 1
            self._again = time.monotonic() + WAITS[min(
                self._tries, len(WAITS) - 1)]

    def try_now(self) -> None:
        """Somebody pressed "try again"."""
        self._again = 0.0

    # -- one request ----------------------------------------------------------------
    def _send_slow(self, long: bool, what: dict, gone: Callable[[], bool]
                   ) -> dict:
        while not self._slow.take(long, 0.5):
            if gone():
                raise Stopped
        try:
            return self._send(what, gone)
        finally:
            self._slow.give()

    def _send(self, what: dict, gone: Callable[[], bool],
              timeout: float = ANSWERS_IN_S) -> dict:
        while wait := self._bucket.take():
            if gone():
                raise Stopped
            time.sleep(min(wait, 0.5))
        link = peerapi.link_of(self.state.cfg)
        if link is None:
            raise NotAnswered("off", M("The two servers are not paired.",
                                       "دو سرور جفت نشده‌اند."))
        while True:
            try:
                line = self._lines.get(timeout=0.5)
                break
            except queue.Empty:
                if gone():
                    raise Stopped from None
        sent = time.monotonic()
        wall = time.time()
        self.requests += 1
        try:
            got = line.ask(link, {"what": "both", **what}, timeout)
        except peerapi.NoSuchCall:
            raise NotAnswered("older", self._older("")) from None
        except (PeerError, sealed.NotSealed) as exc:
            raise self._why(exc, time.monotonic() - sent, timeout) from None
        finally:
            self._lines.put(line)
        if got.get("both") != PROTOCOL:
            raise NotAnswered("older", self._older(self._asks_version(link)))
        try:
            self._says(got, what, sent, wall)
        except _WRONG:
            raise NotAnswered("failed", NOT_WHOLE) from None
        return got

    def _says(self, got: dict, what: dict, sent: float, wall: float) -> None:
        """What every answer has: how it is, and perhaps a no."""
        me = got.get("me")
        if isinstance(me, dict) and isinstance(me.get("now"), (int, float)):
            took = time.monotonic() - sent
            self.me = me
            self._me_at = time.monotonic()
            # The others may wait over there, or take a while.
            if what.get("do") == "hello" and abs(me["now"] - wall) < YEARS:
                new = took, me["now"] - (wall + took / 2), wall
                best = min(self._samples, default=new)
                if abs(new[1] - best[1]) > (took + best[0]) / 2 + 1:
                    self._samples = []      # one of the clocks was set
                self._samples = [*self._samples[-7:], new]
        if no := got.get("refused"):
            why = no.get("why") if isinstance(no, dict) else None
            if not (isinstance(why, dict) and "en" in why and "fa" in why):
                why = UNKNOWN
            raise NotAnswered(str(no.get("code")), M(
                str(why["en"]), str(why["fa"])))

    def _older(self, version: str) -> Msg:
        return M(f"It runs {version or 'an older version'}. Both servers in "
                 f"one view needs {MIN_VERSION} or newer there.",
                 (f"نسخهٔ {ltr(version)} را اجرا می‌کند. " if version else
                  "نسخهٔ قدیمی‌تری را اجرا می‌کند. ") +
                 f"دیدن هر دو سرور با هم آنجا {ltr(MIN_VERSION)} یا جدیدتر "
                 "می‌خواهد.")

    @staticmethod
    def _asks_version(link: peerapi.Link) -> str:
        try:
            return Other._version(link)
        except PeerError:
            return ""

    @staticmethod
    def _version(link: peerapi.Link) -> str:
        return str(peerapi.call(link, "GET", "version", timeout=5).get(
            "version") or "")[:20]

    def learn(self) -> None:
        """Its version, and so whether it answers. Never raises."""
        link, began = peerapi.link_of(self.state.cfg), time.monotonic()
        if not link:
            return
        try:
            # It has come back from an update, if there was one.
            self.me = {**self.me, "version": self._version(link),
                       "updating": False}
            self.heard = (time.time(), None, None)
        except PeerError as exc:
            now, last = time.time(), self.heard
            since = last[2] if last and last[1] else now
            self.heard = (now, self._why(
                exc, time.monotonic() - began, 5).msg, since)

    def _why(self, exc: Exception, took: float, timeout: float
             ) -> NotAnswered:
        update = self.state.peer_update
        if self.updating or (update and update.pending):
            return NotAnswered("updating", M("It is being updated.",
                                             "دارد به‌روز می‌شود."))
        if isinstance(exc, (peerapi.Refused, sealed.NotSealed)):
            code = "sealed" if isinstance(exc, sealed.NotSealed) else "refused"
            return NotAnswered(code, exc.msg)
        if took >= 0.9 * timeout:
            return NotAnswered("slow", M(
                f"It did not answer in {round(timeout)} seconds.",
                f"در {round(timeout)} ثانیه جواب نداد."))
        # Every account reads this: the reason, and not the address.
        why = re.sub(r"^(cannot reach \S+|the connection to \S+ broke): |"
                     r"^http\S+ |\[Errno -?\d+\] ", "", str(exc))
        why = re.sub(r"https?://[^\s)]+", "the other server", why)
        link = peerapi.link_of(self.state.cfg)
        if link and link.host:
            why = why.replace(link.host, "the other server")
        return NotAnswered("off", M(f"It cannot be reached: {why}",
                                    f"در دسترس نیست: {ltr(why)}"))

    # -- what is asked ----------------------------------------------------------------
    def _watched(self, work: Callable[[], object]):
        """`work()`, and what it says of how the other server is."""
        if self.again_in() and self.why:
            raise self.why
        began = time.monotonic()
        try:
            got = work()
        except NotAnswered as exc:
            if exc.code in ITS_OWN:
                self._failed(exc, began)
            else:
                self._worked()          # it has answered, if with a no
            raise
        self._worked()
        return got

    def rights(self, role: str, user: str, fresh: bool = False) -> str:
        """The role that the account has there."""
        key, now = (role, user), time.monotonic()
        had = self._rights.get(key)
        if had is None or fresh or now - had[0] > RIGHTS_S:
            try:
                got: object = str(self._watched(lambda: self._send(
                    {"do": "hello", "role": role, "user": user},
                    lambda: False))["role"])
            except NotAnswered as exc:
                if exc.code in ITS_OWN:
                    raise
                got = exc
            self._rights = {k: v for k, v in self._rights.items()
                            if now - v[0] < RIGHTS_S}
            had = self._rights[key] = now, got
        if isinstance(had[1], NotAnswered):
            raise had[1]
        return str(had[1])

    def known_rights(self, role: str, user: str) -> str | None:
        """The same without asking; None: that has to be asked."""
        had = self._rights.get((role, user))
        return had[1] if had and isinstance(had[1], str) and (
            time.monotonic() - had[0] <= RIGHTS_S) else None

    def _agree(self, names, role: str, user: str, times: tuple[int, int],
               gone: Callable[[], bool]) -> tuple[agree.Rows, agree.Rows]:
        """(what it says of the disputed addresses, what we say)."""
        how = names.brief() if names.seen_by(role) else None
        if not how or how["loading"] or not how["ok"]:
            return {}, {}
        t0, t1 = times
        now = time.monotonic()
        self._agreed = [a for a in self._agreed if now - a.at < NAMES_S]
        for a in self._agreed:
            # Of a longer time, too: each row says when it was.
            if a.role == role and a.t0 <= t0 and a.t1 >= t1:
                return (agree.within(a.here, t0, t1),
                        agree.within(a.there, t0, t1))
        # A little more on both sides, so that the next minutes need no other;
        # and what the first page asks for is one comparison.
        t0, t1 = min(t0 - 600, t1 - 9 * 3600), t1 + NAMES_S + 60
        asked = {"do": "names", "role": role, "user": user, "t0": t0,
                 "t1": t1, "upto": int(how["ok"])}
        got = self._send(asked, gone).get("names")
        here: agree.Rows = {}
        there: agree.Rows = {}
        if isinstance(got, dict):
            of = max(t0, names.since(role)), t1, int(got["upto"])
            apart = [n for n, (a, b) in enumerate(zip(
                agree.sums(names, *of), got["sums"], strict=True)) if a != b]
            if apart:
                shares = agree.SHARES
                asked["upto"] = of[2]
                many = {"fine": True} if len(apart) > agree.FEW else {}
                more = self._send({**asked, "shares": apart, **many},
                                  gone).get("names") or {}
                if "fine" in more:          # 1.20.0 sends the rows
                    shares = agree.FINE
                    apart = agree.apart(agree.fine(names, *of, apart),
                                        more["fine"])
                    more = self._send({**asked, "shares": apart,
                                       "of": shares}, gone).get("names") or {}
                try:
                    theirs = agree.read_rows(more.get("rows") or {})
                except agree.TooMany:
                    raise NotAnswered("names", NAMES_APART) from None
                here, there = agree.disputed(
                    agree.rows(names, *of, apart, shares), theirs)
        self._agreed = [*self._agreed, Agreed(now, role, t0, t1, here, there)]
        return here, there

    def part(self, q: Question, body: dict, *, role: str, user: str,
             by_user: bool, names, times: tuple[int, int] | None,
             gone: Callable[[], bool],
             progress: Callable[[int, int], None]) -> Got:
        """Its whole part of the answer. NotAnswered or Stopped."""
        return self._watched(lambda: self._part(
            q, body, role, user, by_user, names, times, gone, progress))

    def _part(self, q, body, role, user, by_user, names, times, gone,
              progress) -> Got:
        out, ahead = Got(name=self.name), body.get("ahead", self.ahead)
        lane = q.lane_of(body)
        send = self._send if lane == QUICK else functools.partial(
            self._send_slow, lane == LONG)
        try:
            theirs: agree.Rows = {}
            if times:
                out.disputed, theirs = self._agree(names, role, user, times,
                                                   gone)
            groups = self.state.groups
            asked = {"do": "ask", "q": q.name, "body": body, "role": role,
                     "user": user, "by_user": by_user,
                     "sees": names.seen_by(role), "list": groups.mark,
                     "disputed": theirs, "ahead": ahead}
            try:
                got = send(asked, gone)
            except NotAnswered as exc:
                if exc.code != "list":
                    raise
                got = send({**asked, "groups": groups.each_name()}, gone)
            out.by_user = got.get("by_user") is True
            it = str(got["id"])
            until = time.monotonic() + MOST_S[q.lane_of(body)] + QUEUE_S
            while True:
                if got["first"] != len(out.pieces):
                    raise ValueError
                for piece in got["pieces"]:
                    piece, size = _packed(piece)
                    out.pieces.append(piece)
                    out.size += size
                if out.size > MOST_KEPT or time.monotonic() > until:
                    self._stop(it)
                    raise NotAnswered("late", LATE)
                if got["done"]:
                    break
                n, of = got.get("progress") or (0, 0)
                if 0 <= int(n) < 2**53 and 0 <= int(of) < 2**53:
                    progress(int(n), int(of))
                if gone():
                    self._stop(it)
                    raise Stopped
                more = {"do": "more", "id": it, "next": len(out.pieces)}
                try:
                    got = send(more, gone)
                except NotAnswered as exc:
                    if exc.code != "off":
                        raise
                    got = send(more, gone)      # the line broke: once
                except Stopped:
                    self._stop(it)
                    raise
            if not out.pieces:
                raise ValueError
        except _WRONG:
            raise NotAnswered("failed", NOT_WHOLE) from None
        out.ahead = ahead
        return out

    def _stop(self, it: str) -> None:
        try:
            self._send({"do": "stop", "id": it}, lambda: True, 3)
        except (NotAnswered, Stopped):
            pass            # it notices by itself that nobody asks any more
