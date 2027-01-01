"""The side that is asked, and the reading of this server's own part.

What comes over the sealed line (sealed.py, `what`: "both") is one of

    hello   how this server is, and what the account may see here
    names   what is known of the users of a time (agree.py)
    ask     a question of a page: {id}, and what there is of the answer
    more    the next pieces; waits a moment for them
    stop    nobody waits for it any more

The role that the other dashboard says is not taken as it comes: an account
that this server knows has no more rights than it has here, and none if it is
switched off here. A reading that is not asked after for GONE_S is ended.
"""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException

from .. import __version__, names_api, update, users
from ..activity.search import BadQuery, low_priority
from ..activity.store import day_of
from ..games import Groups
from ..i18n import M
from ..reads import BadArgument, Reads
from . import agree
from .lane import Free, Lane, Stopped, Turn
from .questions import (
    BUSY,
    LOGS,
    LONG,
    MOST_S,
    NO_HISTORY,
    PAGES,
    QUICK,
    Book,
    Ctx,
    NotAnswered,
    Question,
    lesser,
    pieces_of,
)

if TYPE_CHECKING:
    from ..state import AppState

PROTOCOL = 1
GONE_S = 12                     # nobody has asked for more
AT_ONCE = 8                     # readings for the other server
AHEAD = 5                       # pieces that wait to be fetched
GATHERS_S = 0.3                 # for more of them, once there is one
MOST_GIVEN = 2_500_000          # characters of them in one answer, about
MOST_PIECE = 7_500_000          # of one: sealed.py takes no more at once
WAIT_S = 2.0
FIRST_S = 1.0
MOST_AUDIT = 2000
DAY = 86400

CLOSED = M("Its admin does not let this dashboard show its data (Settings, "
           "The other server, over there).",
           "مدیر آن اجازه نداده این داشبورد داده‌هایش را نشان دهد (تنظیمات، "
           "سرور دیگر، روی همان سرور).")
ACCOUNT_OFF = M("Your account is switched off there.",
                "حساب تو روی آن سرور خاموش است.")
NOT_ALLOWED = M("Your account may not see this there.",
                "حساب تو اجازهٔ دیدن این را روی آن سرور ندارد.")
UNKNOWN = M("It does not know this question: it runs another version.",
            "این سؤال را نمی‌شناسد: نسخهٔ دیگری دارد.")
LATE = M("It took too long there. Choose a shorter time.",
         "آنجا خیلی طول کشید. بازهٔ کوتاه‌تری انتخاب کن.")
FAILED = M("It could not work it out. Its own log says why.",
           "نتوانست حسابش کند. دلیلش در لاگ خودش است.")
TOO_MUCH = M("That is too much for one answer. Choose a shorter time.",
             "این برای یک جواب زیاد است. بازهٔ کوتاه‌تری انتخاب کن.")
ENDED = M("The question was given up there.", "سؤال آنجا کنار گذاشته شد.")


def why_not(exc: Exception) -> NotAnswered:
    """What came of a reading that gave nothing, in words for the page."""
    if isinstance(exc, NotAnswered):
        return exc
    if isinstance(exc, Stopped):
        return NotAnswered("late", LATE) if exc.late else NotAnswered(
            "gone", ENDED)
    if isinstance(exc, (BadQuery, BadArgument)):
        return NotAnswered("asked", exc.msg)
    if isinstance(exc, HTTPException):
        said = exc.detail
        return NotAnswered("asked", said if isinstance(said, dict)
                           else M(str(said), str(said)))
    print(f"both servers: a question failed: {type(exc).__name__}",
          flush=True)
    return NotAnswered("failed", FAILED)


class Reading:
    """One question that is being worked out for the other server."""

    def __init__(self) -> None:
        self.id = secrets.token_hex(8)
        self.cond = threading.Condition()
        self.pieces: dict[int, tuple[int, dict]] = {}   # with its length
        self.made = 0
        # All of it is given: it is kept in case that answer got lost.
        self.over = False
        self.done = False
        self.why: NotAnswered | None = None
        self.progress: tuple[int, int] | None = None
        self.asked = time.monotonic()
        self.cancelled = False

    def gone(self) -> bool:
        return self.cancelled or time.monotonic() - self.asked > GONE_S

    def _full(self) -> bool:
        return len(self.pieces) >= AHEAD or sum(
            n for n, _ in self.pieces.values()) >= MOST_GIVEN

    def put(self, piece: dict) -> None:
        size = len(json.dumps(piece, separators=(",", ":"), default=list))
        if size > MOST_PIECE:
            raise NotAnswered("much", TOO_MUCH)
        with self.cond:
            while self._full() and not self.gone():
                self.cond.wait(0.5)
            self.pieces[self.made] = size, piece
            self.made += 1
            self.cond.notify_all()

    def ends(self, why: NotAnswered | None = None) -> None:
        with self.cond:
            self.done, self.why = True, why
            self.cond.notify_all()

    def give(self, first: int, wait: float) -> dict:
        """The pieces from `first` on. Those before it have arrived. What is
        ready soon after the first one goes with it: a request for each would
        use up what the other server may ask in a minute."""
        until = time.monotonic() + wait
        with self.cond:
            self.asked = time.monotonic()
            for n in [n for n in self.pieces if n < first]:
                del self.pieces[n]
            self.cond.notify_all()
            while not self.pieces and not self.done:
                left = until - time.monotonic()
                if left <= 0:
                    break
                self.cond.wait(left)
            self.cond.wait_for(lambda: self.done or self._full()
                               or self.cancelled, max(0, min(
                                   GATHERS_S, until - time.monotonic())))
            self.asked = time.monotonic()
            got, size = [], 0
            for n in sorted(self.pieces):
                if got and size + self.pieces[n][0] > MOST_GIVEN:
                    break
                size += self.pieces[n][0]
                got.append(self.pieces[n][1])
            out: dict = {"id": self.id, "first": first, "pieces": got,
                         "progress": self.progress,
                         "done": self.done and first + len(got) == self.made}
            if self.why and out["done"]:
                out["refused"] = {"code": self.why.code, "why": self.why.msg}
            self.over = self.over or out["done"]
            return out


class Answers:
    """One per dashboard. `hear` blocks: from a thread."""

    def __init__(self, state: AppState, reads: Reads, book: Book,
                 shown: Callable[[str, str, Any], Any]):
        """`shown(role, kind, data)`: what a role sees of a text."""
        self.state, self.reads, self.book = state, reads, book
        self.shown = shown
        self.lane = Lane()
        self._quick = ThreadPoolExecutor(3, "both-quick", low_priority)
        self._slow = ThreadPoolExecutor(4, "both-slow", low_priority)
        # Their own: they wait for each other, and nobody waits for them.
        self._long = ThreadPoolExecutor(4, "both-long", low_priority)
        self._lock = threading.Lock()
        self._open: dict[str, Reading] = {}
        self._theirs: Groups | None = None      # another list than ours
        self._timer: threading.Timer | None = None
        self._updating = (0.0, False)
        self._said_today: set[tuple[str, str, str, str]] = set()
        self.stopping = False

    # -- reading, for whoever ------------------------------------------------
    def pool(self, q: Question, body: dict) -> ThreadPoolExecutor:
        return {QUICK: self._quick, LONG: self._long}.get(
            q.lane_of(body), self._slow)

    def read(self, q: Question, body: dict, *, role: str, user: str,
             by_user: bool, names, groups: Groups, here: bool,
             cancelled: Callable[[], bool], put: Callable[[dict], None],
             progress: Callable[[int, int], None], ahead: float = 0
             ) -> None:
        """Every piece of this server's part to `put`; it may raise anything.
        In a thread of pool()."""
        def off() -> bool:
            return self.stopping or cancelled()

        lane, history = q.lane_of(body), self.state.store
        # On its own page that is a notice; in a sum it would be a nothing
        # that nobody sees. The logs (LONG) are not made of it.
        strict = not here and lane != LONG

        def whole(had: int) -> None:
            if strict and history.unread() != had:
                raise NotAnswered("history", NO_HISTORY)

        def work(turn: Turn) -> None:
            had = history.unread()
            ctx = Ctx(self.state, self.reads, role, user, by_user, names,
                      groups, time.time(), turn, here, ahead, progress)
            ctx.shown = lambda kind, data: self.shown(role, kind, data)
            if why := q.may(ctx):
                raise NotAnswered("role", why)
            for piece in pieces_of(q.read(ctx, body)):
                turn.check()
                whole(had)
                put(piece)
            turn.check()
            whole(had)
        if lane == QUICK:
            work(Free(off, MOST_S[QUICK]))
        else:
            with self.lane.turn(off, MOST_S[lane], lane == LONG) as turn:
                work(turn)

    def counts_users(self, role: str, wanted: bool = True) -> bool:
        how = names_api.brief(self.state.names, role)
        return bool(wanted and how and how["first"])

    # -- what this server is ----------------------------------------------------
    def me(self) -> dict:
        now = time.time()
        if now - self._updating[0] > 5:
            run = update.last_run(self.state.cfg)
            self._updating = now, bool(run and run["running"])
        return {"version": __version__, "name": self.state.cfg.display_name,
                "now": now, "list": self.state.groups.mark,
                "allows": self.state.cfg.peer_accept_view,
                "updating": self._updating[1]}

    def role(self, said: dict) -> tuple[str, str]:
        """(role, account) as they count here; or NotAnswered."""
        role, user = said.get("role"), said.get("user")
        if role not in users.ROLES or not isinstance(user, str) or not (
                0 < len(user) <= 200):
            raise NotAnswered("role", NOT_ALLOWED)
        people = self.state.people
        mine = people.find(user) if people else None
        if mine is None:
            return role, user
        if mine["disabled"]:
            raise NotAnswered("account", ACCOUNT_OFF)
        got = lesser(role, mine["role"])
        if got is None:
            raise NotAnswered("role", NOT_ALLOWED)
        return got, user

    # -- what the other server asks ---------------------------------------------
    def hear(self, said: dict, by: str, ip: str = "") -> dict:
        """`by`: the other server's name, for the audit log."""
        try:
            got = self._hear(said, by, ip)
        except NotAnswered as exc:
            got = {"refused": {"code": exc.code, "why": exc.msg}}
        except (ValueError, TypeError, KeyError, AttributeError,
                OverflowError):
            got = {"refused": {"code": "question", "why": UNKNOWN}}
        return {"both": PROTOCOL, "me": self.me(), **got}

    def _hear(self, said: dict, by: str, ip: str) -> dict:
        do = said.get("do")
        if do in ("more", "stop"):
            with self._lock:
                it = self._open.get(str(said.get("id")))
            if it is None:
                if do == "stop":
                    return {}
                raise NotAnswered("gone", ENDED)
            closed = not self.state.cfg.peer_accept_view
            if do == "stop" or closed:
                it.cancelled = True
                self._forget(it)
                if closed:              # switched off in the middle of it
                    raise NotAnswered("closed", CLOSED)
                return {}
            return self._given(it, int(said["next"]), WAIT_S)
        if not self.state.cfg.peer_accept_view:
            raise NotAnswered("closed", CLOSED)
        role, user = self.role(said)
        if do == "hello":
            return {"role": role}
        if do == "names":
            return self._names(role, said)
        if do != "ask":
            raise NotAnswered("question", UNKNOWN)
        q = self.book.all.get(str(said.get("q")))
        if q is None:
            raise NotAnswered("question", UNKNOWN)
        if role not in q.who:
            self._say(q, None, said, user, by, ip, "refused")
            raise NotAnswered("role", NOT_ALLOWED)
        groups = self._groups(said)
        ahead = max(-DAY, min(float(said.get("ahead") or 0), DAY))
        body = said.get("body")
        if not isinstance(body, dict):
            raise ValueError
        with self._lock:
            self._sweep()
            if sum(not it.over for it in self._open.values()) >= AT_ONCE:
                raise NotAnswered("busy", BUSY)
            it = Reading()
            self._open[it.id] = it
            self._look_again()
        sees = said.get("sees") is True and self.state.names.seen_by(role)
        names = agree.beside(
            self.state.names, agree.read_rows(said.get("disputed") or {})
        ) if sees else agree.unseen(self.state.names)
        by_user = sees and self.counts_users(role, said.get("by_user"
                                                            ) is True)
        try:
            body = q.clean(body)
            self._say(q, body, said, user, by, ip, "applied", names, role,
                      groups)
        except Exception as exc:
            self._forget(it)
            raise why_not(exc) from None

        def went(done: int, of: int) -> None:
            it.progress = done, of

        def work() -> None:
            try:
                self.read(q, body, role=role, user=user, by_user=by_user,
                          names=names, groups=groups, here=False,
                          cancelled=it.gone, put=it.put, progress=went,
                          ahead=ahead)
                it.ends()
            except Exception as exc:
                it.ends(why_not(exc))
        self.pool(q, body).submit(work)
        return {**self._given(it, 0, FIRST_S), "by_user": by_user}

    def _given(self, it: Reading, first: int, wait: float) -> dict:
        got = it.give(first, wait)
        if got["done"] and not got["pieces"]:
            self._forget(it)
        return got

    def _forget(self, it: Reading) -> None:
        with self._lock:
            self._open.pop(it.id, None)

    def _look_again(self) -> None:
        """What nobody fetches does not stay until the next question."""
        if self._timer is None and not self.stopping:
            self._timer = threading.Timer(GONE_S + 1, self._tick)
            self._timer.daemon = True
            self._timer.start()

    def _tick(self) -> None:
        with self._lock:
            self._timer = None
            self._sweep()
            if self._open:
                self._look_again()

    def _sweep(self) -> None:
        for k in [k for k, it in self._open.items() if it.gone()]:
            del self._open[k]
        for k in [k for k, it in self._open.items() if it.over][:-AT_ONCE]:
            del self._open[k]

    def _groups(self, said: dict) -> Groups:
        """The groups are those of the server whose page it is."""
        ours = self.state.groups
        if said.get("list") == ours.mark:
            return ours
        if isinstance(sent := said.get("groups"), dict):
            self._theirs = Groups.sent(sent)
        if self._theirs is None or self._theirs.mark != said.get("list"):
            raise NotAnswered("list", UNKNOWN)
        return self._theirs

    def _names(self, role: str, said: dict) -> dict:
        """What is known of the users of a time: who asks may see them."""
        names = self.state.names
        how = names.brief() if names.seen_by(role) else None
        if not how or how["loading"] or not how["ok"]:
            return {"names": None}
        t0, t1 = max(int(said["t0"]), names.since(role)), int(said["t1"])
        upto = int(min(how["ok"], float(said["upto"])))
        only, of = said.get("shares"), (names, t0, t1, upto)
        # 1.20.0 knows neither "fine" nor "of": it is given the rows at once.
        got = {"sums": agree.sums(*of)} if only is None else \
            {"fine": agree.fine(*of, only)} if said.get("fine") is True else \
            {"rows": agree.rows(*of, only, agree.FINE if said.get("of")
                                == agree.FINE else agree.SHARES)}
        return {"names": {"upto": upto, **got}}

    def _say(self, q: Question, body: dict | None, said: dict, user: str,
             by: str, ip: str, outcome: str, names=None, role: str = "",
             groups: Groups | None = None) -> None:
        """What is in the audit log of the server whose page it is, is in
        this one's, too."""
        if q.says is None:
            return
        if q.daily and outcome == "applied":
            it = (user, by, q.name, day_of(time.time()))
            if it in self._said_today:
                return
            self._said_today = {x for x in self._said_today
                                if x[3] == it[3]} | {it}
        action, what = "logs", q.name
        if body is not None and groups is not None:
            action, what = q.says(Ctx(
                self.state, self.reads, role, user, False, names, groups,
                time.time(), Free(lambda: False, 10), False), body)
        self.state.store.audit(user, action, outcome, what[:255],
                               actor_ip=ip,
                               detail=f"from {by}: {what}"[:MOST_AUDIT])

    def stop(self) -> None:
        self.stopping = True
        if self._timer:
            self._timer.cancel()
        for pool in (self._quick, self._slow, self._long):
            pool.shutdown(wait=False, cancel_futures=True)


__all__ = ["LOGS", "PAGES", "Answers", "Reading"]
