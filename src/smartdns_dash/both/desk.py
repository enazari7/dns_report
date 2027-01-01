"""What a page gets that shows both servers.

At once what this server has. The other one's part comes when it comes: the
page asks again and waits here until there is something new. What several
people look at is asked for once and is as good as new for some seconds; what
nobody looks at any more is given up, here and over there.

    state   coming    this server's part; the other's is on its way
            both      the sum
            missing   this server's part; `why` the other's is not there, and
                      since when
            press     this server's part; the other's takes a while, and is
                      asked for when somebody presses for it
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Hashable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..activity.search import low_priority
from ..i18n import M
from . import agree
from .answer import FAILED, Answers
from .ask import ITS_OWN, LINES, Got, Other, pack, unpack
from .lane import Free, Stopped
from .questions import (
    LONG,
    NOT_WHOLE,
    QUICK,
    Ctx,
    NotAnswered,
    Part,
    Question,
)

if TYPE_CHECKING:
    from ..state import AppState

LOOKED_AT_S = 10                # a page that waits asks again before that
FIRST_S = 0.35                  # an answer that is as quick comes whole
OWN_S = 2.0
WAITS_S = 10.0
LONG_WAITS_S = 2.0              # a search says how far it is
SKEW_S = 2
MOST_KEPT = 24
LOOKS_S = 300                   # how it is, for the line on the first page

GIVEN_UP = M("The question was given up.", "سؤال کنار گذاشته شد.")


@dataclass(frozen=True)
class Who:
    role: str
    user: str
    page: str = ""              # the sign-in: whose interest it is
    ip: str = ""


class Reading:
    """One part on its way, for everybody who wants the same."""

    def __init__(self, fresh: float):
        self.fresh = fresh
        self.task: asyncio.Task | None = None
        self.began = time.monotonic()
        self.ended: float | None = None
        self.got: Any = None
        self.exc: BaseException | None = None
        self.progress: tuple[int, int] | None = None
        self.people: dict[str, float] = {}
        self.waiting = 0
        self.cancelled = False
        # Those of the same sum that are on their way: this one does not get
        # old before they are there, and `last` is when the last one was.
        self.beside_of: set[Reading] = set()
        self.last = 0.0

    @property
    def done(self) -> bool:
        return self.ended is not None

    def beside(self, other: Reading) -> None:
        """One that has had its time already is kept no longer for a new one
        beside it: what is done here again and again would keep the other
        server's part for ever."""
        now = time.monotonic()
        for one, its in ((self, other), (other, self)):
            if not its.done and (not one.done
                                 or now - one.ended <= one.fresh):
                one.beside_of.add(its)

    def went(self, done: int, of: int) -> None:
        self.progress = done, of

    def gone(self) -> bool:
        """Asked from its thread. Is there nobody any more?"""
        return self.cancelled or not self.waiting and all(
            time.monotonic() - t > LOOKED_AT_S
            for t in list(self.people.values()))

    def stale(self) -> bool:
        if not self.done or self.exc:
            return self.done and time.monotonic() - self.ended > 2
        for r in [r for r in self.beside_of if r.done or r.cancelled]:
            self.beside_of.discard(r)
            if not r.exc and not r.cancelled:
                self.last = max(self.last, r.ended)
        return not self.beside_of and time.monotonic() - max(
            self.last, self.ended) > self.fresh


def _parts(readings: list[Reading]) -> list[Part]:
    """This server's comes first."""
    return [Part(g.name, i == 0, g.pieces, g.ahead, g.by_user, unpack)
            for i, g in enumerate(r.got for r in readings)]


class Both:
    """One per dashboard, on its event loop."""

    def __init__(self, state: AppState, answers: Answers):
        self.state, self.answers = state, answers
        self.other = Other(state)
        # One heavy one at a time is worked out over there.
        self._asking = ThreadPoolExecutor(3, "both-ask", low_priority)
        # What takes a moment does not wait for what takes a minute.
        self._asking_quick = ThreadPoolExecutor(3, "both-ask-quick",
                                                low_priority)
        # Searches wait for each other, and nothing short waits for them: one
        # line to the other server is always left (ask.LINES).
        self._asking_long = ThreadPoolExecutor(LINES - 1, "both-ask-long",
                                               low_priority)
        self._joining = ThreadPoolExecutor(2, "both-join", low_priority)
        self._look_at = 0.0
        self._readings: dict[Hashable, Reading] = {}
        self._joined: dict[Hashable, tuple[Reading, Reading | None, dict]] = {}

    # -- readings ------------------------------------------------------------------
    def _reading(self, key: Hashable, who: Who, fresh: float,
                 pool: ThreadPoolExecutor, work: Callable[[Reading], Any]
                 ) -> Reading:
        now = time.monotonic()
        self._sweep()
        it = self._readings.get(key)
        if it is None:
            done = [k for k, r in self._readings.items()
                    if r.done and all(x.done for x in r.beside_of)]
            for k in done[:max(0, len(self._readings) - MOST_KEPT)]:
                del self._readings[k]
            it = self._readings[key] = Reading(fresh)
            it.people[who.page] = now
            it.task = asyncio.create_task(self._run(it, pool, work))
        it.people[who.page] = now
        return it

    def _sweep(self) -> None:
        """What is old is kept no longer, whether or not somebody asks."""
        for k in [k for k, r in self._readings.items()
                  if r.stale() or r.cancelled]:
            del self._readings[k]
        self._joined = {k: v for k, v in self._joined.items()
                        if not any(r and r.stale() for r in v[:2])}

    async def _run(self, it: Reading, pool: ThreadPoolExecutor,
                   work: Callable[[Reading], Any]) -> None:
        try:
            it.got = await asyncio.get_running_loop().run_in_executor(
                pool, work, it)
        except asyncio.CancelledError:
            it.exc = Stopped()
            raise
        except Exception as exc:
            it.exc = exc
        finally:
            it.ended = time.monotonic()
            asyncio.get_running_loop().call_later(it.fresh + 1, self._sweep)

    @staticmethod
    async def _wait(it: Reading, seconds: float) -> None:
        if it.done or it.task is None:
            return
        it.waiting += 1
        try:
            await asyncio.wait([it.task], timeout=seconds)
        finally:
            it.waiting -= 1
            for k in it.people:         # they had no chance to ask again
                it.people[k] = time.monotonic()

    async def _wait_any(self, of: list[Reading | None], seconds: float
                        ) -> None:
        """Until one of those that are not there yet has arrived."""
        tasks = [asyncio.ensure_future(self._wait(r, seconds))
                 for r in of if r and not r.done]
        if tasks:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            await asyncio.sleep(0)

    # -- the two parts --------------------------------------------------------------
    def _own(self, q: Question, body: dict, key: tuple, who: Who,
             by_user: bool, disputed: agree.Rows) -> Reading:
        def work(it: Reading) -> Got:
            out = Got(name=self.state.cfg.display_name, by_user=by_user)
            self.answers.read(
                q, body, role=who.role, user=who.user, by_user=by_user,
                names=agree.beside(self.state.names, disputed),
                groups=self.state.groups, here=True, cancelled=it.gone,
                put=lambda piece: out.pieces.append(pack(piece)),
                progress=it.went)
            return out
        done = self.state.store.audits if q.acts else 0
        return self._reading(("own", *key, agree.mark(disputed), done), who,
                             q.fresh, self.answers.pool(q, body), work)

    def _theirs(self, q: Question, body: dict, key: tuple, who: Who,
                by_user: bool, ctx: Ctx) -> Reading:
        other = self.other

        def work(it: Reading) -> Got:
            # Its own look at the account comes first: what somebody else has
            # asked is for those who may see the same.
            other.rights(who.role, who.user)
            return other.part(
                q, body, role=who.role, user=who.user, by_user=by_user,
                names=self.state.names, times=q.times(ctx, body)
                if self.state.names.seen_by(who.role) else None,
                gone=it.gone, progress=it.went)
        return self._reading(
            ("theirs", *key), who, q.fresh, {
                LONG: self._asking_long, QUICK: self._asking_quick}.get(
                    q.lane_of(body), self._asking), work)

    def ctx(self, who: Who, by_user: bool) -> Ctx:
        """For what is quick, and for putting the parts together."""
        return Ctx(self.state, self.answers.reads, who.role, who.user,
                   by_user, self.state.names, self.state.groups, time.time(),
                   Free(lambda: False, 60))

    async def view(self, q: Question, body: dict, who: Who, *,
                   wait: bool = False, press: bool = False) -> dict:
        """`body` is checked (q.clean). `wait`: the page has this server's
        part, or an older sum, and is here for the new one."""
        out, said, _, _ = await self._look(q, body, who, wait, press)
        return {**out, "both": said}

    async def file(self, q: Question, body: dict, who: Who,
                   left: Callable[[], Awaitable[bool]]
                   ) -> tuple[str, Iterator[str], dict]:
        """(its name, its text, how the two are). What the page has waited
        for is there already. `left`: has the browser gone?"""
        assert q.file
        while True:
            _, said, ctx, readings = await self._look(q, body, who, True,
                                                      True)
            if said["own"] and said["state"] != "coming":
                break
            if await left():
                raise Stopped
        parts = _parts(readings)
        missing = [] if said["state"] == "both" else [
            f"{said['there'] or 'The other server'} is missing here: "
            + (said["why"]["en"] if said["why"] else "it was not asked")]
        name, text = await asyncio.get_running_loop().run_in_executor(
            self._joining, q.file, ctx, body, parts, missing)
        return name, text, said

    async def next_of(self, text: Iterator[str]) -> str | None:
        return await asyncio.get_running_loop().run_in_executor(
            self._joining, next, text, None)

    async def _look(self, q: Question, body: dict, who: Who, wait: bool,
                    press: bool) -> tuple[dict, dict, Ctx, list[Reading]]:
        """(the answer, what is said of it, and what it is made of)."""
        loop = asyncio.get_running_loop()
        by_user = await asyncio.to_thread(self.answers.counts_users, who.role)
        ctx = self.ctx(who, by_user)
        if why := q.may(ctx):
            raise NotAnswered("role", why)
        key = (q.name, json.dumps(body, sort_keys=True), by_user, who.role,
               who.user if q.says else "")
        other = self.other
        theirs, state, why = None, "missing", None
        if other.paired:
            role = other.known_rights(who.role, who.user)
            if role is None and not other.again_in():
                # Not of the page's business: it takes one short question.
                looks = self._reading(
                    ("rights", who.role, who.user), who, 1,
                    self._asking_quick,
                    lambda it: other.rights(who.role, who.user))
                await self._wait(looks, WAITS_S if wait else FIRST_S)
                role = other.known_rights(who.role, who.user)
                if role is None:
                    exc = looks.exc
                    why = exc if isinstance(exc, NotAnswered) else None
                    state = "missing" if looks.done else "coming"
            if role is not None:
                theirs_key = (*key, role, self.state.groups.mark,
                              other.pairing)
                had = self._readings.get(("theirs", *theirs_key))
                dear = q.dear(body)
                if other.again_in() and other.why:
                    state, why = "missing", other.why
                elif dear and not press and (had is None or had.stale()):
                    state = "press"
                else:
                    theirs = self._theirs(q, body, theirs_key, who, by_user,
                                          ctx)
                    state = "coming"
            elif why is None and other.why:
                state, why = "missing", other.why
        else:
            why = NotAnswered("off", M("The two servers are not paired.",
                                       "دو سرور جفت نشده‌اند."))
        # With what the other one says of addresses in dispute, if that is
        # known: the part without it is of no use any more then.
        got = theirs.got if theirs and theirs.done and not theirs.exc else None
        apart = got.disputed if got else {}
        own = self._own(q, body, key, who, by_user, apart)
        if theirs:
            own.beside(theirs)
        if wait:
            await self._wait_any([own, theirs], LONG_WAITS_S if
                                 q.lane_of(body) == LONG else WAITS_S)
        else:
            await self._wait(own, OWN_S)
            if theirs and own.done:
                await self._wait(theirs, FIRST_S)
        if own.exc:
            raise own.exc
        if theirs and theirs.done:
            if theirs.exc:
                state, theirs, exc = "missing", None, theirs.exc
                why = exc if isinstance(exc, NotAnswered) else NotAnswered(
                    "failed", GIVEN_UP if isinstance(exc, Stopped)
                    else FAILED)
            elif own.done:
                if theirs.got.disputed != apart:
                    own = self._own(q, body, key, who, by_user,
                                    theirs.got.disputed)
                    own.beside(theirs)
                    await self._wait(own, WAITS_S)
                    if own.exc:
                        raise own.exc
                if own.done:
                    state = "both"
        out: dict = {}
        readings: list[Reading] = []
        if own.done:
            both = theirs if state == "both" else None
            try:
                out = await self._join(loop, q, body, key, ctx, own, both)
            except Exception as exc:
                if both is None:
                    raise
                # Whatever came from over there: this server's part stays.
                print(f"both servers: {q.name}: its answer cannot be used: "
                      f"{type(exc).__name__}", flush=True)
                why = both.exc = NotAnswered("failed", NOT_WHOLE)
                state, theirs, both = "missing", None, None
                out = await self._join(loop, q, body, key, ctx, own, None)
            readings = [own, both] if both else [own]
        return out, self._said(q, body, state, why, own, theirs, by_user
                               ), ctx, readings

    async def _join(self, loop, q: Question, body: dict, key: tuple, ctx: Ctx,
                    own: Reading, theirs: Reading | None) -> dict:
        had = self._joined.get(key)
        if had and had[0] is own and had[1] is theirs:
            return had[2]
        parts = _parts([r for r in (own, theirs) if r is not None])
        got = await loop.run_in_executor(
            self._joining, lambda: q.join(ctx, body, parts))
        self._joined[key] = own, theirs, got
        return got

    def _said(self, q: Question, body: dict, state: str, why: NotAnswered | None,
              own: Reading, theirs: Reading | None, by_user: bool) -> dict:
        other = self.other
        its = why is not None and why.code in ITS_OWN
        ahead = other.ahead
        if q.pages and state == "both":
            # The next page has the same clock: a row is on one of them.
            body = {**body, "ahead": theirs.got.ahead}
        return {
            "state": state, "q": body, "here": self.state.cfg.display_name,
            "there": other.name, "own": own.done,
            "why": why.msg if why else None, "code": why.code if why else "",
            "since": other.since if its else None,
            "ok_at": other.ok_at if its else None,
            "again": round(other.again_in()) if its else None,
            "ahead": ahead if abs(ahead) > SKEW_S else 0,
            # Groups are counted by this server's list.
            "lists": other.me.get("list") in (None, self.state.groups.mark),
            # It says no names to this role, or shows addresses: its part is
            # of addresses.
            "names": not (by_user and state == "both"
                          and not theirs.got.by_user),
            "disputed": len(theirs.got.disputed) if state == "both" else 0,
            "progress": {
                "here": None if own.done else own.progress,
                "there": theirs.progress if theirs and not theirs.done
                else None},
            }

    def waits(self, q: Question, body: dict, who: Who) -> bool:
        """Has this page asked for it already?"""
        text = json.dumps(body, sort_keys=True)
        return any(key[1:3] == (q.name, text) and who.page in it.people
                   and not it.stale() and not it.cancelled
                   for key, it in self._readings.items())

    def again(self) -> None:
        """Somebody pressed "try again": what has failed counts no more."""
        self.other.try_now()
        for k in [k for k, r in self._readings.items() if r.done and r.exc]:
            del self._readings[k]

    def stop(self, q: Question, body: dict, who: Who) -> int:
        """This page does not wait any more. What nobody else waits for ends
        on both servers."""
        text, n = json.dumps(body, sort_keys=True), 0
        for key, it in self._readings.items():
            if key[1:3] == (q.name, text) and not it.done:
                it.people.pop(who.page, None)
                if not it.people:
                    it.cancelled = True
                    n += 1
        return n

    def version(self) -> str:
        """What runs over there, as far as anybody has heard."""
        return str(self.other.me.get("version") or (
            self.state.last_peer_test() or {}).get("version") or "")

    def look(self) -> bool:
        """Somebody has the page open, and nothing was heard of the other
        one for a while: it is asked for its version. True: that is on its
        way."""
        now, o = time.monotonic(), self.other
        if now < self._look_at or time.time() - max(
                o.ok_at or 0, o.failed_at or 0) < LOOKS_S:
            return False
        self._look_at = now + LOOKS_S
        self._asking_quick.submit(self.other.learn)
        return True

    def how(self) -> dict:
        """The pair, for the line on the first page. Nothing is asked: it is
        what the last question of any kind has said, the synchronisation's
        and a test's too. Blocking: it reads the list."""
        o, state = self.other, self.state
        test = state.last_peer_test() or {}
        same = state.same.view() if state.same else {
            "ok_at": None, "error": None, "parts": []}
        on = [p for p in same["parts"] if p["on"]]
        # (when, why it did not answer, since when): the last word counts.
        news = [(o.ok_at, None, None), (same["ok_at"], None, None)]
        if o.why:
            news.append((o.failed_at, o.why.msg, o.since))
        if o.heard:
            news.append(o.heard)
        if test:
            news.append((test["ts"], None, None) if test.get("ok") else (
                test["ts"], test.get("reason"), test["ts"]))
        if on and same["error"]:            # it is asked every few seconds
            news.append((time.time(), same["error"], None))
        news = [n for n in news if n[0]]
        ok_at = max((n[0] for n in news if n[1] is None), default=None)
        _, why, since = max(news, key=lambda n: n[0],
                            default=(None, None, None))
        lists = state.last_comparison() or {}
        lists = lists if lists.get("ts") else lists.get("auto") or {}
        known = lists.get("ts") and not lists.get("stale") and \
            not lists.get("unknown")
        return {
            "name": o.name, "ok_at": ok_at, "since": since, "why": why,
            # It answers, and says that it does not show its data here.
            "closed": bool(why and o.why and why is o.why.msg
                           and o.why.code == "closed"),
            "updating": o.updating,
            # None: the list was not compared, or no part goes over.
            "list_same": bool(lists.get("in_sync")) if known else None,
            "same": None if not on else sum(
                p["state"] == "same" for p in on), "parts": len(on)}

    def shutdown(self) -> None:
        for it in self._readings.values():
            it.cancelled = True
        for pool in (self._asking, self._asking_quick, self._asking_long,
                     self._joining):
            pool.shutdown(wait=False, cancel_futures=True)
