"""One after the other: the DNS services of the two servers of a pair never
restart at the same time by a click here, and the second one only after the
first is known to answer again.

A change of the domain list restarts dnsdist and sniproxy, and for about a
minute a server may answer wrongly. Users have both servers, so one of the
two is no matter, and both at once is nobody's DNS. So whoever changes a list
on the other server, or on both:

    1. asks for the turn. While one of the two has it, the other one writes
       no list of its own; of two that ask at the same moment one gets it.
    2. waits until the last restart of the server that stays is WAIT_S ago,
       and looks whether its DNS answers.
    3. changes the first one, looks whether DNS answers there, waits WAIT_S,
       looks again, and only then changes the second.

A change of this server's list alone restarts its services as well, so it
takes the turn too, and is not made within WAIT_S after a restart of the
other one (for_one). Only what may repair this server is never held up.

What goes wrong ends it there: the server that was not reached yet is left
alone. The steps are kept (Job), so the page can show them while they run,
and a dashboard that is started again in between can say how far it was.

Another version, or SSH: that server cannot be asked how it is, so its DNS is
asked from here, and there is no turn.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from typing import TYPE_CHECKING

from . import peerapi
from .i18n import M, Msg, fa, ltr
from .settings import SettingsError
from .sources import dnsdist as dd
from .sources import domains as dom
from .sources.peer import PeerError

if TYPE_CHECKING:
    from .state import AppState

WAIT_S = 180                    # between the restarts of the two
DNS_S = 90                      # so long DNS may take to answer again
LOOK_S = 3                      # between two looks at it
LOST_S = 60                     # so long the other server may not answer
MOST_S = 1200                   # for all the waiting of one step
HOLD_S = 1200                   # a turn that nobody gives back
ANSWER_S = 1.5                  # a request waits so long for the end of it
CALL_S = 20                     # for one answer of the other server
ONE_S = 6                       # the same, before a change of this one alone
GIVE_BACK_S = (5, 15, 30, 60)   # the turn, when it could not be given back

STEPS: dict[str, tuple[Callable[[str, str], Msg], ...]] = {
    "check": (lambda a, b: M("Both servers are ready",
                             "هر دو سرور آماده‌اند"),),
    "wait-here": (lambda a, b: M(
        f"3 minutes since the last restart on {a}",
        f"۳ دقیقه از آخرین راه‌اندازی {ltr(a)} گذشته"),),
    "wait-before": (lambda a, b: M(
        f"3 minutes since the last restart on {b}",
        f"۳ دقیقه از آخرین راه‌اندازی {ltr(b)} گذشته"),),
    "there": (lambda a, b: M(f"{b}: list written, services restarted",
                             f"{ltr(b)}: لیست نوشته و سرویس‌ها دوباره "
                             "راه‌اندازی شد"),),
    "there-dns": (lambda a, b: M(f"{b}: DNS answers",
                                 f"{ltr(b)}: DNS جواب می‌دهد"),),
    "wait-there": (lambda a, b: M(f"3 minutes with {b} running",
                                  f"۳ دقیقه کار کردن {ltr(b)}"),),
    "here": (lambda a, b: M(f"{a}: list written, services restarted",
                            f"{ltr(a)}: لیست نوشته و سرویس‌ها دوباره "
                            "راه‌اندازی شد"),),
    "here-dns": (lambda a, b: M(f"{a}: DNS answers",
                                f"{ltr(a)}: DNS جواب می‌دهد"),),
}
WAYS = {"both": ("check", "wait-here", "there", "there-dns", "wait-there",
                 "here", "here-dns"),
        "push": ("check", "wait-here", "there", "there-dns"),
        "pull": ("check", "wait-before", "here", "here-dns")}
# What needs nobody's DNS: the same active names, so nothing restarts.
QUIET = ("check", "there", "here")


class Stopped(SettingsError):
    """It ends here, and what comes after this step is not done."""


def _no_dns(name: str, got: dict) -> Stopped:
    why = got.get("why") or NO_ANSWER
    if got.get("unit"):
        return Stopped(f"{name} does not work as it should: {why['en']}",
                       f"{ltr(name)} درست کار نمی‌کند: {why['fa']}")
    return Stopped(f"DNS on {name} does not answer as it should: "
                   f"{why['en']}",
                   f"DNS سرور {ltr(name)} درست جواب نمی‌دهد: {why['fa']}")


class Job:
    """What runs, step by step. In a file, so that a restart of the dashboard
    does not make it unknown."""

    def __init__(self, path: str, names: tuple[str, str]):
        self.path, self.names = path, names
        self._lock = threading.Lock()
        self.data: dict | None = self._read()

    def _read(self) -> dict | None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                got = json.load(fh)
            return got if isinstance(got.get("steps"), list) else None
        except (OSError, ValueError, AttributeError):
            return None

    def _keep(self) -> None:
        tmp = self.path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with open(fd, "w", encoding="utf-8") as fh:
                json.dump({k: v for k, v in (self.data or {}).items()
                           if k != "result"}, fh)
            os.replace(tmp, self.path)
        except OSError as exc:
            print(f"could not keep how the change goes: {exc}", flush=True)

    def begin(self, way: str, quiet: bool, target: str, by: str,
              names: tuple[str, str] | None = None) -> None:
        """`names`: as the two are called now."""
        with self._lock:
            self.names = names or self.names
            self.data = {
                "id": secrets.token_hex(8), "way": way, "target": target,
                "by": by, "ts": time.time(), "running": True, "ok": None,
                "error": None, "token": "", "steps": [
                    {"id": s, "title": STEPS[s][0](*self.names),
                     "state": "waits", "until": None, "note": None}
                    for s in WAYS[way] if not quiet or s in QUIET]}
            self._keep()

    def _step(self, which: str) -> dict:
        return next((s for s in (self.data or {"steps": ()})["steps"]
                     if s["id"] == which), {})

    def at(self, which: str, until: float | None = None,
           note: Msg | None = None) -> None:
        """This one now; those before it are done."""
        with self._lock:
            for s in self.data["steps"]:
                if s["id"] == which:
                    break
                if s["state"] in ("waits", "now"):
                    s.update(state="done", until=None)
            s = self._step(which)
            new = {"state": "now", "until": until,
                   "note": note or s.get("note")}
            if s and any(s[k] != v for k, v in new.items()):
                s.update(new)
                self._keep()

    def note(self, which: str, note: Msg) -> None:
        with self._lock:
            self._step(which).update(note=note)

    def has(self, which: str) -> bool:
        return bool(self._step(which))

    def reached(self, which: str) -> bool:
        return self._step(which).get("state") in ("now", "done", "failed")

    def failed(self, which: str, note: Msg) -> None:
        """It went wrong, and what was to be done is done all the same."""
        with self._lock:
            self._step(which).update(state="failed", until=None, note=note)

    def end(self, ok: bool, error: Msg | None = None,
            result: dict | None = None) -> None:
        with self._lock:
            for s in self.data["steps"]:
                if s["state"] == "now" or (ok and s["state"] == "waits"):
                    s.update(state="done" if ok else "failed", until=None)
                elif s["state"] == "waits":
                    s.update(state="left")
            self.data.update(running=False, ok=ok, error=error,
                             result=result, ended=time.time())
            self._keep()

    def view(self) -> dict | None:
        with self._lock:
            return json.loads(json.dumps(
                {k: v for k, v in self.data.items() if k != "token"}
            )) if self.data else None


class Turns:
    def __init__(self, state: AppState):
        self.state, self.cfg = state, state.cfg
        self._lock = threading.Lock()
        # Whose turn it is: {"here": bool, "token", "until", "sure"}.
        self._turn_path = os.path.join(
            os.path.dirname(self.cfg.history_path) or ".", "pair-turn.json")
        self._turn: dict | None = self._kept_turn()
        self._turn_kept = 0.0
        self._ended = ""                # the token of the last one that did
        self._warned = ""               # the change somebody was warned of
        # The dashboard is about to end, or to start again.
        self.stopping = threading.Event()
        self.job = Job(os.path.join(
            os.path.dirname(self.cfg.history_path) or ".", "pair-change.json"),
            (self.cfg.display_name, self.cfg.peer_name))

    # -- the other server's turn, over a start of the dashboard -------------
    def _kept_turn(self) -> dict | None:
        try:
            with open(self._turn_path, encoding="utf-8") as fh:
                got = json.load(fh)
            left = float(got["until"]) - time.time()
            token = str(got["token"])
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if not 0 < left <= HOLD_S:
            return None
        return {"here": False, "token": token, "sure": True,
                "until": time.monotonic() + left}

    def _keep_turn(self, token: str | None) -> None:
        """With the lock held. `token` None: it is over."""
        self._turn_kept = time.monotonic()
        try:
            if token is None:
                os.unlink(self._turn_path)
                return
            fd = os.open(self._turn_path + ".tmp",
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with open(fd, "w", encoding="utf-8") as fh:
                json.dump({"token": token, "until": time.time() + HOLD_S}, fh)
            os.replace(self._turn_path + ".tmp", self._turn_path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f"could not keep whose turn it is: {exc}", flush=True)

    def _give(self, token: str) -> None:
        """The other server has the turn, for HOLD_S from now."""
        new = not self._turn or self._turn["token"] != token
        self._turn = {"here": False, "token": token, "sure": True,
                      "until": time.monotonic() + HOLD_S}
        if new or time.monotonic() - self._turn_kept > 60:
            self._keep_turn(token)

    def still(self, token: str) -> bool:
        """Has the job of this server with that token the turn? Then for
        HOLD_S more."""
        with self._lock:
            t = self._turn
            if not (t and t["here"] and t["token"] == token):
                return False
            t["until"] = time.monotonic() + HOLD_S
            return True

    # -- how this server is ----------------------------------------------------
    def restarted_ago(self) -> float | None:
        """Since when the services that a change restarts run, whoever has
        restarted them. None: not known."""
        at = [self.state.restarted_at] if self.state.restarted_at else []
        units = {*self.cfg.restart, self.cfg.staleness_unit}
        at += [float(s["started_at"])
               for s in self.state.status_cache.get("services") or ()
               if s.get("started_at") and s["unit"] in units]
        return max(0.0, time.time() - max(at)) if at else None

    def dns(self) -> tuple[bool | None, Msg | None]:
        """Does this server answer a name that nobody has asked for before,
        and give its own address for one of its list? None: nobody can say."""
        cfg = self.cfg
        targets = [] if cfg.health_role == "heavy-only" \
            else self.state.dns_targets()
        if not targets:
            return None, None
        got = dd.ask(_new_name(), targets)
        if got["rcode"] not in (0, 3):
            return False, NO_ANSWER
        name, want = cfg.health_spoof_name, cfg.spoof_ip
        if (name and want
                and dom.match_suffix(name, dom.parse(cfg.domains))
                and want not in dd.ask(name, targets)["addresses"]):
            return False, M(f"{name} does not get that server's address",
                            f"{ltr(name)} آدرس همان سرور را نمی‌گیرد")
        return True, None

    def stopped(self) -> str:
        """One of the services that a change restarts, if it does not run."""
        units = dict.fromkeys([*self.cfg.restart, self.cfg.staleness_unit])
        return next((s["unit"] for s in self.state.units.look(
            units, between=True) if s["state"] == "down"
            and s["active_state"] in ("inactive", "failed")), "")

    def look(self) -> dict:
        ok, why = self.dns()
        unit = "" if ok is False else self.stopped()
        if unit:
            ok, why = False, M(f"{unit} is not running",
                               f"{ltr(unit)} در حال اجرا نیست")
        return {"dns": ok, "why": why, "ago": self.restarted_ago(),
                "unit": unit}

    def for_one(self, change: str, quiet: bool) -> One:
        """The turn for a change of this server's list alone, or Stopped.
        `change`: which one it is, so that whoever was warned of it may go on.
        `quiet`: nothing will restart."""
        if quiet or not peerapi.paired(self.cfg):
            return One()
        pair = Pair(self, ONE_S)
        name = self.cfg.peer_name
        if self.look()["dns"] is False:
            # Nothing is lost here, and this may be what repairs it. The
            # other one still hears of it, if it can.
            if busy := self.running():
                raise Stopped(busy["en"], busy["fa"])
            try:
                pair.claim()
            except (Stopped, PeerError):
                pair.over()
                return One(repair=True)
            return One(pair, repair=True)
        try:
            there = pair.claim()
            ago = there["ago"]
            if ago is not None and ago < WAIT_S:
                left = max(1, round(WAIT_S - ago))
                raise Stopped(
                    f"The services of {name} restarted {round(ago)} seconds "
                    "ago. So that one of the two always answers, this waits "
                    f"for them. Try again in {left} seconds.",
                    f"سرویس‌های {ltr(name)} {fa(round(ago))} ثانیه پیش دوباره "
                    "راه افتادند. برای اینکه همیشه یکی از دو سرور جواب بدهد، "
                    f"این کار منتظر آن‌ها می‌ماند. {fa(left)} ثانیهٔ دیگر "
                    "دوباره امتحان کن.")
            if there["dns"] is False and self._warned != change:
                self._warned = change
                why = there["why"] or NO_ANSWER
                raise Stopped(
                    f"{name} does not work as it should now: {why['en']}. "
                    "While the services restart here, no server would answer. "
                    "Press again to do it all the same.",
                    f"{ltr(name)} الان درست کار نمی‌کند: {why['fa']}. تا "
                    "سرویس‌های اینجا دوباره راه بیفتند، هیچ سروری جواب "
                    "نمی‌دهد. اگر باز هم می‌خواهی، دوباره بزن.")
        except PeerError as exc:
            # Whoever cannot be asked does not hold up a change here.
            return One(pair, note=M(
                f"{name} could not be asked whether its services restart "
                f"now: {exc}",
                f"از {ltr(name)} نشد پرسید که سرویس‌هایش همین حالا دوباره راه "
                f"می‌افتند یا نه: {ltr(exc)}"))
        except BaseException:
            pair.over()
            raise
        return One(pair)

    def running(self) -> Msg | None:
        """A change of both that has not ended: a restart of the dashboard
        would end it halfway."""
        d = self.job.data
        if not (d and d["running"]):
            return None
        return M("A change of the domain list on both servers is running. "
                 "Try again when it has ended, in a few minutes.",
                 "تغییر لیست دامنه‌ها روی هر دو سرور در حال اجراست. چند دقیقهٔ "
                 "دیگر که تمام شد دوباره امتحان کن.")

    def was_cut_off(self) -> bool:
        """At the start: did the dashboard end in the middle of one? Then
        that is over, and the other server may go on. True if the first of
        the two may have the new list already."""
        d = self.job.data
        if not (d and d["running"]):
            return False
        half = self.job.reached("there") or self.job.reached("here")
        self.job.end(False, M(
            "The dashboard was started again in the middle of it. Compare "
            "the two lists.",
            "وسط کار، داشبورد دوباره راه‌اندازی شد. دو لیست را مقایسه کن."))
        if (link := peerapi.link_of(self.cfg)) and d.get("token"):
            try:
                peerapi.call(link, "POST", "turn",
                             {"do": "done", "token": d["token"]}, 10)
            except PeerError:
                pass
        return half

    @contextlib.contextmanager
    def alone(self):
        """For something short that only one of the two may do at a time."""
        pair = Pair(self)
        try:
            pair.claim()
            yield
        finally:
            pair.over()

    # -- whose turn it is --------------------------------------------------------
    def _theirs(self) -> bool:
        t = self._turn
        if t and (time.monotonic() > t["until"] or not (
                t["here"] or peerapi.paired(self.cfg))):
            self._turn = t = None       # or nobody can give it back
        return bool(t and not t["here"])

    def blocked(self) -> Msg | None:
        """The other server is changing its list, or both: none here now."""
        with self._lock:
            if not self._theirs():
                return None
        return M(f"{self.cfg.peer_name} is doing something that only one of "
                 "the two may do at a time, most likely a change of its "
                 "domain list. So that one of the two always answers, nothing "
                 "is changed here meanwhile. Try again in a few minutes.",
                 f"{ltr(self.cfg.peer_name)} دارد کاری می‌کند که هر بار فقط "
                 "یکی از دو سرور باید انجام بدهد، به احتمال زیاد تغییر لیست "
                 "دامنه‌هایش. برای اینکه همیشه یکی از دو سرور جواب بدهد، تا "
                 "آن موقع اینجا چیزی عوض نمی‌شود. چند دقیقهٔ دیگر دوباره "
                 "امتحان کن.")

    def hear(self, said: dict) -> dict:
        """The other server's call `turn`."""
        do, token = str(said.get("do")), str(said.get("token") or "")[:32]
        if do == "ask":
            # A short change, or a job of this server's that is just about to
            # begin or has just ended: not worth a refusal.
            until = time.monotonic() + 1
            while (self.state.write_lock.locked() and not self.running()
                   and time.monotonic() < until):
                time.sleep(0.02)
            busy = None
            with self._lock:
                self._theirs()          # forgets one that is over
                mine = self._turn
                # Both have asked at the same moment: the smaller one has it.
                if mine and mine["here"] and (mine["sure"]
                                              or mine["token"] < token):
                    busy = M(f"{self.cfg.display_name} is changing the list "
                             "itself just now.",
                             f"{ltr(self.cfg.display_name)} خودش همین حالا "
                             "دارد لیست را عوض می‌کند.")
                # A job of this server's that has not asked yet writes
                # nothing: it finds the turn taken, and ends.
                elif (not (mine and mine["here"]) and not self.running()
                      and self.state.write_lock.locked()):
                    busy = M(f"Another change is running on "
                             f"{self.cfg.display_name}.",
                             f"تغییر دیگری روی {ltr(self.cfg.display_name)} "
                             "در حال اجراست.")
                else:
                    self._give(token)
            if busy:
                return {"ok": False, "busy": busy}
        elif do == "done":
            with self._lock:
                self._ended = token
                if self._turn and self._turn["token"] == token:
                    self._turn = None
                    self._keep_turn(None)
            return {"ok": True}
        elif do == "look":
            with self._lock:
                self._theirs()
                has = self._turn["token"] if self._turn else None
                # One that was forgotten here gets it again, but not in the
                # middle of a change of this server's own.
                if token == self._ended:
                    pass                # it came late, after its "done"
                elif has == token or (
                        has is None and not self.state.write_lock.locked()):
                    self._give(token)
                else:
                    return {"ok": False, "busy": M(
                        f"{self.cfg.display_name} is changing the list "
                        "itself just now.",
                        f"{ltr(self.cfg.display_name)} خودش همین حالا "
                        "دارد لیست را عوض می‌کند.")}
        else:
            return {"ok": False, "busy": M("Not a known question.",
                                           "سؤال شناخته نیست.")}
        return {"ok": True, **self.look()}


class One:
    """A change of this server's list alone. `repair`: it may begin although
    it is the other server's turn. `note`: what could not be found out."""

    def __init__(self, pair: Pair | None = None, repair: bool = False,
                 note: Msg | None = None):
        self._pair, self.repair, self.note = pair, repair, note

    def over(self) -> None:
        if self._pair:
            self._pair.over()


class Pair:
    """The two servers during one job, seen from this one."""

    def __init__(self, turns: Turns, patience: float = CALL_S):
        self.patience = patience
        self.t, self.cfg, self.job = turns, turns.cfg, turns.job
        self.link = peerapi.link_of(self.cfg)
        self.token = secrets.token_hex(16)
        # False: it cannot be asked (older, or over SSH).
        self.asks = self.link is not None
        self.answered: bool | None = None

    def _call(self, do: str) -> dict:
        return peerapi.call(self.link, "POST", "turn",
                            {"do": do, "token": self.token}, self.patience)

    def _pause(self, seconds: float) -> None:
        if self.t.stopping.wait(seconds):
            raise Stopped("The dashboard is starting again.",
                          "داشبورد دارد دوباره راه‌اندازی می‌شود.")

    def begin(self, quiet: bool = False) -> None:
        """The turn, or Stopped. `quiet`: nothing will restart."""
        self.job.at("check")
        there = self.claim()
        for name, got in () if quiet else (
                (self.cfg.display_name, self.t.look()),
                (self.cfg.peer_name, there)):
            if got["dns"] is False:
                raise _no_dns(name, got)

    def claim(self) -> dict:
        """The turn, or Stopped. It says how the other server is."""
        t = self.t
        with t._lock:
            if not t._theirs() and t._turn:
                # This server's own: never taken away from what runs.
                raise Stopped("Another change is already running.",
                              "تغییر دیگری در حال اجراست.")
            if t._turn is None:
                t._turn = {"here": True, "token": self.token, "sure": False,
                           "until": time.monotonic() + HOLD_S}
        if busy := t.blocked():
            raise Stopped(busy["en"], busy["fa"])
        if self.t.running():
            self.job.data["token"] = self.token
        there = self._look("ask")
        with t._lock:
            mine = t._turn and t._turn["token"] == self.token
            if mine:
                t._turn["sure"] = True
        if not mine:
            busy = t.blocked() or M("The other server was first.",
                                    "سرور دیگر زودتر بود.")
            raise Stopped(busy["en"], busy["fa"])
        return there

    def over(self) -> None:
        t = self.t
        with t._lock:
            if t._turn and t._turn["token"] == self.token:
                t._turn = None
        if self.asks:
            try:
                self._call("done")
            except PeerError:
                # Else the other server may change nothing until the turn
                # ends by itself, and it may be the one to be repaired.
                threading.Thread(target=self._done_later, daemon=True).start()

    def _done_later(self) -> None:
        until, waits = time.monotonic() + HOLD_S, list(GIVE_BACK_S)
        while time.monotonic() < until:
            if self.t.stopping.wait(waits.pop(0) if waits[1:] else waits[0]):
                return
            if peerapi.link_of(self.cfg) != self.link:
                return                  # not a pair any more, or another one
            try:
                self._call("done")
                return
            except PeerError:
                continue

    def _look(self, do: str = "look") -> dict:
        """How the other server is."""
        if self.asks:
            try:
                got = self._call(do)
                if got.get("ok") is not True:
                    busy = got.get("busy") or NO_ANSWER
                    raise Stopped(str(busy["en"]), str(busy["fa"]))
                ago = got.get("ago")
                return {"dns": got.get("dns"), "why": got.get("why"),
                        "unit": got.get("unit"),
                        "ago": None if ago is None else float(ago)}
            except peerapi.NoSuchCall:
                self.asks = False
        ok = answers_here(self.cfg.peer_host)
        if self.answered is None:
            self.answered = ok
        # It does not answer this server at all: that says nothing.
        return {"dns": ok if self.answered or ok else None, "why": NO_ANSWER,
                "ago": None}

    def _here(self) -> dict:
        return self.t.look()

    def wait(self, step: str, there: bool, since: float | None = None
             ) -> None:
        """Until the last restart of one of the two is WAIT_S ago, and its
        DNS answers. `since`: when it was restarted, as far as is known
        here."""
        if not self.job.has(step):
            return
        name = self.cfg.peer_name if there else self.cfg.display_name
        until, lost = time.monotonic() + MOST_S, None
        self.job.at(step)
        while True:
            try:
                got = self._look() if there else self._here()
                lost = None
            except PeerError as exc:
                lost = lost or time.monotonic()
                if time.monotonic() - lost > LOST_S:
                    raise Stopped(f"{name} does not answer any more: {exc}",
                                  f"{ltr(name)} دیگر جواب نمی‌دهد: "
                                  f"{ltr(exc)}") from None
                self._pause(LOOK_S)
                continue
            ago = got["ago"]
            if since is not None:
                ago = min(time.monotonic() - since,
                          float("inf") if ago is None else ago)
            if not self.t.still(self.token):
                raise Stopped("The other server is changing its list now.",
                              "سرور دیگر حالا دارد لیستش را عوض می‌کند.")
            left = 0 if ago is None else WAIT_S - ago
            if left <= 0:
                if got["dns"] is False:
                    self._dns_again(step, there, name, got)
                return
            if time.monotonic() > until:
                raise Stopped(f"The services of {name} restart again and "
                              "again.", f"سرویس‌های {ltr(name)} پشت سر هم "
                              "دوباره راه می‌افتند.")
            self.job.at(step, time.time() + left)
            self._pause(min(left, LOOK_S))

    def answers(self, step: str, there: bool) -> None:
        """After its restart: does its DNS answer again?"""
        if self.job.has(step):
            self.job.at(step)
            self._dns_again(step, there, self.cfg.peer_name if there
                            else self.cfg.display_name, None)

    def _dns_again(self, step: str, there: bool, name: str,
                   got: dict | None) -> None:
        until = time.monotonic() + DNS_S
        while True:
            try:
                got = self._look() if there else self._here()
                if got["dns"] is None:
                    self.job.note(step, M(
                        "could not be asked from here", "از اینجا نمی‌شد پرسید"
                    ))
                if got["dns"] is not False:
                    return
            except PeerError as exc:
                got = {"why": M(str(exc), ltr(exc))}
            if time.monotonic() > until:
                raise _no_dns(name, got)
            self._pause(LOOK_S)


NO_ANSWER = M("a new name gets no answer", "یک نام تازه جواب نمی‌گیرد")


def answers_here(host: str) -> bool:
    """Does the DNS server there answer this one?"""
    return dd.ask(_new_name(), [host])["rcode"] in (0, 3)


def _new_name() -> str:
    """Nobody has asked for it before, so no cache can answer it."""
    return f"h{secrets.token_hex(5)}.example.com"


__all__ = ["Job", "One", "Pair", "Stopped", "Turns"]
