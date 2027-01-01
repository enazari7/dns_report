"""What two paired servers have the same: groups, accounts, decisions, the
tests of the games, Telegram, the user system and the limits (sameparts.py),
each if an admin has ticked it.

Every single thing (one group, one account, one limit) has a version: when it
was changed, on which of the two, by whom. A change made on either goes to the
other within seconds, and where both have changed the same thing the later
one stays; what gave way is kept, and can be put back. A thing that is gone
has a version too, so it does not come back from a server that was off.

    a change      is found by looking: what a file says now is not what it
                  said when the two last agreed. So it is found whoever made
                  it: the panel, a command, another version.
    the talk      each sends all versions and values, takes what is newer, and
                  answers with what it has then. Both may begin at the same
                  time, and it may be cut off anywhere: the next one ends the
                  same. It goes through sealed.py. While nothing changes, one
                  short question every ten minutes.
    the time      is that of one of the two, whose clock both know. Whoever
                  has seen a change makes a later one, whatever the clocks
                  say.
    an account    that was removed on one server and changed on the other
                  stays removed. A new password there and another role here
                  are both kept.
    an old file   put back in its place is not a change: the other server's
                  settings come back into it (KeptFile.rev). Of config.ini
                  that is asked, because it is also edited by hand.

same.json, beside config.ini and root's alone, belongs to one pairing: after
another one, or `reconfigure --new-identity`, it begins anew, with nothing
ticked. The first time a part is ticked an admin chooses what comes out.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections.abc import Callable
from typing import Any

from . import oplock, peerapi, sameparts, sealed
from .config import Config
from .i18n import M, Msg, fa, ltr
from .keptfile import KeptFile, Unreadable
from .sameparts import ELSE, Later, Part, digest
from .settings import SettingsError
from .sources.peer import PeerError
from .store import Store

MIN_VERSION = sealed.MIN_VERSION
CHECK_S = 600                   # the question whether all is the same
WAITS = (10, 30, 60, 120, 300)  # after one that did not work
KEEP_REPLACED = 100
MOST_LEFT = 200
CHOOSE_S = 900                  # so long a preview holds
LAST = "dashboard"              # who kept the last admin
NAMED = 10                      # things named in one line of the audit log
NEVER_GO = M(
    "Name and addresses, where the dashboard listens and who may connect, "
    "firewall, TLS, the pairing, session keys, API tokens, ping targets and "
    "their limits, the neighbour, planned work, history, logs and backups.",
    "نام و آدرس‌ها، جایی که داشبورد گوش می‌دهد و آدرس‌های مجاز، فایروال، TLS، "
    "جفت‌شدن، کلید نشست‌ها، توکن‌های API، هدف‌های پینگ و حدهایشان، همسایه، "
    "کارهای برنامه‌ریزی‌شده، تاریخچه، گزارش‌ها و پشتیبان‌ها.")


class Refused(SettingsError):
    """In both languages, for the page."""


def path_of(config_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(config_path)),
                        "same.json")


def forget(config_path: str) -> bool:
    """This server is another one now (reconfigure --new-identity)."""
    gone = False
    for p in (path_of(config_path), path_of(config_path) + ".lock"):
        if os.path.exists(p):
            os.unlink(p)
            gone = True
    return gone


def _empty() -> dict:
    # ticks: "part:ID" and "skip:PART/KEY" -> {on, at, by, by_on}
    # things: "PART/KEY" -> {at, on, by, h, seen, base, [f], [why], [held],
    # [prior], [inside]}. `base`: the last version of the other server's that
    # this one's stands on. So it is agreed on both where that is its own
    # version, and only what the other one has sent says so. `inside`: one that
    # is in it too, but was not written there when it came. `prior`: how it was
    # before a version that is not written here yet. What a thing is that both
    # change while lines break and locks are held: test_same_random.py.
    return {"version": 1, "id": "", "pair": "", "other": "", "last": 0.0,
            "offset": 0.0, "owed": False, "ticks": {}, "things": {}, "revs": {},
            "config": ["", 0.0], "replaced": [], "allow": None}


def _check(d: dict) -> None:
    for it in d["things"].values():
        float(it["at"]), str(it["on"]), it["h"], it["seen"], it["base"][1]
    for it in d["ticks"].values():
        if not isinstance(it["yes"], bool):
            raise ValueError("a tick in it is not one")
        float(it["at"])
    float(d["last"]), float(d["offset"]), dict(d["revs"]), d["config"][1]
    list(d["replaced"])


# What goes back together, if a new version is not written after all.
STANDS = ("at", "on", "by", "base", "f", "inside")


def _ver(it: dict) -> tuple[float, str]:
    return it["at"], it["on"]


def _fields(value: Any) -> dict[str, str | None] | None:
    """Of an account: for telling which of the two has changed what."""
    return {k: digest(v) for k, v in value.items()} \
        if isinstance(value, dict) else None


def _time(raw: Any) -> float:
    at = float(raw)
    if not 0 <= at < 1e11:                      # nor nan
        raise ValueError
    return at


class _Theirs:
    """One thing as the other server has it."""

    def __init__(self, raw: list):
        self.at, self.on, self.by = (_time(raw[0]), str(raw[1])[:16],
                                     str(raw[2])[:64])
        self.base = _time(raw[3][0]), str(raw[3][1])[:16]
        self.f = {str(k): v for k, v in (raw[3][2] or {}).items()}
        # Not written there yet. Then this is what that server has: a
        # version that is part of the one that comes here.
        self.pending = has = raw[3][3]
        if has:
            self.has = _time(has[0]), str(has[1])[:16]
            self.has_f = {str(k): v for k, v in (has[2] or {}).items()}
        self.inside = raw[3][4] and (_time(raw[3][4][0]),
                                     str(raw[3][4][1])[:16])
        self.known = len(raw) > 4
        self.value = raw[4] if self.known else None
        self.h = digest(self.value)

    @property
    def ver(self) -> tuple[float, str]:
        return self.at, self.on


class Same:
    def __init__(self, cfg: Config, store: Store, them: list[Part],
                 not_now: Callable[[], Msg | None] = lambda: None):
        """`not_now`: why nothing may go out of this server, as when it looks
        like a clone."""
        self.cfg, self.store, self.not_now = cfg, store, not_now
        self.parts = {p.id: p for p in them}
        self.file = KeptFile(path_of(cfg.path), _empty, _check)
        # Called with the ids of the parts in which something was written.
        self.wrote: Callable[[set[str]], None] = lambda ids: None
        # `with turn():` only one of the two servers at a time (turns.py).
        self.turn: Callable[[], Any] = contextlib.nullcontext
        self.stopping = False
        self._lock = threading.RLock()
        self._values: dict[str, dict] = {}
        # What this server has decided and has not got itself yet.
        self._give: dict[str, Any] = {}
        self._plans: dict[str, dict] = {}
        self._looked: object = None
        self._saw: float | None = None
        self._next = 0.0
        self._tries = 0
        self.trouble: dict[str, Msg] = {}
        # What came and could not be written now, by part, and how often.
        self._unwritten: dict[str, Msg] = {}
        self._failures = 0
        # The config.ini that this process runs with; which process this is.
        self._ran = sameparts.config_sha(cfg.path)
        self._run = secrets.token_hex(4)
        # The last talk: when, and what was wrong with it.
        self.ok_at: float | None = None
        self.error: Msg | None = None
        self.older = False

    # -- which pairing, whose clock ----------------------------------------
    def _pair(self) -> str:
        return (peerapi.key_id(self.cfg.peer_api_secret)
                if peerapi.paired(self.cfg) else "")

    def data(self) -> dict:
        d = self.file.get()
        return d if d["pair"] == self._pair() else _empty()

    def _fresh(self, d: dict) -> None:
        if d["pair"] != self._pair() or not d["id"]:
            rev = d.get("rev", 0)
            d.clear()
            d.update(_empty(), id=secrets.token_hex(4), pair=self._pair(),
                     rev=rev)
            self._give.clear()

    def _now(self, d: dict) -> float:
        """The time of the pair: that of the one with the smaller id."""
        mine = not d["other"] or d["id"] < d["other"]
        return time.time() + (0 if mine else d["offset"])

    def _stamp(self, d: dict) -> float:
        d["last"] = round(max(self._now(d), d["last"] + 0.001), 3)
        return d["last"]

    def _hear_clock(self, d: dict, said: dict, sent: float, got: float
                    ) -> None:
        other = str(said["id"])[:16]
        if other == d["id"]:
            raise Refused(
                "The other server says that it is this one: one of the two "
                "is a copy. On the copy: smartdns-dashboard reconfigure "
                "--new-identity.",
                "سرور دیگر می‌گوید همین سرور است: یکی از این دو کپی است. روی "
                "کپی: smartdns-dashboard reconfigure --new-identity")
        now = _time(said["now"])
        if "heard" in said:             # an answer: what it took there is
            off = (_time(said["heard"]) - sent + now - got) / 2     # known
        else:
            off = now - got             # it was on its way for a moment
            if d["other"] == other and abs(
                    -float(said["offset"]) - off) < 5:
                off = -float(said["offset"])    # measured, by the asker
        d["other"], d["offset"] = other, round(off, 3)
        d["allow"] = [str(a)[:64] for a in said["allow"][:200]]

    # -- ticks ---------------------------------------------------------------
    @staticmethod
    def _yes(d: dict, tick: str) -> bool:
        return d["ticks"].get(tick, {}).get("yes", False)

    def has_later(self, part: str, what: str, old: str, new: str) -> bool:
        """Something was renamed there, and the list with its new name comes
        here only now: was anything said of the new name since, over there?
        What is here of the old one is older then."""
        d = self.data()
        if not self._yes(d, f"part:{part}"):
            return False
        was, now = (d["things"].get(f"{part}/{what}/{n}") for n in (old, new))
        return bool(now and now["on"] != d["id"]
                    and (not was or now["at"] > was["at"]))

    def _on(self, d: dict) -> list[Part]:
        return [p for p in self.parts.values()
                if self._yes(d, f"part:{p.id}")]

    def _tick(self, d: dict, tick: str, yes: bool, by: str) -> None:
        d["ticks"][tick] = {"yes": yes, "at": self._stamp(d), "on": d["id"],
                            "by": by}
        d["owed"] = True                # the other server does not know it
        self._after_tick(d, tick)

    @staticmethod
    def _after_tick(d: dict, tick: str) -> None:
        """What is known of the things that it is about counts no more."""
        what, _, which = tick.partition(":")
        if what == "part":
            for k in [k for k in d["things"] if k.startswith(which + "/")]:
                del d["things"][k]
        else:
            d["things"].pop(which, None)

    # -- looking at what is here ----------------------------------------------
    def _look(self, d: dict, known: dict | None = None, by: str | None = None,
              fresh: set[str] = frozenset()) -> bool:
        """What has changed here since the last look. `known`: what the other
        server has a version of, and this one has none of yet: that one's
        counts. `fresh`: parts whose tick came from there this moment. True:
        something has."""
        who, news, found = by, False, set()
        hand = self._config_by_hand(d)
        for p in self._on(d):
            try:
                values = p.read()
            except Later:
                values = None
            except (Unreadable, SettingsError) as exc:
                self.trouble[p.id], values = exc.msg, None
            if values is None:
                continue
            self.trouble.pop(p.id, None)
            self._values[p.id] = values
            old_file = self._older_file(d, p) or (
                hand and p.id == "accounts")
            mine = {k.partition("/")[2]: None for k in d["things"]
                    if k.startswith(p.id + "/")}
            for key in {**mine, **values}:
                full = f"{p.id}/{key}"
                # Unknown: of a later version, before this one went back.
                if self._yes(d, "skip:" + full) or not p.knows(key):
                    d["things"].pop(full, None)
                    continue
                h, it = digest(values.get(key)), d["things"].get(full)
                if (it and it["seen"] != it["h"]
                        and not self._given(full, it)
                        and list(_ver(it)) != it["base"]
                        and not it.get("held")):
                    if it.get("drop"):      # it is out of an older file
                        self._give[full] = None
                        continue
                    # Decided here, and lost with the process before the
                    # other server heard of it: as if it had not been.
                    it.setdefault("prior", {"at": 0.0, "on": "", "by": ""})
                    self._back(it)
                    it["h"] = it["seen"]
                if it is None:
                    it = d["things"][full] = {
                        "at": 0.0, "on": "", "by": "", "h": h, "seen": h,
                        "base": [0.0, ""]}
                    if known is not None and full in known:
                        continue
                    if (old_file or p.id in fresh) and h is not None:
                        # Not new: the pair has not had it any more, or never.
                        # Any version that the other server has counts more.
                        self._keep_replaced(d, full, values.get(key), it, "",
                                            d["id"], "old-file")
                        it.update(at=0.001, on=d["id"], by="", h=None,
                                  drop=True, prior={
                                      "at": 0.0, "on": "", "by": ""})
                        self._give[full] = None
                        news = True
                        if old_file:
                            found.add(p.id)
                        continue
                elif h == it["seen"]:
                    continue
                elif h == it["h"]:
                    it["seen"] = h
                    it.pop("why", None)
                    it.pop("drop", None)
                    continue
                elif hand and p.id == "limits":
                    it.update(seen=h, held=True)
                    continue
                elif old_file:
                    self._keep_replaced(d, full, values.get(key), it,
                                        "", d["id"], "old-file")
                    it["seen"] = h
                    found.add(p.id)
                    continue
                if who is None:
                    who = self._who()
                news = True
                if "prior" in it:       # changed before that was written
                    self._back(it)
                it.update(at=self._stamp(d), on=d["id"], by=who, h=h, seen=h)
                for k in ("why", "held", "prior", "drop"):
                    it.pop(k, None)
        for pid in found:
            self._audit(
                f"same:{pid}", "applied", self.parts[pid].title["en"],
                "an older file was put back here: it does not go to the other "
                "server, whose settings come back into it", "dashboard")
        return news

    def _older_file(self, d: dict, p: Part) -> bool:
        # Each part has its own: several of them live in one file.
        now = self._revs(p)
        older = any(n < d["revs"].get(k, 0) for k, n in now.items())
        d["revs"].update(now)
        return older

    @staticmethod
    def _revs(p: Part) -> dict[str, int]:
        return {f"{p.id}:{os.path.basename(f.path)}": f.rev()
                for f in p.files}

    def _config_by_hand(self, d: dict) -> bool:
        """Is what this process runs with a config.ini that was put back? In
        the time from the copy to the restart it runs with the one before."""
        self._note_config(d)
        if d.get("hand") and (d["hand"] != self._run
                              or d["config"][0] == self._ran):
            del d["hand"]
            return True
        return False

    def _note_config(self, d: dict) -> None:
        path = self.cfg.path
        sha = sameparts.config_sha(path)
        if not sha or sha == d["config"][0]:
            return
        if d["config"][0] and sameparts.put_back_by_hand(path,
                                                         d["config"][1]):
            d["hand"] = self._run
        d["config"] = [sha, _mtime(path)]

    def _who(self) -> str:
        """Who has just changed something here, by the audit log."""
        for row in self.store.audit_log(limit=5):
            if (row["outcome"] == "applied"
                    and time.time() - (row["ts"] or 0) < 60
                    and not str(row["actor"]).startswith(("peer:",
                                                          "dashboard"))):
                return str(row["actor"])[:64]
        return ""

    # -- what is said, and what it says ----------------------------------------
    def _say(self, d: dict) -> dict:
        things = {}
        on = {p.id for p in self._on(d)}
        for full, it in d["things"].items():
            pid, _, key = full.partition("/")
            if pid not in on:
                continue
            has = None
            if self._pending(it):
                was = it.get("prior", {"at": 0.0, "on": ""})
                has = [*_ver(was), _fields(self._values.get(pid, {}).get(key))
                       if pid == "accounts" else None]
            row = [it["at"], it["on"], it["by"], [
                *it["base"], it.get("f"), has, it.get("inside")]]
            if it["seen"] == it["h"] and pid in self._values:
                row.append(self._values[pid].get(key))
            elif self._given(full, it):
                row.append(self._give[full])
            things[full] = row
        return {"id": d["id"], "now": time.time(), "left": self._left(d),
                "offset": d["offset"], "ticks": d["ticks"],
                "things": things, "allow": list(self.cfg.allow_ips),
                "lost": [r for r in d["replaced"] if not r.get("told", True)]}

    @staticmethod
    def _left(d: dict) -> list[str]:
        """What this server has heard of and does not have."""
        return sorted(k for k, it in d["things"].items()
                      if it["seen"] != it["h"])[:MOST_LEFT]

    def _given(self, full: str, it: dict) -> bool:
        """Was the version of now decided here? Not one before it."""
        return full in self._give and digest(self._give[full]) == it["h"]

    @staticmethod
    def _pending(it: dict) -> bool:
        """It has this version, and has not written it yet. Whoever changes
        the thing here in this moment changes the one before."""
        return (it["seen"] != it["h"] and "why" not in it
                and not it.get("held"))

    @staticmethod
    def _before(it: dict) -> None:
        """Keep how it was, until the new version is written. Why one before
        it could not be written says nothing about this one."""
        it.pop("why", None)
        if it["seen"] == it["h"]:
            it["prior"] = {k: it[k] for k in STANDS if k in it}

    @staticmethod
    def _back(it: dict) -> None:
        for k in ("f", "inside"):
            it.pop(k, None)
        it.update(it.pop("prior"))

    def _digest(self, d: dict) -> str:
        """The same on both when all is the same. It says nothing without the
        pairing's secret."""
        on = {p.id for p in self._on(d)}
        # What either has not got, and whether the other one knows that.
        left = {k: v for k, v in ((d["id"], self._left(d)),
                                  (d["other"], d.get("there"))) if v}
        what = json.dumps([
            sorted((k, t["yes"], *_ver(t)) for k, t in d["ticks"].items()),
            sorted((k, *_ver(it)) for k, it in d["things"].items()
                   if k.partition("/")[0] in on),
            *([sorted(left.items())] if left else [])])
        return hmac.new(bytes.fromhex(self.cfg.peer_api_secret),
                        b"same\n" + what.encode(), hashlib.sha256).hexdigest()

    def _merge(self, said: dict, sent: float, got: float,
               ) -> tuple[int, list[dict]]:
        """Take what is newer there. Returns how many things were written
        here, and what gave way, on either server."""
        theirs = {}
        for full, raw in dict(said["things"]).items():
            if self._can_be(full):
                theirs[full] = _Theirs(raw)
        lost: list[dict] = []
        want: dict[str, dict[str, tuple]] = {}
        with self.file.changing() as d:
            self._fresh(d)
            self._hear_clock(d, said, sent, got)
            d["there"] = sorted(k for k in map(str, said.get("left") or ())
                                if self._can_be(k))[:MOST_LEFT]
            were = {p.id for p in self._on(d)}
            for tick, t in dict(said["ticks"]).items():
                self._merge_tick(d, str(tick)[:400], t)
            on = {p.id for p in self._on(d)}
            self._look(d, known=theirs, fresh=on - were)
            for full, t in theirs.items():
                pid, _, key = full.partition("/")
                if pid not in on or self._yes(d, "skip:" + full):
                    continue
                if self._merge_one(d, full, t, lost):
                    value = t.value
                    if self._given(full, d["things"][full]):
                        value = self._give[full]
                    want.setdefault(pid, {})[key] = (value, t.by, t.at)
            for row in said.get("lost") or ():
                self._take_lost(d, row, lost)
        # Written down first: whatever is cut off now is asked for again.
        return self._write(want), lost

    def _can_be(self, full: str) -> bool:
        """A thing that this version knows of. A newer one there may have
        more; they wait until this one is updated too."""
        pid, _, key = full.partition("/")
        return (pid in self.parts and len(full) < 400
                and self.parts[pid].knows(key))

    def _merge_tick(self, d: dict, tick: str, t: dict) -> None:
        what, _, which = tick.partition(":")
        mine = d["ticks"].get(tick)
        at = (_time(t["at"]), str(t["on"])[:16])
        if (not (which in self.parts if what == "part" else what == "skip"
                 and self._can_be(which)) or mine and _ver(mine) >= at):
            return
        was = bool(mine and mine["yes"])
        d["ticks"][tick] = {"yes": t["yes"] is True, "at": at[0],
                            "on": at[1], "by": str(t["by"])[:64]}
        d["last"] = max(d["last"], at[0])
        if was != (t["yes"] is True):
            self._after_tick(d, tick)
            self._audit("same:" + ("on" if t["yes"] is True else "off")
                        if what == "part" else "same:leave-out"
                        if t["yes"] is True else "same:take-in",
                        "applied", which,
                        f"by {str(t['by'])[:64] or '?'} on the other server",
                        self._peer())

    def _merge_one(self, d: dict, full: str, t: _Theirs, lost: list) -> bool:
        """True: their value is to be written here."""
        pid, _, key = full.partition("/")
        it = d["things"].setdefault(full, {
            "at": 0.0, "on": "", "by": "", "h": None, "seen": None,
            "base": [0.0, ""]})
        d["last"] = max(d["last"], t.at)
        here = self._values.get(pid, {}).get(key)
        if t.ver != _ver(it) and "prior" in it and self._pending(it):
            # Another one still, before the last was written here.
            if self._given(full, it):
                here = self._give[full]
            else:                       # that one is in what comes now
                self._back(it)
                it["h"] = it["seen"]
        mine, base = _ver(it), tuple(it["base"])
        if t.ver == mine and t.h != it["h"] and t.known and not it["at"]:
            # Neither has a version: rather something than nothing.
            if (t.h or "") > (it["h"] or ""):
                it["h"] = t.h
        elif t.ver > mine and not t.known:
            return False                # it has not got that itself yet
        # Changed on both, and neither change was made on top of the other.
        both = (mine != t.ver and mine != base and t.ver != base
                and t.base != mine and t.ver != t.base
                and t.inside != mine and it.get("inside") != list(t.ver)
                and it["at"] > 0 and it["h"] != t.h and t.known)
        if (both and pid == "accounts" and key != "export"
                and LAST not in (t.by, it["by"])):
            return self._merge_account(d, full, it, t, here, lost)
        if t.ver > mine:
            if both and it["seen"] == it["h"]:
                lost.append(self._gone(full, here, it, t))
                self._keep_row(d, lost[-1])
            self._before(it)
            it.update(at=t.at, on=t.on, by=t.by, h=t.h)
        elif t.ver < mine:
            if both:
                lost.append(self._gone(full, t.value, vars(t), it))
                self._keep_row(d, lost[-1])
            elif t.known and t.ver > base and not t.pending:
                # Not this one's own version: whether that has arrived there
                # is only known when it comes back. It may also have been
                # made after the question that this is the answer to.
                it["base"] = list(t.ver)
                if pid == "accounts":
                    it["f"] = _fields(t.value)
            return False
        self._stands_on(it, t, pid)
        if it["seen"] == it["h"]:
            it.pop("why", None)
            it.pop("prior", None)
            return False
        if it.get("held") and it["base"] == list(mine):
            return False
        it.pop("held", None)
        return t.known or self._given(full, it)

    @staticmethod
    def _stands_on(it: dict, t: _Theirs, pid: str) -> None:
        """What is here now has their version in it."""
        ver, f = t.ver, _fields(t.value)
        if t.pending:
            if not t.known:
                return
            it["inside"] = list(ver)
            if t.has <= tuple(it["base"]):
                return
            ver, f = t.has, t.has_f
        else:
            it.pop("inside", None)
        it["base"] = list(ver)
        if t.known and pid == "accounts":
            it["f"] = f

    def _merge_account(self, d: dict, full: str, it: dict, t: _Theirs,
                       here: Any, lost: list) -> bool:
        """Changed on both. Removed on one: removed. Else what only one of
        the two has changed is kept from it, and of the rest the later."""
        mine, theirs_later = _ver(it), t.ver > _ver(it)
        later, first = (t.value, here) if theirs_later else (here, t.value)
        # What the two had in common. One of them may know of a later one:
        # the other's answer to that was lost.
        base = (t.f if t.base > tuple(it["base"]) else it.get("f")) or {}
        if here is None or t.value is None:
            out = None
        else:
            out = dict(later)
            for k in out:
                if (digest(first.get(k)) != base.get(k)
                        and digest(later[k]) == base.get(k)):
                    out[k] = first[k]
            if not base:
                out["off"] = here["off"] or t.value["off"]
        gave_way = []
        for value, who, by in ((here, it, t), (t.value, vars(t), it)):
            if value is not None and value != out and (
                    out is None or any(
                        out[k] != value[k] and digest(value[k]) != base.get(k)
                        for k in value)):
                gave_way.append(self._gone(full, value, dict(who), by))
        for row in gave_way:
            lost.append(row)
            self._keep_row(d, row)
        if digest(out) == digest(later):
            new = max(mine, t.ver)
        else:       # the same on both servers, whoever makes it first
            new = (round(max(it["at"], t.at) + 0.001, 3),
                   t.on if theirs_later else it["on"])
        self._before(it)
        it.update(at=new[0], on=new[1], h=digest(out),
                  by=t.by if theirs_later else it["by"])
        self._stands_on(it, t, "accounts")
        it.pop("held", None)
        d["last"] = max(d["last"], new[0])
        if it["seen"] == it["h"]:
            it.pop("prior", None)
            return False
        self._give[full] = out
        return True

    # -- what gave way ---------------------------------------------------------
    def _gone(self, full: str, value: Any, was: dict, now: Any) -> dict:
        new = now if isinstance(now, dict) else vars(now)
        return {"key": full, "was": value, "at": was["at"], "on": was["on"],
                "by": was["by"], "new_at": new["at"], "new_on": new["on"],
                "new_by": new["by"], "why": "later"}

    def _keep_row(self, d: dict, row: dict) -> None:
        like = (row["key"], row["at"], row["on"])
        if any((r["key"], r["at"], r["on"]) == like for r in d["replaced"]):
            return
        d["replaced"] = [*d["replaced"], {
            "told": False, **row, "id": secrets.token_hex(4),
            "ts": time.time()}][-KEEP_REPLACED:]
        pid, _, key = row["key"].partition("/")
        p = self.parts[pid]
        what = p.name(key)["en"]
        said = "removed" if row["was"] is None else self._tell(
            p, key, row["was"])["en"]
        who = {k: f"{row[k + 'by'] or '?'} on {self._where(d, row[k + 'on'])}"
               for k in ("", "new_")}
        self._audit("same:replaced", "applied", what,
                    f"changed on both servers: \"{said}\" by {who['']} gave "
                    f"way to the change by {who['new_']}; it can be put back "
                    "in Settings", self._peer())

    def _keep_replaced(self, d: dict, full: str, value: Any, it: dict,
                       by: str, on: str, why: str) -> None:
        d["replaced"] = [*d["replaced"], {
            "id": secrets.token_hex(4), "ts": time.time(), "key": full,
            "was": value, "at": 0, "on": on, "by": by, "new_at": it["at"],
            "new_on": it["on"], "new_by": it["by"], "why": why}][
            -KEEP_REPLACED:]

    def _take_lost(self, d: dict, row: dict, lost: list) -> None:
        """What gave way there, as the other server has told."""
        full = str(row["key"])
        for r in d["replaced"]:
            if (r["key"], r["at"], r["on"]) == (full, row["at"], row["on"]):
                r["told"] = True        # it has that one too
        if self._can_be(full) and all(
                isinstance(row[k], str) for k in ("on", "by", "new_on",
                                                  "new_by")):
            self._keep_row(d, {**{k: row[k] for k in (
                "key", "was", "on", "by", "new_on", "new_by")},
                "at": _time(row["at"]), "new_at": _time(row["new_at"]),
                "why": "later", "told": True})

    @staticmethod
    def _tell(p: Part, key: str, value: Any) -> Msg:
        """Of a value that nobody has checked yet."""
        try:
            return p.tell(key, value)
        except (KeyError, TypeError, ValueError, AttributeError):
            return M("not readable", "خوانا نیست")

    def _where(self, d: dict, on: str) -> str:
        return (self.cfg.display_name if on == d["id"] else
                self.cfg.peer_name)

    def _peer(self) -> str:
        return f"peer:{self.cfg.peer_name}"

    def _audit(self, action: str, outcome: str, target: str, detail: str,
               who: str, diff: str = "") -> None:
        self.store.audit(who, action, outcome, target[:200],
                         detail=detail[:2000], diff=diff[:20000])

    # -- writing what came --------------------------------------------------------
    def _write(self, want: dict[str, dict[str, tuple]]) -> int:
        n, done = 0, set()
        for pid, changes in want.items():
            p, seen = self.parts[pid], {}
            old = dict(self._values.get(pid, {}))
            with self.file.changing() as d:
                for key in changes:
                    seen[key] = d["things"][f"{pid}/{key}"]["seen"]
            try:
                with oplock.held("same"):       # not in an update
                    left = p.write(changes, seen)
            except (Later, oplock.Busy):
                continue                # the next talk asks for it again
            except (SettingsError, OSError) as exc:
                # Nothing is wrong with what came: the disk is full, or
                # config.ini is being edited. It is asked for again.
                why = getattr(exc, "msg", None) or M(str(exc), str(exc))
                if pid not in self._unwritten:
                    self._audit(f"same:{pid}", "failed", p.title["en"],
                                f"not written, and tried again: {why['en']}",
                                self._peer())
                self._unwritten[pid] = why
                continue
            self._unwritten.pop(pid, None)
            wrote = [k for k in changes if k not in left]
            with self.file.changing() as d:
                for key in changes:
                    it, why = d["things"].get(f"{pid}/{key}"), left.get(key)
                    if it is None or why == ELSE:
                        continue        # the next look finds what it is now
                    if why is None:
                        it["seen"] = it["h"]
                        it.pop("why", None)
                        it.pop("prior", None)
                        it.pop("drop", None)
                        self._values.setdefault(pid, {})[key] = \
                            changes[key][0]
                    elif why == sameparts.STAYS:
                        # It goes back to the other server as a change.
                        it.update(at=self._stamp(d), on=d["id"],
                                  by=LAST, h=it["seen"])
                        it.pop("prior", None)
                    else:
                        it["why"] = why
                d["revs"].update(self._revs(p))
                self._note_config(d)
            n += len(wrote)
            if wrote:
                done.add(pid)
                self._audit_part(p, wrote, changes, old)
            for key, why in left.items():
                if isinstance(why, dict):
                    self._audit(f"same:{pid}", "refused", p.name(key)["en"],
                                why["en"], self._peer())
        if done:
            self.wrote(done)
        return n

    def _audit_part(self, p: Part, keys: list[str], changes: dict, old: dict
                    ) -> None:
        def said(key: str, value: Any) -> str:
            return "-" if value is None else p.tell(key, value)["en"]
        who = sorted({changes[k][1] or "?" for k in keys})
        diff = []
        for k in keys:
            name = p.name(k)["en"]
            was, now = said(k, old.get(k)), said(k, changes[k][0])
            diff += [f"- {name}: {was}", f"+ {name}: {now}"
                     + (" (what is secret in it changed)" if was == now
                        else "")]
        names = ", ".join(p.name(k)["en"] for k in keys[:NAMED])
        self._audit(f"same:{p.id}", "applied", p.title["en"],
                    f"{len(keys)} as on {self.cfg.peer_name}, by "
                    f"{', '.join(who)}: {names}"
                    + (", ..." if len(keys) > NAMED else ""),
                    self._peer(), "\n".join(diff))

    # -- the talk ---------------------------------------------------------------
    def talk(self, by: str | None = None) -> dict:
        """All of it, now. PeerError or SettingsError if that did not work.
        Without a lock while the other server is asked: it may be asking this
        one at the same moment."""
        link, pair = self._link(), self._pair()
        with self._lock, self.file.changing() as d:
            self._fresh(d)
            self._look(d, by=by)
            said = self._say(d)
            new = [k for k, it in d["things"].items()
                   if list(_ver(it)) != it["base"]]
        sent = time.time()
        try:
            back = sealed.ask(link, {"what": "things", **said},
                              timeout=max(30, link.timeout))
            if "error" in back:
                raise self._their_no(back["error"])
            with self._lock:
                self._still(pair)
                n, lost = self._merge(back, sent, time.time())
        except (PeerError, SettingsError) as exc:
            self._failed(exc)
            raise
        except (ValueError, TypeError, KeyError, AttributeError,
                IndexError) as exc:
            bad = PeerError(f"the other server's answer is not usable "
                            f"({type(exc).__name__})")
            self._failed(bad)
            raise bad from None
        self._worked(said, back)
        took = back.get("took")
        return {"came": n, "went": took if isinstance(took, int) else 0,
                "new": len(new), "lost": len(lost)}

    def _their_no(self, why: dict) -> Refused:
        """Of itself, in its own words: here "this server" is another one."""
        n = self.cfg.peer_name
        return Refused(f"{n} says of itself: {why['en']}",
                       f"{ltr(n)} از خودش می‌گوید: {why['fa']}")

    def _still(self, pair: str) -> None:
        """With the lock. An answer of a pairing that has ended while it was
        on its way is nothing for the next one."""
        if self._pair() != pair:
            raise PeerError("the two were paired anew meanwhile")

    def _written(self, by: str) -> None:
        """What was decided here went to the other server before it was
        written here. Now it is: say so at once, not in a few seconds."""
        with contextlib.suppress(PeerError, SettingsError):
            self.talk(by)

    @contextlib.contextmanager
    def alone(self, part: str):
        """For what must be done on one of the two only: if this part is the
        same on both, first what the other one has already done comes here,
        then neither does it at once with the other, and what was done goes
        there at the end. SettingsError if the other one cannot be asked:
        then it may have been done there."""
        if not (peerapi.link_of(self.cfg) and self._yes(
                self.data(), f"part:{part}")):
            yield
            return
        try:
            with self.turn():
                self.talk()
                yield
                with contextlib.suppress(PeerError, SettingsError):
                    self.talk()         # else it goes in a moment (step)
        except PeerError as exc:
            why = self.why(exc)
            raise SettingsError(
                f"This is the same on both servers, so {self.cfg.peer_name} "
                f"is asked first, and could not be. {why['en']}",
                f"این روی هر دو سرور یکی است، پس اول از "
                f"{ltr(self.cfg.peer_name)} پرسیده می‌شود و نشد. {why['fa']}"
            ) from None

    def _link(self) -> peerapi.Link:
        link = peerapi.link_of(self.cfg)
        if link is None:
            raise Refused("The two servers are not paired.",
                          "این دو سرور جفت نشده‌اند.")
        if why := self._closed():
            raise SettingsError(why["en"], why["fa"])
        return link

    def _closed(self) -> Msg | None:
        """Why nothing goes over now, in either direction."""
        if not self.cfg.peer_accept_same:
            n = self.cfg.display_name
            return M(f"{n} does not let its settings be kept the same with "
                     "another server. That is set on it: Settings, The other "
                     "server.",
                     f"{ltr(n)} اجازه نمی‌دهد تنظیماتش با سرور دیگری یکسان "
                     "بماند. این روی خودش تنظیم می‌شود: تنظیمات، سرور دیگر.")
        return self.not_now()

    def _worked(self, said: dict | None = None, back: dict | None = None
                ) -> None:
        """`said` and its answer `back`: what is in them the other server
        has. Only an answer shows that: this server's own may be lost, and
        something may have changed since the question."""
        self.ok_at, self.error, self.older = time.time(), None, False
        self._tries, self._next = 0, time.monotonic() + CHECK_S
        with self._lock:
            if said and back:
                with self.file.changing() as d:
                    self._have_it(d, said, back)
            d = self.data()
            self._give = {k: v for k, v in self._give.items()
                          if k in d["things"] and d["things"][k]["seen"]
                          != d["things"][k]["h"]}
            if not self._unwritten:
                self._failures = 0
            else:
                self._next = time.monotonic() + WAITS[min(
                    self._failures, len(WAITS) - 1)]
                self._failures += 1
            if self._new(d) or self._missing(d) and not self._unwritten or (
                    said and self._left(d) != said["left"]):
                self._next = time.monotonic() + 5       # changed meanwhile

    @staticmethod
    def _have_it(d: dict, said: dict, back: dict) -> None:
        # A tick that was sent and does not come back is one that an older
        # version does not know (_can_be).
        has = {k: _ver(t) for ticks in (said["ticks"], back["ticks"])
               for k, t in ticks.items()}
        d["owed"] = any(has.get(k) != _ver(t) for k, t in d["ticks"].items())
        told = {r["id"] for r in said["lost"]}
        for r in d["replaced"]:
            if r["id"] in told:
                r["told"] = True
        for full, row in said["things"].items():
            it = d["things"].get(full)
            if it and full not in back["things"] and _ver(it) == (
                    row[0], row[1]):
                it["base"] = list(_ver(it))     # nothing it could have

    @staticmethod
    def _new(d: dict) -> bool:
        """Is there something that the other server has not agreed to?"""
        return (d["owed"] or any(list(_ver(it)) != it["base"]
                                 for it in d["things"].values())
                or not all(r.get("told", True) for r in d["replaced"]))

    @staticmethod
    def _missing(d: dict) -> bool:
        """Something that this one ought to have and has not got?"""
        return any(it["seen"] != it["h"] and not it.get("held")
                   and "why" not in it for it in d["things"].values())

    def _failed(self, exc: Exception) -> None:
        first = self.error is None
        self.older = isinstance(exc, peerapi.NoSuchCall)
        self.error = self.why(exc)
        self._next = time.monotonic() + (
            CHECK_S if self.older else WAITS[min(self._tries,
                                                 len(WAITS) - 1)])
        self._tries += 1
        if first:
            print(f"same on both servers: {self.error['en']}", flush=True)

    def why(self, exc: Exception) -> Msg:
        """Why the other server could not be asked, for the page."""
        if isinstance(exc, peerapi.NoSuchCall):
            return M(
                f"{self.cfg.peer_name} runs a version older than "
                f"{MIN_VERSION}, which cannot do this yet. Update it.",
                f"نسخهٔ {ltr(self.cfg.peer_name)} قدیمی‌تر از "
                f"{ltr(MIN_VERSION)} است و این کار را هنوز بلد نیست. "
                "به‌روزش کن.")
        return getattr(exc, "msg", None) or M(
            f"{self.cfg.peer_name} did not answer: {exc}",
            f"از {ltr(self.cfg.peer_name)} جوابی نیامد: {ltr(exc)}")

    # -- by itself ----------------------------------------------------------------
    def _stamps(self) -> tuple:
        return (self.file.stamp(), *(
            p.stamp() for p in self._on(self.data())))

    def due(self) -> bool:
        """Asked every two seconds, by nobody who may wait: a few os.stat()
        while nothing changes."""
        if (self.stopping or not peerapi.paired(self.cfg)
                or not self.cfg.peer_accept_same):
            return False
        d = self.data()
        if not d["owed"] and not self._on(d):
            return False
        if time.monotonic() >= self._next:
            return True
        if self._stamps() != self._looked:
            # A moment later: whoever has changed it is then in the audit
            # log, and a second click goes along.
            now = time.monotonic()
            if self._saw is None:
                self._saw = now
            return now - self._saw >= 1
        return False

    def step(self) -> None:
        with self._lock:
            with self.file.changing() as d:
                self._fresh(d)
                self._look(d)
                new, missing = self._new(d), self._missing(d)
                mine = self._digest(d) if new or self._on(d) else ""
            self._looked, self._saw = self._stamps(), None
        late = time.monotonic() >= self._next
        if not mine or not late and (self._tries or not (new or missing)):
            return
        try:
            if not new and not missing and self._asked(mine):
                self._worked()
                return
            self.talk()
        except (PeerError, SettingsError) as exc:
            if self.error is None:
                self._failed(exc)

    def _asked(self, mine: str) -> bool:
        """Is all the same there? One short question."""
        try:
            got = peerapi.steady(self._link(), "same", {"digest": mine})
        except (PeerError, SettingsError) as exc:
            self._failed(exc)
            raise
        return got.get("same") is True

    def same(self, theirs: str) -> bool:
        """The other server's short question."""
        with self._lock:
            return hmac.compare_digest(self._digest(self.data()),
                                       str(theirs))

    # -- the other server speaks ----------------------------------------------------
    def hear(self, said: dict) -> dict:
        """What came through sealed.py, and the answer to it."""
        try:
            if why := self._closed():
                # What is to be done is for whoever looks at this server.
                return {"error": M(
                    "it may be a copy of another server, or it was renamed. "
                    "Nothing goes over until an admin has settled that "
                    "there: its own first page says how.",
                    "شاید کلون سرور دیگری باشد یا نامش عوض شده باشد. تا ادمین "
                    "همان‌جا تکلیفش را روشن نکند چیزی رد و بدل نمی‌شود: صفحهٔ "
                    "اول خودش می‌گوید چطور.")
                    if why == self.not_now() else why}
            if said.get("what") == "look":
                got = time.time()
                self._audit("same:look", "applied", ", ".join(
                    i for i in self.parts if i in said["parts"]),
                    "read for a comparison on the other server",
                    self._peer())
                with self._lock, self.file.changing() as d:
                    self._fresh(d)
                    return {**self._show([str(i) for i in said["parts"]]),
                            "id": d["id"], "heard": got, "now": time.time()}
            if said.get("what") != "things":
                return {"error": M("This server does not know that question.",
                                   "این سرور این سؤال را نمی‌شناسد.")}
            got = time.time()
            with self._lock:
                n, _ = self._merge(said, got, got)
                with self.file.changing() as d:
                    back = self._say(d)
                self._worked()
            return {**back, "heard": got, "took": n}
        except SettingsError as exc:
            return {"error": exc.msg}
        except (ValueError, TypeError, KeyError, AttributeError,
                IndexError) as exc:
            print("same on both servers: what came is not usable "
                  f"({type(exc).__name__})", flush=True)
            return {"error": M("What came is not usable.",
                               "آنچه رسید قابل استفاده نیست.")}

    def _show(self, ids: list[str]) -> dict:
        """The values as they are, for a preview on the other server."""
        out = {}
        for i in ids:
            if i in self.parts:
                try:
                    out[i] = self.parts[i].read()
                except Later:
                    raise Refused(
                        "The dashboard there is about to start again. Try "
                        "again in a moment.",
                        "داشبورد آنجا دارد دوباره شروع می‌شود. کمی بعد "
                        "دوباره امتحان کن.") from None
        return {"parts": out, "allow": list(self.cfg.allow_ips)}

    # -- the first time, by an admin ----------------------------------------------------
    def _ask_there(self, ids: list[str]) -> dict:
        sent, pair = time.time(), self._pair()
        try:
            back = sealed.ask(self._link(), {"what": "look", "parts": ids},
                              timeout=30)
        except PeerError as exc:
            self.older = isinstance(exc, peerapi.NoSuchCall)
            raise
        got = time.time()
        if "error" in back:
            raise self._their_no(back["error"])
        with self._lock, self.file.changing() as d:
            self._still(pair)
            # Before anything gets a time by it.
            self._fresh(d)
            self._hear_clock(d, back, sent, got)
        self.older, self.error = False, None
        return back["parts"]

    def preview(self, ids: list[str]) -> dict:
        """For each part: what is here, what is there, and what each choice
        would make of it. Nothing is changed."""
        ids = [i for i in ids if i in self.parts]
        there = self._ask_there(ids)
        here = {i: self.parts[i].read() for i in ids}
        token = secrets.token_urlsafe(18)
        now = time.monotonic()
        self._plans = {k: v for k, v in self._plans.items()
                       if now - v["made"] < CHOOSE_S}
        out = []
        plan = {"made": now, "here": {i: digest(v) for i, v in here.items()},
                "there": {i: digest(there.get(i, {})) for i in ids}}
        for i in ids:
            a, b = here[i], there.get(i, {})
            both = self.parts[i].together(a, b)
            rows = [self._row(self.parts[i], k, a.get(k), b.get(k),
                              both.get(k))
                    for k in sorted({*a, *b, *both})
                    if digest(a.get(k)) != digest(b.get(k))]
            out.append({"id": i, "title": self.parts[i].title,
                        "here": len(a), "there": len(b),
                        "same": len({*a, *b}) - len(
                            [r for r in rows if r["here"] or r["there"]]),
                        "rows": rows})
        self._plans[token] = plan
        return {"token": token, "parts": out}

    @staticmethod
    def _row(p: Part, key: str, here: Any, there: Any, both: Any) -> dict:
        def said(value: Any) -> Msg | None:
            return None if value is None else p.tell(key, value)
        return {"key": key, "name": p.name(key), "here": said(here),
                "there": said(there), "both": said(both),
                # The words are the same, and what they stand for is not.
                "secret": here is not None and there is not None
                and said(here) == said(there),
                "both_is": "here" if digest(both) == digest(here) else
                "there" if digest(both) == digest(there) else ""}

    def choose(self, token: str, how: dict[str, str], skip: list[str],
               by: str) -> dict:
        """`how`: part -> here, there or both. Both servers have it from now
        on, or neither."""
        plan = self._plans.get(token)
        if plan is None or time.monotonic() - plan["made"] > CHOOSE_S:
            raise Refused("That preview is too old. Look again.",
                          "آن پیش‌نمایش قدیمی شده است. دوباره ببین.")
        if any(not s.startswith("limits/")
               or s[7:] not in sameparts.LIMITS for s in skip):
            raise Refused("Only single limits can be left out.",
                          "فقط تک‌تک حدها را می‌شود کنار گذاشت.")
        if not how or any(i not in plan["here"] or h not in (
                "here", "there", "both") for i, h in how.items()):
            raise Refused("Choose for each part whose settings count.",
                          "برای هر بخش انتخاب کن تنظیمات کدام سرور بماند.")
        there = self._ask_there(list(how))
        with self._lock:
            here = {i: self.parts[i].read() for i in how}
            if any(digest(here[i]) != plan["here"][i]
                   or digest(there.get(i, {})) != plan["there"][i]
                   for i in how):
                raise Refused(
                    "Something was changed since you looked at it. Look "
                    "again at what would come out.",
                    "از وقتی نگاه کردی چیزی عوض شده است. دوباره ببین چه "
                    "درمی‌آید.")
            out = {}
            for i, h in how.items():
                a, b = here[i], there.get(i, {})
                out[i] = {"here": a, "there": b}.get(h)
                if out[i] is None:
                    out[i] = self.parts[i].together(a, b)
                self.parts[i].must_be(out[i])
            before = self.file.get()
            with self.file.changing() as d:
                self._fresh(d)
                for i in how:
                    self._tick(d, f"part:{i}", True, by)
                    self._values[i] = here[i]
                    for key in {*here[i], *there.get(i, {}), *out[i]}:
                        full = f"{i}/{key}"
                        if (full in skip) != self._yes(d, "skip:" + full):
                            self._tick(d, "skip:" + full, full in skip, by)
                        if full in skip:
                            continue
                        d["things"][full] = {
                            "at": self._stamp(d), "on": d["id"], "by": by,
                            "h": digest(out[i].get(key)),
                            "seen": digest(here[i].get(key)),
                            "base": [0.0, ""]}
                        self._give[full] = out[i].get(key)
                    d["revs"].update(self._revs(self.parts[i]))
                self._note_config(d)
        try:
            got = self.talk(by)
            self._written(by)
        except (PeerError, SettingsError):
            # Here nothing was written yet. If only the answer was lost, the
            # other server says so when it asks next.
            with self._lock, self.file.changing() as d:
                rev = d.get("rev", 0)
                d.clear()
                d.update(json.loads(json.dumps(before)), rev=rev)
                self._give.clear()
            raise
        return got

    def switch_off(self, part: str, by: str) -> None:
        """On both, as soon as the other one hears of it. What each has now,
        it keeps."""
        with self._lock, self.file.changing() as d:
            self._fresh(d)
            if part not in self.parts or not self._yes(d, f"part:{part}"):
                raise Refused("That is switched off already.",
                              "همین حالا خاموش است.")
            self._tick(d, f"part:{part}", False, by)
        self._soon()

    def _soon(self) -> None:
        """The other server hears of it now, or by itself later."""
        try:
            self.talk()
        except (PeerError, SettingsError):
            pass

    def leave_out(self, full: str, out: bool, whose: str, by: str) -> None:
        """One limit that each server keeps for itself. Taken in again, it is
        said `whose` counts: here or there."""
        pid, _, key = full.partition("/")
        if pid != "limits" or key not in sameparts.LIMITS:
            raise Refused("There is no such limit.", "چنین حدی نیست.")
        there = None
        if not out:
            if whose not in ("here", "there"):
                raise Refused("Whose value counts?", "مقدار کدام بماند؟")
            there = self._ask_there([pid])[pid][key]
        with self._lock:
            here = self.parts[pid].read()[key]
            with self.file.changing() as d:
                self._fresh(d)
                self._tick(d, "skip:" + full, out, by)
                if not out:
                    self._set(d, full, here if whose == "here" else there,
                              here, by)
        if out:
            self._soon()
        else:
            self.talk(by)
            self._written(by)

    def _set(self, d: dict, full: str, value: Any, here: Any, by: str
             ) -> None:
        self._give[full] = value
        it = d["things"].setdefault(full, {
            "at": 0.0, "on": "", "by": "", "h": digest(here),
            "seen": digest(here), "base": [0.0, ""]})
        self._before(it)
        it.update(at=self._stamp(d), on=d["id"], by=by, h=digest(value),
                  seen=digest(here))
        for k in ("why", "held", *(("prior",) if it["seen"] == it["h"]
                                   else ())):
            it.pop(k, None)

    def settle(self, full: str, whose: str, by: str) -> None:
        """A limit in a config.ini that was put back by hand: this server's
        for both, or the pair's here again."""
        pid = full.partition("/")[0]
        with self._lock, self.file.changing() as d:
            it = d["things"].get(full)
            if not it or not it.get("held") or whose not in ("here", "there"):
                raise Refused("There is nothing to decide about it any more.",
                              "دیگر چیزی برای تصمیم گرفتن نیست.")
            del it["held"]
            if whose == "here":
                it.update(at=self._stamp(d), on=d["id"], by=by, h=it["seen"])
                self._values[pid] = self.parts[pid].read()
        self.talk(by)

    def put_back(self, which: str, by: str) -> Msg:
        """What gave way to a change of the other server. It is a new change,
        and goes there like any other."""
        row = next((r for r in self.data()["replaced"] if r["id"] == which),
                   None)
        if row is None:
            raise Refused("That is not kept any more.",
                          "این دیگر نگه داشته نشده است.")
        pid, _, key = row["key"].partition("/")
        p = self.parts[pid]
        with self._lock:
            now = p.read().get(key)
            if digest(now) == digest(row["was"]):
                raise Refused("It is like that already.",
                              "همین حالا همین‌طور است.")
            with oplock.held("same"):
                left = p.write({key: (row["was"], by, time.time())},
                               {key: digest(now)})
            why = left.get(key)
            if why:
                why = why if isinstance(why, dict) else sameparts.NOT_VALID
                raise Refused(why["en"], why["fa"])
            with self.file.changing() as d:
                self._fresh(d)
                if self._yes(d, f"part:{pid}"):
                    self._set(d, row["key"], row["was"], row["was"], by)
                    self._values.setdefault(pid, {})[key] = row["was"]
        self.wrote({pid})
        self._soon()
        return p.name(key)

    def drop(self) -> None:
        """The two are paired no more: what is known of the other server, and
        what gave way to it, is nobody's any longer."""
        with self._lock:
            self._give.clear()
            self._plans.clear()
            self.trouble.clear()
            self.ok_at = self.error = None
            forget(self.cfg.path)

    # -- for the page ---------------------------------------------------------------
    def view(self) -> dict:
        d = self.data()
        rows = []
        for p in self.parts.values():
            tick = d["ticks"].get(f"part:{p.id}")
            its = {k: it for k, it in d["things"].items()
                   if k.startswith(p.id + "/")}
            last = max(its.values(), key=_ver, default=None)
            last = last if last and last["at"] else tick
            apart = [{"key": k, "name": p.name(k.partition("/")[2]),
                      "why": it.get("why"), "held": bool(it.get("held"))}
                     for k, it in sorted(its.items())
                     if it["seen"] != it["h"]]
            unsent = sum(list(_ver(it)) != it["base"] for it in its.values())
            away = [{"key": k, "name": p.name(k.partition("/")[2]),
                     "why": M(f"{self.cfg.peer_name} has not taken it yet",
                              f"{ltr(self.cfg.peer_name)} هنوز آن را نگرفته")}
                    for k in d.get("there") or () if k in its]
            on = bool(tick and tick["yes"])
            rows.append({
                "id": p.id, "title": p.title, "on": on, "things": sum(
                    it["h"] is not None for it in its.values()),
                "apart": apart, "unsent": unsent,
                "state": "off" if not on else
                "trouble" if p.id in self.trouble
                or p.id in self._unwritten else
                "waiting" if unsent or self.error else
                "differs" if apart or away else "same",
                "trouble": self.trouble.get(p.id) or self._unwritten.get(
                    p.id), "away": away,
                "last": {"at": last["at"], "by": last["by"],
                         "on": self._where(d, last["on"])} if last else None})
        skip = [{"key": t.partition(":")[2],
                 "name": self.parts[t.partition(":")[2].partition("/")[0]]
                 .name(t.partition("/")[2])}
                for t, it in sorted(d["ticks"].items())
                if t.startswith("skip:") and it["yes"]]
        there, here = set(d["allow"] or ()), set(self.cfg.allow_ips)
        link = peerapi.link_of(self.cfg)
        return {
            "paired": link is not None, "peer": self.cfg.peer_name,
            "here": self.cfg.display_name, "parts": rows, "left_out": skip,
            "limits": [{"key": f"limits/{k}", "name": it[0]}
                       for k, it in sameparts.LIMITS.items()],
            "ok_at": self.ok_at, "error": self.error, "older": self.older,
            "not_now": self._closed(), "never": NEVER_GO,
            "accepts": self.cfg.peer_accept_same,
            "shows": self.cfg.peer_accept_view,
            "min_version": MIN_VERSION,
            "clocks": abs(peerapi.apart(link)) if link else 0,
            "allow": None if d["allow"] is None else {
                "here": sorted(here - there), "there": sorted(there - here)},
            "replaced": [self._told(d, r)
                         for r in reversed(d["replaced"][-20:])]}

    def _told(self, d: dict, r: dict) -> dict:
        pid, _, key = r["key"].partition("/")
        p = self.parts[pid]
        return {"id": r["id"], "ts": r["ts"], "part": p.title,
                "name": p.name(key), "why": r["why"],
                "was": None if r["was"] is None else self._tell(
                    p, key, r["was"]),
                "by": r["by"], "on": self._where(d, r["on"]),
                "new_by": r["new_by"], "new_on": self._where(d, r["new_on"])}


def _mtime(path: str) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0


__all__ = ["Refused", "Same", "fa", "forget", "path_of"]
