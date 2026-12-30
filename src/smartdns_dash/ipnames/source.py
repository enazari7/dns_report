"""Where the names are fetched from, fetching them, and how that goes.

The address and the token are in systems.json with the other secrets
(systems.py); what was fetched, and how the last time went, is in the table.

What began or ended is asked for every minute, at a second of its own on each
server; the list of all that is open every half an hour, for what was missed.
A list closes an assignment only if every page of it came whole, and the
assignment is missing in a second whole reading of it, too. An empty list, or
one much shorter than what is known, closes nothing.
"""

from __future__ import annotations

import contextlib
import math
import random
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable

from .. import i18n, outbound, systems
from ..config import Config
from ..i18n import M, Msg
from ..settings import SettingsError
from . import adapter, table
from .adapter import MOST_APART_S, Trouble

EVERY_S = 60
LIST_EVERY_S = 1800
WAIT_MOST_S = 900               # after errors, and after a refused token
FIRST_ROWS, MORE_ROWS = 1000, 5000
PAGES = 10                      # of changes in one round
READINGS = 4                    # of the list, for two that came whole
MOST_LISTED = 200_000           # open ones: more is not a list of users
BACK_S = 600                    # before the last good time, without a cursor
OLD_S = 600                     # from then on the names say how old they are
LATE_S = 1800                   # and from then on it is a warning
KEEP_MOST_DAYS = 183
MOST_BYTES = 2 ** 30
FEW = 10                        # under so many, half of them is not "much"
VIEWER_DAYS = 14                # as far back as the pages outside Logs go
_TOKEN = re.compile(r"[!-~]{1,2000}")


class Names:
    def __init__(self, cfg: Config, ask: Callable | None = None):
        self.cfg, self._ask = cfg, ask
        self.file = systems.kept(cfg.path)
        self.table = table.Table(table.path_of(cfg.history_path),
                                 cfg.names_only_assigned)
        self.stopping = False
        self._busy = threading.Lock()       # one round, or the deleting
        self._next = 0.0                    # monotonic
        self._for: tuple = ()               # the settings that _next is for
        self._began = time.monotonic()

    # -- the settings --------------------------------------------------
    def setup(self) -> dict | None:
        """What an admin has set up, also while it is off."""
        return self.file.get().get("names")

    def on(self) -> dict | None:
        it = self.setup()
        return it if it and it["on"] else None

    def seen_by(self, role: str) -> bool:
        """May this role see names? Only while there are any to see."""
        it = self.on()
        return bool(it) and (role in ("operator", "support", "logs")
                             or role == "viewer" and it["viewers"])

    def not_for_viewers(self) -> list[str]:
        """The names, while viewers may not see them: also of a system that
        is off or was taken away, for as long as they are stored."""
        return [] if self.seen_by("viewer") else self.table.all_words()

    def _source(self, it: dict) -> adapter.IpAssignmentsV1:
        return adapter.KINDS[it["kind"]](it["url"], it["token"], it["pin"],
                                         self._ask or outbound.ask)

    def wanted(self, url: str, token: str, pin: str = "") -> dict:
        """What was typed in, checked. Without a token the one that is there
        is meant, for the same address only: it is not sent to another."""
        url = outbound.check_url(url).rstrip("/")
        if "?" in url:
            raise SettingsError(
                "Only the base address, as https://panel.example.com",
                "فقط آدرس پایه، مثل https://panel.example.com")
        token, old = (token or "").strip(), self.setup()
        if not token and old and old["url"] == url:
            token = old["token"]
        if not _TOKEN.fullmatch(token):
            raise SettingsError(
                "The token is missing, or has spaces or letters that no "
                "token has.",
                "توکن نیست، یا فاصله یا حرفی دارد که در توکن نمی‌آید.")
        return {"kind": adapter.KIND, "url": url, "token": token,
                "pin": outbound.check_pin(pin)}

    def test(self, it: dict | None = None) -> list[dict]:
        """Asks the other system now. Nothing is kept."""
        it = it or self.setup()
        if not it:
            raise SettingsError("No system is set up.",
                                "سیستمی تنظیم نشده است.")
        return self._source(it).test()

    def set(self, it: dict, by: str = "",
            held: Callable = contextlib.nullcontext) -> list[dict]:
        """Asked before it is kept: a mistake shows now. The read-only
        accounts see no names until an admin wants that: often they are
        mobile numbers."""
        steps = self.test(it)
        if not all(s["ok"] for s in steps if s["what"] != "clock"):
            bad = next(s["said"] for s in steps
                       if not s["ok"] and s["what"] != "clock")
            raise SettingsError(
                f"Nothing was changed. {bad['en']}",
                f"چیزی عوض نشد. {bad['fa']}")
        with held(), self.file.changing() as d:
            old = d.get("names") or {}
            same = old.get("url") == it["url"]
            d["names"] = {
                **it, "id": old["id"] if same else secrets.token_hex(4),
                "on": True, "viewers": old.get("viewers", False), "by": by,
                # Of another system nothing has come yet.
                "first": same and old.get("first", False),
                "created": int(time.time())}
        return steps

    def change(self, held: Callable = contextlib.nullcontext, **what: bool
               ) -> dict:
        """`on`, `viewers`, or `first`: users are shown instead of
        addresses. That one only once there is something to show."""
        if what.get("first") and not self._came():
            raise SettingsError(
                "The names have to come whole once before users can be shown "
                "instead of addresses.",
                "پیش از نمایش کاربر به‌جای آدرس، نام‌ها باید یک بار کامل "
                "آمده باشند.")
        with held(), self.file.changing() as d:
            if not d.get("names"):
                raise SettingsError("No system is set up.",
                                    "سیستمی تنظیم نشده است.")
            d["names"].update(what)
            return dict(d["names"])

    def _came(self) -> bool:
        it, state = self.on(), self.table.state()
        return bool(it) and state.get("id") == it["id"] and (
            state.get("ok") is not None and not state.get("behind"))

    def remove(self, held: Callable = contextlib.nullcontext) -> dict:
        """The address and the token. What was fetched stays: forget()."""
        with held(), self.file.changing() as d:
            old = d.get("names")
            if not old:
                raise SettingsError("No system is set up.",
                                    "سیستمی تنظیم نشده است.")
            d["names"] = None
            return old

    def forget(self) -> int:
        """Delete every name. After it was switched off: a round that is
        going on notices that before it writes."""
        with self._busy:
            return table.delete(self.table.path)

    # -- how it goes -----------------------------------------------------
    def view(self) -> dict:
        """For Settings: never the token."""
        it, state = self.setup(), self.table.state()
        return {
            "set": bool(it),
            "stored": bool(table.files(self.table.path)),
            **({k: it[k] for k in ("kind", "url", "pin", "on", "viewers",
                                   "by", "created")} if it else {}),
            "first": bool(it and it.get("first")), "came": self._came(),
            "ok": state.get("ok"), "behind": bool(state.get("behind")),
            "failed": state.get("failed"),
            "list": (lambda one: one and {
                **one, "words": LIST_NOTES.get(one["note"])})(
                state.get("list")),
            "apart": state.get("apart"), "skipped": state.get("skipped"),
            "trimmed": state.get("trimmed"),
            "trouble": self.file.trouble, **self.table.numbers()}

    def brief(self, now: float | None = None) -> dict:
        """For every page: how good the names are. `first`: users are shown
        instead of addresses, which needs some to show. `since`: before then
        nobody is known."""
        now = time.time() if now is None else now
        state = self.table.state()
        ok = state.get("ok")
        loading = ok is None or bool(state.get("behind"))
        return {"ok": ok, "now": now,
                "old": ok is not None and now - ok > OLD_S,
                "loading": loading, "since": state.get("since"),
                "first": bool((self.setup() or {}).get("first")
                              and not loading and self.table.any())}

    def certain_to(self, now: float | None = None) -> int:
        """Until when is what is known all there is? While the other system is
        not heard an address may have another user by now: who had it stays
        beside a row, with the age of the names, and nothing is counted for
        that one."""
        how = self.brief(now)
        return int(how["ok"]) if how["old"] else table.FOR_EVER

    def health(self) -> dict | None:
        """For the check in Health: numbers, and no word of the other
        system's. None: not in use."""
        it = self.on()
        if not it:
            return None
        s = self.table.state()
        mine = s.get("id") == it["id"]
        return {"ips": self.table.numbers()["ips"],
                "since": it["created"],
                **({k: s.get(k) for k in ("ok", "behind", "apart", "skipped",
                                          "trimmed")} if mine else {}),
                "why": (s.get("failed") or {}).get("kind") if mine else None,
                "list": (s.get("list") or {}).get("note") if mine else None}

    # -- asking for names ------------------------------------------------
    @staticmethod
    def since(role: str) -> int:
        """The first second that this role may ask about."""
        return (int(time.time()) - VIEWER_DAYS * 86400 if role == "viewer"
                else 0)

    def who(self, asks: list[tuple[str, int, int]], role: str
            ) -> list[tuple[list[table.Had], bool | str]]:
        """table.who() for a role that may see them. While a part of the
        past is still coming in, an end may be missing: nothing is said."""
        none: tuple[list[table.Had], bool | str] = ([], False)
        if not self.seen_by(role) or self.brief()["loading"]:
            return [none] * len(asks)
        first = self.since(role)
        # The part that this role may see: a time that ends before it is none.
        got = self.table.who([(ip, max(t0, first), t1)
                              for ip, t0, t1 in asks])
        return [none if ask[2] < first else g
                for ask, g in zip(asks, got, strict=True)]

    def find(self, text: str, t0: float, t1: float, role: str,
             most: int = 500) -> dict:
        """The users that a text can mean; and, when it is one, or exactly
        the name of one, that one's addresses with their times."""
        out: dict = {"users": [], "more": False, "user": "", "spans": [],
                     "spans_more": False}
        text = adapter.visible((text or "").strip())[:adapter.MOST_NAME]
        if not text or not self.seen_by(role) or self.brief()["loading"]:
            return out
        first = self.since(role)
        t0 = max(t0, first)
        same = str.lower
        if self.brief()["first"]:
            same = table.plain
            out["users"], out["more"] = self.table.users_called(text, first)
            out["shown"] = self.table.called(out["users"])
        else:
            out["users"], out["more"] = self.table.users(text, first)
        exact = [u for u in out["users"] if u == text] or [
            u for u in out["users"] if same(u) == same(text)]
        if len(exact) == 1 or len(out["users"]) == 1:
            out["user"] = (exact or out["users"])[0]
            spans, out["spans_more"] = self.table.of_user(
                out["user"], int(t0), int(t1), most)
            out["spans"] = [{"ip": ip, "start": a, "end": b}
                            for ip, a, b in spans]
        return out

    # -- fetching --------------------------------------------------------
    def due(self) -> bool:
        """Asked every second or two: one os.stat() while nothing changes."""
        it = self.on()
        if not it:
            self._for = ()
            return False
        which = (it["id"], it["url"], it["token"], it["pin"])
        if which != self._for:
            # New ones at once; at a start of the service at a second of its
            # own, so that ten servers do not ask together.
            first = not self._for and time.monotonic() - self._began < 30
            self._for = which
            self._next = time.monotonic() + (
                random.uniform(2, EVERY_S) if first else 0)
        return time.monotonic() >= self._next

    def step(self) -> None:
        """One round. Never raises for the other system's sake."""
        it = self.on()
        if not it:
            return
        with self._busy:
            failed = 0
            try:
                failed = self._round(it, time.time())
            except (sqlite3.Error, OSError) as exc:
                # Ours, not theirs: the disk is full, the file is broken.
                failed = 4
                print("user names: the table could not be written: "
                      f"{type(exc).__name__}: {exc}", flush=True)
            except _Gone:
                pass
        self._next = time.monotonic() + (EVERY_S if not failed else min(
            WAIT_MOST_S, EVERY_S * 2 ** min(failed, 10)))

    def _still(self, it: dict) -> None:
        """Before anything is written: is it still wanted? A command may
        have switched it off, or changed it, meanwhile."""
        now = self.on()
        if self.stopping or not now or any(
                now[k] != it[k] for k in ("id", "url", "token")):
            raise _Gone

    def _round(self, it: dict, now: float) -> int:
        """0, or for how many rounds nothing has come."""
        self._still(it)
        with self.table.writing() as w:
            state = w.state()
            if state.get("id") != it["id"]:
                # The first time, or another system than before: what that
                # one said last is no more than what it knew then.
                self._still(it)
                if state.get("ok"):
                    w.close_all(state["ok"])
                state = {"id": it["id"]}
            source = self._source(it)
            try:
                self._changes(source, it, w, state, now)
                state.update(ok=now, failed=None)
            except Trouble as exc:
                self._still(it)
                was = state.get("failed") or {}
                n = was.get("n", 0) + 1
                if exc.kind in ("token", "denied"):
                    n = max(n, 4)           # not every minute
                state["failed"] = {
                    "kind": exc.kind, "n": n, "ts": now,
                    "since": was.get("since", now),
                    "why": exc.msg}
                w.note(state)
                return n
            if not state.get("behind") and not (
                    0 <= now - state.get("list_at", 0) < LIST_EVERY_S):
                self._list(source, it, w, state, now)
            self._still(it)
            if not 0 <= now - state.get("tidied", 0) < 86400:
                days = min(KEEP_MOST_DAYS, max(
                    self.cfg.activity_keep_days,
                    self.cfg.history_retention_days))
                w.tidy(now - days * 86400, 2 ** 62)
                state["tidied"] = now
            if n := w.tidy(0, MOST_BYTES):
                state["trimmed"] = {"ts": now, "n": n}
            state["since"] = w.first()
            w.note(state)
        return 0

    def _changes(self, source: adapter.IpAssignmentsV1, it: dict,
                 w: table.Writer, state: dict, now: float) -> None:
        cursor, since = state.get("cursor", ""), None
        if not cursor and state.get("ok"):
            since = state["ok"] - BACK_S
        limit = FIRST_ROWS
        skipped = 0
        for n in range(PAGES):
            try:
                page = source.changes(cursor, since, limit)
            except Trouble as exc:
                if exc.kind != "cursor" or not cursor or n:
                    raise
                # A little before the last good time; rows that come twice
                # are the same rows.
                cursor, since = "", state.get("ok") and state["ok"] - BACK_S
                page = source.changes("", since, limit)
            self._still(it)
            cursor, since, limit = page.cursor or cursor, None, MORE_ROWS
            skipped += page.skipped
            state.update(cursor=cursor, behind=page.more)
            w.put(page.rows, state)
            if not page.more:
                break
        if skipped:
            state["skipped"] = {"n": skipped, "ts": now}
        elif now - (state.get("skipped") or {}).get("ts", now) > 86400:
            state["skipped"] = None

    def _list(self, source: adapter.IpAssignmentsV1, it: dict,
              w: table.Writer, state: dict, now: float) -> None:
        """All that is open now. That it fails is no reason to say that the
        names are old: what begins and ends comes with the changes."""
        closed = 0
        state["list_at"] = now
        try:
            ahead = source.health().ahead
            state["apart"] = None if ahead is None else round(ahead, 1)
            w.begin_list()
            # One that ends while the pages are read moves the rest up by
            # one, and a row can be missed. Not twice.
            known, n, whole, note = w.open_ones(now), 0, 0, "partly"
            why = None
            for reading in range(1, READINGS + 1):
                n, not_whole = self._read_list(source, it, w, reading)
                if not_whole:
                    why = not_whole
                    continue
                if n < known and (n == 0 or known >= FEW and n < known / 2):
                    note = "short"
                    break
                whole += 1
                if whole == 2 or not w.absent(now):
                    self._still(it)
                    closed = w.close_absent(
                        now, (state.get("list") or {}).get("whole", 0))
                    note = ""
                    break
            state["list"] = {
                "ts": now, "n": n, "note": note, "closed": closed,
                **({"why": why} if note == "partly" and why else {}),
                "whole": (state.get("list") or {}).get("whole", 0)
                if note else now}
        except Trouble as exc:
            state["list"] = {**(state.get("list") or {}), "ts": now,
                             "note": "failed", "why": exc.msg}
            state["list_at"] = now - LIST_EVERY_S + WAIT_MOST_S

    def _read_list(self, source: adapter.IpAssignmentsV1, it: dict,
                   w: table.Writer, reading: int) -> tuple[int, Msg | None]:
        """(How many different ones, why it did not come whole): every page
        has to fit, and all of them the total."""
        total, page_no, seen, moved = None, 1, 0, False
        # `twice`: the same row twice on one page. One answer is of one
        # moment, so the other system has it twice, and none is missing; on
        # two pages it may stand for one that slipped through. Its total may
        # count such a row once or twice. If once, the last ones are on a
        # page that the total does not ask for, and what it says of there
        # being more may come from that total. So one more page is read:
        # only if that brings nothing new, the total counts rows.
        twice = unfit = ended = n = 0
        fits = whole = False
        while True:
            try:
                page = source.current(page_no, MORE_ROWS)
            except Trouble as exc:
                if fits and page.more is False and exc.kind == "answer":
                    whole = True        # there is no such page, as it said
                    break
                raise
            self._still(it)
            w.put(page.rows, reading=reading)
            seen += len(page.rows) + page.skipped
            twice += len(page.rows) - len(
                {(r.ip, r.start, r.ref, r.user) for r in page.rows})
            unfit += page.skipped
            ended += sum(r.end is not None for r in page.rows)
            moved = moved or total not in (None, page.total)
            total = page.total
            if total > MOST_LISTED:
                raise Trouble(
                    "answer", f"It says that {total} assignments are open. "
                    f"More than {MOST_LISTED} are not read.",
                    f"می‌گوید {i18n.fa(total)} تخصیص باز است. بیشتر از "
                    f"{i18n.fa(MOST_LISTED)} خوانده نمی‌شود.")
            before, n = n, w.listed(reading)
            whole = n == total or fits and n == before
            fits = n + twice == total == seen
            # As many pages as the total needs, however full each one is.
            if whole or (not page.rows and not page.skipped) or \
                    page_no > math.ceil(total / 100) + 1 or \
                    seen >= total and (not twice or n == before):
                break
            page_no += 1
        if whole and not (moved or unfit or ended):
            return n, None
        en, fa = "", ""
        if unfit:
            en += f" {unfit} rows do not fit."
            fa += f" {i18n.fa(unfit)} ردیف جور نیست."
        if ended:
            en += f" {ended} of them have an end."
            fa += f" {i18n.fa(ended)} تای آن‌ها پایان دارد."
        return n, M(
            "The last list of open assignments did not come whole, or changed "
            f"meanwhile: it says that there are {total}, and {n} different "
            f"ones came.{en} Nothing was closed because of it.",
            "آخرین فهرست تخصیص‌های باز کامل نیامد یا در همان حین عوض شد: "
            f"می‌گوید {i18n.fa(total)} تا هست، و {i18n.fa(n)} تای متفاوت آمد."
            f"{fa} به‌خاطرش چیزی بسته نشد.")


class _Gone(Exception):
    """Switched off, changed, or the service stops."""


# What the check in Health says of it.
WHY: dict[str, Msg] = {
    "token": M("it does not take the token",
               "توکن را نمی‌پذیرد"),
    "denied": M("it does not let this server in",
                "این سرور را راه نمی‌دهد"),
    "shape": M("its answer is not of the shape that was agreed",
               "جوابش به شکلی که قرار بود نیست"),
    "answer": M("it answers with an error", "با خطا جواب می‌دهد"),
    "cursor": M("it answers with an error", "با خطا جواب می‌دهد"),
    "down": M("it does not answer", "جواب نمی‌دهد"),
}
LIST_NOTES: dict[str, Msg] = {
    "partly": M("The last list of open assignments did not come whole, or "
                "changed meanwhile: nothing was closed because of it.",
                "آخرین فهرست تخصیص‌های باز کامل نیامد یا در همان حین عوض شد: "
                "به‌خاطرش چیزی بسته نشد."),
    "short": M("The last list of open assignments was empty or much shorter "
               "than what is known here: the names were kept.",
               "آخرین فهرست تخصیص‌های باز خالی یا خیلی کوتاه‌تر از چیزی بود که "
               "اینجا هست: نام‌ها نگه داشته شد."),
    "failed": M("The last list of open assignments did not come.",
                "آخرین فهرست تخصیص‌های باز نیامد."),
}
__all__ = ["LATE_S", "LIST_NOTES", "MOST_APART_S", "OLD_S", "WHY", "Names"]
