"""Bring the other dashboard of the pair to the version that this one runs.

It is the other server's own self-update (update.py) that does it, with its
download from the releases, its checks and its way back. This server only says
"now", over the signed link, and which version: its own, never another one. So
a new version is tried on one server first and goes on to the other when it
has answered well here for a while.

One after the other: not while this dashboard is being updated, and while the
other one is, this one starts no update of its own.

The other server may refuse it: [peer] accept_updates = no.
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import TYPE_CHECKING

from . import __version__, i18n, oplock, peerapi, update, updater
from .i18n import M, Msg, ltr
from .settings import SettingsError
from .sources.peer import PeerError

if TYPE_CHECKING:
    from .state import AppState

WELL_S = 120                    # this version has run here for so long
ASK_S = 3                       # between two looks at how it goes
GIVE_UP_S = updater.RUNTIME_MAX_S + 600
SHOWN = ("version", "from", "stage", "result", "error", "why", "started",
         "updated", "running")


def _usable(run: object) -> dict | None:
    """What the other server says about its update, if it can be read."""
    if not isinstance(run, dict):
        return None
    try:
        why = run.get("error")
        return {**run, "updated": float(run.get("updated") or 0),
                "started": float(run.get("started") or 0),
                "error": why if isinstance(why, str) or (
                    isinstance(why, dict) and {"en", "fa"} <= why.keys())
                else None}
    except (TypeError, ValueError, OverflowError):
        return None


class PeerUpdate:
    def __init__(self, state: AppState):
        self.state, self.cfg = state, state.cfg
        self.version = __version__
        self.path = os.path.join(
            os.path.dirname(self.cfg.history_path) or ".", "peer-update.json")
        self._lock = threading.Lock()
        # What was started from here and has not ended yet, and what the last
        # look at it said.
        self.pending = self._read()
        self.last: dict | None = None
        self._next = 0.0

    def _read(self) -> dict | None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                got = json.load(fh)
            return {"version": str(got["version"]), "by": str(got["by"]),
                    "ts": float(got["ts"]), "host": str(got["host"])}
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _keep(self, pending: dict | None) -> None:
        self.pending = pending
        if pending is None:
            if os.path.exists(self.path):
                os.unlink(self.path)
            return
        fd = os.open(self.path + ".tmp",
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(fd, "w", encoding="utf-8") as fh:
            json.dump(pending, fh)
        os.replace(self.path + ".tmp", self.path)

    # -- the side that is updated ----------------------------------------------
    def hear(self, said: dict, who: str) -> dict:
        """The other server's call `update`."""
        out = {"ok": True, "version": self.version,
               "accepts": self.cfg.peer_accept_updates,
               "unavailable": update.unavailable(), "now": time.time()}
        if said.get("do") == "start":
            version = str(said.get("version") or "")[:20]
            why = self._start_here(version, who)
            self.state.store.audit(
                who, "peer:update", "refused" if why else "started", version,
                detail=i18n.pick(why) if why else f"from {self.version}")
            if why:
                return {**out, "ok": False, "why": why}
        run = update.last_run(self.cfg)
        return {**out, "run": {k: run.get(k) for k in SHOWN} if run else None}

    def _start_here(self, version: str, who: str) -> Msg | None:
        if not self.cfg.peer_accept_updates:
            return M("That server does not let itself be updated from here "
                     "(Settings, The other server, over there).",
                     "آن سرور اجازه نمی‌دهد از اینجا به‌روز شود (تنظیمات، سرور "
                     "دیگر، روی همان سرور).")
        if why := update.unavailable():
            return why
        if self.state.trial.state():
            return M("A settings change is waiting there to be kept or "
                     "undone.", "آنجا یک تغییر تنظیمات منتظر تأیید یا "
                     "برگرداندن است.")
        if busy := self.state.start_writing():
            return busy
        try:
            update.start(self.cfg, version, who)
        except (updater.UpdateError, oplock.Busy) as exc:
            return exc.msg
        finally:
            self.state.write_lock.release()
        return None

    # -- the side that asks ------------------------------------------------------
    def not_here(self) -> Msg | None:
        """Why this server's version should not go to the other one now."""
        if not update.as_tuple(self.version):
            return M("This server runs no released version.",
                     "این سرور نسخهٔ منتشرشده‌ای را اجرا نمی‌کند.")
        run = update.last_run(self.cfg)
        if run and run["running"]:
            return M("This dashboard is being updated itself.",
                     "خود این داشبورد دارد به‌روز می‌شود.")
        if time.time() - self.state.started < WELL_S:
            return M(f"This dashboard has only just started. {self.version} "
                     "goes to the other server when it has run here for two "
                     "minutes.",
                     "این داشبورد تازه راه افتاده. نسخهٔ "
                     f"{ltr(self.version)} وقتی دو دقیقه اینجا کار کرد به سرور "
                     "دیگر می‌رود.")
        return self.state.turns.running()

    def _ask(self, body: dict, timeout: float = 20) -> dict:
        link = peerapi.link_of(self.cfg)
        if not link:
            raise SettingsError("The two servers are not paired.",
                                "دو سرور جفت نشده‌اند.")
        try:
            return peerapi.call(link, "POST", "update", body, timeout)
        except peerapi.NoSuchCall:
            raise SettingsError(
                f"{self.cfg.peer_name} runs a version before 1.19.0, which "
                "cannot be updated from here. Update it there this once.",
                f"نسخهٔ {ltr(self.cfg.peer_name)} از 1.19.0 قدیمی‌تر است و از "
                "اینجا به‌روز نمی‌شود. همین یک بار از خود آن سرور به‌روزش کن."
            ) from None

    def look(self) -> dict:
        """For the page: the two versions, and what may be done. It asks the
        other server."""
        out: dict = {"here": self.version, "there": None, "older": False,
                     "can": False, "why": None, "run": None,
                     "accepts_here": self.cfg.peer_accept_updates,
                     "pending": bool(self.pending)}
        try:
            got = self._ask({"do": "look"})
        except SettingsError as exc:
            test = self.state.last_peer_test() or {}
            version = str(test.get("version") or "")
            return {**out, "there": version or None, "why": exc.msg,
                    "older": () < update.as_tuple(version)
                    < update.as_tuple(self.version)}
        except PeerError as exc:
            if self.pending:            # it is being started again
                return {**out, "run": self.last}
            return {**out, "why": M(f"It could not be asked: {exc}",
                                    f"از آن نشد پرسید: {ltr(exc)}")}
        out.update(there=str(got.get("version") or ""),
                   run=_usable(got.get("run")))
        out["older"] = () < update.as_tuple(out["there"]) \
            < update.as_tuple(self.version)
        if out["older"]:
            out["why"] = self.not_here() or got.get("unavailable") or (
                None if got.get("accepts") is True else
                M(f"{self.cfg.peer_name} does not accept updates from here. "
                  "It is set over there.",
                  f"{ltr(self.cfg.peer_name)} به‌روزرسانی از اینجا را قبول "
                  "نمی‌کند. این روی همان سرور تنظیم می‌شود."))
            out["can"] = out["why"] is None and not (
                self.pending or (out["run"] or {}).get("running"))
        return out

    def start(self, version: str, by: str) -> dict:
        with self._lock:
            if version != self.version:
                raise SettingsError(
                    f"Only {self.version}, which this server runs, can go to "
                    "the other one.",
                    f"فقط {ltr(self.version)}، که این سرور اجرا می‌کند، می‌تواند "
                    "به سرور دیگر برود.")
            if self.pending:
                raise SettingsError("The other server is being updated "
                                    "already.", "سرور دیگر همین حالا دارد "
                                    "به‌روز می‌شود.")
            if why := self.not_here():
                raise SettingsError(why["en"], why["fa"])
            # First: if the line breaks now, how it went is asked for.
            self._keep({"version": version, "by": by, "ts": time.time(),
                        "host": self.cfg.peer_host})
            self.last = None
            self._next = time.monotonic() + ASK_S
            try:
                got = self._ask({"do": "start", "version": version}, 60)
            except peerapi.Refused as exc:
                self._keep(None)
                raise SettingsError(exc.msg["en"], exc.msg["fa"]) from None
            except SettingsError:
                self._keep(None)
                raise
            except PeerError as exc:
                return {"run": None, "unsure": M(str(exc), ltr(exc))}
            if got.get("ok") is not True:
                self._keep(None)
                why = got.get("why") or M("refused", "رد شد")
                raise SettingsError(str(why["en"]), str(why["fa"]))
            self.last = _usable(got.get("run"))
            return {"run": self.last}

    # -- until it has ended (state._outside) ---------------------------------
    def due(self) -> bool:
        return self.pending is not None and time.monotonic() >= self._next

    def step(self) -> None:
        pending = self.pending
        if pending is None:
            return
        self._next = time.monotonic() + ASK_S
        if pending["host"] != self.cfg.peer_host:
            return self._over(pending, "unknown", "another server is paired")
        run = None
        try:
            got = self._ask({"do": "look"}, 10)
            run = _usable(got.get("run"))
            self.last = run or self.last
        except (PeerError, SettingsError):
            pass                        # it is being started again
        if (run and run.get("version") == pending["version"]
                and run.get("running") is False
                and run.get("updated") and self._is_ours(run, got)):
            ok = run.get("result") == "ok"
            self._over(pending, "applied" if ok else str(run.get("result")),
                       "" if ok else i18n.pick(run.get("error"))
                       or str(run.get("why") or ""))
        elif time.time() - pending["ts"] > GIVE_UP_S:
            self._over(pending, "unknown", "the other server did not say how "
                       "it ended")

    def _is_ours(self, run: dict, got: dict) -> bool:
        """Not a run to the same version of some time ago that failed. By how
        long it is over there (their clock), against here (ours)."""
        now = got.get("now")
        if not isinstance(now, (int, float)):
            return True
        return now - float(run.get("started") or 0) <= (
            time.time() - self.pending["ts"] + 30)

    def _over(self, pending: dict, outcome: str, detail: str) -> None:
        with self._lock:
            self._keep(None)
        self.state.store.audit(pending["by"], "update-peer", outcome,
                               pending["version"], detail=detail)
        self.state.check_peer(force=True)       # its new version is shown
