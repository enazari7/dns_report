"""When the health checks run, what is remembered, and what becomes an alert.

Only the service runs them. Every other process (`status`) reads the results
it left in the history.

Two runs never overlap: a lock file keeps out another process as well. A
scheduled round that finds it taken (by the ping check run again on its
own, say) runs right after, at the next look; only checks that ran in the
meantime are left out.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import traceback
from collections.abc import Callable
from dataclasses import asdict

try:
    import fcntl
except ImportError:                         # not on Windows
    fcntl = None                            # type: ignore[assignment]

from . import __version__, i18n, resources, systems
from .alerts import SEVERITIES, Finding
from .checks import (
    CHECKS,
    Check,
    ErrorCounter,
    Look,
    Result,
    hidden_key,
    ping_key,
)
from .config import Config
from .i18n import M, Msg
from .ipnames.source import Names
from .references import References
from .sources import dnsdist
from .sources.dnsdist import DnsdistConsole
from .sources.quiet import Quiet, Stopped

# Time for the other services to settle after a boot.
FIRST_RUN_S = 30
# "Check now", for everybody together.
MANUAL_S = 60
# A result this many intervals old says nothing about now.
TOO_OLD = 3
# Runs in a row that could not find out: then that is worth an event of its
# own. The problems found before stay as they were.
UNKNOWN_RUNS = 3

_LEVELS = {"critical": "bad", "warning": "warn"}
_SECRET_NAME = re.compile(r"KEY|PASS|TOKEN|SECRET", re.I)


class Busy(Exception):
    """Not now. The message is for whoever pressed the button."""

    def __init__(self, en: str, fa: str):
        super().__init__(en)
        self.msg: Msg = M(en, fa)


def _short(problem: dict) -> Msg:
    """A result that 1.5.0 left behind does not have one."""
    return problem.get("short") or i18n.plain(problem["subject"])


def _decided_at(r: dict) -> float | None:
    """When the run ran whose findings stand: the last one that could tell.
    One run of a check is one occurrence of what it found; a run that could
    not tell is none."""
    if "decided_at" in r:
        return r["decided_at"]
    return r.get("ran_at") if r.get("level") != "unknown" else None


def _standing(r: dict) -> list[dict]:
    """The problems of the last run that could tell. A run that could not
    (a command timed out, the check broke, the result is old) changes
    nothing: its event is neither closed nor opened again."""
    if r.get("level") != "unknown":
        return r.get("problems") or []
    return r.get("carried") or []


class HealthCenter:
    def __init__(self, cfg: Config, store, sampler: resources.Sampler,
                 watched: frozenset = frozenset(),
                 applied_at: Callable[[], float] = lambda: 0.0,
                 explained: Callable[[float], bool] = lambda t: False):
        self.cfg, self.store, self.sampler = cfg, store, sampler
        self.watched, self.applied_at = watched, applied_at
        self.explained = explained
        self.commands = Quiet()
        self.console = DnsdistConsole(cfg.console, cfg.dnsdist_key, timeout=5,
                                      run=self.commands.run)
        self.errors = ErrorCounter()
        self.running = False
        self._taken = threading.Lock()
        self._manual_at = float("-inf")         # monotonic
        self.results: dict[str, dict] = {}
        for row in store.saved_checks():
            try:
                self.results[row["id"]] = json.loads(row["result"])
            except ValueError:
                continue
        self._next: dict[str, float] = {}
        # A scheduled round that found the run taken: (check, when it was
        # due), run at the next look.
        self._owed: dict[str, tuple[Check, float]] = {}
        self._again = 0.0                       # see again()
        self.ping_errors: Callable[[], dict] = dict
        self.ping_live: Callable[[], dict] = dict
        # gametests.Runner.view(), or None while no test is set.
        self.games: Callable[[], list[dict] | None] = lambda: None
        # telegram.Telegram.health(), or None while it is off.
        self.telegram: Callable[[], dict | None] = lambda: None
        # wayout.WayOut.open()
        self.way_open: Callable[[], bool] = lambda: False
        self.references = References(cfg, store)
        self.names = Names(cfg)

    def rename_ping_keys(self) -> None:
        """What a version before 1.9.5 left: an event that is open is not
        told again under a new name, and the old ones give nothing away."""
        def renamed(key: str) -> str:
            return hidden_key(self.cfg.secret_key, key)
        r = self.results.get("ping") or {}
        for p in (r.get("problems") or []) + (r.get("carried") or []):
            p["key"] = renamed(p["key"])
        self.store.rename_parts("health:ping", renamed)

    def ping_gone(self) -> bool:
        """Is there a problem of a target that is not pinged any more?"""
        now = {ping_key(self.cfg.secret_key, t)
               for t in self.cfg.ping_targets if t.enabled}
        return any(p["key"] not in now
                   for p in _standing(self.results.get("ping") or {}))

    # -- which, and when -----------------------------------------------
    def checks(self) -> list[Check]:
        """Those that fit this server's role, and what is set up here."""
        return [c for c in CHECKS if c.role in ("", self.cfg.health_role)
                and (c.id != "names" or self.names.on())
                and (c.id != "games" or self.games() is not None)
                and (c.id != "telegram" or self.telegram() is not None)]

    def interval(self, every: str) -> float:
        return 60.0 * getattr(self.cfg, f"health_{every}_minutes")

    def due(self, now: float) -> list[Check]:
        """What should run now, and note when it should the next time.

        All that is due runs together, so that the ten-minute check never
        takes the place of the five-minute ones. Rounds that were missed are
        not made up for.
        """
        out = []
        for every in ("fast", "relay", "slow"):
            step = self.interval(every)
            group = [c for c in self.checks() if c.every == every]
            if every not in self._next:
                # What another version found is in that version's words.
                last = min((r["ran_at"] if r.get("by") == __version__ else 0
                            for r in (self.results.get(c.id, {})
                                      for c in group)), default=0)
                self._next[every] = min(max(now + FIRST_RUN_S, last + step),
                                        now + step)
            # The clock of this machine may have been put back.
            self._next[every] = min(self._next[every], now + step)
            if now < self._next[every]:
                continue
            behind = now - self._next[every]
            self._next[every] += step * (1 + behind // step)
            out += group
        return out

    def soon(self) -> None:
        """The role has changed, and with it what is expected."""
        self._next = dict.fromkeys(self._next, 0.0)

    def again(self) -> None:
        """Those that found something before now run at the next look."""
        self._again = time.time()

    def decided_at(self, check: str) -> float:
        """When this one was last able to tell."""
        r = self.results.get(check)
        return (_decided_at(r) if r else None) or 0.0

    def poll(self) -> bool:
        """Run what is due, and what has changed since it last looked (its
        config, say: a fix should not wait an hour). True if something ran."""
        now = time.time()
        due = self.due(now)
        # Owed from a round that found the run taken, unless it has run since.
        due += [c for c, at in self._owed.values() if c not in due
                and (self.results.get(c.id) or {}).get("ran_at", 0) < at]
        if self._again > now:                   # the clock was put back
            self._again = 0.0
        due += [c for c in self.checks() if c not in due
                and _standing(self.results.get(c.id) or {})
                and self.results[c.id].get("ran_at", 0) < self._again]
        due += [c for c in self.checks() if c not in due and c.changed
                and self._changed(c)]
        if not due:
            self._owed = {}
            return False
        if self.run(due):
            self._owed = {}
            return True
        for c in due:
            self._owed.setdefault(c.id, (c, now))
        return False

    def _changed(self, check: Check) -> bool:
        data = (self.results.get(check.id) or {}).get("data") or {}
        try:
            return bool(check.changed(data))
        except Exception:  # noqa: BLE001 - then it waits for its turn
            return False

    def start_manual(self) -> None:
        """May somebody start a run now? Raises Busy if not. Everybody may
        ask, and it costs some DNS queries and a few programs, so once a
        minute."""
        left = self._manual_at + MANUAL_S - time.monotonic()
        if left > 0:
            n = int(left) + 1
            raise Busy(f"It can be started once a minute: {n} more seconds.",
                       f"دقیقه‌ای یک بار می‌شود: {i18n.fa(n)} ثانیهٔ دیگر.")
        if self.running or self._taken.locked():
            raise Busy("A check is already running.",
                       "همین حالا یک بررسی در حال اجراست.")
        self._manual_at = time.monotonic()

    # -- running -------------------------------------------------------
    def run(self, checks: list[Check] | None = None, wait: float = 0) -> bool:
        """Run these, or all. False if another run is still going. `wait`:
        for "Check now", which must not be lost to a scheduled run that began
        a moment after the button was pressed."""
        if not self._taken.acquire(timeout=wait) if wait else (
                not self._taken.acquire(blocking=False)):
            return False
        lock = None
        try:
            lock = self._lock_file()
            if lock is None:
                return False
            self.running = True
            for check in self.checks() if checks is None else checks:
                self._one(check)
            return True
        except Stopped:
            return False
        finally:
            self.running = False
            if lock is not None:
                if fcntl is not None:       # not only closed: oplock.let_go
                    fcntl.flock(lock, fcntl.LOCK_UN)
                lock.close()
            self._taken.release()

    def _lock_file(self):
        """The open lock file, or None if somebody else holds it."""
        path = self.cfg.health_lock
        os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
        fh = open(path, "a", encoding="ascii")  # noqa: SIM115 - held open
        if fcntl is not None:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                fh.close()
                return None
        return fh

    def _one(self, check: Check) -> None:
        if self.commands.stopping:
            raise Stopped
        old = self.results.get(check.id, {})
        began = time.monotonic()
        look = Look(self.cfg, self.commands.run, self.console, self.sampler,
                    self.errors, self._ask, old.get("data") or {},
                    self.watched, self.applied_at(), self.explained,
                    ping_errors=self.ping_errors(),
                    ping_live=self.ping_live(), standing=_standing(old),
                    references=self.references.said(),
                    games=self.games() if check.id == "games" else None,
                    names=self.names.health() if check.id == "names"
                    else None,
                    telegram=self.telegram() if check.id == "telegram"
                    else None,
                    way_open=check.id == "exit" and self.way_open())
        try:
            result = check.look(look)
        except Stopped:
            raise
        except Exception as exc:  # noqa: BLE001 - the others still can run
            traceback.print_exc()
            result = Result(M("The check itself failed.",
                              "خود بررسی خطا داد."),
                            details=[f"{type(exc).__name__}: {exc}"],
                            data=look.previous, level="unknown")
        # How many runs in a row, so not after a long break.
        recent = look.now - old.get("ran_at", 0) <= (
            TOO_OLD * self.interval(check.every))
        before = {p["key"]: p["seen"] for p in _standing(old) if recent}
        level = result.level or max(
            (_LEVELS.get(p.severity, "ok") for p in result.problems),
            key=("ok", "warn", "bad").index, default="ok")
        got = {
            "id": check.id, "by": __version__, "ran_at": look.now,
            "took_ms": round(1000 * (time.monotonic() - began)),
            "level": level,
            "summary": result.summary, "details": result.details,
            "problems": [{**asdict(p), "seen": before.get(p.key, 0) + 1}
                         for p in result.problems],
        }
        if level == "unknown":
            # Not known now: what was found before stands, counted as it was.
            got["carried"] = _standing(old)
            got["unknown_runs"] = old.get("unknown_runs", 0) + 1
            got["decided_at"] = _decided_at(old)
        else:
            got["decided_at"] = look.now
        got = self._without_secrets(got)
        got["data"] = result.data
        self.results[check.id] = got
        self.store.save_check(check.id, look.now,
                              json.dumps(got, ensure_ascii=False))

    def _ask(self, name: str, servers: list[str]) -> dict:
        """A DNS question, unless the service is stopping: with a resolver
        that says nothing, a round of them takes half a minute."""
        if self.commands.stopping:
            raise Stopped
        return dnsdist.ask(name, servers)

    def _without_secrets(self, value):
        """No check prints one. But they quote scripts and journals, so look
        before it is stored, sent to a browser or put into an alert."""
        cfg = self.cfg
        secrets = {v for k, v in cfg.env().items() if _SECRET_NAME.search(k)}
        secrets |= {cfg.secret_key, cfg.metrics_token,
                    cfg.alerts_telegram_token, cfg.alerts_webhook_url,
                    systems.bot_token(cfg.path)}
        secrets = {s for s in secrets if len(s) >= 6}

        def clean(v):
            if isinstance(v, str):
                for s in secrets:
                    v = v.replace(s, "***")
                return v
            if isinstance(v, dict):
                return {k: clean(x) for k, x in v.items()}
            return [clean(x) for x in v] if isinstance(v, (list, tuple)) else v
        return clean(value)

    def stop(self) -> None:
        self.commands.stop()

    # -- what it means -------------------------------------------------
    def current(self) -> list[dict]:
        """The last result of each check, in the order of the list. One that
        is too old is there, but says "unknown"."""
        now, out = time.time(), []
        if not self.cfg.health_enabled:
            return out
        for check in self.checks():
            r = self.results.get(check.id)
            if r is None:
                continue
            if now - r["ran_at"] > TOO_OLD * self.interval(check.every):
                r = {**r, "level": "unknown", "problems": [],
                     "carried": _standing(r), "decided_at": _decided_at(r), "summary": M(
                    "The last result is too old to say anything about now.",
                    "آخرین نتیجه قدیمی‌تر از آن است که چیزی دربارهٔ حالا "
                    "بگوید.")}
            out.append(r)
        return out

    def findings(self) -> list[Finding]:
        """What has been wrong for long enough to become an event: one for
        each check, however many things it found."""
        out = []
        for r in self.current():
            if r.get("unknown_runs", 0) >= UNKNOWN_RUNS:
                n = r["unknown_runs"]
                out.append(Finding(
                    f"health:{r['id']}:unknown", "health", "info", r["id"],
                    M(f"This check could not find out {n} times in a row: "
                      f"{r['summary']['en']}",
                      f"این بررسی {i18n.fa(n)} بار پشت سر هم نتوانست چیزی "
                      f"بفهمد: {r['summary']['fa']}"),
                    parts=[{"key": "unknown", "severity": "info",
                            "detail": r["summary"],
                            "short": M("not known", "معلوم نیست")}],
                    seen=str(r.get("ran_at") or "")))
            found = [p for p in _standing(r)
                     if 0 < p["needs"] <= p["seen"]]
            if found:
                out.append(Finding(
                    f"health:{r['id']}", "health",
                    min((p["severity"] for p in found), key=SEVERITIES.index),
                    ", ".join(dict.fromkeys(p["subject"] for p in found)),
                    M(*(" ".join(p["detail"][lang] for p in found)
                        for lang in i18n.LANGS)),
                    parts=[{"key": p["key"], "severity": p["severity"],
                            "grade": p.get("grade", 0),
                            "detail": p["detail"], "short": _short(p),
                            **({"peak": p["peak"]} if p.get("peak") else {})}
                           for p in found],
                    seen=str(_decided_at(r) or "")))
        return out

    def last_words(self, event: dict) -> dict | None:
        """What the history keeps of an event of a check that is over now:
        an exit address that is again what it was."""
        if event["fingerprint"] != "health:exit":
            return None
        r = next((r for r in self.current() if r["id"] == "exit"), None)
        had = {p["key"] for p in event["parts"]}
        said = [b["text"] for which, b in (((r or {}).get("data") or {}).get(
            "back") or {}).items() if f"{which}:{b['was']}" in had]
        return M(*(" ".join(t[lang] for t in said)
                   for lang in i18n.LANGS)) if said else None

    def exits(self) -> dict[str, str | None]:
        """The two exit addresses, as they were at the last look."""
        r = next((r for r in self.current() if r["id"] == "exit"), None)
        data = (r or {}).get("data") or {}
        answered = (data.get("answered") or ()
                    ) if r and r["level"] != "unknown" else ()
        return {w: data.get(w) if w in answered else None
                for w in ("public", "google")}

    def brief(self) -> dict[str, dict]:
        """For `status --json`."""
        return {r["id"]: {"level": r["level"],
                          "summary": i18n.pick(r["summary"]),
                          "ran_at": int(r["ran_at"])}
                for r in self.current()}

    def view(self) -> dict:
        """For the Health panel."""
        now = time.time()
        every = {c.id: self.interval(c.every) for c in self.checks()}
        return {
            "enabled": self.cfg.health_enabled, "role": self.cfg.health_role,
            "running": self.running, "ts": now,
            "manual_in": max(0, round(
                self._manual_at + MANUAL_S - time.monotonic(), 1)),
            "next_at": min(self._next.values(), default=None),
            "checks": [{
                "id": r["id"], "level": r["level"], "ran_at": r["ran_at"],
                "every_s": every[r["id"]], "took_ms": r["took_ms"],
                "summary": r["summary"], "details": r["details"],
                "problems": [{"severity": p["severity"],
                              "detail": p["detail"], "short": _short(p)}
                             for p in r["problems"]],
                "fixes": list(dict.fromkeys(
                    p["fix"] for p in r["problems"] if p["fix"])),
                # found, but not for long enough to raise an alert
                "waiting": any(p["seen"] < p["needs"] for p in r["problems"]),
                "stopped": (r.get("data") or {}).get("stopped") or [],
            } for r in self.current()],
        }
