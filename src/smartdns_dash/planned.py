"""Planned work: for a while nobody is told what goes wrong.

Somebody who restarts a service on purpose says so first, with a reason. The
problems of that time are found, shown and kept as always; only the messages
wait. What is still wrong when it ends is told then, and what came and went is
not told at all.

It ends by itself, four hours after its beginning at the latest: a forgotten
silence is worse than a false alarm. It is one small value in the history
database, because the work may well be a restart of this dashboard, and because
the command beside the service changes the same one.
"""

from __future__ import annotations

import json
import re
import time

from . import i18n
from .i18n import M
from .settings import SettingsError
from .store import NullStore, Store, Unreadable

KEY = "planned_work"            # in the history's meta table
MOST_MIN = 240
DEFAULT_MIN = 30
REASON = 200
SLACK_S = 60                    # a clock put back so little does not end it
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")


def _none() -> SettingsError:
    return SettingsError("No planned work is going on.",
                         "کار برنامه‌ریزی‌شده‌ای در جریان نیست.")


class Planned:
    def __init__(self, store: Store):
        self.store = store
        self._known: dict | None = None

    # -- reading -----------------------------------------------------------
    def last(self) -> dict | None:
        """The newest one, over or not. What cannot be read just now is as it
        was: else a busy file would let the false alarms out."""
        if not self.store.enabled:
            return None
        try:
            with self.store.reading() as read:
                got = read("SELECT value FROM meta WHERE key = ?", (KEY,))
        except Unreadable:
            return self._known
        self._known = _whole(got[0]["value"]) if got else None
        return self._known

    def now(self, now: float | None = None) -> dict | None:
        """The one that is going on: {started, until, reason, by}."""
        now = now or time.time()
        w = self.last()
        if w and not w["ended"] and now < w["started"] - SLACK_S:
            # The clock was ahead and is right again. Without this, silence
            # would come back by itself at that time.
            self._put({**w, "ended": now})
            return None
        if not w or w["ended"] or now >= w["until"]:
            return None
        return {k: w[k] for k in ("started", "until", "reason", "by")}

    def held_since(self, kept_s: float, now: float | None = None) -> float:
        """From when on what ended is still news: `kept_s` ago, or, if work
        was going on then, `kept_s` before that. Nobody was told meanwhile,
        and something may have waited for another try when it began."""
        now = now or time.time()
        since, w = now - kept_s, self.last()
        if w and since < (w["ended"] or w["until"]):
            return min(since, w["held"] - kept_s)
        return since

    def over(self, now: float | None = None) -> dict | None:
        """The last one if it is over: {started, ended}."""
        now = now or time.time()
        w = self.last()
        if not w or self.now(now):
            return None
        ended = min(w["ended"] or w["until"], w["until"])
        if ended > now + SLACK_S:
            return None         # the clock was put back since
        return {"started": w["held"], "ended": ended}

    # -- changing ----------------------------------------------------------
    def begin(self, minutes: int, reason: str, by: str,
              now: float | None = None) -> dict:
        """Begins, or, while one is going on, gives it another end and
        reason: never later than MOST_MIN after its beginning. 0 minutes:
        only another reason."""
        now = now or time.time()
        reason = _CONTROL.sub(" ", reason or "").strip()
        if not reason:
            raise SettingsError("Say why, in a few words.",
                                "در چند کلمه بگو چرا.")
        if len(reason) > REASON:
            raise SettingsError(
                f"The reason may have {REASON} characters.",
                f"دلیل حداکثر {i18n.fa(REASON)} نویسه است.")
        if isinstance(minutes, bool) or minutes and not (
                1 <= minutes <= MOST_MIN):
            raise SettingsError(
                f"From 1 to {MOST_MIN} minutes (4 hours).",
                f"از ۱ تا {i18n.fa(MOST_MIN)} دقیقه (۴ ساعت).")
        if not self.store.enabled:
            raise SettingsError(*(
                ("The history is off: no problems are remembered, and "
                 "nothing is sent anyway.",
                 "تاریخچه خاموش است: هیچ مشکلی به یاد نمی‌ماند و چیزی هم "
                 "فرستاده نمی‌شود.") if isinstance(self.store, NullStore) else
                ("The history cannot be opened, so this cannot be written "
                 "down. Problems are still told.",
                 "تاریخچه باز نمی‌شود، پس این را نمی‌شود نوشت. مشکل‌ها همچنان "
                 "خبر داده می‌شوند.")))
        was = self.now(now)
        if not minutes:
            if not was:
                raise _none()
            self._write({**(self.last() or {}), "reason": reason, "by": by})
            return self.now(now) or {}
        started = was["started"] if was else now
        latest = started + MOST_MIN * 60
        if latest - now < 60:
            raise SettingsError(
                "It has been going on for 4 hours, and that is the longest. "
                "End it; if you still need it, begin a new one.",
                "۴ ساعت است که ادامه دارد و بیشتر از این نمی‌شود. تمامش کن؛ اگر "
                "هنوز لازم است، یکی تازه شروع کن.")
        # What ended in one that is only just over may not be told yet.
        old = self.last()
        held = started
        if old and (was or now - (old["ended"] or old["until"]) < 3600):
            held = min(held, old["held"])
        self._write({"started": started, "reason": reason, "by": by,
                     "held": held,
                     "until": min(now + minutes * 60, latest),
                     "ended": None})
        return self.now(now) or {}

    def end(self, now: float | None = None) -> dict:
        """Which one it was."""
        now = now or time.time()
        was = self.now(now)
        if not was:
            raise _none()
        self._write({**(self.last() or {}), "ended": now})
        return was

    def _put(self, what: dict) -> bool:
        return bool(self.store.set_meta(
            KEY, json.dumps(what, ensure_ascii=False)))

    def _write(self, what: dict) -> None:
        if not self._put(what):
            raise SettingsError(
                "This cannot be written down now (is the disk full?), so "
                "nothing was changed.",
                "الان نوشته نمی‌شود (دیسک پر است؟)، پس چیزی عوض نشد.")
        self._known = what


def _whole(text: str) -> dict | None:
    try:
        w = json.loads(text)
        return {"started": float(w["started"]), "until": float(w["until"]),
                "reason": str(w["reason"]), "by": str(w["by"]),
                "held": float(w.get("held", w["started"])),
                "ended": float(w["ended"]) if w["ended"] else None}
    except (ValueError, TypeError, KeyError):
        return None


def said(w: dict) -> i18n.Msg:
    """For the audit log and the command."""
    until = i18n.at(w["until"])
    return M(f"until {until['en']}: {w['reason']}",
             f"تا {until['fa']}: {w['reason']}")
