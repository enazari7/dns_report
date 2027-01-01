"""The games that are red now, as a problem of its own.

The tiles of the first page (games.py) are worked out while somebody looks at
it. A minute's look at the same numbers, with the same limits, is what makes
an event of a red one, so that somebody hears of it who does not look: a
pinned game is critical, another one a warning. A game is red, and over,
after two looks in a row.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Collection
from typing import TYPE_CHECKING

from .alerts import Finding
from .i18n import M, fa

if TYPE_CHECKING:
    from .state import AppState

EVERY_S, LOOKS = 55, 2
RED = "games:red"


class RedGames:
    def __init__(self, state: AppState):
        self.state = state
        self._next = 0.0                    # monotonic
        self._seen: dict[str, int] = {}     # looks in a row that differ
        self.red: dict[str, dict] = {}      # group -> its tile
        self.looks = 0
        self.were: dict[str, dict] = {}     # all since the first was red

    def look(self) -> None:
        """Once a minute, from the poll of the alerts."""
        now = time.monotonic()
        if now < self._next:
            return
        self._next = now + EVERY_S
        about = self.state.choices.about
        self.take(self.state.first.red_tiles(
            time.time(), self.red.keys()), about.pinned(),
                  about.called)

    def take(self, tiles: list[dict], pinned: Collection[str],
             called: Callable[[str], dict] = lambda g: M(g, g)) -> None:
        bad = {t["group"]: {**t, "pinned": t["group"] in pinned,
                            "name": called(t["group"])}
               for t in tiles if t["group"] and (
                   t["level"] == "bad"
                   or t["level"] == "few" and t["group"] in self.red) and (
                   t["group"] in pinned or t["kind"] in ("", "game"))}
        self.looks += 1
        if not self.red:
            self.were = {}
        for g in self.red.keys() | bad.keys():
            if (g in bad) == (g in self.red):
                self._seen.pop(g, None)
                if g in bad:
                    self.red[g] = bad[g]
                continue
            self._seen[g] = self._seen.get(g, 0) + 1
            if self._seen[g] >= LOOKS:
                del self._seen[g]
                if g in bad:
                    self.red[g] = bad[g]
                else:
                    del self.red[g]
        for g in self._seen.keys() - self.red.keys() - bad.keys():
            del self._seen[g]

    def findings(self) -> list[Finding]:
        parts = [self._part(g, t) for g, t in sorted(
            self.red.items(), key=lambda gt: (not gt[1]["pinned"], gt[0]))]
        if self.looks < LOOKS:              # after a start: not known yet
            have = {p["key"] for p in parts}
            parts += [p for ev in self.state.store.open_events()
                      if ev["fingerprint"] == RED for p in ev["parts"]
                      if p["key"] not in have]
        if not parts:
            return []
        self.were.update((p["key"], p["name"]) for p in parts)
        return [Finding(
            fingerprint=RED, kind="games",
            severity="critical" if any(
                p["severity"] == "critical" for p in parts) else "warning",
            subject=", ".join(p["key"] for p in parts),
            detail=M(*(" ".join(p["detail"][lang] for p in parts)
                       for lang in ("en", "fa"))),
            parts=parts, seen=" ".join(p["key"] for p in parts))]

    def last_words(self, event: dict) -> dict | None:
        """One event is for all that are red at a time, and has the last ones
        in the end. The history says which else."""
        also = [name for g, name in self.were.items()
                if g not in {p["key"] for p in event["parts"]}]
        if event["fingerprint"] != RED or not also:
            return None
        return M(f"{event['detail_en']} Before that, in the same time: "
                 + ", ".join(n["en"] for n in also) + ".",
                 f"{event['detail_fa']} پیش از آن، در همین مدت: "
                 + "، ".join(f"\u2068{n['fa']}\u2069" for n in also) + ".")

    @staticmethod
    def _part(group: str, t: dict) -> dict:
        share = round(100 * t["problems"] / t["conns"])
        return {
            "key": group,
            "severity": "critical" if t["pinned"] else "warning",
            "grade": 0, "name": t["name"],
            "short": M("many connections fail", "اتصال‌های زیادی ناموفق‌اند"),
            "detail": M(
                f"{group}: {t['problems']} of {t['conns']} connections of "
                f"the last 15 minutes failed ({share}%).",
                f"\u2068{group}\u2069: از {fa(t['conns'])} اتصال ۱۵ دقیقهٔ "
                f"گذشته {fa(t['problems'])} تا ناموفق بود ({fa(share)}٪).")}


__all__ = ["RED", "RedGames"]
