"""Whom the DNS answered in the last minutes, from the recorder to the page.

The first page says how many users are here now and how many questions the DNS
gets. The recorder sees both as it writes its minute, so it notes them: the
time of each address's last answer, and how many answers there were. Only
while a page is open does it write that down for the dashboard (lately.json,
once a minute): an open page is known by the file `asked`, which the dashboard
touches.
"""

from __future__ import annotations

import collections
import contextlib
import json
import os
import time

KEPT_S = 300
ASKED, FILE = "lately.asked", "lately.json"
# A page asks every few seconds; so long after the last time it is open.
OPEN_S = 180


class Lately:
    """In the recorder's writer thread."""

    def __init__(self, base: str):
        self.base = base
        self._ips: dict[str, float] = {}
        self._answers: collections.deque[tuple[float, float, int]] = (
            collections.deque())                # from, to, how many
        self._from: float | None = None

    def note(self, answers: dict[str, int], now: float) -> None:
        """{address: answers} since the last time."""
        began, self._from = self._from or now, now
        if now < began:             # the clock was set back: none of it fits
            began = now
            self._ips.clear()
            self._answers.clear()
        if answers:
            self._ips.update(dict.fromkeys(answers, now))
        self._answers.append((began, now, sum(answers.values())))
        while self._answers and self._answers[0][1] <= now - KEPT_S:
            self._answers.popleft()
        if len(self._ips) > 2 * len(answers) or not answers:
            self._ips = {ip: t for ip, t in self._ips.items()
                         if t > now - KEPT_S}

    def write(self, now: float) -> bool:
        """If somebody looks."""
        try:
            asked = os.stat(os.path.join(self.base, ASKED)).st_mtime
        except OSError:
            return False
        if not -OPEN_S < now - asked < OPEN_S:
            return False
        path = os.path.join(self.base, FILE)
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            os.chmod(path + ".tmp", 0o600)
            json.dump({
                "at": now,
                "seconds": now - self._answers[0][0] if self._answers else 0,
                "answers": sum(n for *_, n in self._answers),
                "ips": [ip for ip, t in self._ips.items()
                        if t > now - KEPT_S]}, fh)
        os.replace(path + ".tmp", path)
        return True


class Reader:
    """In the dashboard."""

    FRESH_S = 150               # it is written every minute

    def __init__(self, base: str):
        self.base = base
        self._touched = float("-inf")
        self._got: tuple[tuple, dict] | None = None

    def ask(self) -> None:
        """Somebody looks: the recorder may write."""
        if time.monotonic() - self._touched < OPEN_S / 3:
            return
        path = os.path.join(self.base, ASKED)
        with contextlib.suppress(OSError):
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
            os.utime(path)
            self._touched = time.monotonic()

    def read(self, now: float | None = None) -> dict | None:
        """None: nothing, or nothing of now."""
        now = time.time() if now is None else now
        path = os.path.join(self.base, FILE)
        try:
            st = os.stat(path)
            stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
            if self._got is None or self._got[0] != stamp:
                with open(path, encoding="utf-8") as fh:
                    got = json.load(fh)
                self._got = (stamp, {
                    "at": float(got["at"]), "ips": [str(x) for x in
                                                    got["ips"]],
                    "seconds": float(got["seconds"]),
                    "answers": int(got["answers"])})
        except (OSError, ValueError, KeyError, TypeError):
            return None
        got = self._got[1]
        return got if abs(now - got["at"]) < self.FRESH_S else None
