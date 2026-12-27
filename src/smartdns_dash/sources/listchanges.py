"""When the domain list, or what the update script makes of it, was changed.

By whomever: the dashboard, a shell, another program. Only to tell somebody's
work on the list from services that are restarted for no reason to be seen.

Each file costs one stat() per status poll. It is read only when its time or
size is another one, to see whether it says something else at all: a job that
writes the same file again and again is no work on the list.
"""

from __future__ import annotations

import hashlib
import os
import time
from collections.abc import Sequence

AFTER_S = 300           # so long after a change a restart belongs to it
KEPT_S = 3600 + AFTER_S


def _says(path: str) -> str:
    """What the file says, without comments and empty lines."""
    with open(path, "rb") as fh:
        lines = (line.partition(b"#")[0].strip() for line in fh)
        return hashlib.sha256(b"\n".join(filter(None, lines))).hexdigest()


class ListChanges:
    def __init__(self) -> None:
        self._seen: dict[str, tuple[tuple[int, int], str]] = {}
        self._times: list[float] = []

    def look(self, paths: Sequence[str], now: float | None = None) -> None:
        now = time.time() if now is None else now
        for path in paths:
            try:
                st = os.stat(path)
                which = (st.st_mtime_ns, st.st_size)
                old = self._seen.get(path)
                if old and old[0] == which:
                    continue
                said = _says(path)
            except OSError:
                continue
            self._seen[path] = (which, said)
            # The first time nobody knows what it said before.
            if not old or old[1] != said:
                self._times = [*self._times, st.st_mtime]
        self._times = [t for t in self._times if t > now - KEPT_S]

    def explain(self, started: float) -> bool:
        """Was the list changed shortly before a service was started then?"""
        return any(t - 2 <= started <= t + AFTER_S for t in self._times)
