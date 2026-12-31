"""One heavy reading at a time.

What the other server asks for, and this server's own half of it, take turns
here, in threads of the lowest priority. A long one (a search of the Logs)
gives way to a short one whenever it asks whether it should stop: nobody
waits minutes for a count because of somebody else's search. Only one of them
works at any moment.
"""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Callable, Iterator


class Stopped(Exception):
    """Nobody waits for it any more, or it took too long (`late`)."""

    def __init__(self, late: bool = False):
        super().__init__("too long" if late else "nobody waits")
        self.late = late


class Turn:
    """Of one reading. `stop()` is what it asks again and again; `check()`
    ends it."""

    def __init__(self, lane: Lane, cancelled: Callable[[], bool],
                 most_s: float, long: bool):
        self._lane, self._cancelled, self.long = lane, cancelled, long
        self._most, self._used, self._began = most_s, 0.0, 0.0
        self.held = False

    @property
    def late(self) -> bool:
        return self._used + (time.monotonic() - self._began
                             if self.held else 0) > self._most

    def stop(self) -> bool:
        if self.long and self.held and self._lane.short:
            self._lane.leave(self)
            self._lane.enter(self)
        return self._cancelled() or self.late

    def check(self) -> None:
        if self.stop():
            raise Stopped(self.late and not self._cancelled())

    def _starts(self) -> None:
        self.held, self._began = True, time.monotonic()

    def _ends(self) -> None:
        # What it waited for is not its own time.
        self._used += time.monotonic() - self._began
        self.held = False


class Lane:
    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._busy = False
        self.short = 0                  # short ones that wait
        self.most_at_once = 0           # for the tests: never more than one
        self._now = 0

    def enter(self, turn: Turn) -> bool:
        """False: it was cancelled while it waited."""
        with self._cond:
            if not turn.long:
                self.short += 1
            try:
                while self._busy or turn.long and self.short:
                    if turn._cancelled():
                        return False
                    self._cond.wait(0.2)
                self._busy = True
                self._now += 1
                self.most_at_once = max(self.most_at_once, self._now)
            finally:
                if not turn.long:
                    self.short -= 1
            turn._starts()
            return True

    def leave(self, turn: Turn) -> None:
        with self._cond:
            if turn.held:
                turn._ends()
                self._busy = False
                self._now -= 1
                self._cond.notify_all()

    @contextlib.contextmanager
    def turn(self, cancelled: Callable[[], bool], most_s: float,
             long: bool = False) -> Iterator[Turn]:
        it = Turn(self, cancelled, most_s, long)
        try:
            if not self.enter(it):
                raise Stopped
            yield it
        finally:
            self.leave(it)


class Free(Turn):
    """Of what is quick: nobody waits for it."""

    def __init__(self, cancelled: Callable[[], bool], most_s: float):
        super().__init__(Lane(), cancelled, most_s, False)
        self._starts()
