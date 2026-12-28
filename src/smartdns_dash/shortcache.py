"""The last answer of a call that starts a process, kept a few seconds.

Some panels ask the system (ufw, dig, the dnsdist console, the other server)
every time they are opened. Reloading a page twenty times then starts twenty
processes. With this, calls for the same thing within `seconds` share one
answer, and while one is being made the others wait for it instead of
starting their own.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Hashable
from typing import Any


class Recent:
    def __init__(self, seconds: float = 5, most: int = 256,
                 slow: float = 0):
        """`slow`: what took long is kept so many times as long, for a
        minute at most."""
        self.seconds = seconds
        self.slow = slow
        self.most = most
        self._got: dict[Hashable, tuple[float, Any]] = {}
        self._turns: dict[Hashable, threading.Lock] = {}
        self._lock = threading.Lock()
        self._cleared = 0
        self.calls = 0                   # how many times `fn` really ran

    def _fresh(self, key: Hashable) -> tuple[bool, Any]:
        hit = self._got.get(key)
        if hit is not None and hit[0] > time.monotonic():
            return True, hit[1]
        return False, None

    def get(self, key: Hashable, fn: Callable[[], Any]) -> Any:
        """`fn()`, or its answer from less than `seconds` ago. Blocking:
        from a thread. An exception is not kept."""
        with self._lock:
            ok, value = self._fresh(key)
            if ok:
                return value
            turn = self._turns.setdefault(key, threading.Lock())
        with turn:
            try:
                with self._lock:
                    ok, value = self._fresh(key)
                    if ok:
                        return value
                    self.calls += 1
                    cleared = self._cleared
                began = time.monotonic()
                value = fn()
                with self._lock:
                    if cleared != self._cleared:
                        return value    # of before: for nobody else
                    now = time.monotonic()
                    # Those that are old go now, and not once there are too
                    # many: an answer can be large.
                    self._got = {k: v for k, v in self._got.items()
                                 if v[0] > now}
                    self._got[key] = (now + max(self.seconds, min(
                        60, self.slow * (now - began))), value)
                    while len(self._got) > self.most:
                        del self._got[min(self._got,
                                          key=lambda k: self._got[k][0])]
                return value
            finally:
                with self._lock:
                    if self._turns.get(key) is turn:
                        del self._turns[key]

    def clear(self) -> None:
        """Something changed: every answer of before is forgotten, also one
        that is still being made."""
        with self._lock:
            self._cleared += 1
            self._got.clear()
