"""A small JSON file beside config.ini that several processes read and write.

The service and the commands both change these files, so every change reads
the file, changes it and replaces it under one lock (settings.locked), and
whoever reads it looks first whether it is another one by now. They hold
hashes and secrets: root only, from the first byte.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import threading
from collections.abc import Callable, Iterator
from typing import Any

from . import settings


class Unreadable(settings.SettingsError):
    """The file is there and says nothing usable. Nothing is written over
    it."""

    def __init__(self, path: str, why: object):
        super().__init__(
            f"{path} cannot be read ({why}). Nothing was changed. Put it in "
            "order, or move it away to begin without it.",
            f"فایل {path} خوانده نمی‌شود ({why}). چیزی عوض نشد. درستش کن، یا "
            "جابه‌جایش کن تا بدون آن شروع شود.")


class KeptFile:
    """`empty()` makes what a file that is not there stands for. `check(data)`
    raises if it is not what such a file says."""

    def __init__(self, path: str, empty: Callable[[], dict],
                 check: Callable[[dict], None] = lambda d: None):
        self.path, self.empty, self.check = path, empty, check
        self._lock = threading.RLock()
        self._stamp: Any = ()
        self._data: dict = {}
        self._there = ""        # while it is being changed: what it says
        # Why what is in memory is not what the file says: a damaged file
        # keeps the last one that could be read.
        self.trouble: str = ""

    def _look(self) -> tuple | None:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        return st.st_mtime_ns, st.st_size, st.st_ino

    def _read(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return self.empty()
        if not isinstance(data, dict):
            raise ValueError("not a JSON object")
        data = {**self.empty(), **data}
        self.check(data)
        return data

    def get(self) -> dict:
        """What the file says now. One os.stat() when nothing changed. Not to
        be changed by the caller."""
        try:
            stamp = self._look()
        except OSError as exc:
            self.trouble, self._stamp = str(exc), ()    # read when it can be
            return self._data or self.empty()
        if stamp == self._stamp:
            return self._data
        with self._lock:
            try:
                self._data = self._read()
                self.trouble = ""
            except (OSError, ValueError, TypeError, KeyError,
                    AttributeError) as exc:
                self.trouble = f"{type(exc).__name__}: {exc}"
                print(f"WARNING: {self.path} cannot be read: "
                      f"{self.trouble}", file=sys.stderr, flush=True)
                self._data = self._data or self.empty()
            self._stamp = stamp
            return self._data

    def sure(self) -> dict:
        """The same, for who goes on to say that this is all there is. Not
        what stands for a file that cannot be read."""
        got = self.get()
        if self.trouble:
            raise Unreadable(self.path, self.trouble)
        return got

    def stamp(self) -> str:
        """Another one when the file is another one."""
        self.get()
        return "-".join(f"{n:x}" for n in self._stamp or ())

    @contextlib.contextmanager
    def changing(self) -> Iterator[dict]:
        """`with changing() as data:` a copy to change; written when the
        block ends well. One at a time, over all processes."""
        with self._lock, settings.locked(self.path):
            try:
                data = self._read()
            except (OSError, ValueError, TypeError, KeyError,
                    AttributeError) as exc:
                raise Unreadable(self.path, exc) from exc
            self._there = json.dumps(data) if self._look() else ""
            yield data
            if json.dumps(data) != self._there:     # else it says so already
                self.put(data)

    def rev(self) -> int:
        """How often this program has written the file. A smaller number than
        before: an older file was put in its place (same.py)."""
        n = self.get().get("rev", 0)
        return n if type(n) is int else 0

    def put(self, data: dict) -> None:
        """Write it. For `changing`, and in the middle of it."""
        self.check(data)
        was = data.get("rev", 0)
        data["rev"] = (was if type(was) is int else 0) + 1
        try:
            settings._replace(self.path, json.dumps(
                data, ensure_ascii=False, indent=1) + "\n")
        except OSError as exc:
            raise settings.SettingsError(
                f"{self.path} could not be written: {exc}. Nothing was "
                "changed.",
                f"{self.path} نوشته نشد: {exc}. چیزی عوض نشد.") from exc
        self._there = json.dumps(data)
        self._data, self._stamp = json.loads(self._there), self._look()
        self.trouble = ""


__all__ = ["KeptFile", "Unreadable"]
