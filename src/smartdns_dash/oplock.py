"""One at a time: an update, install.py and `reconfigure`.

Each of them replaces the program, the config or the service, and none of
them expects another to do the same at the same moment. So they share one
lock: an flock on a file in /run. It does not depend on the config, which an
install may be about to write, and a reboot clears it. Whoever holds it
writes into it what it does, its pid and since when, so that the one refused
can say why.

updater.py and install.py run without this package and do the same with
their own few lines. The install that the updater starts, and the
`reconfigure` that install.py starts, are handed the lock instead of waiting
for it: the open file is inherited, and FD_VAR says which descriptor it is.
"""

from __future__ import annotations

import contextlib
import json
import os
import time

try:
    import fcntl
except ImportError:                         # not on Windows
    fcntl = None                            # type: ignore[assignment]

from . import updater
from .i18n import M, Msg
from .updater import UpdateError

# In /run, not /run/lock: anybody may create files there.
PATH = updater.LOCK
FD_VAR = updater.LOCK_FD_VAR

NAMES = {
    "update": ("an update", "یک به‌روزرسانی"),
    "install": ("install.py", "install.py"),
    "reconfigure": ("smartdns-dashboard reconfigure",
                    "smartdns-dashboard reconfigure"),
}


class Busy(UpdateError):
    """Something else holds the lock. `msg` says what, in both languages.

    An UpdateError, so that the update's own callers report it like any other
    reason why an update cannot start."""

    def __init__(self, msg: Msg):
        super().__init__(msg["en"])
        self.msg = msg


def _ltr(text: object) -> str:
    return f"\u2066{text}\u2069"


def describe(raw: str) -> Msg:
    """Why the lock is taken, from what its holder wrote into it."""
    try:
        holder = json.loads(raw)
        en, fa = NAMES[holder["op"]]
        pid = int(holder["pid"])
        since = time.strftime("%Y-%m-%d %H:%M:%S",
                              time.localtime(float(holder["since"])))
        detail = str(holder.get("detail") or "")[:40]
    except (ValueError, KeyError, TypeError, OverflowError, OSError):
        return M("Not now: an update, install.py or reconfigure is running. "
                 "Try again when it has finished.",
                 "الان نه: یک به‌روزرسانی، install.py یا reconfigure در حال "
                 "اجراست. وقتی تمام شد دوباره امتحان کن.")
    if detail:
        en, fa = f"{en} to {detail}", f"{fa} به {_ltr(detail)}"
    return M(f"Not now: {en} is running (pid {pid}, since {since}). Try again "
             "when it has finished.",
             f"الان نه: {fa} در حال اجراست (pid {_ltr(pid)}، از {_ltr(since)})."
             " وقتی تمام شد دوباره امتحان کن.")


def _inherited() -> bool:
    """Was the lock handed down to this process by the one that holds it?"""
    try:
        fd = int(os.environ.get(FD_VAR, ""))
        mine, there = os.fstat(fd), os.stat(PATH, follow_symlinks=False)
        if (mine.st_dev, mine.st_ino) != (there.st_dev, there.st_ino):
            return False
        # The same open file as the holder's, so this cannot wait.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except (ValueError, OSError):
        return False


@contextlib.contextmanager
def held(op: str, detail: str = ""):
    """Hold the lock for `op` (a key of NAMES), or raise Busy at once."""
    if fcntl is None or _inherited():
        yield
        return
    try:
        fd = os.open(PATH, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
                     | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        if os.geteuid() != 0:
            # Not root: then this cannot touch root's install either, and
            # neither can a test or a demo.
            yield
            return
        raise Busy(M(f"{PATH} cannot be opened: {exc.strerror}",
                     f"{_ltr(PATH)} باز نمی‌شود: {exc.strerror}")) from None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy(describe(os.pread(fd, 4096, 0).decode(
                "utf-8", "replace"))) from None
        os.ftruncate(fd, 0)
        os.pwrite(fd, json.dumps({"op": op, "detail": detail,
                                  "pid": os.getpid(),
                                  "since": time.time()}).encode(), 0)
        try:
            yield
        finally:
            os.ftruncate(fd, 0)
    finally:
        os.close(fd)
