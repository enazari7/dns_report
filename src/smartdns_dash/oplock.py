"""One at a time: an update, install.py, `reconfigure` and the other
commands that change the config and restart the dashboard.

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

A restart of the dashboard also ends what it is running: an apply of the
allow-list, in the middle of update-smartdns.sh. So whatever restarts it from
outside the panel first takes the list's write lock as well (list_held),
after this one and never before it, and waits a while for it. Whoever was
handed this lock does not: the one that handed it holds that one too. An
update that a version before 1.9.1 runs does not; install.py sees that and
takes it itself.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from collections.abc import Callable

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
    "peer": ("smartdns-dashboard peer", "smartdns-dashboard peer"),
    "activity": ("smartdns-dashboard activity",
                 "smartdns-dashboard activity"),
    "logs-account": ("smartdns-dashboard logs-account",
                     "smartdns-dashboard logs-account"),
    "user": ("smartdns-dashboard user, or a change of a user in Settings",
             "smartdns-dashboard user یا تغییر یک کاربر در تنظیمات"),
    "api": ("smartdns-dashboard api, or a change of another system in "
            "Settings",
            "smartdns-dashboard api یا تغییر یک سیستم دیگر در تنظیمات"),
    "same": ("a change from the other server of the pair",
             "تغییری که از سرور دیگر می‌آید"),
    "ping": ("smartdns-dashboard ping", "smartdns-dashboard ping"),
}

# How long a restart from outside the panel waits for a change of the list to
# finish: update-smartdns.sh and the restarts after it.
LIST_WAIT_S = 120

LIST_BUSY = M("Not now: a change of the allow-list (update-smartdns.sh and "
              "the restarts after it) is still running after 2 minutes. "
              "Nothing was changed; try again when it has finished.",
              "الان نه: یک تغییر فهرست مجاز (update-smartdns.sh و "
              "راه‌اندازی‌های بعد از آن) بعد از ۲ دقیقه هنوز در حال اجراست. "
              "چیزی تغییر نکرد؛ وقتی تمام شد دوباره امتحان کن.")


class Busy(UpdateError):
    """Something else holds the lock. `msg` says what, in both languages.

    An UpdateError, so that the update's own callers report it like any other
    reason why an update cannot start."""

    def __init__(self, msg: Msg):
        super().__init__(msg["en"], msg["fa"])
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


def let_go(fd: int) -> None:
    """Closing is not enough: a process that another thread starts just now
    has a copy of `fd` until its program runs, and would hold on to it."""
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass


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
            let_go(fd)
    finally:
        os.close(fd)


def tell_waiting() -> None:
    """What a command says while list_held waits."""
    print("  waiting for a change of the allow-list to finish (at most "
          f"{LIST_WAIT_S // 60} minutes) ...", file=sys.stderr, flush=True)


@contextlib.contextmanager
def list_held(domains: str, wait: float | None = None,
              waiting: Callable[[], None] | None = None):
    """Hold the allow-list's write lock (sources.domains.writing) around a
    restart of the dashboard. Waits up to `wait` seconds (LIST_WAIT_S),
    calling `waiting` once if it has to, then raises Busy. Take it inside
    held(), never the other way round."""
    if fcntl is None or _inherited():
        yield
        return
    from .sources import domains as dom
    try:
        fd = os.open(dom.lock_path(domains),
                     os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except OSError:
        # As domains.writing: where the lock cannot be made, the list cannot
        # be written either.
        yield
        return
    try:
        deadline = time.monotonic() + (LIST_WAIT_S if wait is None else wait)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Busy(LIST_BUSY) from None
                if waiting is not None:
                    waiting()
                    waiting = None
                time.sleep(0.5)
        try:
            yield
        finally:
            let_go(fd)
    finally:
        os.close(fd)
