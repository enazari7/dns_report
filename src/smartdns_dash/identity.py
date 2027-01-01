"""Is this still the server the dashboard was set up on?

Servers here are cloned VMs, and a clone carries its source's session key,
password hash and history. /etc/machine-id is usually copied along, so it says
nothing. What does differ is the hostname and the public address: the service
notes both the first time it runs, and from then on a difference is reported.

Reporting is all that happens by itself. Giving the clone its own identity
(`reconfigure --new-identity`) deletes history, so it is only ever asked for.
"""

from __future__ import annotations

import contextlib
import glob
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time

from . import settings
from .auth import MAX_PASSWORD
from .config import Config
from .i18n import M, Msg
from .ipnames import table as ipnames

UNIT = "smartdns-dashboard"
MIN_PASSWORD = 8
DEFAULT_STATE_DIR = "/var/lib/smartdns-dashboard"


def password_problem(password: str, least: int = MIN_PASSWORD) -> str | None:
    """The rule for the length of a password, however it is set; an account
    can ask for more (`least`). The installer's own copy of it is tested
    against this one. Longer than MAX_PASSWORD, and the sign-in would refuse
    it unread."""
    if not least <= len(password) <= MAX_PASSWORD:
        return (f"must be at least {least} characters, and at most "
                f"{MAX_PASSWORD}")
    return None


class IdentityError(Exception):
    """Refused. The message is for the operator; nothing was changed."""


# ----------------------------------------------------------------------
# noticing a clone
# ----------------------------------------------------------------------

def record_path(cfg: Config) -> str:
    """Next to the history, but a file of its own: it must work with history
    switched off and must not go away with it."""
    return os.path.join(os.path.dirname(cfg.history_path) or DEFAULT_STATE_DIR,
                        "identity.json")


def current(cfg: Config) -> dict[str, str]:
    return {"hostname": socket.gethostname(), "public_ip": cfg.spoof_ip}


def recorded(cfg: Config) -> dict[str, str]:
    """What was noted on the first run. {} if nothing was, or it is damaged."""
    try:
        with open(record_path(cfg), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: str(data.get(k) or "") for k in ("hostname", "public_ip")}


def record(cfg: Config) -> None:
    """Note the current identity. Raises OSError if it cannot be written."""
    path = record_path(cfg)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({**current(cfg), "recorded_at": int(time.time())}, fh)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def record_first_run(cfg: Config) -> None:
    """Called when the service starts. Never overwrites a difference, and
    never stops the service from starting."""
    was, now = recorded(cfg), current(cfg)
    learned = (was.get("hostname") == now["hostname"]
               and not was.get("public_ip") and now["public_ip"])
    if was and not learned:
        return
    try:
        record(cfg)
    except OSError as exc:
        print(f"WARNING: cannot write {record_path(cfg)} ({exc.strerror}); "
              "a cloned server will not be noticed.", flush=True)


def clone_warning(cfg: Config) -> Msg | None:
    """Set when the hostname or the public address is not the recorded one.
    An address that is unknown, now or then, is not a difference."""
    was, now = recorded(cfg), current(cfg)
    changed = [k for k in ("hostname", "public_ip")
               if was.get(k) and now[k] and was[k] != now[k]]
    if not changed:
        return None
    old = " / ".join(was[k] for k in changed)
    new = " / ".join(now[k] for k in changed)
    return M(
        f"This server used to be {old} and is now {new}. If it is a clone, it "
        "shares its session key, password and history with the original: run "
        "`smartdns-dashboard reconfigure --new-identity`. If it was only "
        "renamed or moved: `smartdns-dashboard reconfigure --accept-identity`.",
        f"این سرور قبلاً {old} بود و حالا {new} است. اگر کلون است، کلید نشست، "
        "رمز و تاریخچه‌اش با سرور اصلی مشترک است: "
        "`smartdns-dashboard reconfigure --new-identity` را اجرا کن. اگر فقط "
        "نام یا آدرسش عوض شده: "
        "`smartdns-dashboard reconfigure --accept-identity`.")


# ----------------------------------------------------------------------
# a new identity
# ----------------------------------------------------------------------

def history_files(cfg: Config) -> list[str]:
    """The history database and SQLite's side files, as they exist now.

    The path comes from a config file, so anything that is not an SQLite
    database is refused rather than deleted.
    """
    path = cfg.history_path
    if not path or not os.path.lexists(path):
        return []
    try:
        with open(path, "rb") as fh:
            head = fh.read(16)
    except OSError as exc:
        raise IdentityError(f"cannot read {path}: {exc.strerror}") from None
    if os.path.islink(path) or (head and head != b"SQLite format 3\0"):
        raise IdentityError(f"[history] path = {path} is not a history "
                            "database; not deleting it")
    return [p for p in (path, path + "-journal", path + "-wal", path + "-shm")
            if os.path.exists(p)]


def forget(cfg: Config) -> list[str]:
    """Delete the old history. Returns what was deleted. Only with the
    service stopped: SQLite tidies up its side files when it closes, so they
    cannot be listed any earlier. The new identity is noted (record) when
    everything else of the original is gone too, and not before: until then
    the clone warning says what is to be done."""
    files = history_files(cfg)
    # Beside it: the last test of the original's other server, how the two
    # compared, what was last changed there, on that one too, and who had
    # signed out of the original.
    beside = os.path.dirname(cfg.history_path) or "."
    files += [p for p in (os.path.join(beside, n) for n in
                          ("peer-test.json", "peer-compared.json",
                           "peer-told.json", "last-change.json",
                           "pair-change.json", "pair-turn.json",
                           "peer-update.json",
                           "signed-out.json",
                           # who used which address, and when
                           *(ipnames.FILE + s for s in ipnames.SIDES),
                           *(ipnames.FILE + ".damaged" + s
                             for s in ipnames.SIDES),
                           os.path.join("update", "state.json")))
              if os.path.isfile(p)]
    # How the original's updates went: they would be told as this server's.
    files += sorted(glob.glob(os.path.join(
        glob.escape(beside), "update", "ended-*.json")))
    for path in files:
        os.unlink(path)
    return files


# What the activity log keeps in its folder: nothing else is deleted there.
_ACTIVITY_FILES = ("status.json", "notes.json", "recorder.lock",
                   ".housekeeping.lock", "status.json.tmp", "notes.json.tmp",
                   "position.json", "position.json.tmp", "clock.json",
                   "clock.json.tmp", "unrecorded.json",
                   "unrecorded.json.tmp")
_ACTIVITY_DAY = re.compile(
    r"^\d{4}-\d{2}-\d{2}(\.db(\.damaged-\d+x*)?(-wal|-shm|-journal)?"
    r"|\.tsv\.gz|\.idx"
    r"|\.names\.json\.gz)(\.tmp)?$")


def activity_in_reach(cfg: Config) -> None:
    """Nothing is deleted through a link: IdentityError if there are days of
    the activity log behind one."""
    base = cfg.activity_dir
    if not base:
        return
    for path in (base, os.path.join(base, "hot"),
                 os.path.join(base, "archive")):
        if not os.path.islink(path):
            continue
        for sub in ("", "hot", "archive"):
            folder = os.path.join(path, sub)
            if os.path.isdir(folder) and any(
                    _ACTIVITY_DAY.match(n) for n in os.listdir(folder)):
                raise IdentityError(
                    f"{path} is a link, and nothing is deleted through one. "
                    "Stop the dashboard (systemctl stop "
                    "smartdns-dashboard), delete the days of the original's "
                    "activity log in it by hand, and run this again")


def forget_activity(cfg: Config) -> tuple[int, list[str]]:
    """Delete the original server's activity log: who used it, and when,
    is the original's. Only the files the log is made of (its days and its
    own small files); anything else in the folder is left, and listed.
    Returns (days deleted, what was left)."""
    activity_in_reach(cfg)
    base = cfg.activity_dir
    if not base or not os.path.isdir(base) or os.path.islink(base):
        return 0, []
    days: set[str] = set()
    left: list[str] = []
    for sub in ("hot", "archive"):
        folder = os.path.join(base, sub)
        if not os.path.isdir(folder) or os.path.islink(folder):
            continue
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            if _ACTIVITY_DAY.match(name) and os.path.isfile(path) \
                    and not os.path.islink(path):
                os.unlink(path)
                days.add(name[:10])
            else:
                left.append(path)
        if not os.listdir(folder):
            os.rmdir(folder)
    for name in os.listdir(base):
        path = os.path.join(base, name)
        if name in _ACTIVITY_FILES and os.path.isfile(path):
            os.unlink(path)
        elif name not in ("hot", "archive"):
            left.append(path)
    return len(days), sorted(left)


# There while systemd runs this machine.
SYSTEMD = "/run/systemd/system"
# How often it is asked whether the dashboard runs, before that counts as not
# known: a systemctl that times out on a busy machine is no "no".
ASKED = 3


def is_active(unit: str, timeout: float = 30) -> bool | None:
    """Does the unit run? None: systemctl did not say."""
    try:
        code = subprocess.run(["systemctl", "is-active", "--quiet", unit],
                              capture_output=True, timeout=timeout).returncode
    except FileNotFoundError:
        return False                    # no systemd, so no unit of it
    except (OSError, subprocess.SubprocessError):
        code = -1
    if code == 0:
        return True
    # 3: it does not run. 4: there is no such unit. Anything else is about
    # systemctl itself.
    if code in (3, 4) or not os.path.isdir(SYSTEMD):
        return False
    return None


def service_active() -> bool | None:
    """Does the dashboard run? None if that cannot be found out: each caller
    has to decide what is safe then."""
    for left in range(ASKED, 0, -1):
        if (runs := _systemctl("is-active", "--quiet")) is not None \
                or left == 1:
            return runs
        time.sleep(1)
    return None


def restart_to_use_it() -> int:
    """After a command changed the config: restart the dashboard if it runs,
    and say what was done. Returns the command's exit code."""
    runs = service_active()
    if runs is False:
        print(f"  start the dashboard to use it: systemctl start {UNIT}")
        return 0
    if runs is None:
        # Restarts it only if it runs: one that somebody stopped stays so.
        if _systemctl("try-restart"):
            print("  systemctl did not say whether the dashboard runs; if it "
                  "does, it was restarted to use it")
            return 0
        print("  it is not known whether the dashboard runs, and it could not "
              f"be restarted to use it: systemctl restart {UNIT}",
              file=sys.stderr)
        return 1
    if restart_service():
        print("  the dashboard was restarted to use it")
        return 0
    print(f"  the dashboard did not restart: systemctl restart {UNIT}",
          file=sys.stderr)
    return 1


# A running dashboard undoes a settings change this long after its time.
TRIAL_LATE_S = 10


def trial_waiting(path: str) -> dict | None:
    """The settings change that somebody has still to keep or undo. One whose
    time ran out while the dashboard was down waits for nobody: the next start
    undoes it (settings.recover), and until then it is in nobody's way."""
    trial = settings.pending(path)
    if (trial and time.time() > trial["deadline"] + TRIAL_LATE_S
            and service_active() is False):
        return None
    return trial


def _comes_up() -> bool:
    """Is it being started? In the seconds between two tries of a service
    that cannot start, systemd does not call it active, and starts it again."""
    try:
        said = subprocess.run(
            ["systemctl", "show", "-p", "ActiveState", UNIT],
            capture_output=True, text=True, timeout=30).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return False
    return bool(re.search(r"^ActiveState=(activating|reloading|active)$",
                          said, re.M))


def stop_service() -> None:
    """The running service holds the old key and an open history database."""
    if not _systemctl("stop"):
        raise IdentityError(f"could not stop {UNIT}; nothing was changed")


def start_service() -> bool:
    return _systemctl("start")


class Stopped:
    """The dashboard while stopped() holds it. `was_running`: it is to be
    started again; start() does that, once. `complete`: what it was stopped
    for is done, for whoever is interrupted after that."""

    def __init__(self) -> None:
        self.was_running = self.complete = False
        self.started: bool | None = None

    def start(self) -> bool:
        if self.started is None:
            self.started = start_service()
        return self.started


@contextlib.contextmanager
def stopped():
    """The dashboard stopped, and started again if it was running or was
    being started, however
    this ends: also by Ctrl-C, by the end of the SSH session or by an error.
    A signal comes out of it as KeyboardInterrupt. From the main thread."""
    def interrupted(num, frame):
        raise KeyboardInterrupt(signal.Signals(num).name)
    signals = [getattr(signal, n) for n in ("SIGINT", "SIGHUP", "SIGTERM")
               if hasattr(signal, n)]
    # What is ignored already (nohup) stays so.
    before = {s: signal.signal(s, interrupted) for s in signals
              if signal.getsignal(s) != signal.SIG_IGN}
    it = Stopped()
    try:
        runs = service_active()
        if runs is None:
            raise IdentityError(
                "systemctl does not answer, so it is not known whether the "
                "dashboard runs, and it must not run during this. Try again "
                "when the machine is less busy")
        it.was_running = runs or _comes_up()
        if it.was_running:
            stop_service()
        else:
            _systemctl("stop")      # one that is started just now, for one
        yield it
    finally:
        while True:
            try:
                # systemctl inherits this too: nothing stops the start.
                for s in signals:
                    signal.signal(s, signal.SIG_IGN)
                break
            except KeyboardInterrupt:
                continue
        if it.was_running:
            it.start()
        for s, handler in before.items():
            signal.signal(s, signal.SIG_DFL if handler is None else handler)


def restart_service() -> bool:
    return _systemctl("restart")


def _systemctl(*args: str) -> bool | None:
    if args[0] == "is-active":
        return is_active(UNIT)
    try:
        return subprocess.run(["systemctl", *args, UNIT], capture_output=True,
                              timeout=120).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
