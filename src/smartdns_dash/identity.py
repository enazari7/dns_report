"""Is this still the server the dashboard was set up on?

Servers here are cloned VMs, and a clone carries its source's session key,
password hash and history. /etc/machine-id is usually copied along, so it says
nothing. What does differ is the hostname and the public address: the service
notes both the first time it runs, and from then on a difference is reported.

Reporting is all that happens by itself. Giving the clone its own identity
(`reconfigure --new-identity`) deletes history, so it is only ever asked for.
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time

from .config import Config
from .i18n import M, Msg

UNIT = "smartdns-dashboard"
MIN_PASSWORD = 8
DEFAULT_STATE_DIR = "/var/lib/smartdns-dashboard"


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
    """Delete the old history and note the new identity. Returns what was
    deleted. Only with the service stopped: SQLite tidies up its side files
    when it closes, so they cannot be listed any earlier."""
    files = history_files(cfg)
    for path in files:
        os.unlink(path)
    record(cfg)
    return files


# What the activity log keeps in its folder: nothing else is deleted there.
_ACTIVITY_FILES = ("status.json", "notes.json", "recorder.lock",
                   ".housekeeping.lock", "status.json.tmp", "notes.json.tmp")
_ACTIVITY_DAY = re.compile(
    r"^\d{4}-\d{2}-\d{2}(\.db(-wal|-shm|-journal)?|\.tsv\.gz|\.idx"
    r"|\.names\.json\.gz)(\.tmp)?$")


def forget_activity(cfg: Config) -> tuple[int, list[str]]:
    """Delete the original server's activity log: who used it, and when,
    is the original's. Only the files the log is made of (its days and its
    own small files); anything else in the folder is left, and listed.
    Returns (days deleted, what was left)."""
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


def service_active() -> bool:
    return _systemctl("is-active", "--quiet")


def stop_service() -> None:
    """The running service holds the old key and an open history database."""
    if not _systemctl("stop"):
        raise IdentityError(f"could not stop {UNIT}; nothing was changed")


def start_service() -> bool:
    return _systemctl("start")


def restart_service() -> bool:
    return _systemctl("restart")


def _systemctl(*args: str) -> bool:
    try:
        return subprocess.run(["systemctl", *args, UNIT], capture_output=True,
                              timeout=120).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
