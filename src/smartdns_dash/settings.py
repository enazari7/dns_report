"""Changing config.ini from the program itself, and taking it back.

`reconfigure` and the Settings panel write through the same function, so both
make a backup, both keep the comments, and neither leaves a file behind that
does not load.

A change of who can reach the dashboard is made on trial. If nobody confirms
it in time, the old config comes back: whoever made it may be the one it
locked out. The note about a running trial is a file next to config.ini, so
it survives a restart, and is there before the config is changed.
"""

from __future__ import annotations

import asyncio
import configparser
import contextlib
import glob
import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable

try:
    import fcntl
except ImportError:                         # not on Windows
    fcntl = None                            # type: ignore[assignment]

from . import ping
from .config import Config, ConfigError, load
from .i18n import M, Msg, failed_with, ltr

WINDOW_S = 120
# Keep is taken this long after the deadline, for a click that was on its way.
LATE_S = 5
# Copies of config.ini made before a change. They hold the old secrets.
BACKUPS_KEPT = 20
_BACKUP = re.compile(r"\.(\d{8}-\d{6})(?:-(\d+))?\.bak$")

Change = tuple[str, str, str]           # (section, key, value)

# What the running service can take over as it is. The rest needs a restart.
LIVE = {("server", "name"): "name",
        ("server", "public_ip"): "public_ip",
        ("server", "local_ip"): "local_ip",
        ("server", "allow_ips"): "allow_ips",
        ("peer", "enabled"): "peer_enabled",
        ("peer", "name"): "peer_name",
        ("peer", "host"): "peer_host",
        # Pairing: the signed API between the two dashboards.
        ("peer", "api_port"): "peer_port",
        ("peer", "api_scheme"): "peer_scheme",
        ("peer", "api_secret"): "peer_api_secret",
        ("peer", "remote_hostname"): "peer_remote_hostname",
        ("peer", "remote_public_ip"): "peer_remote_public_ip",
        ("peer", "paired_at"): "peer_paired_at",
        ("peer", "added_allow"): "peer_added_allow",
        ("peer", "accept_updates"): "peer_accept_updates",
        ("peer", "accept_same"): "peer_accept_same",
        ("peer", "accept_view"): "peer_accept_view",
        ("health", "role"): "health_role",
        ("ping", "interval"): "ping_interval",
        **{(f"ping{n}", k): "ping_targets"
           for n in range(1, ping.MAX_TARGETS + 1) for k in ping.KEYS}}


class SettingsError(Exception):
    """Refused. The message is for the operator; nothing was changed."""

    def __init__(self, en: str, fa: str = ""):
        super().__init__(en)
        self.msg: Msg = M(en, fa or en)


# ----------------------------------------------------------------------
# the file
# ----------------------------------------------------------------------

def set_ini(text: str, section: str, key: str, value: str) -> str:
    """Replace `key = ...` inside [section] only, preserving comments."""
    out, cur, done, header = [], None, False, None
    level = -1                  # of the value that is replaced: its rest
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped and level >= 0:
            # Further in than its key, as configparser has it.
            if len(line) - len(line.lstrip()) <= level:
                level = -1
            elif not stripped.startswith(("#", ";")):
                continue
        if stripped.startswith("[") and stripped.endswith("]"):
            cur = stripped[1:-1]
            if cur == section and header is None:
                header = len(out)
        elif (cur == section and not done and "=" in line
              and line.split("=", 1)[0].strip().lower() == key.lower()):
            indent = line[:len(line) - len(line.lstrip())]
            out.append(f"{indent}{key} = {value}")
            done, level = True, len(indent)
            continue
        out.append(line)
    if not done:
        if header is None:
            out += [f"[{section}]", f"{key} = {value}"]
        else:
            out.insert(header + 1, f"{key} = {value}")
    return "\n".join(out)


def _one_line(value: str) -> None:
    """A line break in a value would start a line of its own: another key."""
    if any(unicodedata.category(c) in ("Cc", "Zl", "Zp", "Cs")
           for c in value):
        raise SettingsError("a value cannot contain a line break or a "
                            "control character",
                            "مقدار نمی‌تواند شکست خط یا کاراکتر کنترلی داشته "
                            "باشد")


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _replace(path: str, text: str | bytes) -> None:
    """The file is root-only from its first byte: it holds the hashes. A
    temporary name of its own, so that two writers never share one. A link
    stays one: the file it points to is the one to replace."""
    path = os.path.realpath(path)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".",
                               prefix=os.path.basename(path) + ".",
                               suffix=".tmp")
    try:
        with open(fd, "wb") as fh:
            fh.write(text if isinstance(text, bytes)
                     else text.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def locked(path: str):
    """One writer at a time, also across processes: the service and
    `reconfigure` both read, change and write the whole file."""
    if fcntl is None:
        yield
        return
    with open(path + ".lock", "a", encoding="ascii") as fh:
        os.chmod(fh.name, 0o600)
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def backups(path: str) -> list[str]:
    """The copies made before a change, oldest first: by the time in the
    name, then the number of the copy in that second."""
    return [f for *_, f in _numbered_backups(path)]


def _numbered_backups(path: str) -> list[tuple[str, int, str]]:
    found = [(m[1], int(m[2] or 1), f)
             for f in glob.glob(glob.escape(path) + ".*.bak")
             if (m := _BACKUP.search(f))]
    return sorted(found)


def _backup(path: str) -> str:
    """A copy with the time in its name. Never over an earlier one. Only the
    last BACKUPS_KEPT stay: each holds the secrets of its time."""
    when = time.strftime('%Y%m%d-%H%M%S')
    stem = f"{path}.{when}"
    # After the highest of this second: an earlier one may have been pruned,
    # and its name must not make the newest copy look like the oldest.
    n = 1 + max((k for t, k, _ in _numbered_backups(path) if t == when),
                default=0)
    copy = f"{stem}.bak" if n == 1 else f"{stem}-{n}.bak"
    while os.path.exists(copy):
        n += 1
        copy = f"{stem}-{n}.bak"
    # Under its name only when it is whole: half a copy is none.
    with open(path, "rb") as fh:
        _replace(copy, fh.read())
    for old in backups(path)[:-BACKUPS_KEPT]:
        if old != copy:
            with contextlib.suppress(OSError):
                os.unlink(old)
    return copy


def drop_backups(path: str) -> int:
    """Remove every copy: after a new identity they hold the secrets of the
    machine this one was cloned from. Returns how many went."""
    n = 0
    for old in backups(path):
        with contextlib.suppress(OSError):
            os.unlink(old)
            n += 1
    return n


def _mark(path: str) -> str:
    return path + ".wrote"


def _wrote(path: str, text: str) -> None:
    """Which config.ini this program has written last: one that says
    something else was changed by hand, or put back from a copy. For what
    two servers have the same (sameparts.py); nothing fails without it."""
    with contextlib.suppress(OSError):
        fd = os.open(_mark(path), os.O_WRONLY | os.O_CREAT, 0o600)
        with open(fd, "w", encoding="ascii") as fh:
            fh.write(_sha256(text) + "\n")     # always as long


def wrote_last(path: str) -> str:
    """The SHA-256 of the file that this program has written last, or ""."""
    try:
        return _read(_mark(path)).strip()
    except (OSError, UnicodeDecodeError):
        return ""


def would_be(path: str, changes: list[Change]) -> Config:
    """The config with these changes, or why it does not load. Nothing is
    changed."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".",
                               prefix=os.path.basename(path) + ".",
                               suffix=".tmp")      # root's alone
    try:
        with open(fd, "w", encoding="utf-8") as fh:
            fh.write(_edited(path, changes))
        return load(tmp)
    finally:
        os.unlink(tmp)


def _edited(path: str, changes: list[Change]) -> str:
    for _, _, value in changes:
        _one_line(value)
    text = _read(path)
    for section, key, value in changes:
        text = set_ini(text, section, key, value)
    return text


def _write(path: str, text: str, backup: str) -> Config:
    _replace(path, text)
    try:
        new = load(path)
        _wrote(path, text)
        return new
    except Exception as exc:  # noqa: BLE001 - whatever it is, put it back
        try:
            with open(backup, "rb") as fh:
                _replace(path, fh.read())
        except OSError as worse:
            why = failed_with(
                f"The new settings do not load ({exc}), and the old ones "
                f"could NOT be put back: copy {backup} over {path} before the "
                "dashboard is restarted",
                f"تنظیمات تازه بار نمی‌شوند ({ltr(exc)}) و تنظیمات قبلی هم "
                f"برنگشت: پیش از راه‌اندازی دوبارهٔ داشبورد {ltr(backup)} را "
                f"روی {ltr(path)} کپی کن", worse)
            raise SettingsError(why["en"], why["fa"]) from exc
        why = failed_with(
            "The new settings do not load, so the old ones are back",
            "تنظیمات تازه بار نمی‌شوند، پس تنظیمات قبلی برگشت", exc)
        raise SettingsError(why["en"], why["fa"]) from exc


def write(path: str, changes: list[Change]) -> tuple[Config, str]:
    """Make these changes. Returns the new config and the backup's path.

    Raises SettingsError, with the old file back in place, if the result does
    not load.
    """
    with locked(path):
        text = _edited(path, changes)
        backup = _backup(path)
        new = _write(path, text, backup)
        # Somebody decided about these keys just now; a trial must not undo
        # it. It is noted, so that the trial does not end without a word.
        trial = pending(path)
        if trial and {(s, k) for s, k, _ in changes} & {
                (s, k) for s, k, _ in trial["before"]}:
            _forget(path)
            new.superseded = trial
    return new, backup


def adopt(cfg: Config, new: Config, changes: list[Change]) -> bool:
    """Take the changes over into the running config. False if one of them
    needs a restart, and then none is taken over."""
    keys = {(s, k) for s, k, _ in changes}
    if not keys <= LIVE.keys():
        return False
    for key in keys:
        setattr(cfg, LIVE[key], getattr(new, LIVE[key]))
    cfg._public = cfg._local = None
    return True


def staged(cfg: Config) -> bool:
    """Has the file changed since the running config was loaded from it?"""
    if not cfg.file_sha256:
        return False                    # not loaded from a file
    try:
        with open(cfg.path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest() != cfg.file_sha256
    except OSError:
        return True


def current(cfg: Config, section: str, key: str) -> str:
    """The running value, the way the file would say it."""
    if LIVE.get((section, key)) == "ping_targets":
        return ping.shown(next((t for t in cfg.ping_targets
                                if t.slot == int(section[4:])), None), key)
    value = getattr(cfg, LIVE.get((section, key), key))
    if isinstance(value, bool):
        return "true" if value else "false"
    return ", ".join(value) if isinstance(value, list) else str(value)


# ----------------------------------------------------------------------
# a change on trial
# ----------------------------------------------------------------------

def _pending_path(path: str) -> str:
    return path + ".pending"


def pending(path: str) -> dict | None:
    """The trial that is running, or None."""
    try:
        with open(_pending_path(path), encoding="utf-8") as fh:
            p = json.load(fh)
        p["deadline"] = float(p["deadline"])
        p["before"] = [(str(s), str(k), str(v)) for s, k, v in p["before"]]
        p["after"] = [(str(s), str(k), str(v)) for s, k, v in p["after"]]
        return p if p["id"] and p["sha256"] else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _forget(path: str) -> None:
    try:
        os.unlink(_pending_path(path))
    except FileNotFoundError:
        pass


def _values(text: str, keys: list[tuple[str, str]]) -> list[Change]:
    """What the file says for these keys. A missing key and an empty value
    mean the same to `load`, so a missing one is put back as empty."""
    cp = configparser.ConfigParser(inline_comment_prefixes=None,
                                   interpolation=None)
    cp.read_string(text)
    return [(s, k, cp.get(s, k, fallback="").strip()) for s, k in keys]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def refuse_during_trial(path: str) -> None:
    if pending(path):
        raise SettingsError(
            "The last change is still waiting: keep it or undo it first.",
            "تغییر قبلی هنوز منتظر تأیید است: اول آن را نگه دار یا برگردان.")


def begin(path: str, changes: list[Change], what: str, by: str,
          window: float = WINDOW_S) -> tuple[Config, dict]:
    """Make these changes until somebody confirms them, or not."""
    with locked(path):
        return _begin(path, changes, what, by, window)


def _begin(path: str, changes: list[Change], what: str, by: str,
           window: float) -> tuple[Config, dict]:
    refuse_during_trial(path)
    text = _edited(path, changes)
    old = _read(path)
    backup = _backup(path)
    p = {"id": secrets.token_hex(8), "what": what, "by": by,
         "window": window, "deadline": time.time() + window,
         "before": _values(old, [(s, k) for s, k, _ in changes]),
         "after": changes, "backup": backup, "sha256": _sha256(text)}
    try:
        _replace(_pending_path(path), json.dumps(p) + "\n")
        new = _write(path, text, backup)
    except BaseException:
        _forget(path)
        raise
    return new, p


def keep(path: str, trial_id: str) -> dict:
    """Confirmed: the changes stay. Returns what was confirmed."""
    with locked(path):
        p = pending(path)
        if not p or p["id"] != trial_id:
            raise SettingsError(
                "There is nothing to confirm any more: the change was undone, "
                "or somebody else decided.", "دیگر چیزی برای تأیید نیست: "
                "تغییر برگشته یا کس دیگری تصمیم گرفته.")
        if time.time() > p["deadline"] + LATE_S:
            raise SettingsError(
                "Too late: the time to confirm is over, and the old settings "
                "are being put back.", "دیر شد: وقت تأیید تمام شده و "
                "تنظیمات قبلی دارند برمی‌گردند.")
        _forget(path)
        return p


def revert(path: str) -> dict | None:
    """End the trial: the old config comes back. Returns what was undone.

    The whole file as it was, unless something else was changed in it since.
    Then only what the trial changed goes back, so the other edit survives.
    """
    with locked(path):
        return _revert(path)


def _revert(path: str) -> dict | None:
    p = pending(path)
    if not p:
        return None
    text = None
    try:
        now = _read(path)
        if _sha256(now) != p["sha256"]:
            current = _values(now, [(s, k) for s, k, _ in p["after"]])
            text = now
            for old, new, cur in zip(p["before"], p["after"], current,
                                     strict=True):
                if cur[2] == new[2].strip():
                    text = set_ini(text, *old)
    except (OSError, UnicodeDecodeError, configparser.Error):
        pass                # not readable any more: the backup is
    if text is None:
        try:
            text = _read(p["backup"])
        except OSError:
            text = _read(path)
            for old in p["before"]:
                text = set_ini(text, *old)
    _replace(path, text)
    try:
        load(path)
    except ConfigError:
        # The other edit only fitted the values that just went. A file that
        # does not load would keep the next start from happening.
        try:
            _replace(path, _read(p["backup"]))
        except OSError:
            pass
    with contextlib.suppress(OSError, UnicodeDecodeError):
        _wrote(path, _read(path))
    _forget(path)
    return p


def recover(path: str) -> tuple[Config, dict | None]:
    """Load the config for a start, and end a trial whose time is up.

    A config that does not load is the trial's fault if there is one.
    Returns the config and the trial that was ended.
    """
    p = pending(path)
    if not p:
        return load(path), None
    if p["deadline"] <= time.time():
        p = revert(path)
        if p:
            p["reason"] = "not confirmed in time"
        return load(path), p
    try:
        return load(path), None
    except ConfigError:
        p = revert(path)
        if p:
            p["reason"] = "the new settings did not load"
        return load(path), p


def describe(old: list[Change], new: list[Change]) -> str:
    """The audit log's diff. Only ever of settings that are no secret."""
    return "\n".join(f"-[{s}] {k} = {v}\n+[{s}] {k} = {w}"
                     for (s, k, v), (_, _, w)
                     in zip(old, new, strict=True) if v != w)


class Trial:
    """The running service's side of it: the clock, and taking the old config
    back without anybody asking for it."""

    # After the old config could not be put back: wait, then try again.
    RETRY_S = (10, 30, 60, 300)

    def __init__(self, cfg: Config, on_change: Callable[[], None],
                 on_end: Callable[[dict], None],
                 firewall: Callable[[Config, str], None] | None = None,
                 on_fail: Callable[[dict, str], None] | None = None):
        self.cfg = cfg
        # Called after the running config has changed.
        self.on_change = on_change
        # Called with the trial that ran out.
        self.on_end = on_end
        # Called with the config about to be used, and who changed it, before
        # it is taken over: the firewall rules follow it.
        self.firewall = firewall
        # Called when the old config could not be put back.
        self.on_fail = on_fail
        # Starts the service again with the config as it is in the file. None
        # if nobody can do that for us.
        self.restart: Callable[[], None] | None = None
        # Why it must not start again just now, if so.
        self.busy: Callable[[], Msg | None] = lambda: None
        self.lock = threading.Lock()
        self._task: asyncio.Task | None = None

    def state(self) -> dict | None:
        p = pending(self.cfg.path)
        if not p:
            return None
        return {"id": p["id"], "what": p["what"], "by": p["by"],
                "seconds_left": self._left(p), "window": p["window"]}

    @staticmethod
    def _left(p: dict) -> float:
        # A clock that was set back must not make it longer.
        return max(0.0, min(p["deadline"] - time.time(), p["window"]))

    def needs_restart(self, changes: list[Change]) -> bool:
        return not {(s, k) for s, k, _ in changes} <= LIVE.keys()

    def _not_now(self, changes: list[Change]) -> None:
        if self.needs_restart(changes) and (why := self.busy()):
            raise SettingsError(why["en"], why["fa"])

    def begin(self, changes: list[Change], what: str, by: str) -> dict:
        if self.needs_restart(changes) and self.restart is None:
            raise SettingsError(
                "This change needs a restart, which this process cannot do.",
                "این تغییر به راه‌اندازی دوباره نیاز دارد که این پردازه "
                "نمی‌تواند انجام دهد.")
        self._not_now(changes)
        clean = not staged(self.cfg)
        new, p = begin(self.cfg.path, changes, what, by, WINDOW_S)
        self._take_over(new, changes, by, clean)
        return p

    def change(self, changes: list[Change], by: str = "?") -> str:
        """Make a change that nobody has to confirm. Returns the backup."""
        self._not_now(changes)
        clean = not staged(self.cfg)
        new, backup = write(self.cfg.path, changes)
        self._take_over(new, changes, by, clean)
        return backup

    def revert(self, by: str = "?") -> dict | None:
        clean = not staged(self.cfg)
        p = revert(self.cfg.path)
        if p:
            self._take_over(load(self.cfg.path), p["before"], by, clean)
        return p

    def _take_over(self, new: Config, changes: list[Change], by: str,
                   clean: bool) -> None:
        if self.firewall:
            self.firewall(new, by)
        if adopt(self.cfg, new, changes):
            # Only these keys were changed in it: if what ran was the file
            # before, it is the file now.
            if clean:
                self.cfg.file_sha256 = new.file_sha256
            self.on_change()
        elif self.restart:
            self.restart()

    # -- the clock -----------------------------------------------------
    def watch(self) -> None:
        """Start the clock of a running trial. Call it in the event loop."""
        self.stop()
        if p := pending(self.cfg.path):
            self._task = asyncio.create_task(self._run_out(p))

    def stop(self) -> None:
        if self._task:
            self._task.cancel()
            self._task = None

    async def _run_out(self, p: dict) -> None:
        await asyncio.sleep(self._left(p))
        for wait in (*self.RETRY_S, None):
            if await asyncio.to_thread(self._end, p["id"]):
                return
            if wait is None:
                return              # and at the next start, by recover()
            await asyncio.sleep(wait)

    def _end(self, trial_id: str) -> bool:
        """Put the old config back. False if that failed: try again."""
        with self.lock:
            p = pending(self.cfg.path)
            if not p or p["id"] != trial_id:
                return True         # kept, undone or replaced meanwhile
            try:
                self.revert("dashboard (not confirmed in time)")
            except Exception as exc:  # noqa: BLE001 - said, and tried again
                print(f"WARNING: could not undo the settings change: {exc}",
                      flush=True)
                if self.on_fail:
                    self.on_fail(p, str(exc))
                return False
        self.on_end(p)
        return True
