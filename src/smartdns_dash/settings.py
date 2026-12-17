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
import hashlib
import json
import os
import secrets
import shutil
import threading
import time
import unicodedata
from collections.abc import Callable

from .config import Config, ConfigError, load
from .i18n import M, Msg

WINDOW_S = 120

Change = tuple[str, str, str]           # (section, key, value)

# What the running service can take over as it is. The rest needs a restart.
LIVE = {("server", "name"): "name",
        ("server", "public_ip"): "public_ip",
        ("server", "local_ip"): "local_ip",
        ("server", "allow_ips"): "allow_ips",
        ("peer", "enabled"): "peer_enabled",
        ("peer", "name"): "peer_name",
        ("peer", "host"): "peer_host",
        ("health", "role"): "health_role"}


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
    for line in text.split("\n"):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            cur = stripped[1:-1]
            if cur == section and header is None:
                header = len(out)
        elif (cur == section and not done and "=" in line
              and line.split("=", 1)[0].strip() == key):
            indent = line[:len(line) - len(line.lstrip())]
            out.append(f"{indent}{key} = {value}")
            done = True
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


def _replace(path: str, text: str) -> None:
    """The file is root-only from its first byte: it holds the hashes."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _backup(path: str) -> str:
    """A copy with the time in its name. Never over an earlier one."""
    stem = f"{path}.{time.strftime('%Y%m%d-%H%M%S')}"
    copy, n = f"{stem}.bak", 1
    while os.path.exists(copy):
        n += 1
        copy = f"{stem}-{n}.bak"
    shutil.copy2(path, copy)
    return copy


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
        return load(path)
    except Exception as exc:  # noqa: BLE001 - whatever it is, put it back
        shutil.copy2(backup, path)
        raise SettingsError(str(exc)) from exc


def write(path: str, changes: list[Change]) -> tuple[Config, str]:
    """Make these changes. Returns the new config and the backup's path.

    Raises SettingsError, with the old file back in place, if the result does
    not load.
    """
    text = _edited(path, changes)
    backup = _backup(path)
    new = _write(path, text, backup)
    # Somebody decided about these keys just now; a trial must not undo it.
    trial = pending(path)
    if trial and {(s, k) for s, k, _ in changes} & {
            (s, k) for s, k, _ in trial["before"]}:
        _forget(path)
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


def current(cfg: Config, section: str, key: str) -> str:
    """The running value, the way the file would say it."""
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
    p = pending(path)
    if not p or p["id"] != trial_id:
        raise SettingsError("There is nothing to confirm any more: the change "
                            "was undone, or somebody else decided.",
                            "دیگر چیزی برای تأیید نیست: تغییر برگشته یا کس "
                            "دیگری تصمیم گرفته.")
    _forget(path)
    return p


def revert(path: str) -> dict | None:
    """End the trial: the old config comes back. Returns what was undone.

    The whole file as it was, unless something else was changed in it since.
    Then only what the trial changed goes back, so the other edit survives.
    """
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
        return load(path), p
    try:
        return load(path), None
    except ConfigError:
        p = revert(path)
        return load(path), p


def describe(old: list[Change], new: list[Change]) -> str:
    """The audit log's diff. Only ever of settings that are no secret."""
    return "\n".join(f"-[{s}] {k} = {v}\n+[{s}] {k} = {w}"
                     for (s, k, v), (_, _, w)
                     in zip(old, new, strict=True) if v != w)


class Trial:
    """The running service's side of it: the clock, and taking the old config
    back without anybody asking for it."""

    def __init__(self, cfg: Config, on_change: Callable[[], None],
                 on_end: Callable[[dict], None]):
        self.cfg = cfg
        # Called after the running config has changed.
        self.on_change = on_change
        # Called with the trial that ran out.
        self.on_end = on_end
        # Starts the service again with the config as it is in the file. None
        # if nobody can do that for us.
        self.restart: Callable[[], None] | None = None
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

    def begin(self, changes: list[Change], what: str, by: str) -> dict:
        if self.needs_restart(changes) and self.restart is None:
            raise SettingsError(
                "This change needs a restart, which this process cannot do.",
                "این تغییر به راه‌اندازی دوباره نیاز دارد که این پردازه "
                "نمی‌تواند انجام دهد.")
        new, p = begin(self.cfg.path, changes, what, by, WINDOW_S)
        self._take_over(new, changes)
        return p

    def change(self, changes: list[Change]) -> str:
        """Make a change that nobody has to confirm. Returns the backup."""
        new, backup = write(self.cfg.path, changes)
        self._take_over(new, changes)
        return backup

    def revert(self) -> dict | None:
        p = revert(self.cfg.path)
        if p:
            self._take_over(load(self.cfg.path), p["before"])
        return p

    def _take_over(self, new: Config, changes: list[Change]) -> None:
        if adopt(self.cfg, new, changes):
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
        await asyncio.to_thread(self._end, p["id"])

    def _end(self, trial_id: str) -> None:
        with self.lock:
            p = pending(self.cfg.path)
            if not p or p["id"] != trial_id:
                return              # kept, undone or replaced meanwhile
            try:
                self.revert()
            except Exception as exc:  # noqa: BLE001 - said, and tried at start
                print(f"WARNING: could not undo the settings change: {exc}",
                      flush=True)
                return
        self.on_end(p)
