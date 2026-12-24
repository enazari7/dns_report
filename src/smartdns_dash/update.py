"""Is there a newer release, and installing it.

Shared by the Settings panel and `smartdns-dashboard update`. The work itself
is updater.py's, in a systemd unit of its own: the dashboard is stopped and
replaced on the way, and an SSH session may end.
"""

from __future__ import annotations

import contextlib
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

try:
    import fcntl
except ImportError:                         # not on Windows
    fcntl = None                            # type: ignore[assignment]

from . import __version__, identity, oplock, updater
from .config import Config, ConfigError, load
from .i18n import RLM, M, Msg, ltr
from .updater import UpdateError

UNIT = "smartdns-dashboard-update"
CHECK_EVERY_S = 3600


def as_tuple(version: str) -> tuple[int, ...]:
    """(1, 4, 0), or () for what is no release version."""
    if not updater.VERSION_RE.fullmatch(version or ""):
        return ()
    return tuple(map(int, version.split(".")))


def folder(cfg: Config) -> str:
    return os.path.join(os.path.dirname(cfg.history_path)
                        or identity.DEFAULT_STATE_DIR, "update")


def changes_between(changelog: str, old: str, new: str) -> list[dict]:
    """The sections of CHANGELOG.md after `old`, up to and including `new`."""
    out = []
    parts = re.split(r"^## \[([^\]]+)\].*$", changelog, flags=re.M)
    for version, text in zip(parts[1::2], parts[2::2], strict=True):
        if as_tuple(old) < as_tuple(version) <= as_tuple(new):
            out.append({"version": version, "text": text.strip()})
    return out


class Checker:
    """What the last look at the releases said. At most one an hour, unless
    somebody asks."""

    def __init__(self, current: str = __version__):
        self.current = current
        self.last: dict | None = None
        self._lock = threading.Lock()

    def check(self, force: bool = False) -> dict:
        with self._lock:
            if (force or self.last is None
                    or time.time() - self.last["checked_at"] > CHECK_EVERY_S):
                self.last = self._look()
            return self.last

    def _look(self) -> dict:
        got = {"current": self.current, "latest": None, "newer": False,
               "changes": [], "error": None, "checked_at": time.time()}
        source = updater.releases()
        try:
            latest = source.latest()
            if not as_tuple(latest):
                raise UpdateError("the latest release has no version number",
                                  "آخرین نسخه شمارهٔ نسخه ندارد")
            got["latest"] = latest
            got["newer"] = as_tuple(latest) > as_tuple(self.current)
            if got["newer"]:
                got["changes"] = changes_between(
                    source.read(latest, "CHANGELOG.md", updater.MB).decode(
                        "utf-8", "replace"), self.current, latest)
        except UpdateError as exc:
            got["error"] = exc.msg
        return got


# ----------------------------------------------------------------------
# a run
# ----------------------------------------------------------------------

def _unit_active() -> bool | None:
    """None: systemctl did not say."""
    return identity.is_active(UNIT, timeout=10)


def _nobody_runs(run: dict) -> bool:
    """Is the updater of this run gone? Only a definite no says so, or that
    its unit would have ended itself long ago (RuntimeMaxSec)."""
    active = _unit_active()
    if active is None:
        return time.time() - run["started"] > updater.RUNTIME_MAX_S + 300
    return not active


def _state(cfg: Config) -> dict:
    with open(os.path.join(folder(cfg), "state.json"),
              encoding="utf-8") as fh:
        return json.load(fh)


def last_run(cfg: Config) -> dict | None:
    """How the update is going or how it went, from its state file."""
    try:
        run = _state(cfg)
        if (run["result"] is None and time.time() - run["updated"] > 5
                and _nobody_runs(run)):
            # A reboot, for one. Or it has just said how it ended, and its
            # unit was gone before it was asked about: so look once more.
            before, run = run["started"], _state(cfg)
            if run["result"] is None and run["started"] == before:
                run["result"] = "interrupted"
        run["running"] = run["result"] is None
        return run
    except (OSError, ValueError, KeyError, TypeError):
        return None


_noting_here = threading.Lock()


@contextlib.contextmanager
def _noting(cfg: Config):
    """One at a time, between threads and processes: the service notes how
    runs ended, and a start from the command line moves one aside."""
    with _noting_here:
        try:
            fd = os.open(os.path.join(folder(cfg), "noting.lock"),
                         os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        except FileNotFoundError:           # no update yet
            fd = None
        try:
            if fd is not None and fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            if fd is not None:
                os.close(fd)


def finished_and_not_noted(cfg: Config) -> list[dict]:
    """How runs ended, each of them once, for the audit log: the one who
    started it was stopped in between."""
    with _noting(cfg):
        return _not_noted(cfg)


def _not_noted(cfg: Config) -> list[dict]:
    runs = []
    for path in sorted(glob.glob(os.path.join(folder(cfg), "ended-*.json"))):
        try:
            with open(path, encoding="utf-8") as fh:
                runs.append(json.load(fh))
        except (OSError, ValueError):
            pass
        os.unlink(path)
    run = last_run(cfg)
    if run and not run["running"] and not run.get("noted"):
        run["noted"] = True
        path = os.path.join(folder(cfg), "state.json")
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        with open(fd, "w", encoding="utf-8") as fh:
            json.dump({k: v for k, v in run.items() if k != "running"}, fh)
        os.replace(path + ".tmp", path)
        runs.append(run)
    return runs


def unavailable() -> Msg | None:
    """Why this copy of the dashboard cannot update itself."""
    if os.path.realpath(sys.prefix) != os.path.join(updater.APP_DIR, "venv"):
        return M("This copy was not installed with install.py, so it cannot "
                 "update itself.",
                 "این نسخه با install.py نصب نشده، پس نمی‌تواند خودش را "
                 "به‌روز کند.")
    if shutil.which("systemd-run") is None:
        return M("systemd-run is missing, so the update cannot run outside "
                 "the dashboard.",
                 "systemd-run نیست، پس به‌روزرسانی نمی‌تواند بیرون از داشبورد "
                 "اجرا شود.")
    return None


def config_problem(cfg: Config) -> Msg | None:
    """config.ini was changed and does not load any more, not even in this
    version. The new version has rules of its own: they are asked after the
    download, before anything is replaced (install.py --check-only), and not
    earlier, because that runs what was downloaded. So this stops nothing."""
    try:
        load(cfg.path)
    except (ConfigError, OSError) as exc:
        why = " ".join(str(exc).split()).rstrip(".")
        return M(f"config.ini does not load any more: {why}. If the new "
                 "version does not take it either, the update stops and "
                 "nothing is changed.",
                 f"{RLM}config.ini دیگر بار نمی‌شود: {ltr(why)}. اگر نسخهٔ تازه هم "
                 "آن را قبول نکند، به‌روزرسانی می‌ایستد و چیزی تغییر نمی‌کند.")
    return None


def start(cfg: Config, version: str, by: str) -> None:
    """Start the update in a unit of its own. Raises UpdateError, and
    oplock.Busy while an install or reconfigure runs."""
    if not as_tuple(version):
        raise UpdateError(f"{version!r} is not a version number",
                          f"{ltr(version)} شمارهٔ نسخه نیست")
    if as_tuple(version) <= as_tuple(__version__):
        raise UpdateError(f"{version} is not newer than {__version__}, which "
                          "is installed", f"{ltr(version)} از "
                          f"{ltr(__version__)} که نصب است تازه‌تر نیست")
    # Until the unit has started: the updater in it waits for it, then holds
    # it to the end.
    with oplock.held("update", version):
        _start(cfg, version, by)


def _start(cfg: Config, version: str, by: str) -> None:
    active = _unit_active()
    if active is None:
        raise UpdateError(
            "systemctl does not answer, so it is not known whether an update "
            "is running, and none was started. Try again in a moment.",
            "systemctl جواب نمی‌دهد، پس معلوم نیست به‌روزرسانی‌ای در حال "
            "اجراست یا نه، و چیزی شروع نشد. کمی بعد دوباره امتحان کن.")
    if active:
        raise UpdateError(f"an update is running already ({UNIT} is active)",
                          "یک به‌روزرسانی همین حالا در حال اجراست "
                          f"({ltr(UNIT)} فعال است)")
    run = last_run(cfg)
    if run and run["running"]:
        raise UpdateError(f"an update to {run['version']} is running already",
                          f"به‌روزرسانی به {ltr(run['version'])} همین حالا در "
                          "حال اجراست")
    d = folder(cfg)
    script = os.path.join(d, "updater.py")
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        shutil.copyfile(updater.__file__, script)
        with _noting(cfg):
            run = last_run(cfg)     # the service may have noted it meanwhile
            if run and not run.get("noted"):        # still for the audit log
                os.replace(os.path.join(d, "state.json"),
                           os.path.join(d, f"ended-{run['started']:.0f}.json"))
        updater.Progress(d, version=version, by=by,
                         **{"from": __version__}).save()
        # Not the virtualenv's: that is replaced on the way.
        python = os.path.realpath(sys.executable)
        # A unit starts with an environment of its own.
        source = os.environ.get(updater.SOURCE_VAR)
        source = [f"--setenv={updater.SOURCE_VAR}={source}"] if source else []
        proc = subprocess.run(
            ["systemd-run", "--quiet", "--collect", f"--unit={UNIT}",
             "--description=Update of the Smart DNS dashboard",
             # Not the idle class of the service: on a busy server that could
             # hold an update for longer than its steps may take.
             "--property=Nice=10", "--property=CPUWeight=20",
             "--property=IOWeight=20",
             f"--property=RuntimeMaxSec={updater.RUNTIME_MAX_S}", *source,
             python, "-I", script, "--version", version, "--from",
             __version__, "--by", by, "--dir", d, "--config",
             os.path.abspath(cfg.path)],
            capture_output=True, text=True, errors="replace", timeout=30)
        error = proc.stderr.strip() if proc.returncode else None
    except (OSError, subprocess.SubprocessError) as exc:
        error = str(exc)
    if error is not None:
        state = os.path.join(d, "state.json")
        if os.path.exists(state):
            os.unlink(state)
        raise UpdateError(f"the update could not be started: {error}",
                          f"به‌روزرسانی شروع نشد: {ltr(error)}")


# ----------------------------------------------------------------------
# smartdns-dashboard update
# ----------------------------------------------------------------------

def command(cfg: Config, only_check: bool, version: str | None) -> int:
    latest = None
    if only_check or version is None:
        got = Checker().check()
        print(f"  installed   {__version__}")
        if got["error"]:
            print(f"  latest      unknown: {got['error']['en']}",
                  file=sys.stderr)
            return 1
        latest = got["latest"]
        print(f"  latest      {latest}")
        for c in got["changes"]:
            print(f"\n## {c['version']}\n\n{c['text']}")
        if only_check:
            if got["newer"]:
                print("\nThe new version checks config.ini by its own rules "
                      "after the download. If it does not take it, nothing is "
                      "changed.")
            return 0
        if not got["newer"]:
            print("  up to date")
            return 0
    version = version or latest
    if version == __version__:
        print(f"  {version} is installed already")
        return 0
    if why := unavailable():
        print(why["en"], file=sys.stderr)
        return 2
    if trial := identity.trial_waiting(cfg.path):
        # Its deadline could pass while the new version starts: the old
        # settings would come back under it, and the update roll back.
        until = time.strftime("%H:%M:%S", time.localtime(trial["deadline"]))
        print(f"Not now: a settings change ({trial['what']}, by {trial['by']}) "
              f"is waiting to be kept or undone, until {until}. Decide about it "
              "in the Settings panel first, or wait until it is undone.",
              file=sys.stderr)
        return 2
    try:
        start(cfg, version, "root (command line)")
    except UpdateError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(f"\nupdating to {version}. It goes on if this connection ends; "
          f"more: journalctl -u {UNIT}\n", flush=True)
    return _follow(cfg)


def _follow(cfg: Config) -> int:
    """Print what the updater says until it is done."""
    seen = 0
    while True:
        run = last_run(cfg)
        if run is None:
            print("the state of the update cannot be read", file=sys.stderr)
            return 1
        if fresh := run["lines"] - seen:
            print("\n".join(run["log"][-fresh:]), flush=True)
            seen += fresh
        if not run["running"]:
            break
        time.sleep(1)
    if run["result"] == "ok":
        return 0
    why = f": {run['error']}" if run["error"] else ""
    print({"rolled-back": f"\nThe update failed{why}\n{run['from']} is back "
                          "and running again.",
           "failed": f"\nThe update failed{why}\nNothing was changed. "
                     f"{run['from']} is still installed.",
           "broken": f"\nThe update failed{why}\nLook at: systemctl status "
                     "smartdns-dashboard",
           }.get(run["result"], "\nThe update did not finish. Look at: "
                 "systemctl status smartdns-dashboard"), file=sys.stderr)
    return 1
