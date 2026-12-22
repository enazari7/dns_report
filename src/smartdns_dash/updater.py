"""Installs a release, and puts the old version back if the new one is ill.

Runs on its own, outside the dashboard: update.py copies this file away from
the app it is about to replace and starts it with the system's Python in a
unit of its own. So it uses nothing but the standard library, and imports
nothing from this package.

    python3 updater.py --version 1.4.1 --from 1.4.0 --by admin --dir DIR

Everything it says goes to the journal. What the Settings panel shows comes
from DIR/state.json.
"""

from __future__ import annotations

import argparse
import configparser
import contextlib
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

APP_DIR = "/opt/smartdns-dashboard"
CONFIG = "/etc/smartdns-dashboard/config.ini"
SERVICE = "smartdns-dashboard"
UNIT_FILE = f"/etc/systemd/system/{SERVICE}.service"
HEALTHY_WITHIN_S = 60
# A new version is kept only after it has run this long as one process,
# not restarted by systemd, answering: one that answers once and then crashes
# is put back. One answer may be missing, on a busy server or while a change
# of the settings starts the web server again: only MISSES_IN_A_ROW say that
# it has stopped answering.
WATCH_S = 60
WATCH_EVERY_S = 5
MISSES_IN_A_ROW = 3
# The whole update, download to the end of the watch: past it, what was
# being done is stopped and the previous version put back. RUNTIME_MAX_S on
# its unit ends the updater itself (and with it, the lock) if even that
# hangs.
DEADLINE_S = 1800
RUNTIME_MAX_S = 2700
REPOSITORY = "https://github.com/enazari7/dns_report"
# For tests and the demo: a directory with a file `latest` and one directory
# per release. Only root can set it for the service.
SOURCE_VAR = "SMARTDNS_DASH_RELEASES"
VERSION_RE = re.compile(r"\d{1,6}\.\d{1,6}\.\d{1,6}")
MB = 1024 * 1024
# The lock that install.py and `reconfigure` respect too; see oplock.py.
LOCK = "/run/smartdns-dashboard.lock"
LOCK_FD_VAR = "SMARTDNS_DASH_LOCK_FD"
LOCK_WAIT_S = 60
_lock_fd: int | None = None
# The allow-list's write lock (sources/domains.py lock_path). An apply holds
# it while update-smartdns.sh runs and the services restart; stopping the
# dashboard then would cut that in half. Waited for this long.
DOMAINS = "/etc/smartdns/domains.txt"
LIST_WAIT_S = 120


class UpdateError(Exception):
    """The message is for the operator."""


# ----------------------------------------------------------------------
# where releases come from
# ----------------------------------------------------------------------

class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise UpdateError("the download was redirected away from HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class GitHub:
    """Published releases, never a branch. Through the release pages and not
    through the API, which counts requests per address: a fleet behind one
    exit would use up its allowance."""

    def _open(self, url: str):
        req = urllib.request.Request(
            url, headers={"User-Agent": "smartdns-dashboard"})
        return urllib.request.build_opener(_HttpsOnly).open(req, timeout=20)

    def latest(self) -> str:
        try:
            with self._open(REPOSITORY + "/releases/latest") as r:
                url = r.geturl()
        except (OSError, http.client.HTTPException) as exc:
            raise UpdateError(f"GitHub cannot be reached: {_why(exc)}") from None
        m = re.fullmatch(re.escape(REPOSITORY) + r"/releases/tag/v("
                         + VERSION_RE.pattern + ")", url)
        if not m:
            raise UpdateError("GitHub did not name a latest release")
        return m.group(1)

    def read(self, version: str, name: str, limit: int = 40 * MB) -> bytes:
        try:
            with self._open(f"{REPOSITORY}/releases/download/v{version}/"
                            f"{name}") as r:
                data = r.read(limit + 1)
        except urllib.error.HTTPError as exc:
            raise UpdateError(
                f"release v{version} has no {name}" if exc.code == 404
                else f"GitHub answered {exc.code} for {name}") from None
        except (OSError, http.client.HTTPException) as exc:
            raise UpdateError(f"GitHub cannot be reached: {_why(exc)}") from None
        if len(data) > limit:
            raise UpdateError(f"{name} of v{version} is implausibly large")
        return data


class Folder:
    def __init__(self, path: str):
        self.path = path

    def latest(self) -> str:
        return self._read("latest").decode().strip()

    def read(self, version: str, name: str, limit: int = 0) -> bytes:
        return self._read(os.path.join("v" + version, name))

    def _read(self, name: str) -> bytes:
        try:
            with open(os.path.join(self.path, name), "rb") as fh:
                return fh.read()
        except OSError as exc:
            raise UpdateError(f"{name}: {exc.strerror}") from None


def releases() -> GitHub | Folder:
    folder = os.environ.get(SOURCE_VAR)
    return Folder(folder) if folder else GitHub()


def _why(exc: Exception) -> str:
    return str(getattr(exc, "reason", None) or exc) or type(exc).__name__


# ----------------------------------------------------------------------
# what the panel shows
# ----------------------------------------------------------------------

class Progress:
    """DIR/state.json. `result` stays empty until it is over: ok, failed
    (nothing was replaced), rolled-back, or broken."""

    KEEP = 80           # lines of output

    def __init__(self, folder: str, **known):
        self.path = os.path.join(folder, "state.json")
        self.data = {"stage": "start", "result": None, "error": None,
                     "started": time.time(), "log": [], "lines": 0, **known}

    def save(self) -> None:
        self.data["updated"] = time.time()
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(fd, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh)
        os.replace(tmp, self.path)

    def say(self, line: str) -> None:
        print(line, flush=True)
        self.data["lines"] += 1
        self.data["log"] = [*self.data["log"], line[:400]][-self.KEEP:]
        self.save()

    def stage(self, name: str, line: str) -> None:
        self.data["stage"] = name
        self.say(line)

    def finish(self, result: str, error: str | None = None) -> None:
        self.data["result"], self.data["error"] = result, error
        self.say(f"{result}: {error}" if error else result)


# ----------------------------------------------------------------------
# the service
# ----------------------------------------------------------------------

def systemctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True,
                          errors="replace", timeout=300)


def main_pid() -> int:
    out = systemctl("show", SERVICE, "-p", "MainPID").stdout
    m = re.search(r"^MainPID=(\d+)$", out, re.M)
    return int(m.group(1)) if m else 0


def n_restarts() -> int:
    """How often systemd has restarted the service (Restart=)."""
    out = systemctl("show", SERVICE, "-p", "NRestarts").stdout
    m = re.search(r"^NRestarts=(\d+)$", out, re.M)
    return int(m.group(1)) if m else 0


def health_url(config: str) -> str:
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(config, encoding="utf-8")

    def get(key: str, default: str = "") -> str:
        return cp.get("server", key, fallback="").strip() or default
    host = get("bind", "127.0.0.1").split(",")[0].strip()
    if host == "localhost":
        host = "127.0.0.1"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None                       # a name
    if ip is not None and ip.is_unspecified:
        host = "::1" if ip.version == 6 else "127.0.0.1"
    if ":" in host:
        host = f"[{host}]"
    https = get("tls_cert") and get("tls_key")
    return (f"{'https' if https else 'http'}://{host}:{get('port', '9443')}"
            "/healthz")


def answers(config: str) -> bool:
    """Does the dashboard serve, and not only run?"""
    # No proxy from the environment, and the certificate is our own.
    web = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    try:
        web.open(health_url(config), timeout=5).close()
    except urllib.error.HTTPError as exc:
        return exc.code == 403          # allow_ips without this machine
    except (OSError, ValueError, configparser.Error):
        return False
    return True


def comes_up(config: str, seconds: float = HEALTHY_WITHIN_S) -> bool:
    deadline = time.monotonic() + seconds
    while True:
        if main_pid() and answers(config):
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(1)


def stays_up(config: str, seconds: float = WATCH_S,
             every: float = WATCH_EVERY_S) -> str | None:
    """After it first answered: the same process, never restarted, and
    answering, for `seconds`; and answering at the end, so that it is watched
    a little longer when the last look had no answer. Returns what went
    wrong, if anything."""
    pid, restarts = main_pid(), n_restarts()
    end = time.monotonic() + seconds
    missed = 0
    while missed or time.monotonic() < end:
        time.sleep(every if missed else
                   min(every, max(0.0, end - time.monotonic())))
        if main_pid() != pid:
            return "the new version did not keep running (its process changed)"
        if n_restarts() != restarts:
            return "the new version was restarted by systemd"
        missed = 0 if answers(config) else missed + 1
        if missed >= MISSES_IN_A_ROW:
            return ("the new version stopped answering "
                    f"({missed} checks in a row)")
    return None


# ----------------------------------------------------------------------
# the update
# ----------------------------------------------------------------------

def fetch(source, version: str, folder: str) -> str:
    """Download the installer and check that it arrived as it was published."""
    data = source.read(version, "install.py")
    listed = source.read(version, "install.py.sha256", MB).decode(
        "ascii", "replace").split()
    if not listed or hashlib.sha256(data).hexdigest() != listed[0].lower():
        raise UpdateError("the checksum of install.py is not the published "
                          "one; nothing was installed")
    path = os.path.join(folder, "install.py")
    with open(path, "wb") as fh:
        fh.write(data)
    r = subprocess.run([sys.executable, path, "--check-only"],
                       capture_output=True, text=True, errors="replace",
                       timeout=120, cwd="/")
    if r.returncode != 0:
        raise UpdateError("install.py does not pass its own check; nothing "
                          "was installed: "
                          + (r.stdout + r.stderr).strip()[-300:])
    return path


def keep_previous(app: str, unit: str, folder: str) -> str:
    """A complete copy of what runs now, next to it."""
    previous = app + ".previous"
    need = sum(os.lstat(os.path.join(d, f)).st_size
               for d, _, files in os.walk(app) for f in files)
    if shutil.disk_usage(os.path.dirname(app)).free < 2 * need + 100 * MB:
        raise UpdateError("not enough disk space to keep the previous "
                          "version; nothing was installed")
    new = previous + ".new"
    shutil.rmtree(new, ignore_errors=True)
    try:
        shutil.copytree(app, new, symlinks=True)
    except BaseException:
        shutil.rmtree(new, ignore_errors=True)  # a full disk stays full
        raise
    shutil.copy2(unit, os.path.join(folder, "previous.service"))
    shutil.rmtree(previous, ignore_errors=True)
    os.rename(new, previous)
    return previous


class TooLong(Exception):
    """The update ran past DEADLINE_S."""


_deadline: float | None = None


def _left() -> float:
    """Seconds left of the whole update; raises TooLong past it."""
    if _deadline is None:
        return float("inf")
    left = _deadline - time.monotonic()
    if left <= 0:
        raise TooLong(f"the update took longer than {DEADLINE_S // 60} "
                      "minutes")
    return left


def install(installer: str, progress: Progress) -> bool:
    """Never with an option that touches the config, password or history.
    The installer is handed the lock, which it would otherwise wait for.
    Not started after the update's deadline, and stopped at it (TooLong),
    with everything it started: a pip that went on would write into the
    version that is put back."""
    left = _left()
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    handed = ()
    if _lock_fd is not None:
        env[LOCK_FD_VAR], handed = str(_lock_fd), (_lock_fd,)
    proc = subprocess.Popen(
        [sys.executable, installer, "--yes"], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf-8", errors="replace", cwd="/", env=env,
        pass_fds=handed, start_new_session=True)
    late = threading.Event()

    def stop() -> None:
        late.set()
        _kill_group(proc.pid)
    timer = threading.Timer(left, stop) if left != float("inf") else None
    if timer:
        timer.daemon = True
        timer.start()
    try:
        for line in proc.stdout:
            if line.strip():
                progress.say("  " + line.rstrip())
        done = proc.wait() == 0
    finally:
        if timer:
            timer.cancel()
        if late.is_set() or proc.poll() is None:
            # At the deadline, or this is on its way out by an error: nobody
            # of it is left when the old version is put back.
            _kill_group(proc.pid)
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(10)
            end = time.monotonic() + 10
            while _kill_group(proc.pid) and time.monotonic() < end:
                time.sleep(0.05)
    if late.is_set():
        _left()                         # raises TooLong
    return done


def _kill_group(group: int) -> bool:
    """Kill every process of the group. Was there any?"""
    try:
        os.killpg(group, signal.SIGKILL)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def installed_version(app: str) -> str:
    r = subprocess.run([os.path.join(app, "venv/bin/python"), "-m",
                        "smartdns_dash", "--version"], capture_output=True,
                       text=True, errors="replace", timeout=60, cwd="/")
    return r.stdout.strip()


def put_back(app: str, unit: str, folder: str, config: str,
             old_pid: int) -> bool:
    """The previous version, as it was. Does it answer?

    If the installer gave up before it came to the service, the old version
    still runs, and is left alone: its config may be the very thing that the
    installer did not like.
    """
    untouched = bool(old_pid) and main_pid() == old_pid and answers(config)
    if not untouched:
        systemctl("stop", SERVICE)
    failed = app + ".failed"
    shutil.rmtree(failed, ignore_errors=True)
    if os.path.exists(app):
        os.rename(app, failed)
    os.rename(app + ".previous", app)
    shutil.copy2(os.path.join(folder, "previous.service"), unit)
    shutil.rmtree(failed, ignore_errors=True)
    systemctl("daemon-reload")
    if untouched:
        return True
    systemctl("restart", SERVICE)
    return comes_up(config)


def replace(version: str, installer: str, progress: Progress, config: str,
            app: str) -> str | None:
    """Install it and look whether it works. Returns what is wrong, if
    anything."""
    if not install(installer, progress):
        return "the installer failed"
    progress.stage("check", "waiting for the new version to answer")
    if not comes_up(config):
        _left()
        return "the new version does not answer"
    progress.stage("watch", f"watching the new version for {WATCH_S} s: the "
                   "same process, no restart, answering")
    if why := stays_up(config, min(WATCH_S, _left()), WATCH_EVERY_S):
        return why
    _left()
    if (got := installed_version(app)) != version:
        return f"the installed version is {got or 'unknown'}"
    return None


def run(version: str, folder: str, progress: Progress, config: str = CONFIG,
        app: str = APP_DIR, unit: str = UNIT_FILE) -> int:
    global _deadline
    _deadline = time.monotonic() + DEADLINE_S
    replacing = False
    try:
        progress.stage("download", f"downloading v{version}")
        installer = fetch(releases(), version, folder)
        progress.stage("backup", "keeping a copy of the version that runs now")
        old_pid = main_pid()
        keep_previous(app, unit, folder)
        replacing = True
        progress.stage("install", f"installing v{version}")
        try:
            error = replace(version, installer, progress, config, app)
        except Exception as exc:  # noqa: BLE001 - it goes back, whatever it was
            error = str(exc)
        if error is None:
            progress.finish("ok")
            return 0
        progress.stage("rollback", f"{error}; putting the previous version "
                       "back")
        if put_back(app, unit, folder, config, old_pid):
            progress.finish("rolled-back", error)
        else:
            progress.finish("broken", f"{error}, and the previous version "
                            "does not answer either")
    except Exception as exc:  # noqa: BLE001 - it has to be told to somebody
        progress.finish("broken" if replacing else "failed", str(exc))
    return 1


def take_lock(version: str, by: str, wait: float = LOCK_WAIT_S) -> None:
    """Hold the lock to the end of the run. update.start() holds it until
    this unit has started, so it waits a little."""
    # Here: update.py imports this module, and not only on Linux.
    import fcntl
    global _lock_fd
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
                 0o600)
    deadline = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() > deadline:
                holder = os.pread(fd, 4096, 0).decode("utf-8", "replace")
                os.close(fd)
                raise UpdateError("another update, install.py or reconfigure "
                                  "is running, so nothing was installed: "
                                  + _holder(holder)) from None
            time.sleep(0.5)
    os.ftruncate(fd, 0)
    os.pwrite(fd, json.dumps({"op": "update", "detail": version, "by": by,
                              "pid": os.getpid(),
                              "since": time.time()}).encode(), 0)
    _lock_fd = fd


def list_lock_path(config: str) -> str:
    """The lock file of the allow-list that `config` names. The same place
    as sources/domains.py lock_path()."""
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read(config, encoding="utf-8")
        path = cp.get("paths", "domains", fallback="").strip()
    except (OSError, UnicodeDecodeError, configparser.Error):
        path = ""
    real = os.path.realpath(path or DOMAINS)
    return os.path.join(os.path.dirname(real),
                        "." + os.path.basename(real) + ".dash.lock")


def take_list_lock(config: str, wait: float | None = None) -> int | None:
    """Hold the allow-list's write lock to the end of the run, after the
    shared lock and never before it. The install that this run starts is
    handed the shared lock, and so knows that this one is held too."""
    import fcntl
    try:
        fd = os.open(list_lock_path(config),
                     os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except OSError:
        return None             # where it cannot be made, nobody writes
    wait = LIST_WAIT_S if wait is None else wait
    deadline = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() > deadline:
                os.close(fd)
                raise UpdateError(
                    "a change of the allow-list (update-smartdns.sh and the "
                    f"restarts after it) was still running after "
                    f"{wait / 60:g} minutes, so nothing was installed. Try "
                    "again when it has finished.") from None
            time.sleep(0.5)


def _holder(raw: str) -> str:
    try:
        h = json.loads(raw)
        what = " ".join(filter(None, (h["op"], h.get("detail"))))
        since = time.strftime("%Y-%m-%d %H:%M:%S",
                              time.localtime(float(h["since"])))
        return f"{what} (pid {int(h['pid'])}, since {since})"
    except (ValueError, KeyError, TypeError, OverflowError, OSError):
        return "unknown"


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser()
    for name in ("version", "from", "by", "dir"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--config", default=CONFIG)
    args = vars(p.parse_args(argv))
    sys.stdout.reconfigure(errors="replace")
    progress = Progress(args["dir"], version=args["version"], by=args["by"],
                        **{"from": args["from"]})
    try:
        take_lock(args["version"], args["by"])
        take_list_lock(args["config"])
    except (UpdateError, OSError) as exc:
        progress.finish("failed", str(exc))
        return 1
    return run(args["version"], args["dir"], progress, args["config"])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
