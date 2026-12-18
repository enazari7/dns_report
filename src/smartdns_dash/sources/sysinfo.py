"""Service state and the config-staleness check.

The staleness check exists because sniproxy reads its config only at startup.
If domains.txt (or the generated sniproxy.conf) is newer than the running
sniproxy process, the file on disk looks correct while the process is still
serving the old routing table. That is invisible from the shell and cost an
entire debugging session, so the dashboard puts it in the header.

Process start time is read from /proc rather than parsed out of systemd's
human-readable ActiveEnterTimestamp, which is locale- and timezone-dependent.
Where systemd's own record is needed, the `...Monotonic` form of a timestamp is
used: a plain number of microseconds.
"""

from __future__ import annotations

import os
import subprocess
import time
from collections.abc import Callable, Sequence

from .. import i18n

_CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


# A file has to be this much newer than a process to count as changed since.
# The two times come from different clocks, and an apply restarts sniproxy
# right after it wrote the file.
STALE_TOLERANCE_S = 0.5


def process_start_time(pid: int) -> float | None:
    """Absolute unix time the process started, from /proc/<pid>/stat.

    That is in ticks since boot. The boot time in /proc/stat is cut to whole
    seconds, so count back from now instead.
    """
    if pid <= 0 or not hasattr(time, "CLOCK_BOOTTIME"):
        return None
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            data = fh.read()
    except OSError:
        return None
    # comm may contain spaces and parentheses; everything after the last ')'
    # is the stable part. starttime is field 22 overall = index 19 after that.
    try:
        tail = data[data.rindex(")") + 2:].split()
        starttime_ticks = float(tail[19])
    except (ValueError, IndexError):
        return None
    age = time.clock_gettime(time.CLOCK_BOOTTIME) - starttime_ticks / _CLK_TCK
    return time.time() - age


def _systemctl_show(unit: str, props: Sequence[str]) -> dict[str, str]:
    return next(iter(show_units([unit], props)), {})


def show_units(units: Sequence[str], props: Sequence[str],
               run: Callable | None = None) -> list[dict[str, str]]:
    """The same properties of several units, in one process. [] if systemctl
    does not answer."""
    cmd = ["systemctl", "show", *units, "-p", ",".join(props)]
    try:
        proc = (run or subprocess.run)(cmd, capture_output=True, text=True,
                                       timeout=10)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
    out = []
    # An empty line between two units.
    for block in (proc.stdout or "").split("\n\n"):
        unit = {}
        for line in block.splitlines():
            k, _, v = line.partition("=")
            if k:
                unit[k.strip()] = v.strip()
        if unit:
            out.append(unit)
    return out


def _number(props: dict[str, str], name: str) -> int:
    try:
        return int(props.get(name) or 0)
    except ValueError:
        return 0


def _wall_clock(monotonic_us: int) -> float | None:
    """A systemd `...Monotonic` timestamp as unix time. 0 means never."""
    if monotonic_us <= 0 or not hasattr(time, "clock_gettime"):
        return None
    return time.time() - time.monotonic() + monotonic_us / 1e6


def _boot_id() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def unit_state(active: str, sub: str, pid: int,
               answering: bool | None = None) -> str:
    """What a unit is doing for its clients, in one word.

    systemd's word is not enough. A unit whose ExecStartPost scripts take a
    minute is "activating" for that minute although its main process has been
    serving all along, and a running process may have stopped answering.
    `answering` is the result of really asking: True, False, or None when that
    was not possible or proves nothing.

      up          running
      post_start  serving; its post-start scripts are still running
      changing    being started or stopped by systemd, and still answering
      mute        its process runs, but it does not answer
      unmanaged   it answers, although systemd says it is not running
      down        not running, and nothing says otherwise
    """
    if ((active == "active" and sub == "running") or active == "reloading"):
        return "mute" if answering is False else "up"
    if active == "activating" and sub == "start-post" and pid:
        return "mute" if answering is False else "post_start"
    if answering:
        return ("changing" if active in ("activating", "deactivating")
                else "unmanaged")
    return "down"


def service_status(unit: str) -> dict:
    props = _systemctl_show(unit, [
        "ActiveState", "SubState", "MainPID", "ActiveEnterTimestamp",
        "NRestarts", "Result", "ExecMainStatus",
        "ExecMainStartTimestampMonotonic",
    ])
    pid = _number(props, "MainPID")
    started = process_start_time(pid) if pid else None
    main_us = _number(props, "ExecMainStartTimestampMonotonic")
    # Names one start of the main process, whatever the clock does later.
    start_key = (f"{_boot_id()}:{main_us}" if main_us
                 else f"{_boot_id()}:pid{pid}" if pid else "")
    return {
        "unit": unit,
        "active_state": props.get("ActiveState", "unknown"),
        "sub_state": props.get("SubState", ""),
        "pid": pid,
        "started_at": started,
        "started_text": props.get("ActiveEnterTimestamp", ""),
        "uptime_s": (time.time() - started) if started else None,
        "restarts": props.get("NRestarts", ""),
        "result": props.get("Result", ""),
        # The last start of the main process, even if it has ended since.
        "last_start": _wall_clock(main_us) or started,
        "start_key": start_key,
        **judged(props.get("ActiveState", "unknown"),
                 props.get("SubState", ""), pid),
    }


def judged(active: str, sub: str, pid: int,
           answering: bool | None = None) -> dict:
    state = unit_state(active, sub, pid, answering)
    return {"state": state, "answering": answering,
            "healthy": state in ("up", "post_start")}


def accepts_connections(pid: int, port: int = 443) -> bool | None:
    """Is the proxy open for business: does anything listen on its HTTPS port,
    or else does process `pid` listen on any port at all?

    Read from the kernel's tables. Connecting instead would leave a nameless,
    failed connection in sniproxy's log every time. None: cannot tell.
    """
    sockets, known = set(), False
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table, encoding="ascii") as fh:
                next(fh, None)
                for line in fh:
                    f = line.split()
                    # The kernel lists listening sockets first. Stopping here
                    # keeps this cheap with 50,000 connections open.
                    if f[3] != "0A":
                        break
                    if int(f[1].rsplit(":", 1)[1], 16) == port:
                        return True
                    sockets.add(f"socket:[{f[9]}]")
            known = True
        except (OSError, ValueError, IndexError):
            continue
    if not known:
        return None
    fds = f"/proc/{pid}/fd"
    try:
        for fd in os.listdir(fds):
            try:
                if os.readlink(f"{fds}/{fd}") in sockets:
                    return True
            except OSError:
                continue
    except OSError:
        return None
    return False


def before_last_stop(unit: str, lines: int = 10) -> dict:
    """What the whole system logged just before `unit` was last stopped.

    The unit's own log only says that systemd stopped it. Who asked for it
    (a timer, a cron job, somebody's shell) is in the lines before that.
    """
    props = _systemctl_show(unit, ["ActiveExitTimestampMonotonic",
                                   "InactiveEnterTimestampMonotonic"])
    leaving = _number(props, "ActiveExitTimestampMonotonic")
    stopped = _number(props, "InactiveEnterTimestampMonotonic")
    # "Active" ends when the stop begins, which is the moment we want. A unit
    # stopped while it was still starting was never active, so that stamp may
    # belong to an earlier round: then the end of the stop has to do.
    when = _wall_clock(leaving if stopped - leaving < 300e6 else stopped)
    if when is None:
        return {"unit": unit, "stopped_at": None, "lines": []}
    cmd = ["journalctl", "--until", f"@{when + 0.1:.3f}", "-n",
           str(int(lines)), "--no-pager", "-o", "short-iso"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              errors="replace", timeout=10)
        text = proc.stdout or proc.stderr or ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        text = f"journalctl unavailable: {exc}"
    return {"unit": unit, "stopped_at": when,
            "lines": [l for l in text.splitlines() if l.strip()][-lines:]}


def staleness(unit: str, watch_paths: Sequence[str],
              st: dict | None = None) -> dict:
    """Compare a unit's start time against the mtime of the files that feed
    its config. Newer file than process = the running config is stale."""
    st = st or service_status(unit)
    started = st.get("started_at")
    files: list[dict] = []
    newest = None
    for p in watch_paths:
        try:
            m = os.path.getmtime(p)
        except OSError:
            files.append({"path": p, "mtime": None, "missing": True,
                          "stale": False})
            continue
        stale = bool(started and m > started + STALE_TOLERANCE_S)
        files.append({"path": p, "mtime": m, "missing": False, "stale": stale})
        if newest is None or m > newest:
            newest = m

    is_stale = any(f["stale"] for f in files)
    lag = (newest - started) if is_stale and started and newest else 0.0
    return {
        "unit": unit,
        "service": st,
        "files": files,
        "stale": is_stale,
        "lag_s": lag,
        "message": (
            i18n.stale_message(unit, _ago(started), _ago(newest)) if is_stale
            else (i18n.fresh_message(unit) if started
                  else i18n.unknown_start(unit))
        ),
    }


def _ago(ts: float | None) -> i18n.Msg:
    if not ts:
        return i18n.M("unknown", "در زمانی نامعلوم")
    d = max(0.0, time.time() - ts)
    if d < 90:
        n, en, fa = str(int(d)), "s", "ثانیه"
    elif d < 5400:
        n, en, fa = str(int(d / 60)), "m", "دقیقه"
    elif d < 172800:
        n, en, fa = f"{d / 3600:.1f}", "h", "ساعت"
    else:
        n, en, fa = f"{d / 86400:.1f}", "d", "روز"
    return i18n.M(f"{n}{en} ago",
                  f"{i18n.fa(n).replace('.', '٫')} {fa} پیش")


def journal(unit: str, lines: int = 100) -> str:
    cmd = ["journalctl", "-u", unit, "-n", str(int(lines)), "--no-pager",
           "-o", "short-iso"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return f"journalctl unavailable: {exc}"
    return (proc.stdout or "") + (proc.stderr or "")


def tail_file(path: str, lines: int = 200) -> str:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            window = min(size, 512 * 1024)
            fh.seek(size - window)
            blob = fh.read().decode("utf-8", errors="replace")
    except OSError as exc:
        return f"{path}: {exc.strerror or exc}"
    return "\n".join(blob.splitlines()[-lines:])


def selftest(unit: str, watch_paths: Sequence[str]) -> int:
    print(f"--- service {unit} ---")
    st = service_status(unit)
    for k, v in st.items():
        print(f"  {k:16} = {v}")
    print(f"\n--- staleness vs {list(watch_paths)} ---")
    s = staleness(unit, watch_paths)
    for f in s["files"]:
        mt = time.strftime("%Y-%m-%d %H:%M:%S",
                           time.localtime(f["mtime"])) if f["mtime"] else "-"
        print(f"  {f['path']:45} {mt}  stale={f['stale']} "
              f"missing={f['missing']}")
    print(f"  stale = {s['stale']}")
    print(f"  {i18n.pick(s['message'])}")
    return 0
