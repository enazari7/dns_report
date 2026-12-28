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
import threading
import time
from collections.abc import Callable, Sequence

from .. import i18n

_CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100


# A file has to be this much newer than a process to count as changed since.
# The two times come from different clocks, and an apply restarts sniproxy
# right after it wrote the file.
STALE_TOLERANCE_S = 0.5

# systemctl is a program, and on a busy machine it may end late or not at all.
# So many polls in a row without an answer about a unit, and it is said that
# its state is not known; until then the last one known stands.
UNSURE_AFTER = 4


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


def show_units(units: Sequence[str], props: Sequence[str],
               run: Callable | None = None) -> list[dict[str, str] | None]:
    """The same properties of several units, in one process: one entry for
    each, None where systemctl did not say. A unit that does not exist is an
    answer (LoadState=not-found)."""
    units = list(units)
    try:
        got = _show(units, props, run)
        if len(units) == 1:
            return [got[0] if got else None]
        if len(got) != len(units):
            # A name that systemctl refuses ends its answer there, and what
            # comes after it is missing. So each one alone.
            return [next(iter(_show([u], props, run)), None) for u in units]
        return list(got)
    except (OSError, subprocess.TimeoutExpired):
        return [None] * len(units)


def _show(units: list[str], props: Sequence[str],
          run: Callable | None) -> list[dict[str, str]]:
    cmd = ["systemctl", "show", *units, "-p", ",".join(props)]
    proc = (run or subprocess.run)(cmd, capture_output=True, text=True,
                                   timeout=10)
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
      unknown     systemd did not say, and it was not found to be silent
    """
    if active in ("", "unknown"):
        return "mute" if answering is False else "unknown"
    if ((active == "active" and sub == "running") or active == "reloading"):
        return "mute" if answering is False else "up"
    if active == "activating" and sub == "start-post" and pid:
        return "mute" if answering is False else "post_start"
    if answering:
        return ("changing" if active in ("activating", "deactivating")
                else "unmanaged")
    return "down"


_STATUS = ("ActiveState", "SubState", "MainPID", "ActiveEnterTimestamp",
           "NRestarts", "Result", "ExecMainStatus",
           "ExecMainStartTimestampMonotonic")


def service_status(unit: str) -> dict:
    return _status(unit, show_units([unit], _STATUS)[0] or {})


def _status(unit: str, props: dict[str, str]) -> dict:
    pid = _number(props, "MainPID")
    started = process_start_time(pid) if pid else None
    main_us = _number(props, "ExecMainStartTimestampMonotonic")
    # Names one start of the main process, whatever the clock does later.
    start_key = (f"{_boot_id()}:{main_us}" if main_us
                 else f"{_boot_id()}:pid{pid}" if pid else "")
    active, sub = props.get("ActiveState") or "unknown", props.get(
        "SubState", "")
    return {
        "unit": unit,
        "active_state": active,
        "sub_state": sub,
        "pid": pid,
        "started_at": started,
        "started_text": props.get("ActiveEnterTimestamp", ""),
        "uptime_s": (time.time() - started) if started else None,
        "restarts": props.get("NRestarts", ""),
        "result": props.get("Result", ""),
        # The last start of the main process, even if it has ended since.
        "last_start": _wall_clock(main_us) or started,
        "start_key": start_key,
        **judged(active, sub, pid),
    }


def judged(active: str, sub: str, pid: int,
           answering: bool | None = None) -> dict:
    state = unit_state(active, sub, pid, answering)
    return {"state": state, "answering": answering,
            # Not known, and yet it answers: that is what clients need.
            "healthy": state in ("up", "post_start")
            or (state == "unknown" and answering is True)}


def _start_ticks(pid: int) -> str | None:
    """When a process started, in the kernel's own count: together with its
    number it names one process, also if the clock is set. None if it has
    ended, also when nobody has collected it yet."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii",
                  errors="replace") as fh:
            f = fh.read().rpartition(")")[2].split()
        return None if f[0] in "ZX" else f[19]
    except (OSError, IndexError):
        return None


def _unit_of(pid: int | str) -> str | None:
    """The systemd service a process belongs to, from its cgroup."""
    try:
        with open(f"/proc/{pid}/cgroup", encoding="utf-8",
                  errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    for line in lines:
        _, _, rest = line.partition(":")
        controller, _, path = rest.partition(":")
        if controller not in ("", "name=systemd"):
            continue
        parts = path.split("/")
        # A user's own services are not the machine's.
        if any(p.startswith("user@") for p in parts):
            return None
        for part in parts:
            if part.endswith(".service"):
                return part
    return None


def running_units() -> dict[str, list[int]] | None:
    """Every service that has a process, and which: what the kernel says,
    for when systemctl does not. None: cannot tell on this machine."""
    if not os.path.isdir("/run/systemd/system"):
        return None
    out: dict[str, list[int]] = {}
    try:
        pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return None
    if 1 not in pids:                       # not the whole machine
        return None
    for pid in pids:
        unit = _unit_of(pid)
        if unit and _start_ticks(pid):
            out.setdefault(unit, []).append(pid)
    # This runs as a service itself, or beside some: none at all means that
    # they cannot be seen from here.
    return out or None


_UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system",
              "/usr/lib/systemd/system", "/lib/systemd/system")


def _names_of(unit: str) -> set[str]:
    """A unit's file name, and the one it is only another name for."""
    name = unit if "." in unit else unit + ".service"
    out = {name}
    for folder in _UNIT_DIRS:
        path = os.path.join(folder, name)
        if os.path.islink(path):
            target = os.path.basename(os.path.realpath(path))
            if target.endswith(".service"):     # not /dev/null: masked
                out.add(target)
    return out


class UnitWatch:
    """The state of the watched units, asked again and again, in one process
    for all of them.

    Not known is not down: when systemctl does not answer, the last known
    state stands, for UNSURE_AFTER polls, and after that the state is
    "unknown". But a service that has no process left is down whether or not
    systemctl says so, and that is known at once from the kernel. Each status
    also has
      misses    polls in a row without an answer
      unsure    so many that it should be said
      known_at  when systemd last answered about it, None if never
      alive     without an answer: does it have a process? None: cannot tell
      pids      those processes, if they are not the one systemd had named
      stopped   systemd's last word was that it does not run
      back      it was, but a process of it has started since then: how that
                one is doing is not known, only that it is not down any more
    """

    def __init__(self, patience: int = UNSURE_AFTER):
        self.patience = patience
        # its status, the start of its process, the service that one is in
        self._last: dict[str, tuple[dict, str | None, str | None]] = {}
        self._said_at: dict[str, float] = {}    # and when (monotonic)
        self._misses: dict[str, int] = {}
        # An applied change refreshes the status while a poll may be running.
        self._lock = threading.Lock()

    def look(self, units: Sequence[str], between: bool = False) -> list[dict]:
        """`between`: a look between two polls, for a page or after a change.
        That one does not count as another miss."""
        units = list(units)
        shown = [p if p and p.get("ActiveState") else None
                 for p in show_units(units, _STATUS)]
        running = running_units() if None in shown else None
        with self._lock:
            return [self._one(unit, props) if props
                    else self._unanswered(unit, running, between)
                    for unit, props in zip(units, shown, strict=True)]

    def _one(self, unit: str, props: dict[str, str]) -> dict:
        sv = {**_status(unit, props), "misses": 0, "unsure": False,
              "known_at": time.time(), "alive": None, "pids": [],
              "stopped": False, "back": False}
        self._misses[unit] = 0
        self._said_at[unit] = time.monotonic()
        pid = sv["pid"]
        self._last[unit] = (dict(sv), _start_ticks(pid) if pid else None,
                            _unit_of(pid) if pid else None)
        return sv

    def _unanswered(self, unit: str, running: dict[str, list[int]] | None,
                    between: bool) -> dict:
        n = self._misses[unit] = max(1, self._misses.get(unit, 0)
                                     + (0 if between else 1))
        unsure = n >= self.patience
        was, ticks, service = self._last.get(unit) or (
            {**_status(unit, {}), "known_at": None, "pids": []}, None, None)
        sv = {**was, "misses": n, "unsure": unsure, "alive": None,
              "back": False}
        ended = False
        if sv["pid"] and ticks and _start_ticks(sv["pid"]) == ticks:
            started = process_start_time(sv["pid"])
            sv.update(alive=True, started_at=started, uptime_s=(
                time.time() - started if started else None))
        else:
            if running is not None:
                sv["pids"] = [p for name in _names_of(unit) | {service}
                              for p in running.get(name or "", ())]
                sv["alive"] = bool(sv["pids"])
            else:
                ended = bool(sv["pid"])     # that much is known
            if sv["pid"] or not was["known_at"]:
                # What systemd said last cannot be true any more, or it never
                # said anything.
                sv.update(pid=0, started_at=None, uptime_s=None, start_key="",
                          active_state="unknown", sub_state="")
        sv["stopped"] = unit_state(sv["active_state"], sv["sub_state"],
                                   sv["pid"]) == "down"
        if sv["stopped"] and self._began_since(unit, sv["pids"]):
            sv.update(stopped=False, back=True, active_state="unknown",
                      sub_state="")
        elif sv["stopped"]:
            pass
        elif sv["alive"] is False or ended:
            sv.update(active_state="inactive", sub_state="no process")
        elif unsure:
            sv.update(active_state="unknown", sub_state="")
        sv.update(judged(sv["active_state"], sv["sub_state"], sv["pid"]))
        return sv

    def _began_since(self, unit: str, pids: Sequence[int]) -> bool:
        """Did one of these processes start after systemd's last word? What
        a stopped service has left behind is older."""
        now, ago = time.time(), time.monotonic() - self._said_at.get(
            unit, float("-inf"))
        starts = [process_start_time(p) for p in pids]
        return any(s is not None and now - s < ago for s in starts)


def accepts_connections(pid: int, port: int = 443) -> bool | None:
    """Is the proxy open for business: does anything listen on its HTTPS port,
    or else does process `pid` listen on any port at all?

    Read from the kernel's tables. Connecting instead would leave a nameless,
    failed connection in sniproxy's log every time. None: cannot tell. With
    `port` 0 only what `pid` itself listens on counts.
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
    props = show_units([unit], ["ActiveExitTimestampMonotonic",
                                "InactiveEnterTimestampMonotonic"])[0]
    if props is None:
        # Not the same as a unit that was never stopped.
        return {"unit": unit, "stopped_at": None, "lines": [],
                "error": i18n.M(
                    f"systemctl did not answer, so it is not known when "
                    f"{unit} was last stopped. Try again.",
                    f"systemctl جواب نداد، پس معلوم نیست {unit} آخرین بار کِی "
                    "متوقف شده. دوباره امتحان کن.")}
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
    its config. Newer file than process = the running config is stale.

    `since`: from when on, as far as the files say. One that was written
    again since says less than it did: see StaleClock."""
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
    since = min((f["mtime"] for f in files if f["stale"]), default=None)
    return {
        "unit": unit,
        "service": st,
        "files": files,
        "stale": is_stale,
        "since": since,
        "lag_s": max(0.0, time.time() - since) if since else 0.0,
        "message": (
            i18n.stale_message(unit, _ago(started), _ago(newest)) if is_stale
            else (i18n.fresh_message(unit) if started
                  else i18n.unknown_start(unit))
        ),
    }


class StaleClock:
    """Since when a unit has been running an old config.

    The files only tell when they were written last. So the first time is
    remembered for as long as the unit is not started again. And a file can
    come with a time of its own (cp -p, rsync): it has not been older for
    longer than since the last look that found all in order."""

    def __init__(self) -> None:
        self._first: dict[str, tuple[float, float]] = {}    # started, since
        self._fine = 0.0

    def note(self, stale: dict, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        if not stale["stale"]:
            self._first.clear()
            self._fine = now
            return stale
        unit = stale["unit"]
        started = stale["service"].get("started_at") or 0.0
        kept = self._first.get(unit)
        if kept and abs(kept[0] - started) < 2:
            since = min(kept[1], stale["since"])
        else:
            since = max(stale["since"], self._fine)
        since = min(since, now)
        self._first[unit] = (started, since)
        return {**stale, "since": since, "lag_s": now - since}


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
