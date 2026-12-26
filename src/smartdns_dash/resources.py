"""What this server and the dashboard itself use, once a minute.

Read from /proc and from the service's own cgroup. No process is started for
it, and nothing is written to disk more often than every five minutes.

The dashboard's numbers come from its cgroup, so they include whatever it
started: the health checks, an ssh to the other server. Outside of a systemd
service there is no such group, and then they are the process's alone.
"""

from __future__ import annotations

import os
import time
from collections import deque

SAMPLE_S = 60
FLUSH = 5                   # samples in one write
KEEP = 180                  # samples in memory: three hours

# What a sample consists of, and the columns of the table. Percentages are of
# everything there is; for the dashboard, of what systemd allows it.
FIELDS = ("cpu", "load1", "mem", "mem_used", "swap", "disk_root", "disk_log",
          "conntrack", "conntrack_n", "net_rx", "net_tx",
          "self_cpu", "self_mem", "self_mem_bytes", "self_mem_held",
          "self_mem_peak", "db_bytes")

_CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
_PAGE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096


def _read(path: str) -> str:
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _number(path: str) -> int | None:
    try:
        return int(_read(path))
    except ValueError:              # also what cgroups call "max"
        return None


def _pairs(path: str) -> dict[str, int]:
    """`name value` per line, with or without a colon and a unit."""
    out = {}
    for line in _read(path).splitlines():
        f = line.replace(":", " ").split()
        if len(f) > 1 and f[1].isdigit():
            out[f[0]] = int(f[1])
    return out


def percent(part: float | None, whole: float | None) -> float | None:
    if part is None or not whole:
        return None
    return round(100 * part / whole, 1)


# ----------------------------------------------------------------------
# the server
# ----------------------------------------------------------------------

def memory() -> dict:
    """Used means not available: the file cache does not count."""
    m = {k: v * 1024 for k, v in _pairs("/proc/meminfo").items()}
    total, free = m.get("MemTotal"), m.get("MemAvailable")
    used = total - free if total and free is not None else None
    swap = m.get("SwapTotal") or 0
    return {"total": total, "used": used, "percent": percent(used, total),
            "swap_total": swap,
            "swap_percent": percent(swap - m.get("SwapFree", 0), swap)}


def disk(path: str) -> dict | None:
    """The way `df` counts: blocks reserved for root are not free."""
    try:
        st = os.statvfs(path)
        device = os.stat(path).st_dev
    except (OSError, AttributeError):
        return None
    used = (st.f_blocks - st.f_bfree) * st.f_frsize
    size = used + st.f_bavail * st.f_frsize
    return {"path": path, "used": used, "size": size, "device": device,
            "percent": percent(used, size)}


def disks() -> list[dict]:
    """/ and /var/log, or only the first if they are the same one."""
    out: list[dict] = []
    for path in ("/", "/var/log"):
        d = disk(path)
        if d and d["device"] not in [o["device"] for o in out]:
            out.append(d)
    return out


def conntrack() -> dict | None:
    count = _number("/proc/sys/net/netfilter/nf_conntrack_count")
    limit = _number("/proc/sys/net/netfilter/nf_conntrack_max")
    if count is None or not limit:
        return None
    return {"count": count, "max": limit, "percent": percent(count, limit)}


def cpu_ticks() -> tuple[int, int, int] | None:
    """(busy, all, steal) since the start of this machine. Busy includes
    steal: time the host gave to another machine is not this one's to use."""
    f = _read("/proc/stat").partition("\n")[0].split()[1:9]
    if len(f) < 8:
        return None
    t = [int(x) for x in f]     # user nice system idle iowait irq softirq steal
    return sum(t) - t[3] - t[4], sum(t), t[7]


def network() -> tuple[int, int]:
    """(received, sent) bytes of the real network cards. What crosses a tunnel
    or a bridge crosses one of them too, and must not count twice."""
    total: dict[bool, list[int]] = {True: [0, 0], False: [0, 0]}
    any_card = False
    for line in _read("/proc/net/dev").splitlines()[2:]:
        name, _, rest = line.partition(":")
        name, f = name.strip(), rest.split()
        if name == "lo" or len(f) < 9:
            continue
        card = os.path.exists(f"/sys/class/net/{name}/device")
        any_card = any_card or card
        total[card][0] += int(f[0])
        total[card][1] += int(f[8])
    rx, tx = total[any_card]
    return rx, tx


# ----------------------------------------------------------------------
# the dashboard
# ----------------------------------------------------------------------

def own_cgroup() -> str | None:
    """Its directory, if there is a systemd service around this process.

    In a login session the group holds everything else the user runs, too.
    """
    for line in _read("/proc/self/cgroup").splitlines():
        if line.startswith("0::") and line.endswith(".service"):
            # The second is where a "hybrid" host mounts the new hierarchy.
            for root in ("/sys/fs/cgroup", "/sys/fs/cgroup/unified"):
                path = root + line[3:]
                if os.path.exists(path + "/cpu.stat"):
                    return path
    return None


def own_usage(group: str | None) -> dict:
    """{cpu_us, mem, held, peak, quota, limit}: microseconds since it began,
    bytes, the allowed share of one core, and the allowed bytes."""
    if group is None:
        f = _read("/proc/self/stat").rpartition(")")[2].split()
        pages = _read("/proc/self/statm").split()
        mem = int(pages[1]) * _PAGE if len(pages) > 1 else None
        ticks = int(f[11]) + int(f[12]) if len(f) > 12 else 0
        return {"cpu_us": ticks * 1_000_000 // _CLK_TCK, "mem": mem,
                "held": mem, "peak": None, "quota": None, "limit": None}
    mem = _number(group + "/memory.current")
    cache = _pairs(group + "/memory.stat").get("inactive_file", 0)
    quota = _read(group + "/cpu.max").split()
    return {
        "cpu_us": _pairs(group + "/cpu.stat").get("usage_usec", 0),
        "mem": mem,
        # The rest is a copy of files, which the kernel drops when it is short.
        "held": max(0, mem - cache) if mem is not None else None,
        "peak": _number(group + "/memory.peak"),        # since Linux 5.19
        "quota": (int(quota[0]) / int(quota[1])
                  if len(quota) == 2 and quota[0].isdigit() else None),
        "limit": _number(group + "/memory.max"),
    }


JUMP_S = 600                # the clock was set, by more than this
TRUST_S = 86400             # so long after that, nothing is deleted by age


class ClockGuard:
    """Is the clock to be trusted with deleting what is old? Not for a day
    after it moved otherwise than the time that passed: a wrong clock, for
    however short a time, must not throw away the history. After that it is
    the right one."""

    def __init__(self):
        self.jumped_at = float("-inf")          # monotonic
        self._last: tuple[float, float] | None = None

    def look(self, now: float) -> None:
        at = time.monotonic()
        if self._last and abs((now - self._last[0])
                              - (at - self._last[1])) > JUMP_S:
            self.jumped_at = at
        self._last = now, at

    def distrust(self, since: float = 0) -> None:
        """It jumped so many seconds ago."""
        self.jumped_at = time.monotonic() - since

    def trusted(self) -> bool:
        return time.monotonic() - self.jumped_at > TRUST_S


class Sampler:
    """Takes the samples, keeps the last hours in memory, and hands the rest
    to the history a few at a time."""

    def __init__(self, store):
        self.store = store
        self.recent: deque[dict] = deque(maxlen=KEEP)
        self._unsaved: list[dict] = []
        self._last: dict | None = None
        self.group = own_cgroup()
        self.limits: dict = {}
        self.clock = ClockGuard()

    def sample(self, now: float | None = None) -> dict | None:
        """One more. None for the first: a rate needs two."""
        now = now or time.time()
        at, cpu, net = time.monotonic(), cpu_ticks(), network()
        own = own_usage(self.group)
        last = self._last
        self._last = {"at": at, "cpu": cpu, "net": net, "own": own["cpu_us"]}
        self.clock.look(now)
        self.limits = {"cpu_quota": own["quota"], "mem_max": own["limit"],
                       "service": self.group is not None}
        if last is None or at <= last["at"]:
            return None
        secs = at - last["at"]
        mem, root, log, ct = memory(), disk("/"), disk("/var/log"), conntrack()
        busy = ((cpu[0] - last["cpu"][0], cpu[1] - last["cpu"][1])
                if cpu and last["cpu"] else (None, None))
        steal = (percent(cpu[2] - last["cpu"][2], busy[1])
                 if cpu and last["cpu"] else None)
        cores = max(0, own["cpu_us"] - last["own"]) / 1e6 / secs
        row = {
            "ts": int(now),
            "cpu": percent(*busy),
            "load1": os.getloadavg()[0],
            "mem": mem["percent"], "mem_used": mem["used"],
            "swap": mem["swap_percent"],
            "disk_root": root and root["percent"],
            "disk_log": (log["percent"] if log and root
                         and log["device"] != root["device"] else None),
            "conntrack": ct and ct["percent"],
            "conntrack_n": ct and ct["count"],
            # A card that was reset starts again at zero.
            "net_rx": max(0, round((net[0] - last["net"][0]) / secs)),
            "net_tx": max(0, round((net[1] - last["net"][1]) / secs)),
            "self_cpu": percent(cores, own["quota"] or 1),
            "self_mem": percent(own["mem"], own["limit"]),
            "self_mem_bytes": own["mem"],
            "self_mem_held": percent(own["held"], own["limit"]),
            "self_mem_peak": own["peak"],
            "db_bytes": self._db_bytes(),
            "steal": steal,             # shown, not kept: not in FIELDS
        }
        self.recent.append(row)
        if self.store.enabled:
            self._unsaved.append(row)
            if len(self._unsaved) >= FLUSH:
                self.flush()
        return row

    def _db_bytes(self) -> int | None:
        size = 0
        for path in (self.store.path, self.store.path + "-wal"):
            try:
                size += os.path.getsize(path)
            except OSError:
                pass
        return size or None

    def flush(self) -> None:
        rows, self._unsaved = self._unsaved, []
        if rows:
            # The store knows more: how long nobody looked before this run.
            if self.clock.trusted() and self.store.clock.trusted():
                self.store.add_samples(rows)
            else:
                self.store.add_samples(rows, prune=False)

    def over(self, field: str, limit: float, minutes: int = 10) -> bool:
        """Has it been above the limit all this time?"""
        rows = list(self.recent)[-minutes:]
        return len(rows) == minutes and all(
            (r[field] or 0) > limit for r in rows)

    def average(self, field: str, minutes: int) -> float | None:
        """None until that many samples are there."""
        rows = [r[field] for r in list(self.recent)[-minutes:]]
        if len(rows) < minutes or None in rows:
            return None
        return sum(rows) / len(rows)

    def view(self, hours: int, fields: tuple[str, ...] = FIELDS) -> dict:
        """For the charts: the series, the last value, the week's peaks, and
        when the dashboard was off. With `fields` only those, for a chart that
        needs two of them."""
        now = time.time()
        # About as many points as a chart has room for.
        step = 60 if hours <= 3 else 300 if hours <= 24 else 1800
        unsaved = list(self._unsaved)
        if not self.store.enabled:
            unsaved = list(self.recent)
            rows = (unsaved if step == 60
                    else averaged(unsaved, step, fields))
        else:
            rows = self.store.samples(now - hours * 3600, step, fields)
            if step == 60 and unsaved:
                rows = [r for r in rows
                        if r["ts"] < unsaved[0]["ts"]] + unsaved
        peaks = self.store.sample_peaks(now - 7 * 86400)
        for r in unsaved:
            for f in fields:
                if r[f] is not None and r[f] > (peaks.get(f) or {"value": -1}
                                                )["value"]:
                    peaks[f] = {"value": r[f], "ts": r["ts"]}
        recent = self.recent[-1] if self.recent else None
        if fields != FIELDS:
            keep = ("ts", *fields)
            rows = [{f: r[f] for f in keep} for r in rows]
            recent = recent and {f: recent[f] for f in keep}
            peaks = {f: p for f, p in peaks.items() if f in fields}
        return {"hours": hours, "step": step, "series": rows, "now": recent,
                "down": self.store.pauses(now - hours * 3600, now),
                "peaks": peaks, "limits": {
                    **self.limits, "mem_total": memory()["total"],
                    "conntrack_max": (conntrack() or {}).get("max"),
                    "cores": os.cpu_count()}}


# A disk is said to fill up when it grew in each of so many days.
GREW_DAYS = 3


def full_in(store, field: str, now: float) -> tuple[float, float] | None:
    """(days until the disk is full, percent a day), if it goes on like this;
    None if it does not grow, or that is not known.

    A whole day is compared with the whole day before it, so what grows and
    is rotated away each night is no growth; and the slowest of the last
    GREW_DAYS counts, so one big copy is none either."""
    days: list[list[float]] = [[] for _ in range(GREW_DAYS + 1)]
    for r in store.samples(now - len(days) * 86400, 3600, (field,)):
        ago = int((now - r["ts"]) // 86400)
        if r[field] is not None and 0 <= ago < len(days):
            days[ago].append(r[field])
    if any(len(d) < 18 for d in days):          # hours of each day
        return None
    mean = [sum(d) / len(d) for d in days]
    grew = min(a - b for a, b in zip(mean, mean[1:], strict=False))
    if grew <= 0:
        return None
    return max(0.0, 100 - days[0][-1]) / grew, grew


WEEK_S = 7 * 86400
LATE_S = 43200          # so late a weekly rotation may be


def rotated_weekly(store, field: str, now: float, days: float,
                   said: bool = False) -> bool:
    """Does what full_in found end by itself before those `days` are over,
    because the logs of this disk are rotated once a week?

    That takes evidence: the disk fell within the last week, by as much as
    the week before that had brought, so it is again where it was at the
    beginning of that week; and it fell then too. And the next fall, a week
    after the last, has to come before the disk is full. A disk that fills
    faster than that, one whose rotation did not come, one that was cleaned up
    once by hand and one whose history is too short to tell are not such a
    disk. Just before the next fall the history (14 days) does not reach the
    one before the last any more: then that one is taken for granted, but not
    against a warning that stands (`said`)."""
    rows = [(r["ts"], r[field]) for r in store.samples(
        now - 2 * WEEK_S - 86400, 3600, (field,)) if r[field] is not None]
    recent = [(a[1] - b[1], b[0]) for a, b in zip(rows, rows[2:], strict=False)
              if b[0] > now - WEEK_S - LATE_S]
    if not recent:
        return False
    fell, at = max(recent)

    def of(t0: float, t1: float) -> list[float]:
        return [v for t, v in rows if t0 <= t < t1]
    top, low = of(at - 86400, at), of(at, at + 86400)
    before = of(at - WEEK_S, at - WEEK_S + 86400)
    if fell <= 0 or not top or len(before) < 6:
        return False
    size = max(top) - min(low)
    # Rotations are not to the hour: a few after it may be before it.
    first = of(at - WEEK_S - 86400, at - WEEK_S + 21600)
    if rows[0][0] > at - WEEK_S - 43200:
        if said:
            return False
    elif max(first, default=0) - min(before) < size / 2:
        return False
    return (abs(min(low) - min(before)) <= size / 4
            and now + days * 86400 > at + WEEK_S + LATE_S)


def averaged(rows: list[dict], step: int,
             fields: tuple[str, ...] = FIELDS) -> list[dict]:
    groups: dict[int, list[dict]] = {}
    for r in rows:
        groups.setdefault(r["ts"] // step * step, []).append(r)
    out = []
    for ts, group in sorted(groups.items()):
        row: dict = {"ts": ts}
        for f in fields:
            known = [r[f] for r in group if r[f] is not None]
            row[f] = round(sum(known) / len(known), 2) if known else None
        out.append(row)
    return out
