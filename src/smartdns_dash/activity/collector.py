"""The activity collector: `smartdns-dashboard collect`.

A child of the dashboard's service, so it shares its cgroup and its limits
(Nice, CPUWeight, CPUQuota, MemoryMax) and needs no unit, user or port of
its own. The service starts it when `[activity] enabled = true` and starts it
again if it ends.

Two threads. The capture thread only reads: the packets from the kernel's
ring (which holds a few seconds of answers) and the proxy's log lines, into
memory. The writer thread, at the lowest priority, does the rest: every
minute it writes what was collected and merges the finished hours, every
hour it archives days older than `hot_days`, deletes those older than
`keep_days`, and looks at the disk. Archiving a busy day takes a minute or
more; the reading never waits for it.

When the disk is past its cap it stops recording (the rows are counted, not
kept). Past the size limit with delete-oldest, the oldest archived days are
deleted at once to make room; only when none is left does it stop. Either
way its status file says so, and the dashboard turns that into an event.
It never deletes fast-search days to make room.

The capture thread writes that file at least once a minute, also when no
packet arrives at all (an idle server is "recording", not "silent") and
while the writer is busy. When the capture cannot be opened it writes why
("failed") and ends with EXIT_NO_CAPTURE; the service tries again later,
less and less often, instead of starting it every few seconds.

One recorder at a time: it holds a lock on `recorder.lock`; a second one
ends at once with EXIT_BUSY.
"""

from __future__ import annotations

import collections
import fcntl
import json
import os
import signal
import sqlite3
import threading
import time
from collections.abc import Callable

from .. import __version__
from ..config import Config
from ..sources import domains as dom
from ..sources import sniproxy_log as slog
from . import interfaces, search, store
from .capture import Answer, Capture, CaptureError, our_addresses, safe_name

FLUSH_S = 60
# What was lost lately (answers the kernel dropped before they were read,
# rows over the memory bound): over this long, in the status file.
RECENT_S = 900
EXIT_NO_CAPTURE = 3
# Another recorder runs: refused, as the command line refuses.
EXIT_BUSY = 2
HOUSEKEEPING_S = 3600
STATUS = "status.json"
LOCK = "recorder.lock"
NOTES = "notes.json"


def take_lock(cfg: Config) -> int | None:
    """The recorder's lock, held as long as the process lives; None (and
    nothing written) when another recorder holds it."""
    store.ensure_dirs(cfg.activity_dir)
    fd = os.open(os.path.join(cfg.activity_dir, LOCK),
                 os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()}\n".encode())
    return fd


def holder(cfg: Config) -> str:
    """The process id written in the lock, as text ('' if unknown)."""
    try:
        with open(os.path.join(cfg.activity_dir, LOCK),
                  encoding="ascii") as fh:
            return fh.read(32).strip()
    except (OSError, ValueError):
        return ""


def read_notes(cfg: Config) -> dict:
    """Small facts about this server's log that outlive a restart (when
    1.9.1 first ran here, a notice dismissed)."""
    try:
        with open(os.path.join(cfg.activity_dir, NOTES),
                  encoding="utf-8") as fh:
            got = json.load(fh)
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def write_notes(cfg: Config, notes: dict) -> None:
    path = os.path.join(cfg.activity_dir, NOTES)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        os.chmod(tmp, 0o600)
        json.dump(notes, fh)
    os.replace(tmp, path)


def note_first_start(cfg: Config, now: float | None = None) -> dict:
    """When a version that writes its name in the day files (1.9.1) first
    ran here: written once, kept."""
    notes = read_notes(cfg)
    if "first_start" not in notes and os.path.isdir(cfg.activity_dir):
        notes["first_start"] = {"version": __version__,
                                "ts": time.time() if now is None else now}
        try:
            write_notes(cfg, notes)
        except OSError:
            pass
    return notes


def status_path(cfg: Config) -> str:
    return os.path.join(cfg.activity_dir, STATUS)


def read_status(cfg: Config) -> dict | None:
    try:
        with open(status_path(cfg), encoding="utf-8") as fh:
            got = json.load(fh)
        return got if isinstance(got, dict) else None
    except (OSError, ValueError):
        return None


def spoof_addresses(cfg: Config) -> list[str]:
    """The addresses an answer that sends a client to us carries."""
    out = [cfg.spoof_ip, *(c.get("ip", "") for c in cfg.public.candidates),
           *cfg.bind_ips()]
    return sorted({a for a in out if a})


def _result(rec: dict) -> int:
    return 1 if rec["origin_failed"] else 2 if rec["no_sni"] else 0


def write_file(cfg: Config, st: dict) -> None:
    path = status_path(cfg)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        os.chmod(tmp, 0o600)
        json.dump(st, fh)
    os.replace(tmp, path)


def write_failed(cfg: Config, error: str, where: dict,
                 clock: Callable[[], float] = time.time) -> dict:
    """The capture could not be opened: say why, and since when."""
    now = clock()
    old = read_status(cfg) or {}
    since = old.get("failed_since") if old.get("state") == "failed" else None
    st = {"pid": os.getpid(), "state": "failed", "error": error,
          "updated": now, "failed_since": since or now,
          "interfaces": where}
    store.ensure_dirs(cfg.activity_dir)
    write_file(cfg, st)
    return st


def open_capture(cfg: Config, ours: frozenset[bytes] = frozenset(),
                 capture: Callable[..., object] = Capture,
                 where: Callable[[Config], interfaces.Choice] = interfaces.find
                 ) -> tuple[object, interfaces.Choice]:
    """Find the interfaces and open the capture on them; CaptureError says
    why not. `activity on` calls it too, as a test before switching on."""
    choice = where(cfg)
    try:
        if choice.error:
            raise CaptureError(choice.error)
        return capture(ours, choice.interfaces), choice
    except CaptureError as exc:
        exc.where = choice
        raise


class Collector:
    def __init__(self, cfg: Config,
                 capture: Callable[..., object] = Capture,
                 clock: Callable[[], float] = time.time,
                 where: Callable[[Config], interfaces.Choice]
                 = interfaces.find):
        self.cfg = cfg
        self.clock = clock
        self.base = cfg.activity_dir
        self.ours = our_addresses(spoof_addresses(cfg))
        # First: when there is nothing to record, nothing else is opened.
        self.cap, self.where = open_capture(cfg, self.ours, capture, where)
        try:
            store.ensure_dirs(self.base)
            self.writer = store.Writer(self.base)
        except BaseException:
            self.cap.close()
            raise
        self.tail = slog.MultiTailer({"https": cfg.https_log,
                                      "http": cfg.http_log}, from_end=True)
        # Open the logs now: what is written from here on is recorded, what
        # was there before is not (it is not known which minute it was).
        self.tail.read_new()
        self._list_mtime = -1.0
        self._listed: frozenset[str] = frozenset()
        self._refresh_list()
        self.started = clock()
        self.capped = False
        self.disk: dict = {}
        self.not_kept = 0          # rows not kept while capped
        # What the kernel counted since the start (stats() says it since
        # the last call): answers lost before they were read.
        self.kernel_total = {"packets": 0, "drops": 0}
        # (when, kernel packets, kernel drops, rows dropped) at each status.
        self._marks: collections.deque = collections.deque()
        self.last_housekeeping: list[dict] = []
        self.error = ""
        self.last_answer: int | None = store.last_answer(self.base)
        self.stopping = False
        # The writer thread's work: asked for by the capture thread.
        self._work: set[str] = set()
        self._cv = threading.Condition()
        self._quit = False
        self._failed: BaseException | None = None

    # -- what counts as proxied ----------------------------------------
    def _refresh_list(self) -> None:
        try:
            m = os.path.getmtime(self.cfg.domains)
        except OSError:
            return
        if m != self._list_mtime:
            pf = dom.parse(self.cfg.domains)
            if not pf.error:
                self._listed = frozenset(pf.active)
                self._list_mtime = m

    def listed(self, name: str) -> bool:
        parts = name.split(".")
        return any(".".join(parts[i:]) in self._listed
                   for i in range(len(parts)))

    # -- rows ----------------------------------------------------------
    def on_answer(self, sec: int, a: Answer) -> None:
        self.last_answer = sec
        if self.capped:
            self.not_kept += 1
            return
        proxied = a.ours or (a.rcode == 0 and self.listed(a.name))
        self.writer.add_dns(sec, a.client, a.name, a.qtype, a.rcode,
                            proxied)

    def read_log(self) -> int:
        n = 0
        for rec in self.tail.read_new():
            if self.capped:
                self.not_kept += 1
                continue
            # The proxy logs a connection when it ends; the day file says
            # whether its start or its end is kept (store.conn_time).
            self.writer.add_conn(rec["ts"], rec["client_ip"],
                                 safe_name(rec["sni"] or ""),
                                 rec["from_origin"], rec["to_origin"],
                                 rec["duration"], _result(rec), ended=True)
            n += 1
        return n

    # -- the minute and the hour ---------------------------------------
    def check_disk(self, make_room: bool = False) -> None:
        """Whether recording must stop. With `make_room`, over the size
        limit, housekeeping runs at once (with delete-oldest it deletes the
        oldest archived days): it stops only if that is not enough."""
        pol = store.Policy.of(self.cfg)
        d = store.disk(self.base, self.cfg.activity_max_disk_percent, pol)
        if make_room and d["why"] == "limit":
            self._housekeeping(d["total_bytes"])
            d = store.disk(self.base, self.cfg.activity_max_disk_percent,
                           pol)
        self.disk = d
        self.capped = d["capped"]

    def minute(self) -> None:
        self.writer.flush()
        now = self.clock()
        self.writer.compact(int(now) // 3600)
        # A day that is over is no longer written: close it.
        today = store.day_of(now)
        for day in self.writer.open_days():
            if day < today and int(now) % 86400 > 120:
                self.writer.close_day(day)
        self.check_disk(make_room=True)

    def _housekeeping(self, total: int = 0) -> None:
        total = total or (self.disk or {}).get("total_bytes") or store.disk(
            self.base, self.cfg.activity_max_disk_percent)["total_bytes"]
        self.last_housekeeping = (self.last_housekeeping + store.housekeeping(
            self.base, self.clock(), store.Policy.of(self.cfg), total,
            self.writer.open_days()))[-20:]

    def hour(self) -> None:
        self.writer.flush()
        self._housekeeping()
        self.check_disk()

    def status(self) -> dict:
        kernel = {}
        stats = getattr(self.cap, "stats", None)
        if stats:
            try:
                kernel = stats()
            except OSError:
                pass
        self.kernel_total["packets"] += int(kernel.get("kernel_packets", 0))
        self.kernel_total["drops"] += int(kernel.get("kernel_drops", 0))
        now = self.clock()
        mark = (now, self.kernel_total["packets"], self.kernel_total["drops"],
                self.writer.dropped)
        self._marks.append(mark)
        while len(self._marks) > 1 and self._marks[1][0] <= now - RECENT_S:
            self._marks.popleft()
        first = self._marks[0]
        return {
            "pid": os.getpid(), "started": self.started,
            "updated": self.clock(),
            "state": "capped" if self.capped else "recording",
            "written": dict(self.writer.written),
            "dropped": self.writer.dropped, "not_kept": self.not_kept,
            "late": self.writer.late,
            "packets": getattr(self.cap, "packets", 0),
            "unreadable": getattr(self.cap, "unreadable", 0),
            **kernel,
            "kernel_packets_total": self.kernel_total["packets"],
            "kernel_drops_total": self.kernel_total["drops"],
            # Since the oldest mark not older than RECENT_S (or the start).
            "recent": {"s": round(now - first[0]) if len(self._marks) > 1
                       else 0,
                       "kernel_packets": mark[1] - first[1],
                       "kernel_drops": mark[2] - first[2],
                       "dropped": mark[3] - first[3]},
            "disk": self.disk,
            "housekeeping": self.last_housekeeping[-20:],
            "error": self.error,
            "interfaces": self.where.as_dict(),
            "last_answer": self.last_answer,
        }

    def write_status(self) -> None:
        write_file(self.cfg, self.status())

    # -- the two threads -----------------------------------------------
    def ask(self, *work: str) -> None:
        """Have the writer thread do `minute` and/or `hour`. Asked again
        while it is busy, it does it once."""
        with self._cv:
            self._work.update(work)
            self._cv.notify()

    def _writer_loop(self) -> None:
        """The writer thread: everything that touches the day files. Its
        connections are its own; it closes them when it ends."""
        search.low_priority()
        try:
            while True:
                with self._cv:
                    while not self._work and not self._quit:
                        self._cv.wait()
                    if self._quit:
                        self._work.discard("hour")  # not on the way out
                    if not self._work:
                        return
                    work, self._work = self._work, set()
                if "minute" in work:
                    self.minute()
                if "hour" in work:
                    self.hour()
        except BaseException as exc:  # noqa: BLE001 - the capture ends too
            self._failed = exc
            self.stopping = True
        finally:
            try:
                self.writer.flush()
            finally:
                self.writer.close()

    def run(self, until: Callable[[], bool] = lambda: False) -> None:
        self.check_disk()
        writer = threading.Thread(target=self._writer_loop,
                                  name="activity-writer", daemon=True)
        writer.start()
        self.ask("hour")                # housekeeping at the start
        self.write_status()
        next_minute = self.clock() + FLUSH_S
        next_hour = self.clock() + HOUSEKEEPING_S
        next_log = 0.0
        try:
            while not (self.stopping or until()):
                self.cap.read(self.on_answer, wait_ms=500)
                now = self.clock()
                if now >= next_log:
                    self.read_log()
                    next_log = now + 1
                if now >= next_minute:
                    self._refresh_list()
                    self.ask("minute")
                    self.write_status()
                    next_minute = now + FLUSH_S
                if now >= next_hour:
                    self.ask("hour")
                    next_hour = now + HOUSEKEEPING_S
        finally:
            with self._cv:
                self._quit = True
                self._cv.notify()
            writer.join()               # it writes what is left, then ends
            self.cap.close()
            self.stopping = True
            try:
                st = self.status()
                st["state"] = "stopped"
                write_file(self.cfg, st)
            except OSError:
                pass
        if self._failed is not None:
            raise self._failed


def main(cfg: Config) -> int:
    """The child process."""
    if not cfg.activity_enabled:
        print("the activity log is off ([activity] enabled = false)",
              flush=True)
        return 2
    os.umask(0o077)
    lock = take_lock(cfg)
    if lock is None:
        pid = holder(cfg)
        print("activity log: another recorder is running already"
              + (f" (pid {pid})" if pid else "") + "; this one ends",
              flush=True)
        return EXIT_BUSY
    try:
        return _record(cfg)
    finally:
        os.close(lock)              # the lock goes with it


def _record(cfg: Config) -> int:
    note_first_start(cfg)
    try:
        c = Collector(cfg)
    except CaptureError as exc:
        choice = getattr(exc, "where", None)
        write_failed(cfg, str(exc), choice.as_dict() if choice else {})
        print(f"activity log: {exc}", flush=True)
        # Not recording is no reason to keep what the settings say goes.
        try:
            store.tidy(cfg)
        except (OSError, sqlite3.Error) as tidy_exc:
            print(f"activity log: housekeeping failed: {tidy_exc}",
                  flush=True)
        return EXIT_NO_CAPTURE

    def stop(*_a) -> None:
        c.stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    c.run()
    return 0
