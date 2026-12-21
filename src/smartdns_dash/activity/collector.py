"""The activity collector: `smartdns-dashboard collect`.

A child of the dashboard's service, so it shares its cgroup and its limits
(Nice, CPUWeight, CPUQuota, MemoryMax) and needs no unit, user or port of
its own. The service starts it when `[activity] enabled = true` and starts it
again if it ends.

Every minute it writes what it has collected, every hour it merges the
finished hours, archives days older than `hot_days`, deletes those older than
`keep_days`, and looks at the disk: when the disk or the directory is past
its cap it stops recording (the rows are counted, not kept) and says so in
its status file, which the dashboard turns into an event. It never deletes
history early to make room.

It writes that file at least once a minute, also when no packet arrives at
all: an idle server is "recording", not "silent". When the capture cannot be
opened it writes why ("failed") and ends with EXIT_NO_CAPTURE; the service
tries again later, less and less often, instead of starting it every few
seconds.
"""

from __future__ import annotations

import json
import os
import signal
import sqlite3
import time
from collections.abc import Callable

from ..config import Config
from ..sources import domains as dom
from ..sources import sniproxy_log as slog
from . import interfaces, store
from .capture import Answer, Capture, CaptureError, our_addresses, safe_name

FLUSH_S = 60
EXIT_NO_CAPTURE = 3
HOUSEKEEPING_S = 3600
STATUS = "status.json"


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
        self.last_housekeeping: list[dict] = []
        self.error = ""
        self.last_answer: int | None = store.last_answer(self.base)
        self.stopping = False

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
            self.writer.add_conn(rec["ts"], rec["client_ip"],
                                 safe_name(rec["sni"] or ""),
                                 rec["from_origin"], rec["to_origin"],
                                 rec["duration"], _result(rec))
            n += 1
        return n

    # -- the minute and the hour ---------------------------------------
    def check_disk(self) -> None:
        self.disk = store.disk(self.base, self.cfg.activity_max_disk_percent,
                               store.Policy.of(self.cfg))
        self.capped = self.disk["capped"]

    def minute(self) -> None:
        self.writer.flush()
        now = self.clock()
        self.writer.compact(int(now) // 3600)
        # A day that is over is no longer written: close it.
        today = store.day_of(now)
        for day in self.writer.open_days():
            if day < today and int(now) % 86400 > 120:
                self.writer.close_day(day)
        self.check_disk()

    def hour(self) -> None:
        self.writer.flush()
        total = (self.disk or {}).get("total_bytes") or store.disk(
            self.base, self.cfg.activity_max_disk_percent)["total_bytes"]
        self.last_housekeeping = (self.last_housekeeping + store.housekeeping(
            self.base, self.clock(), store.Policy.of(self.cfg), total,
            self.writer.open_days()))[-20:]
        self.check_disk()

    def status(self) -> dict:
        kernel = {}
        stats = getattr(self.cap, "stats", None)
        if stats:
            try:
                kernel = stats()
            except OSError:
                pass
        return {
            "pid": os.getpid(), "started": self.started,
            "updated": self.clock(),
            "state": "capped" if self.capped else "recording",
            "written": dict(self.writer.written),
            "dropped": self.writer.dropped, "not_kept": self.not_kept,
            "packets": getattr(self.cap, "packets", 0),
            "unreadable": getattr(self.cap, "unreadable", 0),
            **kernel, "disk": self.disk,
            "housekeeping": self.last_housekeeping[-20:],
            "error": self.error,
            "interfaces": self.where.as_dict(),
            "last_answer": self.last_answer,
        }

    def write_status(self) -> None:
        write_file(self.cfg, self.status())

    def run(self, until: Callable[[], bool] = lambda: False) -> None:
        self.check_disk()
        self.hour()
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
                    self.minute()
                    self.write_status()
                    next_minute = now + FLUSH_S
                if now >= next_hour:
                    self.hour()
                    next_hour = now + HOUSEKEEPING_S
        finally:
            self.writer.flush()
            self.writer.close()
            self.cap.close()
            self.stopping = True
            try:
                st = self.status()
                st["state"] = "stopped"
                write_file(self.cfg, st)
            except OSError:
                pass


def main(cfg: Config) -> int:
    """The child process."""
    if not cfg.activity_enabled:
        print("the activity log is off ([activity] enabled = false)",
              flush=True)
        return 2
    os.umask(0o077)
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
