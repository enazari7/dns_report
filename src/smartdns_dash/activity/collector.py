"""The activity collector: `smartdns-dashboard collect`.

A child of the dashboard's service, so it shares its cgroup and its limits
(Nice, CPUWeight, CPUQuota, MemoryMax) and needs no unit, user or port of
its own. The service starts it when `[activity] enabled = true` and starts it
again if it ends.

Two threads. The capture thread only reads: the packets from the kernel's
ring (which holds about eight seconds of answers; capture.RETIRE_MS) and the
proxy's log lines, into memory. The writer thread, at the lowest priority,
does the rest: every minute it writes what was collected and merges the hour
that is over, every hour it deletes days older than `keep_days` and looks at the
disk, and archives a day older than `hot_days` when it is time for one
(store.Pace: at the server's quietest hour). Archiving a busy day
takes a minute or more; the reading never waits for it, and the writing goes
on in the middle of it (`_between`). Asked to stop, it gives the archiving
up: the day is still there, and the next start begins it again.

In the proxy's logs it goes on where the recorder before it stopped, also
one that was killed, with each connection recorded once (store.POSITION).
What came while none ran is read back by the writer thread, a little at a
time (`_step_back`), beside what comes now; the DNS answers of that time are
gone, as nobody saw them.

An error with the files ends nothing. A day that cannot be archived or
deleted stays as it is and is named in the status; what cannot be written
waits in memory for the next minute; a file that is damaged as it is written
is set aside and a new one begun (store.Writer). Only a fault of the program
itself ends the recorder, and its status file then says which.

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
import sys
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
# Its folder, or the lock in it, cannot be made.
EXIT_NO_FOLDER = 4
HOUSEKEEPING_S = 3600
# A day whose file is damaged is tried again after this long (and at each
# start), not every hour: reading up to the damage may take a minute.
DAMAGED_RETRY_S = 86400
# How long after it came a row may still be on its way to the recorder: the
# logs are read every second, and the kernel's ring twice a second.
READ_LATE_S = 2
# Reading back what the proxy logged while no recorder ran: this share of the
# writer thread's time, and written whenever so many rows wait.
BACK_SHARE = 0.2
BACK_ROWS = 50_000
# How long the head of the Logs place says what was left out of it.
LEFT_KEPT_S = 7 * 86400
STATUS = "status.json"
LOCK = "recorder.lock"
NOTES = "notes.json"


# What the dashboard knows of the recorder it starts (state.py), for when the
# recorder itself says nothing: when it was first started, by the wall clock
# and by one that is never set, and how it last ended.
SERVICE: dict = {"since": None, "mono": None, "ended": ""}


def service_started() -> float:
    """The dashboard begins to keep a recorder running."""
    SERVICE.update(since=time.time(), mono=time.monotonic(), ended="")
    return SERVICE["since"]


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
    """With the version, since 1.9.6: a file without one says that an older
    recorder was the last to run here."""
    path = status_path(cfg)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        os.chmod(tmp, 0o600)
        json.dump({"version": __version__, **st}, fh)
    os.replace(tmp, path)


def written_until(st: dict | None) -> float | None:
    """Until when the log has everything, as a status file tells it: a
    recorder that records nothing (the capture does not open, a limit) says
    the same as before. Without that (1.9.5 and older), what its state
    says."""
    st = st or {}
    try:
        if st.get("written_until"):
            return float(st["written_until"])
        if st.get("state") == "recording":
            return float(st["updated"]) - 2 * FLUSH_S
        at = {"stopped": st.get("stopped_since") or st.get("updated"),
              "failed": st.get("failed_since"),
              "capped": st.get("started")}.get(st.get("state"))
        return float(at) if at else None
    except (KeyError, TypeError, ValueError):
        return None


def write_failed(cfg: Config, error: str, where: dict,
                 clock: Callable[[], float] = time.time) -> dict:
    """The capture could not be opened: say why, and since when."""
    now = clock()
    old = read_status(cfg) or {}
    since = old.get("failed_since") if old.get("state") == "failed" else None
    st = {"pid": os.getpid(), "state": "failed", "error": error,
          "updated": now, "failed_since": since or now,
          "written_until": written_until(old), "interfaces": where}
    store.ensure_dirs(cfg.activity_dir)
    write_file(cfg, st)
    return st


def write_stopped(cfg: Config, st: dict, error: str,
                  clock: Callable[[], float] = time.time) -> None:
    """The recorder ended: when, and why if it was an error. While it fails
    again at each start, since the first of these errors."""
    now = clock()
    store.ensure_dirs(cfg.activity_dir)
    old = read_status(cfg) or {}
    since = old.get("stopped_since") if (
        error and old.get("state") == "stopped" and old.get("error")) else None
    write_file(cfg, {**st, "state": "stopped", "error": error,
                     "updated": now, "stopped_since": since or now,
                     "written_until": st.get("written_until")
                     or written_until(old)})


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
                 = interfaces.find,
                 timer: Callable[[], float] | None = None):
        self.cfg = cfg
        # Two clocks: `clock` says when something was, and may be set back
        # or on (NTP, after a start); `timer` says how long ago, and what
        # is done every so often goes by it alone. With a clock of its own
        # and no timer (the tests), it is both.
        self.clock = clock
        self.timer = timer or (time.monotonic if clock is time.time
                               else clock)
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
        self.tail = slog.MultiTailer(cfg.log_files, from_end=True)
        # What was left out of what is read back, for a while.
        self.left: list[dict] = []
        self._left_lock = threading.Lock()
        # The days it writes to meanwhile.
        self._back_days: set[str] = set()
        # The writer has news for the status file: written, or read back.
        self._say = False
        # Until when everything is in the files, but for what is read back.
        self.written_until = written_until(read_status(cfg))
        # Whether the connections since then are read back.
        self.reads_on = False
        self.back_rows = 0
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
        # What is too old, by a clock that may be wrong; and when the next of
        # several days that wait is archived (by `timer`), if not at the hour.
        self.time = store.Clock(self.base, self.timer)
        self._next_day: float | None = None
        # What goes wrong now, and since when: {what: {"why", "since"}}.
        self.trouble: dict[str, dict] = {}
        # Days left as they are: {day: {"why", "what", "damaged", "ts"}}.
        self.bad_days: dict[str, dict] = {}
        self.last_answer: int | None = store.last_answer(self.base)
        self.stopping = False
        # The writer thread's work: asked for by the capture thread.
        self._work: set[str] = set()
        self._cv = threading.Condition()
        self._quit = False
        self._failed: BaseException | None = None
        # Its first look, before a row of now begins a day.
        self._try("clock", lambda: self.time.now(self.clock(),
                                                 store.days(self.base)))
        self._open_logs()
        # Nobody saw the DNS answers since then.
        self._note_off("dns" if self.reads_on else "all")

    def _note_off(self, what: str) -> None:
        """From `written_until` until now, nothing was recorded."""
        since, now = self.written_until or self.started, self.clock()
        self._try("notes", lambda: store.note_unrecorded(
            self.base, since, now, what))

    # -- the proxy's logs ----------------------------------------------
    def _open_logs(self) -> None:
        """What is written from here on is recorded, and what was written
        since the recorder before this one stopped is read back. Without one
        (the first start, recording switched on again, or an older version
        in between) nothing that was there before is."""
        try:
            self._go_on()
        except Exception as exc:  # noqa: BLE001 - recording comes first
            print("activity log: cannot go on in the proxy's logs where the "
                  f"last recorder stopped: {store.said(exc)}", flush=True)
            self.tail = slog.MultiTailer(self.cfg.log_files)
            self.tail.resume(None)
            self.reads_on = False
            # Later than any state that could not be understood.
            self.writer.go_on(store.Resume(seq=int(time.time() * 1000)))
            self._keep_logs([], back=True)

    def _go_on(self) -> None:
        at = store.find_position(self.base)
        old = read_status(self.cfg)
        if at.state and old and "version" not in old:
            at = store.Resume(days=at.days, conns=at.conns, seq=at.seq)
        self.writer.go_on(at)
        self.reads_on = self.tail.resume(at.state) and at.state is not None
        self.left = list((at.state or {}).get("left") or [])
        # Written for some days and not for others when it was killed.
        rows: list[tuple] = []
        for older, only in at.again:
            for r in self._rows(self.tail.rows_of(slog.read_between(
                    older, at.state))):
                day = store.day_of(r[0])
                if day in only if only is not None else day not in at.named:
                    rows.append(r)
        self._keep_logs(rows, back=True)
        if not rows:
            # From now on this is where a next one goes on. (With rows, the
            # writer thread writes them first: the day files are its own.)
            self._try("write", self.writer.flush)

    def _keep_logs(self, rows: list[tuple], back: bool = False) -> None:
        """Rows of the logs, and how far they are read with them."""
        self._note_left(self.tail.left)
        self.tail.left = []
        logs = {"live": self.tail.live_state()}
        if back:
            logs.update(back=self.tail.back_state(), left=self.left)
        self.writer.add_conns(rows, **logs)

    def _note_left(self, more: list[dict]) -> bool:
        """What was left out, for a while; from both threads."""
        since = self.clock() - LEFT_KEPT_S
        with self._left_lock:
            left = [e for e in [*self.left, *more] if e["to"] > since][-20:]
            changed, self.left = left != self.left, left
        return changed

    @staticmethod
    def _rows(recs: list[dict]) -> list[tuple]:
        # The proxy logs a connection when it ends; the day file says
        # whether its start or its end is kept (store.conn_time).
        return [(rec["ts"], rec["client_ip"], safe_name(rec["sni"] or ""),
                 rec["from_origin"], rec["to_origin"], rec["duration"],
                 _result(rec)) for rec in recs]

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
        rows = self._rows(self.tail.read_new())
        if self.capped:
            self.not_kept += len(rows)
            rows = []
        more = self._note_left(self.tail.live_left())
        self.writer.add_conns(rows, live=self.tail.live_state(),
                              **({"left": self.left} if more else {}))
        return len(rows)

    def _step_back(self) -> bool:
        """The next piece of what the proxy logged while no recorder ran.
        False: there is none, or nothing is kept now."""
        # Stopped at the size limit it goes on: a day is not archived, which
        # makes room, before its connections are read back.
        if self.capped and self.disk.get("why") != "limit" \
                or not self.tail.behind \
                or self.writer.pending >= 2 * BACK_ROWS:    # it cannot write
            return False
        recs = self._rows(self.tail.read_back())
        self._back_days.update({store.day_of(r[0]) for r in recs})
        self.back_rows += len(recs)
        self._note_left(self.tail.left)
        self.tail.left = []
        self.writer.add_conns(recs, back=self.tail.back_state(),
                              left=self.left)
        if self.writer.pending >= BACK_ROWS or not self.tail.behind:
            self._try("write", self.writer.flush)
        if not self.tail.behind:
            self._say = True          # the status file says so at once
        return True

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
        was, self.capped = self.capped, d["capped"]
        if was and not self.capped:
            self._note_off("all")

    def _try(self, what: str, work: Callable[[], object]) -> None:
        """`work`, whose error with the files is said, not raised: once in
        the journal, and in the status until it works again."""
        try:
            work()
        except store.ERRORS as exc:
            why = store.said(exc)
            was = self.trouble.get(what)
            if not was or was["why"] != why:
                print(f"activity log: {what}: {why}", flush=True)
            self.trouble[what] = {"why": why, "since": was["since"] if was
                                  else self.clock()}
        else:
            self.trouble.pop(what, None)

    def _flush(self) -> None:
        at = self.clock()
        if self.time.jumped(at):
            # Before what comes now begins a day by the new time: that day
            # would look like a sign that the time is right.
            self._try("clock", lambda: self.time.now(at, store.days(
                self.base)))
        self._try("write", self.writer.flush)
        if "write" not in self.trouble:
            self._say = True
            if not self.capped:
                # What came a moment before may not have been read by then.
                self.written_until = at - READ_LATE_S

    def _write_minute(self) -> None:
        """What came since the last time, to the disk."""
        self._flush()
        now = self.clock()
        # A minute late: the last answers of the hour are in it by then. An
        # hour that is still read back is merged when that is done, once.
        before, back = int(now - 60) // 3600, self.tail.back_ts()
        if back is None:
            for day in self._back_days:
                if os.path.exists(store.hot_path(self.base, day)) \
                        and day != self.writer.frozen:
                    self._try("merge", lambda day=day: self.writer.day(day))
            self._back_days.clear()
        else:
            before = min(before, int(back) // 3600)
        self._try("merge", lambda: self.writer.compact(before))
        # A day that is over is no longer written: close it.
        today = store.day_of(now)
        for day in self.writer.open_days():
            if day < today and int(now) % 86400 > 120 \
                    and day not in self._back_days:
                self._try("close", lambda day=day: self.writer.close_day(day))

    def minute(self) -> None:
        self._write_minute()
        self._try("disk", lambda: self.check_disk(make_room=True))

    def _days_in_use(self) -> list[str]:
        """The days that must stay as they are: open, with rows in memory,
        or not read back yet."""
        out = {*self.writer.open_days(), *self.writer.waiting_days()}
        if (back := self.tail.back_ts()) is not None:
            out.update(d for d in store.days(self.base)
                       if d >= store.day_of(back))
        return sorted(out)

    def _between(self, day: str) -> None:
        """Between two batches of a day being archived: the minute's
        writing, if it is due, or the end, if the recorder has to stop."""
        self.writer.frozen = day
        with self._cv:
            if self._quit:
                raise store.Stopped()
            due = "minute" in self._work
            self._work.discard("minute")
        if due:
            self._write_minute()

    def _housekeeping(self, total: int = 0) -> None:
        total = total or (self.disk or {}).get("total_bytes") or store.disk(
            self.base, self.cfg.activity_max_disk_percent)["total_bytes"]
        now = self.clock()
        pace = store.Pace(need=(self.disk or {}).get("near") == "disk")
        try:
            done = store.housekeeping(
                self.base, now, store.Policy.of(self.cfg), total,
                self._days_in_use, between=self._between,
                skip=[d for d, e in self.bad_days.items()
                      if e["damaged"]
                      and self.timer() - e["ts"] < DAMAGED_RETRY_S],
                pace=pace, clock=self.time)
        finally:
            self.writer.frozen = ""
        for e in done:
            if e["action"] != "failed":
                self.bad_days.pop(e["day"], None)
                continue
            if self.bad_days.get(e["day"], {}).get("why") != e["why"]:
                print(f"activity log: {e['day']} is left as it is, it cannot "
                      f"be {e['what']}d: {e['why']}", flush=True)
            self.bad_days[e["day"]] = {k: e[k] for k in (
                "why", "what", "damaged")} | {"ts": self.timer()}
        have = store.days(self.base)
        self.bad_days = {d: e for d, e in self.bad_days.items() if d in have}
        self._next_day = self.timer() + pace.STEADY_S if pace.more else None
        self.last_housekeeping = (self.last_housekeeping + done)[-20:]

    def hour(self) -> None:
        self._flush()
        self._try("housekeeping", self._housekeeping)
        self._try("disk", self.check_disk)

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
        now = self.timer()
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
            "late": self.writer.late, "unwritten": self.writer.unwritten,
            "waiting": self.writer.pending,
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
            "error": "", "written_until": self.written_until,
            "trouble": dict(self.trouble), "bad_days": {
                **{d: {"why": why, "what": "merge", "damaged": True}
                   for d, why in self.writer.broken_days().items()},
                **self.bad_days},
            "interfaces": self.where.as_dict(),
            "last_answer": self.last_answer,
            # What the proxy logged while no recorder ran, being read back.
            "read_back": {"bytes_left": self.tail.behind,
                          "from": self.tail.back_ts(),
                          "rows": self.back_rows, "left_out": self.left},
        }

    def write_status(self) -> None:
        """Not written (no space): the dashboard then says that the recorder
        has not reported. It goes on."""
        try:
            write_file(self.cfg, self.status())
        except OSError as exc:
            print(f"activity log: the status file: {store.said(exc)}",
                  flush=True)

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
        rest = 0.0                      # until the next piece is read back
        try:
            while True:
                with self._cv:
                    while not self._work and not self._quit:
                        if not self._cv.wait(rest):
                            break           # time for a piece of what was
                    if self._quit:
                        self._work.discard("hour")  # not on the way out
                        if not self._work:
                            return
                    work, self._work = self._work, set()
                if "minute" in work:
                    self.minute()
                if "hour" in work:
                    self.hour()
                if not work:
                    began = time.monotonic()
                    if self._step_back():
                        took = time.monotonic() - began
                        rest = max(0.02, took * (1 / BACK_SHARE - 1))
                    else:
                        # Nothing now; stopped at a limit, perhaps later.
                        rest = FLUSH_S if self.tail.behind else None
        except store.Stopped:
            pass                        # an archiving given up: the end
        except BaseException as exc:  # noqa: BLE001 - the capture ends too
            self._failed = exc
            self.stopping = True
        finally:
            self._flush()
            for day in self.writer.open_days():
                self._try("close", lambda day=day: self.writer.close_day(day))

    def run(self, until: Callable[[], bool] = lambda: False) -> None:
        self._try("disk", self.check_disk)
        writer = threading.Thread(target=self._writer_loop,
                                  name="activity-writer", daemon=True)
        writer.start()
        self.ask("hour")                # housekeeping at the start
        self.write_status()
        next_log = self.timer()
        next_minute = next_log + FLUSH_S
        next_hour = next_log + HOUSEKEEPING_S
        try:
            while not (self.stopping or until()):
                self.cap.read(self.on_answer, wait_ms=500)
                now = self.timer()
                if now >= next_log:
                    self.read_log()
                    next_log = now + 1
                if now >= next_minute:
                    self._refresh_list()
                    self.ask("minute")
                    self.write_status()
                    next_minute = now + FLUSH_S
                if self._say:
                    self._say = False
                    self.write_status()
                if self._next_day is not None and now >= self._next_day:
                    self._next_day = None
                    self.ask("hour")
                if now >= next_hour:
                    self.ask("hour")
                    next_hour = now + HOUSEKEEPING_S
        finally:
            with self._cv:
                self._quit = True
                self._cv.notify()
            writer.join()               # it writes what is left, then ends
            # What is in memory still could not be written: it is lost now.
            self.writer.unwritten += self.writer.pending
            st = self.status()
            self.cap.close()
            self.stopping = True
            exc = self._failed or sys.exc_info()[1]
            try:
                write_stopped(self.cfg, st, store.said(exc) if exc else "",
                              self.clock)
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
    try:
        lock = take_lock(cfg)
    except OSError as exc:
        # No folder, no status file either: the dashboard says what it knows.
        print(f"activity log: cannot use {cfg.activity_dir}: "
              f"{store.said(exc)}", flush=True)
        return EXIT_NO_FOLDER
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
        except store.ERRORS as tidy_exc:
            print(f"activity log: housekeeping failed: {tidy_exc}",
                  flush=True)
        return EXIT_NO_CAPTURE
    except Exception as exc:
        # Before it recorded anything: said as an end in the middle is.
        try:
            write_stopped(cfg, {"pid": os.getpid()}, store.said(exc))
        except OSError:
            pass                    # the journal has the traceback
        raise

    def stop(*_a) -> None:
        c.stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    c.run()
    return 0
