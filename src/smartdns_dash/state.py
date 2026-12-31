"""Shared runtime state: the live feed ring and the background pollers.

The servers are modest VMs that also carry live traffic, so the design is:
one background task reads each source at a configurable interval, everything
else serves from memory. No endpoint ever re-reads a whole log file, and N
open browser tabs cost the same as one.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import json
import math
import os
import random
import socket
import sys
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from . import (
    __version__,
    addresses,
    certs,
    comparisons,
    firewall,
    games,
    gametests,
    health,
    healthcenter,
    i18n,
    identity,
    neighbour,
    peerapi,
    peerupdate,
    ping,
    pingset,
    planned,
    redgames,
    references,
    resources,
    same,
    sameparts,
    settings,
    systems,
    telegram,
    turns,
    update,
    users,
    wayout,
    webhooks,
)
from . import alerts as alertmod
from .activity.lately import Reader as Lately
from .activity.unusual import Reader as Unusual
from .choices import Choices
from .config import Config, copied_values
from .config import page_warnings as cfgwarnings
from .firstpage import FirstPage
from .games import Groups
from .i18n import Msg
from .ipnames.source import Names
from .lastchange import LastChange
from .settings import SettingsError
from .sources import activation, listchanges, sysinfo
from .sources import dnsdist as dd
from .sources import domains as dom
from .sources import peer as peermod
from .sources import portwatch as pw
from .sources import sniproxy_log as slog
from .store import NullStore, Store
from .window import Window

# A list that is newer than what runs is a problem after so long.
STALE_WARN_S = 300


def sse_frame(event: str, data: Any) -> str:
    """One event as a page's EventSource reads it."""
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


class _Item(tuple):
    """(event, data) for the streams, with `frame`: the text of it, made once
    for every open tab instead of once in each."""
    frame: str


class _Stream(asyncio.Queue):
    """What one browser tab has not taken yet. Knows how many rows that is:
    one busy second can be a single item with thousands of them."""

    def __init__(self, maxsize: int, session: str = "",
                 viewer: bool = False, user: str = "",
                 support: bool = False):
        self.rows = 0
        # Whose it is: a signed-out session's stream ends, and the
        # read-only accounts' get their own copy of each event: "viewer" or
        # "support", or "" for all of it.
        self.session, self.user = session, user
        self.reads = "support" if support else "viewer" if viewer else ""
        super().__init__(maxsize)

    @staticmethod
    def weight(item) -> int:
        data = item[1] if item else None
        return len(data) if isinstance(data, list) else 1

    def _put(self, item) -> None:
        self.rows += self.weight(item)
        super()._put(item)

    def _get(self):
        item = super()._get()
        self.rows -= self.weight(item)
        return item

    def end(self) -> None:
        """Nothing more for this tab but the end of its stream."""
        while not self.empty():
            self.get_nowait()
        self.put_nowait(None)


class Broadcaster:
    """Fan-out to connected SSE clients.

    A tab that does not keep up is cut off rather than backing up the
    producer. It connects again by itself and then asks for what it missed.
    """

    def __init__(self, queue_size: int = 200, max_rows: int = 2000):
        self.queue_size = queue_size
        self.max_rows = max_rows
        self._subs: list[_Stream] = []
        self._lock = asyncio.Lock()
        self.closing = False
        # (event, data) -> the frame a read-only account is sent instead;
        # set by the app (viewer.py). Without it that account gets nothing.
        self.for_viewer: Callable[[str, Any], str] | None = None
        self.for_support: Callable[[str, Any], str] | None = None

    def close(self) -> None:
        """End every live stream, because the server is shutting down.

        A stream never finishes by itself, and the server waits for open
        connections before it exits. So one forgotten browser tab used to
        stall `systemctl restart` until systemd killed the process. Only the
        streams are ended: a change being applied still runs to completion.
        """
        self.closing = True
        self.end_all()

    def end_all(self) -> None:
        """End every stream. The browsers connect again by themselves, and
        only those that may."""
        subs, self._subs = self._subs, []
        for q in subs:
            q.end()

    def end_session(self, session: str) -> None:
        """End the streams of one session: it was signed out."""
        for q in [q for q in self._subs if session and q.session == session]:
            self._subs.remove(q)
            q.end()

    def end_user(self, user: str) -> None:
        """End the streams of one user: their sessions have just ended."""
        for q in [q for q in self._subs if user and q.user == user]:
            self._subs.remove(q)
            q.end()

    async def subscribe(self, session: str = "", viewer: bool = False,
                        user: str = "", support: bool = False) -> _Stream:
        q = _Stream(self.queue_size, session, viewer, user, support)
        async with self._lock:
            self._subs.append(q)
        return q

    async def unsubscribe(self, q: asyncio.Queue) -> None:
        async with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    async def publish(self, event: str, data: Any) -> None:
        async with self._lock:
            subs = list(self._subs)
        item = _Item((event, data))
        item.frame = sse_frame(event, data)
        copies = {"": item, **{role: self.viewer_item(event, data, role)
                               for role in {q.reads for q in subs} if role}}
        for q in subs:
            mine = copies[q.reads]
            if mine is None:
                continue
            waiting = q.rows and q.rows + q.weight(mine) > self.max_rows
            if q.full() or waiting:
                await self.unsubscribe(q)
                q.end()
            else:
                q.put_nowait(mine)

    def viewer_item(self, event: str, data: Any, role: str = "viewer"
                    ) -> _Item | None:
        """The event as a read-only account gets it, made once for all
        its tabs; None: not for it."""
        way = self.for_support if role == "support" else self.for_viewer
        if way is None:
            return None
        try:
            frame = way(event, data)
        except Exception as exc:  # noqa: BLE001 - better nothing than all
            print(f"live stream: an event was not sent to the read-only "
                  f"account: {exc}", flush=True)
            return None
        # Only the frame is sent; the data stays out of its queue, but for
        # how many rows it counts.
        item = _Item((event, [None] * len(data) if isinstance(data, list)
                      else None))
        item.frame = frame
        return item

    @property
    def count(self) -> int:
        return len(self._subs)


class RestartLog:
    """How often each watched service was started, and when.

    Kept in the history, so that a restart of the dashboard does not forget
    it, and in memory, so that a status poll normally costs nothing and it
    still works with the history switched off.
    """

    DAY = 86400

    def __init__(self, store: Store, read_only: bool = False):
        self.store, self.read_only = store, read_only
        self._starts: dict[str, dict[str, tuple[float, bool]]] = {}
        # An applied change refreshes the status while a poll may be running.
        self._lock = threading.Lock()

    def note(self, sv: dict, now: float | None = None) -> None:
        """Remember this start if it is new, and add the counts to `sv`."""
        with self._lock:
            self._note(sv, now or time.time())

    def _note(self, sv: dict, now: float) -> None:
        unit = sv["unit"]
        if unit not in self._starts:
            self._starts[unit] = {
                r["start_key"]: (r["started_at"], bool(r["restart"]))
                for r in self.store.service_starts(unit, now - self.DAY)}
        starts = self._starts[unit]
        key, at = sv.get("start_key"), sv.get("last_start")
        if key and at and key not in starts:
            restart = bool(starts)
            starts[key] = (at, restart)
            if not self.read_only:
                self.store.note_start(unit, key, at, restart)
        newest = max((t for t, _ in starts.values()), default=0)
        for k in [k for k, (t, _) in starts.items()
                  if t < now - self.DAY and t < newest]:
            del starts[k]
        times = sorted(t for t, restart in starts.values() if restart)
        sv["restart_times"] = [t for t in times if t >= now - 3600]
        sv["restarts_1h"] = len(sv["restart_times"])
        sv["restarts_24h"] = len([t for t in times if t >= now - self.DAY])


class Watches:
    """Which client each signed-in session is debugging.

    Every watched address costs a dnsdist process every few seconds, so a
    watch only lives while its session has a page open. The grace covers a
    reload and a dropped connection.
    """

    GRACE_S = 30

    def __init__(self):
        self._client: dict[str, str] = {}
        self._left: dict[str, float] = {}       # without a page since
        self._pages: dict[str, int] = {}

    def set(self, session: str, client_ip: str) -> None:
        if client_ip:
            self._client[session] = client_ip
            self._left[session] = time.monotonic()
        else:
            self._client.pop(session, None)

    def connected(self, session: str) -> None:
        self._pages[session] = self._pages.get(session, 0) + 1

    def disconnected(self, session: str) -> None:
        self._left[session] = time.monotonic()
        self._pages[session] = self._pages.get(session, 1) - 1
        if self._pages[session] <= 0:
            del self._pages[session]

    def of(self, session: str) -> str | None:
        self._expire()
        return self._client.get(session)

    def clients(self) -> list[str]:
        """Every watched address, once."""
        self._expire()
        return sorted(set(self._client.values()))

    def _expire(self) -> None:
        since = time.monotonic() - self.GRACE_S
        for session, left in list(self._left.items()):
            if session not in self._pages and left <= since:
                self._left.pop(session, None)
                self._client.pop(session, None)


class AppState:
    # The background pollers' own threads (logs, grepq, status, peer, resources,
    # health, the ping minutes, a moved peer): a poller never waits for a
    # thread that a slow call from a page (an apply, SSH, dig, a probe) holds in
    # the shared pool. Fewer than pollers: they seldom work at once, and one
    # that finds no thread free is a little late.
    POLLERS = 6
    CONSOLE_RECHECK_S = 60
    # So long the addresses of this machine are remembered: `ip` is a program.
    ADDRESSES_S = 60
    # How long a passed SSH test of the peer counts.
    PEER_TEST_S = 600
    # While the two lists differ, how often to look whether they still do.
    PEER_RECHECK_S = 300
    # While they are the same, how often to look whether they still are.
    PEER_COMPARE_S = 3600
    # Not so soon after the list here was written: a change of both may still
    # be on its way to the other server.
    PEER_SETTLED_S = 600
    HEALTH_TICK_S = 5

    def __init__(self, cfg: Config, read_only: bool = False):
        """`read_only` is for a command that looks at the same things while
        the service runs: nothing is written and nothing is started."""
        self.cfg = cfg
        self.read_only = read_only
        self.started = time.time()
        self._started_mono = time.monotonic()

        # Live proxy feed
        self.feed: deque[dict] = deque(maxlen=cfg.feed_ring)
        self.feed_seq = 0
        self.tailer = slog.MultiTailer(cfg.log_files, from_end=True)
        # How far the logs are counted in the history: as it was last kept
        # there, and at the start of this run (before anything is kept). And
        # the runs before which they are being read back (Store.add_traffic).
        self._counted: dict | None = None
        self._opened_at: dict | None = None
        self._read_back: dict[str, float] = {}
        self.broadcaster = Broadcaster()

        # dnsdist
        self.console = dd.DnsdistConsole(cfg.console, cfg.dnsdist_key)
        self.first_seen = dd.FirstSeenTracker()
        self.watches = Watches()
        # The last answer, by client. Not only of those watched right now.
        self.grepq_cache: dict[str, dict] = {}

        # Status
        self._status: dict[str, Any] = {"ts": 0}
        self._statuses = 0              # how often there was a new one

        # Guarded writes
        self.plans = dom.PlanStore(ttl_s=300)
        self.write_lock = threading.Lock()
        self.last_change: dict | None = None
        # The last one that is on the disk, over a restart too.
        self.last_written = LastChange(os.path.join(
            os.path.dirname(cfg.history_path) or ".", "last-change.json"))
        # When a change last made this server's services start again.
        self.restarted_at = 0.0
        # Called after each: what was remembered of the list before is old.
        self.after_change: Callable[[], None] | None = None
        self.change_log: deque[dict] = deque(maxlen=200)

        # Persistent diagnostic history. Never an accounting source: see the
        # module docstring in store.py.
        self.store = (Store(cfg.history_path, cfg.history_retention_days,
                            read_only=read_only)
                      if cfg.history_enabled else NullStore())
        self.notifiers = (alertmod.build_notifiers(cfg)
                          if cfg.alerts_enabled else [])
        self.planned = planned.Planned(self.store)
        self._work_seen = 0.0       # the end of the last planned work
        self._showing = asyncio.Lock()
        self.webhook = webhooks.Webhook(cfg, self.store, self.planned.now)
        self.telegram = telegram.Telegram(cfg, self.store)
        self.way = wayout.WayOut(self.store, lambda: self.pinger,
                                 lambda: reversed(list(self.feed)))
        self.neighbour = neighbour.Neighbour(
            cfg, self.store, self.way, self.telegram,
            lambda: self.health.exits()["public"])
        self.telegram.tunnel = self.way.between
        self.telegram.agreed = self._who_tells
        self._way_ended: float | None = None    # as the checks were told
        self._told_at = 0.0         # when what is wrong was last looked at
        self.certificate = certs.Served(cfg)
        self.references = references.References(cfg, self.store)
        self.same: same.Same | None = None      # with_people()
        self.turns = turns.Turns(self)
        self.peer_update = peerupdate.PeerUpdate(self)
        # A change of both servers' lists, or of one to the other's.
        self.pair_task: asyncio.Task | None = None
        self.names = Names(cfg)
        self.choices = Choices(cfg.path)
        self.unusual = Unusual(cfg.activity_dir)
        # Who came for what lately, and the groups of the domain list.
        self.groups = Groups()
        self._groups_at: tuple | None = None
        self.window = Window(self.groups.group)
        self.groups.regrouped = self.window.regrouped
        self._regroup_lock = threading.Lock()
        self.groups.moved = self._groups_moved
        self.lately = Lately(cfg.activity_dir)
        self._rate_warned = False
        self.first = FirstPage(self)
        self.red_games = redgames.RedGames(self)
        from .activity.search import low_priority
        # A thread of its own, at the lowest priority: whoever waits for
        # another system or for the disk keeps nobody else waiting.
        self._names_pool = ThreadPoolExecutor(
            1, "user-names", initializer=low_priority)
        # The same for Telegram, the neighbour, what is the same on both
        # servers and the other one's update: each may wait for half a minute.
        self._outside_pool = ThreadPoolExecutor(4, "outside")
        self.restarts = RestartLog(self.store, read_only)
        # A command looks once, so it says at once what it could not find out.
        self.units = sysinfo.UnitWatch(1 if read_only
                                       else sysinfo.UNSURE_AFTER)
        self._console_ok_until = 0.0
        self._dns_targets: tuple[tuple, float, list[str]] | None = None
        # The console did not answer in time: so often in a row, and what
        # was known of it before.
        self._console_misses = 0
        self._console_problem: Msg | None = None
        self._console_worked = False
        # Nothing is known of it yet: neither that it answers, nor that it
        # does not, only that it did not in time.
        self._console_unsure = False
        self._console_known = False
        # The status could not be made: so often in a row.
        self._blind = 0
        # The last trouble of each side job of the status poll, said once.
        self._trouble: dict[str, str] = {}
        self.last_peer_diff: dict | None = None
        # The last time that could not be done, and why: {ts, reason}. None
        # after one that could.
        self.peer_diff_failed: dict | None = None
        # When the two are compared again by themselves (time.monotonic()),
        # and which peer that is for.
        self._compare_at = 0.0
        self._compare_of: tuple | None = None
        # A write to this server's list alone: the two are to be compared
        # once more (compare_soon).
        self._compare_due = False
        # When _poll_peer looks again (time.monotonic()).
        self._peer_look = 0.0
        self._started = time.monotonic()
        # The ones nobody asked for, over a restart too.
        self.comparisons = comparisons.Comparisons(
            os.path.join(os.path.dirname(cfg.history_path) or ".",
                         "peer-compared.json"), read_only)
        # The paired server that the last firewall_sync() let in.
        self._let_in: str | None = None
        self._tokens = systems.Tokens(cfg)
        self._token_sources = set(self._tokens.sources())
        # Of whom ufw kept a rule: not before, waited so long.
        self._token_retry: tuple[set[str], float, float] = (set(), 0.0, 0.0)
        self.peer_test: dict | None = None
        # The same, as it was last kept in a file: only to be shown.
        self._peer_test_kept = self._read_peer_test()
        # This dashboard's new port or scheme, while the other one has not
        # been told yet (see tell_peer_moved).
        self.peer_moved_pending: dict | None = None
        self._peer_lock = threading.Lock()
        self._noting = threading.Lock()
        self.alert_summary: dict = {"open": 0, "closed": 0}

        # When the list was changed, by whomever, and since when a service
        # has been running with an older one.
        self.list_changes = listchanges.ListChanges()
        self._stale_clock = sysinfo.StaleClock()

        # Health checks, and what this server uses
        self.sampler = resources.Sampler(self.store)
        self.health = healthcenter.HealthCenter(
            cfg, self.store, self.sampler,
            frozenset([*cfg.restart, cfg.staleness_unit]),
            lambda: self.restarted_at, self.list_changes.explain)

        # Ping. None while nothing is to be probed.
        self.pinger: ping.Prober | None = None
        self._pinging: tuple = ([], cfg.ping_interval)
        self._ping_levels: dict[str, tuple] = {}
        self._ping_turn = asyncio.Lock()
        self._ping_seen: dict[tuple, tuple[float, dict]] = {}
        self._ping_seen_lock = threading.Lock()
        self.health.ping_errors = self._ping_errors
        # What the routes' modules want to run beside the pollers.
        self.daily: list[Callable] = []
        self.tests = gametests.Runner(cfg, self.store, self.choices.tests,
                                      self.dns_targets, self.look_at_tests)
        self.health.games = lambda: (
            self.tests.view(self.groups.listed) if self.choices.tests()
            else None)
        self.health.references = self.references
        self.health.names = self.names
        self.health.telegram = lambda: (
            self.telegram.health() if self.telegram.on() else None)
        self.health.ping_live = lambda: ping.live_of(self.pinger)

        # Port watcher
        self.portwatcher = pw.PortWatcher(
            interface=cfg.pw_interface, ignore_ports=cfg.pw_ignore_ports,
            timeout_s=cfg.pw_timeout_s, max_runtime_s=cfg.pw_max_runtime_s)

        # Changes of the config from the Settings panel
        self.trial = settings.Trial(cfg, self._settings_changed,
                                    self.trial_ended, self.firewall_sync,
                                    self.trial_failed)
        self.firewall_report: dict | None = None
        # How the last change on trial ended: every tab asks this, not only
        # the one that pressed the button.
        self.last_trial: dict | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.releases = update.Checker()

        self._tasks: list[asyncio.Task] = []
        self._pool = ThreadPoolExecutor(max_workers=self.POLLERS,
                                        thread_name_prefix="poller")

    async def _bg(self, fn: Callable, *args: Any) -> Any:
        """A poller's blocking call, in the pollers' own threads."""
        return await asyncio.get_running_loop().run_in_executor(
            self._pool, functools.partial(fn, *args))

    # -- feed ----------------------------------------------------------
    def backfill(self, n: int = 200, names: bool = True) -> None:
        """Seed the in-memory ring from the tail of the logs on startup.

        These rows are only shown. They are deliberately NOT fed to the
        traffic rollups: folding the same connections into a bucket again on
        every restart would inflate the totals. The domain registry gets
        them (`names`) when it cannot get them from resume_logs().
        """
        self.regroup()
        rows = self.tailer.backfill(n)
        for rec in rows:
            self._into_feed(rec)
        seen = [{"name": r["sni"], "upstream": False, "client": r["client_ip"]}
                for r in rows if r["sni"]]
        if seen and names:
            self.store.note_domains(seen)

    def seed_window(self) -> None:
        """What the ends of the proxy's logs, 2 MiB of each at most, still
        tell of the last minutes (window.py)."""
        for t in self.tailer.tailers:
            self.window.seed(t.recent())

    def _into_feed(self, rec: dict) -> None:
        self.feed_seq += 1
        rec["seq"] = self.feed_seq
        rec["group"] = self.groups.group(rec["sni"]) if rec["sni"] else ""
        self.feed.append(rec)

    def regroup(self) -> None:
        """Read the domain list again if it is another one by now. By one
        at a time: a group that was renamed is that once."""
        with self._regroup_lock:
            try:
                st = os.stat(self.cfg.domains)
                stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
            except OSError:
                return                  # what was read last stays
            if stamp != self._groups_at:
                self.groups.take(dom.parse(self.cfg.domains))
                self._groups_at = stamp

    def resume_logs(self) -> bool:
        """Open the proxy's logs at their ends, and have what was written
        since the run before this one stopped read back beside what comes
        (_poll_logs), into the history alone. False: it is not known where
        that was, or somebody else counted since; then nothing is."""
        if not self.store.enabled:
            if not self.cfg.history_enabled:
                Store.forget_log_position(self.cfg.history_path)
            self.tailer.resume(None)
            return False
        state = self.store.log_position()
        try:
            known = self.tailer.resume(state)
        except Exception as exc:  # noqa: BLE001 - what comes goes first
            print("cannot go on in the proxy's logs where the last run "
                  f"stopped: {exc}", flush=True)
            state, known = None, False
            self.tailer = slog.MultiTailer(self.cfg.log_files)
            self.tailer.resume(None)
        # The pauses before this run, and before those that did not get to
        # the end of it: counted from their beginning (0), or from the end
        # of what is left out.
        runs = {**((state or {}).get("runs") or {}),
                (self.store.run_key() or ""): 0}
        runs.pop("", None)
        since = max((e["to"] for e in self.tailer.left), default=0)
        self._read_back = {k: max(v, since) for k, v in runs.items()} \
            if known else {}
        self.tailer.left = []
        # Kept before anything is read: a next run goes on from here.
        self._opened_at = self._logs_at()
        self._count_logs([])
        return state is not None

    def _logs_at(self) -> dict:
        return {**self.tailer.state(), "runs": self._read_back}

    def _count_logs(self, recs: list[dict], old: bool = False) -> bool:
        """These connections into the history, with how far the logs are read
        now. If that fails they are read again later: the log file keeps
        them, not the memory. `old`: from before what is counted already."""
        now = self._logs_at()
        if not self.store.enabled or not recs and now == self._counted:
            return True
        if self.tailer.left:            # its file went as it was read back
            self._read_back, self.tailer.left = {}, []
            now = self._logs_at()
        done = {} if self.tailer.behind else self._read_back
        names = [{"name": r["sni"], "upstream": False,
                  "client": r["client_ip"], **({"ts": r["ts"]} if old else {})}
                 for r in recs if r["sni"]]
        if done:
            now = {**now, "runs": {}}
        if self.store.add_traffic(recs, logs=now, names=names,
                                  read_back=done):
            if done:
                self._read_back = {}
            self._counted = now
            return True
        kept = self._counted or self._opened_at
        if kept and not self.tailer.read_again(slog.read_between(kept, now)):
            self._read_back = {}
        return False

    # What the proxy logged while the dashboard was off is read back beside
    # what comes, for this long in each turn of _poll_logs, about a second:
    # a fifth of one CPU.
    READ_BACK_S = 0.2

    def _read_logs_back(self, seconds: float) -> None:
        """A turn of it: a few pieces, each kept as it is read."""
        until = time.monotonic() + seconds
        while self.tailer.behind and time.monotonic() < until:
            if not self._count_logs(self.tailer.read_back(1 << 17), old=True):
                return                      # tried again in the next turn

    def recent(self, limit: int = 200, client_ip: str = "",
               sni: str = "", problems_only: bool = False,
               since_seq: int = 0) -> list[dict]:
        out = []
        # A copy: the poller adds rows while a thread goes through them.
        for rec in reversed(list(self.feed)):
            if since_seq and rec["seq"] <= since_seq:
                break
            if client_ip and rec["client_ip"] != client_ip:
                continue
            if sni and sni not in rec["sni"]:
                continue
            if problems_only and not rec["problem"]:
                continue
            out.append(rec)
            if len(out) >= limit:
                break
        out.reverse()
        return out

    def feed_clients(self) -> list[dict]:
        """Distinct client IPs in the ring, most recent first - so you can
        pick one without knowing it in advance."""
        seen: dict[str, dict] = {}
        for rec in list(self.feed):
            e = seen.setdefault(rec["client_ip"], {
                "client_ip": rec["client_ip"], "count": 0,
                "last_ts": rec["ts"], "problems": 0, "bytes": 0,
                "unused": 0,
            })
            e["unused" if rec["unused"] else "count"] += 1
            e["last_ts"] = max(e["last_ts"], rec["ts"])
            e["bytes"] += rec["bytes_tx"] + rec["bytes_rx"]
            if rec["problem"]:
                e["problems"] += 1
        return sorted(seen.values(), key=lambda x: -x["last_ts"])

    # -- pollers -------------------------------------------------------
    async def start(self) -> None:
        identity.record_first_run(self.cfg)
        self.store.begin_run()
        self.health.rename_ping_keys()
        self._loop = asyncio.get_running_loop()
        await asyncio.to_thread(self._take_telegram_over)
        self.trial.busy = self.turns.running
        if await asyncio.to_thread(self.turns.was_cut_off):
            self.comparisons.outdated(self._peer_args())
            self._compare_due = True
        self.trial.watch()
        self.backfill(200, names=not self.resume_logs())
        self.seed_window()
        self._tasks = [
            asyncio.create_task(self._poll_logs()),
            asyncio.create_task(self._poll_grepq()),
            asyncio.create_task(self._poll_status()),
            asyncio.create_task(self._poll_peer()),
            asyncio.create_task(self._poll_peer_moved()),
            asyncio.create_task(self._poll_webhook()),
            asyncio.create_task(self._poll_telegram()),
            asyncio.create_task(self._poll_neighbour()),
            asyncio.create_task(self._poll_same()),
            asyncio.create_task(self._poll_peer_update()),
            asyncio.create_task(self._poll_references()),
            asyncio.create_task(self._poll_names()),
        ]
        if self.cfg.health_enabled:
            self._tasks += [asyncio.create_task(self._poll_resources()),
                            asyncio.create_task(self._poll_health())]
        self._tasks.append(asyncio.create_task(self.tests.loop()))
        self._tasks += [asyncio.create_task(each()) for each in self.daily]
        await self._start_ping()
        # `ping remove` and `ping set --disable` restart the service.
        if self.cfg.health_enabled and self.health.ping_gone():
            self._tasks.append(asyncio.create_task(self._look_at_ping()))
        if self.cfg.activity_enabled:
            self._tasks.append(asyncio.create_task(self._run_collector()))
        elif os.path.isdir(self.cfg.activity_dir):
            from .activity import store as activity_store
            activity_store.forget_position(self.cfg.activity_dir)
            self._tasks.append(asyncio.create_task(self._tidy_activity()))

    async def stop(self) -> None:
        self.turns.stopping.set()
        if self.pair_task and not self.pair_task.done():
            await asyncio.wait({self.pair_task}, timeout=15)
        self.trial.stop()
        self.webhook.stopping = True
        self.telegram.stop()
        self.neighbour.stop()
        if self.same:
            self.same.stopping = True
        self.names.stopping = True
        self.health.stop()
        self.tests.stop()
        self.store.end_run()
        await self._stop_collector()
        if self.pinger:
            await self.pinger.stop()
        for t in self._tasks:
            t.cancel()
        for t in self._tasks:
            try:
                await t
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        self._tasks = []
        self._pool.shutdown(wait=False)
        self._names_pool.shutdown(wait=False)
        self._outside_pool.shutdown(wait=False)
        self.portwatcher.stop()
        self.sampler.flush()
        self.store.close()

    async def _start_ping(self) -> bool:
        """Probe what the settings say, from now on. False: it did."""
        async with self._ping_turn:
            want = (list(self.cfg.ping_targets), self.cfg.ping_interval)
            if want == self._pinging:
                return False
            old, self.pinger, self._pinging = self.pinger, None, want
            if old:
                await old.stop()
            if not any(t.enabled for t in want[0]):
                return True
            mine = await asyncio.to_thread(pingset.own_addresses, self.cfg)
            new = ping.Prober(*want, self._keep_ping, mine,
                              self.cfg.probe_resolver)
            if old:
                new.carry_on(old)
            # A restart: the minute that goes on has begun before it.
            minute = int(time.time() // 60 * 60)
            for t in new.targets:
                for ts, rtts in await self._bg(self.store.ping_minutes, t.key,
                                               minute):
                    if ts == minute:
                        new.take_up(t.key, ts, rtts)
            self.pinger = new
            await new.start()
            return True

    def look_at_tests(self) -> None:
        """A test of a game went down or came up, or there is another one:
        not in five minutes. Blocks."""
        self.first.clear()
        if not self.cfg.health_enabled:
            return
        self.health.run([c for c in self.health.checks() if c.id == "games"],
                        30)
        self._if_running(lambda: asyncio.ensure_future(
            self.broadcaster.publish("health", {})))

    def _ping_check(self) -> list:
        return [c for c in self.health.checks() if c.id == "ping"]

    async def _look_at_ping(self) -> None:
        """Now, and not up to five minutes later: a target that is not
        pinged any more has no problem any more."""
        try:
            if await asyncio.to_thread(self.health.run, self._ping_check(),
                                       300):
                await self.broadcaster.publish("health", {})
        except Exception as exc:  # noqa: BLE001 - its next round may work
            print(f"ping: {exc}", flush=True)

    def _ping_errors(self) -> dict:
        # Read once: the settings may swap it for another meanwhile.
        pinger = self.pinger
        return dict(pinger.error) if pinger else {}

    def ping_view(self, hours: int) -> dict:
        """ping.view(). Its lines are kept a moment: a week is 30,000 rows,
        and every open tab asks for the same. Its verdict never is."""
        pinger = self.pinger
        with self._ping_seen_lock:
            key = (hours, tuple(self.cfg.ping_targets),
                   self.cfg.ping_interval)
            now = time.monotonic()
            self._ping_seen = {k: v for k, v in self._ping_seen.items()
                               if v[0] > now}
            if key not in self._ping_seen:
                self._ping_seen[key] = (
                    now + min(60, ping.STEPS[hours] / 12),
                    ping.series(self.cfg, self.store, pinger, hours,
                                time.time()))
            kept = self._ping_seen[key][1]
        return ping.view(self.cfg, self.store, pinger, hours, kept=kept)

    def _ping_changed(self) -> None:
        async def change() -> None:
            if await self._start_ping() and self.cfg.health_enabled:
                await self._look_at_ping()
        self._tasks = [t for t in self._tasks if not t.done()]
        self._tasks.append(asyncio.ensure_future(change()))

    async def _keep_ping(self, rows: list) -> None:
        """Every minute: keep it, and look at once if a target is now better
        or worse than the check in Health last found, or a problem for
        another reason."""
        # Without a history, what is in memory is all there is.
        live = ping.live_of(self.pinger)
        for t, m in rows:
            live.setdefault(t.key, []).append(m)
        errors = self._ping_errors()

        def work() -> bool:
            self.store.add_ping([(t.key, m.ts, m.rtts.tobytes())
                                 for t, m in rows])
            if not self.cfg.health_enabled:
                return False
            now = {t.key: tuple(j[k] for k in ("level", "why", "grade",
                                               "few", "loss_next"))
                   for t, j, _ in ping.levels(
                self.cfg, self.store, time.time(), live, errors)}
            if now == self._ping_levels:
                return False
            ran = self.health.run(self._ping_check())
            if ran:             # else another check runs: in a minute
                self._ping_levels = now
            return ran
        try:
            if await self._bg(work):
                await self.broadcaster.publish("health", {})
        except Exception as exc:  # noqa: BLE001 - the next minute may work
            print(f"ping: {exc}", flush=True)

    async def _poll_logs(self) -> None:
        interval = max(0.2, self.cfg.log_ms / 1000.0)
        while True:
            try:
                recs = await self._bg(self.tailer.read_new)
                # Fold into time buckets for the charts, and note the SNIs
                # so the domain registry outlives the dnsdist ring: before
                # anything else can fail, as they are read now.
                kept = await self._bg(self._count_logs, recs)
                if recs:
                    # Not here: a renamed group writes a file, under a lock.
                    await self._bg(self.regroup)
                    if kept:            # else they are read again
                        self.window.add(recs)
                    for r in recs:
                        self._into_feed(r)
                    await self.broadcaster.publish("feed", list(recs))
                if kept and self.tailer.behind:
                    await self._bg(self._read_logs_back,
                                   self.READ_BACK_S * interval)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - a poller must not die
                # Not called "error": that is the browser's own event for a
                # lost connection.
                await self.broadcaster.publish(
                    "trouble", {"where": "logs", "message": str(exc)})
            await asyncio.sleep(interval)

    async def _poll_grepq(self) -> None:
        interval = max(1.0, self.cfg.grepq_ms / 1000.0)
        while True:
            clients = self.watches.clients()
            # The last answer stays until there is another: the preview of a
            # change shows which of the names seen it would capture.
            if clients:
                for gone in set(self.grepq_cache) - set(clients):
                    del self.grepq_cache[gone]
            for client in clients:
                data = await self._bg(self.grepq, client)
                self.grepq_cache[client] = data
                await self.broadcaster.publish("unproxied", data)
            await asyncio.sleep(interval)

    def grepq(self, client_ip: str) -> dict:
        """What dnsdist knows about one client, or why it did not say."""
        try:
            return self._grepq_once(client_ip)
        except Exception as exc:  # noqa: BLE001 - shown in the panel
            return {"client_ip": client_ip, "ts": time.time(),
                    "unproxied": [], "proxied": [], "rows": 0,
                    "error": getattr(exc, "msg", None) or i18n.plain(str(exc))}

    def _grepq_once(self, client_ip: str) -> dict:
        rows = self.console.grepq(client_ip, self.cfg.grepq_limit)
        cl = dd.classify(rows)
        unproxied = self.first_seen.apply(client_ip, cl["unproxied"])
        proxied = self.first_seen.apply(client_ip, cl["proxied"])
        pf = dom.parse(self.cfg.domains)
        for e in unproxied + proxied:
            e["matched_suffix"] = dom.match_suffix(e["name"], pf)
        self.mark_seen(unproxied, self.recent(300, client_ip))

        # Persist observations, then prefer the stored first-seen: the ring only
        # holds the recent past, so its idea of "first seen" walks forward as
        # entries age out.
        self.store.note_domains(
            [{"name": e["name"], "upstream": True, "client": client_ip}
             for e in unproxied]
            + [{"name": e["name"], "upstream": False, "client": client_ip}
               for e in proxied])
        for e in unproxied + proxied:
            # `first_seen` is the name's, whoever asked for it; this one is
            # when this client did.
            e["client_seen"] = e["first_seen"]
            stored = self.store.domain_first_seen(e["name"])
            if stored is not None:
                e["first_seen"] = min(e.get("first_seen", stored), stored)
        return {
            "client_ip": client_ip,
            "ts": time.time(),
            "unproxied": unproxied,
            "proxied": proxied,
            "rows": cl["total_rows"],
            "error": None,
        }

    @staticmethod
    def mark_seen(unproxied: list[dict], rows: list[dict]) -> None:
        """Which of the names that went upstream also came in as proxied
        connections, because the allow-list changed in between."""
        seen = {r["sni"] for r in rows if r["sni"]}
        for e in unproxied:
            e["seen_in_proxy_log"] = e["name"] in seen

    async def _poll_status(self) -> None:
        interval = max(3.0, self.cfg.status_ms / 1000.0)
        while True:
            await self._apart("the note that it is on",
                              self._bg(self.store.note_alive))
            await self._apart("the status", self._new_status())
            await self._apart("the alerts", self._new_alerts())
            await self._apart("how the last update ended",
                              self._bg(self._note_update))
            await self._apart("the old history", self._bg(self.store.prune))
            await asyncio.sleep(interval)

    async def _apart(self, what: str, job: Awaitable) -> None:
        """One part of the status poll. If it fails (a full disk), that is
        said once in the journal, and the others still do theirs: none of
        them says anything about the server's status."""
        try:
            await job
            self._trouble.pop(what, None)
        except Exception as exc:  # noqa: BLE001 - a poller must not die
            why = f"{type(exc).__name__}: {exc}"
            if self._trouble.get(what) != why:
                print(f"status poll: {what}: {why}", flush=True)
            self._trouble[what] = why

    @property
    def status_cache(self) -> dict[str, Any]:
        return self._status

    @status_cache.setter
    def status_cache(self, data: dict[str, Any]) -> None:
        self._status = data
        self._statuses += 1

    async def _new_status(self) -> None:
        before = self._statuses
        data = await self._bg(self._status_or_why, True)
        if self._statuses != before:
            # A change was made meanwhile, and this may be of before it.
            await self._show_status()
            return
        if data.get("error"):
            self.status_cache = data
            self._blind += 1
            raise RuntimeError(data["error"])
        self._blind = 0
        self.status_cache = data
        await self._show_status()

    async def _show_status(self) -> None:
        """The last one, with the planned work as it is now: it may have
        begun while the rest was being looked at."""
        async with self._showing:
            work = await self._bg(self.planned.now)
            data = {**self.status_cache, "planned": work}
            if data.get("ts") and not data.get("error"):
                self._status = data             # the same one still
                await self.broadcaster.publish("status", data)

    async def planned_changed(self) -> None:
        """Every open page says so now, not at the next status."""
        await self._show_status()

    async def _new_alerts(self) -> None:
        """From the status. That there is none is told only after some polls;
        until then nothing is opened or closed."""
        data = self.status_cache
        if data.get("error") and self._blind < sysinfo.UNSURE_AFTER:
            return
        if self.cfg.alerts_enabled:
            await self._bg(self._alerts_once, data)
            await self.broadcaster.publish("events", {
                "open": await self._bg(self.store.open_events),
                "summary": self.alert_summary})
        else:
            await self._bg(self._close_only, data)

    def _status_or_why(self, poll: bool = False) -> dict:
        """The status, or only the reason why there is none: what is in the
        last one may not be true any more."""
        try:
            return self._status_once(poll)
        except Exception as exc:  # noqa: BLE001 - said by _findings()
            return {"ts": time.time(),
                    "error": str(exc) or type(exc).__name__}

    def which_lists(self) -> dict:
        """activation.look() of this moment. With all of the status: a
        service that answers although systemd says it does not run is not
        one to start."""
        try:
            return self._status_once(own=True)["activate"]
        except Exception as exc:  # noqa: BLE001 - as in _status_or_why
            return {"needed": False, "units": [], "services": [],
                    "message": None, "error": str(exc) or type(exc).__name__}

    async def _poll_resources(self) -> None:
        while True:
            try:
                await self._bg(self.sampler.sample)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the next one may work
                print(f"could not read what this server uses: {exc}",
                      flush=True)
            await asyncio.sleep(resources.SAMPLE_S)

    async def _poll_references(self) -> None:
        while True:
            await asyncio.sleep(60)
            try:
                await asyncio.to_thread(self.look_at_tokens)
                if await asyncio.to_thread(self.references.due):
                    await asyncio.to_thread(self.references.nightly)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the next one may work
                print(f"reference servers: {exc}", flush=True)

    async def _poll_names(self) -> None:
        while True:
            try:
                if self.names.due():
                    await asyncio.get_running_loop().run_in_executor(
                        self._names_pool, self.names.step)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the next one may work
                print(f"user names: {type(exc).__name__}: {exc}", flush=True)
                await asyncio.sleep(60)
            await asyncio.sleep(2)

    def look_at_tokens(self) -> None:
        """A token that has expired since the last look: its addresses have
        no more business at the port. If ufw does not take their rules away,
        it is asked again: after a minute, then ever later, up to an hour."""
        now = set(self._tokens.sources())
        gone = self._token_sources - now
        kept, at, waited = self._token_retry
        if gone and gone <= kept and time.monotonic() < at:
            self._token_sources |= now
            return
        self._token_sources, self._token_retry = now, (set(), 0.0, 0.0)
        if not gone:
            return
        rep = self.firewall_sync(self.cfg, "dashboard")
        if rep["state"] != "unknown":
            # Something else that ufw refuses is no reason to ask again.
            there = {r["source"] for r in rep["rules"]} if rep["failed"] else ()
            gone = gone.intersection(there)
        if gone:
            wait = min(3600.0, 2 * waited or 55.0)
            self._token_sources = now | gone
            self._token_retry = (gone, time.monotonic() + wait, wait)

    async def _poll_webhook(self) -> None:
        while True:
            try:
                if self.webhook.current() and await asyncio.to_thread(
                        self.webhook.due):
                    await asyncio.to_thread(self.webhook.step)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the next one may work
                print(f"webhook: {exc}", flush=True)
            await asyncio.sleep(1)

    async def _poll_telegram(self) -> None:
        await self._outside("telegram", self.telegram, 1)

    async def _poll_neighbour(self) -> None:
        await self._outside("neighbour", self.neighbour, 5)

    async def _poll_peer_update(self) -> None:
        await self._outside("the other server's update", self.peer_update, 1)

    async def _poll_same(self) -> None:
        if self.same:
            await self._outside("same on both servers", self.same, 2)

    async def _outside(self, what: str, who, every: float) -> None:
        """`who` waits for another machine, in a thread of its own."""
        while True:
            try:
                if who.due():
                    await asyncio.get_running_loop().run_in_executor(
                        self._outside_pool, who.step)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the next one may work
                # Not its text: it may quote what was asked.
                print(f"{what}: {type(exc).__name__}", flush=True)
                await asyncio.sleep(60)
            await asyncio.sleep(every)

    def _take_telegram_over(self) -> None:
        """From config.ini, where it was set before 1.18.0."""
        try:
            if self.telegram.take_over():
                self.store.audit(
                    "dashboard", "telegram:set", "applied", "",
                    detail="taken over from [alerts] telegram_token and "
                    "telegram_chat_id in config.ini")
        except (SettingsError, OSError) as exc:
            print(f"telegram: the settings of config.ini were not taken "
                  f"over: {exc}", flush=True)

    async def _poll_health(self) -> None:
        while True:
            try:
                if await self._bg(self.health.poll):
                    await self.broadcaster.publish("health", {})
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the next one may work
                print(f"health checks: {exc}", flush=True)
            await asyncio.sleep(self.HEALTH_TICK_S)

    async def check_now(self) -> None:
        """Somebody pressed the button. Raises healthcenter.Busy, or starts
        a run and does not wait for it."""
        self.health.start_manual()

        async def run() -> None:
            try:
                await asyncio.to_thread(self.health.run, None, 300)
            except Exception as exc:  # noqa: BLE001 - nobody waits for it
                print(f"health checks: {exc}", flush=True)
            await self.broadcaster.publish("health", {})
        self._tasks = [t for t in self._tasks if not t.done()]
        self._tasks.append(asyncio.create_task(run()))

    def _logs_summary(self) -> dict:
        from .activity import overview
        try:
            return overview.summary(self.cfg)
        except Exception as exc:  # noqa: BLE001 - the status goes on
            return {"enabled": self.cfg.activity_enabled, "recording": False,
                    "state": "unknown", "error": type(exc).__name__}

    def _status_once(self, poll: bool = False, own: bool = False) -> dict:
        """`poll`: this is the regular one, whose misses count. A page or an
        applied change may ask in between, any number of times. `own`: the
        change that runs now asks, not somebody who looks on."""
        counts = poll or self.read_only
        cfg = self.cfg
        watch = [cfg.domains]
        if cfg.generated_proxy:
            watch.append(cfg.generated_proxy)
        pf = dom.parse(cfg.domains)
        self.list_changes.look(watch)
        units = dict.fromkeys([*cfg.restart, cfg.staleness_unit])
        services = self.units.look(units, between=not counts)
        dns, console_problem = self._ask_services(
            services, pf.entries[0].suffix if pf.entries else "localhost",
            counts)
        for sv in services:
            del sv["alive"], sv["pids"], sv["stopped"]
            self.restarts.note(sv)
        stale = sysinfo.staleness(
            cfg.staleness_unit, watch,
            next(s for s in services if s["unit"] == cfg.staleness_unit))
        # A change of the dashboard's own that not every unit has read.
        unread = dom.unread(cfg.domains)
        for sv in services if unread else ():
            if not stale["stale"] and unread.covers(sv["unit"]):
                mine = sysinfo.staleness(
                    sv["unit"], [dom.unread_path(cfg.domains)], sv)
                stale = mine if mine["stale"] else stale
        activate = activation.look(cfg.domains, cfg.restart,
                                   cfg.staleness_unit, cfg.generated_proxy,
                                   services)
        # While a change of the dashboard's own runs, all of that is on its
        # way: nobody is asked to do anything. `own`: that change asks.
        changing = self.write_lock.locked()
        for sv, row in zip(services, activate["services"], strict=True):
            if not (stale["stale"] or changing) and row["runs"] == "older":
                mine = sysinfo.staleness(sv["unit"], [cfg.domains], sv)
                stale = mine if mine["stale"] else stale
        # Between writing the list and restarting there is always a moment,
        # also outside the dashboard: no problem yet, and the Domain list
        # shows it all the same. What a change from here left behind is one.
        stale = self._stale_clock.note(stale)
        stale["settling"] = bool(
            stale["stale"] and stale["lag_s"] < STALE_WARN_S
            and not unread
            and not any(row["runs"] == "down" for row in activate["services"]
                        if row["unit"] in activate["units"]))
        if poll and not self.read_only and activation.settled(
                unread, activate):
            with dom.writing(cfg.domains) as mine:
                # Not one that somebody has made meanwhile.
                if mine and dom.unread(cfg.domains) == unread:
                    dom._unread(cfg.domains, False)
        if changing and not own:
            activate = {**activate, "needed": False, "units": [],
                        "message": None}

        return {
            "ts": time.time(),
            "server": {
                "name": cfg.display_name,
                "spoof_ip": cfg.spoof_ip,
                "spoof_source": cfg.spoof_source,
                "local_ip": cfg.resolved_local_ip,
                "behind_proxy": cfg.behind_proxy,
                "bind": cfg.bind,
                "port": cfg.port,
                "single_server": not cfg.peer_enabled,
                "allow_ips": len(cfg.allow_ips),
                "peer_name": cfg.peer_name if cfg.peer_enabled else "",
            },
            "identity": {
                "mismatch": cfg.public.mismatch,
                "clone": identity.clone_warning(cfg),
            },
            "config_warnings": cfgwarnings(cfg),
            "history": self.store.stats(),
            # The activity log (1.8.0). "logs" is the log files it reads.
            "activity": self._logs_summary(),
            "planned": self.planned.now(),
            "alerts": {
                "enabled": cfg.alerts_enabled,
                "summary": self.alert_summary,
                "open": len(self.store.open_events()),
                "notifiers": [n.name for n in self.notifiers if n.enabled()],
            },
            "staleness": stale,
            # Which list each service runs with, and whether "Activate
            # again" is of use (since 1.12.0).
            "activate": activate,
            "services": services,
            "domains": {
                "path": cfg.domains,
                "count": len(pf.entries),
                "duplicates": len(pf.duplicates),
                "invalid": len(pf.invalid),
                "redundant": len(pf.redundant()),
                "mtime": pf.mtime,
                "error": pf.error,
            },
            "dnsdist": {
                "console": cfg.console,
                "problem": console_problem,
                # It has not answered in time since the start, which is not
                # called a problem yet.
                "unsure": self._console_unsure,
                # True, False, or None if it was not asked
                "dns_answers": dns,
                "dns_asked": self.dns_targets(),
            },
            "logs": self.tailer.stats(),
            "feed_len": len(self.feed),
            "subscribers": self.broadcaster.count,
            "watched_clients": self.watches.clients(),
            "uptime_s": time.time() - self.started,
        }

    def dns_targets(self, again: bool = False) -> list[str]:
        """cfg.dns_targets(), which starts a process, remembered a moment:
        for as long as they are this machine's. That there is none (yet, or
        `ip` did not answer) is not remembered."""
        key = (self.cfg.dns_check, self.cfg.local_ip)
        now, kept = time.monotonic(), self._dns_targets
        if (again or kept is None or kept[0] != key
                or now - kept[1] >= self.ADDRESSES_S
                or not all(map(addresses.is_local, kept[2]))):
            found = self.cfg.dns_targets()
            if found:
                self._dns_targets = (key, now, found)
            elif not again:
                self._dns_targets = None
            return list(found)
        return list(kept[2])

    def _ask_services(self, services: list[dict], name: str,
                      counts: bool = True) -> tuple[bool | None, Msg | None]:
        """Find out who really answers, and put that into each service.

        Returns whether dnsdist answers a DNS query, and what is wrong with
        its console. The query is one UDP packet, so it is sent on every poll.
        The console costs a process: while all is well, once a minute. One
        that does not answer in time is no problem yet while DNS is answered
        (and only then: else it is all there is to know):
        the last known stands, for as many times as a unit's state does.
        """
        cfg = self.cfg
        dnsdist = next((s for s in services
                        if s["unit"].startswith("dnsdist")), None)
        targets = self.dns_targets() if dnsdist else []
        dns = dd.answers(name, targets) if targets else None
        if dns is False:
            # Before that is believed: are these still our addresses?
            now_ours = self.dns_targets(again=True)
            if now_ours and now_ours != targets:
                dns = dd.answers(name, now_ours)
        now = time.monotonic()
        # Without a word of systemd or of DNS, only the console can say.
        sure = dns is not False and (dnsdist is None or (
            dnsdist["healthy"] and bool(dns or not dnsdist["misses"])))
        if sure and now < self._console_ok_until:
            problem = self.console.available()
        else:
            unsure = False
            problem = self.console.problem()
            self._console_ok_until = (0.0 if problem
                                      else now + self.CONSOLE_RECHECK_S)
            if problem and self.console.no_answer and dns:
                self._console_misses = max(1, self._console_misses + counts)
                if self._console_misses < self.units.patience:
                    problem = self._console_problem
                    unsure = not self._console_known
            else:
                self._console_misses = 0
            self._console_known = not unsure
            self._console_unsure = unsure
            self._console_problem = problem
            self._console_worked = self._console_worked or not problem
        for sv in services:
            # Somebody else may hold the port of a service that is not
            # running, so an answer only counts with its process alive or, for
            # dnsdist, with its console answering too.
            answering = None
            if sv is dnsdist:
                if dns and (sv["pid"] or not problem):
                    answering = True
                elif dns is False and problem:
                    answering = False
                elif (dns is None and problem and sv["misses"]
                        and self.console.available() is None
                        and (self.console.no_answer or self._console_worked)):
                    # Not asked for DNS, and systemd says nothing: then the
                    # console is all there is, and it does not answer either.
                    answering = False
            elif sv["unit"] == cfg.staleness_unit and sv["pid"]:
                answering = sysinfo.accepts_connections(sv["pid"])
            elif sv["unit"] == cfg.staleness_unit and sv["pids"]:
                # systemd did not say, but these are its processes. Only what
                # they listen on counts: another program may hold the port.
                got = [sysinfo.accepts_connections(p, 0) for p in sv["pids"]]
                answering = (True if True in got else
                             False if False in got else None)
            elif (sv["unit"] == cfg.staleness_unit and sv["misses"]
                    and sv["alive"] is None and not sv["stopped"]):
                # Nobody can say which are its processes. Nothing at all on
                # the port says enough, though.
                answering = bool(sysinfo.accepts_connections(0))
            if (answering and sv["misses"] and not sv["healthy"]
                    and sv["alive"] is not False):
                # Whatever systemd said last, that is over.
                sv.update(active_state="unknown", sub_state="")
            sv.update(sysinfo.judged(sv["active_state"], sv["sub_state"],
                                     sv["pid"], answering))
        return dns, problem

    def overview(self) -> dict:
        """Healthy? Proxy working? What is failing? See health.py."""
        minutes = health.WINDOW_MINUTES
        status = self.status_cache
        if not status.get("ts"):
            status = self._status_or_why()
        rate = self.rate(minutes)
        findings = self._findings(status, rate)
        unit = self.cfg.staleness_unit
        if status.get("error") and not any(
                f.fingerprint.startswith(f"service:{unit}:")
                for f in findings):
            findings.append(alertmod.not_asked(unit))
        # Nobody has said yet whether it runs, and nothing else shows it.
        # That is no news so soon after a start, but it is not "fine" either.
        named = {f.subject for f in findings if f.kind == "service"}
        findings += alertmod.of_role([
            alertmod.not_asked(sv["unit"])
            for sv in status.get("services") or []
            if sv["state"] == "unknown" and not sv["healthy"]
            and sv["unit"] not in named], self.cfg.health_role)
        return {
            "ts": time.time(),
            "window_minutes": minutes,
            "threshold": self.cfg.alerts_problem_threshold,
            "last_connection": self.feed[-1]["ts"] if self.feed else None,
            **self.failing(minutes),
            **health.assess(findings, rate, self.cfg.staleness_unit),
        }

    def rate(self, minutes: float) -> dict:
        """For the rule about failed connections, without the destinations
        that an admin has hidden. Whose they were is asked only where there
        are enough of them, or while the warning stands (`ends`)."""
        hidden = tuple(self.choices.hidden())
        but = {"without": hidden} if hidden else {}
        if not self.store.enabled:
            rate = self._recent_failures(minutes, hidden)
        else:
            rate = self.store.problem_rate(minutes=minutes, **but)
        cfg, ends = self.cfg, 0.0
        if self._rate_stands():
            ends = cfg.alerts_problem_ends or 0.8 * cfg.alerts_problem_threshold
        if self.store.enabled and (rate["rate"] >= ends if ends else (
                rate["conns"] >= alertmod.MIN_CONNS
                and rate["rate"] >= cfg.alerts_problem_threshold)):
            rate = {**rate, **self.store.failing(minutes=minutes, **but)}
            if hidden and self.window.covers(minutes):
                # The history does not know which client went where.
                rate["clients"] = min(rate["clients"], len(
                    {ip for name, of in self.window.failed().items()
                     if name not in hidden for ip in of}))
        return {**rate, "ends": ends}

    def _rate_stands(self) -> bool:
        """Is there a warning about failed connections already?"""
        if not self.store.enabled:
            return self._rate_warned
        return any(ev["fingerprint"] == "traffic:problem_rate"
                   for ev in self.store.open_events())

    def names_in(self, minutes: float) -> list[dict]:
        """{sni, conns, problems} of each name; from memory without the
        history."""
        if self.store.enabled:
            return self.store.names_in(minutes)
        return self._recent_names(minutes)

    def failing(self, minutes: float) -> dict:
        """The destinations that fail: those that hit the most clients
        first, from a few connections on, and only what failed for more than
        one of them. And those that an admin has hidden, with what became of
        them."""
        least = self.cfg.overview_failing_least
        clients = self.cfg.overview_failing_clients
        rows, hits = self.names_in(minutes), self.window.failed()
        hidden = self.choices.hidden()
        of = {r["sni"]: r for r in rows}
        found = [{**r, "clients": len(hits.get(r["sni"], ()))} for r in rows
                 if r["problems"] and r["conns"] >= least
                 and r["sni"] not in hidden]
        # Failures that nobody knows the client of may be of many.
        enough = [r for r in found if r["clients"] >= clients or sum(
            hits.get(r["sni"], {}).values()) < r["problems"]]
        alone, found = len(found) - len(enough), enough
        found.sort(key=lambda r: (-r["clients"], -r["problems"], r["conns"],
                                  r["sni"]))
        gone = []
        for name, it in sorted(hidden.items()):
            r = of.get(name) or {"conns": 0, "problems": 0}
            gone.append({"sni": name, **it, "conns": r["conns"],
                         "problems": r["problems"],
                         # It may be shown again. That is for an admin to do.
                         "works": r["conns"] >= least and
                         r["problems"] < games.AMBER * r["conns"]})
        return {"failing": found[:8], "failing_more": max(0, len(found) - 8),
                "failing_least": least, "failing_clients": clients,
                "failing_alone": alone, "hidden": gone}

    def _findings(self, status: dict, rate: dict) -> list[alertmod.Finding]:
        """Everything that is wrong now, each thing once."""
        findings = alertmod.evaluate(
            status, rate, self.last_peer_diff,
            problem_threshold=self.cfg.alerts_problem_threshold,
            min_clients=self.cfg.alerts_problem_clients,
            min_names=self.cfg.alerts_problem_names,
            problem_ends=rate.get("ends") or 0.0,
            restarts_per_hour=self.cfg.alerts_restarts,
            planned=self.planned.over(),
            explained=self.list_changes.explain,
            by_list=frozenset(self.cfg.restart))
        self._rate_warned = any(f.fingerprint == "traffic:problem_rate"
                                for f in findings)
        findings += self._peer_carried()
        findings += self._not_compared()
        findings += self._activity_findings()
        if self.read_only:          # only the service can see these
            findings += alertmod.recorded(self.store, lambda ev: ev[
                "fingerprint"] in ("net:tunnel", "neighbour:down",
                                   "neighbour:way", redgames.RED))
        else:
            findings += self.way.findings()
            findings += self.neighbour.findings()
            findings += self.red_games.findings()
        findings += alertmod.rule_unusual(self._unusual_now())
        findings += alertmod.rule_webhook(self.webhook.failing())
        findings += alertmod.rule_tokens(self._tokens.ending(), time.time())
        findings += alertmod.rule_certificate(self.certificate.ending())
        if status.get("error"):
            # Nothing of what the status tells is known now, so what was
            # found before stands.
            findings.append(alertmod.unreadable(status["error"]))
            findings += alertmod.recorded(self.store, lambda ev: ev[
                "kind"] in ("service", "config", "datasource") and ev[
                "fingerprint"] != "dashboard:status")
        findings = alertmod.standing(status, self.store, findings,
                                     self._not_judged_yet(status, rate))
        # With dnsdist gone, the DNS checks only repeat it.
        silent = any(f.fingerprint in ("service:dnsdist:down", "dnsdist:dns")
                     for f in findings)
        return alertmod.of_role(findings + [
            f for f in self.health.findings()
            if not (silent and f.fingerprint in ("health:dns",
                                                 "health:psn"))],
            self.cfg.health_role)

    def _groups_moved(self, moves: list[tuple[str, str, bool]]) -> None:
        try:
            self.choices.about.moved(moves)
        except (SettingsError, OSError, ValueError) as exc:
            # A list that is read must not fail for it: only what the admins
            # said of the group has to be said again.
            print("what was said of a group did not go with it: "
                  + ", ".join(f"{was} to {to}" for was, to, _ in moves)
                  + f": {exc}", flush=True)

    def said_version(self) -> str:
        """Of what /api/groups/said answers."""
        return f"{self.choices.file.stamp()}.{self.groups.version[:12]}"

    def _unusual_now(self) -> int:
        """How many addresses have unusual use that nobody said is known."""
        cfg = self.cfg
        if not (cfg.activity_enabled and cfg.unusual.enabled):
            return 0
        got, now = self.unusual.read(), time.time()
        if got["at"] is None or not self.unusual.fresh(got["at"], now):
            return 0                # nobody looks now
        return len({e["ip"] for e in got["on"]} - self.choices.known().keys())

    def _not_judged_yet(self, status: dict, rate: dict) -> frozenset[str]:
        """Right after a start too few connections may be counted yet (some
        are still read back) to say that the failures are over. And while
        this server's addresses are not known, nobody asks dnsdist."""
        out = set()
        d = status.get("dnsdist") or {}
        if (d.get("dns_answers", True) is None and not d.get("problem")
                and (self.cfg.dns_check or "").strip().lower() == "auto"
                and any(sv["unit"].startswith("dnsdist")
                        for sv in status.get("services") or [])):
            out.add("dnsdist:dns")
        young = time.monotonic() - self._started_mono < (
            health.WINDOW_MINUTES * 60)
        # Planned work is only just over, and its own time does not count.
        short = rate.get("minutes", math.inf) < health.WINDOW_MINUTES
        if (young or short) and (rate.get("conns") or 0) < alertmod.MIN_CONNS:
            out.add("traffic:problem_rate")
        return frozenset(out)

    def summary(self) -> dict:
        """This server in one flat record, for a list of many servers."""
        cfg = self.cfg
        clone = identity.clone_warning(cfg)
        exits = self.health.exits()
        return {
            "version": __version__,
            "hostname": socket.gethostname(),
            "service": sysinfo.service_status(identity.UNIT)["active_state"],
            "health": {**health.verdict(self.overview()),
                       "checks": self.health.brief()},
            "role": cfg.health_role,
            "public_ip": cfg.spoof_ip,
            "public_ip_source": cfg.spoof_source,
            "exit_ip": exits["public"],
            "exit_ip_google": exits["google"],
            "exposed": cfg.exposed,
            **cfg.listening(),
            "clone_warning": i18n.pick(clone) if clone else None,
            "copied_values": [{**c, "detail": i18n.pick(c["detail"])}
                              for c in copied_values(cfg)],
            # How this server reaches the other of its pair (since 1.6.0).
            "peer": {"method": peerapi.method(cfg),
                     "name": cfg.peer_name if cfg.peer_enabled else None},
            # The activity log: whether it records and what is kept (1.8.0).
            "logs": self._logs_summary(),
            # The ping targets and their last hour (1.9.0).
            "ping": ping.brief(cfg, self.store, time.time(),
                               ping.live_of(self.pinger)),
        }

    def _recent_names(self, minutes: float) -> list[dict]:
        by_sni: dict[str, dict] = {}
        since = time.time() - minutes * 60
        for rec in list(self.feed):
            if rec["ts"] < since or rec["unused"]:
                continue
            e = by_sni.setdefault(rec["sni"] or "(none)",
                                  {"conns": 0, "problems": 0})
            e["conns"] += 1
            e["problems"] += 1 if rec["problem"] else 0
        return [{"sni": sni, **e} for sni, e in by_sni.items()]

    def _recent_failures(self, minutes: float, hidden: tuple[str, ...]
                         ) -> dict:
        """rate() from memory, for when history is disabled."""
        since = time.time() - minutes * 60
        clients, unused = set(), 0
        for rec in list(self.feed):
            if rec["ts"] < since:
                continue
            unused += bool(rec["unused"])
            if rec["problem"] and rec["sni"] not in hidden:
                clients.add(rec["client_ip"])
        rows = [r for r in self._recent_names(minutes)
                if r["sni"] not in hidden]
        conns = sum(e["conns"] for e in rows)
        problems = sum(e["problems"] for e in rows)
        failing = sorted((e for e in rows if e["problems"]),
                         key=lambda e: (-e["problems"], e["conns"]))
        return {"conns": conns, "problems": problems,
                "rate": problems / conns if conns else 0.0,
                "unused": unused, "clients": len(clients),
                "names": sum(e["sni"] != "(none)" for e in failing),
                "worst": failing[:3]}

    def _alerts_once(self, status: dict) -> None:
        """Evaluate the rules, then reconcile and dispatch.

        Closing resolved conditions matters as much as opening new ones: an
        event that never clears teaches people to ignore the badge.
        """
        try:
            self._look_around()
            quiet = self.planned.now() is not None
            hold, minutes = self._after_work(quiet)
            rate = {**self.rate(minutes), "minutes": minutes}
            findings = self._findings(status, rate)
            self.alert_summary = alertmod.reconcile(
                self.store, findings, role=self.cfg.health_role)
            # What the webhook is not asked to note, it tells at the next
            # look for which it is, if it is still true then.
            if not quiet:
                self.webhook.note(self.store.open_events(),
                                  self.store.event_of, hold=hold)
                self._tell_telegram(findings, hold)
            if self.notifiers:
                self.alert_summary.update(alertmod.dispatch(
                    self.store, self.notifiers,
                    lang=self.cfg.language,
                    min_severity=self.cfg.alerts_min_severity, quiet=quiet,
                    ends_since=self.planned.held_since(
                        alertmod.ENDS_KEPT_S), hold=hold))
        except Exception as exc:  # noqa: BLE001 - alerting must never kill the poller
            self.alert_summary = {"error": str(exc)}

    def _look_around(self) -> None:
        """What only this process can see: the way out, and the games."""
        tg = self.telegram.health()
        self.way.look(reached=tg["last_ok"] or 0, silent=bool(tg["since"]))
        ended = self.way.over(time.time())
        if ended != self._way_ended:
            if ended and time.time() - ended < 600:
                # What the checks have found may only be left over from it.
                self.health.again()
                self.telegram.hurry()
            self._way_ended, self._told_at = ended, 0.0
        self.red_games.look()

    def _tell_telegram(self, findings: list[alertmod.Finding],
                       hold: Callable[[dict], bool] = lambda _ev: False
                       ) -> None:
        self.telegram.note(
            self.store.open_events(), {f.fingerprint: f.short
                                       for f in findings},
            self.store.event_of,
            hold=lambda ev: hold(ev) or self._after_outage(ev))
        self._told_at = time.time()

    def _after_outage(self, ev: dict) -> bool:
        """May this be left over from a time without a way out? The failed
        connections count for a quarter of an hour, and a health check stands
        until its next run."""
        ended = self.way.over(time.time())
        ago = time.time() - ended if ended else math.inf
        kind, _, check = ev["fingerprint"].partition(":")
        if kind == "health":
            return ago < 600 and self.health.decided_at(
                check.partition(":")[0]) < ended
        return ago < 900 and ev["fingerprint"] in (
            "traffic:problem_rate", redgames.RED)

    def _who_tells(self, begin: float, end: float, last: bool
                   ) -> dict | None:
        """This server can be heard again (Telegram._opened): is it known
        yet what of the rest is over, and does the neighbour tell of it?"""
        ended = self.way.over(time.time())
        if not last and (ended is None or not self._told_at
                         or self._way_ended != ended):
            return None
        return self.neighbour.agreed(begin, end, last)

    def _after_work(self, quiet: bool) -> tuple[
            Callable[[dict], bool], float]:
        """What must not be told yet, because it may only be left over from
        planned work, and how many minutes back the failed connections count.
        Most rules look at now. A health check stands until its next run, so
        those that found something run again at once; the share of failed
        connections looks back."""
        over = None if quiet else self.planned.over()
        ago = time.time() - over["ended"] if over else math.inf
        if ago >= 1200:                 # over() knows none that is still to end
            return lambda _ev: False, 15
        if self._work_seen != over["ended"]:
            self._work_seen = over["ended"]
            self.health.again()

        def hold(ev: dict) -> bool:
            kind, _, check = ev["fingerprint"].partition(":")
            if kind == "health":
                return self.health.decided_at(
                    check.partition(":")[0]) < over["ended"]
            return (ev["fingerprint"] == "traffic:problem_rate" and ago < 600
                    or ev["fingerprint"] == redgames.RED and ago < 900)
        return hold, max(5.0, ago / 60 - 5)

    def _close_only(self, status: dict) -> None:
        """Alerts are off: nothing new is opened, but what was opened before
        they were turned off closes when it is no longer true."""
        try:
            findings: list[alertmod.Finding] = []
            if self.store.open_events():
                self._look_around()
                findings = self._findings(status, self.rate(15))
                alertmod.reconcile(self.store, findings,
                                   open_new=False, role=self.cfg.health_role)
            if not self.planned.now():
                self.webhook.note(self.store.open_events(),
                                  self.store.event_of)
                self._tell_telegram(findings)
        except Exception as exc:  # noqa: BLE001 - must never kill the poller
            print(f"events: {exc}", flush=True)

    # -- the other server ----------------------------------------------
    def _ssh_args(self) -> tuple:
        cfg = self.cfg
        return (cfg.peer_host, cfg.peer_ssh_user, cfg.peer_ssh_port,
                cfg.peer_ssh_key, cfg.peer_ssh_timeout)

    def _peer_args(self) -> tuple:
        """What the last answer of the peer depends on. The secret by its
        name only."""
        cfg = self.cfg
        link = peerapi.link_of(cfg)
        if link:
            return ("api", link.host, link.port, link.scheme,
                    peerapi.key_id(link.secret))
        return ("ssh", *self._ssh_args())

    def peer_diff(self, by_itself: bool = False) -> dict:
        """Compare the two lists now. Remembered, so that the alert rule can
        flag a difference without asking the peer on every poll. However it
        goes, the next one that nobody asks for (`by_itself`) is about an
        hour away: not at the same moment on both servers, nor at the full
        hour."""
        args = self._peer_args()
        self._compare_of = args
        self._compare_at = time.monotonic() + (
            self.PEER_COMPARE_S * random.uniform(0.8, 1.0))
        try:
            return self._peer_diff(args, by_itself)
        except peermod.PeerError as exc:
            if args == self._peer_args():
                reason = getattr(exc, "msg", None) or i18n.peer_said(exc)
                self.peer_diff_failed = {"ts": time.time(), "reason": reason}
                if by_itself:
                    self.comparisons.did_not(args, reason)
            raise

    def _peer_diff(self, args: tuple, by_itself: bool) -> dict:
        if link := peerapi.link_of(self.cfg):
            raw, _ = peerapi.fetch(link)
            text = raw.decode("utf-8", "surrogateescape")
        else:
            text = peermod.fetch_via_ssh(*self._ssh_args(), self.cfg.domains)
        diff = peermod.compare(self.cfg.domains, text, self.cfg.display_name,
                               self.cfg.peer_name)
        diff["compared_at"] = time.time()
        if args == self._peer_args():       # still the same peer
            old = self.last_peer_diff or {}
            if not diff["in_sync"] and old.get("split"):
                # Still how "apply to both" left them.
                diff["split"] = old["split"]
            self.note_diff(diff)
            self.comparisons.worked(args, diff, by_itself)
        return diff

    def note_diff(self, diff: dict) -> None:
        """How the two lists compare is known now, whatever failed before."""
        self.last_peer_diff, self.peer_diff_failed = diff, None

    def other_has(self, sha256: str) -> None:
        """The other server's list is the one with this SHA-256 now: it was
        written, or read, by a change of both or a sync. If it is this
        server's too, that is a comparison, made without asking again.
        Blocking; the write itself is over, so nothing here fails it."""
        try:
            with open(self.cfg.domains, "rb") as fh:
                here = fh.read()
            if hashlib.sha256(here).hexdigest() == sha256:
                diff = peermod.compare(
                    self.cfg.domains, here.decode("utf-8", "surrogateescape"),
                    self.cfg.display_name, self.cfg.peer_name)
                if diff["same_file"]:
                    diff["compared_at"] = time.time()
                    self.note_diff(diff)
                    self.comparisons.worked(self._peer_args(), diff, True)
                    return
        except (OSError, peermod.PeerError) as exc:
            print(f"could not read the list after a change: {exc}",
                  flush=True)
        # Another one than this server's: the next look tells how.
        self.comparisons.outdated(self._peer_args())
        self._compare_due = True

    def note_split(self, plan: dom.Plan, peer_state: str) -> None:
        """"Apply to both" stopped half-way: the other server has the new
        list or may have it (`peer_state` changed or unknown), and this one
        may not. Noted at once, without asking the peer: the alert opens with
        the next status poll, and _poll_peer compares the two again until
        they are the same, which closes it."""
        cfg = self.cfg
        here = dom.parse(cfg.domains)
        new = dom.normalize_text(plan.rendered)
        changed = peer_state == "changed"
        if changed and here.normalized() == new:
            return                          # both have the new list
        theirs = (peermod.text_sha256_lines(plan.rendered) if changed
                  else (None, None))
        diff = dom.diff_lists(here.normalized(),
                              new if changed else here.normalized(),
                              cfg.display_name, cfg.peer_name)
        diff.update({
            "in_sync": False, "same_file": False,
            "my_count": len(here.normalized()),
            "their_count": len(new) if changed else None,
            "my_sha256": here.sha256, "my_lines": len(here.lines),
            "their_sha256": theirs[0], "their_lines": theirs[1],
            "compared_at": time.time(),
            "split": {"action": plan.action, "target": plan.target,
                      "peer": peer_state, "ts": time.time(),
                      "here_changed": here.sha256 != plan.file_sha256},
        })
        diff["message"] = alertmod.rule_peer_diverged(diff)[0].detail
        self.note_diff(diff)
        self.comparisons.outdated(self._peer_args())

    def _peer_carried(self) -> list:
        """That the two differ, as it was last recorded: for as long as this
        process has not compared them itself."""
        if self.last_peer_diff is not None or not (
                self.read_only or self.cfg.peer_enabled):
            return []
        # Not one about a server that is no longer the other one.
        return [f for f in alertmod.carried(self.store)
                if self.read_only or f.subject == self.cfg.peer_name]

    def _not_compared(self) -> list:
        """The two are to be compared by themselves, and that has not worked
        for a while. Shown, and told to nobody (alerts.UNTOLD)."""
        if not (self.cfg.peer_enabled and self.cfg.peer_host
                and self.compares_itself()):
            return []
        return alertmod.rule_not_compared(
            self.comparisons.trouble(
                self._peer_args(), 0.0 if self.read_only
                else time.monotonic() - self._started), self.cfg.peer_name)

    async def _poll_peer(self) -> None:
        """Somebody may have fixed a difference by hand, or made one: see
        _recheck_peer. Once at the start of a paired one in any case: a
        comparison that was due when the dashboard stopped is not known any
        more."""
        if (not self.read_only and self.cfg.peer_enabled
                and peerapi.link_of(self.cfg)):
            self._compare_due = True
        while True:
            try:
                await self._bg(self._recheck_peer)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the next one may work
                print(f"could not compare with the peer again: {exc}",
                      flush=True)
            self._peer_look = time.monotonic() + self.PEER_RECHECK_S
            await asyncio.sleep(self.PEER_RECHECK_S)

    # -- the activity log's collector, a child process -------------------
    # After an end it did not choose: 1, 5 and 15 minutes, then every hour,
    # until it has run for COLLECTOR_STEADY_S again. A capture that cannot
    # open fails the same way each time; trying every few seconds would only
    # fill the journal.
    COLLECTOR_BACKOFF_S = (60, 300, 900, 3600)
    COLLECTOR_STEADY_S = 600
    # With no network card to record on, it is looked for this often instead,
    # and the collector started once there is one.
    COLLECTOR_LOOK_S = 60
    collector_proc: asyncio.subprocess.Process | None = None
    collector_starts = 0
    # When this service started it: its status file from before that is
    # not news, and it has five minutes to write a first one.
    collector_since: float | None = None

    async def _run_collector(self) -> None:
        """Keep `smartdns-dashboard collect` running while the service
        runs. Same cgroup, so the service's limits hold for both."""
        from .activity import collector as coll
        self.collector_since = coll.service_started()
        fails = 0
        last_reason = None
        found = False                   # started because there is a card
        while True:
            started = time.monotonic()
            try:
                self.collector_proc = await asyncio.create_subprocess_exec(
                    sys.executable, "-m", "smartdns_dash", "--config",
                    self.cfg.path, "collect", stdin=asyncio.subprocess.DEVNULL)
                self.collector_starts += 1
                code = await self.collector_proc.wait()
            except asyncio.CancelledError:
                raise
            except OSError as exc:
                code = f"could not start: {exc}"
            self.collector_proc = None
            if time.monotonic() - started > self.COLLECTOR_STEADY_S:
                fails = 0
            wait = self.COLLECTOR_BACKOFF_S[
                min(fails, len(self.COLLECTOR_BACKOFF_S) - 1)]
            fails += 1
            reason, away = f"ended ({code})", False
            if code == coll.EXIT_NO_CAPTURE:
                st = coll.read_status(self.cfg) or {}
                reason = st.get("error") or "cannot open the network capture"
                # Not when it saw none again at once: then the look is wrong.
                away = st.get("away") is True and not (
                    found and time.monotonic() - started
                    < self.COLLECTOR_LOOK_S)
            elif code == coll.EXIT_NO_FOLDER:
                reason = "could not use its folder"
            coll.SERVICE["ended"] = reason
            # The reason once, then only that it is still so.
            again = ("looking for it every minute" if away else
                     f"trying again in {wait // 60} min")
            print(f"activity collector: {reason}; {again}"
                  if reason != last_reason else
                  f"activity collector: still the same; {again}", flush=True)
            last_reason = reason
            found = False
            if not away:
                await asyncio.sleep(wait)
                continue
            for _ in range(wait // self.COLLECTOR_LOOK_S):
                await asyncio.sleep(self.COLLECTOR_LOOK_S)
                found = await asyncio.to_thread(coll.is_card_back, self.cfg)
                if found:
                    break

    ACTIVITY_TIDY_S = 3600

    async def _tidy_activity(self) -> None:
        """While nothing records, what is kept still follows the settings:
        days past keep_days go, old fast days are archived, the size limit
        holds. At start (a settings change restarts) and every hour, or
        sooner while several days wait to be archived (store.Pace)."""
        from .activity import search, store
        clock = store.Clock(self.cfg.activity_dir)

        def work() -> list[dict]:
            search.low_priority()
            return store.tidy(self.cfg, pace=pace, clock=clock)
        # Its own thread: the lowest priority stays with it, not with a
        # thread of the shared pool.
        pool = ThreadPoolExecutor(1, "activity-tidy")
        loop = asyncio.get_running_loop()
        while True:
            pace = store.Pace()
            try:
                done = await loop.run_in_executor(pool, work)
                for e in (e for e in done if e["action"] == "failed"):
                    print(f"activity log: {e['day']} is left as it is: "
                          f"{e['why']}", flush=True)
                done = [e for e in done if e["action"] != "failed"]
                if done:
                    print(f"activity log: housekeeping: {len(done)} days "
                          "archived or deleted", flush=True)
            except Exception as exc:  # noqa: BLE001 - said, tried again
                print(f"activity log: housekeeping failed: "
                      f"{type(exc).__name__}: {exc}", flush=True)
            await asyncio.sleep(pace.STEADY_S if pace.more
                                else self.ACTIVITY_TIDY_S)

    async def _stop_collector(self) -> None:
        proc = self.collector_proc
        if proc is None or proc.returncode is not None:
            return
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), 15)
        except (asyncio.TimeoutError, ProcessLookupError):
            proc.kill()

    def _activity_findings(self) -> list[alertmod.Finding]:
        """The collector says how it is in its status file."""
        if not self.cfg.activity_enabled:
            return []
        from .activity import collector as coll
        st = coll.read_status(self.cfg)
        subject = "activity log"
        since = self.collector_since or 0.0
        updated = float(st.get("updated") or 0) if st else 0.0
        now = time.time()
        # A time ahead of now is from before the clock was set back.
        if updated < since <= now + 60:
            st = None                    # from before this start
        if st and st.get("state") == "stopped":
            st = None                    # it ended, and is started again
        if st and st.get("state") == "failed":
            # One condition while it lasts, whatever the retries: one event.
            err = str(st.get("error") or "")[:300]
            again = i18n.M(
                "The network card is looked for every minute",
                "هر دقیقه دنبال کارت شبکه می‌گردد") if (
                st.get("away") is True) else i18n.M(
                "The dashboard tries again after 1, 5 and 15 minutes, then "
                "every hour",
                "داشبورد پس از ۱، ۵ و ۱۵ دقیقه و بعد هر ساعت دوباره امتحان "
                "می‌کند")
            return [alertmod.Finding(
                "activity:capture", "activity", "critical", subject,
                i18n.M(f"The activity log is on but records nothing: {err}. "
                       f"{again['en']}; `smartdns-dashboard activity status` "
                       "shows the same.",
                       f"گزارش فعالیت روشن است اما چیزی ثبت نمی‌کند: {err}. "
                       f"{again['fa']}؛ `smartdns-dashboard activity status` "
                       "هم همین را نشان می‌دهد."),
                short=i18n.M("cannot open the network capture",
                             "ضبط شبکه باز نمی‌شود"))]
        if not st or not -60 <= now - updated <= 300:
            # Nothing new about what was wrong before: that stands.
            before = alertmod.recorded(
                self.store, lambda ev: ev["kind"] == "activity")
            if any(-60 <= now - t <= 300 for t in (updated, since)):
                return before            # starting: not five minutes yet
            return [f for f in before if f.fingerprint != "activity:collector"
                    ] + [alertmod.Finding(
                "activity:collector", "activity", "warning", subject,
                i18n.M("The activity log is on, but its collector has not "
                       "reported for five minutes: nothing is being "
                       "recorded. See the service's journal.",
                       "گزارش فعالیت روشن است، اما جمع‌کنندهٔ آن پنج دقیقه است "
                       "خبری نداده: چیزی ثبت نمی‌شود. ژورنال سرویس را ببین."))]
        d = st.get("disk") or {}
        if st.get("state") == "capped" and d.get("why") == "limit":
            gb = (d.get("max_bytes") or 0) / (1 << 30)
            return [alertmod.Finding(
                "activity:capped", "activity", "critical", subject,
                i18n.M(f"The activity log stopped recording: it reached its "
                       f"size limit ({gb:.1f} GB) with only fast-search days "
                       "left, which are never deleted to make room"
                       + (", or it is set to stop at the limit" if
                          self.cfg.activity_at_limit == "stop" else "")
                       + ". Raise the limit or keep fewer fast-search days "
                       "in Logs → Settings.",
                       f"گزارش فعالیت دیگر ثبت نمی‌کند: به حد اندازه‌اش "
                       f"({i18n.fa(round(gb, 1))} گیگابایت) رسیده و فقط روزهای "
                       "جست‌وجوی سریع مانده‌اند که هیچ‌وقت برای جا باز کردن پاک "
                       "نمی‌شوند"
                       + ("، یا تنظیم شده که در حد متوقف شود" if
                          self.cfg.activity_at_limit == "stop" else "")
                       + ". حد را بالا ببر یا روزهای جست‌وجوی سریع را کم کن: "
                       "لاگ‌ها ← تنظیمات."),
                short=i18n.M("stopped at its size limit",
                             "در حد اندازه متوقف شد"))]
        if st.get("state") == "capped":
            return [alertmod.Finding(
                "activity:capped", "activity", "critical", subject,
                i18n.M(f"The activity log stopped recording: the disk is "
                       f"{d.get('percent')}% full (the limit is "
                       f"{d.get('max_percent')}%). Nothing was deleted to make "
                       "room. Free some space, or raise max_disk_percent in "
                       "[activity].",
                       f"گزارش فعالیت دیگر ثبت نمی‌کند: دیسک {i18n.fa(d.get('percent'))}٪ "
                       f"پر است (حد آن {i18n.fa(d.get('max_percent'))}٪). برای جا باز "
                       "کردن چیزی پاک نشد. کمی جا آزاد کن، یا max_disk_percent "
                       "را در [activity] بالا ببر."))]
        near = d.get("near")
        if near is None and d.get("warn"):
            # A status file from before 1.9.2 does not say which.
            near = ("disk" if float(d.get("percent") or 0) >= float(
                d.get("max_percent") or 100) * 0.9 else "limit")
        if near == "limit":
            gb = (d.get("max_bytes") or 0) / (1 << 30)
            pct = round(100 * (d.get("bytes") or 0)
                        / max(1, d.get("max_bytes") or 1))
            return [alertmod.Finding(
                "activity:disk", "activity", "warning", subject,
                i18n.M(f"The activity log is at {pct}% of its size limit "
                       f"({gb:.1f} GB); it stops recording when it reaches "
                       "it. Raise the limit or keep fewer days in Logs → "
                       "Settings.",
                       f"گزارش فعالیت به {i18n.fa(pct)}٪ حد اندازه‌اش "
                       f"({i18n.fa(round(gb, 1))} گیگابایت) "
                       "رسیده؛ وقتی به آن برسد ثبت را متوقف می‌کند. حد را بالا "
                       "ببر یا روزهای کمتری نگه دار: لاگ‌ها ← تنظیمات."))]
        if near == "disk":
            return [alertmod.Finding(
                "activity:disk", "activity", "warning", subject,
                i18n.M(f"The disk is {d.get('percent')}% full; the activity "
                       f"log stops recording at {d.get('max_percent')}%.",
                       f"دیسک {i18n.fa(d.get('percent'))}٪ پر است؛ گزارش فعالیت در "
                       f"{i18n.fa(d.get('max_percent'))}٪ ثبت را متوقف می‌کند."))]
        return []

    PEER_MOVED_S = 60

    async def _poll_peer_moved(self) -> None:
        await asyncio.sleep(5)
        while True:
            try:
                await self._bg(self.tell_peer_moved)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - the next one may work
                print(f"could not tell the peer the new port: {exc}",
                      flush=True)
            await asyncio.sleep(self.PEER_MOVED_S)

    def told_path(self) -> str:
        return os.path.join(os.path.dirname(self.cfg.history_path) or ".",
                            "peer-told.json")

    def tell_peer_moved(self) -> None:
        """The other dashboard calls this one on the port it learned when
        the two paired. When this one answers on another port or scheme
        now, the other is told, over the signed API, until it has heard:
        the pairing keeps working without pairing again. Not behind a
        proxy, where the port the other server uses is the proxy's."""
        cfg = self.cfg
        link = peerapi.link_of(cfg)
        if not link or cfg.behind_proxy:
            self.peer_moved_pending = None
            return
        mine = {"port": cfg.port,
                "scheme": "https" if cfg.serving_https else "http"}
        pairing = peerapi.key_id(cfg.peer_api_secret)
        path = self.told_path()
        try:
            with open(path, encoding="utf-8") as fh:
                told = json.load(fh)
        except (OSError, ValueError):
            told = None

        def remember() -> None:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({**mine, "pairing": pairing}, fh)
            os.replace(tmp, path)

        if not isinstance(told, dict) or told.get("pairing") != pairing:
            # A new pairing: the other server learned this port in it.
            remember()
            self.peer_moved_pending = None
            return
        if (told.get("port"), told.get("scheme")) == (mine["port"],
                                                      mine["scheme"]):
            self.peer_moved_pending = None
            return
        try:
            peerapi.moved(link, mine["port"], mine["scheme"])
        except peermod.PeerError as exc:
            first = self.peer_moved_pending is None
            self.peer_moved_pending = {**mine, "since": (
                (self.peer_moved_pending or {}).get("since") or time.time()),
                "error": str(exc)[:300]}
            if first:
                self.store.audit(
                    "dashboard", "peer:tell-moved", "failed", cfg.peer_name,
                    detail=f"{cfg.peer_name} could not be told that this "
                    f"dashboard now answers on {mine['scheme']} port "
                    f"{mine['port']}: {exc}; trying again every minute")
            return
        remember()
        self.peer_moved_pending = None
        self.store.audit(
            "dashboard", "peer:tell-moved", "applied", cfg.peer_name,
            detail=f"told {cfg.peer_name} that this dashboard now answers "
            f"on {mine['scheme']} port {mine['port']}")

    def _recheck_peer(self) -> None:
        if not (self.cfg.peer_enabled and self.cfg.peer_host):
            return
        if self.compares_itself():
            self.comparisons.begin(self._peer_args())
        diff = self.last_peer_diff
        if self._compare_due or self._peer_carried() or (
                diff and diff.get("in_sync") is False) or self._hour_is_up():
            before = self.last_change
            self.peer_diff(by_itself=True)
            # Unless something was written meanwhile: then once more.
            self._compare_due = (self.last_change is not before
                                 or self.write_lock.locked())

    def _hour_is_up(self) -> bool:
        """The two are the same, as far as is known: is it time to look
        again? An edit by hand of either list is noticed this way. One
        question an hour also while the other server is down; and none where
        the two cannot be compared without anybody's help."""
        if (self._compare_of == self._peer_args()
                and time.monotonic() < self._compare_at):
            return False
        if self.write_lock.locked() or not self.compares_itself():
            return False
        try:
            ago = time.time() - os.path.getmtime(self.cfg.domains)
        except OSError:
            return False
        return not 0 <= ago < self.PEER_SETTLED_S

    def last_comparison(self) -> dict | None:
        """How the two lists compared the last time, for the pair's card;
        `ts` is None if they were not since the start, or since a change
        here. `failed`: a later try that did not work. `auto`: the last one
        that nobody asked for, over a restart too (comparisons.shown).
        `next_at`: about when the next one is. None if there is nothing of
        all this. Blocking: it reads the list."""
        now, diff, failed = time.time(), self.last_peer_diff, \
            self.peer_diff_failed
        sha = self._list_sha256()
        auto = self.comparisons.shown(self._peer_args(), sha)
        next_at = self._next_comparison()
        if not (diff or failed or auto or next_at):
            return None
        out: dict = {"ts": None}
        if diff:
            ts = float(diff.get("compared_at") or now)
            out = {"ts": ts, "age_s": comparisons.age(ts, now),
                   **comparisons.brief(diff),
                   "unknown": (diff.get("split") or {}).get("peer")
                   == "unknown",
                   # Edited by hand since: the dashboard did not see that.
                   "stale": diff.get("my_sha256", sha) != sha}
        # Always the later one: whatever compares them forgets it
        # (note_diff). By their times it would not show when the clock was
        # set back in between.
        if failed:
            out["failed"] = {**failed,
                             "age_s": comparisons.age(failed["ts"], now)}
        return {**out, "auto": auto, "next_at": next_at}

    def _list_sha256(self) -> str | None:
        try:
            with open(self.cfg.domains, "rb") as fh:
                return hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            return None

    def _next_comparison(self) -> float | None:
        """About when _recheck_peer compares the two again: the first look
        of _poll_peer after which nothing speaks against it."""
        if self.read_only or not (self.cfg.peer_enabled and self.cfg.peer_host
                                  and self.compares_itself()):
            return None
        now = time.monotonic()
        look = max(now, self._peer_look)
        wait = 0.0
        if not (self._compare_due or self._peer_carried() or (
                self.last_peer_diff or {}).get("in_sync") is False):
            if self._compare_of == self._peer_args():
                wait = self._compare_at - look
            try:
                ago = time.time() - os.path.getmtime(self.cfg.domains)
            except OSError:
                return None
            if 0 <= ago < self.PEER_SETTLED_S:
                wait = max(wait, now + self.PEER_SETTLED_S - ago - look)
        looks = max(0, math.ceil(wait / self.PEER_RECHECK_S))
        return time.time() + look - now + looks * self.PEER_RECHECK_S

    def compares_itself(self) -> bool:
        """Whether the two lists can be compared without anybody's help:
        paired, or the last test over SSH worked. Else the operator pastes
        the other list, and nothing is tried in the background."""
        return bool(peerapi.link_of(self.cfg)
                    or (self.last_peer_test() or {}).get("ok"))

    def compare_soon(self) -> None:
        """This server's list was written, and the other one's was not:
        compare the two once, in the background, so that a difference shows
        by itself. The write is over, and nothing here changes how it went:
        if the other server does not answer, _poll_peer tries again until
        it has once. From the event loop."""
        if self.read_only or not (self.cfg.peer_enabled
                                  and self.cfg.peer_host):
            return
        if (self.last_peer_diff or {}).get("in_sync"):
            self.last_peer_diff = None      # it was of the list before
        if not self.compares_itself():
            return
        self._compare_due = True

        async def run() -> None:
            try:
                await self._bg(self._recheck_peer)
            except Exception as exc:  # noqa: BLE001 - tried again later
                print("could not compare the two lists after a change here: "
                      f"{exc}", flush=True)
        self._tasks = [t for t in self._tasks if not t.done()]
        self._tasks.append(asyncio.create_task(run()))

    def with_people(self, people: users.Users) -> None:
        """What the two servers of a pair may have the same (same.py)."""
        self.same = same.Same(self.cfg, self.store, [
            sameparts.Groups(self.choices.file),
            sameparts.Accounts(people, self.choices),
            sameparts.Decisions(self.choices.file),
            sameparts.Tests(self.choices.file),
            sameparts.Bot(self.telegram),
            sameparts.System(self.names.file),
            sameparts.Limits(self.cfg, self._change_limits,
                             self._limits_must_wait, self._days_deleted),
        ], lambda: identity.clone_warning(self.cfg))

        def wrote(ids: set[str]) -> None:
            if ids & {"groups", "decisions", "tests"}:
                self.in_loop(self.first.clear)
            if "telegram" in ids:
                self.telegram.changed()
        self.same.wrote = wrote
        self.same.turn = self.turns.alone

    def _change_limits(self, changes: list, by: str) -> None:
        with self.trial.lock:
            if self.turns.running():            # begun in this moment
                raise sameparts.Later
            self.trial.change(changes, f"{by or '?'} on {self.cfg.peer_name}")

    def _limits_must_wait(self) -> bool:
        """The dashboard starts again with new limits: not in the middle of
        something."""
        return bool(self.trial.restart is None or self.trial.state()
                    or self.write_lock.locked() or self.turns.running()
                    or self.updating())

    def _days_deleted(self, new: Config) -> int:
        from .activity import control
        from .activity.store import Policy
        if not self.cfg.activity_enabled:
            return 0
        return len(control.preview(self.cfg, Policy.of(new))["delete_now"])

    def start_writing(self, theirs: bool = False) -> Msg | None:
        """Take the write lock, or say why not. An update restarts the
        dashboard, which must not cut off a change of the list halfway.
        `theirs`: the other server writes here, whose turn it may be."""
        if not theirs and (busy := self.turns.blocked()
                           or self.turns.running()):
            return busy
        if not self.write_lock.acquire(blocking=False):
            return i18n.M("Another change is already running.",
                          "تغییر دیگری در حال اجراست.")
        if busy := self.updating():
            self.write_lock.release()
            return busy
        return None

    def updating(self) -> Msg | None:
        """An update runs: nothing may restart the dashboard now, nor be cut
        off by its restart. Blocking for a moment."""
        run = update.last_run(self.cfg)
        if not (run and run["running"]):
            return None
        return i18n.M("The dashboard is being updated. Try again in a "
                      "minute.", "داشبورد در حال به‌روزرسانی است. یک "
                      "دقیقهٔ دیگر دوباره امتحان کن.")

    def check_peer(self, force: bool = False) -> dict:
        """Can a change be applied to both servers? The last answer, or a new
        test if that is too old: through the signed API when the two are
        paired, else over SSH."""
        if not (self.cfg.peer_enabled and self.cfg.peer_host):
            return {"ok": False, "ssh": False, "version": None, "ts": None,
                    "method": "none", "reason": i18n.PEER_NOT_SET}
        with self._peer_lock:
            args, last = self._peer_args(), self.peer_test
            if (force or last is None or last["args"] != args
                    or time.time() - last["ts"] > self.PEER_TEST_S
                    or not last["ok"]):
                link = peerapi.link_of(self.cfg)
                got = (peerapi.test(link) if link else
                       {**peermod.test(*self._ssh_args()), "method": "ssh"})
                last = {**got, "args": args, "ts": time.time()}
                self.peer_test = last
                self.keep_peer_test(last)
        return self._shown_test(last)

    @staticmethod
    def _shown_test(test: dict) -> dict:
        """With its age: the browser's clock may be another."""
        return {**{k: v for k, v in test.items() if k != "args"},
                "restarts_always": peerapi.restarts_always(test),
                "age_s": max(0.0, time.time() - test["ts"])}

    def last_peer_test(self) -> dict | None:
        """Without connecting. None if this peer was never tested. The last
        one may be from before a restart: it is there to be shown, and
        check_peer does not take it for a test of its own."""
        now, args = time.time(), self._peer_args()
        for last in (self.peer_test, self._peer_test_kept):
            # One of the future: the clock was set back, so it has no age.
            if last and last["args"] == args and last["ts"] < now + 60:
                return self._shown_test(last)
        return None

    def peer_test_path(self) -> str:
        return os.path.join(os.path.dirname(self.cfg.history_path) or ".",
                            "peer-test.json")

    def _read_peer_test(self) -> dict | None:
        try:
            with open(self.peer_test_path(), encoding="utf-8") as fh:
                got = json.load(fh)
            return {**got, "ok": got["ok"] is True, "ts": float(got["ts"]),
                    "args": tuple(got["args"])}
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def keep_peer_test(self, test: dict) -> None:
        """Remember how the last test of the other server went, and of which
        one it was. Blocking; a file that cannot be written is no matter."""
        self._peer_test_kept = test
        if self.read_only:
            return
        path = self.peer_test_path()
        try:
            fd = os.open(path + ".tmp",
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with open(fd, "w", encoding="utf-8") as fh:
                json.dump(test, fh)
            os.replace(path + ".tmp", path)
        except OSError as exc:
            print(f"could not keep the last test of the other server in "
                  f"{path}: {exc}", flush=True)

    def peer_paired(self, version: str) -> None:
        """This server said hello to the other one, which answered, signed
        with the secret the two share from now on: that is what a test does,
        so it is shown as one. "Apply to both" still tests for itself."""
        ok = peermod.version_tuple(version) >= peermod.version_tuple(
            peerapi.MIN_VERSION)
        if ok:
            self.keep_peer_test({
                "ok": True, "ssh": False, "method": "api",
                "version": version, "reason": None, "identity": None,
                "args": self._peer_args(), "ts": time.time()})

    # -- settings ------------------------------------------------------
    def in_loop(self, call: Callable[[], None]) -> None:
        """The streams belong to the event loop; the settings are changed in
        a thread."""
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(call)
        else:
            call()

    def _if_running(self, call: Callable[[], None]) -> None:
        """What starts a task. Before the server runs and after it nobody is
        connected; a task made then is never run, or cannot be made at all."""
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(call)

    def _settings_changed(self) -> None:
        if self.last_peer_test() is None:
            self.peer_test = self.last_peer_diff = None
        if self._compare_of not in (None, self._peer_args()):
            self.peer_diff_failed = None        # it was another one
        self.comparisons.drop_other(
            self._peer_args() if self.cfg.peer_enabled and self.cfg.peer_host
            else ())
        # A stream that is open already does not ask again who may connect.
        self.in_loop(self.broadcaster.end_all)
        self._if_running(self._ping_changed)

    def _note_update(self) -> None:
        """How an update ended: the process that started it is gone."""
        with self._noting:      # two at once would both find it not noted yet
            for run in update.finished_and_not_noted(self.cfg):
                self.store.audit(
                    run["by"], "update",
                    "applied" if run["result"] == "ok" else run["result"],
                    run["version"],
                    detail=run["error"] or f"from {run['from']}",
                    now=run["updated"])

    def trial_decided(self, trial: dict, outcome: str, by: str) -> None:
        """Kept or undone by somebody: every open tab is told."""
        self.last_trial = {"id": trial["id"], "outcome": outcome, "by": by,
                           "ts": time.time()}
        info = dict(self.last_trial)
        self._if_running(lambda: asyncio.ensure_future(
            self.broadcaster.publish("trial", info)))

    def trial_ended(self, trial: dict) -> None:
        """The old config is back: nobody confirmed the change in time, or
        the new one did not start or load (`reason`)."""
        why = trial.get("reason") or "not confirmed in time"
        self.trial_decided(trial, "reverted", "dashboard")
        print(f"settings change by {trial['by']}: {why}; the old config is "
              "back", flush=True)
        self.store.audit(
            trial["by"], f"settings:{trial['what']}", "reverted",
            detail=why,
            diff=settings.describe(trial["after"], trial["before"]),
            backup=os.path.basename(trial["backup"]))

    def trial_failed(self, trial: dict, error: str) -> None:
        """The old config could not be put back. It is tried again."""
        self.store.audit(
            "dashboard", f"settings:{trial['what']}", "failed",
            detail=f"could not put the old settings back: {error}"[:2000])

    def firewall_sync(self, cfg: Config, actor: str) -> dict:
        """The ufw rules for the dashboard's port, made to fit `cfg`. Every
        rule added or removed is in the audit log."""
        rep = firewall.sync(cfg, was=self._let_in)
        self._let_in = firewall.partner(cfg)
        for what in rep.added:
            self.store.audit(actor, "firewall", "applied", f"allow {what}")
        for what in rep.removed:
            self.store.audit(actor, "firewall", "applied", f"remove {what}")
        for what in rep.failed:
            self.store.audit(actor, "firewall", "failed", what[:200],
                             detail=what[:2000])
        self.firewall_report = {**rep.public(), "ts": time.time()}
        return self.firewall_report

    # -- change log ----------------------------------------------------
    def record_change(self, entry: dict, here: dict | None = None,
                      action: str = "", both: bool = False,
                      of: str = "") -> None:
        """`here`: what the write of this server's own list came to, if there
        was one. For taking it back: the plain name of the `action`, whether
        the other server got the same change, and `of`, what an undo took
        back."""
        entry["ts"] = time.time()
        if here:
            self.last_written.keep({
                "action": action or entry["action"], "both": both, "of": of,
                "target": entry["target"], "by": entry["by"]}, here,
                self.cfg.domains)
            here.pop("wrote", None)
        if here and dom.reached_services(here):
            self.restarted_at = entry["ts"]
        self.change_log.appendleft(entry)
        self.last_change = entry
        if self.after_change:
            self.after_change()
