"""Persistent diagnostic history, in SQLite.

WHAT THIS IS NOT
================
**This is not an accounting or billing source and must never be used as one.**

Rows here are keyed by client IP address, and client IPs change: a user gets a
new address from their ISP, another user inherits the old one, and the two are
indistinguishable from here. Traffic totals in this database therefore describe
*an address over a window of time*, not *a person*. Accounting is recorded in a
separate system that knows about accounts; this file knows about addresses.

The retention default is deliberately short for the same reason. Keeping months
of per-address totals would invite exactly the misuse this warning is trying to
prevent, and would not become more accurate with age.

WHAT THIS IS FOR
================
Four things that were previously lost on every restart:

* **events** - service went down, config went stale, the origin-NONE rate
  spiked, the two servers diverged. So you can answer "when did this start?"
* **audit** - who attempted which change, what the guards said, what happened.
* **domain registry** - when each name was first and last seen, and whether it
  went upstream. The dnsdist ring only holds the recent past, so a name's
  apparent first-seen time otherwise walks forward as entries age out.
* **traffic rollups** - per-client and per-SNI byte totals in fixed buckets,
  for the charts. Aggregated on write; individual connections are never stored.

Design notes: one file, WAL mode, no ORM. Writes, and the reads that go with
them, go through one connection and a single lock because SQLite allows one
writer and the pollers are threaded. The long reads for charts and lists use a
second connection that only reads: in WAL mode it sees what is committed and
never waits for the writer, nor the writer for it. A question of another system
that may take long has a connection to itself, and can be stopped (reading()).
Every other method tolerates the database being unavailable - a broken history
file must never take the dashboard down with it.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import os
import pathlib
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from .resources import FIELDS, TRUST_S, ClockGuard

SCHEMA_VERSION = 1

# Bucket width for traffic rollups. Five minutes keeps a day of history for a
# busy client in a few hundred rows.
BUCKET_SECONDS = 300

DISCLAIMER = (
    "Diagnostic history only. Keyed by IP address, and addresses change hands - "
    "this is not an accounting or billing source."
)

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Detected conditions. `fingerprint` collapses a continuing condition into one
-- open row so a service that is down for an hour is one event, not 240.
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    kind        TEXT NOT NULL,
    severity    TEXT NOT NULL,
    subject     TEXT NOT NULL DEFAULT '',
    detail_en   TEXT NOT NULL DEFAULT '',
    detail_fa   TEXT NOT NULL DEFAULT '',
    started_at  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    resolved_at REAL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    notified_at REAL,
    acked_at    REAL,
    parts       TEXT NOT NULL DEFAULT '[]',
    resolved_notified_at REAL,
    observed    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS events_open
    ON events(resolved_at, fingerprint);
CREATE INDEX IF NOT EXISTS events_time ON events(started_at DESC);

-- What people wrote down about a problem (1.10.3). It belongs to the
-- fingerprint, so that it is there again when the same thing returns, and
-- `started_at` says of which time it was. An older version leaves it alone.
CREATE TABLE IF NOT EXISTS problem_notes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    started_at  REAL NOT NULL,
    ts          REAL NOT NULL,
    author      TEXT NOT NULL,
    text        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS problem_notes_of
    ON problem_notes(fingerprint, ts);

-- Every attempt to change something, successful or not.
CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    actor      TEXT NOT NULL,
    actor_ip   TEXT NOT NULL DEFAULT '',
    action     TEXT NOT NULL,
    target     TEXT NOT NULL DEFAULT '',
    outcome    TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    diff       TEXT NOT NULL DEFAULT '',
    backup     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS audit_time ON audit(ts DESC);

-- One row per hostname ever observed. Survives restarts, unlike the ring.
CREATE TABLE IF NOT EXISTS domain_registry (
    name         TEXT PRIMARY KEY,
    first_seen   REAL NOT NULL,
    last_seen    REAL NOT NULL,
    times_seen   INTEGER NOT NULL DEFAULT 1,
    went_upstream INTEGER NOT NULL DEFAULT 0,
    was_proxied  INTEGER NOT NULL DEFAULT 0,
    last_client  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS domain_last ON domain_registry(last_seen DESC);

-- One row per start of a watched service's main process. `restart` is 0 for
-- the first one we ever saw: nothing is known to have run before it.
CREATE TABLE IF NOT EXISTS service_starts (
    unit       TEXT NOT NULL,
    start_key  TEXT NOT NULL,
    started_at REAL NOT NULL,
    restart    INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (unit, start_key)
);

-- Aggregated traffic. NOT per-connection: buckets only.
CREATE TABLE IF NOT EXISTS traffic (
    bucket      INTEGER NOT NULL,
    client_ip   TEXT NOT NULL,
    conns       INTEGER NOT NULL DEFAULT 0,
    problems    INTEGER NOT NULL DEFAULT 0,
    from_origin INTEGER NOT NULL DEFAULT 0,
    to_origin   INTEGER NOT NULL DEFAULT 0,
    -- Opened and never used, and in none of the other numbers. Since 1.14.1.
    unused      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, client_ip)
);
CREATE INDEX IF NOT EXISTS traffic_bucket ON traffic(bucket DESC);
-- One client over a long window: without it, every row of the window.
CREATE INDEX IF NOT EXISTS traffic_client ON traffic(client_ip, bucket);

CREATE TABLE IF NOT EXISTS sni_traffic (
    bucket      INTEGER NOT NULL,
    sni         TEXT NOT NULL,
    conns       INTEGER NOT NULL DEFAULT 0,
    problems    INTEGER NOT NULL DEFAULT 0,
    from_origin INTEGER NOT NULL DEFAULT 0,
    to_origin   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, sni)
);
CREATE INDEX IF NOT EXISTS sni_bucket ON sni_traffic(bucket DESC);

-- The last result of each health check, as JSON. Also what `status` reads: it
-- never runs a check itself.
CREATE TABLE IF NOT EXISTS health_checks (
    id     TEXT PRIMARY KEY,
    ran_at REAL NOT NULL,
    result TEXT NOT NULL
);

-- What the server and the dashboard used: each minute for a day, then each
-- five minutes for a week. The columns are resources.FIELDS.
CREATE TABLE IF NOT EXISTS samples (ts INTEGER PRIMARY KEY, @FIELDS@);
CREATE TABLE IF NOT EXISTS samples_5m (ts INTEGER PRIMARY KEY, @FIELDS@);
-- An average hides a peak, so the highest of each day is kept beside it.
CREATE TABLE IF NOT EXISTS sample_peaks (
    day   INTEGER NOT NULL,
    field TEXT NOT NULL,
    value REAL NOT NULL,
    ts    INTEGER NOT NULL,
    PRIMARY KEY (day, field)
);

-- Ping (1.9.0): one row per target and minute, with every answer of that
-- minute as two bytes. See ping.py. An older version leaves both alone.
CREATE TABLE IF NOT EXISTS ping_targets (
    id  INTEGER PRIMARY KEY,
    key TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS ping_minutes (
    target INTEGER NOT NULL,
    ts     INTEGER NOT NULL,
    rtts   BLOB NOT NULL,
    PRIMARY KEY (target, ts)
) WITHOUT ROWID;

-- The tests of the games (1.16.0): each run, and how long its steps took.
-- `failed` is 0 or the number of the step (gametests.STEPS). An older version
-- leaves it alone.
CREATE TABLE IF NOT EXISTS game_tests (
    test   TEXT NOT NULL,
    ts     INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    dns    REAL,
    proxy  REAL,
    far    REAL,
    PRIMARY KEY (test, ts)
) WITHOUT ROWID;
""".replace("@FIELDS@", ", ".join(f"{f} REAL" for f in FIELDS))

# The dashboard's own runs are rows of service_starts too, under a name that
# is no unit's, so nothing that counts restarts looks at them. `start_key` is
# when the run began, `started_at` when it was last alive (prune() goes by
# that), and `restart` 1 if nothing was measured since the run before it.
RUNS = "@dashboard"
RUNS_KEPT = 500                 # if it ever starts again and again
ALIVE_S = 70                    # noted at least so often, see note_alive()
# Any restart of the service takes longer than this, and costs the charts a
# sample or two: each one is marked. Shorter is no pause but two clock reads.
PAUSE_LEAST_S = 2
CLOCK_STEP_S = 60               # the clock was set, by more than this
# How far the proxy's logs are counted (MultiTailer.state), written with the
# counts, in one transaction; and of which runs what was logged in the pause
# before them was counted afterwards: {start_key: from when on (0: all)}.
LOG_POSITION = "log_position"
READ_BACK = "traffic_read_back"
# Of the traffic before this time some was thrown away, for its age.
THROWN_AWAY = "traffic_thrown_away"
# From this time on connections that were opened and never used are counted
# apart. Not there: since the first row.
UNUSED_SINCE = "traffic_unused_since"

# What fails now and then (a locked file, a full disk that was cleared) is said
# in the journal; the history is called unreadable once the same thing has
# failed so often in a row, and until it works again or is not tried any more.
FAILS_IN_A_ROW = 2
FAILED_KEPT_S = 2 * 3600        # more than the hour between two prunes
FAILED_SHORT_S = 600            # of what does not say when it works again

MINUTES_KEPT_S = 86400
NOTES_KEPT = 50                 # of one kind of problem
SAMPLES_KEPT_S = 7 * 86400


def _text(value: Any) -> Any:
    """A string SQLite can store. Bytes of a list that are not UTF-8 come as
    surrogates, which it refuses; they become a question mark."""
    if isinstance(value, str):
        try:
            return value.encode("utf-8", "surrogateescape").decode("utf-8",
                                                                   "replace")
        except UnicodeEncodeError:              # not from a file at all
            return value.encode("utf-8", "replace").decode("utf-8")
    return value


def _events(rows: list[dict]) -> list[dict]:
    """`status` may open a file from before there were parts."""
    return [{**{k: v for k, v in r.items() if k != "told_as"},
             "parts": json.loads(r.get("parts") or "[]"),
             "worst": json.loads(r.get("worst") or "[]")} for r in rows]


WORST_KEPT = 12         # of one event


def worst_of(kept: list[dict], parts: list[dict], now: float) -> list[dict]:
    """The worst that was measured in an event: for each part and kind of
    number the highest {key, of, value, said, at}."""
    out = {(w["key"], w["of"]): w for w in kept}
    for p in parts:
        peak = p.get("peak")
        if not peak:
            continue
        which = (p["key"], peak["of"])
        if which not in out or peak["value"] > out[which]["value"]:
            out[which] = {"key": p["key"], **peak, "at": now}
    return list(out.values())[-WORST_KEPT:]


_RANK = ("info", "warning", "critical").index


def graded(ev: dict) -> dict:
    """What of an event decides whether it got worse."""
    return {"severity": ev["severity"], "parts": {
        p["key"]: [p["severity"], p.get("grade")] for p in ev["parts"]}}


def worse_than(was: dict, now: dict) -> bool:
    """Of two such: more severe, one more part, or a part with a `grade` that
    is worse in severity, or in its grade at the same severity."""
    def part(key: str, severity: str, grade: int | None) -> bool:
        if key not in was["parts"]:
            return True
        before, its = was["parts"][key]
        return bool(grade and its is not None and
                    (_RANK(severity), grade) > (_RANK(before), its))
    return (_RANK(now["severity"]) > _RANK(was["severity"])
            or any(part(k, *p) for k, p in now["parts"].items()))


def _what(sql: str) -> str:
    """What a statement does, to know the next one like it: "INSERT audit"."""
    table = re.search(r"\b(?:INTO|UPDATE|FROM)\s+(\w+)", sql, re.I)
    return f"{sql.split(None, 1)[0]} {table[1] if table else ''}".strip()


def _last_true(ev: dict) -> float:
    """When an event ended, or was last seen."""
    return ev["resolved_at"] or ev["last_seen"]


def _step_after(ts: float) -> int:
    """The first step of the traffic that is wholly after `ts`."""
    return int(-(-ts // BUCKET_SECONDS)) * BUCKET_SECONDS


def changed_at(event: dict) -> float:
    """When it began, got worse, ended or was acknowledged, whichever was
    last."""
    return float(max(event["started_at"], event["resolved_at"] or 0,
                     event["acked_at"] or 0, event.get("worse_at") or 0))


# What a read in reading() is done with.
Read = Callable[..., list[dict]]


class Unreadable(Exception):
    """There is no history, or it cannot be read now."""


class Stopped(Exception):
    """Whoever asked does not want the answer any more."""


class Store:
    """SQLite-backed history. Every method is failure-tolerant by design."""

    UNWRITTEN_MAX = 200
    NOT_IN_FILE = 10 ** 15      # the ids of events from here on: _change()
    _new_ids = itertools.count(NOT_IN_FILE)

    # Left by _open(): there is no history at all then.
    _broken: str | None = None

    def __init__(self, path: str, retention_days: int = 14,
                 enabled: bool = True, read_only: bool = False):
        self.path = path
        self.retention_days = max(1, int(retention_days))
        self.enabled = bool(enabled) and bool(path)
        self._missed = threading.local()
        self.audits = 0         # written since the start: something was done
        # What does not work: (times in a row, until when that is news
        # (monotonic), why).
        self._failed: dict[str, tuple[int, float, str]] = {}
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        # Only reads, beside the writer. None: they share `_conn`.
        self._rlock = threading.Lock()
        self._rconn: sqlite3.Connection | None = None
        self._last_prune = float("-inf")        # monotonic
        self.clock = ClockGuard()
        # This run, if it is noted: when it began, and the clock and the
        # monotonic time when it was last noted.
        self._run: tuple[float, float, float] | None = None
        # The connections counted in each of the newest buckets, from the
        # first of them on (_traffic_mark).
        self._newest: tuple[int, dict[int, int]] | None = None
        self._unwritten: dict[int, dict] = {}       # see _change()
        self._written_as: dict[int, int] = {}       # the id it has now
        if self.enabled:
            self._open_read_only() if read_only else self._open()

    # -- what does not work --------------------------------------------
    @property
    def error(self) -> str | None:
        """Why the history cannot be read or written now, if that lasts."""
        if self._broken:
            return self._broken
        now = time.monotonic()
        return next((why for n, until, why in list(self._failed.values())
                     if n >= FAILS_IN_A_ROW and now < until), None)

    @error.setter
    def error(self, why: str | None) -> None:
        if why:
            self._fails("a statement", why, FAILED_SHORT_S)

    def _fails(self, what: str, why: object,
               kept: float = FAILED_KEPT_S) -> None:
        self._missed.n = self.unread() + 1
        now = time.monotonic()
        n, until, _ = self._failed.get(what, (0, now, ""))
        n = n + 1 if now < until else 1
        self._failed[what] = (n, now + kept, str(why))
        if n == 1:
            print(f"history: {what}: {why}", flush=True)

    def unread(self) -> int:
        """How often this thread got nothing where there may be something:
        what it adds up meanwhile is not all."""
        return getattr(self._missed, "n", 0)

    def _works(self, what: str) -> None:
        self._failed.pop(what, None)

    # -- lifecycle -----------------------------------------------------
    def _open(self) -> None:
        try:
            d = os.path.dirname(self.path)
            if d:
                os.makedirs(d, mode=0o700, exist_ok=True)
            conn = sqlite3.connect(self.path, check_same_thread=False,
                                   timeout=5.0)
            conn.row_factory = sqlite3.Row
            conn.executescript(_SCHEMA)
            # New in 1.5.1. With a default, so that an update that fails and
            # goes back to the version before can still write here.
            have = {r["name"] for r in conn.execute(
                "PRAGMA table_info(events)")}
            if "parts" not in have:
                conn.execute("ALTER TABLE events ADD COLUMN "
                             "parts TEXT NOT NULL DEFAULT '[]'")
            # A field added by a later version: its rows can still be written
            # here, and after going back, an older version's rows as well,
            # because every statement names its columns.
            for table in ("samples", "samples_5m"):
                cols = {r["name"] for r in conn.execute(
                    f"PRAGMA table_info({table})")}
                for f in FIELDS:
                    if f not in cols:
                        conn.execute(
                            f"ALTER TABLE {table} ADD COLUMN {f} REAL")
            # New in 1.14.1. Of the rows before it nobody can tell which of
            # the failed connections were only never used: they stay as they
            # are, and the page says from when on it is known.
            if "unused" not in {r["name"] for r in conn.execute(
                    "PRAGMA table_info(traffic)")}:
                conn.execute("ALTER TABLE traffic ADD COLUMN "
                             "unused INTEGER NOT NULL DEFAULT 0")
                if conn.execute("SELECT 1 FROM traffic LIMIT 1").fetchone():
                    conn.execute(
                        "INSERT OR REPLACE INTO meta(key, value) "
                        "VALUES (?, ?)", (UNUSED_SINCE, str(time.time())))
            # New in 1.5.3: what the source looked at when it last found it.
            if "observed" not in have:
                conn.execute("ALTER TABLE events ADD COLUMN "
                             "observed TEXT NOT NULL DEFAULT ''")
            # New in 1.10.2: when it was last told again, for being worse.
            if "worse_at" not in have:
                conn.execute("ALTER TABLE events ADD COLUMN worse_at REAL")
            # New in 1.10.3: how it was when it was told, if it got worse
            # since and that is not told yet.
            if "told_as" not in have:
                conn.execute("ALTER TABLE events ADD COLUMN told_as TEXT")
            # New in 1.13.0: the worst that was measured while it lasted.
            if "worst" not in have:
                conn.execute("ALTER TABLE events ADD COLUMN worst TEXT")
            # New in 1.5.2. What ended before it was there is not news.
            if "resolved_notified_at" not in have:
                conn.execute("ALTER TABLE events ADD COLUMN "
                             "resolved_notified_at REAL")
                conn.execute("UPDATE events SET resolved_notified_at = "
                             "resolved_at WHERE resolved_at IS NOT NULL")
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                ("schema_version", str(SCHEMA_VERSION)))
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                ("disclaimer", DISCLAIMER))
            conn.commit()
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            self._conn = conn
        except (sqlite3.Error, OSError) as exc:
            self.enabled = False
            self._broken = f"{self.path}: {exc}"
            return
        try:
            rconn = sqlite3.connect(self.path, check_same_thread=False,
                                    timeout=5.0)
            rconn.row_factory = sqlite3.Row
            rconn.execute("PRAGMA query_only = ON")
            self._rconn = rconn
        except sqlite3.Error:
            pass                    # the reads wait for the writer then

    def _open_read_only(self) -> None:
        """For a command that runs beside the service: it must not create the
        database, change it or hold it up."""
        try:
            self._conn = sqlite3.connect(
                pathlib.Path(self.path).absolute().as_uri() + "?mode=ro",
                uri=True, check_same_thread=False, timeout=5.0)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("SELECT 1 FROM meta LIMIT 1")
        except (sqlite3.Error, OSError) as exc:
            self.enabled = False
            self._broken = f"{self.path}: {exc}"

    def close(self) -> None:
        with self._rlock:
            if self._rconn is not None:
                try:
                    self._rconn.close()
                except sqlite3.Error:
                    pass
                self._rconn = None
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.commit()
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None

    def _exec(self, sql: str, params: tuple = (), commit: bool = True):
        """Run a statement. Returns the cursor, or None if unavailable."""
        if not self.enabled or self._conn is None:
            return None
        try:
            with self._lock:
                cur = self._conn.execute(sql, params)
                if commit:
                    self._conn.commit()
            self._works(_what(sql))
            return cur
        except (sqlite3.Error, ValueError) as exc:  # also UnicodeEncodeError
            self._fails(_what(sql), exc)
            return None

    def _query(self, sql: str, params: tuple = (),
               strict: bool = False) -> list[dict]:
        """`strict`: Unreadable, where else nothing is what was found."""
        if not self.enabled or self._conn is None:
            if self._broken:
                self._missed.n = self.unread() + 1
            if strict:
                raise Unreadable
            return []
        try:
            with self._lock:
                rows = self._conn.execute(sql, params).fetchall()
            self._works(_what(sql))
            return [dict(r) for r in rows]
        except (sqlite3.Error, ValueError) as exc:
            self._fails(_what(sql), exc)
            if strict:
                raise Unreadable from None
            return []

    def _read(self, sql: str, params: tuple = ()) -> list[dict]:
        """A read that may take long, on the connection that only reads: the
        writer, and with it the live feed, does not wait for it."""
        if self._rconn is None:
            return self._query(sql, params)
        try:
            with self._rlock:
                rows = self._rconn.execute(sql, params).fetchall()
            self._works(_what(sql))
            return [dict(r) for r in rows]
        except (sqlite3.Error, ValueError) as exc:
            self._fails(_what(sql), exc)
            return []

    @contextlib.contextmanager
    def reading(self, stop: Callable[[], bool] = lambda: False
                ) -> Iterator[Read]:
        """A connection for one question, as `read(sql, params)`: nobody
        waits for it, and it ends soon after `stop()` is true. Unlike all the
        others it says when there is no answer: Unreadable, or Stopped."""
        with self._question(stop) as each:
            yield lambda sql, params=(): [dict(r) for r in each(sql, params)]

    @contextlib.contextmanager
    def aside(self) -> Iterator[Read]:
        """_read() on a connection of its own, for what takes seconds: what
        is quick, and the alert rules, do not wait for it."""
        with contextlib.ExitStack() as stack:
            try:
                read = stack.enter_context(self.reading())
            except Unreadable:
                yield self._read
                return

            def each(sql: str, params: tuple = ()) -> list[dict]:
                try:
                    return read(sql, params)
                except Unreadable:
                    return []
            yield each

    @contextlib.contextmanager
    def _question(self, stop: Callable[[], bool]
                  ) -> Iterator[Callable[..., Iterator[sqlite3.Row]]]:
        """reading(), one row after the other."""
        if not self.enabled:
            raise Unreadable(self._broken or "")
        try:
            conn = sqlite3.connect(
                pathlib.Path(self.path).absolute().as_uri() + "?mode=ro",
                uri=True, check_same_thread=False, timeout=5.0)
        except (sqlite3.Error, OSError) as exc:
            raise Unreadable(str(exc)) from None
        conn.row_factory = sqlite3.Row
        conn.set_progress_handler(stop, 20000)

        def each(sql: str, params: tuple = ()) -> Iterator[sqlite3.Row]:
            try:
                yield from conn.execute(sql, params)
                self._works(_what(sql))
            except sqlite3.Error as exc:
                if stop():
                    raise Stopped from None
                self._fails(_what(sql), exc)
                raise Unreadable(str(exc)) from None
        try:
            yield each
        finally:
            conn.close()

    @contextlib.contextmanager
    def each_name(self, t0: float, t1: float, stop: Callable[[], bool]
                  ) -> Iterator[Iterator[tuple]]:
        """The data per name and step, one row after the other: a week has
        more of them than belong into memory. Like reading()."""
        with self._question(stop) as each:
            yield each(
                "SELECT bucket, sni, conns, problems, from_origin, to_origin "
                "FROM sni_traffic WHERE bucket >= ? AND bucket < ?",
                (int(t0 // BUCKET_SECONDS * BUCKET_SECONDS), t1))

    @staticmethod
    def name_totals(read: Read, t0: float) -> list[dict]:
        """Every name since then, with its connections and data."""
        return read(
            "SELECT sni, SUM(conns) AS conns, SUM(problems) AS problems, "
            "SUM(from_origin) AS from_origin, SUM(to_origin) AS to_origin "
            "FROM sni_traffic WHERE bucket >= ? GROUP BY sni",
            (int(t0 // BUCKET_SECONDS * BUCKET_SECONDS),))

    # -- events --------------------------------------------------------
    def _change(self, event_id: int, new: dict | None = None, **to) -> bool:
        """Change an event, or write a `new` one.

        What cannot be written, on a full disk, is kept in memory: every read
        of the events answers with it, so that each is still told, and told
        once, and it is tried again. A new event has an id of its own until
        it is in the file. False if it is not even known which event it is.
        """
        if not self.enabled and not self._broken:       # no history is wanted
            return False
        kept = self._unwritten.get(event_id, new)
        is_new = event_id >= self.NOT_IN_FILE
        if is_new and kept is None:       # it has another id by now
            return False
        ev = {**(kept or {}), **to}
        cols = [c for c in ev if c != "id"]
        values = tuple(ev[c] for c in cols)
        if is_new:
            cur = self._exec(
                f"INSERT INTO events({', '.join(cols)}) "
                f"VALUES ({', '.join('?' * len(cols))})", values)
        else:
            cur = self._exec(
                f"UPDATE events SET {', '.join(f'{c} = ?' for c in cols)} "
                "WHERE id = ?", (*values, event_id))
        if cur is not None:
            if self._unwritten.pop(event_id, None) and is_new:
                self._written_as[event_id] = cur.lastrowid
            return bool(cur.rowcount)
        if kept is None:
            row = self._query("SELECT * FROM events WHERE id = ?", (event_id,))
            if not row:
                return False
            ev = {**row[0], **to}
        self._unwritten[event_id] = {**ev, "id": event_id}
        over = [i for i, e in list(self._unwritten.items())
                if i >= self.NOT_IN_FILE and e["resolved_at"]]
        for i in over[:-self.UNWRITTEN_MAX]:
            self._unwritten.pop(i, None)
        return True

    def write_events(self) -> None:
        """Try again to write what could not be written of the events."""
        # Not all of them, if each has to wait for another program.
        until = time.monotonic() + 2
        for i in list(self._unwritten):
            if time.monotonic() < until:
                self._change(i)

    def _event_rows(self, where: str, params: tuple, which,
                    strict: bool = False) -> list[dict]:
        """The events for which `where` is true in the file, or `which` of
        what could not be written there."""
        rows = self._query(f"SELECT * FROM events {where}", params, strict)
        kept = dict(self._unwritten)
        return [r for r in rows if r["id"] not in kept] + [
            dict(e) for e in kept.values() if which(e)]

    def _open_rows(self, fingerprint: str) -> list[dict]:
        return self._event_rows(
            "WHERE fingerprint = ? AND resolved_at IS NULL", (fingerprint,),
            lambda e: e["fingerprint"] == fingerprint and not e["resolved_at"])

    def open_event(self, fingerprint: str, kind: str, severity: str,
                   subject: str = "", detail: dict | None = None,
                   now: float | None = None,
                   parts: list[dict] | None = None, seen: str = "") -> None:
        """Record that a condition is currently true.

        Called repeatedly while the condition persists; the open row is updated
        rather than duplicated, so "sniproxy is down" is one event with a
        duration, not one row per poll. A condition can have parts. If there
        is a new one, or it gets worse, it is told again like a new event, and
        nobody has acknowledged that yet. A part with a `grade` can get worse
        by itself: in severity, or at the same severity in its reason. If it
        is better again before anybody was told, there is nothing to tell.

        The `peak` of a part, a number that was measured, is kept at its
        worst for as long as the event is open.

        `seen` names what the source looked at (see alerts.Finding.seen). It
        is another occurrence only if that is another one: the poll that
        sees the result of the same hourly check again is not.
        """
        now = now or time.time()
        d = detail or {}
        parts = parts or []
        told = {"severity": severity, "subject": subject,
                "detail_en": d.get("en", ""), "detail_fa": d.get("fa", ""),
                "parts": json.dumps(parts, ensure_ascii=False),
                "last_seen": now, "observed": seen}
        rows = self._open_rows(fingerprint)
        old = _events(rows)
        worst = worst_of(old[0]["worst"] if old else [], parts, now)
        told["worst"] = json.dumps(worst, ensure_ascii=False) if worst else None
        if not old:
            self._change(next(self._new_ids), {
                **told, "fingerprint": fingerprint, "kind": kind,
                "started_at": now, "resolved_at": None, "occurrences": 1,
                "notified_at": None, "acked_at": None,
                "resolved_notified_at": None, "worse_at": None,
                "told_as": None})
            return
        first = rows[0]
        state = {"severity": severity, "parts": {
            p["key"]: [p["severity"], p.get("grade")] for p in parts}}
        known = json.loads(first.get("told_as") or "null")
        if first["notified_at"]:
            if worse_than(graded(old[0]), state):
                told.update(
                    notified_at=None, acked_at=None, worse_at=now,
                    told_as=json.dumps({**graded(old[0]), "was": {
                        k: first[k] for k in ("notified_at", "worse_at",
                                              "acked_at")}}))
        elif known and not worse_than(known, state):
            told.update({**known["was"], "told_as": None})
            told["acked_at"] = first["acked_at"] or told["acked_at"]
        elif worse_than(graded(old[0]), state):
            told.update(acked_at=None, worse_at=now)
        for ev in old:
            self._change(ev["id"], **told, occurrences=ev["occurrences"]
                         + (seen != old[0]["observed"]))

    def rename_parts(self, fingerprint: str, renamed) -> None:
        """Give the parts of these events the keys that `renamed` makes of
        theirs, open or not."""
        for ev in _events(self._query("SELECT id, parts FROM events "
                                      "WHERE fingerprint = ?",
                                      (fingerprint,))):
            parts = [{**p, "key": renamed(p["key"])} for p in ev["parts"]]
            if parts != ev["parts"]:
                self._exec("UPDATE events SET parts = ? WHERE id = ?",
                           (json.dumps(parts, ensure_ascii=False), ev["id"]))

    def close_event(self, fingerprint: str, now: float | None = None,
                    tell: bool = True, words: dict | None = None) -> bool:
        """Mark a condition as no longer true. Returns True if one was open.
        Without `tell`, nobody is told that it ended. `words`: what it says
        from now on."""
        now = now or time.time()
        to = {"resolved_at": now}
        if words:
            to.update(detail_en=words["en"], detail_fa=words["fa"])
        if not tell:
            to["resolved_notified_at"] = now
        done = [self._change(ev["id"], **to)
                for ev in self._open_rows(fingerprint)]
        return any(done)

    def event_of(self, fingerprint: str, started_at: float) -> dict | None:
        """One event, whatever its id is by now."""
        rows = _events(self._event_rows(
            "WHERE fingerprint = ? AND ABS(started_at - ?) < 0.002",
            (fingerprint, started_at),
            lambda e: e["fingerprint"] == fingerprint
            and abs(e["started_at"] - started_at) < 0.002))
        return rows[0] if rows else None

    def open_events(self, strict: bool = False) -> list[dict]:
        """`strict`: Unreadable if that is not known."""
        rank = {"critical": 0, "warning": 1}
        return _events(sorted(
            self._event_rows("WHERE resolved_at IS NULL", (),
                             lambda e: not e["resolved_at"], strict),
            key=lambda e: (rank.get(e["severity"], 2), -e["started_at"])))

    def recent_events(self, limit: int = 200,
                      since: float | None = None) -> list[dict]:
        """The newest first: those that are open, then by when they ended. A
        long one that ended just now is news, however long ago it began."""
        since, limit = since or 0, int(limit)
        return _events(sorted(
            self._event_rows(
                "WHERE COALESCE(resolved_at, last_seen) >= ? ORDER BY "
                "COALESCE(resolved_at, last_seen) DESC LIMIT ?",
                (since, limit), lambda e: _last_true(e) >= since),
            key=_last_true, reverse=True)[:limit])

    def ack_event(self, event_id: int, now: float | None = None) -> bool:
        return self._change(int(event_id), acked_at=now or time.time())

    def events_pending_notification(self) -> list[dict]:
        """Open events that no notifier has claimed yet."""
        return sorted(self._event_rows(
            "WHERE resolved_at IS NULL AND notified_at IS NULL", (),
            lambda e: not e["resolved_at"] and not e["notified_at"]),
            key=lambda e: e["started_at"])

    def mark_notified(self, event_id: int, now: float | None = None) -> bool:
        return self._change(int(event_id), notified_at=now or time.time(),
                            told_as=None)

    def events_pending_resolution(self, since: float) -> list[dict]:
        """Events that were told, if not how bad they were in the end, and
        have ended since then, but whose end
        has not been told yet. Older ones are not news any more (a version
        before 1.5.2 may have closed them)."""
        if (not self._unwritten
                and not self._has_column("events", "resolved_notified_at")):
            return []
        return sorted(self._event_rows(
            "WHERE resolved_at IS NOT NULL "
            "AND resolved_at >= ? "
            "AND COALESCE(notified_at, told_as) IS NOT NULL "
            "AND resolved_notified_at IS NULL", (since,),
            lambda e: (e["resolved_at"] or 0) >= since and e["resolved_at"]
            and (e["notified_at"] or e.get("told_as"))
            and not e["resolved_notified_at"]),
            key=lambda e: e["resolved_at"])

    def mark_resolution_notified(self, event_id: int,
                                 now: float | None = None) -> bool:
        return self._change(int(event_id),
                            resolved_notified_at=now or time.time())

    # -- notes on problems -----------------------------------------------
    def event(self, event_id: int) -> dict | None:
        """By its id, or by the one it had before it could be written."""
        event_id = self._written_as.get(event_id, event_id)
        rows = _events(self._event_rows("WHERE id = ?", (int(event_id),),
                                        lambda e: e["id"] == event_id))
        return rows[0] if rows else None

    def add_note(self, event: dict, author: str, text: str,
                 now: float | None = None) -> int | None:
        """Its id; None if it could not be written. Of one kind of problem
        the newest NOTES_KEPT stay."""
        cur = self._exec(
            "INSERT INTO problem_notes(fingerprint, started_at, ts, author, "
            "text) VALUES (?, ?, ?, ?, ?)",
            (event["fingerprint"], event["started_at"], now or time.time(),
             _text(author), _text(text)))
        if cur is None:
            return None
        self._exec(
            "DELETE FROM problem_notes WHERE fingerprint = ? AND id NOT IN "
            "(SELECT id FROM problem_notes WHERE fingerprint = ? "
            "ORDER BY ts DESC, id DESC LIMIT ?)",
            (event["fingerprint"], event["fingerprint"], NOTES_KEPT))
        return cur.lastrowid

    def drop_note(self, note_id: int) -> str | None:
        """Of which kind of problem it was; None if there is no such note.
        Unreadable if there is and it cannot be removed now."""
        rows = self._query("SELECT fingerprint FROM problem_notes "
                           "WHERE id = ?", (int(note_id),))
        cur = rows and self._exec("DELETE FROM problem_notes WHERE id = ?",
                                  (int(note_id),))
        if rows and cur is None:
            raise Unreadable("the note could not be removed")
        return rows[0]["fingerprint"] if cur and cur.rowcount else None

    def notes(self) -> dict[str, list[dict]]:
        """{fingerprint: its notes, the newest first}. There are few: they
        are typed."""
        out: dict[str, list[dict]] = {}
        for r in self._read("SELECT * FROM problem_notes "
                            "ORDER BY ts DESC, id DESC"):
            out.setdefault(r.pop("fingerprint"), []).append(r)
        return out

    # -- what happened in a time -----------------------------------------
    def events_between(self, t0: float, t1: float, limit: int) -> list[dict]:
        """Those that began or ended then, the latest first."""
        def then(ts: float | None) -> bool:
            return ts is not None and t0 <= ts <= t1
        return _events(sorted(self._event_rows(
            "WHERE started_at BETWEEN ? AND ? OR resolved_at BETWEEN ? AND ? "
            "ORDER BY started_at DESC LIMIT ?", (t0, t1, t0, t1, limit),
            lambda e: then(e["started_at"]) or then(e["resolved_at"])),
            key=lambda e: -e["started_at"])[:limit])

    def audit_between(self, t0: float, t1: float, without: tuple[str, ...],
                      limit: int) -> list[dict]:
        """The latest first, without these actions (one that ends with a
        colon: all that begin so) and without what was refused."""
        whole = [a for a in without if not a.endswith(":")]
        starts = [a for a in without if a.endswith(":")]
        return self._read(
            "SELECT * FROM audit WHERE ts BETWEEN ? AND ? "
            "AND outcome != 'refused' "
            f"AND action NOT IN ({', '.join('?' * len(whole))})"
            + " AND substr(action, 1, ?) != ?" * len(starts)
            + " ORDER BY ts DESC LIMIT ?",
            (t0, t1, *whole, *(x for a in starts for x in (len(a), a)),
             limit))

    def starts_between(self, t0: float, t1: float) -> list[dict]:
        """Of the watched services; not the first one ever seen."""
        return self._read(
            "SELECT unit, started_at FROM service_starts WHERE unit != ? AND "
            "restart = 1 AND started_at BETWEEN ? AND ? ORDER BY started_at",
            (RUNS, t0, t1))

    def _has_column(self, table: str, column: str) -> bool:
        return any(r["name"] == column for r in self._query(
            f"PRAGMA table_info({table})"))

    # -- service starts ------------------------------------------------
    def note_start(self, unit: str, key: str, started_at: float,
                   restart: bool) -> None:
        self._exec(
            "INSERT OR IGNORE INTO service_starts(unit, start_key, started_at,"
            " restart) VALUES (?, ?, ?, ?)",
            (unit, key, started_at, int(restart)))

    def _has(self, table: str) -> bool:
        """`status` opens the file read-only, maybe before the new version has
        run once and added this table."""
        return bool(self._query("SELECT 1 FROM sqlite_master WHERE name = ?",
                                (table,)))

    def service_starts(self, unit: str, since: float) -> list[dict]:
        """Starts since then, and always the newest one, oldest first."""
        if not self._has("service_starts"):
            return []
        return self._query(
            "SELECT start_key, started_at, restart FROM service_starts "
            "WHERE unit = ? AND (started_at >= ? OR started_at = (SELECT "
            "MAX(started_at) FROM service_starts WHERE unit = ?)) "
            "ORDER BY started_at", (unit, since, unit))

    # -- the dashboard's own runs --------------------------------------
    def begin_run(self) -> None:
        """The service starts. The time since the run before is a pause in
        which nothing was measured, if that run is known to be the last: a
        version before 1.9.5 noted none, and what it has left behind since
        then says that it was on."""
        if not self.enabled or self._conn is None:
            return
        now = time.time()
        # The run before this one is the last that was written, not the one
        # with the latest time: a clock that was far ahead for one run would
        # be believed until that date.
        seen = self._query("SELECT started_at AS at FROM service_starts "
                           "WHERE unit = ? ORDER BY rowid DESC LIMIT 1",
                           (RUNS,))
        last = seen[0]["at"] if seen else None
        self._judge_clock(now, last)
        known = last is not None and last <= now and not self._query(
            "SELECT 1 FROM samples WHERE ts > ?1 AND ts <= ?2 UNION ALL "
            "SELECT 1 FROM health_checks WHERE ran_at > ?1 AND ran_at <= ?2 "
            "UNION ALL SELECT 1 FROM traffic WHERE bucket > ?1 AND "
            "bucket <= ?2 UNION ALL SELECT 1 FROM ping_minutes WHERE "
            "ts > ?1 AND ts <= ?2 LIMIT 1", (last + 2 * ALIVE_S, now))
        try:
            with self._lock, self._conn:
                self._new_run(now, known)
                self._conn.execute(
                    "DELETE FROM service_starts WHERE unit = ?1 AND "
                    "start_key NOT IN (SELECT start_key FROM service_starts "
                    "WHERE unit = ?1 ORDER BY started_at DESC LIMIT ?2)",
                    (RUNS, RUNS_KEPT))
            self._works("this run")
        except sqlite3.Error as exc:
            self._fails("this run", exc)

    def _judge_clock(self, now: float, last: float | None) -> None:
        """At the start: nobody saw the clock while the dashboard was off."""
        noted = self._query("SELECT value FROM meta WHERE key = ?",
                            ("clock_jumped",))
        try:
            since = now - float(noted[0]["value"])
        except (IndexError, ValueError):
            since = TRUST_S
        if last is None or not 0 <= now - last < TRUST_S:
            # Off for longer than a day, or the clock is wrong now or was
            # wrong before. It costs nothing to delete a day later.
            self.clock.distrust()
            self._note_jump(now)
        elif 0 <= since < TRUST_S:
            self.clock.distrust(since)

    def _note_jump(self, now: float) -> None:
        self._exec("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                   ("clock_jumped", f"{now:.0f}"))

    def _new_run(self, now: float, known: bool) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO service_starts(unit, start_key, "
            "started_at, restart) VALUES (?, ?, ?, ?)",
            (RUNS, f"{now:.3f}", now, int(known)))
        self._run = (now, now, time.monotonic())

    def _alive(self) -> None:
        """In a transaction of the caller's: this run is alive now."""
        if self._run is None:
            return
        began, at, mono = self._run
        now, passed = time.time(), time.monotonic() - mono
        jump = now - at - passed
        # Set ahead, the old time stands; set back, the run ends now, or has
        # not begun yet.
        if jump <= CLOCK_STEP_S:
            self._conn.execute(
                "UPDATE service_starts SET started_at = ? "
                "WHERE unit = ? AND start_key = ?",
                (now, RUNS, f"{began:.3f}"))
        if jump < -CLOCK_STEP_S:
            self._conn.execute(
                "DELETE FROM service_starts WHERE unit = ? AND start_key = ? "
                "AND started_at < ?", (RUNS, f"{began:.3f}", began))
        if abs(jump) > CLOCK_STEP_S:
            # Another run, but no pause: the dashboard was on.
            self._new_run(now, False)
        else:
            self._run = (began, now, mono + passed)

    def note_alive(self, every: float = ALIVE_S) -> None:
        """Unless it was noted not long ago: add_ping() does it as it goes,
        once a minute."""
        if (self._run is None or self._conn is None
                or time.monotonic() - self._run[2] < every):
            return
        try:
            with self._lock, self._conn:
                self._alive()
            self._works("this run")
        except sqlite3.Error as exc:
            self._fails("this run", exc)

    def end_run(self) -> None:
        """The service stops measuring now."""
        self.note_alive(0)
        self._run = None

    def pauses(self, since: float, until: float,
               read: Read | None = None) -> list[list[int]]:
        """[[from, to], ...]: when the dashboard was off and measured
        nothing, as far as that is known. After a crash `from` is up to
        ALIVE_S too early: nobody noted the end."""
        runs = sorted((float(r["start_key"]), r["started_at"], r["restart"])
                      for r in (read or self._read)(
                          "SELECT start_key, started_at, restart "
                          "FROM service_starts WHERE unit = ?", (RUNS,)))
        out, alive = [], None
        for began, last, known in runs:
            if began > until:               # a clock that was ahead
                break
            if (known and alive is not None and began >= since
                    and began - alive >= PAUSE_LEAST_S):
                out.append([int(alive), int(began)])
            alive = max(last, alive or last)
        return out

    def run_key(self) -> str | None:
        """This run's `start_key`, if it is noted."""
        return f"{self._run[0]:.3f}" if self._run else None

    def traffic_pauses(self, since: float, until: float,
                       read: Read | None = None) -> list[list[int]]:
        """pauses(), for the traffic alone: without what the proxy's logs
        still told afterwards."""
        got = (read or self._read)("SELECT value FROM meta WHERE key = ?",
                                   (READ_BACK,))
        try:
            back = {int(float(k)): float(v) for k, v in
                    (json.loads(got[0]["value"]) if got else {}).items()}
        except (ValueError, TypeError, AttributeError):
            back = {}
        out = []
        for at, to, *more in self.pauses(since, until, read):
            upto = min(to, int(back.get(to, to)))
            if upto - at >= PAUSE_LEAST_S:
                out.append([at, upto, *more])
        return out

    def traffic_gaps(self, since: float, until: float, read: Read
                     ) -> list[list[int]]:
        """[[from, to], ...]: where no traffic means that nobody knows. The
        pauses, before them what is not kept any more or was before there was
        a history, and what is still to come."""
        now = time.time()
        if until > now + BUCKET_SECONDS:
            to_come = [[int(max(since, now)), int(until)]]
            return (self.traffic_gaps(since, now, read) if since < now
                    else []) + to_come
        def least(sql: str, *params: Any) -> float:
            got = read(sql, params)[0]["at"]
            return float("inf") if got is None else float(got)
        there = least("SELECT MIN(bucket) AS at FROM traffic")
        began = min(there, least(
            "SELECT MIN(CAST(start_key AS REAL)) AS at FROM service_starts "
            "WHERE unit = ?", RUNS))
        # prune() looks once an hour: until then there is a little more.
        cutoff = now - self.retention_days * 86400
        gone = read("SELECT value FROM meta WHERE key = ?", (THROWN_AWAY,))
        began = max([began, min(there, _step_after(cutoff))]
                    # One that is still to come: the clock was ahead then.
                    + [_step_after(int(g["value"])) for g in gone
                       if int(g["value"]) <= now])
        if began >= until:
            return [[int(since), int(until)]]
        # Up to now, and cut then: one that goes on after `until` counts too.
        out = [[int(since), int(began)]] + [
            [int(max(began, since, at)), int(min(to, until))]
            for at, to in self.traffic_pauses(since, now, read)]
        return [g for g in out if g[0] < g[1]]

    # -- health checks -------------------------------------------------
    def save_check(self, check: str, ran_at: float, result: str) -> None:
        self._exec("INSERT OR REPLACE INTO health_checks(id, ran_at, result) "
                   "VALUES (?, ?, ?)", (check, ran_at, result))

    def saved_checks(self) -> list[dict]:
        if not self._has("health_checks"):
            return []
        return self._query("SELECT id, ran_at, result FROM health_checks")

    # -- resource samples ----------------------------------------------
    def add_samples(self, rows: list[dict], prune: bool = True) -> None:
        """Write some minutes at once, and fold what is older than a day.

        Rows "from the future" are what a clock that was ahead and has been
        put right leaves behind: they go. `prune` is False for as long as the
        clock is not to be trusted, and then nothing goes at all: ahead, it
        would throw away the week before it, and behind, as at a boot before
        the time is set, the newest days.
        """
        if not self.enabled or self._conn is None:
            return
        cols = ", ".join(("ts", *FIELDS))
        marks = ", ".join("?" * (len(FIELDS) + 1))
        means = ", ".join(f"ROUND(AVG({f}), 2)" for f in FIELDS)
        newest = rows[-1]["ts"]
        fold = int(newest - MINUTES_KEPT_S) // 300 * 300
        peaks = [(r["ts"] // 86400, f, r[f], r["ts"])
                 for r in rows for f in FIELDS if r.get(f) is not None]
        try:
            with self._lock, self._conn:        # one transaction
                for table in (("samples", "samples_5m", "sample_peaks")
                              if prune else ()):
                    self._conn.execute(f"DELETE FROM {table} WHERE ts > ?",
                                       (newest + 300,))
                self._conn.executemany(
                    f"INSERT OR REPLACE INTO samples({cols}) VALUES ({marks})",
                    [(r["ts"], *(r.get(f) for f in FIELDS)) for r in rows])
                self._conn.executemany(
                    "INSERT INTO sample_peaks(day, field, value, ts) "
                    "VALUES (?, ?, ?, ?) ON CONFLICT(day, field) DO UPDATE "
                    "SET value = excluded.value, ts = excluded.ts "
                    "WHERE excluded.value > value", peaks)
                self._conn.execute(
                    f"INSERT OR REPLACE INTO samples_5m({cols}) SELECT "
                    f"ts / 300 * 300, {means} FROM samples WHERE ts < ? "
                    "GROUP BY ts / 300", (fold,))
                self._conn.execute("DELETE FROM samples WHERE ts < ?", (fold,))
                if prune:
                    self._conn.execute("DELETE FROM samples_5m WHERE ts < ?",
                                       (newest - SAMPLES_KEPT_S,))
                    self._conn.execute(
                        "DELETE FROM sample_peaks WHERE day < ?",
                        ((newest - SAMPLES_KEPT_S) // 86400,))
            self._works("the samples")
        except sqlite3.Error as exc:
            self._fails("the samples", exc)

    def samples(self, since: float, step: int,
                fields: tuple[str, ...] = FIELDS) -> list[dict]:
        """Averages over `step` seconds, oldest first. Nothing from the
        future: a clock that was ahead may have left some."""
        fields = tuple(f for f in FIELDS if f in fields)    # names of ours only
        cols = ", ".join(("ts", *fields))
        means = ", ".join(f"ROUND(AVG({f}), 2) AS {f}" for f in fields)
        until = int(time.time()) + 300
        return self._query(
            f"SELECT ts / ? * ? AS ts, {means} FROM (SELECT {cols} FROM "
            "samples_5m WHERE ts >= ? AND ts <= ? UNION ALL SELECT "
            f"{cols} FROM samples WHERE ts >= ? AND ts <= ?) "
            "GROUP BY 1 ORDER BY 1",
            (step, step, int(since), until, int(since), until))

    def sample_peaks(self, since: float) -> dict[str, dict]:
        rows = self._query(
            "SELECT field, MAX(value) AS value, ts FROM sample_peaks "
            "WHERE day >= ? AND ts <= ? GROUP BY field",
            (int(since) // 86400, int(time.time()) + 300))
        return {r["field"]: {"value": r["value"], "ts": r["ts"]}
                for r in rows}

    # -- ping ----------------------------------------------------------
    def add_ping(self, rows: list[tuple[str, int, bytes]]) -> None:
        """[(target key, minute, answers)], in one transaction."""
        if not self.enabled or self._conn is None:
            return
        try:
            with self._lock, self._conn:
                self._conn.executemany(
                    "INSERT OR IGNORE INTO ping_targets(key) VALUES (?)",
                    [(k,) for k in {k for k, *_ in rows}])
                self._conn.executemany(
                    "INSERT OR REPLACE INTO ping_minutes(target, ts, rtts) "
                    "SELECT id, ?, ? FROM ping_targets WHERE key = ?",
                    [(ts, blob, key) for key, ts, blob in rows])
                self._alive()
            self._works("the ping minutes")
        except (sqlite3.Error, ValueError) as exc:
            self._fails("the ping minutes", exc)

    def ping_minutes(self, key: str, since: float) -> list[tuple[int, bytes]]:
        rows = self._read(
            "SELECT ts, rtts FROM ping_minutes WHERE ts >= ? AND target = "
            "(SELECT id FROM ping_targets WHERE key = ?) ORDER BY ts",
            (int(since), key))
        return [(r["ts"], r["rtts"]) for r in rows]

    # -- the tests of the games ----------------------------------------
    def add_game_test(self, test: str, ts: int, failed: int,
                      dns: float | None, proxy: float | None,
                      far: float | None) -> None:
        self._exec("INSERT OR REPLACE INTO game_tests VALUES (?,?,?,?,?,?)",
                   (test, ts, failed, dns, proxy, far))

    def game_tests(self, since: float, test: str = "") -> list[dict]:
        """The oldest first."""
        return self._read(
            "SELECT * FROM game_tests WHERE ts >= ? AND (? = '' OR test = ?) "
            "ORDER BY ts", (int(since), test, test))

    # -- audit ---------------------------------------------------------
    def audit(self, actor: str, action: str, outcome: str, target: str = "",
              actor_ip: str = "", detail: str = "", diff: str = "",
              backup: str = "", now: float | None = None) -> str | None:
        """Record an attempt to change something. Returns why it was not
        written, None if it was.

        Called for refusals and failures too - "who tried to add a bare root
        and was stopped" is exactly as interesting as what succeeded.
        """
        self.audits += 1
        done = self._exec(
            "INSERT INTO audit(ts, actor, actor_ip, action, target, outcome, "
            "detail, diff, backup) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            tuple(map(_text, (now or time.time(), actor, actor_ip, action,
                              target, outcome, detail[:4000], diff[:20000],
                              backup))))
        if done is not None:
            return None
        return self._broken or self._failed.get(
            "INSERT audit", (0, 0, "no history"))[2]

    def audit_log(self, limit: int = 200, action: str = "",
                  actor: str = "", hide_prefix: str = "") -> list[dict]:
        """The newest rows first. `hide_prefix` leaves out every action
        that starts with it, before the limit is counted."""
        sql = "SELECT * FROM audit WHERE 1=1"
        params: list[Any] = []
        if hide_prefix:
            sql += " AND substr(action, 1, ?) != ?"
            params += [len(hide_prefix), hide_prefix]
        if action:
            sql += " AND action = ?"
            params.append(action)
        if actor:
            sql += " AND actor = ?"
            params.append(actor)
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(int(limit))
        return self._read(sql, tuple(params))

    def sign_ins(self, most: int = 10000) -> list[dict]:
        """Where each user has signed in from: {account, ip, ts}, once
        each, the latest time. Failed attempts, however many, are no part of
        it. As far back as the audit log is kept."""
        return self._read(
            "SELECT actor AS account, actor_ip AS ip, MAX(ts) AS ts "
            "FROM audit WHERE action = 'login' AND outcome = 'ok' "
            "AND actor_ip != '' GROUP BY actor, actor_ip "
            "ORDER BY MAX(ts) DESC LIMIT ?", (int(most),))

    # -- domain registry -----------------------------------------------
    def note_domains(self, names: list[dict], now: float | None = None) -> None:
        """Upsert observations. Each entry: {name, upstream: bool, client: str}.

        `first_seen` only ever moves backwards, which is the whole point: the
        dnsdist ring forgets, this does not.
        """
        if not self.enabled or self._conn is None or not names:
            return
        try:
            with self._lock:
                self._add_domains(names, now or time.time())
                self._conn.commit()
            self._works("the domains")
        except sqlite3.Error as exc:
            self._fails("the domains", exc)

    def _add_domains(self, names: list[dict], now: float) -> None:
        """In a transaction of the caller's. An entry that says when it was
        seen (`ts`) is from before: it may not be the last."""
        rows = []
        for e in names:
            name = (e.get("name") or "").strip().lower()
            if not name:
                continue
            up = 1 if e.get("upstream") else 0
            at = e.get("ts") or now
            rows.append((name, at, up, 0 if up else 1, e.get("client") or "",
                         0 if e.get("ts") else 1))
        self._conn.executemany(
            "INSERT INTO domain_registry(name, first_seen, last_seen, "
            "went_upstream, was_proxied, last_client) "
            "VALUES (?1, ?2, ?2, ?3, ?4, ?5) "
            "ON CONFLICT(name) DO UPDATE SET "
            "  last_client = CASE WHEN ?6 OR ?2 >= last_seen "
            "    THEN ?5 ELSE last_client END, "
            "  last_seen = CASE WHEN ?6 OR ?2 >= last_seen "
            "    THEN ?2 ELSE last_seen END, "
            "  first_seen = MIN(first_seen, excluded.first_seen), "
            "  times_seen = times_seen + 1, "
            "  went_upstream = went_upstream + excluded.went_upstream, "
            "  was_proxied = was_proxied + excluded.was_proxied",
            rows)

    def domain_first_seen(self, name: str) -> float | None:
        rows = self._query(
            "SELECT first_seen FROM domain_registry WHERE name = ?",
            (name.strip().lower(),))
        return rows[0]["first_seen"] if rows else None

    def domains_seen(self, limit: int = 500, contains: str = "",
                     upstream_only: bool = False) -> list[dict]:
        sql = "SELECT * FROM domain_registry WHERE 1=1"
        params: list[Any] = []
        if contains:
            sql += " AND name LIKE ?"
            params.append(f"%{contains.strip().lower()}%")
        if upstream_only:
            sql += " AND went_upstream > 0"
        sql += " ORDER BY last_seen DESC LIMIT ?"
        params.append(int(limit))
        return self._read(sql, tuple(params))

    # -- small things kept by name -------------------------------------
    def get_meta(self, key: str) -> str | None:
        got = self._query("SELECT value FROM meta WHERE key = ?", (key,))
        return got[0]["value"] if got else None

    def set_meta(self, key: str, value: str) -> bool:
        """False: it could not be written."""
        return self._exec(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            (key, value)) is not None

    # -- traffic rollups -----------------------------------------------
    def log_position(self) -> dict | None:
        """How far the proxy's logs are counted, as add_traffic() was told.
        None when that is not known, or when somebody else has counted
        connections since: a version before 1.9.6, which begins at the end
        of the logs and says nothing. Its counts are in the newest buckets,
        or in new rows."""
        got = self._query("SELECT value FROM meta WHERE key = ?",
                          (LOG_POSITION,))
        try:
            state = json.loads(got[0]["value"])
            first = int(state["counted"]["from"])
            if not (isinstance(state["live"], dict)
                    and isinstance(state["back"], dict)):
                return None
        except (IndexError, KeyError, ValueError, TypeError):
            return None
        try:
            with self._lock:
                self._newest = None
                return (state if self._traffic_mark(first)
                        == state["counted"] else None)
        except sqlite3.Error as exc:
            self.error = str(exc)
            return None

    @staticmethod
    def forget_log_position(path: str) -> None:
        """The history is off, on purpose: what the proxy logs meanwhile is
        not counted when it is on again."""
        if not path or not os.path.isfile(path):
            return
        try:
            conn = sqlite3.connect(path, timeout=5.0)
            try:
                with conn:
                    conn.execute("DELETE FROM meta WHERE key = ?",
                                 (LOG_POSITION,))
            finally:
                conn.close()
        except sqlite3.Error:
            pass                    # not a history

    def _traffic_mark(self, first: int, more: dict[int, int] | None = None
                      ) -> dict:
        """What somebody else who counts connections changes: how many there
        are in each bucket from `first` on (`more`: just added), and the
        last row of both tables. With the lock."""
        if self._newest is None or first < self._newest[0]:
            sums = dict(tuple(r) for r in self._conn.execute(
                "SELECT bucket, SUM(conns) FROM traffic WHERE bucket >= ? "
                "GROUP BY bucket", (first,)))
        else:
            sums = {b: n for b, n in self._newest[1].items() if b >= first}
            for b, n in (more or {}).items():
                if b >= first:
                    sums[b] = sums.get(b, 0) + n
        self._newest = (first, sums)
        return {"from": first, "conns": {str(b): sums[b]
                                         for b in sorted(sums)},
                "rows": [self._conn.execute(
                    f"SELECT MAX(rowid) FROM {t}").fetchone()[0]
                    for t in ("traffic", "sni_traffic")]}

    def add_traffic(self, records: list[dict], now: float | None = None,
                    logs: dict | None = None, names: list[dict] | None = None,
                    read_back: dict[str, float] | None = None) -> bool:
        """Fold access-log records into time buckets. False: nothing of it
        was written.

        With them, in the same transaction: `logs`, how far the proxy's logs
        are read with these records, so that the next run goes on there and
        none is counted twice or left out; `names` for the domain registry;
        `read_back`, the runs before which the logs are now counted (see
        READ_BACK).

        Individual connections are never stored - only per-bucket totals. That
        keeps the file small and makes it structurally unable to serve as a
        per-connection log of who went where.
        """
        if not self.enabled or self._conn is None:
            return False
        if not records and logs is None:
            return True
        by_client: dict[tuple[int, str], list[int]] = {}
        by_sni: dict[tuple[int, str], list[int]] = {}
        for r in records:
            bucket = int((r.get("ts") or now or time.time())
                         // BUCKET_SECONDS * BUCKET_SECONDS)
            problem = 1 if r.get("problem") else 0
            fo = int(r.get("from_origin") or 0)
            to = int(r.get("to_origin") or 0)

            k = (bucket, r.get("client_ip") or "?")
            acc = by_client.setdefault(k, [0, 0, 0, 0, 0])
            if r.get("unused"):
                acc[4] += 1             # and it has no name to count it by
                continue
            acc[0] += 1
            acc[1] += problem
            acc[2] += fo
            acc[3] += to

            sni = r.get("sni") or "(none)"
            k2 = (bucket, sni)
            acc2 = by_sni.setdefault(k2, [0, 0, 0, 0])
            acc2[0] += 1
            acc2[1] += problem
            acc2[2] += fo
            acc2[3] += to

        added: dict[int, int] = {}
        for (bucket, _), acc in by_client.items():
            added[bucket] = added.get(bucket, 0) + acc[0]
        before = self._newest
        try:
            with self._lock, self._conn:        # one transaction
                self._conn.executemany(
                    "INSERT INTO traffic(bucket, client_ip, conns, problems, "
                    "from_origin, to_origin, unused) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(bucket, client_ip) DO UPDATE SET "
                    "  conns = conns + excluded.conns, "
                    "  problems = problems + excluded.problems, "
                    "  from_origin = from_origin + excluded.from_origin, "
                    "  to_origin = to_origin + excluded.to_origin, "
                    "  unused = unused + excluded.unused",
                    [(b, c, *v) for (b, c), v in by_client.items()])
                self._conn.executemany(
                    "INSERT INTO sni_traffic(bucket, sni, conns, problems, "
                    "from_origin, to_origin) VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(bucket, sni) DO UPDATE SET "
                    "  conns = conns + excluded.conns, "
                    "  problems = problems + excluded.problems, "
                    "  from_origin = from_origin + excluded.from_origin, "
                    "  to_origin = to_origin + excluded.to_origin",
                    [(b, s, *v) for (b, s), v in by_sni.items()])
                if names:
                    self._add_domains(names, now or time.time())
                if logs is None:
                    self._newest = None
                else:
                    self._keep_position(logs, added, now or time.time())
                if read_back:
                    self._note_read_back(read_back)
            self._works("the traffic")
            return True
        except (sqlite3.Error, ValueError) as exc:
            with self._lock:
                if self._conn is not None and self._conn.in_transaction:
                    self._conn.rollback()   # or the next commit writes it
                self._newest = before
            self._fails("the traffic", exc)
            return False

    def _keep_position(self, logs: dict, added: dict[int, int],
                       now: float) -> None:
        # What comes later is in these buckets: rows are counted by the
        # second in which the proxy wrote them.
        first = int(now // BUCKET_SECONDS - 2) * BUCKET_SECONDS
        self._conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            (LOG_POSITION, json.dumps(
                {**logs, "counted": self._traffic_mark(first, added)})))

    def _note_read_back(self, runs: dict[str, float]) -> None:
        got = self._conn.execute("SELECT value FROM meta WHERE key = ?",
                                 (READ_BACK,)).fetchone()
        try:
            have = {**(json.loads(got[0]) if got else {}), **runs}
        except (ValueError, TypeError):
            have = dict(runs)
        keep = sorted(have, key=float)[-RUNS_KEPT:]
        self._conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            (READ_BACK, json.dumps({k: have[k] for k in keep})))

    def traffic_series(self, hours: float = 6, client_ip: str = "",
                       buckets: int = 0, read: Read | None = None
                       ) -> list[dict]:
        """Totals per bucket over a window, optionally for one client."""
        since = int((time.time() - hours * 3600) // BUCKET_SECONDS
                    * BUCKET_SECONDS)
        read = read or self._read
        if client_ip:
            rows = read(
                "SELECT bucket, conns, problems, from_origin, to_origin, "
                "unused "
                "FROM traffic WHERE bucket >= ? AND client_ip = ? "
                "ORDER BY bucket", (since, client_ip))
        else:
            rows = read(
                "SELECT bucket, SUM(conns) AS conns, SUM(problems) AS problems,"
                " SUM(from_origin) AS from_origin, SUM(to_origin) AS to_origin,"
                " SUM(unused) AS unused "
                "FROM traffic WHERE bucket >= ? GROUP BY bucket "
                "ORDER BY bucket", (since,))
        return rows

    def top_talkers(self, hours: float = 6, limit: int = 15,
                    read: Read | None = None, least: int = 1) -> list[dict]:
        """`least`: connections. 0: also who only opened some that were never
        used."""
        since = int((time.time() - hours * 3600) // BUCKET_SECONDS
                    * BUCKET_SECONDS)
        return (read or self._read)(
            "SELECT client_ip, SUM(conns) AS conns, SUM(problems) AS problems, "
            "SUM(from_origin) AS from_origin, SUM(to_origin) AS to_origin, "
            "MAX(bucket) AS last_bucket "
            "FROM traffic WHERE bucket >= ? GROUP BY client_ip "
            "HAVING SUM(conns) >= ? "
            "ORDER BY (SUM(from_origin) + SUM(to_origin)) DESC LIMIT ?",
            (since, least, int(limit)))

    SHARE = 2000                # addresses

    def traffic_in(self, hours: float,
                   pieces: Callable[[list[str], int, int],
                                    list[tuple[str, int, int]]]
                   ) -> Iterator[list[dict]]:
        """What each piece of the window comes to: conns, problems,
        from_origin, to_origin and `n`, its place in the list that
        `pieces(addresses, since, step)` gives, each (address, first step,
        one after the last). Empty ones are left out. For a share of the
        addresses after the other, so that not all of it is in memory at
        once, and all from one moment. The steps of a piece are read where
        they are, and the rest is not."""
        since = int((time.time() - hours * 3600) // BUCKET_SECONDS
                    * BUCKET_SECONDS)
        with self.reading() as read:
            read("PRAGMA temp_store=MEMORY")
            read("BEGIN")
            # Of a long time every address of the history, one step of the
            # index for each: reading all its rows would take longer.
            # All of them in one text: a row for each would be thirty times
            # as much.
            ips = (read(
                "SELECT group_concat(DISTINCT client_ip) AS ips FROM "
                "traffic WHERE bucket >= ?", (since,)) if hours <= 24 else read(
                    "WITH RECURSIVE one(ip) AS (SELECT min(client_ip) FROM "
                    "traffic UNION ALL SELECT (SELECT min(client_ip) FROM "
                    "traffic WHERE client_ip > ip) FROM one WHERE ip IS NOT "
                    "NULL) SELECT group_concat(ip) AS ips FROM one WHERE ip "
                    "IS NOT NULL"))[0]["ips"]
            ips = ips.split(",") if ips else []
            read("CREATE TEMP TABLE piece(n INTEGER PRIMARY KEY, ip TEXT, "
                 "a INTEGER, b INTEGER)")
            for at in range(0, len(ips), self.SHARE):
                got = pieces(ips[at:at + self.SHARE], since, BUCKET_SECONDS)
                read("DELETE FROM temp.piece")
                for i in range(0, len(got), 200):
                    part = got[i:i + 200]
                    read("INSERT INTO temp.piece VALUES "
                         + ",".join(["(?,?,?,?)"] * len(part)),
                         tuple(x for n, (ip, a, b) in enumerate(part, i)
                               for x in (n, ip, a, b)))
                yield read(
                    "SELECT p.n AS n, SUM(t.conns) AS conns, SUM(t.problems) "
                    "AS problems, SUM(t.from_origin) AS from_origin, "
                    "SUM(t.to_origin) AS to_origin FROM temp.piece p CROSS "
                    "JOIN traffic t ON t.client_ip = p.ip AND t.bucket >= p.a "
                    "AND t.bucket < p.b GROUP BY p.n HAVING SUM(t.conns) > 0")

    # The same between two times, for /api/v1. The first bucket is the one
    # that `t0` is in, the last the one before `t1`.
    def traffic_between(self, t0: float, t1: float, client_ip: str = "",
                        read: Read | None = None) -> list[dict]:
        since = int(t0 // BUCKET_SECONDS * BUCKET_SECONDS)
        read = read or self._read
        if client_ip:
            return read(
                "SELECT bucket, conns, problems, from_origin, to_origin "
                "FROM traffic WHERE bucket >= ? AND bucket < ? "
                "AND client_ip = ? ORDER BY bucket", (since, t1, client_ip))
        return read(
            "SELECT bucket, SUM(conns) AS conns, SUM(problems) AS problems, "
            "SUM(from_origin) AS from_origin, SUM(to_origin) AS to_origin "
            "FROM traffic WHERE bucket >= ? AND bucket < ? GROUP BY bucket "
            "ORDER BY bucket", (since, t1))

    def everybody(self, t0: float, t1: float, read: Read) -> dict:
        """All connections between two times, how many failed, and whose
        those were."""
        since = int(t0 // BUCKET_SECONDS * BUCKET_SECONDS)
        all_, = read("SELECT SUM(conns) AS conns, SUM(problems) AS failed "
                     "FROM traffic WHERE bucket >= ? AND bucket < ?",
                     (since, t1))
        of = read("SELECT DISTINCT client_ip FROM traffic WHERE bucket >= ? "
                  "AND bucket < ? AND problems > 0", (since, t1))
        return {"conns": all_["conns"] or 0, "failed": all_["failed"] or 0,
                "clients": {r["client_ip"] for r in of}}

    CLIENTS_BY = {"bytes": "SUM(from_origin) + SUM(to_origin)",
                  "conns": "SUM(conns)", "problems": "SUM(problems)"}

    def clients_between(self, t0: float, t1: float, limit: int,
                        by: str = "bytes", read: Read | None = None
                        ) -> list[dict]:
        since = int(t0 // BUCKET_SECONDS * BUCKET_SECONDS)
        return (read or self._read)(
            "SELECT client_ip, SUM(conns) AS conns, SUM(problems) AS problems, "
            "SUM(from_origin) AS from_origin, SUM(to_origin) AS to_origin, "
            "MAX(bucket) AS last_bucket "
            "FROM traffic WHERE bucket >= ? AND bucket < ? GROUP BY client_ip "
            f"HAVING SUM(conns) > 0 ORDER BY {self.CLIENTS_BY[by]} DESC, client_ip LIMIT ?",
            (since, t1, int(limit)))

    def events_changed(self, since: float, limit: int,
                       told: int | None = None) -> list[dict]:
        """Events that began, got worse, ended or were acknowledged at
        `since` or later, the earliest change first. `told`: of those at
        `since`, only the ones with a higher id. Unreadable if they cannot
        be read."""
        first = -1 if told is None else told
        at = ("MAX(started_at, COALESCE(resolved_at, 0), "
              "COALESCE(acked_at, 0), COALESCE(worse_at, 0))")
        return _events(sorted(self._event_rows(
            f"WHERE {at} > ? OR ({at} = ? AND id > ?) "
            f"ORDER BY {at}, id LIMIT ?", (since, since, first, int(limit)),
            lambda e: (changed_at(e), e["id"]) > (since, first), True),
            key=lambda e: (changed_at(e), e["id"]))[:int(limit)])

    def top_snis(self, hours: float = 6, limit: int = 15,
                 read: Read | None = None) -> list[dict]:
        since = int((time.time() - hours * 3600) // BUCKET_SECONDS
                    * BUCKET_SECONDS)
        return (read or self._read)(
            "SELECT sni, SUM(conns) AS conns, SUM(problems) AS problems, "
            "SUM(from_origin) AS from_origin, SUM(to_origin) AS to_origin "
            "FROM sni_traffic WHERE bucket >= ? GROUP BY sni "
            "ORDER BY (SUM(from_origin) + SUM(to_origin)) DESC LIMIT ?",
            (since, int(limit)))

    @staticmethod
    def _but(without: Iterable[str]) -> tuple[str, tuple[str, ...]]:
        """SQL for "not these names"."""
        names = tuple(sorted(without))
        return (f" AND sni NOT IN ({','.join('?' * len(names))})"
                if names else ""), names

    def problem_rate(self, minutes: float = 15,
                     without: Iterable[str] = (), ago: int = 0,
                     read: Read | None = None) -> dict:
        """Share of connections flagged as a problem in the recent window.
        Used by the alert rules. `unused`: beside `conns`, not of them.
        `without`: these names count in neither. `ago`: as it was so many
        seconds before now. Of its last step there is only the whole, and of
        now's what has gone by: so the same share of it counts."""
        now = time.time() - ago
        since = int((now - minutes * 60) // BUCKET_SECONDS * BUCKET_SECONDS)
        span: tuple[float, ...] = (since,)
        when, share = "bucket >= ?", ""
        if ago:
            last = int(now // BUCKET_SECONDS * BUCKET_SECONDS)
            # Numbers of our own, so they may stand in the text.
            share = (f" * CASE bucket WHEN {last} THEN "
                     f"{(now - last) / BUCKET_SECONDS:.4f} ELSE 1 END")
            span, when = (since, last), "bucket >= ? AND bucket <= ?"
        read = read or self._read
        rows = read(
            f"SELECT SUM(conns{share}) AS conns, SUM(problems{share}) AS "
            f"problems, SUM(unused{share}) AS unused FROM traffic "
            f"WHERE {when}", span)
        got = {k: round(v or 0) for k, v in rows[0].items()} if rows else {}
        conns, problems = got.get("conns") or 0, got.get("problems") or 0
        if names := tuple(without):
            less = read(
                f"SELECT SUM(conns{share}) AS conns, SUM(problems{share}) AS "
                f"problems FROM sni_traffic WHERE {when} AND sni IN "
                f"({','.join('?' * len(names))})", (*span, *names))
            for r in less:
                conns = max(0, conns - round(r["conns"] or 0))
                problems = max(0, problems - round(r["problems"] or 0))
        return {"conns": conns, "problems": problems,
                "rate": (problems / conns) if conns else 0.0,
                "unused": got.get("unused") or 0}

    def failing(self, minutes: float = 15,
                without: Iterable[str] = ()) -> dict:
        """Is it the server, or one device? Of how many clients connections
        failed in the recent window, how many names could not be reached, and
        the worst of these. `clients` knows nothing of `without`: which
        address went to which name is not in here."""
        but, gone = self._but(without)
        since = int((time.time() - minutes * 60) // BUCKET_SECONDS
                    * BUCKET_SECONDS)
        clients = self._read(
            "SELECT COUNT(DISTINCT client_ip) AS n FROM traffic "
            "WHERE bucket >= ? AND problems > 0", (since,))
        names = self._read(
            "SELECT COUNT(DISTINCT sni) AS n FROM sni_traffic "
            "WHERE bucket >= ? AND problems > 0 AND sni != '(none)'" + but,
            (since, *gone))
        return {"clients": clients[0]["n"] if clients else 0,
                "names": names[0]["n"] if names else 0,
                "worst": self.failing_snis(minutes, 3, without)}

    def unused_since(self) -> float | None:
        """See UNUSED_SINCE; None: it holds for all that is there."""
        try:
            return float(self.get_meta(UNUSED_SINCE) or 0) or None
        except ValueError:
            return None

    def names_in(self, minutes: float = 15) -> list[dict]:
        """{sni, conns, problems} of every name in the recent window."""
        since = int((time.time() - minutes * 60) // BUCKET_SECONDS
                    * BUCKET_SECONDS)
        return self._read(
            "SELECT sni, SUM(conns) AS conns, SUM(problems) AS problems "
            "FROM sni_traffic WHERE bucket >= ? GROUP BY sni", (since,))

    def names_between(self, t0: float, t1: float) -> list[dict]:
        """The same for each step from the one that `t0` is in."""
        return self._read(
            "SELECT bucket, sni, conns, problems FROM sni_traffic "
            "WHERE bucket >= ? AND bucket < ?",
            (int(t0 // BUCKET_SECONDS * BUCKET_SECONDS), t1))

    def failing_snis(self, minutes: float = 15, limit: int = 8,
                     without: Iterable[str] = ()) -> list[dict]:
        """Destinations with failed connections in the recent window, most
        failures first. `(none)` is a client that sent no name at all."""
        since = int((time.time() - minutes * 60) // BUCKET_SECONDS
                    * BUCKET_SECONDS)
        but, gone = self._but(without)
        return self._read(
            "SELECT sni, SUM(conns) AS conns, SUM(problems) AS problems "
            f"FROM sni_traffic WHERE bucket >= ?{but} GROUP BY sni "
            "HAVING SUM(problems) > 0 ORDER BY problems DESC, conns LIMIT ?",
            (since, *gone, int(limit)))

    # -- housekeeping --------------------------------------------------
    def prune(self, force: bool = False) -> dict:
        """Drop data past the retention window.

        Retention is short on purpose: per-address totals do not get more
        meaningful with age, and a long history invites treating this as an
        accounting record, which it is not. For a day after the clock was
        set, nothing goes: see resources.ClockGuard.
        """
        now, at = time.time(), time.monotonic()
        before = self.clock.jumped_at
        self.clock.look(now)
        if self.clock.jumped_at != before:
            self._note_jump(now)
        # By the time that passed: a clock that was ahead would have the
        # next one wait until it is that late again.
        if not force and (at - self._last_prune < 3600
                          or not self.clock.trusted()):
            return {"skipped": True}
        self._last_prune = at
        cutoff = now - self.retention_days * 86400
        bucket_cutoff = int(cutoff)
        out = {}
        out.update(self._prune_traffic(bucket_cutoff))
        for table, col, val in (
            ("audit", "ts", cutoff),
            ("ping_minutes", "ts", bucket_cutoff),
            ("game_tests", "ts", bucket_cutoff),
        ):
            cur = self._exec(f"DELETE FROM {table} WHERE {col} < ?", (val,))
            out[table] = cur.rowcount if cur is not None else 0
        # The newest start of each unit stays: without it the next one would not
        # be recognised as a restart.
        self._exec(
            "DELETE FROM service_starts WHERE started_at < ? AND started_at < "
            "(SELECT MAX(started_at) FROM service_starts AS s "
            "WHERE s.unit = service_starts.unit)", (cutoff,))
        # Resolved events are kept longer - they are the thing you look back
        # at. Counted from their end: one that was open for months is news.
        cur = self._exec(
            "DELETE FROM events WHERE resolved_at < ?",
            (now - max(self.retention_days, 60) * 86400,))
        out["events"] = cur.rowcount if cur is not None else 0
        # A note is worth the most when the same thing returns after months.
        cur = self._exec("DELETE FROM problem_notes WHERE ts < ? AND "
                         "fingerprint NOT IN (SELECT fingerprint FROM events "
                         "WHERE resolved_at IS NULL)", (now - 365 * 86400,))
        out["problem_notes"] = cur.rowcount if cur is not None else 0
        # The registry is tiny and its whole value is being long-lived, but drop
        # names not seen in a very long time so it cannot grow without bound.
        cur = self._exec("DELETE FROM domain_registry WHERE last_seen < ?",
                         (now - 365 * 86400,))
        out["domain_registry"] = cur.rowcount if cur is not None else 0
        return out

    def _prune_traffic(self, cutoff: int) -> dict:
        """With the newest rows gone, what is kept beside the logs' position
        to know them by (_traffic_mark) changes, in the same transaction."""
        out = {"traffic": 0, "sni_traffic": 0}
        if not self.enabled or self._conn is None:
            return out
        before = self._newest
        try:
            with self._lock, self._conn:
                for table in out:
                    out[table] = self._conn.execute(
                        f"DELETE FROM {table} WHERE bucket < ?",
                        (cutoff,)).rowcount
                if out["traffic"]:
                    # Never back: with a longer retention set later, what is
                    # gone is still gone.
                    self._conn.execute(
                        "INSERT INTO meta(key, value) VALUES (?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = "
                        "excluded.value WHERE CAST(value AS INTEGER) "
                        "NOT BETWEEN ? AND ?",
                        (THROWN_AWAY, cutoff, cutoff, int(time.time())))
                got = self._conn.execute(
                    "SELECT value FROM meta WHERE key = ?",
                    (LOG_POSITION,)).fetchone()
                # Only one that this process has kept, or found to be right.
                if got and before is not None and any(out.values()):
                    state = json.loads(got[0])
                    self._newest = None
                    state["counted"] = self._traffic_mark(
                        int(state["counted"]["from"]))
                    self._conn.execute(
                        "UPDATE meta SET value = ? WHERE key = ?",
                        (json.dumps(state), LOG_POSITION))
            self._works("the old traffic")
        except (sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            with self._lock:
                if self._conn is not None and self._conn.in_transaction:
                    self._conn.rollback()
                self._newest = before
            self._fails("the old traffic", exc)
            return {"traffic": 0, "sni_traffic": 0}
        return out

    def stats(self) -> dict:
        if not self.enabled:
            return {"enabled": False, "error": self.error, "path": self.path}
        counts = {}
        for t in ("events", "audit", "domain_registry", "traffic",
                  "sni_traffic"):
            rows = self._read(f"SELECT COUNT(*) AS n FROM {t}")
            counts[t] = rows[0]["n"] if rows else 0
        size = 0
        try:
            size = os.path.getsize(self.path)
        except OSError:
            pass
        return {
            "enabled": True,
            "path": self.path,
            "size": size,
            "counts": counts,
            "retention_days": self.retention_days,
            "bucket_seconds": BUCKET_SECONDS,
            "open_events": (self._read(
                "SELECT COUNT(*) AS n FROM events WHERE resolved_at IS NULL")
                or [{"n": 0}])[0]["n"],
            "error": self.error,
            "disclaimer": DISCLAIMER,
        }


class NullStore(Store):
    """Used when history is disabled. Every call is a no-op.

    A separate class rather than `if store:` scattered through the callers -
    the calling code should not have to care.
    """

    def __init__(self):  # noqa: D107 - deliberately does not call super
        self.path = ""
        self.retention_days = 0
        self.enabled = False
        self._missed = threading.local()
        self.audits = 0
        self._failed = {}
        self._lock = threading.Lock()
        self._conn = None
        self._rlock = threading.Lock()
        self._rconn = None
        self._last_prune = float("-inf")
        self.clock = ClockGuard()
        self._run = None
        self._newest = None
        self._unwritten, self._written_as = {}, {}
