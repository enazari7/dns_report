"""The activity log's files: one per day, nothing ever rewritten in place.

    <dir>/hot/YYYY-MM-DD.db        the last `hot_days` days: fast to search
    <dir>/archive/YYYY-MM-DD.tsv.gz  older ones, up to `keep_days`, plain text
    <dir>/archive/YYYY-MM-DD.idx     which gzip member holds which addresses

Days are UTC days; times are seconds since the epoch, shown in the server's
time zone. Dropping a day is one unlink; archiving one writes one new file
and then deletes the old one. An archived day is a plain gzip of
tab-separated text, sorted by address and time: `zcat` reads it anywhere, and
moving it to a storage server is a copy.

A hot day (SQLite, one writer: the collector) holds, per address and hour,
the rows of that hour packed and compressed in one blob:

    dns   (ip, hour, part, rows)  rows: name id, minute, type, rcode and
                                  "proxied", count (repeats in a minute
                                  collapse into one row)
    conn  (ip, hour, part, rows)  rows: second, SNI id, bytes down and up,
                                  duration, result; the hour and second in
                                  which the connection ended (CONN_END)
    seen  (name, ip, hours, n)    who used a name, in which hours of the day
    seen_before (name, ip, back, hours, n)
                                  the same for connections that began on
                                  the day `back` days before: its hours
                                  (since 1.9.5; in `seen` they count, in no
                                  hour)
    active (ip, slots)            in which half hours of the day an address
                                  did anything (since 1.9.1)
    active_name (name, slots)     in which half hours a name was asked for
                                  or connected to (since 1.9.1)
    asked (hour, part, data)      how much each address asked, per hour and
                                  minute (since 1.16.0; asked.py)
    ip, name                      the strings, once

A blob is written every minute (`part`); once an hour is over its parts are
merged into one. Measured: about 35 KB per user and day, against 146 KB for
a plain indexed table.

An address is not a person. Addresses change hands; what is in here says
what an address did, at a time.
"""

from __future__ import annotations

import calendar
import fcntl
import gzip
import heapq
import ipaddress
import itertools
import json
import math
import operator
import os
import re
import sqlite3
import struct
import threading
import time
import zlib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace

from .. import __version__
from ..resources import JUMP_S, TRUST_S
from ..sources import sniproxy_log as slog
from . import asked
from .capture import QTYPES, RCODES

DNS_ROW = struct.Struct("<IBHBH")       # name id, minute, qtype, flags, count
CONN_ROW = struct.Struct("<HIIIIB")     # second, sni id, down, up, dur*10, result
PROXIED = 0x80
# "unused", since 1.14.1: opened and never used, no name and not a byte. In
# the rows before that it is "no-sni": they have only what went on each way,
# and a client that sent something without a name looks the same there.
RESULTS = {0: "ok", 1: "no-origin", 2: "no-sni", 3: "unused"}
COUNTED_AS = {1: "conn_failed", 3: "unused"}        # and any other: no_sni
DAY_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.(db|tsv\.gz)$")
# A day file set aside because it is damaged, with its -wal and -shm.
ASIDE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.db\.damaged-\d+x*(-wal|-shm)?$")
COLUMNS = ["time", "ip", "kind", "name", "type", "rcode", "proxied", "count",
           "bytes_down", "bytes_up", "seconds", "result"]

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ip (id INTEGER PRIMARY KEY, ip TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS name (id INTEGER PRIMARY KEY,
                                 name TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS dns (ip INTEGER NOT NULL, hour INTEGER NOT NULL,
    part INTEGER NOT NULL, rows BLOB NOT NULL,
    PRIMARY KEY (ip, hour, part)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS conn (ip INTEGER NOT NULL, hour INTEGER NOT NULL,
    part INTEGER NOT NULL, rows BLOB NOT NULL,
    PRIMARY KEY (ip, hour, part)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS seen (name INTEGER NOT NULL, ip INTEGER NOT NULL,
    hours INTEGER NOT NULL, n INTEGER NOT NULL,
    PRIMARY KEY (name, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS seen_before (name INTEGER NOT NULL,
    ip INTEGER NOT NULL, back INTEGER NOT NULL, hours INTEGER NOT NULL,
    n INTEGER NOT NULL, PRIMARY KEY (name, ip, back)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS active (ip INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS active_name (name INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS dns_hour ON dns(hour);
CREATE INDEX IF NOT EXISTS conn_hour ON conn(hour);
""" + asked.SCHEMA

NOTICE = ("An address is not a person: addresses change hands. This says "
          "what an address did, at a time.")

# seen.hours: bits 0-23 are the hours of the day; since 1.8.0 these say how
# the name was answered for the address that day. A file of 1.7 has none.
SEEN_OURS = 1 << 24          # answered with our address
SEEN_UPSTREAM = 1 << 25      # answered with the real one
SEEN_FAILED = 1 << 26        # a failed answer or connection
HOURS = (1 << 24) - 1
DNS_FAILED = {2, 5}          # SERVFAIL, REFUSED
# What a day file counts as it is written (meta 'counts'), so that the Logs
# header never has to unpack a day to say how much is in it. `conns` are all
# rows, the unused ones (since 1.14.1) with them: how far the proxy's logs are
# in a day is told by it.
COUNTS = ("answers", "ours", "upstream", "dns_failed", "conns",
          "conn_failed", "no_sni", "down", "up", "unused")
# Since 1.9.1 the same per half hour of the day (meta 'slot_counts':
# {count: [48]}, meta 'slot_minutes' = 30), and the half hours in which each
# address and each name was active (tables `active`, `active_name`): the
# header counts the server's own day, which is not a UTC day, exactly from
# its midnight in any zone at a whole or half hour. A file begun by an older
# version has none of these: its hours cannot be told apart.
SLOT_S = 1800
SLOTS = 86400 // SLOT_S
# The proxy writes a connection's line when it ends. It is kept in the day,
# the hour and the second in which it ended, so that writing one never
# touches an hour or a day that is over; the readers make its start of that
# and its duration (HotDay.rows, archived_rows), and every row they give has
# the start as its time. A day file (meta 'conn_time') and its archive
# (index 'conn_time') say "end"; one begun by 1.9.0 or 1.9.1 says nothing and
# is the same. Days begun by 1.9.2 to 1.9.4 say "start": there the time kept,
# and the hour and the day it is in, are those of the start.
CONN_START = "start"
CONN_END = "end"
# How far past the end of a range its connections are looked for: one that
# began in it and ended later is in a later hour, or day. One that went on
# for longer than this after the range is not found in it.
LONG_S = 86400
# SQLite before 3.32 takes at most 999 values in one statement.
MAX_VARS = 900


GB = 1 << 30
# A log day is a UTC day. East of UTC "the last 30 days" of a clock on the
# wall begin in the UTC day before: that one stays fast too.
HOT_EXTRA = 1
AT_LIMIT = ("delete-oldest", "stop")


@dataclass(frozen=True)
class Policy:
    """How much is kept: the one set of rules the collector's housekeeping,
    the header, the settings preview and the CLI all use."""
    hot_days: int
    keep_days: int
    max_gb: float = 0.0
    max_share: float = 0.0
    at_limit: str = "delete-oldest"

    @classmethod
    def of(cls, cfg) -> Policy:
        return cls(cfg.activity_hot_days, cfg.activity_keep_days,
                   cfg.activity_max_gb, cfg.activity_max_share,
                   cfg.activity_at_limit)

    def limit(self, disk_bytes: int) -> int:
        """Bytes; 0 for no limit. The smaller of the two that are set."""
        got = [int(self.max_gb * GB)] if self.max_gb > 0 else []
        if self.max_share > 0 and disk_bytes:
            got.append(int(disk_bytes * self.max_share / 100))
        return min(got) if got else 0


def add_counts(db: sqlite3.Connection, more: Counter,
               slots: dict[int, Counter] | None = None) -> None:
    """Add to what the file has counted."""
    if more:
        got = db.execute("SELECT v FROM meta WHERE k = 'counts'").fetchone()
        try:
            have = json.loads(got[0]) if got else {}
        except ValueError:
            have = {}
        for k, v in more.items():
            have[k] = int(have.get(k, 0)) + int(v)
        db.execute("INSERT OR REPLACE INTO meta VALUES ('counts', ?)",
                   (json.dumps(have, sort_keys=True),))
    if not slots:
        return
    # Only in a file that has counted its half hours from its start.
    got = db.execute("SELECT v FROM meta WHERE k = 'slot_counts'").fetchone()
    if got is None:
        return
    try:
        have = json.loads(got[0])
    except ValueError:
        return
    for i, c in slots.items():
        for k, v in c.items():
            row = have.setdefault(k, [0] * SLOTS)
            row[i] = int(row[i]) + int(v)
    db.execute("INSERT OR REPLACE INTO meta VALUES ('slot_counts', ?)",
               (json.dumps(have, sort_keys=True),))


def slot_counts(path: str) -> dict[str, list[int]] | None:
    """What a hot day counted in each of its half hours; None for a file
    that did not count them from its start (begun before 1.9.1)."""
    try:
        db = open_day(path, write=False)
    except sqlite3.Error:
        return None
    try:
        size = db.execute("SELECT v FROM meta WHERE k = 'slot_minutes'"
                          ).fetchone()
        got = db.execute("SELECT v FROM meta WHERE k = 'slot_counts'"
                         ).fetchone()
        if got is None or size is None or int(size[0]) * 60 != SLOT_S:
            return None
        have = json.loads(got[0])
        return {k: [int(x) for x in (have.get(k) or [0] * SLOTS)]
                for k in COUNTS}
    except (sqlite3.Error, ValueError, TypeError):
        return None
    finally:
        db.close()


def active_in(path: str, mask: int) -> tuple[set[str], set[str]]:
    """The addresses and the names of a hot day in the half hours of `mask`
    (bit i: the half hour from i * 30 min), one row each from `active` and
    `active_name`. Nothing is unpacked. A file of 1.9.1 or later."""
    db = open_day(path, write=False)
    try:
        ips = {r[0] for r in db.execute(
            "SELECT ip.ip FROM active JOIN ip ON ip.id = active.ip "
            "WHERE active.slots & ? != 0", (mask,))}
        names = {r[0] for r in db.execute(
            "SELECT name.name FROM active_name JOIN name ON "
            "name.id = active_name.name WHERE active_name.slots & ? != 0",
            (mask,))}
        return ips, names
    finally:
        db.close()


def meta(path: str, key: str) -> str | None:
    """One value of a hot day's meta table; None if it has none."""
    try:
        db = open_day(path, write=False)
    except sqlite3.Error:
        return None
    try:
        got = db.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return got[0] if got else None
    except sqlite3.Error:
        return None
    finally:
        db.close()


def day_counts(path: str) -> dict:
    """What a hot day counted, and how many addresses and names it holds.
    Cheap: three small reads, nothing unpacked. {} when it cannot be read."""
    try:
        db = open_day(path, write=False)
    except sqlite3.Error:
        return {}
    try:
        got = db.execute("SELECT v FROM meta WHERE k = 'counts'").fetchone()
        out = dict.fromkeys(COUNTS, 0)
        if got:
            try:
                out.update({k: int(v) for k, v in json.loads(got[0]).items()
                            if k in COUNTS})
            except ValueError:
                pass
        out["ips"] = db.execute("SELECT count(*) FROM ip").fetchone()[0]
        out["names"] = db.execute("SELECT count(*) FROM name").fetchone()[0]
        # False while rows from before the counting are still being counted.
        out["whole"] = db.execute("SELECT 1 FROM meta WHERE k = 'counted'"
                                  ).fetchone() is not None
        return out
    except sqlite3.Error:
        return {}
    finally:
        db.close()


def last_answer(base: str) -> int | None:
    """When the newest DNS answer in the log came, to the minute."""
    for day in sorted((d for d, e in days(base).items()
                       if e["kind"] == "hot"), reverse=True)[:2]:
        try:
            db = open_day(hot_path(base, day), write=False)
        except sqlite3.Error:
            continue
        try:
            hour, = db.execute("SELECT max(hour) FROM dns").fetchone()
            if hour is not None:
                return hour * 3600 + 60 * max(
                    r[1] for (blob,) in db.execute(
                        "SELECT rows FROM dns WHERE hour = ?", (hour,))
                    for r in DNS_ROW.iter_unpack(zlib.decompress(blob)))
        except ERRORS:
            continue
        finally:
            db.close()
    return None


def day_of(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


def _utc_midnight(day: str) -> int:
    return calendar.timegm(time.strptime(day, "%Y-%m-%d"))


def hot_path(base: str, day: str) -> str:
    return os.path.join(base, "hot", day + ".db")


def archive_path(base: str, day: str) -> str:
    return os.path.join(base, "archive", day + ".tsv.gz")


def index_path(base: str, day: str) -> str:
    return os.path.join(base, "archive", day + ".idx")


def names_path(base: str, day: str) -> str:
    """Which members of an archived day hold which names."""
    return os.path.join(base, "archive", f"{day}.names.json.gz")


def size_of(path: str) -> int:
    """0 for a file that is not there, or no longer: the recorder's two
    threads and the dashboard look at the same folder, and a -wal, a .tmp or
    a whole day goes while another counts."""
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def kind_now(base: str, day: str, kind: str) -> str:
    """A listed fast day may have been archived, or deleted, since it was
    listed: "hot", "archive", or "" when there is nothing left of it."""
    if kind == "hot" and not os.path.exists(hot_path(base, day)):
        kind = "archive"
    if kind == "archive" and not os.path.exists(archive_path(base, day)):
        return ""
    return kind


def day_files(base: str, day: str) -> list[str]:
    """Every file of a day, hot or archived."""
    h = hot_path(base, day)
    return [archive_path(base, day), index_path(base, day),
            names_path(base, day), h, h + "-wal", h + "-shm"]


def delete_day(base: str, day: str) -> None:
    for p in day_files(base, day) + [p for d, p in aside(base) if d == day]:
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass


def ensure_dirs(base: str) -> None:
    for d in (base, os.path.join(base, "hot"), os.path.join(base, "archive")):
        os.makedirs(d, mode=0o700, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def open_day(path: str, write: bool) -> sqlite3.Connection:
    if write:
        new = not os.path.exists(path)
        db = sqlite3.connect(path, timeout=10, isolation_level=None)
        if new:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        try:
            db.executescript(SCHEMA)
            db.execute("INSERT OR IGNORE INTO meta VALUES ('notice', ?)",
                       (NOTICE,))
            # Also one with no address in it: it was begun when the disk was
            # full, or the recorder was killed right then.
            if new or not db.execute("SELECT 1 FROM ip LIMIT 1").fetchone():
                # Which version began the file, that it counts its hours, and
                # that a connection's time is when it ended.
                db.execute("BEGIN")
                db.executemany("INSERT OR IGNORE INTO meta VALUES (?, ?)",
                               [("counted", "whole"), ("writer", __version__),
                                ("slot_minutes", str(SLOT_S // 60)),
                                ("slot_counts", "{}"),
                                ("conn_time", CONN_END)])
                db.execute("COMMIT")
        except BaseException:
            db.close()
            raise
        return db
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10,
                         isolation_level=None)
    return db


# ----------------------------------------------------------------------
# how far the proxy's logs are recorded
# ----------------------------------------------------------------------
#
# The recorder goes on in the proxy's logs where the one before it stopped,
# and no connection is recorded twice or lost, whenever it was killed. What
# makes it so:
#
#   * A state (MultiTailer.state) says what of the logs is still to be read.
#     States have a rising `seq`. The writer takes rows, and the state that
#     has them read, in one step (Writer.add_conns).
#   * Each day file keeps the state its connections were written with, in the
#     same transaction (meta 'log_position'): what that state has read of
#     this day is in the file, and nothing else is.
#   * When every day's rows are written, and only then, the state goes into
#     POSITION: what it has read is written, whatever its day.
#
# A kill between two days' transactions leaves the first day's state newer
# than POSITION: the next start reads what lies between them for the other
# days alone (Resume.again). After a power cut a day file may be older than
# POSITION says (its last writes were not on the disk yet): the same, the
# other way round.
#
# Beside each state is how many connections the file held with it. Another
# number, or a newer day with connections and no state: a version before
# 1.9.6 has recorded since, from the end of the logs on. Then this one too
# begins at their ends; so it does without POSITION, which goes when the
# recording is switched off (forget_position).
POSITION = "position.json"
LOG_POSITION = "log_position"           # the key in a day's meta table
MIXED = "read_back_hours"               # the same: [hour, ...], see newest()
# Of so many of the newest days the last state is remembered. What is read
# back is of three at the most; a clock that was ahead may have left others.
STATES_KEPT = 12


@dataclass
class Resume:
    """What a start finds out: the state to go on from (None: from the ends
    of the logs), and what is to be read again for some days alone, as
    [(older state, the days it is for; None: every day not named)]."""
    state: dict | None = None
    again: list[tuple[dict, set[str] | None]] = field(default_factory=list)
    named: set[str] = field(default_factory=set)
    # As in POSITION: {day: seq}, {day: connections}.
    days: dict[str, int] = field(default_factory=dict)
    conns: dict[str, int] = field(default_factory=dict)
    seq: int = 0


def position_path(base: str) -> str:
    return os.path.join(base, POSITION)


def read_position(base: str) -> dict | None:
    try:
        with open(position_path(base), encoding="utf-8") as fh:
            got = json.load(fh)
        ok = (got["v"] == 1 and type(got["seq"]) is int
              and isinstance(got["live"], dict)
              and isinstance(got["back"], dict)
              and isinstance(got["days"], dict)
              and isinstance(got["conns"], dict))
        return got if ok else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def forget_position(base: str) -> None:
    """Recording is off, on purpose: what the proxy logs from now on is not
    read when it is on again."""
    try:
        os.unlink(position_path(base))
    except OSError:
        pass


def _day_state(base: str, day: str) -> tuple[dict | None, int]:
    """The state of a hot day, and how many connections it counted."""
    db = open_day(hot_path(base, day), write=False)
    try:
        got = dict(db.execute("SELECT k, v FROM meta WHERE k IN (?, ?)",
                              (LOG_POSITION, "counts")).fetchall())
        state = json.loads(got[LOG_POSITION]) if LOG_POSITION in got else None
        return state, int(json.loads(got.get("counts") or "{}").get(
            "conns", 0))
    finally:
        db.close()


def find_position(base: str) -> Resume:
    """Where the recorder before this one stopped. From the ends of the logs
    when that is not known, or when another version recorded since."""
    out = Resume()
    top = read_position(base)
    states: dict[str, dict] = {}
    foreign = False
    for day, e in sorted(days(base).items(), reverse=True)[:STATES_KEPT]:
        if e["kind"] != "hot":
            continue
        try:
            state, n = _day_state(base, day)
        except (*ERRORS, TypeError):
            continue                # damaged: set aside at its next write
        out.conns[day] = n
        if state:
            states[day] = state
            out.seq = max(out.seq, state["seq"])
        if top is None:
            continue
        known = {top["conns"].get(day), state["conns"] if state else None}
        if n not in known and (n or known != {None}):
            foreign = True
    if top is None:
        return out
    out.seq = max(out.seq, top["seq"])
    if foreign:
        return out
    out.days = {d: s["seq"] for d, s in states.items()}
    newest = max([top, *states.values()], key=lambda s: s["seq"])
    out.state = newest
    for day in {*states, *top["days"]}:
        state = states.get(day)
        seq = state["seq"] if state else 0
        # Written after POSITION was, or not on the disk as POSITION says.
        if seq > top["seq"] or seq < top["days"].get(day, 0):
            out.named.add(day)
            if (state or top)["seq"] < newest["seq"]:
                out.again.append((state or top, {day}))
    if top["seq"] < newest["seq"]:
        out.again.append((top, None))
    return out


# ----------------------------------------------------------------------
# writing: the collector
# ----------------------------------------------------------------------

@dataclass
class _Day:
    db: sqlite3.Connection
    starts: bool = False        # begun by 1.9.2-1.9.4: keeps starts
    ips: dict[str, int] = field(default_factory=dict)
    names: dict[str, int] = field(default_factory=dict)

    NAMES_KEPT = 200_000

    def ip_id(self, ip: str) -> int:
        i = self.ips.get(ip)
        if i is None:
            self.db.execute("INSERT OR IGNORE INTO ip(ip) VALUES (?)", (ip,))
            i = self.db.execute("SELECT id FROM ip WHERE ip = ?",
                                (ip,)).fetchone()[0]
            if len(self.ips) > self.NAMES_KEPT:
                self.ips.clear()
            self.ips[ip] = i
        return i

    def name_id(self, name: str) -> int:
        i = self.names.get(name)
        if i is None:
            self.db.execute("INSERT OR IGNORE INTO name(name) VALUES (?)",
                            (name,))
            i = self.db.execute("SELECT id FROM name WHERE name = ?",
                                (name,)).fetchone()[0]
            if len(self.names) > self.NAMES_KEPT:
                self.names.clear()
            self.names[name] = i
        return i


class _Recount(threading.Thread):
    """Counts what a day file held before its rows were counted as they came
    (it was begun by 1.7), beside the writer, once. Its connection sees the
    file as it was when this was made: what is written later is counted by
    the writer."""

    def __init__(self, path: str):
        super().__init__(daemon=True, name="recount")
        self.db = sqlite3.connect(f"file:{path}?mode=ro", uri=True,
                                  timeout=10, isolation_level=None,
                                  check_same_thread=False)
        self.db.execute("BEGIN")
        self.db.execute("SELECT count(*) FROM meta").fetchone()
        self.counts: Counter | None = None
        self.stop = False

    def run(self) -> None:
        got: Counter = Counter()
        try:
            for (blob,) in self.db.execute("SELECT rows FROM dns"):
                for _, _, _, flags, n in DNS_ROW.iter_unpack(
                        zlib.decompress(blob)):
                    got["answers"] += n
                    got["ours" if flags & PROXIED else "upstream"] += n
                    if (flags & 0x0F) in DNS_FAILED:
                        got["dns_failed"] += n
                if self.stop:
                    return
                time.sleep(0)               # the recorder goes first
            for (blob,) in self.db.execute("SELECT rows FROM conn"):
                for _, _, down, up, _, result in CONN_ROW.iter_unpack(
                        zlib.decompress(blob)):
                    got["conns"] += 1
                    got["down"] += down
                    got["up"] += up
                    if result:
                        got[COUNTED_AS.get(result, "no_sni")] += 1
                if self.stop:
                    return
                time.sleep(0)
            self.counts = got
        except (sqlite3.Error, zlib.error, struct.error):
            return                          # the next start tries again
        finally:
            self.db.close()


# What reading or writing a day's file can raise when the file is damaged or
# the disk is full or failing. Anything else is a fault of the program.
ERRORS = (sqlite3.Error, zlib.error, struct.error, OSError, ValueError,
          EOFError)


def damaged(exc: BaseException) -> bool:
    """Whether the file itself is broken (trying again does not help), not
    the disk full, busy or failing at the moment."""
    if isinstance(exc, sqlite3.Error):
        return any(w in str(exc) for w in ("malformed", "not a database"))
    return not isinstance(exc, OSError) or isinstance(exc, gzip.BadGzipFile)


def said(exc: BaseException) -> str:
    """An error in one line, for the status file and the page."""
    text = " ".join(str(exc).split())[:200]
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__


def _rollback(db: sqlite3.Connection) -> None:
    try:
        db.execute("ROLLBACK")
    except sqlite3.Error:
        pass                    # SQLite did it itself


class Writer:
    """Collects rows in memory for at most a minute or so, then `flush()`
    writes them. Memory is bounded: past `max_pending` distinct rows in
    memory, new ones are counted in `dropped` and not kept.

    The rows may come from another thread than the one that flushes (the
    recorder's capture and its writer): taking them in is all that the two
    share, under a lock held for no longer than that.

    A write that fails loses nothing: the rows go back into memory, within
    its bound, for the next flush (`unwritten` counts what is lost all the
    same). A day file that is found damaged as it is written is set aside
    under another name, untouched, and a new one is begun for the rest of
    the day: recording what comes is worth more than one file."""

    # So many files of one day are set aside at most: a disk that breaks
    # each new one is not helped by another.
    MAX_ASIDE = 3

    def __init__(self, base: str, max_pending: int = 400_000):
        self.base = base
        ensure_dirs(base)
        self.max_pending = max_pending
        self._lock = threading.Lock()
        self._dns: dict[tuple[int, str], Counter] = defaultdict(Counter)
        self._conn: dict[tuple[int, str], list] = defaultdict(list)
        self._pending = 0
        # Of the rows in memory: what `heard` was told of already.
        self._told: dict[tuple[int, str], Counter] = {}
        self._days: dict[str, _Day] = {}
        self._part: dict[int, int] = {}
        self._recounts: dict[str, _Recount] = {}
        self.dropped = 0
        # Rows lost to a write that failed: they did not fit in memory
        # again, or could never be written.
        self.unwritten = 0
        # Rows of a day that is archived already: never written (a new hot
        # file would hide the archive), only counted.
        self.late = 0
        # The day being archived while this writes: its file is read, so
        # rows for it are late too.
        self.frozen = ""
        self.written = {"dns": 0, "conn": 0}
        # Told at each flush: the DNS answers since the last one, {(hour,
        # address): {(name, minute, type, flags): how many}}. Only to read.
        self.heard: Callable[[dict[tuple[int, str], Counter]], None
                             ] | None = None
        # How far the proxy's logs are read with what is in memory here:
        # {"live": ..., "back": ...}, or None if nobody says (add_conns).
        self.logs: dict | None = None
        # Hours into which connections were read back: they came after later
        # ones (HotDay.newest).
        self._mixed: set[int] = set()
        self.seq = 0
        self._days_at: dict[str, int] = {}
        self._conns: dict[str, int] = {}
        self._saved: dict | None = None
        # Hours that cannot be merged, their file being damaged, and why.
        self.broken: dict[int, str] = {}

    # -- rows ----------------------------------------------------------
    def add_dns(self, ts: int, ip: str, name: str, qtype: int, rcode: int,
                proxied: bool) -> None:
        hour, rest = divmod(int(ts), 3600)
        key = (name, rest // 60, qtype & 0xFFFF,
               (rcode & 0x0F) | (PROXIED if proxied else 0))
        with self._lock:
            rows = self._dns[(hour, ip)]
            if key not in rows:
                if self._pending >= self.max_pending:
                    self.dropped += 1
                    return
                self._pending += 1
            rows[key] += 1

    def add_conn(self, ts: float, ip: str, sni: str, down: int, up: int,
                 seconds: float, result: int, ended: bool = False) -> None:
        """A connection that began at `ts` and lasted `seconds`; `ended`:
        `ts` is when the proxy logged it, at its end. It is kept at its end
        either way."""
        dur = min(int(max(0.0, seconds) * 10), 0xFFFFFFFF)
        end = int(ts) if ended else math.ceil(ts + dur / 10)
        hour, rest = divmod(end, 3600)
        with self._lock:
            if self._pending >= self.max_pending:
                self.dropped += 1
                return
            self._pending += 1
            self._conn[(hour, ip)].append(
                (rest, sni, min(down, 0xFFFFFFFF), min(up, 0xFFFFFFFF), dur,
                 result))

    def add_conns(self, rows: list[tuple], **logs: dict) -> None:
        """Connections from the proxy's logs, (end, address, name, down, up,
        seconds, result) each, and with them how far the logs are read now
        (`live`, `back`): in one step, so that a flush at any moment has
        both or none."""
        ready = [(divmod(int(ts), 3600), ip, sni, min(down, 0xFFFFFFFF),
                  min(up, 0xFFFFFFFF),
                  min(int(max(0.0, seconds) * 10), 0xFFFFFFFF), result)
                 for ts, ip, sni, down, up, seconds, result in rows]
        with self._lock:
            if "back" in logs:
                self._mixed.update(hour for (hour, _), *_ in ready)
            for (hour, rest), ip, *row in ready:
                if self._pending >= self.max_pending:
                    self.dropped += 1
                    continue
                self._pending += 1
                self._conn[(hour, ip)].append((rest, *row))
            if logs:
                self.logs = {**(self.logs or {}), **logs}

    def go_on(self, at: Resume) -> None:
        """The states written from now on follow those of `at`."""
        self.seq, self._days_at = at.seq, dict(at.days)
        self._conns = dict(at.conns)

    @property
    def pending(self) -> int:
        return self._pending

    # -- files ---------------------------------------------------------
    def day(self, day: str) -> _Day:
        d = self._days.get(day)
        if d is None:
            path = hot_path(self.base, day)
            d = _Day(open_day(path, write=True))
            self._days[day] = d
            got = d.db.execute("SELECT v FROM meta WHERE k = 'conn_time'"
                               ).fetchone()
            d.starts = bool(got) and got[0] == CONN_START
            # After a restart the hour goes on: a part that is there already
            # must not be written over.
            for kind in ("dns", "conn"):
                for hour, part in d.db.execute(
                        f"SELECT hour, max(part) FROM {kind} GROUP BY hour"):
                    self._part[hour] = max(part, self._part.get(hour, 0))
            if not d.db.execute("SELECT 1 FROM meta WHERE k = 'counted'"
                                ).fetchone():
                r = _Recount(path)
                d.db.execute("DELETE FROM meta WHERE k = 'counts'")
                r.start()
                self._recounts[day] = r
        return d

    def _recounted(self) -> None:
        for day, r in list(self._recounts.items()):
            if r.is_alive():
                continue
            del self._recounts[day]
            d = self._days.get(day)
            if d and r.counts is not None:
                d.db.execute("BEGIN")
                add_counts(d.db, r.counts)
                d.db.execute("INSERT OR REPLACE INTO meta VALUES "
                             "('counted', 'whole')")
                conns = self._recounted_state(d.db)
                d.db.execute("COMMIT")
                if conns is not None:
                    self._conns[day] = conns

    @staticmethod
    def _recounted_state(db: sqlite3.Connection) -> int | None:
        """The number of connections beside the day's state follows: the ones
        counted now are not another recorder's."""
        got = dict(db.execute("SELECT k, v FROM meta WHERE k IN (?, 'counts')",
                              (LOG_POSITION,)).fetchall())
        if LOG_POSITION not in got:
            return None
        conns = int(json.loads(got["counts"]).get("conns", 0))
        db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)",
                   (LOG_POSITION, json.dumps(
                       {**json.loads(got[LOG_POSITION]), "conns": conns})))
        return conns

    def close_day(self, day: str) -> None:
        r = self._recounts.get(day)
        if r:
            r.stop = True
            r.join()
            self._recounted()
        d = self._days.pop(day, None)
        if d:
            try:
                d.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                d.db.close()

    def close(self) -> None:
        for day in list(self._days):
            self.close_day(day)

    def open_days(self) -> list[str]:
        return list(self._days)

    def waiting_days(self) -> set[str]:
        """The days of the rows in memory."""
        with self._lock:
            hours = {h for h, _ in (*self._dns, *self._conn)}
        return {day_of(h * 3600) for h in hours}

    def flush(self) -> int:
        """Write what is in memory. Returns the number of rows written.
        Raises the first error, once every other day is written; the rows
        it is about are in memory again."""
        with self._lock:
            dns, conn = self._dns, self._conn
            self._dns = defaultdict(Counter)
            self._conn = defaultdict(list)
            self._pending = 0
            logs = self.logs
            told, self._told = self._told, {}
        if self.heard:
            # Not again what could not be written the last time.
            self.heard({k: rows - told[k] if k in told else rows
                        for k, rows in dns.items()} if told else dns)
        state = None
        if logs is not None and logs != self._saved:
            self.seq += 1
            state = {"v": 1, "seq": self.seq, **logs}
        kept = False
        by_day: dict[str, list] = defaultdict(list)
        for kind, got in (("dns", dns), ("conn", conn)):
            for (hour, ip), rows in got.items():
                if rows:
                    by_day[day_of(hour * 3600)].append((kind, hour, ip,
                                                        rows))
        n = 0
        failed: BaseException | None = None
        for day, items in by_day.items():
            if day not in self._days and (day == self.frozen or
                                          os.path.exists(archive_path(
                                              self.base, day))):
                # A late row (a clock set back): its day is archived.
                self.late += sum(sum(rows.values()) if kind == "dns"
                                 else len(rows)
                                 for kind, _, _, rows in items)
                continue
            try:
                n += self._write_day(day, items, state)
            except (sqlite3.Error, OSError) as exc:
                failed = failed or exc
                self._keep(items)
                kept = True
            except ERRORS as exc:
                # The rows themselves cannot be written: trying them again
                # would keep every later one out as well.
                failed = failed or exc
                self.unwritten += sum(len(rows) for _, _, _, rows in items)
        self._recounted()
        if state is not None and not kept:
            self._write_position(state)
            self._saved = logs
        if failed is not None:
            raise failed
        return n

    def _write_position(self, state: dict) -> None:
        for d in (self._days_at, self._conns):
            for day in sorted(d)[:-STATES_KEPT]:
                del d[day]
        path = position_path(self.base)
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            os.chmod(path + ".tmp", 0o600)
            json.dump({**state, "days": self._days_at,
                       "conns": self._conns}, fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(path + ".tmp", path)

    def _is_in(self, day: str, state: dict | None) -> bool:
        """After a write that failed: whether it is in the file all the
        same. A disk may refuse the last step of one that is done."""
        try:
            got = _day_state(self.base, day)[0] if state else None
        except (*ERRORS, TypeError):
            return False
        return got is not None and got["seq"] == state["seq"]

    def _write_day(self, day: str, items: list, state: dict | None) -> int:
        """One day's rows, in one transaction: all of them, or none; with
        them the state of the proxy's logs they come from."""
        for again in (True, False):
            try:
                d = self.day(day)
                d.db.execute("BEGIN")
                try:
                    n = self._write(d, _by_start(day, items) if d.starts
                                    else items)
                    conns = self._write_state(d, items, state)
                    d.db.execute("COMMIT")
                except BaseException:
                    _rollback(d.db)
                    raise
                self._count(day, items, state, conns)
                return n
            except ERRORS as exc:
                # What this knew of the file (ids, parts) may not be in it.
                self._forget(day)
                if any(kind == "conn" for kind, *_ in items) and \
                        self._is_in(day, state):
                    self._count(day, items, state, None)
                    return sum(len(rows) for *_, rows in items)
                if not (again and isinstance(exc, sqlite3.Error)
                        and damaged(exc) and self._set_aside(day)):
                    raise
        raise AssertionError("not reached")

    def _write_state(self, d: _Day, items: list, state: dict | None
                     ) -> int | None:
        """The state, if it has rows of this day. Returns how many
        connections the file has counted with them."""
        if state is None or not any(kind == "conn" for kind, *_ in items):
            return None
        got = d.db.execute("SELECT v FROM meta WHERE k = 'counts'").fetchone()
        conns = int(json.loads(got[0]).get("conns", 0))
        d.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)",
                     (LOG_POSITION, json.dumps({**state, "conns": conns})))
        with self._lock:
            mixed = self._mixed & {h for k, h, *_ in items if k == "conn"}
        if mixed:
            got = d.db.execute("SELECT v FROM meta WHERE k = ?",
                               (MIXED,)).fetchone()
            d.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (
                MIXED, json.dumps(sorted(mixed.union(
                    json.loads(got[0]) if got else ())))))
        return conns

    def _count(self, day: str, items: list, state: dict | None,
               conns: int | None) -> None:
        for kind in self.written:
            self.written[kind] += sum(
                len(rows) for k, _, _, rows in items if k == kind)
        if conns is not None:
            self._days_at[day], self._conns[day] = state["seq"], conns

    def _forget(self, day: str) -> None:
        r = self._recounts.pop(day, None)
        if r:
            r.stop = True
            r.join()
        d = self._days.pop(day, None)
        if d:
            try:
                d.db.close()
            except sqlite3.Error:
                pass

    def _set_aside(self, day: str) -> bool:
        """A damaged file, as it is, under a name nothing else reads."""
        src = hot_path(self.base, day)
        if len([d for d, p in aside(self.base) if d == day
                and not p.endswith(("-wal", "-shm"))]) >= self.MAX_ASIDE:
            return False
        to = f"{src}.damaged-{int(time.time())}"
        while os.path.exists(to):
            to += "x"
        try:
            os.replace(src, to)
        except OSError:
            return False
        for end in ("-wal", "-shm"):
            try:
                os.replace(src + end, to + end)
            except FileNotFoundError:
                pass
            except OSError:
                return False        # a new file must not find the old -wal
        return True

    def _keep(self, items: list) -> None:
        """Rows that were not written, back into memory for the next time."""
        for kind, hour, ip, rows in items:
            with self._lock:
                if kind == "dns":
                    have = self._dns[(hour, ip)]
                    told = self._told.setdefault((hour, ip), Counter())
                    for key, count in rows.items():
                        if key not in have:
                            if self._pending >= self.max_pending:
                                self.unwritten += 1
                                continue
                            self._pending += 1
                        have[key] += count
                        told[key] += count
                else:
                    fit = rows[:max(0, self.max_pending - self._pending)]
                    self._conn[(hour, ip)].extend(fit)
                    self._pending += len(fit)
                    self.unwritten += len(rows) - len(fit)

    def _write(self, d: _Day, items: list) -> int:
        n = 0
        seen: dict[tuple[int, int], list[int]] = {}
        before: dict[tuple[int, int, int], list[int]] = {}
        # Per half hour of the day: the counts, and who was active.
        slots: dict[int, Counter] = defaultdict(Counter)
        active: dict[int, int] = defaultdict(int)
        named: dict[int, int] = defaultdict(int)
        minutes: dict[int, asked.Minutes] = defaultdict(dict)
        for kind, hour, ip, rows in items:
            part = self._part.get(hour, 0) + 1
            ipid = d.ip_id(ip)
            bit = 1 << (hour % 24)
            first = (hour % 24) * 2
            halves = (slots[first], slots[first + 1])
            sbits = (1 << first, 1 << (first + 1))
            used = 0
            if kind == "dns":
                packed = []
                ask = minutes[hour]
                for (name, minute, qtype, flags), count in rows.items():
                    a = ask.get((ipid, minute))
                    if a is None:
                        a = ask[(ipid, minute)] = [0, 0, 0]
                    a[0] += count
                    if (flags & 0x0F) == asked.NXDOMAIN:
                        a[2] += count
                    nid = d.name_id(name)
                    half = minute >= 30
                    counts = halves[half]
                    used |= sbits[half]
                    named[nid] |= sbits[half]
                    packed.append((nid, minute, qtype, flags,
                                   min(count, 0xFFFF)))
                    s = seen.setdefault((nid, ipid), [0, 0])
                    s[0] |= bit | (SEEN_OURS if flags & PROXIED
                                   else SEEN_UPSTREAM)
                    if (flags & 0x0F) in DNS_FAILED:
                        s[0] |= SEEN_FAILED
                        a[1] += count
                        counts["dns_failed"] += count
                    s[1] += count
                    counts["answers"] += count
                    counts["ours" if flags & PROXIED else "upstream"] += \
                        count
                packed.sort()
                blob = zlib.compress(b"".join(DNS_ROW.pack(*r)
                                              for r in packed), 6)
            else:
                packed = []
                for sec, sni, down, up, dur, result in rows:
                    nid = d.name_id(sni) if sni else 0
                    half = sec >= SLOT_S
                    counts = halves[half]
                    used |= sbits[half]
                    if nid:
                        named[nid] |= sbits[half]
                    packed.append((sec, nid, down, up, dur, result))
                    counts["conns"] += 1
                    counts["down"] += down
                    counts["up"] += up
                    if result:
                        counts[COUNTED_AS.get(result, "no_sni")] += 1
                    if nid:
                        # The hour in which it began, of this day or of
                        # one before.
                        back, h = (0, hour % 24) if d.starts else divmod(
                            (hour % 24 * 36000 + sec * 10 - dur) // 36000,
                            24)
                        bad = SEEN_FAILED if result else 0
                        s = seen.setdefault((nid, ipid), [0, 0])
                        s[1] += 1
                        if back:
                            s = before.setdefault((nid, ipid, -back), [0, 0])
                            s[1] += 1
                        s[0] |= 1 << h | bad
                packed.sort()
                blob = zlib.compress(b"".join(CONN_ROW.pack(*r)
                                              for r in packed), 6)
            d.db.execute(f"INSERT OR REPLACE INTO {kind} VALUES (?,?,?,?)",
                         (ipid, hour, part, blob))
            active[ipid] |= used
            n += len(packed)
        for hour, ask in minutes.items():
            d.db.execute("INSERT OR REPLACE INTO asked VALUES (?,?,?)",
                         (hour, self._part.get(hour, 0) + 1,
                          asked.pack_part(ask)))
        for hour in {h for _, h, _, _ in items}:
            self._part[hour] = self._part.get(hour, 0) + 1
        d.db.executemany(
            "INSERT INTO seen VALUES (?,?,?,?) ON CONFLICT(name, ip) DO "
            "UPDATE SET hours = hours | excluded.hours, n = n + excluded.n",
            [(nid, ipid, h, c) for (nid, ipid), (h, c) in seen.items()])
        d.db.executemany(
            "INSERT INTO seen_before VALUES (?,?,?,?,?) ON CONFLICT(name, ip,"
            " back) DO UPDATE SET hours = hours | excluded.hours, "
            "n = n + excluded.n",
            [(*k, h, c) for k, (h, c) in before.items()])
        d.db.executemany(
            "INSERT INTO active VALUES (?,?) ON CONFLICT(ip) DO UPDATE SET "
            "slots = slots | excluded.slots", list(active.items()))
        d.db.executemany(
            "INSERT INTO active_name VALUES (?,?) ON CONFLICT(name) DO "
            "UPDATE SET slots = slots | excluded.slots", list(named.items()))
        add_counts(d.db, sum(slots.values(), Counter()), slots)
        return n

    def compact(self, before_hour: int) -> int:
        """Merge the parts of every hour before `before_hour` into one blob
        per address (part 0), once: what comes for an hour after that (a
        clock set back; a connection's start, on a day that keeps starts)
        stays a part of its own. Rewriting a busy hour costs a second or
        more; a few rows more in it are not worth that every minute.
        Returns the number of hours merged."""
        done = 0
        self.broken = {h: why for h, why in self.broken.items() if
                       os.path.exists(hot_path(self.base, day_of(h * 3600)))}
        for day, d in list(self._days.items()):
            try:
                hours = _hours(d.db)
            except sqlite3.Error as exc:
                if not damaged(exc):
                    raise
                self.broken[_utc_midnight(day) // 3600] = said(exc)
                continue
            for hour in hours:
                if hour >= before_hour or hour in self.broken or any(
                        d.db.execute(f"SELECT 1 FROM {kind} WHERE hour = ? "
                                     "AND part = 0 LIMIT 1", (hour,)
                                     ).fetchone() for kind in KINDS):
                    continue
                d.db.execute("BEGIN")
                try:
                    _merge_hour(d.db, hour)
                    asked.merge(d.db, hour)
                    d.db.execute("COMMIT")
                except BaseException as exc:
                    _rollback(d.db)
                    if isinstance(exc, ERRORS) and damaged(exc):
                        # It stays in parts, readable or not; the others,
                        # and what is written from now on, go on.
                        self.broken[hour] = said(exc)
                        continue
                    raise
                self._part.pop(hour, None)
                done += 1
        return done

    def broken_days(self) -> dict[str, str]:
        """The days in which an hour could not be merged, and why."""
        return {day_of(h * 3600): why for h, why in dict(self.broken).items()}


KINDS = ("dns", "conn")


def _hours(db: sqlite3.Connection) -> list[int]:
    """The hours a day file holds, the oldest first. A step of the index
    for each: not a look at every row's."""
    out: set[int] = set()
    for kind in KINDS:
        hour = -1
        while True:
            hour, = db.execute(f"SELECT min(hour) FROM {kind} WHERE hour > ?",
                               (hour,)).fetchone()
            if hour is None:
                break
            out.add(hour)
    return sorted(out)


def _by_start(day: str, items: list) -> list:
    """The rows of a day that keeps starts (begun by 1.9.2-1.9.4), with the
    connections in the hour in which they began. One that began before the
    day is kept from its midnight on, with what is left of its duration:
    the day before may be archived, or never recorded."""
    first = _utc_midnight(day)
    conn: dict[tuple[int, str], list] = defaultdict(list)
    for kind, hour, ip, rows in items:
        if kind == "dns":
            continue
        for sec, sni, down, up, dur, result in rows:
            end = hour * 3600 + sec
            t = (end * 10 - dur) // 10
            if t < first:
                t, dur = first, (end - first) * 10
            conn[(t // 3600, ip)].append((t % 3600, sni, down, up, dur,
                                          result))
    return [i for i in items if i[0] == "dns"] + [
        ("conn", hour, ip, rows) for (hour, ip), rows in conn.items()]


def _merge_hour(db: sqlite3.Connection, hour: int) -> None:
    for kind, row in (("dns", DNS_ROW), ("conn", CONN_ROW)):
        by_ip: dict[int, list[bytes]] = defaultdict(list)
        for ipid, blob in db.execute(
                f"SELECT ip, rows FROM {kind} WHERE hour = ? ORDER BY ip, "
                "part", (hour,)):
            by_ip[ipid].append(zlib.decompress(blob))
        db.execute(f"DELETE FROM {kind} WHERE hour = ?", (hour,))
        out = []
        for ipid, blobs in by_ip.items():
            rows = [r for b in blobs for r in row.iter_unpack(b)]
            if kind == "dns":
                total: Counter = Counter()
                for nid, minute, qtype, flags, count in rows:
                    total[(nid, minute, qtype, flags)] += count
                rows = [(*k, min(c, 0xFFFF)) for k, c in total.items()]
            rows.sort()
            out.append((ipid, hour, 0, zlib.compress(
                b"".join(row.pack(*r) for r in rows), 6)))
        db.executemany(f"INSERT INTO {kind} VALUES (?,?,?,?)", out)


# ----------------------------------------------------------------------
# reading
# ----------------------------------------------------------------------

@dataclass
class Query:
    """What a search asks for. Times are seconds since the epoch; t1 is
    not included. A connection is in the range in which it began; with `on`
    (a complaint), in every one it was on in at any moment."""
    t0: int
    t1: int
    ip: str = ""
    domain: str = ""
    on: bool = False
    # What a search went on without: {day: "day"}, its file could not be
    # read; {day: "index"}, an archive that no longer says whether its times
    # are starts or ends. Filled as the rows are read; whoever shows the
    # rows shows this too (search.warnings).
    unread: dict[str, str] = field(default_factory=dict, compare=False)
    # Several addresses, each in its own times: a query for each (of_parts).
    # t0 and t1 are then those of all of them.
    parts: tuple[Query, ...] | None = None

    @classmethod
    def of_parts(cls, t0: int, t1: int, parts: list[tuple[str, int, int]],
                 domain: str = "", on: bool = False) -> Query:
        """(address, from, to) for each, `to` not included."""
        q = cls(t0, t1, on=on)
        return replace(q, parts=tuple(
            cls(a, b, ip, domain, on, unread=q.unread)
            for ip, a, b in parts))

    def conn_start(self, stored: int, dur: int, starts: bool) -> int | None:
        """When a connection began that a day keeps at `stored` and that
        lasted `dur` tenths of a second; None if it is not asked for.
        `starts`: the day keeps starts, not ends."""
        if starts:
            t = stored
            if t >= self.t1:
                return None
            if self.on:
                # The start was cut to a second and the duration to a tenth:
                # it ended up to 1.1 s after what the two make.
                return t if t >= self.t0 - LONG_S and \
                    t * 10 + dur + 11 > self.t0 * 10 else None
            return t if t >= self.t0 else None
        t = (stored * 10 - dur) // 10
        if t >= self.t1 or stored >= self.t1 + LONG_S or \
                (stored if self.on else t) < self.t0:
            return None
        return t

    def conn_span(self, starts: bool) -> tuple[int, int]:
        """The stored times (the second one not included) at which such a
        connection can be, in a day that keeps starts or ends."""
        if starts:
            return self.t0 - (LONG_S if self.on else 0), self.t1
        return self.t0, self.t1 + LONG_S

    def matches_name(self, name: str) -> bool:
        d = self.domain
        return not d or name == d or name.endswith("." + d)


def _row(kind: str, ts: int, ip: str, name: str, a, b, c, d) -> dict:
    if kind == "dns":
        qtype, flags, count = a, b, c
        return {"t": ts, "ip": ip, "kind": "dns", "name": name,
                "type": QTYPES.get(qtype, str(qtype)),
                "rcode": RCODES.get(flags & 0x0F, str(flags & 0x0F)),
                "proxied": bool(flags & PROXIED), "count": count}
    down, up, dur, result = a, b, c, d
    return {"t": ts, "ip": ip, "kind": "conn", "name": name, "down": down,
            "up": up, "seconds": dur / 10,
            "result": RESULTS.get(result, str(result))}


def _chunks(items: list, n: int = MAX_VARS) -> Iterator[list]:
    """`items` in slices small enough for one statement's values."""
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _marks(n: int) -> str:
    """(?,?,...): placeholders, never values."""
    return "(" + ",".join("?" * n) + ")"


def _like(domain: str) -> str:
    return "%." + domain.replace("\\", "\\\\").replace("%", "\\%").replace(
        "_", "\\_")


def _one_hour(blobs: list[bytes]) -> Iterable[tuple]:
    """The DNS rows of an address and hour, from all of its parts, as
    _merge_hour makes them one."""
    if len(blobs) == 1:
        return DNS_ROW.iter_unpack(zlib.decompress(blobs[0]))
    total: Counter = Counter()
    for blob in blobs:
        for *key, count in DNS_ROW.iter_unpack(zlib.decompress(blob)):
            total[tuple(key)] += count
    return ((*key, min(n, 0xFFFF)) for key, n in total.items())


class HotDay:
    """One hot day, read only."""

    def __init__(self, path: str, day: str):
        self.db = open_day(path, write=False)
        self.base_hour = _utc_midnight(day) // 3600
        self._names: dict[int, str] = {}
        try:
            meta = dict(self.db.execute(
                "SELECT k, v FROM meta WHERE k IN ('conn_time', 'writer', ?)",
                (MIXED,)))
            self.before = self.db.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'seen_before'"
                ).fetchone() is not None
        except sqlite3.Error:
            self.db.close()             # damaged: not to be guessed at
            raise
        # Begun by 1.9.2-1.9.4: a connection's time is when it began.
        self.starts = meta.get("conn_time") == CONN_START
        # Hours whose parts were not written in the order of their rows.
        self.mixed = frozenset(json.loads(meta.get(MIXED) or "[]"))
        # Begun by 1.9.1 or later: every row of `seen` says how it was
        # answered; none of it means a connection without a DNS answer.
        self.answered = "writer" in meta

    def close(self) -> None:
        self.db.close()

    def name(self, nid: int) -> str:
        n = self._names.get(nid)
        if n is None:
            r = self.db.execute("SELECT name FROM name WHERE id = ?",
                                (nid,)).fetchone()
            n = r[0] if r else "?"
            self._names[nid] = n
        return n

    def _ip(self, ipid: int) -> str:
        r = self.db.execute("SELECT ip FROM ip WHERE id = ?",
                            (ipid,)).fetchone()
        if r is None:
            raise sqlite3.DatabaseError("malformed: an address is missing")
        return r[0]

    def _ip_id(self, ip: str) -> int | None:
        r = self.db.execute("SELECT id FROM ip WHERE ip = ?", (ip,)).fetchone()
        return r[0] if r else None

    def name_ids(self, domain: str) -> dict[int, str]:
        return dict(self.db.execute(
            "SELECT id, name FROM name WHERE name = ? OR name LIKE ? "
            "ESCAPE '\\'", (domain, _like(domain))))

    # How many blobs are unpacked between two looks at `cancelled`.
    CANCEL_EVERY = 16

    def rows(self, q: Query, ipids: list[int] | None = None,
             cancelled: Callable[[], bool] | None = None,
             stored: bool = False) -> Iterator[dict]:
        """Every row of `q`, address by address (not in time order).
        `ipids`: only these addresses, by their id in this day. Stops when
        `cancelled()` says so, every few blobs. `stored`: every row of the
        day, with a connection's time as the file keeps it (the archive
        keeps the same)."""
        first, starts = self.base_hour * 3600, self.starts
        span = q.conn_span(starts)
        if first >= span[1] or first + 86400 <= span[0]:
            return                  # nothing of it can be asked for
        wanted = self.name_ids(q.domain) if q.domain else None
        if q.domain and not wanted:
            return
        # The addresses to read, in slices of at most MAX_VARS: None, all.
        some: list[int] | None = None
        if ipids is not None:
            if not ipids:
                return
            some = list(ipids)
        elif q.ip:
            ipid = self._ip_id(q.ip)
            if ipid is None:
                return
            some = [ipid]
        elif wanted is not None and len(wanted) <= 500:
            # Only the addresses that used the name, in those hours.
            ips: set[int] = set()
            for part in _chunks(list(wanted)):
                ips.update(ipid for (ipid,) in self.db.execute(
                    "SELECT DISTINCT ip FROM seen WHERE name IN "
                    + _marks(len(part)), part))
            if not ips:
                return
            if len(ips) <= 5000:
                some = sorted(ips)

        def slices(t0: int, t1: int) -> list[tuple[str, list]]:
            where, args = "hour BETWEEN ? AND ?", [t0 // 3600,
                                                   (t1 - 1) // 3600]
            return [(where, args)] if some is None else [
                (where + " AND ip IN " + _marks(len(part)), args + part)
                for part in _chunks(some)]
        ipnames: dict[int, str] = {}

        def ip_of(i: int) -> str:
            s = ipnames.get(i)
            if s is None:
                s = ipnames[i] = self._ip(i)
            return s
        blobs = 0

        def stop() -> bool:
            nonlocal blobs
            blobs += 1
            return (cancelled is not None
                    and blobs % self.CANCEL_EVERY == 0 and cancelled())
        for where_, args_ in slices(q.t0, q.t1):
            # An hour that is not merged yet is in several parts, and a
            # minute may be in two of them: one row all the same, as it will
            # be when the hour is merged.
            for (ipid, hour), parts in itertools.groupby(self.db.execute(
                    "SELECT ip, hour, rows FROM dns "
                    f"WHERE {where_} ORDER BY hour, ip, part"
                    if some is None else "SELECT ip, hour, rows FROM dns "
                    f"WHERE {where_} ORDER BY ip, hour, part", args_),
                    key=operator.itemgetter(0, 1)):
                blobs_ = []
                for *_, blob in parts:
                    if stop():
                        return
                    blobs_.append(blob)
                base = hour * 3600
                ip = ip_of(ipid)
                for nid, minute, qtype, flags, count in _one_hour(blobs_):
                    ts = base + minute * 60
                    if not q.t0 - 59 <= ts < q.t1:
                        continue
                    if wanted is not None and nid not in wanted:
                        continue
                    yield _row("dns", ts, ip, wanted[nid] if wanted else
                               self.name(nid), qtype, flags, count, 0)
        t0, t1 = q.t0, q.t1
        for where_, args_ in slices(*((t0, t1) if stored else span)):
            for ipid, hour, blob in self.db.execute(
                    f"SELECT ip, hour, rows FROM conn WHERE {where_}", args_):
                if stop():
                    return
                base = hour * 3600
                ip = ip_of(ipid)
                # Most of the hours after the range hold connections that
                # began after it too: told apart before anything else.
                late = 1 << 60 if stored or starts else (t1 - base) * 10
                for sec, nid, down, up, dur, result in CONN_ROW.iter_unpack(
                        zlib.decompress(blob)):
                    if sec * 10 - dur >= late:
                        continue
                    if wanted is not None and nid not in wanted:
                        continue
                    ts = base + sec
                    if not stored:
                        ts = q.conn_start(ts, dur, starts)
                        if ts is None:
                            continue
                    yield _row("conn", ts, ip, (wanted[nid] if wanted else
                                                self.name(nid)) if nid
                               else "", down, up, dur, result)

    def busiest(self, n: int) -> tuple[list[dict], list[dict]]:
        """(addresses, names) with the most rows of the day."""
        ips = [{"ip": self._ip(i), "n": c}
               for i, c in self.db.execute(
                   "SELECT ip, sum(n) FROM seen GROUP BY ip "
                   "ORDER BY 2 DESC LIMIT ?", (n,))]
        names = [{"name": self.name(i), "n": c, "ips": k,
                  "failed": bool(bad)}
                 for i, c, k, bad in self.db.execute(
                     "SELECT name, sum(n), count(*), max(hours & ?) FROM "
                     "seen GROUP BY name ORDER BY 2 DESC LIMIT ?",
                     (SEEN_FAILED, n))]
        return ips, names

    def each_name(self) -> list[tuple[str, int]]:
        """(name, its rows of the day) of all of them."""
        return self.db.execute(
            "SELECT coalesce(w.name, '?'), s.n FROM (SELECT name, sum(n) n "
            "FROM seen GROUP BY name) s LEFT JOIN name w ON w.id = s.name"
            ).fetchall()

    def of_each(self) -> list[tuple[str, int, int, int]]:
        """(address, its rows of the day, from when, to when) of all of them,
        to the half hour."""
        first = self.base_hour * 3600
        slots = dict(self.db.execute("SELECT ip, slots FROM active"))
        # Those are of the ends of connections, and these of the beginnings.
        began = {i: h.bit_length() - 1 for i, h in self.db.execute(
            "SELECT ip, min(hours & ?1 & -(hours & ?1)) FROM seen WHERE "
            "hours & ?1 GROUP BY ip", (HOURS,))}
        back = dict(self.db.execute(
            "SELECT ip, max(back) FROM seen_before GROUP BY ip")
            ) if self.before else {}
        out = []
        for i, n in self.db.execute("SELECT ip, sum(n) FROM seen GROUP BY ip"):
            m = slots.get(i) or (1 << SLOTS) - 1
            a = first + min(((m & -m).bit_length() - 1) * SLOT_S,
                            began.get(i, 24) * 3600)
            if i in back:           # some of it began on a day before
                a = first - 86400 * back[i]
            out.append((self._ip(i), n, a,
                        first + m.bit_length() * SLOT_S - 1))
        return out

    def newest(self, n: int) -> list[dict]:
        """The last `n` rows by the time they show: a DNS row its minute, a
        connection its start. Holds `n` rows and one blob, also when a part
        is a whole merged hour. Read from the newest part back, until what
        is left cannot be newer than what is held."""
        top: list[tuple] = []             # a heap of the newest n so far
        seq = 0
        for kind, row in (("dns", DNS_ROW), ("conn", CONN_ROW)):
            starts = kind == "conn" and self.starts
            for hour in self._hours_back(kind):
                base = hour * 3600
                if len(top) >= n and top[0][0] >= base + 3599:
                    break                 # every older hour is older
                # Parts are written one after the other: in one there is
                # nothing newer than in the one after it. Except in a merged
                # hour, among starts, which come when they end, and where
                # connections of before were read back meanwhile.
                newest = base + 3599
                ordered = not starts and not (kind == "conn"
                                              and hour in self.mixed)
                for part, in self.db.execute(
                        f"SELECT DISTINCT part FROM {kind} WHERE hour = ? "
                        "ORDER BY part DESC", (hour,)).fetchall():
                    if part and ordered and len(top) >= n and \
                            top[0][0] >= newest:
                        continue
                    last = 0
                    for ip, blob in self.db.execute(
                            f"SELECT ip.ip, rows FROM {kind} JOIN ip ON "
                            f"ip.id = {kind}.ip WHERE hour = ? AND part = ?",
                            (hour, part)):
                        for r in row.iter_unpack(zlib.decompress(blob)):
                            if kind == "dns":
                                ts = base + r[1] * 60
                                last = max(last, ts)
                            else:
                                ts = base + r[0]
                                last = max(last, ts)
                                if not starts:
                                    ts = (ts * 10 - r[4]) // 10
                            if len(top) >= n and ts <= top[0][0]:
                                continue
                            seq += 1
                            item = (ts, seq, kind, ip,
                                    r[0] if kind == "dns" else r[1], r[2:])
                            if len(top) < n:
                                heapq.heappush(top, item)
                            else:
                                heapq.heapreplace(top, item)
                    newest = min(newest, last)
        return [_row(kind, ts, ip, self.name(nid) if nid else "",
                     *(rest if kind == "conn" else (*rest, 0)))
                for ts, _, kind, ip, nid, rest in sorted(top, reverse=True)]

    def _hours_back(self, kind: str) -> Iterator[int]:
        """The hours that hold rows of `kind`, the newest first."""
        hour = 1 << 40
        while True:
            hour, = self.db.execute(
                f"SELECT max(hour) FROM {kind} WHERE hour < ?",
                (hour,)).fetchone()
            if hour is None:
                return
            yield hour

    def _seen_of(self, sql: str, names: list[int]) -> Iterator[tuple]:
        """`sql` ending in "IN ", for `names`, a slice of them at a time."""
        for part in _chunks(names):
            yield from self.db.execute(sql + _marks(len(part)), part)

    def _mask(self, q: Query, back: int = 0) -> int:
        """The hours of this day, or of the one `back` days before, that the
        range touches: bit h, the hour from h."""
        lo, hi = q.t0 // 3600, (q.t1 - 1) // 3600
        base = self.base_hour - 24 * back
        return sum(1 << h for h in range(24) if lo <= base + h <= hi)

    def who(self, q: Query) -> dict:
        """Who used the domain in the range, from `seen` alone: nothing is
        unpacked. A connection counts in the hour in which it began, also
        when that was on a day before (`seen_before`).

        ips     per address its first and last hour, how often, and how it
                was answered; `n` is of the whole log day
                asked for or not: `of` has from when to when that is
        hours   {day: {address: the hours, as bits}}, this day and others
        counts  how many addresses in each hour of this day
        names   per name how often, and how many addresses"""
        wanted = self.name_ids(q.domain)
        out: dict = {"ips": {}, "hours": {}, "counts": [0] * 24, "names": {}}
        if not wanted:
            return out
        mask = self._mask(q)
        ips: dict[str, list[int]] = {}      # first, last, flags, n
        of: dict[str, list[int]] = {}       # the first and last hour of n

        def counted(ip: str, hours: int, base: int) -> None:
            if m := hours & HOURS:
                a = base + (m & -m).bit_length() - 1
                b = base + m.bit_length() - 1
                was = of.setdefault(ip, [a, b])
                was[0], was[1] = min(was[0], a), max(was[1], b)
        # What began on a day before: counted there, not here.
        crossed: Counter = Counter()
        if self.before:
            for ip, hours, n, nid, back in self._seen_of(
                    "SELECT ip.ip, b.hours, b.n, b.name, b.back FROM "
                    "seen_before b JOIN ip ON ip.id = b.ip WHERE b.name IN ",
                    list(wanted)):
                crossed[(ip, nid)] += n
                got = hours & self._mask(q, back)
                if not got:
                    continue
                base = self.base_hour - 24 * back
                counted(ip, hours, base)
                day = out["hours"].setdefault(day_of(base * 3600), {})
                day[ip] = day.get(ip, 0) | got
                first = base + (got & -got).bit_length() - 1
                last = base + got.bit_length() - 1
                e = ips.setdefault(ip, [first, last, 0, 0])
                e[0], e[1] = min(e[0], first), max(e[1], last)
                e[2] |= hours & ~HOURS
                e[3] += n
                nm = out["names"].setdefault(wanted[nid], [0, 0])
                nm[0] += n
                nm[1] += 1
        own: dict[str, int] = {}
        mine: dict[str, list[int]] = {}     # flags, n
        if mask:
            for ip, hours, n, nid in self._seen_of(
                    "SELECT ip.ip, seen.hours, seen.n, seen.name FROM seen "
                    "JOIN ip ON ip.id = seen.ip WHERE seen.name IN ",
                    list(wanted)):
                if not hours & mask:
                    continue
                if crossed:
                    n -= crossed.get((ip, nid), 0)
                counted(ip, hours, self.base_hour)
                e = mine.get(ip)
                if e is None:
                    own[ip] = hours & mask
                    mine[ip] = [hours & ~HOURS, n]
                else:
                    own[ip] |= hours & mask
                    e[0] |= hours & ~HOURS
                    e[1] += n
                nm = out["names"].setdefault(wanted[nid], [0, 0])
                nm[0] += n
                nm[1] += 1
        out["hours"][day_of(self.base_hour * 3600)] = own
        for ip, (flags, n) in mine.items():
            m = own[ip]
            first = self.base_hour + (m & -m).bit_length() - 1
            last = self.base_hour + m.bit_length() - 1
            e = ips.get(ip)
            if e is None:
                ips[ip] = [first, last, flags, n]
            else:
                ips[ip] = [min(e[0], first), max(e[1], last), e[2] | flags,
                           e[3] + n]
        if len(wanted) == 1 and own:
            # With one name a row is one address, and SQLite adds the bits.
            row = self.db.execute(
                "SELECT " + ", ".join(f"sum((hours >> {h}) & 1)"
                                      for h in range(24))
                + " FROM seen WHERE name = ?", list(wanted)).fetchone()
            out["counts"] = [int(c or 0) if mask >> h & 1 else 0
                             for h, c in enumerate(row)]
        else:
            out["counts"] = hour_counts(own.values())
        for ip, (first, last, flags, n) in ips.items():
            out["ips"][ip] = {
                "first": first * 3600, "last": last * 3600 + 3599, "n": n,
                "of": (of[ip][0] * 3600, of[ip][1] * 3600 + 3599),
                # Connections alone: they came through us.
                "ours": bool(flags & SEEN_OURS) or (
                    self.answered and not flags & SEEN_UPSTREAM),
                "upstream": bool(flags & SEEN_UPSTREAM),
                "failed": bool(flags & SEEN_FAILED),
                "known": self.answered or bool(flags)}
        return out


def hour_counts(masks: Iterable[int]) -> list[int]:
    """Of so many addresses' hours, how many are in each."""
    counts = [0] * 24
    for m in masks:
        while m:
            low = m & -m
            counts[low.bit_length() - 1] += 1
            m ^= low
    return counts


# -- archive -----------------------------------------------------------------

MEMBER_BYTES = 4 << 20       # a gzip member every ~4 MB of text


def _tsv(r: dict) -> str:
    if r["kind"] == "dns":
        vals = [r["t"], r["ip"], "dns", r["name"], r["type"], r["rcode"],
                int(r["proxied"]), r["count"], "", "", "", ""]
    else:
        vals = [r["t"], r["ip"], "conn", r["name"], "", "", "", "",
                r["down"], r["up"], r["seconds"], r["result"]]
    return "\t".join(str(v) for v in vals) + "\n"


def _from_tsv(line: str) -> dict | None:
    f = line.rstrip("\n").split("\t")
    if len(f) != 12:
        return None
    try:
        if f[2] == "dns":
            return {"t": int(f[0]), "ip": f[1], "kind": "dns", "name": f[3],
                    "type": f[4], "rcode": f[5], "proxied": f[6] == "1",
                    "count": int(f[7])}
        return {"t": int(f[0]), "ip": f[1], "kind": "conn", "name": f[3],
                "down": int(f[8]), "up": int(f[9]), "seconds": float(f[10]),
                "result": f[11]}
    except ValueError:
        return None


def _ip_key(ip: str) -> tuple:
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


# Addresses read at once while archiving: with the lines of one batch in
# memory, not the day (a 10,000-address day took 7.6 GB that way).
ARCHIVE_BATCH = 64


class ArchiveExists(FileExistsError):
    """The day has an archive already, and the hot file is not a copy of
    it: neither is touched."""


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _drop_hot(src: str) -> int:
    hot_bytes = size_of(src) + size_of(src + "-wal")
    for p in (src, src + "-wal", src + "-shm"):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    return hot_bytes


class Stopped(Exception):
    """Archiving was given up: whoever asked for it has to end."""


def archive_day(base: str, day: str, level: int = 6,
                between: Callable[[str], None] = lambda day: None) -> dict:
    """Write the hot day as text, sorted by address and time, then delete
    the hot file. Returns sizes. The hot file stays if anything fails.

    Address by address, a batch at a time: memory holds one batch's lines
    and the name index, whatever the size of the day.

    An archive that is there already is never written over: only when the
    hot file says it was archived (the end of an earlier run was cut) is
    the hot file deleted; otherwise ArchiveExists. The archive is on the
    disk (fsync) before the hot day is deleted.

    `between(day)` is called before each batch: there the recorder writes
    what came meanwhile, or raises Stopped to give the archiving up."""
    src = hot_path(base, day)
    out, idx, nidx = (archive_path(base, day), index_path(base, day),
                      names_path(base, day))
    if os.path.exists(out):
        if meta(src, "archived") == "1":
            return {"day": day, "hot_bytes": _drop_hot(src),
                    "archive_bytes": size_of(out)}
        raise ArchiveExists(f"{day} is archived already")
    hd = HotDay(src, day)
    conn_time = CONN_START if hd.starts else CONN_END
    tmp = out + ".tmp"
    members: list[list] = []
    # name -> the members that hold it, in order: a member is cut once, so
    # each list is sorted as it grows (a set per name cost 200 bytes more).
    names: dict[str, list[int]] = defaultdict(list)
    try:
        everything = Query(_utc_midnight(day), _utc_midnight(day) + 86400)
        ips = sorted(hd.db.execute("SELECT id, ip FROM ip"),
                     key=lambda r: _ip_key(r[1]))
        with open(tmp, "wb") as fh:
            os.chmod(tmp, 0o600)
            buf: list[str] = []
            seen_here: set[str] = set()
            size, first, last = 0, None, None

            def cut() -> None:
                nonlocal buf, size, first, seen_here
                if not buf:
                    return
                at = fh.tell()
                fh.write(gzip.compress("".join(buf).encode(), level))
                for n in seen_here:
                    names[n].append(len(members))
                members.append([first, last, at, fh.tell() - at])
                buf, size, first, seen_here = [], 0, None, set()
            for i in range(0, len(ips), ARCHIVE_BATCH):
                between(day)
                batch = ips[i:i + ARCHIVE_BATCH]
                lines: dict[str, list] = defaultdict(list)
                for r in hd.rows(everything, [ipid for ipid, _ in batch],
                                 stored=True):
                    lines[r["ip"]].append((r["t"], r["kind"], r["name"],
                                           _tsv(r)))
                for _ipid, ip in batch:
                    rows = lines.pop(ip, None)
                    if not rows:
                        continue
                    rows.sort(key=lambda x: (x[0], x[1]))
                    if first is None:
                        first = ip
                    last = ip
                    for _t, _k, name, line in rows:
                        buf.append(line)
                        size += len(line)
                        if name:
                            seen_here.add(name)
                    if size >= MEMBER_BYTES:
                        cut()
            cut()
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise
    finally:
        hd.close()
    with open(nidx + ".tmp", "wb") as raw:
        os.chmod(nidx + ".tmp", 0o600)
        with gzip.GzipFile(fileobj=raw, mode="wb") as gz:
            gz.write(json.dumps(names).encode())
        raw.flush()
        os.fsync(raw.fileno())
    with open(idx + ".tmp", "w", encoding="utf-8") as fh:
        os.chmod(idx + ".tmp", 0o600)
        json.dump({"columns": COLUMNS, "notice": NOTICE,
                   "members": members, "conn_time": conn_time}, fh)
        fh.flush()
        os.fsync(fh.fileno())
    # From here the hot file is a copy of the archive: if what follows is
    # cut, the next run deletes it instead of archiving it again.
    db = sqlite3.connect(src, timeout=10, isolation_level=None)
    try:
        db.execute("INSERT OR REPLACE INTO meta VALUES ('archived', '1')")
    finally:
        db.close()
    os.replace(nidx + ".tmp", nidx)
    os.replace(idx + ".tmp", idx)
    os.replace(tmp, out)
    _fsync_dir(os.path.dirname(out))
    return {"day": day, "hot_bytes": _drop_hot(src),
            "archive_bytes": size_of(out)}


def _members_with(base: str, day: str, domain: str) -> set[int] | None:
    """The members that hold `domain` or a name under it; None if the day
    has no name index (archived by 1.7)."""
    try:
        with gzip.open(names_path(base, day), "rt", encoding="utf-8") as fh:
            names = json.load(fh)
    except (OSError, ValueError, EOFError):
        return None
    tail = "." + domain
    out: set[int] = set()
    for n, m in names.items():
        if n == domain or n.endswith(tail):
            out.update(m)
    return out


def archived_rows(base: str, day: str, q: Query,
                  cancelled: Callable[[], bool] = lambda: False
                  ) -> Iterator[dict]:
    """The rows of an archived day: only the members that can hold the
    address when there is one. A connection's time is its start, as on a
    fast day (HotDay.rows)."""
    path, idx = archive_path(base, day), index_path(base, day)
    try:
        with open(idx, encoding="utf-8") as fh:
            index = json.load(fh)
        members = index["members"]
        starts = index.get("conn_time") == CONN_START
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        members, starts = None, False
        q.unread[day] = "index"     # the whole of it is read, as ends
    first = _utc_midnight(day)
    span = q.conn_span(starts)
    if first >= span[1] or first + 86400 <= span[0]:
        return                      # nothing of it can be asked for
    # The day after the range, or before it, for its connections alone.
    only_conn = not (first < q.t1 and q.t0 - 59 < first + 86400)
    want = _ip_key(q.ip) if q.ip else None
    its = f"\t{q.ip}\t" if q.ip else ""
    holding = (_members_with(base, day, q.domain)
               if q.domain and members is not None else None)
    with open(path, "rb") as fh:
        if members is None:
            spans = [(0, os.path.getsize(path))]
        else:
            spans = [(at, ln) for i, (first, last, at, ln)
                     in enumerate(members)
                     if (want is None or _ip_key(first) <= want
                         <= _ip_key(last))
                     and (holding is None or i in holding)]
        for at, ln in spans:
            if cancelled():
                return
            fh.seek(at)
            text = gzip.decompress(fh.read(ln)).decode("utf-8", "replace")
            for line in text.splitlines():
                if only_conn and "\tconn\t" not in line or \
                        its not in line:        # without taking it apart
                    continue
                r = _from_tsv(line)
                if r is None or (q.ip and r["ip"] != q.ip):
                    continue
                # As a fast day: a DNS row is its minute's, a connection
                # its second's.
                if r["kind"] == "conn":
                    r["t"] = q.conn_start(r["t"], round(r["seconds"] * 10),
                                          starts)
                    if r["t"] is None:
                        continue
                elif not q.t0 - 59 <= r["t"] < q.t1:
                    continue
                if not q.matches_name(r["name"]):
                    continue
                yield r


# ----------------------------------------------------------------------
# what is there, housekeeping and the disk
# ----------------------------------------------------------------------

def days(base: str) -> dict[str, dict]:
    """day -> {"kind": hot|archive, "bytes": n}."""
    out: dict[str, dict] = {}
    for sub, kind in (("hot", "hot"), ("archive", "archive")):
        try:
            names = os.listdir(os.path.join(base, sub))
        except OSError:
            continue
        for n in names:
            m = DAY_RE.match(n)
            if not m:
                continue
            day = m.group(1)
            p = os.path.join(base, sub, n)
            extra = ((index_path(base, day), names_path(base, day))
                     if kind == "archive" else ())
            size = sum(size_of(x) for x in (p, p + "-wal", *extra))
            if not os.path.exists(p):
                continue                    # it went since it was listed
            e = out.setdefault(day, {"kind": kind, "bytes": 0})
            e["bytes"] += size
            if kind == "hot":
                e["kind"] = "hot"
    return out


def aside(base: str) -> list[tuple[str, str]]:
    """(day, path) of the day files that were damaged and set aside while
    they were written (Writer), the oldest first. Not among `days`: nothing
    searches them."""
    folder = os.path.join(base, "hot")
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return []
    got = [(ASIDE_RE.match(n), n) for n in names]
    return [(m.group(1), os.path.join(folder, n)) for m, n in got if m]


# Old days are archived at the hour of the server's day in which it has the
# least to do; until its days have shown which one, at this one.
QUIET_HOUR = 4


def quiet_hour(base: str, have: dict[str, dict], today: str) -> int:
    """The hour of the server's clock with the fewest rows, from what its
    last days counted per half hour. Of whole days alone: one with a day
    before it."""
    hours: Counter = Counter()
    whole = [d for d, e in sorted(have.items()) if e["kind"] == "hot"
             and d < today and day_of(_utc_midnight(d) - 1) in have][-7:]
    for day in whole:
        got = slot_counts(hot_path(base, day))
        for i in range(SLOTS) if got else ():
            at = time.localtime(_utc_midnight(day) + i * SLOT_S).tm_hour
            hours[at] += got["answers"][i] + got["conns"][i]
    if not hours:
        return QUIET_HOUR
    return min(range(24), key=lambda h: (hours[h], (h - QUIET_HOUR) % 24))


@dataclass
class Pace:
    """How fast fast days that are old enough are archived. One at the
    quietest hour of the day; one after the other with STEADY_S between them
    when more than FEW wait (fewer fast days were asked for), when one has
    waited LATE_DAYS, or when the disk gets full (`need`). The size limit
    never waits. `more`: the next one is to be done after STEADY_S."""
    need: bool = False
    more: bool = False
    FEW = 3
    LATE_DAYS = 2
    STEADY_S = 300


class Clock:
    """What time it is for what is too old: the clock's, unless it moved
    ahead otherwise than the time that passed. A wrong clock must not delete
    the log. The rule and the numbers are those of the history
    (resources.ClockGuard): after a jump of more than JUMP_S, or a start more
    than TRUST_S after the last look, the clock is not believed for TRUST_S,
    and then it is. Until then this goes by the time as it was known before,
    which goes on at its normal pace.

    The recorder and the dashboard take turns at it and start again, so it is
    kept in FILE: `ok`, the time believed at the last look; `wall`, the
    clock's then; `doubt`, whether the two differ; `held`, for how long;
    `first`, whether nothing but the days' names said so: recording may have
    been off for long, and that is no news."""
    FILE = "clock.json"

    def __init__(self, base: str, timer: Callable[[], float] = time.monotonic):
        self.path = os.path.join(base, self.FILE)
        self.timer = timer
        self._at: float | None = None
        self._wall = 0.0
        self._unsaved: dict | None = None

    def _read(self) -> dict | None:
        if self._unsaved is not None:
            return dict(self._unsaved)
        try:
            with open(self.path, encoding="utf-8") as fh:
                got = json.load(fh)
            return {"doubt": got["doubt"] is True,
                    "first": got.get("first") is True,
                    **{k: float(got[k]) for k in ("ok", "wall", "held")}}
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def look(self, wall: float) -> float:
        """The time to go by, without a trace: for what is only shown."""
        was = self._read()
        if was is None:
            return wall
        moved = wall - was["wall"]
        if was["doubt"] or moved > TRUST_S:
            return min(wall, was["ok"] + min(max(0.0, moved), TRUST_S))
        return wall

    def first_look(self) -> bool:
        return bool((self._read() or {}).get("first"))

    def left(self) -> float:
        """How long until the clock is believed."""
        return max(0.0, TRUST_S - (self._read() or {"held": 0.0})["held"])

    def jumped(self, wall: float) -> bool:
        """Whether the clock moved otherwise than the time since the last
        look here. Costs nothing: for every minute."""
        return self._at is not None and abs(
            wall - self._wall - (self.timer() - self._at)) > JUMP_S

    def now(self, wall: float, have: Iterable[str] = ()) -> float:
        """The time to go by, noted. `have`: the days kept, all that is known
        at the first look of all, and of a time when a version before 1.9.6
        ran, which does not look."""
        at, before = self.timer(), self._at
        self._at, self._wall = at, wall
        was = self._read()
        # Days of a clock that was ahead once say nothing.
        days_ = [d for d in map(_utc_midnight, have) if d <= wall + TRUST_S]
        ok = min(wall, max(days_) + 86400) if days_ else wall
        if was and before is None and not was["doubt"] and days_ \
                and ok > was["wall"]:
            was["ok"] = was["wall"] = ok
        if was is None:
            was = {"ok": ok, "wall": ok, "held": 0.0, "doubt": False,
                   "first": True}
            jumps = False
        else:
            jumps = True
        moved = wall - was["wall"]
        if before is not None:
            passed = max(0.0, at - before)
            jump = moved - passed
            ahead = jump > JUMP_S
        else:
            # Another process looked last: only the clock itself says how
            # long ago.
            passed = moved if 0 <= moved <= TRUST_S else 0.0
            jump = moved - passed
            ahead = jump > 0
        ok = was["ok"] + passed
        doubt = was["doubt"] or ahead
        held = 0.0 if abs(jump) > JUMP_S else was["held"] + passed
        if held >= TRUST_S or wall <= ok + JUMP_S:
            doubt = False                       # long enough, or put right
        if not doubt:
            ok, held = wall, 0.0
        first = doubt and was["first"] and not (jumps and ahead)
        noted = {"ok": ok, "wall": wall, "held": held, "doubt": doubt,
                 "first": first}
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                os.chmod(tmp, 0o600)
                json.dump(noted, fh)
            os.replace(tmp, self.path)
            self._unsaved = None
        except OSError:
            # No space: deleting what is too old is what makes some. This
            # process goes by what it knows until it can be written.
            self._unsaved = noted
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return ok


def housekeeping(base: str, now: float, pol: Policy, disk_total: int,
                 open_days: Iterable[str] | Callable[[], Iterable[str]] = (),
                 level: int = 6,
                 between: Callable[[str], None] = lambda day: None,
                 skip: Iterable[str] = (), pace: Pace | None = None,
                 clock: Clock | None = None) -> list[dict]:
    """See _housekeeping. One at a time: the recorder does it while it
    records, the dashboard while it does not; if one is at it, the other
    leaves it (and returns nothing)."""
    if not os.path.isdir(base):
        return []
    try:
        fd = os.open(os.path.join(base, ".housekeeping.lock"),
                     os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        # No space for a file, not even an empty one: the folder will do.
        fd = os.open(base, os.O_RDONLY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return []
        return _housekeeping(base, now, pol, disk_total, open_days, level,
                             between, skip, pace, clock)
    finally:
        os.close(fd)


def _housekeeping(base: str, now: float, pol: Policy, disk_total: int,
                  open_days, level: int, between: Callable[[str], None],
                  skip: Iterable[str], pace: Pace | None = None,
                  clock: Clock | None = None) -> list[dict]:
    """What the policy says to do with what is kept, in this order:

    1. delete days older than `keep_days`;
    2. archive fast days older than `hot_days`, a day late (HOT_EXTRA): all
       of them, or with a `pace` as it says;
    3. over the size limit: archive those that wait, then, with
       delete-oldest, delete the oldest archived days until it fits;
    4. still over it (only fast days left, or the stop policy): archive the
       oldest fast days early. That halves them and deletes nothing.

    Fast-search days are never deleted to make room. If it still does not
    fit, the collector stops recording (store.disk says `capped`). Days
    still open for writing are left alone, and so are those in `skip`.

    An error with one day (its file damaged, no space for the archive) is
    that day's alone: it stays as it is, the list says "failed" and why, and
    the others go on. `between`: see archive_day."""
    done: list[dict] = []
    have = days(base)
    trusted = clock.now(now, have) if clock else now
    today = _utc_midnight(day_of(trusted))
    leave = set(skip)

    def busy(day: str) -> bool:
        # Asked each time: `between` may have opened one.
        return day in leave or day in (open_days() if callable(open_days)
                                       else open_days)

    def failed(day: str, what: str, exc: BaseException) -> None:
        done.append({"day": day, "action": "failed", "why": said(exc),
                     "what": what, "damaged": damaged(exc)})
    _drop_tmp(base)

    def archive(day: str, why: str) -> dict | None:
        try:
            r = archive_day(base, day, level, between)
        except Stopped:
            raise
        except ArchiveExists:
            done.append({"day": day, "action": "kept",
                         "why": "an archive of this day exists already"})
            return None
        except Exception as exc:  # noqa: BLE001 - this day's, and said
            _drop_tmp(base)         # with no space left, this is some
            failed(day, "archive", exc)
            return None
        done.append({**r, "action": "archived", "why": why})
        return r

    def delete(day: str, why: str) -> None:
        try:
            delete_day(base, day)
        except OSError as exc:
            failed(day, "delete", exc)
            return
        done.append({"day": day, "action": "deleted", "why": why})

    def age(day: str) -> int:
        return (today - _utc_midnight(day)) // 86400
    for day in sorted({d for d, _ in aside(base)} - set(have)):
        if age(day) >= pol.keep_days:
            delete(day, "older than the days to keep")
    due = []
    for day, info in sorted(have.items()):
        if age(day) >= pol.keep_days:
            delete(day, "older than the days to keep")
        elif age(day) >= pol.hot_days + HOT_EXTRA and info["kind"] == "hot":
            due.append(day)

    def archive_due(enough: Callable[[], bool]) -> None:
        for day in list(due):
            if busy(day):
                continue
            due.remove(day)
            archive(day, "older than the fast days")
            if enough():
                break

    def hurry() -> bool:
        waiting = [d for d in due if not busy(d)]
        return bool(waiting) and (
            pace.need or len(waiting) > pace.FEW or age(waiting[0])
            >= pol.hot_days + HOT_EXTRA + pace.LATE_DAYS)
    if pace is None:
        archive_due(lambda: False)
    elif due:
        if hurry() or time.localtime(now).tm_hour == quiet_hour(
                base, have, day_of(trusted)):
            # One: that is one that could be.
            archive_due(lambda: done[-1]["action"] == "archived")
        pace.more = hurry()
    limit = pol.limit(disk_total)
    if not limit:
        return done
    # As store.disk counts: everything of the log, so that what this frees
    # is what the recorder needs to go on.
    if due and dir_bytes(base) > limit:
        # Before a day is deleted: those that only wait for their hour.
        archive_due(lambda: dir_bytes(base) <= limit)
    have, total = days(base), dir_bytes(base)
    if total > limit and pol.at_limit == "delete-oldest":
        for day in sorted(d for d, e in have.items()
                          if e["kind"] == "archive"):
            if total <= limit:
                break
            total -= have.pop(day)["bytes"]
            delete(day, "over the size limit")
    if total > limit:
        for day in sorted(d for d, e in have.items() if e["kind"] == "hot"
                          and d < day_of(now)):
            if total <= limit:
                break
            if busy(day):
                continue
            r = archive(day, "early, over the size limit")
            if r:
                total -= r["hot_bytes"] - r["archive_bytes"]
    return done


def _drop_tmp(base: str) -> None:
    """What an archiving cut short left behind. Only housekeeping archives,
    and it holds the lock: any of these is stale."""
    folder = os.path.join(base, "archive")
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for n in names:
        if n.endswith(".tmp"):
            try:
                os.unlink(os.path.join(folder, n))
            except OSError:
                pass


def dir_bytes(base: str) -> int:
    """What the log takes; a file still being written (.tmp) is not part
    of it yet."""
    total = 0
    for root, _dirs, files in os.walk(base):
        for f in files:
            if f.endswith(".tmp"):
                continue
            total += size_of(os.path.join(root, f))
    return total


def tidy(cfg, now: float | None = None, pace: Pace | None = None,
         clock: Clock | None = None) -> list[dict]:
    """Housekeeping when nothing records: no day is open."""
    base = cfg.activity_dir
    if not os.path.isdir(base):
        return []
    d = disk(base, cfg.activity_max_disk_percent)
    pace = pace or Pace()
    pace.need = d["near"] == "disk"
    now = time.time() if now is None else now
    return housekeeping(base, now, Policy.of(cfg), d["total_bytes"],
                        unread_days(base, cfg.log_files), pace=pace,
                        clock=clock or Clock(base))


def unread_days(base: str, files: dict[str, str]) -> list[str]:
    """The days whose connections the next recorder still reads back: it
    records nothing now, but it will. Archived, they would come too late."""
    at = read_position(base)
    if at is None:
        return []
    try:
        # As the next one will: from the oldest line it has not read.
        tail = slog.MultiTailer(files)
        tail.resume(at)
        since = tail.back_ts()
    except Exception:  # noqa: BLE001 - then it reads nothing back either
        return []
    return [] if since is None else [
        d for d in days(base) if d >= day_of(since)]


# When nothing was recorded, or no DNS answers were, or only some of them
# (one of several network cards): [from, to, what], in a
# file of its own beside the days, for as long as it is of one of them.
UNRECORDED = "unrecorded.json"
# Shorter is not noted: a restart takes some seconds, and an address asks for
# a name again within about a minute. It is what a search may still say.
UNRECORDED_LEAST_S = 60
UNRECORDED_MAX = 500
# What says more about the same time.
_LESS = {"some": ("dns", "all"), "dns": ("all",)}


def unrecorded(base: str) -> list[list]:
    """[[from, to, "dns" (the connections are there), "some" (so are some of
    the DNS answers) or "all"], ...], the oldest first. Before 1.9.7 "some"
    is read as "all"."""
    try:
        with open(os.path.join(base, UNRECORDED), encoding="utf-8") as fh:
            got = json.load(fh)
        return sorted([float(a), float(b), what if what in _LESS else "all"]
                      for a, b, what in got)
    except (OSError, ValueError, TypeError):
        return []


def note_unrecorded(base: str, since: float, until: float, what: str) -> None:
    if until - since < UNRECORDED_LEAST_S:
        return
    out: list[list] = []
    for a, b, kind in sorted([*unrecorded(base), [since, until, what]]):
        # Neighbours are one, also with a moment of recording in between.
        if out and out[-1][2] == kind and a - out[-1][1] < UNRECORDED_LEAST_S:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b, kind])
    # What says less than another about the same time goes.
    out = [e for e in out if not any(
        x[2] in _LESS.get(e[2], ()) and x[0] <= e[0] and e[1] <= x[1]
        for x in out)]
    first = min(days(base), default=None)
    if first:
        out = [e for e in out if e[1] > _utc_midnight(first)
               or e[1] == until]
    path = os.path.join(base, UNRECORDED)
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        os.chmod(path + ".tmp", 0o600)
        json.dump(out[-UNRECORDED_MAX:], fh)
    os.replace(path + ".tmp", path)


def disk(base: str, max_percent: float, pol: Policy | None = None) -> dict:
    """How full the disk is, and whether recording must stop (`capped`) or
    is close to it (`warn`, at 90%; `near` says which: "disk" or "limit").
    Two reasons to stop: the disk itself is `max_percent` full ("disk"), or
    the log is over its size limit after housekeeping did what it may
    ("limit").

    With delete-oldest the log stays just under its limit for good, by
    design, while archived days are left to delete: that is no warning.
    Near the limit warns only when reaching it would stop the recording
    (the stop policy, or only fast-search days left)."""
    st = os.statvfs(base)
    total = st.f_blocks * st.f_frsize
    free = st.f_bavail * st.f_frsize
    used_pct = 100.0 * (total - free) / total if total else 0.0
    mine = dir_bytes(base)
    cap_bytes = pol.limit(total) if pol else 0
    full = used_pct >= max_percent
    over = bool(cap_bytes and mine >= cap_bytes)
    capped = full or over
    near_disk = used_pct >= max_percent * 0.9
    near_limit = bool(cap_bytes and mine >= cap_bytes * 0.9) and not (
        pol.at_limit == "delete-oldest" and _has_archive(base))
    warn = capped or near_disk or near_limit
    return {"percent": round(used_pct, 1), "max_percent": max_percent,
            "bytes": mine, "max_bytes": int(cap_bytes), "capped": capped,
            "why": "disk" if full else "limit" if over else "",
            "warn": warn,
            "near": "disk" if near_disk else "limit" if near_limit else "",
            "free_bytes": free, "total_bytes": total}


def _has_archive(base: str) -> bool:
    """Whether an archived day is kept: one delete-oldest can delete."""
    try:
        return any(DAY_RE.match(n) and n.endswith(".tsv.gz")
                   for n in os.listdir(os.path.join(base, "archive")))
    except OSError:
        return False


def first_n(rows: Iterable[dict], n: int, offset: int = 0) -> list[dict]:
    """The first `offset + n` rows in time order, without sorting them all."""
    top = heapq.nsmallest(offset + n, rows,
                          key=lambda r: (r["t"], r["ip"], r["kind"],
                                         r["name"]))
    return top[offset:]
