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
                                  duration, result
    seen  (name, ip, hours, n)    who used a name, in which hours of the day
    active (ip, slots)            in which half hours of the day an address
                                  did anything (since 1.9.1)
    active_name (name, slots)     in which half hours a name was asked for
                                  or connected to (since 1.9.1)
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
import json
import os
import re
import sqlite3
import struct
import threading
import time
import zlib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

from .. import __version__
from .capture import QTYPES, RCODES

DNS_ROW = struct.Struct("<IBHBH")       # name id, minute, qtype, flags, count
CONN_ROW = struct.Struct("<HIIIIB")     # second, sni id, down, up, dur*10, result
PROXIED = 0x80
RESULTS = {0: "ok", 1: "no-origin", 2: "no-sni"}
DAY_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.(db|tsv\.gz)$")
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
CREATE TABLE IF NOT EXISTS active (ip INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS active_name (name INTEGER PRIMARY KEY,
    slots INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS dns_hour ON dns(hour);
CREATE INDEX IF NOT EXISTS conn_hour ON conn(hour);
"""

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
# header never has to unpack a day to say how much is in it.
COUNTS = ("answers", "ours", "upstream", "dns_failed", "conns",
          "conn_failed", "no_sni", "down", "up")
# Since 1.9.1 the same per half hour of the day (meta 'slot_counts':
# {count: [48]}, meta 'slot_minutes' = 30), and the half hours in which each
# address and each name was active (tables `active`, `active_name`): the
# header counts the server's own day, which is not a UTC day, exactly from
# its midnight in any zone at a whole or half hour. A file begun by an older
# version has none of these: its hours cannot be told apart.
SLOT_S = 1800
SLOTS = 86400 // SLOT_S
# The proxy writes a connection's line when it ends. Since 1.9.2 a day file
# (meta 'conn_time') and its archive (index 'conn_time') say "start": the
# time kept is when the connection began (the end less its duration). Days
# begun by an older version keep when it ended; their rows say so ("ended").
CONN_START = "start"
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
    Cheap: three small reads, nothing unpacked."""
    db = open_day(path, write=False)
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
        db = open_day(hot_path(base, day), write=False)
        try:
            hour, = db.execute("SELECT max(hour) FROM dns").fetchone()
            if hour is not None:
                return hour * 3600 + 60 * max(
                    r[1] for (blob,) in db.execute(
                        "SELECT rows FROM dns WHERE hour = ?", (hour,))
                    for r in DNS_ROW.iter_unpack(zlib.decompress(blob)))
        except (sqlite3.Error, ValueError, zlib.error):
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


def day_files(base: str, day: str) -> list[str]:
    """Every file of a day, hot or archived."""
    h = hot_path(base, day)
    return [archive_path(base, day), index_path(base, day),
            names_path(base, day), h, h + "-wal", h + "-shm"]


def delete_day(base: str, day: str) -> None:
    for p in day_files(base, day):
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
        db.executescript(SCHEMA)
        db.execute("INSERT OR IGNORE INTO meta VALUES ('notice', ?)",
                   (NOTICE,))
        if new:
            # Which version began the file, that it counts its hours, and
            # that a connection's time is when it began (since 1.9.2).
            db.executemany("INSERT OR IGNORE INTO meta VALUES (?, ?)",
                           [("counted", "whole"), ("writer", __version__),
                            ("slot_minutes", str(SLOT_S // 60)),
                            ("slot_counts", "{}"),
                            ("conn_time", CONN_START)])
        return db
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10,
                         isolation_level=None)
    return db


# ----------------------------------------------------------------------
# writing: the collector
# ----------------------------------------------------------------------

@dataclass
class _Day:
    db: sqlite3.Connection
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
                        got["conn_failed" if result == 1 else "no_sni"] += 1
                if self.stop:
                    return
                time.sleep(0)
            self.counts = got
        except (sqlite3.Error, zlib.error, struct.error):
            return                          # the next start tries again
        finally:
            self.db.close()


class Writer:
    """Collects rows in memory for at most a minute or so, then `flush()`
    writes them. Memory is bounded: past `max_pending` distinct rows in
    memory, new ones are counted in `dropped` and not kept.

    The rows may come from another thread than the one that flushes (the
    recorder's capture and its writer): taking them in is all that the two
    share, under a lock held for no longer than that."""

    def __init__(self, base: str, max_pending: int = 400_000):
        self.base = base
        ensure_dirs(base)
        self.max_pending = max_pending
        self._lock = threading.Lock()
        self._dns: dict[tuple[int, str], Counter] = defaultdict(Counter)
        self._conn: dict[tuple[int, str], list] = defaultdict(list)
        self._pending = 0
        self._days: dict[str, _Day] = {}
        self._part: dict[int, int] = {}
        self._recounts: dict[str, _Recount] = {}
        self.dropped = 0
        # Rows of a day that is archived already: never written (a new hot
        # file would hide the archive), only counted.
        self.late = 0
        self.written = {"dns": 0, "conn": 0}
        # day -> whether its file keeps a connection's start (conn_time).
        self._conn_start: dict[str, bool] = {}
        # Connections as the proxy logged them, until they are written.
        self._ended: list[tuple] = []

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
        """A connection kept at `ts`. `ended`: `ts` is when the proxy logged
        it, at its end; the time kept is decided when it is written
        (conn_time), by the thread that writes the day files."""
        row = (min(down, 0xFFFFFFFF), min(up, 0xFFFFFFFF),
               min(int(seconds * 10), 0xFFFFFFFF), result)
        with self._lock:
            if self._pending >= self.max_pending:
                self.dropped += 1
                return
            self._pending += 1
            if ended:
                self._ended.append((ts, ip, sni, seconds, row))
                return
            hour, rest = divmod(int(ts), 3600)
            self._conn[(hour, ip)].append((rest, sni, *row))

    def conn_time(self, end: float, seconds: float) -> float:
        """The time to keep for a connection the proxy logged at `end`:
        when it began, in a day file that keeps that; when it ended, in one
        begun by an older version (the day stays one or the other). One
        that began on such a day and ended on a newer one is kept at the
        newer day's midnight, the nearest time that day can hold."""
        start = end - max(0.0, seconds)
        if self._starts(day_of(start)):
            return start
        day = day_of(end)
        if day != day_of(start) and self._starts(day):
            return float(_utc_midnight(day))
        return end

    def _starts(self, day: str) -> bool:
        got = self._conn_start.get(day)
        if got is None:
            path = hot_path(self.base, day)
            d = self._days.get(day)
            if d is not None:
                r = d.db.execute("SELECT v FROM meta WHERE k = 'conn_time'"
                                 ).fetchone()
                got = bool(r) and r[0] == CONN_START
            elif os.path.exists(path):
                got = meta(path, "conn_time") == CONN_START
            else:
                # This writer begins it, unless it is archived already (a
                # late row: refused anyway).
                got = not os.path.exists(archive_path(self.base, day))
            if len(self._conn_start) > 8:
                self._conn_start.clear()
            self._conn_start[day] = got
        return got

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
            # After a restart the hour goes on: a part that is there already
            # must not be written over.
            for kind in ("dns", "conn"):
                for hour, part in d.db.execute(
                        f"SELECT hour, max(part) FROM {kind} GROUP BY hour"):
                    self._part[hour] = max(part, self._part.get(hour, 0))
            if not d.db.execute("SELECT 1 FROM meta WHERE k = 'counted'"
                                ).fetchone():
                self._recounts[day] = r = _Recount(path)
                d.db.execute("DELETE FROM meta WHERE k = 'counts'")
                r.start()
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
                d.db.execute("COMMIT")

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

    def flush(self) -> int:
        """Write what is in memory. Returns the number of rows written."""
        with self._lock:
            dns, conn, ended = self._dns, self._conn, self._ended
            self._dns = defaultdict(Counter)
            self._conn = defaultdict(list)
            self._ended = []
            self._pending = 0
        for end, ip, sni, seconds, row in ended:
            hour, rest = divmod(int(self.conn_time(end, seconds)), 3600)
            conn[(hour, ip)].append((rest, sni, *row))
        by_day: dict[str, list] = defaultdict(list)
        for (hour, ip), rows in dns.items():
            by_day[day_of(hour * 3600)].append(("dns", hour, ip, rows))
        for (hour, ip), rows in conn.items():
            by_day[day_of(hour * 3600)].append(("conn", hour, ip, rows))
        n = 0
        for day, items in by_day.items():
            if day not in self._days and os.path.exists(
                    archive_path(self.base, day)):
                # A late row (a clock set back): its day is archived.
                self.late += sum(sum(rows.values()) if kind == "dns"
                                 else len(rows)
                                 for kind, _, _, rows in items)
                continue
            d = self.day(day)
            d.db.execute("BEGIN")
            try:
                n += self._write(d, items)
                d.db.execute("COMMIT")
            except BaseException:
                d.db.execute("ROLLBACK")
                raise
        self._recounted()
        return n

    def _write(self, d: _Day, items: list) -> int:
        n = 0
        seen: dict[tuple[int, int], list[int]] = {}
        # Per half hour of the day: the counts, and who was active.
        slots: dict[int, Counter] = defaultdict(Counter)
        active: dict[int, int] = defaultdict(int)
        named: dict[int, int] = defaultdict(int)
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
                for (name, minute, qtype, flags), count in rows.items():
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
                        counts["dns_failed"] += count
                    s[1] += count
                    counts["answers"] += count
                    counts["ours" if flags & PROXIED else "upstream"] += \
                        count
                packed.sort()
                blob = zlib.compress(b"".join(DNS_ROW.pack(*r)
                                              for r in packed), 6)
                self.written["dns"] += len(packed)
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
                        counts["conn_failed" if result == 1 else "no_sni"] \
                            += 1
                    if nid:
                        s = seen.setdefault((nid, ipid), [0, 0])
                        s[0] |= bit | (SEEN_FAILED if result else 0)
                        s[1] += 1
                packed.sort()
                blob = zlib.compress(b"".join(CONN_ROW.pack(*r)
                                              for r in packed), 6)
                self.written["conn"] += len(packed)
            d.db.execute(f"INSERT OR REPLACE INTO {kind} VALUES (?,?,?,?)",
                         (ipid, hour, part, blob))
            active[ipid] |= used
            n += len(packed)
        for hour in {h for _, h, _, _ in items}:
            self._part[hour] = self._part.get(hour, 0) + 1
        d.db.executemany(
            "INSERT INTO seen VALUES (?,?,?,?) ON CONFLICT(name, ip) DO "
            "UPDATE SET hours = hours | excluded.hours, n = n + excluded.n",
            [(nid, ipid, h, c) for (nid, ipid), (h, c) in seen.items()])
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
        per address. Returns the number of hours merged."""
        done = 0
        for d in list(self._days.values()):
            hours = [h for (h,) in d.db.execute(
                "SELECT DISTINCT hour FROM dns WHERE part > 0 AND hour < ? "
                "UNION SELECT DISTINCT hour FROM conn WHERE part > 0 AND "
                "hour < ?", (before_hour, before_hour))]
            for hour in hours:
                d.db.execute("BEGIN")
                try:
                    _merge_hour(d.db, hour)
                    d.db.execute("COMMIT")
                except BaseException:
                    d.db.execute("ROLLBACK")
                    raise
                self._part.pop(hour, None)
                done += 1
        return done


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
    not included."""
    t0: int
    t1: int
    ip: str = ""
    domain: str = ""

    def matches_name(self, name: str) -> bool:
        d = self.domain
        return not d or name == d or name.endswith("." + d)


def _row(kind: str, ts: int, ip: str, name: str, a, b, c, d,
         ended: bool = False) -> dict:
    if kind == "dns":
        qtype, flags, count = a, b, c
        return {"t": ts, "ip": ip, "kind": "dns", "name": name,
                "type": QTYPES.get(qtype, str(qtype)),
                "rcode": RCODES.get(flags & 0x0F, str(flags & 0x0F)),
                "proxied": bool(flags & PROXIED), "count": count}
    down, up, dur, result = a, b, c, d
    r = {"t": ts, "ip": ip, "kind": "conn", "name": name, "down": down,
         "up": up, "seconds": dur / 10,
         "result": RESULTS.get(result, str(result))}
    if ended:
        r["ended"] = True           # `t` is when it ended (an older day)
    return r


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


class HotDay:
    """One hot day, read only."""

    def __init__(self, path: str, day: str):
        self.db = open_day(path, write=False)
        self.base_hour = _utc_midnight(day) // 3600
        self._names: dict[int, str] = {}
        try:
            got = self.db.execute(
                "SELECT v FROM meta WHERE k = 'conn_time'").fetchone()
        except sqlite3.Error:
            got = None
        # Begun before 1.9.2: a connection's time is when it ended.
        self.ended = not (got and got[0] == CONN_START)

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
             cancelled: Callable[[], bool] | None = None) -> Iterator[dict]:
        """Every row of `q`, address by address (not in time order).
        `ipids`: only these addresses, by their id in this day. Stops when
        `cancelled()` says so, every few blobs."""
        h0, h1 = q.t0 // 3600, (q.t1 - 1) // 3600
        wanted = self.name_ids(q.domain) if q.domain else None
        if q.domain and not wanted:
            return
        where, args = "hour BETWEEN ? AND ?", [h0, h1]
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
        slices = ([(where, args)] if some is None else
                  [(where + " AND ip IN " + _marks(len(part)), args + part)
                   for part in _chunks(some)])
        ipnames: dict[int, str] = {}

        def ip_of(i: int) -> str:
            s = ipnames.get(i)
            if s is None:
                s = self.db.execute("SELECT ip FROM ip WHERE id = ?",
                                    (i,)).fetchone()[0]
                ipnames[i] = s
            return s
        blobs = 0

        def stop() -> bool:
            nonlocal blobs
            blobs += 1
            return (cancelled is not None
                    and blobs % self.CANCEL_EVERY == 0 and cancelled())
        for where_, args_ in slices:
            for ipid, hour, blob in self.db.execute(
                    f"SELECT ip, hour, rows FROM dns WHERE {where_}", args_):
                if stop():
                    return
                base = hour * 3600
                ip = ip_of(ipid)
                for nid, minute, qtype, flags, count in DNS_ROW.iter_unpack(
                        zlib.decompress(blob)):
                    ts = base + minute * 60
                    if not q.t0 - 59 <= ts < q.t1:
                        continue
                    if wanted is not None and nid not in wanted:
                        continue
                    yield _row("dns", ts, ip, wanted[nid] if wanted else
                               self.name(nid), qtype, flags, count, 0)
        for where_, args_ in slices:
            for ipid, hour, blob in self.db.execute(
                    f"SELECT ip, hour, rows FROM conn WHERE {where_}", args_):
                if stop():
                    return
                base = hour * 3600
                ip = ip_of(ipid)
                for sec, nid, down, up, dur, result in CONN_ROW.iter_unpack(
                        zlib.decompress(blob)):
                    ts = base + sec
                    if not q.t0 <= ts < q.t1:
                        continue
                    if wanted is not None and nid not in wanted:
                        continue
                    yield _row("conn", ts, ip, (wanted[nid] if wanted else
                                                self.name(nid)) if nid
                               else "", down, up, dur, result, self.ended)

    def busiest(self, n: int) -> tuple[list[dict], list[dict]]:
        """(addresses, names) with the most rows of the day."""
        ips = [{"ip": self.db.execute("SELECT ip FROM ip WHERE id = ?",
                                      (i,)).fetchone()[0], "n": c}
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

    def newest(self, n: int) -> list[dict]:
        """The last `n` rows: from the parts that were written last. Holds
        `n` rows and one blob, also when the newest part is a whole merged
        hour."""
        top: list[tuple] = []             # a heap of the newest n so far
        seq = 0
        parts = self.db.execute(
            "SELECT DISTINCT hour, part FROM dns UNION "
            "SELECT DISTINCT hour, part FROM conn "
            "ORDER BY hour DESC, part DESC").fetchall()
        for hour, part in parts:
            if len(top) >= n:
                break
            for kind, row in (("dns", DNS_ROW), ("conn", CONN_ROW)):
                for ip, blob in self.db.execute(
                        f"SELECT ip.ip, rows FROM {kind} JOIN ip ON "
                        f"ip.id = {kind}.ip WHERE hour = ? AND part = ?",
                        (hour, part)):
                    for r in row.iter_unpack(zlib.decompress(blob)):
                        ts = hour * 3600 + (r[1] * 60 if kind == "dns"
                                            else r[0])
                        if len(top) >= n and ts <= top[0][0]:
                            continue
                        seq += 1
                        item = (ts, seq, kind, ip,
                                r[0] if kind == "dns" else r[1], r[2:])
                        if len(top) < n:
                            heapq.heappush(top, item)
                        else:
                            heapq.heapreplace(top, item)
        return [_row(kind, ts, ip, self.name(nid) if nid else "",
                     *(rest if kind == "conn" else (*rest, 0)),
                     ended=self.ended)
                for ts, _, kind, ip, nid, rest in sorted(top, reverse=True)]

    def _seen_of(self, sql: str, names: list[int]) -> Iterator[tuple]:
        """`sql` ending in "IN ", for `names`, a slice of them at a time."""
        for part in _chunks(names):
            yield from self.db.execute(sql + _marks(len(part)), part)

    def addresses(self, q: Query) -> list[dict]:
        """Who used the domain on this day, from `seen`: per address the
        first and last hour within the range, and how often that day."""
        wanted = self.name_ids(q.domain)
        if not wanted:
            return []
        lo, hi = q.t0 // 3600, (q.t1 - 1) // 3600
        mask = sum(1 << h for h in range(24)
                   if lo <= self.base_hour + h <= hi)
        out: dict[str, list[int]] = {}
        for ip, hours, n in self._seen_of(
                "SELECT ip.ip, seen.hours, seen.n FROM seen JOIN ip ON "
                "ip.id = seen.ip WHERE seen.name IN ", list(wanted)):
            if not hours & mask:
                continue
            e = out.setdefault(ip, [0, 0])
            e[0] |= hours & mask
            e[1] += n
        res = []
        for ip, (hours, n) in out.items():
            hs = [h for h in range(24) if hours >> h & 1]
            res.append({"ip": ip, "first": (self.base_hour + hs[0]) * 3600,
                        "last": (self.base_hour + hs[-1]) * 3600 + 3599,
                        "n": n})
        return res

    def who(self, q: Query) -> dict:
        """Who used the domain in the range, from `seen` alone: per address
        its hours, how often and how it was answered; per hour how many
        addresses; per name how often. Nothing is unpacked."""
        wanted = self.name_ids(q.domain)
        out = {"ips": {}, "hours": {}, "names": {}}
        if not wanted:
            return out
        lo, hi = q.t0 // 3600, (q.t1 - 1) // 3600
        mask = sum(1 << h for h in range(24)
                   if lo <= self.base_hour + h <= hi)
        if not mask:
            return out
        # Addresses per hour. With one name a row is one address, and SQLite
        # adds the bits up; with several, an address counts once, below.
        row = self.db.execute(
            "SELECT " + ", ".join(f"sum((hours >> {h}) & 1)"
                                  for h in range(24))
            + " FROM seen WHERE name = ?", list(wanted)).fetchone() \
            if len(wanted) == 1 else None
        ips: dict[str, list[int]] = {}
        for ip, hours, n, nid in self._seen_of(
                "SELECT ip.ip, seen.hours, seen.n, seen.name FROM seen JOIN "
                "ip ON ip.id = seen.ip WHERE seen.name IN ", list(wanted)):
            if not hours & mask:
                continue
            e = ips.setdefault(ip, [0, 0, 0])
            e[0] |= hours & mask
            e[1] |= hours & ~HOURS
            e[2] += n
            nm = out["names"].setdefault(wanted[nid], [0, 0])
            nm[0] += n
            nm[1] += 1
        if row is None:
            counts = [0] * 24
            for hours, _flags, _n in ips.values():
                for h in range(24):
                    if hours >> h & 1:
                        counts[h] += 1
        else:
            counts = [int(c or 0) if mask >> h & 1 else 0
                      for h, c in enumerate(row)]
        out["hours"] = {(self.base_hour + h) * 3600: c
                        for h, c in enumerate(counts) if c}
        for ip, (hours, flags, n) in ips.items():
            hs = [h for h in range(24) if hours >> h & 1]
            out["ips"][ip] = {
                "first": (self.base_hour + hs[0]) * 3600,
                "last": (self.base_hour + hs[-1]) * 3600 + 3599,
                "n": n, "hours": len(hs),
                "ours": bool(flags & SEEN_OURS),
                "upstream": bool(flags & SEEN_UPSTREAM),
                "failed": bool(flags & SEEN_FAILED),
                "known": bool(flags)}
        return out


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
    hot_bytes = sum(os.path.getsize(p) for p in (src, src + "-wal")
                    if os.path.exists(p))
    for p in (src, src + "-wal", src + "-shm"):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    return hot_bytes


def archive_day(base: str, day: str, level: int = 6) -> dict:
    """Write the hot day as text, sorted by address and time, then delete
    the hot file. Returns sizes. The hot file stays if anything fails.

    Address by address, a batch at a time: memory holds one batch's lines
    and the name index, whatever the size of the day.

    An archive that is there already is never written over: only when the
    hot file says it was archived (the end of an earlier run was cut) is
    the hot file deleted; otherwise ArchiveExists. The archive is on the
    disk (fsync) before the hot day is deleted."""
    src = hot_path(base, day)
    out, idx, nidx = (archive_path(base, day), index_path(base, day),
                      names_path(base, day))
    if os.path.exists(out):
        if meta(src, "archived") == "1":
            return {"day": day, "hot_bytes": _drop_hot(src),
                    "archive_bytes": os.path.getsize(out)}
        raise ArchiveExists(f"{day} is archived already")
    hd = HotDay(src, day)
    conn_start = not hd.ended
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
                batch = ips[i:i + ARCHIVE_BATCH]
                lines: dict[str, list] = defaultdict(list)
                for r in hd.rows(everything, [ipid for ipid, _ in batch]):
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
                   "members": members,
                   **({"conn_time": CONN_START} if conn_start else {})}, fh)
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
            "archive_bytes": os.path.getsize(out)}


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


def conn_ended(base: str, day: str, kind: str) -> bool:
    """Whether a kept day keeps a connection's end (recorded before
    1.9.2) rather than its start."""
    if kind == "hot":
        return meta(hot_path(base, day), "conn_time") != CONN_START
    try:
        with open(index_path(base, day), encoding="utf-8") as fh:
            return json.load(fh).get("conn_time") != CONN_START
    except (OSError, ValueError, AttributeError):
        return True


def archived_rows(base: str, day: str, q: Query,
                  cancelled: Callable[[], bool] = lambda: False
                  ) -> Iterator[dict]:
    """The rows of an archived day: only the members that can hold the
    address when there is one."""
    path, idx = archive_path(base, day), index_path(base, day)
    try:
        with open(idx, encoding="utf-8") as fh:
            index = json.load(fh)
        members = index["members"]
        ended = index.get("conn_time") != CONN_START
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        members, ended = None, True
    want = _ip_key(q.ip) if q.ip else None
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
                r = _from_tsv(line)
                # As a fast day: a DNS row is its minute's, a connection
                # its second's.
                if r is None or not (q.t0 - 59 if r["kind"] == "dns"
                                     else q.t0) <= r["t"] < q.t1:
                    continue
                if q.ip and r["ip"] != q.ip:
                    continue
                if not q.matches_name(r["name"]):
                    continue
                if ended and r["kind"] == "conn":
                    r["ended"] = True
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
            size = sum(os.path.getsize(x) for x in (p, p + "-wal", *extra)
                       if os.path.exists(x))
            e = out.setdefault(day, {"kind": kind, "bytes": 0})
            e["bytes"] += size
            if kind == "hot":
                e["kind"] = "hot"
    return out


def housekeeping(base: str, now: float, pol: Policy, disk_total: int,
                 open_days: Iterable[str] = (),
                 level: int = 6) -> list[dict]:
    """See _housekeeping. One at a time: the recorder does it while it
    records, the dashboard while it does not; if one is at it, the other
    leaves it (and returns nothing)."""
    if not os.path.isdir(base):
        return []
    fd = os.open(os.path.join(base, ".housekeeping.lock"),
                 os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return []
        return _housekeeping(base, now, pol, disk_total, open_days, level)
    finally:
        os.close(fd)


def _housekeeping(base: str, now: float, pol: Policy, disk_total: int,
                  open_days: Iterable[str] = (),
                  level: int = 6) -> list[dict]:
    """What the policy says to do with what is kept, in this order:

    1. delete days older than `keep_days`;
    2. archive fast days older than `hot_days`, a day late (HOT_EXTRA);
    3. over the size limit, with delete-oldest: delete the oldest archived
       days until it fits;
    4. still over it (only fast days left, or the stop policy): archive the
       oldest fast days early. That halves them and deletes nothing.

    Fast-search days are never deleted to make room. If it still does not
    fit, the collector stops recording (store.disk says `capped`). Days
    still open for writing are left alone."""
    done: list[dict] = []
    today = _utc_midnight(day_of(now))
    busy = set(open_days)
    _drop_tmp(base)
    have = days(base)

    def archive(day: str, why: str) -> dict | None:
        try:
            r = archive_day(base, day, level)
        except ArchiveExists:
            done.append({"day": day, "action": "kept",
                         "why": "an archive of this day exists already"})
            return None
        done.append({**r, "action": "archived", "why": why})
        return r
    for day, info in sorted(have.items()):
        age = (today - _utc_midnight(day)) // 86400
        if age >= pol.keep_days:
            delete_day(base, day)
            done.append({"day": day, "action": "deleted",
                         "why": "older than the days to keep"})
        elif age >= pol.hot_days + HOT_EXTRA and info["kind"] == "hot" \
                and day not in busy:
            archive(day, "older than the fast days")
    limit = pol.limit(disk_total)
    if not limit:
        return done
    have = days(base)
    # As store.disk counts: everything of the log, so that what this frees
    # is what the recorder needs to go on.
    total = dir_bytes(base)
    if total > limit and pol.at_limit == "delete-oldest":
        for day in sorted(d for d, e in have.items()
                          if e["kind"] == "archive"):
            if total <= limit:
                break
            total -= have.pop(day)["bytes"]
            delete_day(base, day)
            done.append({"day": day, "action": "deleted",
                         "why": "over the size limit"})
    if total > limit:
        for day in sorted(d for d, e in have.items() if e["kind"] == "hot"
                          and d not in busy and d < day_of(now)):
            if total <= limit:
                break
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
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def tidy(cfg, now: float | None = None) -> list[dict]:
    """Housekeeping when nothing records: no day is open."""
    base = cfg.activity_dir
    if not os.path.isdir(base):
        return []
    total = disk(base, cfg.activity_max_disk_percent)["total_bytes"]
    return housekeeping(base, time.time() if now is None else now,
                        Policy.of(cfg), total)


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
