"""Who had an address, and when: ip-names.db, beside the history.

One row for each time that a user had an address. The same one comes again
when it ends, and is then the same row with an end. `ref` is the number that
the other system has for it, or 0: one user can have the same address from the
same second on for two subscriptions. A user's name is written once, so a row
is small. Root only, like everything beside it. `ours` is set
where the end is not the other system's word but ours (close_absent).

Reading opens the file for each question and never waits for the fetching
(WAL). Without the file there are no names.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .adapter import Row

FILE = "ip-names.db"
SIDES = ("", "-wal", "-shm", "-journal")
_TABLES = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS spans(
    ip BLOB NOT NULL, start INTEGER NOT NULL, ref INTEGER NOT NULL,
    user INTEGER NOT NULL, end INTEGER, ours INTEGER,
    PRIMARY KEY(ip, start, ref, user)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS of_user ON spans(user, start);
CREATE INDEX IF NOT EXISTS open_now ON spans(start) WHERE end IS NULL;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
"""


def path_of(history_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(history_path)), FILE)


def files(path: str) -> list[str]:
    """All that belongs to it, as it exists now."""
    return [p for p in (*(path + s for s in SIDES),
                        *(path + ".damaged" + s for s in SIDES))
            if os.path.lexists(p)]


def delete(path: str) -> int:
    """All the names. How many files that were."""
    gone = files(path)
    for p in gone:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(p)
    return len(gone)


@dataclass(frozen=True)
class Had:
    """A user had the address from `start` to `end` (None: has it now).
    `shared`: for a part of that time somebody else is said to have had it,
    too."""
    user: str
    start: int
    end: int | None
    shared: bool = False


FOR_EVER = 1 << 40


def _merge(rows: list[tuple[int, int | None, str]]) -> list[tuple]:
    """In the order of time; one user's that touch or overlap are one."""
    out: list[list] = []
    last: dict[str, list] = {}
    for start, end, user in sorted(rows, key=lambda r: (r[0], r[2])):
        was = last.get(user)
        if was and (was[1] is None or start <= was[1] + 1):
            if was[1] is not None and (end is None or end > was[1]):
                was[1] = end
            continue
        last[user] = [start, end, user]
        out.append(last[user])
    return [tuple(r) for r in out]


def judge(rows: list[tuple[int, int | None, str]], t0: int, t1: int
          ) -> tuple[list[Had], bool]:
    """Who had it from `t0` to `t1`, both included, of all that is known of
    the address; and is it certain: one user, for all of that time.

    An end may be the second in which the next one begins, or the one before
    it. In a second that both name, it is the new one's; and of two that
    begin in it, the one's that goes on."""
    all_ = _merge(rows)

    def over(r: tuple) -> bool:
        """It ends in the first second asked for, and that is another's."""
        return r[1] == t0 and any(
            x[0] == t0 and x is not r and (
                r[0] < t0 or x[1] is None or x[1] > t0) for x in all_)
    here = [r for r in all_ if r[0] <= t1 and (r[1] is None or r[1] >= t0)
            and not over(r)]
    out, latest = [], -1                # the latest end before this one
    for i, (start, end, user) in enumerate(here):
        until = FOR_EVER if end is None else end
        shared = latest > start or any(
            x[0] < until for x in here[i + 1:i + 2])
        latest = max(latest, until)
        out.append(Had(user, start, end, shared))
    sure = (len(out) == 1 and out[0].start <= t0
            and (out[0].end is None or out[0].end >= t1))
    return out, sure


class Table:
    def __init__(self, path: str):
        self.path = path

    # -- reading -------------------------------------------------------
    @contextlib.contextmanager
    def _reading(self) -> Iterator[sqlite3.Connection | None]:
        """None: there are no names, or they cannot be read now."""
        db = None
        if os.path.isfile(self.path):
            with contextlib.suppress(sqlite3.Error):
                db = sqlite3.connect(self.path, timeout=2)
                db.execute("PRAGMA query_only=1")
        try:
            yield db
        finally:
            if db:
                db.close()

    def who(self, asks: list[tuple[str, int, int]]
            ) -> list[tuple[list[Had], bool]]:
        """For each (address, from, to) as judge(). All that is asked of one
        address is one reading."""
        by_ip: dict[str, list[int]] = {}
        for i, (ip, _t0, _t1) in enumerate(asks):
            by_ip.setdefault(ip, []).append(i)
        out: list[tuple[list[Had], bool]] = [([], False)] * len(asks)
        with self._reading() as db:
            if db is None:
                return out
            for ip, of in by_ip.items():
                try:
                    rows = self._known(db, ip, min(asks[i][1] for i in of),
                                       max(asks[i][2] for i in of))
                except (sqlite3.Error, ValueError):
                    continue
                if rows:
                    for i in of:
                        out[i] = judge(rows, asks[i][1], asks[i][2])
        return out

    def rows_of(self, ips: Iterable[str], t0: int, t1: int
                ) -> dict[str, list[tuple[int, int | None, str]]]:
        """All that is known of each address in that time, for judge()."""
        out = {}
        with self._reading() as db:
            for ip in ips if db else ():
                with contextlib.suppress(sqlite3.Error, ValueError):
                    out[ip] = self._known(db, ip, t0, t1)
        return out

    @staticmethod
    def _known(db: sqlite3.Connection, ip: str, t0: int, t1: int) -> list:
        return db.execute(
            "SELECT start, end, name FROM spans JOIN users ON users.id = "
            "spans.user WHERE ip = ? AND start <= ? AND (end IS NULL OR "
            "end >= ?)", (ipaddress.ip_address(ip).packed, t1, t0 - 1)
        ).fetchall()

    def users(self, text: str, since: int = 0, most: int = 20
              ) -> tuple[list[str], bool]:
        """Names that are, begin with or have `text`, in this order, of
        those with an address after `since`; are there more?"""
        like = "".join("\\" + c if c in "\\%_" else c for c in text)
        with self._reading() as db:
            if db is None or not text:
                return [], False
            try:
                got = [r[0] for r in db.execute(
                    "SELECT name FROM users WHERE name LIKE ? ESCAPE '\\' "
                    "AND EXISTS (SELECT 1 FROM spans WHERE user = users.id "
                    "AND (end IS NULL OR end >= ?)) "
                    "ORDER BY name = ? DESC, name LIKE ? ESCAPE '\\' DESC, "
                    "name LIKE ? ESCAPE '\\' DESC, name LIMIT ?",
                    (f"%{like}%", since, text, like, f"{like}%", most + 1))]
            except sqlite3.Error:
                return [], False
        return got[:most], len(got) > most

    def of_user(self, user: str, t0: int, t1: int, most: int = 500
                ) -> tuple[list[tuple[str, int, int | None]], bool]:
        """(address, from, to) of one user, the newest first; more?"""
        with self._reading() as db:
            if db is None:
                return [], False
            try:
                got = db.execute(
                    "SELECT ip, start, end FROM spans WHERE user = "
                    "(SELECT id FROM users WHERE name = ?) AND start <= ? "
                    "AND (end IS NULL OR end >= ?) ORDER BY start DESC, ip "
                    "LIMIT ?", (user, t1, t0, most + 1)).fetchall()
            except sqlite3.Error:
                return [], False
        return [(str(ipaddress.ip_address(ip)), start, end)
                for ip, start, end in got[:most]], len(got) > most

    def state(self) -> dict:
        """What the fetching has noted of itself."""
        with self._reading() as db:
            return _state(db) if db else {}

    def numbers(self) -> dict:
        """`ips`: addresses with a user now."""
        out = {"ips": 0, "bytes": 0}
        with self._reading() as db:
            if db is None:
                return out
            with contextlib.suppress(sqlite3.Error):
                out["ips"] = db.execute(
                    "SELECT count(DISTINCT ip) FROM spans WHERE end IS NULL"
                ).fetchone()[0]
                out["bytes"] = _size(db)
        return out

    # -- writing: one at a time (source.py) ------------------------------
    @contextlib.contextmanager
    def writing(self) -> Iterator[Writer]:
        db = self._open()
        try:
            yield Writer(db)
        finally:
            db.close()

    def _open(self) -> sqlite3.Connection:
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        # Root only from the first byte; SQLite's own files beside it follow.
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        for again in (True, False):
            db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            try:
                db.execute("PRAGMA auto_vacuum=INCREMENTAL")
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=NORMAL")
                db.execute("PRAGMA cache_size=-2000")       # 2 MB
                db.executescript(_TABLES)
                return db
            except sqlite3.DatabaseError as exc:
                db.close()
                if isinstance(exc, sqlite3.OperationalError) or not again:
                    raise
                # Not a database any more. Put away; the last days come again.
                for side in SIDES:
                    with contextlib.suppress(FileNotFoundError):
                        os.replace(self.path + side,
                                   f"{self.path}.damaged{side}")
                os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        raise AssertionError


def _state(db: sqlite3.Connection) -> dict:
    try:
        row = db.execute("SELECT value FROM meta WHERE key = 'state'"
                         ).fetchone()
        got = json.loads(row[0]) if row else {}
        return got if isinstance(got, dict) else {}
    except (sqlite3.Error, ValueError):
        return {}


def _size(db: sqlite3.Connection) -> int:
    n, free, page = (db.execute(f"PRAGMA {x}").fetchone()[0] for x in (
        "page_count", "freelist_count", "page_size"))
    return (n - free) * page


class Writer:
    def __init__(self, db: sqlite3.Connection):
        self.db = db

    @contextlib.contextmanager
    def _at_once(self) -> Iterator[None]:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def state(self) -> dict:
        return _state(self.db)

    def _note(self, state: dict) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta VALUES('state', ?)",
                        (json.dumps(state, ensure_ascii=False),))

    def note(self, state: dict) -> None:
        with self._at_once():
            self._note(state)

    def put(self, rows: Iterable[Row], state: dict | None = None,
            reading: int = 0) -> None:
        """The rows and, with them or not at all, the state (its cursor).
        `reading`: they are of the list of the open ones, read for so many
        times. A list may be older than a change: it opens nothing again
        that the other system has ended."""
        with self._at_once():
            for r in rows:
                ip = ipaddress.ip_address(r.ip).packed
                self.db.execute("INSERT OR IGNORE INTO users(name) VALUES(?)",
                                (r.user,))
                key = (ip, r.start, r.ref, self.db.execute(
                    "SELECT id FROM users WHERE name = ?",
                    (r.user,)).fetchone()[0])
                if r.ref:           # the same assignment: a user was renamed
                    self.db.execute(
                        "UPDATE OR IGNORE spans SET user = ?4 WHERE ip = ?1 "
                        "AND start = ?2 AND ref = ?3 AND user <> ?4", key)
                self.db.execute(
                    "INSERT INTO spans(ip, start, ref, user, end) "
                    "VALUES(?,?,?,?,?) "
                    "ON CONFLICT DO UPDATE SET end = excluded.end, "
                    "ours = NULL WHERE " + (
                        "ours = 1" if reading else
                        "end IS NOT excluded.end OR ours = 1"),
                    (*key, r.end))
                if reading and r.end is None:
                    self.db.execute("INSERT OR IGNORE INTO temp.listed "
                                    "VALUES(?,?,?,?,?)", (*key, reading))
            if state is not None:
                self._note(state)

    # -- the list of the open ones, against what is open here ------------
    def begin_list(self) -> None:
        self.db.execute("DROP TABLE IF EXISTS temp.listed")
        self.db.execute("CREATE TEMP TABLE listed(ip, start, ref, user, "
                        "reading, PRIMARY KEY(ip, start, ref, user, reading)) "
                        "WITHOUT ROWID")

    def listed(self, reading: int) -> int:
        return self.db.execute("SELECT count(*) FROM temp.listed WHERE "
                               "reading = ?", (reading,)).fetchone()[0]

    _ABSENT = ("end IS NULL AND start < ? AND NOT EXISTS (SELECT 1 FROM "
               "temp.listed l WHERE l.ip = spans.ip AND l.start = spans.start "
               "AND l.ref = spans.ref AND l.user = spans.user)")

    def open_ones(self, before: float) -> int:
        """That had begun before then."""
        return self.db.execute("SELECT count(*) FROM spans WHERE end IS NULL "
                               "AND start < ?", (int(before),)).fetchone()[0]

    def absent(self, before: float) -> int:
        """Open here, and in no reading of the list."""
        return self.db.execute(f"SELECT count(*) FROM spans WHERE "
                               f"{self._ABSENT}", (int(before),)
                               ).fetchone()[0]

    def close_absent(self, before: float, known: float) -> int:
        """When each ended is not known. It was still open at `known`, the
        last time that the whole list was read: later than that nobody is
        said to have had the address."""
        with self._at_once():
            return self.db.execute(
                "UPDATE spans SET end = max(start, ?), ours = 1 "
                f"WHERE {self._ABSENT}",
                (int(known), int(before))).rowcount

    def close_all(self, known: float) -> int:
        """They were told by another system, up to `known`."""
        with self._at_once():
            return self.db.execute("UPDATE spans SET end = max(start, ?), "
                                   "ours = 1 WHERE end IS NULL",
                                   (int(known),)).rowcount

    # -- how much is kept ------------------------------------------------
    def tidy(self, before: float, most_bytes: int) -> int:
        """Delete what ended before then, and while the file is over its
        limit the oldest of the rest. How many rows went for the limit."""
        if before > 0:              # it reads the whole table: once a day
            self._drop("end < ?", (int(before),))
        gone = 0
        while _size(self.db) > most_bytes:
            row = self.db.execute(
                "SELECT max(end) FROM (SELECT end FROM spans WHERE end IS NOT "
                "NULL ORDER BY end LIMIT max(1000, (SELECT count(*) / 20 "
                "FROM spans)))").fetchone()
            if row[0] is None:
                break                       # only open ones are left
            gone += self._drop("end <= ?", (row[0],))
        return gone

    def _drop(self, where: str, args: tuple) -> int:
        with self._at_once():
            n = self.db.execute(f"DELETE FROM spans WHERE {where}", args
                                ).rowcount
            if n:
                self.db.execute("DELETE FROM users WHERE NOT EXISTS (SELECT 1 "
                                "FROM spans WHERE user = users.id)")
        if n:
            self.db.execute("PRAGMA incremental_vacuum").fetchall()
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        return n
