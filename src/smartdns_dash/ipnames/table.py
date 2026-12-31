"""Who had an address, and when: ip-names.db, beside the history.

One row for each time that a user had an address. The same one comes again
when it ends, and is then the same row with an end. `ref` is the number that
the other system has for it, or 0: one user can have the same address from the
same second on for two subscriptions. A user's name is written once, with
what else the user is called (`shown`), so a row is small. Root only, like everything beside it. `ours` is set
where the end is not the other system's word but ours (close_absent).

Reading opens the file for each question and never waits for the fetching
(WAL). Without the file there are no names.
"""

from __future__ import annotations

import bisect
import contextlib
import ipaddress
import itertools
import json
import os
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from .adapter import Row

FILE = "ip-names.db"
SIDES = ("", "-wal", "-shm", "-journal")
_TABLES = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, shown TEXT);
CREATE TABLE IF NOT EXISTS spans(
    ip BLOB NOT NULL, start INTEGER NOT NULL, ref INTEGER NOT NULL,
    user INTEGER NOT NULL, end INTEGER, ours INTEGER,
    PRIMARY KEY(ip, start, ref, user)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS of_user ON spans(user, start);
CREATE INDEX IF NOT EXISTS open_now ON spans(start) WHERE end IS NULL;
CREATE INDEX IF NOT EXISTS ended ON spans(end) WHERE end IS NOT NULL;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
"""


def packed(ip: str) -> bytes:
    """As the table has it; b"" for what is no address."""
    try:
        return ipaddress.ip_address(ip).packed
    except ValueError:
        return b""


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
WORDS_S = 30
# "Certain", but not written down: who it was follows from what is around it.
INFERRED = "inferred"
GAP_S = 3600                # so long an address may be between two times of one
EDGE_S = 300                # so much of a time asked for may be without a user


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


class Times:
    """All that is known of one address (start, end, user), made ready to be
    asked often.

    An end may be the second in which the next one begins, or the one before
    it. In a second that both name, it is the new one's; and of two that
    begin in it, the one's that goes on. `last` has the last second that is
    each one's own.

    `infer`: nobody without an assignment gets through to this server. Then a
    short time without one belongs to the user before and after it, if that is
    the same one."""

    def __init__(self, rows: Iterable[tuple[int, int | None, str]],
                 infer: bool = False):
        self.infer = infer
        self.rows = _merge(list(rows))
        self.starts = [r[0] for r in self.rows]
        begins: dict[int, list[tuple]] = {}
        for r in self.rows:
            begins.setdefault(r[0], []).append(r)
        self.last = [FOR_EVER if r[1] is None else r[1] - any(
            x is not r and (r[0] < r[1] or x[1] is None or x[1] > r[1])
            for x in begins.get(r[1], ())) for r in self.rows]
        self.latest: list[int] = []     # of this one and all before it
        for t in self.last:
            self.latest.append(max(t, self.latest[-1] if self.latest else t))

    def within(self, t0: int, t1: int) -> list[int]:
        """Which of `rows` have a second of it, in the order of time."""
        out, i = [], bisect.bisect_right(self.starts, t1) - 1
        while i >= 0 and self.latest[i] >= t0:
            if self.last[i] >= t0:
                out.append(i)
            i -= 1
        return out[::-1]

    def _before(self, j: int, t: int) -> int | None:
        """Of the first `j` rows the one that ended last before `t`."""
        best = None
        for i in range(j - 1, -1, -1):
            if best is not None and self.last[best] >= self.latest[i]:
                break
            if self.starts[i] <= self.last[i] < t and (
                    best is None or self.last[i] > self.last[best]):
                best = i
        return best

    def _around(self, t0: int, t1: int) -> list[int]:
        """Of a time that is not one user's as a whole: the rows that say
        whose it is all the same, or none. Every part of it without a user
        has to lie between two times of that one, not more than GAP_S from
        each other; or, at its beginning or end, be short, with nobody else
        within GAP_S beyond it."""
        here = self.within(t0, t1)
        mine = {self.rows[i][2] for i in here}
        if len(mine) > 1:
            return []
        out, at = set(here), t0
        for i in [*here, None]:
            # The part before this row, or after the last one.
            until = t1 if i is None else self.starts[i] - 1
            if at <= until:
                j = bisect.bisect_right(self.starts, until)
                near, times = [], []
                k = self._before(j, at)
                if k is not None:
                    times.append((self.last[k], at - self.last[k]))
                if j < len(self.rows):
                    times.append((self.starts[j], self.starts[j] - until))
                for t, far in times:
                    rows = self.within(t, t)
                    near.append(({self.rows[r][2] for r in rows}, far, rows))
                if (len(near) == 2 and near[0][0] == near[1][0]
                        and len(near[0][0]) == 1
                        and times[1][0] - times[0][0] - 1 <= GAP_S):
                    mine |= near[0][0]
                    out.update(near[0][2], near[1][2])
                elif not here or until - at >= EDGE_S or any(
                        users != mine and far <= GAP_S
                        for users, far, _rows in near):
                    return []
            if i is not None:
                at = max(at, self.last[i] + 1)
        return sorted(out) if len(mine) == 1 else []

    def _which(self, t0: int, t1: int) -> tuple[list[int], bool | str]:
        here = self.within(t0, t1)
        if len(here) == 1:
            start, end, _user = self.rows[here[0]]
            if start <= t0 and (end is None or end >= t1):
                return here, True
        around = self._around(t0, t1) if self.infer else []
        return (around, INFERRED) if around else (here, False)

    def whose(self, t0: int, t1: int) -> tuple[list[str], bool | str]:
        """The users that had it from `t0` to `t1`, both included; and is it
        certain: one user, for all of that time, or INFERRED."""
        here, sure = self._which(t0, t1)
        return list(dict.fromkeys(self.rows[i][2] for i in here)), sure

    def at(self, t0: int, t1: int) -> tuple[list[Had], bool | str]:
        """The same with the times of each."""
        which, sure = self._which(t0, t1)
        here = [self.rows[i] for i in which]
        out, latest = [], -1            # the latest end before this one
        for i, (start, end, user) in enumerate(here):
            until = FOR_EVER if end is None else end
            shared = latest > start or any(
                x[0] < until for x in here[i + 1:i + 2])
            latest = max(latest, until)
            out.append(Had(user, start, end, shared))
        return out, sure


def judge(rows: list[tuple[int, int | None, str]], t0: int, t1: int
          ) -> tuple[list[Had], bool | str]:
    """Times.at(), for one question."""
    return Times(rows).at(t0, t1)


_SAME = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩يىك",
                      "01234567890123456789ییک", "\u200c\u200d")


def plain(text: str | None) -> str:
    """As a name is compared: Persian digits are digits, and the letters that
    an Arabic keyboard writes otherwise are the same ones."""
    return " ".join((text or "").translate(_SAME).casefold().split())


def _shown(db: sqlite3.Connection) -> str:
    """The column, or NULL in a file that 1.13.0 began and nothing has been
    written to since."""
    return "shown" if any(c[1] == "shown" for c in db.execute(
        "PRAGMA table_info(users)")) else "NULL"


class Table:
    def __init__(self, path: str, infer: bool = False):
        self.path, self.infer = path, infer     # see Times
        self._words: tuple[float, list[str]] | None = None

    def times(self, rows: Iterable[tuple[int, int | None, str]] = ()
              ) -> Times:
        return Times(rows, self.infer)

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
            ) -> list[tuple[list[Had], bool | str]]:
        """For each (address, from, to) as judge(). All that is asked of one
        address is one reading."""
        by_ip: dict[str, list[int]] = {}
        for i, (ip, _t0, _t1) in enumerate(asks):
            by_ip.setdefault(ip, []).append(i)
        out: list[tuple[list[Had], bool | str]] = [([], False)] * len(asks)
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
                    times = self.times(rows)
                    for i in of:
                        out[i] = times.at(asks[i][1], asks[i][2])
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

    def each(self, t0: int, t1: int, of: Iterable[bytes] | None = None
             ) -> Iterator[tuple[bytes, int, int | None, str]]:
        """Every (address as bytes, start, end, user) of that time, as they
        come. `of`: of these addresses. sqlite3.Error: that was not all."""
        with self._reading() as db:
            if db is None:
                return
            if of is not None:
                ips = iter(of)
                while some := list(itertools.islice(ips, 500)):
                    yield from db.execute(
                        "SELECT ip, start, end, name FROM spans JOIN users "
                        "ON users.id = spans.user WHERE ip IN ("
                        f"{','.join('?' * len(some))}) AND start <= ? AND "
                        "(end IS NULL OR end >= ?)", (*some, t1, t0))
                return
            # As a user's number, and each text once: there may be many.
            users = dict(db.execute("SELECT id, name FROM users"))
            for ip, start, end, user in db.execute(
                    "SELECT ip, start, end, user FROM spans WHERE end >= "
                    "?1 AND start <= ?2 UNION ALL SELECT ip, start, end, "
                    "user FROM spans WHERE end IS NULL AND start <= ?2",
                    (t0, t1)):
                if user in users:
                    yield ip, start, end, users[user]

    def spans(self, t0: int, t1: int, ips: Iterable[str]
              ) -> dict[str, list[tuple[int, int | None, str]]]:
        """The rows of each() of these addresses, for times()."""
        of = {packed(ip): ip for ip in ips}
        rows: dict[str, list] = {}
        try:
            for ip, *row in self.each(t0, t1, of):
                rows.setdefault(of[ip], []).append(tuple(row))
        except sqlite3.Error:
            return {}
        return rows

    def now(self, since: int) -> tuple[dict[str, str], int, int]:
        """Who has each address, or was the last to have it since then; how
        many users have one now, and how many addresses have a user."""
        with self._reading() as db:
            if db is None:
                return {}, 0, 0
            try:
                users = dict(db.execute("SELECT id, name FROM users"))
                ended = db.execute("SELECT ip, user FROM spans WHERE end >= ?"
                                   " ORDER BY end", (since,)).fetchall()
                here = db.execute("SELECT ip, user FROM spans WHERE end IS "
                                  "NULL ORDER BY start").fetchall()
            except sqlite3.Error:
                return {}, 0, 0
        return ({str(ipaddress.ip_address(ip)): users[user]
                 for ip, user in dict([*ended, *here]).items()
                 if user in users}, len({user for _ip, user in here}),
                len({ip for ip, _user in here}))

    @contextlib.contextmanager
    def asking(self, t0: int, t1: int) -> Iterator[Callable[[str], Times]]:
        """For one long piece of work: what is known of an address in that
        time, each read once and when it is first asked for."""
        got: dict[str, Times] = {}
        with self._reading() as db:
            def of(ip: str) -> Times:
                if ip not in got:
                    rows: list = []
                    if db:
                        with contextlib.suppress(sqlite3.Error, ValueError):
                            rows = self._known(db, ip, t0, t1)
                    got[ip] = self.times(rows)
                return got[ip]
            yield of

    def _known(self, db: sqlite3.Connection, ip: str, t0: int, t1: int
               ) -> list:
        more = GAP_S if self.infer else 0
        t0, t1 = t0 - more, t1 + more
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

    def users_called(self, text: str, since: int = 0, most: int = 20
                     ) -> tuple[list[str], bool]:
        """The same, in what else they are called, too, and however digits
        and letters are typed."""
        text = plain(text)
        with self._reading() as db:
            if db is None or not text:
                return [], False
            db.create_function("plain", 1, plain, deterministic=True)
            try:
                got = [r[0] for r in db.execute(
                    "SELECT name FROM (SELECT id, name, plain(name) AS a, "
                    f"plain({_shown(db)}) AS b FROM users) AS u WHERE "
                    "(instr(a, ?1) OR instr(b, ?1)) AND EXISTS (SELECT 1 FROM "
                    "spans WHERE user = u.id AND (end IS NULL OR end >= ?2)) "
                    "ORDER BY a = ?1 DESC, b = ?1 DESC, instr(a, ?1) = 1 "
                    "DESC, instr(b, ?1) = 1 DESC, name LIMIT ?3",
                    (text, since, most + 1))]
            except sqlite3.Error:
                return [], False
        return got[:most], len(got) > most

    def called(self, users: Iterable[str]) -> dict[str, str]:
        """What else each of them is called, of those that are."""
        out: dict[str, str] = {}
        with self._reading() as db, contextlib.suppress(sqlite3.Error):
            for user in dict.fromkeys(users) if db else ():
                row = db.execute(f"SELECT {_shown(db)} FROM users WHERE "
                                 "name = ?", (user,)).fetchone()
                if row and row[0] and row[0] != user:
                    out[user] = row[0]
        return out

    def all_words(self) -> list[str]:
        """Every name, and what else those users are called. Read again
        after half a minute."""
        now = time.monotonic()
        if self._words is None or now - self._words[0] > WORDS_S:
            got: set[str] = set()
            with self._reading() as db, contextlib.suppress(sqlite3.Error):
                for row in db.execute(f"SELECT name, {_shown(db)} FROM users"
                                      ) if db else ():
                    got.update(w for w in row if w)
            self._words = (now, sorted(got))
        return self._words[1]

    def any(self) -> bool:
        with self._reading() as db, contextlib.suppress(sqlite3.Error):
            return bool(db) and db.execute(
                "SELECT 1 FROM users LIMIT 1").fetchone() is not None
        return False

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
                if _shown(db) == "NULL":        # begun by 1.13.0
                    db.execute("ALTER TABLE users ADD COLUMN shown TEXT")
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

    def first(self) -> int | None:
        """Since when it is known who had which address: since the first end
        that is known. Of the time before it there is only what still went
        on then, however long that had been so."""
        return self.db.execute(
            "SELECT coalesce((SELECT min(end) FROM spans WHERE end IS NOT "
            "NULL), (SELECT min(start) FROM spans WHERE end IS NULL))"
            ).fetchone()[0]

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
                self.db.execute(
                    "INSERT INTO users(name, shown) VALUES(?, ?) ON CONFLICT "
                    "DO UPDATE SET shown = excluded.shown WHERE shown IS NOT "
                    "excluded.shown", (r.user, r.shown or None))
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
