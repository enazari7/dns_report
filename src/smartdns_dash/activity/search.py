"""Searching the activity log: by address, by domain, by time.

A search runs as a job in a thread, so that one over archived days can be
followed and cancelled; a search over hot days alone is done before the
page asks the first time.
"""

from __future__ import annotations

import base64
import csv
import heapq
import io
import ipaddress
import json
import os
import queue
import secrets
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from ..i18n import M, fa
from ..sources import domains as dom
from . import store
from .store import Query

PAGE = 500
# Without an address or a domain, rows of every address: this many hours.
MAX_ALL_HOURS = 6
# With a domain and no address, the rows (not the addresses): this long.
MAX_DOMAIN_ROWS_S = 86400
EXPORT_MAX = 200_000
# Rows of a CSV export written at a time.
EXPORT_CHUNK = 5000
MAX_RANGE_S = 200 * 86400
# Paging without a cursor (a page from before 1.9.2) goes this deep at most;
# with one, any depth holds one page of rows.
MAX_OFFSET = 10 * PAGE
# Pages a search can be followed back through.
MAX_BACK = EXPORT_MAX // PAGE


class BadQuery(ValueError):
    def __init__(self, en: str, fa: str):
        super().__init__(en)
        self.msg = {"en": en, "fa": fa}


def make_query(ip: str, domain: str, t0: int, t1: int) -> Query:
    ip, domain = (ip or "").strip(), (domain or "").strip().lower()
    if ip:
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            raise BadQuery("That is not an IP address.",
                           "این یک آدرس IP نیست.") from None
    if domain:
        domain = dom.normalize(domain)
        if not dom.valid_hostname(domain):
            raise BadQuery("That is not a domain name.",
                           "این یک نام دامنه نیست.")
    if t1 <= t0:
        raise BadQuery("The end of the range is before its start.",
                       "پایان بازه پیش از شروع آن است.")
    if t1 - t0 > MAX_RANGE_S:
        raise BadQuery("The range is longer than what is kept.",
                       "بازه از آن‌چه نگه داشته می‌شود طولانی‌تر است.")
    if not ip and not domain and t1 - t0 > MAX_ALL_HOURS * 3600:
        raise BadQuery(
            f"Without an address or a domain, the range can be at most "
            f"{MAX_ALL_HOURS} hours.",
            f"بدون آدرس یا دامنه، بازه حداکثر {fa(MAX_ALL_HOURS)} ساعت می‌تواند "
            "باشد.")
    return Query(t0, t1, ip, domain)


def days_of(base: str, q: Query, have: dict | None = None
            ) -> list[tuple[str, str]]:
    """(day, hot|archive|missing) for every day the range touches."""
    have = store.days(base) if have is None else have
    out = []
    day = store._utc_midnight(store.day_of(q.t0))
    while day < q.t1:
        d = store.day_of(day)
        out.append((d, have[d]["kind"] if d in have else "missing"))
        day += 86400
    return out


def files_of(base: str, q: Query, have: dict | None = None
             ) -> list[tuple[str, str]]:
    """(day, hot|archive) for every kept day that can hold rows of the
    query, oldest first: those the range touches, and those where its
    connections are kept that ended after it (store.LONG_S) or, for a
    complaint on a day that keeps starts, began before it."""
    wide = Query(q.t0 - (store.LONG_S if q.on else 0), q.t1 + store.LONG_S)
    return [(d, k) for d, k in days_of(base, wide, have) if k != "missing"]


def day_rows(base: str, day: str, kind: str, q: Query,
             cancelled: Callable[[], bool] = lambda: False
             ) -> Iterator[dict]:
    """The rows of the query that one day's file holds."""
    if q.parts is not None:
        noon, near = store._utc_midnight(day) + 43200, 2 * 86400 + store.LONG_S
        for part in q.parts:
            # A user may have had a hundred addresses: most are of other days.
            if not part.t0 - near < noon < part.t1 + near:
                continue
            if not cancelled() and (day, kind) in files_of(base, part, {
                    day: {"kind": kind}}):
                yield from day_rows(base, day, kind, part, cancelled)
        return
    kind = store.kind_now(base, day, kind)
    if not kind:
        q.unread[day] = "day"       # deleted since it was listed
        return
    if kind == "archive":
        yield from store.archived_rows(base, day, q, cancelled)
        return
    hd = store.HotDay(store.hot_path(base, day), day)
    try:
        yield from hd.rows(q, cancelled=cancelled)
    finally:
        hd.close()


def asked_days(base: str, q: Query) -> set[str]:
    """The days the range itself touches. One of them that is damaged fails
    a search over it; one beside them, read for connections alone, does
    not: the search goes on, and says so (`q.unread`)."""
    return {d for d, _ in days_of(base, q)}


def rows(base: str, q: Query, cancelled: Callable[[], bool] = lambda: False,
         progress: Callable[[int, int], None] = lambda done, total: None,
         go_on: bool = False) -> Iterator[dict]:
    """Every row of the query, day by day (in time order within none).
    `go_on`: past any damaged day, not only one beside the range."""
    asked = set() if go_on else asked_days(base, q)
    todo = files_of(base, q)
    for i, (day, kind) in enumerate(todo):
        if cancelled():
            return
        progress(i, len(todo))
        try:
            yield from day_rows(base, day, kind, q, cancelled)
        except store.ERRORS:
            if day in asked:
                raise
            q.unread[day] = "day"
    progress(len(todo), len(todo))


def warnings(q: Query) -> list[dict]:
    """What the rows of a search are without, in words: for every view, and
    for the CSV."""
    days = {what: ", ".join(sorted(d for d, w in q.unread.items()
                                   if w == what)) for what in ("day", "index")}
    out = []
    if days["day"]:
        out.append(M(
            f"The log file of {days['day']} could not be read: connections "
            "that began or ended on that day may be missing here.",
            f"فایل لاگ \u2066{days['day']}\u2069 خوانده نشد: اتصال‌هایی که آن "
            "روز شروع یا تمام شده‌اند شاید این‌جا نباشند."))
    if days["index"]:
        out.append(M(
            f"The index of the archived day {days['index']} could not be "
            "read: a connection's time there may be its end, not its start.",
            f"نمایهٔ روز بایگانی \u2066{days['index']}\u2069 خوانده نشد: زمان "
            "یک اتصال در آن شاید پایان آن باشد، نه شروعش."))
    return out


def whole_days(base: str, q: Query, now: float | None = None) -> list[dict]:
    """When counts that are of whole log days answer for a range that covers
    only a part of one: said, in words."""
    now = time.time() if now is None else now
    for day, kind in days_of(base, q):
        first = store._utc_midnight(day)
        if kind == "hot" and (q.t0 > first
                              or q.t1 < min(first + 86400, now)):
            at = time.strftime("%H:%M", time.localtime(first))
            return [M(
                "On the fast days, how often, and whether an answer failed or "
                "was ours, is counted for whole days of the log, which here "
                f"begin at {at}: it may include what is outside this range. "
                "The addresses, their hours and the chart are of the range, to "
                "the hour.",
                "در روزهای سریع، تعداد دفعات و این‌که جوابی ناموفق یا از ما بوده "
                "برای روزهای کامل لاگ شمرده می‌شود که این‌جا از "
                f"\u2066{at}\u2069 شروع می‌شوند: شاید چیزی بیرون از این بازه را هم "
                "داشته باشد. آدرس‌ها، ساعت‌هایشان و نمودار با دقت یک ساعت مال همین "
                "بازه‌اند.")]
    return []


def _local(ts: float, seconds: bool = False) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S" if seconds else
                         "%Y-%m-%d %H:%M", time.localtime(ts))


def shown(r: dict) -> dict:
    return {**r, "when": _local(r["t"], r["kind"] == "conn")}


# -- pages ---------------------------------------------------------------

def order(r: dict) -> tuple:
    """Rows in time order, and every field after the time: one total
    order, so that a page can begin right after the last row shown. Without
    the count of a DNS row: it grows while its minute goes on, and the row
    is the same one."""
    if r["kind"] == "dns":
        rest = (r["type"], r["rcode"], int(bool(r["proxied"])), 0)
    else:
        rest = (r["down"], r["up"], r["seconds"], r["result"])
    return (r["t"], r["ip"], r["kind"], r["name"], *rest)


def _key_ok(k) -> bool:
    if not (isinstance(k, list) and len(k) == 8
            and type(k[0]) is int and all(isinstance(x, str)
                                          for x in k[1:4])):
        return False
    if k[2] == "dns":
        return (isinstance(k[4], str) and isinstance(k[5], str)
                and type(k[6]) is int and type(k[7]) is int)
    return (k[2] == "conn" and type(k[4]) is int and type(k[5]) is int
            and type(k[6]) in (int, float) and isinstance(k[7], str))


def _cursor(key: tuple, same: int) -> str:
    raw = json.dumps([list(key), same], separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _uncursor(text: str) -> tuple[tuple, int]:
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        key, same = json.loads(raw)
    except (ValueError, TypeError):
        key = same = None
    if not _key_ok(key) or type(same) is not int or not 0 <= same <= \
            EXPORT_MAX:
        raise BadQuery("That page of the search is not known; search again.",
                       "آن صفحهٔ جست‌وجو شناخته نیست؛ دوباره جست‌وجو کن.")
    return tuple(key), same


@dataclass
class Paging:
    """Which page: the first, or the one right after a row (`after`, a
    cursor the last page gave). `back` holds the cursors of the pages
    before, so that "Earlier" goes back without counting rows again.
    `offset` only numbers the rows; without a cursor it is how many to
    skip, as before 1.9.2, and no more than MAX_OFFSET."""
    offset: int = 0
    after: str = ""
    back: list[str] = field(default_factory=list)
    size: int = PAGE

    @classmethod
    def of(cls, body: dict) -> Paging:
        offset = body.get("offset")
        offset = offset if type(offset) is int else 0
        offset = max(0, min(offset, EXPORT_MAX))
        after = body.get("after")
        after = after if isinstance(after, str) and len(after) < 2048 else ""
        back = body.get("back")
        back = [b for b in back if isinstance(b, str) and len(b) < 2048][
            -MAX_BACK:] if isinstance(back, list) else []
        if after:
            _uncursor(after)
        for b in back:
            if b:
                _uncursor(b)
        return cls(offset, after, back)

    def near(self, rows: Iterator[dict], n: int = 0) -> list[dict]:
        """Of the rows those that the page can have, with one more: page() of
        these is the same page, also of those of several logs together."""
        n = n or self.size
        if not self.after:
            return heapq.nsmallest(min(self.offset, MAX_OFFSET) + n + 1,
                                   rows, key=order)
        key, same = _uncursor(self.after)
        return heapq.nsmallest(same + n + 1, (r for r in rows
                                              if order(r) >= key), key=order)

    def page(self, rows: Iterator[dict], n: int = 0
             ) -> tuple[list[dict], dict]:
        """The page, and where the next and the previous ones begin."""
        n = n or self.size
        rows = iter(self.near(rows, n))
        if not self.after:
            skip = min(self.offset, MAX_OFFSET)
            top = heapq.nsmallest(skip + n + 1, rows, key=order)[skip:]
            start, skipped, key = skip, 0, None
        else:
            key, same = _uncursor(self.after)
            top = heapq.nsmallest(same + n + 1, (r for r in rows
                                                 if order(r) >= key),
                                  key=order)
            skipped = 0
            while (skipped < min(same, len(top))
                   and order(top[skipped]) == key):
                skipped += 1
            top = top[skipped:]
            start = self.offset
        more = len(top) > n
        page = top[:n]
        links: dict = {"next": None, "prev": None}
        if more and page:
            last = order(page[-1])
            same = sum(1 for r in page if order(r) == last)
            if key is not None and last == key:
                same += skipped
            links["next"] = {"offset": start + len(page),
                             "after": _cursor(last, same),
                             "back": [*self.back, self.after][-MAX_BACK:]}
        if start > 0:
            links["prev"] = (
                {"offset": max(0, start - n), "after": self.back[-1],
                 "back": self.back[:-1]} if self.after and self.back else
                {"offset": max(0, start - n), "after": "", "back": []})
        return page, {**links, "offset": start}


def search(base: str, q: Query, offset: int | Paging = 0,
           cancelled: Callable[[], bool] = lambda: False,
           progress: Callable[[int, int], None] = lambda d, t: None,
           keep: Callable[[dict], bool] | None = None,
           most: int | None = 2000) -> dict:
    """One page of rows in time order, the total, and a summary: per name
    for an address, per address for a domain. `keep`: only the rows it
    says (the filters); None, every row. `most`: of the summary."""
    paging = offset if isinstance(offset, Paging) else Paging(offset)
    links: dict = {"next": None, "prev": None, "offset": paging.offset}
    want_rows = bool(q.ip) or not q.domain or (
        q.t1 - q.t0 <= MAX_DOMAIN_ROWS_S)
    by_name: dict[str, dict] = {}
    by_ip: dict[str, dict] = {}
    total = 0
    page: list[dict] = []

    def summarize(it: Iterator[dict]) -> Iterator[dict]:
        nonlocal total
        for r in it:
            if keep is not None and not keep(r):
                continue
            total += 1
            if q.ip:
                e = by_name.setdefault(r["name"] or "(no SNI)", {
                    "name": r["name"] or "(no SNI)", "first": r["t"],
                    "last": r["t"], "dns": 0, "conn": 0, "proxied": False})
                e["first"] = min(e["first"], r["t"])
                e["last"] = max(e["last"], r["t"])
                if r["kind"] == "dns":
                    e["dns"] += r["count"]
                    e["proxied"] = e["proxied"] or r["proxied"]
                else:
                    e["conn"] += 1
            elif q.domain:
                e = by_ip.setdefault(r["ip"], {
                    "ip": r["ip"], "first": r["t"], "last": r["t"], "n": 0})
                e["first"] = min(e["first"], r["t"])
                e["last"] = max(e["last"], r["t"])
                e["n"] += r.get("count", 1)
            yield r

    days = days_of(base, q)
    if want_rows:
        page, links = paging.page(summarize(rows(base, q, cancelled,
                                                 progress)))
    elif keep is not None:
        # A domain over many days, with filters: who used it, from the rows
        # of every day, fast or archived alike (`seen` does not know a DNS
        # answer from a connection).
        for r in rows(base, q, cancelled, progress):
            if not keep(r):
                continue
            x = by_ip.setdefault(r["ip"], {
                "ip": r["ip"], "first": r["t"], "last": r["t"], "n": 0})
            x["first"] = min(x["first"], r["t"])
            x["last"] = max(x["last"], r["t"])
            x["n"] += r.get("count", 1)
    else:
        # A domain over many days: who used it, not every row.
        asked, todo = asked_days(base, q), files_of(base, q)

        def used(day: str, kind: str) -> Iterator[dict]:
            if store.kind_now(base, day, kind) == "hot":
                hd = store.HotDay(store.hot_path(base, day), day)
                try:
                    got = hd.who(q)["ips"]
                finally:
                    hd.close()
                for ip, e in got.items():
                    yield {"ip": ip, **e}
                return
            for r in day_rows(base, day, kind, q, cancelled):
                yield {"ip": r["ip"], "first": r["t"], "last": r["t"],
                       "n": r.get("count", 1)}
        for i, (day, kind) in enumerate(todo):
            if cancelled():
                break
            progress(i, len(todo))
            try:
                for e in used(day, kind):
                    x = by_ip.setdefault(e["ip"], {
                        "ip": e["ip"], "first": e["first"],
                        "last": e["last"], "n": 0})
                    x["first"] = min(x["first"], e["first"])
                    x["last"] = max(x["last"], e["last"])
                    x["n"] += e["n"]
            except store.ERRORS:
                if day in asked:
                    raise
                q.unread[day] = "day"
        progress(len(todo), len(todo))
    summary = (sorted(by_name.values(), key=lambda e: -e["last"]) if q.ip
               else sorted(by_ip.values(), key=lambda e: -e["n"])
               if q.domain else [])
    for e in summary:
        e["first_when"] = _local(e["first"])
        e["last_when"] = _local(e["last"])
    return {
        "rows": [shown(r) for r in page], "total": total if want_rows
        else None, "offset": links["offset"], "page": PAGE,
        "next": links["next"], "prev": links["prev"],
        "rows_shown": want_rows, "summary": summary[:most],
        "summary_total": len(summary),
        "days": [{"day": d, "kind": k} for d, k in days],
        "warnings": warnings(q),
        "notes": [] if want_rows or keep is not None else whole_days(base, q),
        "cancelled": cancelled(),
    }


def cell(text: str) -> str:
    """A text cell a spreadsheet will not take for a formula. Names are
    escaped when they are recorded; this holds for whatever an older file
    or a future source puts there."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") \
        else text


def _line(r: dict) -> tuple:
    """A row as the CSV has it (store.COLUMNS, then CONN_TIME), small: a
    tuple, not a dict. Rows of one kind compare field by field."""
    if r["kind"] == "dns":
        return (r["t"], r["ip"], "dns", r["name"], r["type"], r["rcode"],
                int(r["proxied"]), r["count"], "", "", "", "", "")
    return (r["t"], r["ip"], "conn", r["name"], "", "", "", "", r["down"],
            r["up"], r["seconds"], r["result"], store.CONN_START)


# The CSV's last column, kept for whoever reads it: "start" for every
# connection. Until 1.9.4 it was "end" on days recorded before 1.9.2.
CONN_TIME = "conn_time"
# After it, only in the panel's own export and only while names are set up:
# who had the address at the row's time.
USER = "user"


def line_shift(lines: list[tuple], seconds: int, minutes: int
               ) -> list[tuple]:
    """_line()s with that much taken from their times: a connection has its
    second, an answer its minute."""
    return [(ln[0] - (minutes if ln[2] == "dns" else seconds), *ln[1:])
            for ln in lines] if seconds or minutes else lines


def csv_lines(base: str, q: Query, limit: int = EXPORT_MAX,
              cancelled: Callable[[], bool] = lambda: False,
              keep: Callable[[dict], bool] | None = None,
              said: Callable[[], list[str]] = list,
              users: Callable[[list[tuple]], list[str]] | None = None,
              user_first: bool = False) -> tuple[Iterator[str], dict]:
    """The rows as CSV, a day at a time in time order. The dict counts the
    rows as they go out. `said`: what is to be known of the range (what the
    log does not have of it), a line each at the top. `users`: for rows as
    (time, address, kind, ...), the text of the column USER of each;
    `user_first`: that column stands before the address, not at the end.

    Each day's file is read once. A connection that began before midnight
    and ended after it is in the next file, so a day goes out when that one
    has been read. (One that lasted longer than a day goes out with the day
    before the one it ended on.)

    Memory follows `limit`, not the size of a day: of each day only the
    first rows that can still go out are held (a heap), never the day; of
    the next one as many as are left, and the few that belong before it.

    A day of the range that cannot be read ends it, after what was held has
    gone out; one beside the range is said in a line at the end."""
    count = {"rows": 0, "capped": False}

    def gen() -> Iterator[str]:
        yield csv_head(said(), user_first=user_first, users=bool(users))
        for chunk in lines_of(base, q, limit, cancelled, keep, count):
            if isinstance(chunk, str):
                yield f"# {chunk}\n"
                continue
            yield csv_rows(chunk, users(chunk) if users else None,
                           user_first)
    return gen(), count


def _placed(line: list, user_first: bool) -> list:
    if user_first:                          # after "when" and "time"
        line.insert(2, line.pop())
    return line


def csv_head(said: list[str], user_first: bool, users: bool,
             more: tuple[str, ...] = ()) -> str:
    """`more`: columns after all others."""
    buf = io.StringIO()
    buf.write("# " + store.NOTICE + "\n")
    buf.write(f"# times: {time.strftime('%Z')} (the server's time zone)\n")
    buf.write(f"# {CONN_TIME}: a connection's time is when it began "
              "(start)\n")
    for line in said:
        buf.write(f"# {line}\n")
    head = ["when", *store.COLUMNS, CONN_TIME, *([USER] if users else [])]
    csv.writer(buf).writerow([*_placed(head, user_first and users), *more])
    return buf.getvalue()


def csv_rows(lines: list[tuple], users: list[str] | None, user_first: bool,
             more: list[tuple] | None = None) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    last = ([(cell(u),) for u in users] if users is not None
            else [()] * len(lines))
    for (t, ip, kind, name, *rest), who, its in zip(
            lines, last, more or [()] * len(lines), strict=True):
        w.writerow([*_placed([_local(t, True), t, ip, kind, cell(name),
                              *rest, *who], user_first and bool(who)), *its])
    return buf.getvalue()


def lines_of(base: str, q: Query, limit: int, cancelled: Callable[[], bool],
             keep: Callable[[dict], bool] | None, count: dict
             ) -> Iterator[list[tuple] | str]:
    """csv_lines(), as _line()s in time order, a chunk at a time; a text is
    something to say about them. `count` is kept."""
    def gen() -> Iterator[list[tuple] | str]:
        def out(lines: list[tuple]) -> Iterator[list[tuple] | str]:
            # One more than can go out: whether the limit cut it.
            left = limit - count["rows"]
            if len(lines) > left:
                count["capped"] = True
                del lines[left:]
            for i in range(0, len(lines), EXPORT_CHUNK):
                chunk = lines[i:i + EXPORT_CHUNK]
                count["rows"] += len(chunk)
                yield chunk
            if count["capped"]:
                yield f"stopped at {limit} rows"

        def unread() -> Iterator[str]:
            for text in warnings(q):
                yield text["en"]
        held: list[tuple] = []          # the day before, not out yet
        asked = asked_days(base, q)
        for day, kind in files_of(base, q):
            if cancelled():
                return
            midnight = store._utc_midnight(day)
            early: list[tuple] = []
            broke: list[BaseException] = []

            def own(day=day, kind=kind, midnight=midnight, early=early,
                    broke=broke) -> Iterator[tuple]:
                try:
                    for r in day_rows(base, day, kind, q, cancelled):
                        if keep is None or keep(r):
                            line = _line(r)
                            if line[0] < midnight:
                                early.append(line)
                            else:
                                yield line
                except store.ERRORS as exc:
                    if day in asked:
                        broke.append(exc)
                    else:
                        q.unread[day] = "day"
            left = limit - count["rows"]
            top = heapq.nsmallest(max(0, left - len(held)) + 1, own())
            if cancelled():
                return
            yield from out(sorted(held + early))
            if broke or count["capped"]:
                yield from unread()
            if broke:
                raise broke[0]
            if count["capped"]:
                return
            held = top
        yield from out(held)
        yield from unread()
    return gen()


# ----------------------------------------------------------------------
# jobs
# ----------------------------------------------------------------------

@dataclass
class Job:
    id: str
    owner: str
    query: Query
    created: float = field(default_factory=time.time)
    finished: float = 0.0
    done: bool = False
    progress: list[int] = field(default_factory=lambda: [0, 0])
    result: dict | None = None
    error: str = ""
    cancel: threading.Event = field(default_factory=threading.Event)
    export: bool = False

    def public(self) -> dict:
        return {"id": self.id, "done": self.done,
                "progress": self.progress, "result": self.result,
                "error": self.error, "cancelled": self.cancel.is_set()}


class Jobs:
    """Searches and exports, each in a thread. Bounded: a finished one is
    kept KEEP_S for the page to fetch, a session keeps at most MAX_KEPT,
    all sessions together MAX_JOBS; one still running after MAX_RUN_S is
    stopped."""
    KEEP_S = 600
    MAX_RUNNING = 2
    MAX_KEPT = 8
    MAX_JOBS = 64
    MAX_RUN_S = 1800

    def __init__(self, base: str):
        self.base = base
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def _sweep(self) -> None:
        now = time.time()
        for k, j in list(self._jobs.items()):
            if j.done and (j.finished or j.created) < now - self.KEEP_S:
                self._jobs.pop(k, None)
            elif not j.done and j.created < now - self.MAX_RUN_S:
                j.cancel.set()          # ends at its next look
        # Oldest first: a dict keeps the order they were made in.
        by_owner: dict[str, list[Job]] = {}
        for j in self._jobs.values():
            by_owner.setdefault(j.owner, []).append(j)
        for mine in by_owner.values():
            done = [j for j in mine if j.done]
            for j in done[:max(0, len(mine) - self.MAX_KEPT)]:
                self._jobs.pop(j.id, None)
        over = len(self._jobs) - self.MAX_JOBS
        for j in list(self._jobs.values()):
            if over <= 0:
                break
            j.cancel.set()
            self._jobs.pop(j.id, None)
            over -= 1

    def run(self, owner: str, q: Query,
            work: Callable[[Callable[[], bool],
                            Callable[[int, int], None]], dict],
            export: bool = False) -> Job:
        """Any search or export: `work(cancelled, progress)` returns the
        result, in a thread of its own at the lowest priority. Two of each
        at a time per session; a third cancels the oldest of its kind: a
        search does not stop a download."""
        with self._lock:
            self._sweep()
            # Oldest first (as they were made); one already told to stop
            # is not counted again.
            mine = [j for j in self._jobs.values() if j.owner == owner
                    and j.export == export
                    and not j.done and not j.cancel.is_set()]
            for j in mine[:max(0, len(mine) - (self.MAX_RUNNING - 1))]:
                j.cancel.set()
            job = Job(secrets.token_urlsafe(12), owner, q, export=export)
            self._jobs[job.id] = job

        def go() -> None:
            low_priority()
            try:
                job.result = work(job.cancel.is_set, lambda d, t:
                                  job.progress.__setitem__(slice(None),
                                                           [d, t]))
            except Exception as exc:  # noqa: BLE001 - said, not raised
                job.error = f"the search failed ({type(exc).__name__})"
            finally:
                job.finished = time.time()
                job.done = True
        threading.Thread(target=go, name="logs-search", daemon=True).start()
        return job

    def get(self, owner: str, job_id: str) -> Job | None:
        j = self._jobs.get(job_id)
        return j if j and j.owner == owner else None


class Export:
    """A CSV export as a job: the rows are read in the job's thread, and
    handed over a few chunks at a time. When the reader goes away (the
    client left), cancelling the job stops the reading."""
    AHEAD = 4

    def __init__(self, jobs: Jobs, owner: str, base: str, q: Query,
                 keep: Callable[[dict], bool] | None = None,
                 limit: int = EXPORT_MAX,
                 said: Callable[[], list[str]] = list,
                 users: Callable[[list[tuple]], list[str]] | None = None,
                 user_first: bool = False):
        self.box: queue.Queue = queue.Queue(self.AHEAD)
        self.count = {"rows": 0, "capped": False}
        # Why it ended before its end, once `next` has said it is over.
        self.error = ""
        self._over = False

        def work(cancelled: Callable[[], bool], _progress) -> dict:
            lines, self.count = csv_lines(base, q, limit, cancelled, keep,
                                          said, users, user_first)
            try:
                for chunk in lines:
                    if not self._put(chunk, cancelled):
                        break
            except Exception as exc:
                self.error = type(exc).__name__
                raise
            finally:
                self._put(None, cancelled)
            return dict(self.count)
        self.job = jobs.run(owner, q, work, export=True)

    def _put(self, item, cancelled: Callable[[], bool]) -> bool:
        while not cancelled():
            try:
                self.box.put(item, timeout=0.2)
                return True
            except queue.Full:
                continue
        return False

    def next(self) -> str | None:
        """The next chunk, and when it ended before its end a last line
        that says why; None at the end. Blocks: call it in a thread."""
        got = None
        while not self._over:
            try:
                got = self.box.get(timeout=0.2)
            except queue.Empty:
                if not (self.job.done or self.job.cancel.is_set()):
                    continue
            break
        if got is None and not self._over:
            self._over = True
            return self._last_line()
        return got

    def _last_line(self) -> str | None:
        if self.error:
            return ("# stopped: the log could not be read to the end "
                    f"({self.error}); there may be more rows\n")
        if self.job.cancel.is_set():
            return "# stopped before the end: cancelled\n"
        return None

    def stop(self) -> None:
        """The reader is gone, or done: the job ends."""
        if not self.job.done:
            self.job.cancel.set()


def low_priority() -> None:
    """This thread at the lowest CPU priority (Linux: a thread has its own
    nice value), under the service's own Nice and CPUQuota: a search waits
    for the dashboard and for DNS, never the other way round."""
    try:
        os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 19)
    except (AttributeError, OSError):
        pass

