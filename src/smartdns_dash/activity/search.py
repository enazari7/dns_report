"""Searching the activity log: by address, by domain, by time.

A search runs as a job in a thread, so that one over archived days can be
followed and cancelled; a search over hot days alone is done before the
page asks the first time.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import os
import secrets
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from ..sources import domains as dom
from . import store
from .store import Query

PAGE = 500
# Without an address or a domain, rows of every address: this many hours.
MAX_ALL_HOURS = 6
# With a domain and no address, the rows (not the addresses): this long.
MAX_DOMAIN_ROWS_S = 86400
EXPORT_MAX = 200_000
MAX_RANGE_S = 200 * 86400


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
            f"بدون آدرس یا دامنه، بازه حداکثر {MAX_ALL_HOURS} ساعت می‌تواند "
            "باشد.")
    return Query(t0, t1, ip, domain)


def days_of(base: str, q: Query) -> list[tuple[str, str]]:
    """(day, hot|archive|missing) for every day the range touches."""
    have = store.days(base)
    out = []
    day = store._utc_midnight(store.day_of(q.t0))
    while day < q.t1:
        d = store.day_of(day)
        out.append((d, have[d]["kind"] if d in have else "missing"))
        day += 86400
    return out


def rows(base: str, q: Query, cancelled: Callable[[], bool] = lambda: False,
         progress: Callable[[int, int], None] = lambda done, total: None
         ) -> Iterator[dict]:
    """Every row of the query, day by day (in time order within none)."""
    todo = [(d, k) for d, k in days_of(base, q) if k != "missing"]
    for i, (day, kind) in enumerate(todo):
        if cancelled():
            return
        progress(i, len(todo))
        if kind == "hot":
            hd = store.HotDay(store.hot_path(base, day), day)
            try:
                yield from hd.rows(q)
            finally:
                hd.close()
        else:
            yield from store.archived_rows(base, day, q, cancelled)
    progress(len(todo), len(todo))


def _local(ts: float, seconds: bool = False) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S" if seconds else
                         "%Y-%m-%d %H:%M", time.localtime(ts))


def shown(r: dict) -> dict:
    return {**r, "when": _local(r["t"], r["kind"] == "conn")}


def search(base: str, q: Query, offset: int = 0,
           cancelled: Callable[[], bool] = lambda: False,
           progress: Callable[[int, int], None] = lambda d, t: None,
           keep: Callable[[dict], bool] | None = None) -> dict:
    """One page of rows in time order, the total, and a summary: per name
    for an address, per address for a domain."""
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
        page = store.first_n(summarize(rows(base, q, cancelled, progress)),
                             PAGE, offset)
    else:
        # A domain over many days: who used it, not every row.
        hot = [d for d, k in days if k == "hot"]
        for i, day in enumerate(hot):
            if cancelled():
                break
            progress(i, len(hot))
            hd = store.HotDay(store.hot_path(base, day), day)
            try:
                for e in hd.addresses(q):
                    x = by_ip.setdefault(e["ip"], {
                        "ip": e["ip"], "first": e["first"],
                        "last": e["last"], "n": 0})
                    x["first"] = min(x["first"], e["first"])
                    x["last"] = max(x["last"], e["last"])
                    x["n"] += e["n"]
            finally:
                hd.close()
        archived = [d for d, k in days if k == "archive"]
        for day in archived:
            if cancelled():
                break
            for r in store.archived_rows(base, day, q, cancelled):
                x = by_ip.setdefault(r["ip"], {
                    "ip": r["ip"], "first": r["t"], "last": r["t"], "n": 0})
                x["first"] = min(x["first"], r["t"])
                x["last"] = max(x["last"], r["t"])
                x["n"] += r.get("count", 1)
        progress(1, 1)
    summary = (sorted(by_name.values(), key=lambda e: -e["last"]) if q.ip
               else sorted(by_ip.values(), key=lambda e: -e["n"])
               if q.domain else [])
    for e in summary:
        e["first_when"] = _local(e["first"])
        e["last_when"] = _local(e["last"])
    return {
        "rows": [shown(r) for r in page], "total": total if want_rows
        else None, "offset": offset, "page": PAGE,
        "rows_shown": want_rows, "summary": summary[:2000],
        "summary_total": len(summary),
        "days": [{"day": d, "kind": k} for d, k in days],
        "cancelled": cancelled(),
    }


def cell(text: str) -> str:
    """A text cell a spreadsheet will not take for a formula. Names are
    escaped when they are recorded; this holds for whatever an older file
    or a future source puts there."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") \
        else text


def csv_lines(base: str, q: Query, limit: int = EXPORT_MAX,
              cancelled: Callable[[], bool] = lambda: False,
              keep: Callable[[dict], bool] | None = None
              ) -> tuple[Iterator[str], dict]:
    """The rows as CSV, a day at a time in time order. The dict counts the
    rows as they go out."""
    count = {"rows": 0, "capped": False}

    def gen() -> Iterator[str]:
        buf = io.StringIO()
        w = csv.writer(buf)
        buf.write("# " + store.NOTICE + "\n")
        buf.write(f"# times: {time.strftime('%Z')} (the server's time zone)"
                  "\n")
        w.writerow(["when", *store.COLUMNS])
        yield buf.getvalue()
        for day, kind in days_of(base, q):
            if kind == "missing" or cancelled():
                continue
            one = Query(max(q.t0, store._utc_midnight(day)),
                        min(q.t1, store._utc_midnight(day) + 86400),
                        q.ip, q.domain)
            day_rows = sorted((r for r in rows(base, one, cancelled)
                               if keep is None or keep(r)),
                              key=lambda r: (r["t"], r["ip"], r["kind"]))
            buf = io.StringIO()
            w = csv.writer(buf)
            for r in day_rows:
                if count["rows"] >= limit:
                    count["capped"] = True
                    break
                count["rows"] += 1
                w.writerow([_local(r["t"], True), r["t"], r["ip"],
                            r["kind"], cell(r["name"]), r.get("type", ""),
                            r.get("rcode", ""),
                            int(r["proxied"]) if "proxied" in r else "",
                            r.get("count", ""), r.get("down", ""),
                            r.get("up", ""), r.get("seconds", ""),
                            r.get("result", "")])
            yield buf.getvalue()
            if count["capped"]:
                yield f"# stopped at {limit} rows\n"
                return
    return gen(), count


# ----------------------------------------------------------------------
# jobs
# ----------------------------------------------------------------------

@dataclass
class Job:
    id: str
    owner: str
    query: Query
    created: float = field(default_factory=time.time)
    done: bool = False
    progress: list[int] = field(default_factory=lambda: [0, 0])
    result: dict | None = None
    error: str = ""
    cancel: threading.Event = field(default_factory=threading.Event)

    def public(self) -> dict:
        return {"id": self.id, "done": self.done,
                "progress": self.progress, "result": self.result,
                "error": self.error, "cancelled": self.cancel.is_set()}


class Jobs:
    KEEP_S = 600
    MAX_RUNNING = 2

    def __init__(self, base: str):
        self.base = base
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def _sweep(self) -> None:
        cutoff = time.time() - self.KEEP_S
        for k in [k for k, j in self._jobs.items()
                  if j.done and j.created < cutoff]:
            self._jobs.pop(k, None)

    def start(self, owner: str, q: Query, offset: int = 0) -> Job:
        with self._lock:
            self._sweep()
            mine = [j for j in self._jobs.values()
                    if j.owner == owner and not j.done]
            for j in mine[self.MAX_RUNNING - 1:]:
                j.cancel.set()
            job = Job(secrets.token_urlsafe(12), owner, q)
            self._jobs[job.id] = job

        def run() -> None:
            try:
                job.result = search(
                    self.base, q, offset, job.cancel.is_set,
                    lambda d, t: job.progress.__setitem__(
                        slice(None), [d, t]))
            except Exception as exc:  # noqa: BLE001 - said, not raised
                # The kind of failure only: a message can carry a path.
                job.error = f"the search failed ({type(exc).__name__})"
            finally:
                job.done = True
        threading.Thread(target=run, name="activity-search",
                         daemon=True).start()
        return job

    def run(self, owner: str, q: Query,
            work: Callable[[Callable[[], bool],
                            Callable[[int, int], None]], dict]) -> Job:
        """Any search: `work(cancelled, progress)` returns the result. Two
        at a time per session; a third cancels the oldest."""
        with self._lock:
            self._sweep()
            mine = [j for j in self._jobs.values()
                    if j.owner == owner and not j.done]
            for j in mine[self.MAX_RUNNING - 1:]:
                j.cancel.set()
            job = Job(secrets.token_urlsafe(12), owner, q)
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
                job.done = True
        threading.Thread(target=go, name="logs-search", daemon=True).start()
        return job

    def get(self, owner: str, job_id: str) -> Job | None:
        j = self._jobs.get(job_id)
        return j if j and j.owner == owner else None


def low_priority() -> None:
    """This thread at the lowest CPU priority (Linux: a thread has its own
    nice value), under the service's own Nice and CPUQuota: a search waits
    for the dashboard and for DNS, never the other way round."""
    try:
        os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 19)
    except (AttributeError, OSError):
        pass


def available(base: str) -> bool:
    return os.path.isdir(os.path.join(base, "hot"))
