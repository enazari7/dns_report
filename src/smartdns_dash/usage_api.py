"""The routes of Traffic -> DNS queries: how much each user asks.

    /api/usage/table     each user or address, and the spread over all
    /api/usage/what-if   who would have been over a limit; it limits nobody
    /api/usage/one       one user's hours, beside the others'
    /api/usage/export    the whole table, as CSV

They read the recorder's counts (activity/asked.py, activity/usage.py), only
when somebody looks: one at a time, in a thread of the lowest priority, and an
answer is kept for a minute. A question goes in the body: a user's name is
never a part of an address.

A viewer sees the numbers of the addresses, and the users only while Settings
lets viewers see names. The CSV is for those who may take one out of the Logs.
"""

from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import threading
import time
from collections.abc import Callable, Hashable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import Response

from . import i18n, names_api
from .activity import asked, overview, search, store, usage
from .bodylimit import NUMBER, body_of
from .config import Config
from .i18n import M
from .reads import plausible_ip
from .settings_api import Guards, recorder
from .state import AppState

MOST_ROWS = 200
KEEP_S = 60
MAX_S = 60
SORTS = ("n", "failed", "nx", "minute", "hour", "day")
TOO_LONG = M("This takes too long on this server now. Choose a shorter time, "
             "or try again later.",
             "این الان روی این سرور خیلی طول می‌کشد. بازهٔ کوتاه‌تری انتخاب کن "
             "یا بعداً دوباره امتحان کن.")
MOST_WAITING = 24
TOO_MANY = i18n.TOO_MANY
TOO_LOW = M(f"Of a minute with less than {asked.BIG} queries only the sum of "
            f"the hour is kept: a limit per minute can be {asked.BIG} or more.",
            f"از دقیقه‌ای با کمتر از {i18n.fa(asked.BIG)} درخواست فقط جمع ساعت "
            f"نگه داشته می‌شود: حد دقیقه‌ای می‌تواند {i18n.fa(asked.BIG)} یا "
            "بیشتر باشد.")
NOT_A_LIMIT = M("Give a whole number from 1 on, a minute, an hour or a day.",
                "یک عدد صحیح از ۱ به بالا بده، برای دقیقه، ساعت یا روز.")


class Quiet:
    """One heavy reading at a time, at the lowest priority. The newest answer
    is kept KEEP_S for whoever asks the same, and then let go: it can have a
    row for each of 70,000 addresses. MOST_WAITING may wait for their turn:
    who comes then is told so, instead of after minutes."""

    def __init__(self) -> None:
        self._pool = ThreadPoolExecutor(1, "usage", search.low_priority)
        self._key: Hashable = None
        self._got: Any = None
        self._gone: threading.Timer | None = None
        self._stopping = False
        self._waiting = 0

    def _drop(self) -> None:
        self._key = self._got = None

    async def get(self, key: Hashable, work: Callable[[Callable[[], bool]],
                                                      Any]) -> Any:
        def do() -> Any:
            if self._key == key and self._got is not None:
                return self._got
            if self._gone:
                self._gone.cancel()
            self._drop()                # not two of them at a time
            until = time.monotonic() + MAX_S

            def late() -> bool:
                return self._stopping or time.monotonic() > until
            got = work(late)
            if late():
                raise HTTPException(503, TOO_LONG)
            self._key, self._got = key, got
            self._gone = threading.Timer(KEEP_S, lambda: self._pool.submit(
                lambda: self._drop() if self._got is got else None))
            self._gone.daemon = True
            self._gone.start()
            return got
        if self._waiting >= MOST_WAITING:
            raise HTTPException(503, TOO_MANY)
        self._waiting += 1
        turn = asyncio.get_running_loop().run_in_executor(self._pool, do)
        turn.add_done_callback(self._done)      # also if nobody waits for it
        return await turn

    def _done(self, turn: asyncio.Future) -> None:
        self._waiting -= 1
        if not turn.cancelled():
            turn.exception()            # told to whoever still waits

    def stop(self) -> None:
        self._stopping = True
        if self._gone:
            self._gone.cancel()
        self._pool.shutdown(wait=False, cancel_futures=True)


def whole(value: object, least: int, most: int) -> int | None:
    try:
        got = float(value)      # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return None
    return int(got) if least <= got <= most and got == int(got) else None


def hours_back(now: float, hours: int) -> int:
    """The hour that runs, and so many whole ones before it."""
    return (int(now) // 3600 - hours) * 3600


def notes(cfg: Config, t0: float, now: float) -> list[M]:
    """What of the time was not counted."""
    return [M(*(f"{g.text[x]} {g.fix[x]}" for x in ("en", "fa")))
            for g in overview.gaps_in(overview.log_gaps(cfg), t0, now)
            if g.t1 <= now or not cfg.activity_enabled]


async def table_of(quiet: Quiet, base: str, now: float, hours: int,
                   whom: names_api.Whom | None, key: tuple,
                   since: float | None = None) -> usage.Table:
    """`since`: not from before then. `key`: what else it is made of."""
    t0 = max(hours_back(now, hours), -int(-(since or 0) // 3600) * 3600)
    return await quiet.get(("table", hours, *key), lambda cancelled:
                           usage.table(base, t0, int(now) + 1, whom,
                                       cancelled))


def shown_row(row: dict) -> dict:
    """An address in the field that everybody may see (viewer.CLIENT_KEYS)."""
    if "ip" in row:
        row["client_ip"] = row.pop("ip")
    return row


def order(t: usage.Table, sort: str, down: bool, find: str,
          users: set[str]) -> list[int]:
    """The rows' numbers. `find`: a part of the user or address, or one of
    `users`, who had the address that is asked for."""
    col, who = t.col[sort], t.who
    rows = range(len(who))
    if find:
        rows = [r for r in rows if find in who[r][1].lower()
                or who[r][0] == "user" and who[r][1] in users]
    n = t.col["n"]
    return sorted(rows, key=lambda r: (-col[r] if down else col[r], -n[r],
                                       who[r]))


def csv_of(t: usage.Table, rows: list[int], said: list[str],
           more: list[tuple[str, list[int]]] | None = None) -> str:
    """`more`: columns after the others, (name, a number for each row)."""
    more = more or []
    def at(ts: int) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts \
            else ""
    buf = io.StringIO()
    w = csv.writer(buf)
    buf.write("# DNS queries that this server answered over UDP, from "
              f"{at(t.t0)} to {at(t.t1)} ({time.strftime('%Z')})\n")
    for line in said:
        buf.write(f"# {line}\n")
    w.writerow(["user", "address", "queries", "busiest_day", "day",
                "busiest_hour", "hour", "busiest_minute", "minute", "failed",
                "no_such_name", *(name for name, _ in more)])
    for i, r in enumerate(rows):
        kind, value = t.who[r]
        x = t.get(r)
        w.writerow([search.cell(value) if kind == "user" else "",
                    value if kind == "ip" else "", x["n"], x["day"],
                    at(x["day_at"])[:10], x["hour"], at(x["hour_at"]),
                    x["minute"], at(x["minute_at"]), x["failed"], x["nx"],
                    *(col[i] for _, col in more)])
    if t.unsure:
        w.writerow(["(not certain whose)", "", t.unsure,
                    *[""] * (8 + len(more))])
    return buf.getvalue()


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             session_of: Callable[[Request], dict | None],
             reader: Callable) -> Quiet:
    """`reader`: refuses a session that may not read the Logs."""
    names, base = state.names, cfg.activity_dir
    quiet = Quiet()
    recorded = recorder(state, guards)

    def anybody(request: Request) -> dict:
        sess = session_of(request)
        if not sess:
            raise HTTPException(401, "not authenticated")
        return sess

    def role_of(sess: dict) -> str:
        return sess.get("r") or "operator"

    def asking(request: Request, sess: dict, what: str):
        """What is refused is written down; an answer is not: it would be a
        line for every look at a page."""
        return recorded(request, sess, what, only_refusals=True)

    def sources(role: str) -> tuple:
        """What an answer is made of, for its key."""
        how = names_api.brief(names, role) or {}
        return bool(how.get("first")), how.get("ok"), role == "viewer"

    async def counted(hours: int, role: str) -> usage.Table:
        return await table_of(quiet, base, time.time(), hours,
                              names_api.whom(names, role), sources(role))

    def users_of(find: str, t: usage.Table, role: str) -> set[str]:
        if not plausible_ip(find):
            return set()
        (had, _sure), = names.who([(find, t.t0, t.t1)], role)
        return {h.user for h in had}

    def asked_for(body: dict) -> tuple[int, str, bool, str]:
        hours = whole(body.get("hours") or 24, 1, 168)
        sort = body.get("sort") or "n"
        if hours not in usage.WINDOWS or sort not in SORTS:
            raise HTTPException(400, M("No such window or order.",
                                       "چنین بازه یا ترتیبی نیست."))
        return (hours, sort, body.get("down") is not False,
                (body.get("q") or "").strip().lower()[:200])

    @app.post("/api/usage/table")
    async def api_usage(request: Request,
                        sess: dict = Depends(guards.session)):
        async with asking(request, sess, "usage:table"):
            hours, sort, down, find = asked_for(await body_of(
                request, hours=int, sort=str, down=bool, q=str))
        role = role_of(sess)
        t = await counted(hours, role)

        def make() -> dict:
            now = time.time()
            rows = order(t, sort, down, find, users_of(find, t, role))
            top = [shown_row(t.get(r)) for r in rows[:MOST_ROWS]]
            called = names.table.called(r["user"] for r in top if "user" in r)
            for r in top:
                if r.get("user") in called:
                    r["shown"] = called[r["user"]]
            return {"hours": hours, "t0": t.t0, "ts": t.t1,
                    "enabled": cfg.activity_enabled,
                    "since": usage.since(base), "rows": top,
                    "found": len(rows), "found_others": t.others(rows),
                    "unsure": t.unsure,
                    "by_user": names_api.whom(names, role) is not None,
                    "spread": t.spread(), "big": asked.BIG,
                    # Viewers are told that it records, and no more.
                    "notes": notes(cfg, t.t0, now) if role != "viewer"
                    else []}
        return await asyncio.to_thread(
            lambda: guards.shown(sess, "usage", make()))

    @app.post("/api/usage/what-if")
    async def api_usage_what_if(request: Request,
                                sess: dict = Depends(guards.session)):
        """Of the last seven days and today. It counts, and limits nothing."""
        async with asking(request, sess, "usage:what-if"):
            body = await body_of(request, per=str, limit=NUMBER)
            per = body.get("per")
            limit = whole(body.get("limit"), 1, 10**9)
            if per not in usage.PER or limit is None:
                raise HTTPException(400, NOT_A_LIMIT)
            if per == "minute" and limit < asked.BIG:
                raise HTTPException(400, TOO_LOW)
        role = role_of(sess)

        def work(cancelled: Callable[[], bool]) -> dict:
            now = time.time()
            d = time.localtime(now)
            t0 = int(time.mktime((d.tm_year, d.tm_mon,
                                  d.tm_mday - usage.WHAT_IF_DAYS, 0, 0, 0, 0,
                                  0, -1)))
            got = usage.what_if(base, per, limit, t0, int(now) + 1,
                                names_api.whom(names, role), cancelled)
            called = names.table.called(
                r["user"] for r in got["who"] if "user" in r)
            return {**got, "t0": t0, "ts": now, "since": usage.since(base),
                    "who": [{**shown_row(r), **(
                        {"shown": called[r["user"]]}
                        if r.get("user") in called else {})}
                        for r in got["who"]]}
        return await asyncio.to_thread(
            guards.shown, sess, "usage", await quiet.get(
                ("what-if", per, limit, sources(role)), work))

    @app.post("/api/usage/one")
    async def api_usage_one(request: Request, sess: dict = Depends(anybody)):
        """Of a user each address only in the hours that are certainly that
        one's."""
        async with asking(request, sess, "usage:one"):
            body = await body_of(request, user=str, client_ip=str, hours=int)
            hours = whole(body.get("hours") or 24, 1, 168)
            ip, user = body.get("client_ip") or "", body.get("user") or ""
            if hours not in usage.WINDOWS or bool(ip) == bool(user) or (
                    ip and not plausible_ip(ip)):
                raise HTTPException(400, i18n.NOT_AN_IP)
        role = role_of(sess)

        def work(cancelled: Callable[[], bool]) -> dict:
            now = int(time.time())
            t0 = hours_back(now, hours)
            more: dict = {}
            if ip:
                got = usage.one(base, t0, now + 1, {str(
                    ipaddress.ip_address(ip.strip()))},
                    cancelled=cancelled)
            else:
                found = names.find(user, t0, now, role)
                more = {k: found[k] for k in ("users", "more", "user")}
                ips = {s["ip"] for s in found["spans"]}
                known = {a: names.table.times(rows) for a, rows in
                         names.table.rows_of(ips, t0 - 3600, now + 60
                                             ).items()}
                certain = names.certain_to()

                def mine(a: str, hour: int) -> bool:
                    end = min(hour * 3600 + 3599, max(now, hour * 3600))
                    users, sure = known[a].whose(hour * 3600, end)
                    return bool(sure) and end <= certain and users == [
                        found["user"]]
                got = usage.one(base, t0, now + 1, ips & set(known), mine,
                                cancelled)
            return {**got, **more, "span": hours,
                    "enabled": cfg.activity_enabled,
                    "since": usage.since(base)}
        return await asyncio.to_thread(
            guards.shown, sess, "usage", await quiet.get(
                ("one", ip, user, hours, sources(role)), work))

    @app.post("/api/usage/export")
    async def api_usage_export(request: Request,
                               sess: dict = Depends(reader)):
        async with recorded(request, sess, "usage:export") as entry:
            role = role_of(sess)
            if role == "support" and not await asyncio.to_thread(
                    state.choices.support_export):
                raise HTTPException(403, i18n.NO_EXPORT)
            hours, sort, down, find = asked_for(await body_of(
                request, hours=int, sort=str, down=bool, q=str))
            entry.target = f"{hours} hours"
            t = await counted(hours, role)

            def make() -> tuple[str, int]:
                rows = order(t, sort, down, find, users_of(find, t, role))
                said = [n["en"] for n in notes(cfg, t.t0, time.time())]
                return csv_of(t, rows, said), len(rows)
            text, n = await asyncio.to_thread(make)
            entry.detail = f"{n} rows"
        return Response(text, media_type="text/csv", headers={
            "Content-Disposition": "attachment; filename=\"queries-"
            f"{store.day_of(t.t1)}.csv\"", "Cache-Control": "no-store"})

    return quiet
