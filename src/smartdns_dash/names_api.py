"""The user names in the panel: who had an address at a time, a user's
addresses, and Settings -> Other systems -> User names.

A name is in these answers, in a search of the activity log by user, in the
last column of the panel's CSV, and nowhere else: not in the lists that the
pages are made of, which other systems and the read-only account get, too.
So the page asks here for the addresses that it shows (static/names.js).

    admin, logs account     yes
    viewer                  while Settings says so, and no further back than
                            its pages go
    everybody else          no
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException, Request

from . import i18n, outbound, systems_api
from .activity import reads
from .activity.search import BadQuery
from .bodylimit import NUMBER, body_of
from .config import Config
from .i18n import M
from .ipnames import table
from .ipnames.source import VIEWER_DAYS, Names
from .settings_api import Guards, recorder
from .state import AppState
from .store import BUCKET_SECONDS

MOST_ASKED = 500            # addresses with a time, in one question
MOST_SHOWN = 20             # users of one of them
MOST_SPANS = 50             # addresses of a user, searched in the log
CARRY_S = 3600              # a connection of the user before may end so late
MINUTE = 59                 # a DNS row is one minute: its time and so many s


def brief(names: Names, role: str) -> dict | None:
    """For the page: are there names for this role, and how good are they?"""
    return names.brief() if names.seen_by(role) else None


def whose(names: Names, role: str, user: str, t0: int, t1: int
          ) -> reads.Whose:
    """A user's addresses for a search of the activity log."""
    if not names.seen_by(role):
        raise BadQuery("User names are not set up here.",
                       "نام کاربرها اینجا تنظیم نشده است.")
    got = names.find(user, t0, t1, role)
    if not got["user"]:
        raise BadQuery(
            "More than one user has this in the name: choose one."
            if got["users"] else "No such user is known here.",
            "نام بیش از یک کاربر این را دارد: یکی را انتخاب کن."
            if got["users"] else "چنین کاربری اینجا شناخته نیست.")
    # Of the newest addresses all of the times, not of some a part.
    ips = list(dict.fromkeys(s["ip"] for s in got["spans"]))
    kept = set(ips[:MOST_SPANS])
    spans = [s for s in got["spans"] if s["ip"] in kept]
    # What is known of each address, read once and not for each row.
    known = names.table.rows_of(kept, t0 - 60, t1 + 60)

    def keep(row: dict) -> bool:
        a, b = times(row["t"], row["kind"])
        had, _sure = table.judge(known.get(row["ip"], []), a, b)
        return any(h.user == got["user"] for h in had)
    return reads.Whose(got["user"], spans, keep,
                       got["spans_more"] or len(ips) > MOST_SPANS)


def times(t: int, kind: str) -> tuple[int, int]:
    """What a row of the log is about: the second in which a connection
    began, or the minute of an answer."""
    return (t, t + MINUTE) if kind == "dns" else (t, t)


def said(had: list[table.Had], sure: bool) -> str:
    """As text, for the CSV."""
    users = list(dict.fromkeys(h.user for h in had))
    return users[0] if sure else (
        f"{' | '.join(users)} (not certain)" if users else "")


def column(names: Names, role: str
           ) -> Callable[[list[tuple]], list[str]] | None:
    """The users of rows of the CSV, or None: no such column."""
    if not names.seen_by(role):
        return None

    def users(rows: list[tuple]) -> list[str]:
        how = names.brief()
        got = names.who([(ip, *times(t, kind)) for t, ip, kind, *_ in rows],
                        role)
        return [said(had, sure and not (how["old"] and row[0] > how["ok"]))
                for row, (had, sure) in zip(rows, got, strict=True)]
    return users


def traffic(state: AppState, user: str, hours: float, role: str) -> dict:
    """The history counts a connection in the five minutes in which it ended,
    and does not know when it began. So in the first hour after somebody else
    had the address it may still be that one's: nobody's, then."""
    now, step = time.time(), BUCKET_SECONDS
    if role == "viewer":
        hours = min(hours, VIEWER_DAYS * 24)
    t0 = int(now - hours * 3600) // step * step
    found = state.names.find(user, t0, now, role)
    ips = list(dict.fromkeys(s["ip"] for s in found["spans"]))
    found["spans_more"] = found["spans_more"] or len(ips) > MOST_SPANS
    ips = ips[:MOST_SPANS]
    known = state.names.table.rows_of(ips, t0 - CARRY_S, int(now) + step)
    steps: dict[int, dict] = {}
    clients = []
    parts = ("conns", "problems", "from_origin", "to_origin")
    for ip in ips:
        mine = dict.fromkeys(parts, 0)
        for r in state.store.traffic_series(hours, ip):
            # The step that is going on now ends now.
            last = min(r["bucket"] + step - 1, max(int(now), r["bucket"]))
            had, sure = table.judge(known.get(ip, []), r["bucket"], last)
            before, _ = table.judge(known.get(ip, []), r["bucket"] - CARRY_S,
                                    r["bucket"])
            if not sure or any(h.user != found["user"]
                               for h in (*had, *before)):
                continue
            at = steps.setdefault(r["bucket"], {
                "bucket": r["bucket"], **dict.fromkeys(parts, 0)})
            for k in parts:
                at[k] += r[k] or 0
                mine[k] += r[k] or 0
        clients.append({"client_ip": ip, **mine})
    clients.sort(key=lambda c: -(c["from_origin"] + c["to_origin"]))
    conns = sum(c["conns"] for c in clients)
    bad = sum(c["problems"] for c in clients)
    return {
        **found, "hours": hours, "ts": now, "bucket_seconds": step,
        "series": [steps[b] for b in sorted(steps)],
        "down": state.store.traffic_pauses(now - hours * 3600, now),
        "top_clients": clients, "top_snis": [],
        "problem_rate": {"conns": conns, "problems": bad,
                         "rate": bad / conns if conns else 0.0}}


def _asked(items: object) -> list[tuple[str, int, int]]:
    """[[address, from, to], ...] as the page sends it."""
    out = []
    try:
        if len(items) > MOST_ASKED:
            raise ValueError
        for ip, t0, t1 in items:
            if type(t0) is not int or type(t1) is not int or \
                    not 0 <= t0 <= t1 < table.FOR_EVER:
                raise ValueError
            out.append((str(ipaddress.ip_address(str(ip)[:64])), t0, t1))
    except (TypeError, ValueError):
        raise HTTPException(400, M("That is not a list of addresses with "
                                   "their times.", "این فهرستی از آدرس‌ها با "
                                   "زمانشان نیست.")) from None
    return out


def _number(value: object, usual: float, least: float, most: float) -> float:
    """Typed into a field: what is none is the usual one."""
    try:
        got = float(value)      # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return usual
    return max(least, min(got, most)) if got == got else usual


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             session_of: Callable[[Request], dict | None]) -> None:
    operator, names = guards.operator, state.names
    recorded = recorder(state, guards)
    changing = systems_api.changing(state)

    def anybody(request: Request) -> dict:
        """Each role; what it may see is Names.seen_by."""
        sess = session_of(request)
        if not sess:
            raise HTTPException(401, "not authenticated")
        return sess

    async def asked(request: Request, sess: dict, **kinds) -> dict:
        """What the page asks. What is refused is written down, as anywhere;
        an answer is not: it would be a line for every look at a page."""
        try:
            guards.csrf(request, sess)
            body = await body_of(request, **kinds)
            if "asks" in kinds:
                body["asks"] = _asked(body.get("asks") or [])
            return body
        except HTTPException as exc:
            who, ip = guards.actor(sess, request)
            await asyncio.to_thread(
                state.store.audit, who,
                request.scope["path"].removeprefix(cfg.root_path)
                .removeprefix("/api/"), "refused", actor_ip=ip,
                detail=i18n.pick(exc.detail)[:2000])
            raise

    def role_of(sess: dict) -> str:
        return sess.get("r") or "operator"

    # -- for the pages ---------------------------------------------------
    @app.post("/api/names/at")
    async def api_names_at(request: Request, sess: dict = Depends(anybody)):
        """Nothing is changed and no other system is asked. For each of the
        asked: the users that had the address in that time, with theirs,
        and whether it is certain."""
        body = await asked(request, sess, asks=list)
        role = role_of(sess)

        def work() -> dict:
            how = brief(names, role)
            if how is None:
                return {"names": None, "who": []}
            return {"names": how, "who": [
                {"sure": sure, "more": len(had) > MOST_SHOWN,
                 "had": [{"user": h.user, "start": h.start, "end": h.end,
                          "shared": h.shared} for h in had[:MOST_SHOWN]]}
                for had, sure in names.who(body["asks"], role)]}
        return await asyncio.to_thread(work)

    @app.post("/api/names/find")
    async def api_names_find(request: Request, sess: dict = Depends(anybody)):
        """A user by name, and that one's addresses with their times: of
        the last `days`, which is all that the asker may see at most."""
        body = await asked(request, sess, user=str, days=NUMBER)
        days = _number(body.get("days"), 7, 1, 366)
        now = time.time()
        return await asyncio.to_thread(
            names.find, body.get("user") or "", int(now - days * 86400), now,
            role_of(sess))

    @app.post("/api/names/traffic")
    async def api_names_traffic(request: Request,
                                sess: dict = Depends(guards.session)):
        """What /api/traffic says, for one user: of each address the steps of
        the history that lie wholly in that user's own time."""
        body = await asked(request, sess, user=str, hours=NUMBER)
        return await asyncio.to_thread(
            traffic, state, body.get("user") or "",
            _number(body.get("hours"), 6, 0.25, 24 * 30), role_of(sess))

    # -- Settings: admins only -------------------------------------------
    @app.get("/api/settings/names")
    def api_names(sess: dict = Depends(operator)):
        return names.view()

    async def change(request: Request, sess: dict, what: str,
                     work: Callable, **kinds) -> dict:
        async with recorded(request, sess, f"names:{what}") as entry:
            body = await body_of(request, **kinds)
            more = await asyncio.to_thread(work, body, entry)
            return {**await asyncio.to_thread(names.view), **(more or {})}

    def typed(body: dict, entry) -> dict:
        it = names.wanted(body.get("url") or "", body.get("token") or "",
                          body.get("pin") or "")
        entry.target = outbound.host_of(it["url"])
        return it

    @app.post("/api/settings/names/test")
    async def api_names_test(request: Request,
                             sess: dict = Depends(operator)):
        """What is typed in, or else what is set up. Nothing is changed."""
        def work(body: dict, entry) -> dict:
            it = typed(body, entry) if body.get("url") else None
            steps = names.test(it)
            if not all(s["ok"] for s in steps):
                entry.outcome = "failed"
            return {"steps": steps}
        return await change(request, sess, "test", work, url=str, token=str,
                            pin=str)

    @app.post("/api/settings/names/set")
    async def api_names_set(request: Request, sess: dict = Depends(operator)):
        def work(body: dict, entry) -> dict:
            return {"steps": names.set(typed(body, entry), entry.actor,
                                       held=changing)}
        return await change(request, sess, "set", work, url=str, token=str,
                            pin=str)

    @app.post("/api/settings/names/switch")
    async def api_names_switch(request: Request,
                               sess: dict = Depends(operator)):
        """On or off; and may the viewers see the names?"""
        def work(body: dict, entry) -> None:
            what = {k: body[k] for k in ("on", "viewers")
                    if isinstance(body.get(k), bool)}
            if not what:
                raise HTTPException(400, "on or viewers must be true or "
                                         "false")
            entry.detail = ", ".join(f"{k}: {'yes' if v else 'no'}"
                                     for k, v in what.items())
            entry.target = outbound.host_of(
                names.change(changing, **what)["url"])
        return await change(request, sess, "switch", work, on=bool,
                            viewers=bool)

    @app.post("/api/settings/names/remove")
    async def api_names_remove(request: Request,
                               sess: dict = Depends(operator)):
        """The address and the token; with `forget` the stored names too."""
        def work(body: dict, entry) -> None:
            entry.target = outbound.host_of(names.remove(changing)["url"])
            if body.get("forget"):
                names.forget()
                entry.detail = "with the stored names"
        return await change(request, sess, "remove", work, forget=bool)

    @app.post("/api/settings/names/forget")
    async def api_names_forget(request: Request,
                               sess: dict = Depends(operator)):
        """Delete the stored names. Only while it is off: else they would
        come again."""
        def work(_body: dict, entry) -> None:
            with changing():
                if names.on():
                    raise HTTPException(409, M(
                        "Switch it off first: else the names come again.",
                        "اول خاموشش کن: وگرنه نام‌ها دوباره می‌آیند."))
                entry.detail = f"{names.forget()} files"
        return await change(request, sess, "forget", work)
