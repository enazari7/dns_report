"""The routes of Traffic -> Unusual use: what the recorder says looks like
abuse or a broken device (activity/unusual.py).

    /api/unusual          what is so now, and what has ended lately
    /api/unusual/known    an admin knows of it: leave it out
    /api/unusual/not-known   and not any more
    /api/unusual/unknown  addresses that no user is known for

It is a list to look at. Nobody is blocked or slowed down by it.
"""

from __future__ import annotations

import asyncio
import dataclasses
import time
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException, Request

from . import names_api
from .activity import usage
from .bodylimit import body_of
from .config import Config
from .i18n import M
from .settings_api import Guards, recorder
from .state import AppState
from .usage_api import MOST_ROWS, Quiet, shown_row, table_of

NO_NAMES = M("The names of the users are not set up here, or not shown to "
             "you.", "نام کاربران اینجا تنظیم نشده یا به تو نشان داده نمی‌شود.")
UNKNOWN_HOURS = 24


def view(state: AppState, names_shown: bool) -> dict:
    """`names_shown`: with the domains that were asked for."""
    got, known = state.unusual.read(), state.choices.known()

    def entry(e: dict, now: bool) -> dict:
        def said(x: dict | None) -> dict | None:
            return x and {k: v for k, v in x.items()
                          if names_shown or k != "domain"}
        return {"client_ip": e["ip"], "kind": e["kind"], "since": e["since"],
                "last": e["last"], "most": said(e["most"]),
                **({"now": said(e.get("now"))} if now
                   else {"ended": e["ended"]})}
    now = time.time()
    of_known = [{"client_ip": ip, **it, "now": sorted(
        e["kind"] for e in got["on"] if e["ip"] == ip)}
        for ip, it in sorted(known.items(), key=lambda x: -x[1]["at"])]
    lim = state.cfg.unusual
    return {
        "ts": now, "enabled": state.cfg.activity_enabled and lim.enabled,
        "recording": state.cfg.activity_enabled, "at": got["at"],
        "fresh": got["at"] is not None and state.unusual.fresh(got["at"], now),
        "on": [entry(e, True) for e in sorted(
            got["on"], key=lambda e: (-e["since"], e["ip"], e["kind"]))
            if e["ip"] not in known],
        "ended": [entry(e, False) for e in got["ended"]
                  if e["ip"] not in known],
        "known": of_known, "limits": dataclasses.asdict(lim)}


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             quiet: Quiet) -> None:
    session, operator = guards.session, guards.operator
    recorded, names = recorder(state, guards), state.names

    def role_of(sess: dict) -> str:
        return sess.get("r") or "operator"

    @app.get("/api/unusual")
    def api_unusual(sess: dict = Depends(session)):
        # A name that somebody asked the DNS for is of the Logs.
        return guards.shown(sess, "unusual", view(
            state, role_of(sess) != "viewer"))

    async def know_or_not(request: Request, sess: dict, on: bool) -> dict:
        async with recorded(request, sess, "unusual:" + (
                "known" if on else "not-known")) as entry:
            body = await body_of(request, client_ip=str)
            entry.target = await asyncio.to_thread(
                state.choices.know if on else state.choices.unknow,
                body.get("client_ip") or "", entry.actor)
        return {"ok": True}

    @app.post("/api/unusual/known")
    async def api_unusual_known(request: Request,
                                sess: dict = Depends(operator)):
        """An admin knows of it: it is left out of the list and of the line
        on the first page. The recorder goes on looking."""
        return await know_or_not(request, sess, True)

    @app.post("/api/unusual/not-known")
    async def api_unusual_not_known(request: Request,
                                    sess: dict = Depends(operator)):
        return await know_or_not(request, sess, False)

    @app.post("/api/unusual/unknown")
    async def api_unusual_unknown(request: Request,
                                  sess: dict = Depends(session)):
        """The addresses that no user was known for, whenever they asked."""
        role = role_of(sess)
        async with recorded(request, sess, "unusual:unknown",
                            only_refusals=True):
            how = names_api.brief(names, role)
            if not how:
                raise HTTPException(409, NO_NAMES)
        now = time.time()
        since = how.get("since")

        def make(t: usage.Table) -> dict:
            col = t.col["n"]
            rows = sorted((r for r, (kind, _) in enumerate(t.who)
                           if kind == "ip"), key=lambda r: -col[r])
            return {"hours": UNKNOWN_HOURS, "t0": t.t0, "ts": t.t1,
                    "since": since, "ok": how.get("ok"),
                    "found": len(rows), "n": sum(col[r] for r in rows),
                    "all": sum(col) + t.unsure, "unsure": t.unsure,
                    "rows": [shown_row(t.get(r)) for r in rows[:MOST_ROWS]]}
        whom: Callable = names_api.whom_known(names)
        t = await table_of(quiet, cfg.activity_dir, now, UNKNOWN_HOURS,
                           whom, ("unknown", how.get("ok")), since)
        return await asyncio.to_thread(
            lambda: guards.shown(sess, "unusual", make(t)))
