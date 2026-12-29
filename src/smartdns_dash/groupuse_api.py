"""The routes of Traffic -> By group: what the network is used for.

    /api/groups/use     each group's data, and its data over time
    /api/groups/users   how many used each group (read apart: it takes longer)
    /api/groups/open    one group: its biggest names and users
    /api/groups/kind    an admin says what kind of thing a group is
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException, Request

from . import groupuse, names_api
from .bodylimit import body_of
from .config import Config
from .i18n import M
from .settings_api import Guards, recorder
from .sources import domains as dom
from .state import AppState
from .store import Stopped, Unreadable
from .usage_api import TOO_LONG, Quiet

NO_HISTORY = M("The history of this server cannot be read now, or is "
               "switched off.",
               "تاریخچهٔ این سرور الان خوانده نمی‌شود یا خاموش است.")
NO_WINDOW = M("No such window.", "چنین بازه‌ای نیست.")


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             quiet: Quiet) -> None:
    session, operator = guards.session, guards.operator
    recorded, names = recorder(state, guards), state.names

    def role_of(sess: dict) -> str:
        return sess.get("r") or "operator"

    def the_list() -> str:
        """Another list has other groups: part of each answer's key."""
        return state.groups.version

    def from_history(hours: int, make: Callable) -> Callable:
        def work(cancelled: Callable[[], bool]) -> dict:
            now = time.time()
            if hours not in groupuse.WINDOWS:
                raise HTTPException(400, NO_WINDOW)
            try:
                return {**make(now - hours * 3600, now, cancelled), "ts": now}
            except Stopped:
                raise HTTPException(503, TOO_LONG) from None
            except Unreadable:
                raise HTTPException(503, NO_HISTORY) from None
        return work

    @app.get("/api/groups/use")
    async def api_groups_use(hours: int = 24, sess: dict = Depends(session)):
        def make(t0: float, now: float, cancelled) -> dict:
            with state.store.each_name(t0, now, cancelled) as rows:
                got = groupuse.table(rows, hours, state.groups.group,
                                     cancelled)
            return {**got, "down": state.store.traffic_pauses(t0, now)}
        got = await quiet.get(("groups", hours, the_list()),
                              from_history(hours, make))
        # Who said it is one, a moment ago: not kept with the numbers.
        return await asyncio.to_thread(guards.shown, sess, "groups", {
            **got, "kinds": state.choices.kinds(),
            "users": cfg.activity_enabled})

    @app.get("/api/groups/users")
    async def api_groups_users(hours: int = 24,
                               sess: dict = Depends(session)):
        if hours not in groupuse.WINDOWS:
            raise HTTPException(400, NO_WINDOW)
        whom = names_api.whom(names, role_of(sess))
        hours = min(hours, groupuse.USERS_HOURS)

        def work(cancelled: Callable[[], bool]) -> dict:
            now = int(time.time())
            return groupuse.users(cfg.activity_dir, now - hours * 3600,
                                  now + 1, state.groups.listed, whom,
                                  cancelled)
        got = await quiet.get(("group-users", hours, the_list(),
                               whom is not None), work)
        return {**got, "hours": hours, "by_user": whom is not None}

    @app.get("/api/groups/open")
    async def api_groups_open(group: str = "", hours: int = 24,
                              sess: dict = Depends(session)):
        """"": the names without a group. The users are of the last 24 hours
        at most."""
        whom = names_api.whom(names, role_of(sess))
        lately = min(hours, groupuse.BIGGEST_HOURS)

        def make(t0: float, now: float, cancelled) -> dict:
            with state.store.reading(cancelled) as read:
                got = groupuse.names_of(
                    state.store.name_totals(read, t0), group,
                    state.groups.group)
            if cfg.activity_enabled:
                got.update(groupuse.biggest(
                    cfg.activity_dir, int(now) - lately * 3600, int(now) + 1,
                    group, state.groups.listed, whom, cancelled))
            return got
        got = await quiet.get(
            ("group", group, hours, the_list(), whom is not None),
            from_history(hours, make))
        called = names.table.called(
            r["user"] for r in got.get("users", ()) if "user" in r)
        return await asyncio.to_thread(guards.shown, sess, "groups", {
            **got, "group": group, "hours": hours, "user_hours": lately,
            "by_user": whom is not None,
            "users": [{**r, "shown": called[r["user"]]}
                      if r.get("user") in called else r
                      for r in got["users"]] if "users" in got else None})

    @app.post("/api/groups/kind")
    async def api_groups_kind(request: Request,
                              sess: dict = Depends(operator)):
        """"": not said any more. The domain list is not touched."""
        async with recorded(request, sess, "group:kind") as entry:
            body = await body_of(request, group=str, kind=str)
            group = dom.group_key(body.get("group") or "")
            kind = body.get("kind") or None
            entry.target = group
            if group not in state.groups.names():
                raise HTTPException(404, M("There is no such group.",
                                           "چنین گروهی نیست."))
            entry.detail = kind or "not said"
            await asyncio.to_thread(state.choices.set_kind, group, kind)
            state.first.clear()
        return {"ok": True}
