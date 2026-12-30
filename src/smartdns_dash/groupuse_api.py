"""The routes of Traffic -> By group: what the network is used for.

    /api/groups/use     each group's data, and its data over time
    /api/groups/users   how many used each group (read apart: it takes longer)
    /api/groups/open    one group: its biggest names and users

What the admins say of the groups is in groupinfo_api.py.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException

from . import groupuse, names_api
from .config import Config
from .i18n import M
from .settings_api import Guards, who_said
from .state import AppState
from .store import Stopped, Unreadable
from .usage_api import TOO_LONG, Quiet

NO_HISTORY = M("The history of this server cannot be read now, or is "
               "switched off.",
               "تاریخچهٔ این سرور الان خوانده نمی‌شود یا خاموش است.")
NO_WINDOW = M("No such window.", "چنین بازه‌ای نیست.")
NO_GROUP = M("There is no such group.", "چنین گروهی نیست.")


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             quiet: Quiet) -> None:
    session, names = guards.session, state.names
    # The biggest downloads of each window, as they were told last: how many
    # used them is asked for a moment later.
    told: dict[int, tuple[tuple, list[str]]] = {}

    def role_of(sess: dict) -> str:
        return sess.get("r") or "operator"

    def the_list() -> tuple:
        """Another list has other groups, and an admin may have put a name
        into another part: in each answer's key."""
        return state.groups.version, tuple(sorted(
            (n, it["part"]) for n, it in state.choices.about.parts().items()))

    def part_of(key: tuple) -> groupuse.Judge:
        return groupuse.judge(cfg.groups_download_mb, cfg.groups_play_mb,
                              dict(key[1]))

    def known(hours: int, group: str = "") -> None:
        """Before anything waits, or is worked out, for it."""
        if hours not in groupuse.WINDOWS:
            raise HTTPException(400, NO_WINDOW)
        if group and group not in state.groups.names():
            raise HTTPException(404, NO_GROUP)

    def from_history(hours: int, make: Callable) -> Callable:
        def work(cancelled: Callable[[], bool]) -> dict:
            now = time.time()
            try:
                return {**make(now - hours * 3600, now, cancelled), "ts": now}
            except Stopped:
                raise HTTPException(503, TOO_LONG) from None
            except Unreadable:
                raise HTTPException(503, NO_HISTORY) from None
        return work

    @app.get("/api/groups/use")
    async def api_groups_use(hours: int = 24, sess: dict = Depends(session)):
        known(hours)
        key = the_list()

        def make(t0: float, now: float, cancelled) -> dict:
            with state.store.each_name(t0, now, cancelled) as rows:
                got = groupuse.table(rows, hours, state.groups.group,
                                     part_of(key), cancelled)
            told[hours] = key, [r["sni"] for r in got["downloads"]]
            return {**got, "down": state.store.traffic_pauses(t0, now)}
        got = await quiet.get(("groups", hours, key),
                              from_history(hours, make))
        # Who said it is one, a moment ago: not kept with the numbers.
        have = state.groups.names()
        return await asyncio.to_thread(guards.shown, sess, "groups", {
            **got, "kinds": {g: k for g, k in state.choices.kinds().items()
                             if g in have},
            "limits": {"download_mb": cfg.groups_download_mb,
                       "play_mb": cfg.groups_play_mb},
            "users": cfg.activity_enabled})

    @app.get("/api/groups/users")
    async def api_groups_users(hours: int = 24,
                               sess: dict = Depends(session)):
        known(hours)
        whom, key = names_api.whom(names, role_of(sess)), the_list()
        asked = hours
        hours = min(hours, groupuse.USERS_HOURS)
        of, also = told.get(asked, (None, []))

        def work(cancelled: Callable[[], bool]) -> dict:
            now, names_too = int(time.time()), also
            if of != key:               # nobody has asked for the table
                try:
                    with state.store.reading(cancelled) as read:
                        names_too = groupuse.downloads_of(
                            state.store.name_totals(
                                read, now - asked * 3600), part_of(key))
                except Stopped:
                    raise HTTPException(503, TOO_LONG) from None
                except Unreadable:
                    names_too = []
            return groupuse.users(cfg.activity_dir, now - hours * 3600,
                                  now + 1, state.groups.listed, whom,
                                  cancelled, names_too)
        got = await quiet.get(("group-users", hours, key, tuple(also)
                               if of == key else asked, whom is not None),
                              work)
        return {**got, "hours": hours, "by_user": whom is not None}

    @app.get("/api/groups/open")
    async def api_groups_open(group: str = "", hours: int = 24,
                              sess: dict = Depends(session)):
        """"": the names without a group. The users are of the last 24 hours
        at most."""
        known(hours, group)
        whom, key = names_api.whom(names, role_of(sess)), the_list()
        lately = min(hours, groupuse.BIGGEST_HOURS)

        def make(t0: float, now: float, cancelled) -> dict:
            with state.store.reading(cancelled) as read:
                got = groupuse.names_of(
                    state.store.name_totals(read, t0), group,
                    state.groups.group, part_of(key))
            if cfg.activity_enabled:
                got.update(groupuse.biggest(
                    cfg.activity_dir, int(now) - lately * 3600, int(now) + 1,
                    group, state.groups.listed, whom, cancelled))
            return got
        got = await quiet.get(
            ("group", group, hours, key, whom is not None),
            from_history(hours, make))
        said = state.choices.about.parts()
        called = names.table.called(
            r["user"] for r in got.get("users", ()) if "user" in r)
        return await asyncio.to_thread(guards.shown, sess, "groups", {
            **got, "group": group, "hours": hours, "user_hours": lately,
            "by_user": whom is not None,
            # Who said it, and when, beside the part that it was put into.
            "names": [{**r, "said": who_said(sess, said.get(r["sni"]))}
                      for r in got["names"]],
            "users": [{**r, "shown": called[r["user"]]}
                      if r.get("user") in called else r
                      for r in got["users"]] if "users" in got else None})
