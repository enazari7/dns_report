"""The routes of the tests of the games (gametests.py): Settings, and the
opened group on the first page.

    /api/tests         each test and how it is
    /api/tests/names   names of a group that are worth testing
    /api/tests/try     once, now, and nothing is kept
    /api/tests/add, /api/tests/remove
"""

from __future__ import annotations

import asyncio
import time

from fastapi import Depends, FastAPI, HTTPException, Request

from . import gametests, groupuse
from .bodylimit import body_of
from .config import Config
from .i18n import M
from .settings import SettingsError
from .settings_api import NUMBER, Guards, recorder
from .sources import domains as dom
from .state import AppState
from .store import Stopped, Unreadable
from .usage_api import TOO_LONG, Quiet

NOT_LISTED = M("This name is not on the domain list, so users do not go "
               "through this server for it.",
               "این نام در لیست دامنه‌ها نیست، پس کاربران برای آن از این سرور "
               "رد نمی‌شوند.")


def with_series(state: AppState, group: str, hours: int) -> list[dict]:
    """The tests of a group, with how long each step took."""
    since = time.time() - hours * 3600
    return [{**t, "series": [
        {k: r[k] for k in ("ts", "failed", "dns", "proxy", "far")}
        for r in state.store.game_tests(since, t["id"])]}
        for t in state.tests.view(state.groups.listed) if t["group"] == group]


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             quiet: Quiet) -> None:
    session, operator = guards.session, guards.operator
    recorded = recorder(state, guards)
    trying = asyncio.Lock()

    def view() -> dict:
        return {"ts": time.time(), "minutes": cfg.tests_minutes,
                "most": gametests.MOST,
                "tests": state.tests.view(state.groups.listed)}

    async def wanted(request: Request, entry) -> dict:
        body = await body_of(request, label=str, name=str, port=NUMBER,
                             kind=str)
        name = dom.normalize(body.get("name") or "")
        port = body.get("port")
        got = {"label": " ".join((body.get("label") or name).split()),
               "name": name, "port": 443 if port is None else port,
               "kind": body.get("kind") or "tls"}
        if isinstance(got["port"], float) and got["port"].is_integer():
            got["port"] = int(got["port"])
        entry.target = name
        entry.detail = f"{got['label']}: {got['kind']} {got['port']}"
        why = gametests.why_not(**got)
        if why:
            raise HTTPException(400, why)
        group = await asyncio.to_thread(state.groups.listed, name)
        if group is None:
            raise HTTPException(400, NOT_LISTED)
        return {**got, "group": group}

    @app.get("/api/tests")
    async def api_tests(sess: dict = Depends(session)):
        return await asyncio.to_thread(
            lambda: guards.shown(sess, "games", view()))

    @app.get("/api/tests/names")
    async def api_tests_names(group: str = "",
                              sess: dict = Depends(operator)):
        """The busiest names of the group in the last days."""
        def work(cancelled) -> dict:
            t0 = time.time() - gametests.OFFER_DAYS * 86400
            try:
                with state.store.reading(cancelled) as read:
                    got = groupuse.names_of(state.store.name_totals(read, t0),
                                            group, state.groups.group)
            except Stopped:
                raise HTTPException(503, TOO_LONG) from None
            except Unreadable:
                return {"names": []}
            rows = [r for r in got["names"] if dom.valid_hostname(r["sni"])]
            rows.sort(key=lambda r: -r["conns"])
            return {"names": [{"sni": r["sni"], "conns": r["conns"]}
                              for r in rows[:gametests.OFFERED]]}
        return {**await quiet.get(("tests", group, state.groups.version),
                                  work),
                "group": group, "days": gametests.OFFER_DAYS}

    @app.post("/api/tests/try")
    async def api_tests_try(request: Request,
                            sess: dict = Depends(operator)):
        async with recorded(request, sess, "test:try") as entry:
            got = await wanted(request, entry)
            if trying.locked():
                raise HTTPException(429, M("Another one is being tried now.",
                                           "همین حالا یکی دیگر آزمایش "
                                           "می‌شود."))
            async with trying:
                done = await asyncio.to_thread(
                    state.tests.once, gametests.Test("", 0, **got))
            where = gametests.place(gametests.State(done), []) \
                if done.failed else ""
            entry.detail += f", {done.failed or 'ok'}"
        return {"ok": not done.failed, "failed": done.failed, "place": where,
                "why": done.why, "group": got["group"],
                "steps": {k: getattr(done, k) for k in gametests.STEPS}}

    @app.post("/api/tests/add")
    async def api_tests_add(request: Request,
                            sess: dict = Depends(operator)):
        async with recorded(request, sess, "test:add") as entry:
            got = await wanted(request, entry)
            try:
                await asyncio.to_thread(lambda: state.choices.add_test(
                    **got, by=entry.actor))
            except SettingsError as exc:
                raise HTTPException(400, exc.msg) from None
        return await asyncio.to_thread(view)

    @app.post("/api/tests/remove")
    async def api_tests_remove(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "test:remove") as entry:
            key = (await body_of(request, id=str)).get("id") or ""
            entry.target = key
            try:
                gone = await asyncio.to_thread(state.choices.drop_test, key)
            except SettingsError as exc:
                raise HTTPException(404, exc.msg) from None
            entry.target, entry.detail = gone.name, gone.label
            await asyncio.to_thread(state.look_at_tests)
        return await asyncio.to_thread(view)
