"""The routes of Domains -> Maybe missing (missing.py).

    /api/missing              what was found, and what was said no to
    /api/missing/look         look again now
    /api/missing/not-this     an admin says that a name does not belong here
    /api/missing/maybe-this   and takes that back

Adding one is the ordinary way of the domain list, with its preview and its
typed confirmation: there is no other way in here.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException, Request

from . import missing, names_api
from .bodylimit import body_of
from .config import Config
from .gametests import own_addresses
from .i18n import M
from .settings import SettingsError
from .settings_api import Guards, recorder, who_said
from .sources import domains as dom
from .state import AppState
from .usage_api import Quiet

NO_LOG = M("This needs the activity log, which is switched off.",
           "این به ثبت فعالیت نیاز دارد که خاموش است.")
POLL_S = 600


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             quiet: Quiet) -> None:
    session, operator = guards.session, guards.operator
    recorded = recorder(state, guards)

    async def look(stop: Callable[[], bool] = lambda: False) -> bool:
        def work(cancelled: Callable[[], bool]) -> dict:
            def end() -> bool:
                return cancelled() or stop()
            got = missing.look(cfg.activity_dir, time.time(),
                               dom.parse(cfg.domains),
                               names_api.whom_or_none(state.names), end)
            if end():
                return {"done": False}
            missing.resolve(got, cfg.probe_resolver, own_addresses(cfg), end)
            missing.keep(cfg.activity_dir, got)
            return {"done": True}
        return (await quiet.get(("missing", time.time()), work))["done"]

    async def daily() -> None:
        """Gives way when the server gets busy, and tries again later."""
        while True:
            await asyncio.sleep(POLL_S)
            try:
                if cfg.activity_enabled and await asyncio.to_thread(
                        missing.due, cfg.activity_dir, time.time()):
                    await look(missing.busy)
            except HTTPException:
                pass                    # it took too long: tomorrow, or later
            except Exception as exc:  # noqa: BLE001 - the next may work
                print(f"names that may be missing: {type(exc).__name__}: "
                      f"{exc}", flush=True)
    state.daily.append(daily)

    def view(sess: dict) -> dict:
        said = state.choices.not_missing()
        got = missing.kept(cfg.activity_dir) if cfg.activity_enabled else None
        return {
            "ts": time.time(), "recording": cfg.activity_enabled,
            **(missing.view(got, dom.parse(cfg.domains), set(said)) if got
               else {"at": None, "names": [], "broader": []}),
            "not_this": [{"name": n, **(who_said(sess, it) or {})} for n, it in sorted(
                said.items(), key=lambda x: -x[1]["at"])]}

    @app.get("/api/missing")
    async def api_missing(sess: dict = Depends(session)):
        return await asyncio.to_thread(
            lambda: guards.shown(sess, "domains", view(sess)))

    @app.post("/api/missing/look")
    async def api_missing_look(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "missing:look"):
            await body_of(request)
            if not cfg.activity_enabled:
                raise HTTPException(409, NO_LOG)
            await look()
        return await asyncio.to_thread(view, sess)

    async def say(request: Request, sess: dict, action: str,
                  do: Callable) -> dict:
        async with recorded(request, sess, action) as entry:
            name = (await body_of(request, name=str)).get("name") or ""
            entry.target = name[:260]
            try:
                await asyncio.to_thread(do, name, entry.actor)
            except SettingsError as exc:
                raise HTTPException(400, exc.msg) from None
        return await asyncio.to_thread(view, sess)

    @app.post("/api/missing/not-this")
    async def api_not_this(request: Request, sess: dict = Depends(operator)):
        return await say(request, sess, "missing:not-this",
                         state.choices.not_this)

    @app.post("/api/missing/maybe-this")
    async def api_maybe_this(request: Request,
                             sess: dict = Depends(operator)):
        return await say(request, sess, "missing:maybe-this",
                         state.choices.maybe_this)
