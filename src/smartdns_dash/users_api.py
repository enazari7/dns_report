"""The routes of Settings -> Users and API: for admins only, reading as well."""

from __future__ import annotations

import asyncio

from fastapi import Depends, FastAPI, HTTPException, Request

from . import oplock, users
from .bodylimit import body_of
from .config import Config
from .settings_api import Guards, Refused, recorder
from .state import AppState


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             people: users.Users) -> None:
    operator = guards.operator
    recorded = recorder(state, guards)

    def view(sess: dict) -> dict:
        last: dict[str, float] = {}
        for e in state.store.sign_ins():
            last[e["account"]] = max(e["ts"] or 0, last.get(e["account"], 0))
        return {"users": [{**u, "you": u["name"] == sess.get("u"),
                           "last_login": last.get(u["name"])}
                          for u in people.view()],
                "trouble": people.file.trouble,
                "min_password": {r: users.least(r) for r in users.ROLES},
                "support_export": state.choices.support_export()}

    @app.get("/api/settings/users")
    def api_users(sess: dict = Depends(operator)):
        return view(sess)

    @app.post("/api/settings/users/support")
    async def api_support_may(request: Request,
                              sess: dict = Depends(operator)):
        """May the role support take a CSV out of the Logs?"""
        async with recorded(request, sess, "user:support-export") as entry:
            on = (await body_of(request, export=bool)).get("export")
            if not isinstance(on, bool):
                raise HTTPException(400, "export must be true or false")
            entry.detail = ("support may export" if on
                            else "support may not export")

            def work() -> dict:
                state.choices.let_support_export(on)
                return view(sess)
            return await asyncio.to_thread(work)

    async def change(what: str, request: Request, sess: dict) -> dict:
        async with recorded(request, sess, f"user:{what}") as entry:
            body = await body_of(request, name=str, password=str, role=str)
            name = (body.get("name") or "").strip()
            entry.target = name if users.NAME.fullmatch(name) else "?"
            if name == sess.get("u") and what in ("remove", "disable",
                                                  "role"):
                raise Refused(
                    409, "That is you. Another admin has to do this, so that "
                    "nobody shuts themselves out by mistake.",
                    "این خودت هستی. این کار را یک مدیر دیگر باید بکند تا کسی "
                    "اشتباهی خودش را بیرون نیندازد.")

            def work() -> None:
                if busy := state.updating():
                    raise HTTPException(409, busy)
                with oplock.held("user"):
                    entry.detail = people.do(
                        what, name, body.get("password") or "",
                        body.get("role") or "")
            await asyncio.to_thread(work)
            return await asyncio.to_thread(view, sess)

    @app.post("/api/settings/users/add")
    async def api_user_add(request: Request, sess: dict = Depends(operator)):
        return await change("add", request, sess)

    @app.post("/api/settings/users/remove")
    async def api_user_remove(request: Request,
                              sess: dict = Depends(operator)):
        return await change("remove", request, sess)

    @app.post("/api/settings/users/disable")
    async def api_user_disable(request: Request,
                               sess: dict = Depends(operator)):
        return await change("disable", request, sess)

    @app.post("/api/settings/users/enable")
    async def api_user_enable(request: Request,
                              sess: dict = Depends(operator)):
        return await change("enable", request, sess)

    @app.post("/api/settings/users/password")
    async def api_user_password(request: Request,
                                sess: dict = Depends(operator)):
        return await change("password", request, sess)

    @app.post("/api/settings/users/role")
    async def api_user_role(request: Request, sess: dict = Depends(operator)):
        return await change("role", request, sess)
