"""The routes of the card "Same on both servers" (same.py): for admins only,
reading as well. Each waits for the other server in a thread of its own.

    /api/same              each part, and how it is
    /api/same/look         what each choice would make of some parts
    /api/same/choose       the choice: both servers have it from then on
    /api/same/off          a part that each server keeps for itself again
    /api/same/now          talk to the other server now
    /api/same/leave-out    a single limit, out or in again
    /api/same/settle       a limit in a config.ini that was put back
    /api/same/put-back     what gave way to a change of the other server
"""

from __future__ import annotations

import asyncio

from fastapi import Depends, FastAPI, HTTPException, Request

from .bodylimit import body_of
from .config import Config
from .i18n import M
from .settings_api import Guards, recorder
from .sources.peer import PeerError
from .state import AppState

BAD = M("That request is not usable.", "این درخواست قابل استفاده نیست.")


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards
             ) -> None:
    operator = guards.operator
    recorded = recorder(state, guards)
    same = state.same

    def names_in(value: object) -> list[str]:
        if not (isinstance(value, list) and len(value) < 100
                and all(isinstance(x, str) and len(x) < 400 for x in value)):
            raise HTTPException(400, BAD)
        return value

    async def there(work, *args):
        """In a thread; a server that does not answer is said as such."""
        try:
            return await asyncio.to_thread(work, *args)
        except PeerError as exc:
            raise HTTPException(502, same.why(exc)) from None

    @app.get("/api/same")
    async def api_same(sess: dict = Depends(operator)):
        return await asyncio.to_thread(same.view)

    @app.post("/api/same/look")
    async def api_same_look(request: Request,
                            sess: dict = Depends(operator)):
        async with recorded(request, sess, "same:look", only_refusals=True):
            body = await body_of(request, parts=list)
            return await there(same.preview, names_in(body.get("parts")))

    @app.post("/api/same/choose")
    async def api_same_choose(request: Request,
                              sess: dict = Depends(operator)):
        async with recorded(request, sess, "same:on") as entry:
            body = await body_of(request, token=str, how=dict, skip=list)
            how, skip = body.get("how") or {}, names_in(body.get("skip")
                                                        or [])
            entry.target = ", ".join(i for i in same.parts if i in how)
            said = {"here": "as here", "there": f"as on {cfg.peer_name}",
                    "both": "both put together"}
            entry.detail = "; ".join(
                f"{i}: {said.get(h, '?')}" for i, h in how.items()
                if i in same.parts and isinstance(h, str)) + (
                    f"; left out: {', '.join(skip)}" if skip else "")
            got = await there(same.choose, body.get("token") or "", how,
                              skip, entry.actor)
            return {"ok": True, **got, "same": same.view()}

    @app.post("/api/same/off")
    async def api_same_off(request: Request,
                           sess: dict = Depends(operator)):
        async with recorded(request, sess, "same:off") as entry:
            body = await body_of(request, part=str)
            part = body.get("part") or ""
            entry.target = part if part in same.parts else "?"
            entry.detail = "each server keeps its own from now on"
            await there(same.switch_off, part, entry.actor)
            return {"ok": True, "same": same.view()}

    @app.post("/api/same/now")
    async def api_same_now(request: Request,
                           sess: dict = Depends(operator)):
        async with recorded(request, sess, "same:now") as entry:
            got = await there(same.talk)
            entry.detail = (f"{got['came']} came, {got['went']} went, "
                            f"{got['lost']} were changed on both")
            return {"ok": True, **got, "same": same.view()}

    @app.post("/api/same/leave-out")
    async def api_same_leave_out(request: Request,
                                 sess: dict = Depends(operator)):
        async with recorded(request, sess, "same:leave-out") as entry:
            body = await body_of(request, key=str, out=bool, whose=str)
            out = body.get("out")
            if not isinstance(out, bool):
                raise HTTPException(400, BAD)
            entry.target = (body.get("key") or "")[:80]
            entry.detail = ("each server keeps its own" if out else
                            "the same on both again, as "
                            + ("here" if body.get("whose") == "here"
                               else f"on {cfg.peer_name}"))
            await there(same.leave_out, body.get("key") or "", out,
                        body.get("whose") or "", entry.actor)
            return {"ok": True, "same": same.view()}

    @app.post("/api/same/settle")
    async def api_same_settle(request: Request,
                              sess: dict = Depends(operator)):
        async with recorded(request, sess, "same:settle") as entry:
            body = await body_of(request, key=str, whose=str)
            entry.target = (body.get("key") or "")[:80]
            entry.detail = ("this server's counts" if body.get("whose")
                            == "here" else f"as on {cfg.peer_name}")
            await there(same.settle, body.get("key") or "",
                        body.get("whose") or "", entry.actor)
            return {"ok": True, "same": same.view()}

    @app.post("/api/same/put-back")
    async def api_same_put_back(request: Request,
                                sess: dict = Depends(operator)):
        async with recorded(request, sess, "same:put-back") as entry:
            body = await body_of(request, id=str)
            name = await there(same.put_back, body.get("id") or "",
                               entry.actor)
            entry.target = name["en"][:200]
            entry.detail = "what gave way to a later change is back"
            return {"ok": True, "same": same.view()}


