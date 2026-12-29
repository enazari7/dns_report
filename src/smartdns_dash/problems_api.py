"""The routes about the problems beside /api/events: what happened before one,
the notes on it, and planned work. Every account reads; admins write."""

from __future__ import annotations

import asyncio
import re

from fastapi import Depends, FastAPI, HTTPException, Request

from . import i18n, ping, planned, timeline
from .bodylimit import body_of
from .config import Config
from .i18n import M
from .reads import in_persian
from .settings import SettingsError
from .settings_api import Guards, recorder
from .sources import domains as dom
from .state import AppState
from .store import Unreadable

NOTE = 1000                     # characters
# Lines may be; nothing else that is not seen.
_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u2028\u2029]+")


def register(app: FastAPI, cfg: Config, state: AppState,
             guards: Guards) -> None:
    session, operator = guards.session, guards.operator
    recorded = recorder(state, guards)
    store = state.store

    def event_of(event_id: int | None) -> dict:
        ev = (store.event(event_id) if event_id is not None
              and 0 <= event_id < 1 << 62 else None)
        if not ev:
            raise HTTPException(404, M(
                "There is no such problem (any more).",
                "چنین مشکلی نیست (یا دیگر نیست)."))
        return ev

    # -- before it -----------------------------------------------------
    @app.get("/api/events/before")
    def api_event_before(id: int,  # noqa: A002 - the name of the parameter
                         sess: dict = Depends(session)):
        try:
            with store.reading() as read:
                read("SELECT 1 FROM events LIMIT 1")
        except Unreadable:
            raise HTTPException(503, M(
                "The history cannot be read just now.",
                "تاریخچه الان خوانده نمی‌شود.")) from None
        got = guards.shown(sess, "before", timeline.before(
            cfg, store, event_of(id), ping.live_of(state.pinger)))
        # Of what this account is shown: nothing left out comes back.
        in_persian(got["changes"])
        return got

    # -- notes -----------------------------------------------------------
    @app.post("/api/events/note")
    async def api_note_add(request: Request, sess: dict = Depends(operator)):
        """The text is not in the audit log: a note that should not have been
        written can be removed, and then it is gone."""
        async with recorded(request, sess, "note:add") as entry:
            body = await body_of(request, id=int, text=str)
            text = _CONTROL.sub(" ", (body.get("text") or "").replace(
                "\r\n", "\n")).strip()
            if not text:
                raise SettingsError("The note is empty.", "یادداشت خالی است.")
            if len(text) > NOTE:
                raise SettingsError(
                    f"A note may have {NOTE} characters.",
                    f"یادداشت حداکثر {i18n.fa(NOTE)} نویسه است.")
            ev = await asyncio.to_thread(event_of, body.get("id"))
            entry.target = ev["fingerprint"]
            note = await asyncio.to_thread(store.add_note, ev, entry.actor,
                                           text)
            if note is None:
                raise HTTPException(500, M(
                    "The note could not be written (is the disk full?).",
                    "یادداشت نوشته نشد (دیسک پر است؟)."))
            entry.detail = f"note {note}"
        return {"ok": True, "id": note}

    @app.post("/api/events/note/remove")
    async def api_note_remove(request: Request,
                              sess: dict = Depends(operator)):
        async with recorded(request, sess, "note:remove") as entry:
            body = await body_of(request, id=int)
            note = body.get("id")
            try:
                of = (await asyncio.to_thread(store.drop_note, note)
                      if note is not None and 0 <= note < 1 << 62 else None)
            except Unreadable:
                raise HTTPException(500, M(
                    "The note could not be removed now, and is still there "
                    "(is the disk full?).",
                    "یادداشت الان حذف نشد و هنوز هست (دیسک پر است؟).")
                ) from None
            if of is None:
                raise HTTPException(404, M("There is no such note.",
                                           "چنین یادداشتی نیست."))
            entry.target, entry.detail = of, f"note {note}"
        return {"ok": True}

    # -- destinations that always fail ------------------------------------
    async def hide_or_show(request: Request, sess: dict, hide: bool) -> dict:
        async with recorded(request, sess, "destination:" + (
                "hide" if hide else "show")) as entry:
            name = dom.normalize(
                str((await body_of(request, name=str)).get("name") or ""))
            entry.target = name if dom.valid_hostname(name) else "?"

            def work() -> None:
                if hide:
                    state.choices.hide(name, entry.actor)
                else:
                    state.choices.show(name)
            await asyncio.to_thread(work)
            state.first.clear()
        return {"ok": True}

    @app.post("/api/destinations/hide")
    async def api_hide(request: Request,
                       sess: dict = Depends(operator)):
        """It always fails, and nobody here can repair it: leave it out of
        the first page, the failure rate and its warning. The domain list is
        not touched."""
        return await hide_or_show(request, sess, True)

    @app.post("/api/destinations/show")
    async def api_show(request: Request,
                       sess: dict = Depends(operator)):
        return await hide_or_show(request, sess, False)

    # -- planned work ----------------------------------------------------
    @app.post("/api/planned")
    async def api_planned(request: Request, sess: dict = Depends(operator)):
        async with recorded(request, sess, "planned:begin") as entry:
            body = await body_of(request, minutes=int, reason=str)
            minutes = body.get("minutes")
            work = await asyncio.to_thread(
                state.planned.begin,
                planned.DEFAULT_MIN if minutes is None else minutes,
                body.get("reason") or "", entry.actor)
            entry.detail = i18n.pick(planned.said(work))
        await state.planned_changed()
        return {"planned": work}

    @app.post("/api/planned/end")
    async def api_planned_end(request: Request,
                              sess: dict = Depends(operator)):
        async with recorded(request, sess, "planned:end") as entry:
            work = await asyncio.to_thread(state.planned.end)
            entry.detail = i18n.pick(planned.said(work))
        await state.planned_changed()
        return {"planned": None}
