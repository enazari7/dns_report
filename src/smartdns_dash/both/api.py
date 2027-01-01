"""The routes of the pages that show both servers.

    GET  /api/both                  can they, and how is the other one?
    POST /api/both/<question>       {q: what is asked, wait, press}
    POST /api/both/<question>/stop  this page does not wait any more

Every question is one of questions.py's, with what the route of this server
alone takes; the answer is that route's, and `both` beside it (desk.py). The
role is the session's, whatever is in the body, and the other server looks at
the account once more (answer.py).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse

from .. import i18n
from ..activity.search import BadQuery
from ..activity.store import day_of
from ..bodylimit import body_of
from ..config import Config
from ..i18n import M
from ..reads import BadArgument, Reads
from ..settings_api import Guards
from ..state import AppState
from ..update import as_tuple
from . import parts
from .answer import Answers
from .ask import MIN_VERSION
from .desk import Both, Who
from .lane import Stopped
from .questions import Book, NotAnswered, Question

NOT_YOURS = M("Your account does not see this.",
              "حساب تو این را نمی‌بیند.")
CANCELLED = M("This was cancelled. Ask again if you still need it.",
              "این لغو شد. اگر هنوز لازم است، دوباره بپرس.")
TOO_LONG = M("This takes too long on this server now. Choose a shorter time, "
             "or try again later.",
             "این الان روی این سرور خیلی طول می‌کشد. بازهٔ کوتاه‌تری انتخاب کن "
             "یا بعداً دوباره امتحان کن.")


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             session_of: Callable[[Request], dict | None], reads: Reads,
             shown: Callable[[str, str, Any], Any]) -> tuple[Both, Answers]:
    """`shown(role, kind, data)`: viewer.py's filter for a role."""
    book = Book()
    parts.fill(book)
    answers = Answers(state, reads, book, shown)
    both = Both(state, answers)

    def anybody(request: Request) -> dict:
        sess = session_of(request)
        if not sess:
            raise HTTPException(401, "not authenticated")
        return sess

    async def refused(request: Request, sess: dict, name: str, why) -> None:
        who, ip = guards.actor(sess, request)
        await asyncio.to_thread(
            state.store.audit, who, "logs" if name.startswith("log")
            else "both", "refused", f"both/{name}"[:255], actor_ip=ip,
            detail=i18n.pick(why)[:2000])

    def how_it_is(role: str) -> dict:
        paired = both.other.paired
        there = both.version() if paired else ""
        can = paired and as_tuple(there) >= as_tuple(MIN_VERSION)
        return {"paired": paired, "here": cfg.display_name,
                "there": cfg.peer_name if paired else "", "can": can,
                "looking": paired and both.look(),
                "version": there, "min_version": MIN_VERSION,
                "clocks": both.other.ahead if paired else 0,
                "how": shown(role, "both", both.how()) if paired else None}

    @app.get("/api/both")
    async def api_both(sess: dict = Depends(anybody)):
        """For the choice "This server | Both servers", and the line that
        says how the pair is. The other server is asked for no more than its
        version, and that only if nothing was heard of it for minutes."""
        return await asyncio.to_thread(how_it_is,
                                       sess.get("r") or "operator")

    async def asked(name: str, request: Request, sess: dict
                    ) -> tuple[Question, dict, dict, Who]:
        """(the question, what is asked, the rest of the body, who)."""
        role = sess.get("r") or "operator"
        q = book.all.get(name)
        try:
            guards.csrf(request, sess)
            if q is not None and role not in q.who:
                raise HTTPException(403, NOT_YOURS)
            body = await body_of(request, q=dict, wait=bool, press=bool)
            if q is None:
                raise HTTPException(404, "no such question")
            wanted = q.clean(body.get("q") or {})
        except HTTPException as exc:
            await refused(request, sess, name, exc.detail)
            raise
        except (BadQuery, BadArgument) as exc:
            raise HTTPException(400, exc.msg) from None
        user, ip = guards.actor(sess, request)
        return q, wanted, body, Who(role, user, sess.get("jti", ""), ip)

    said_today: set[tuple[str, str, str]] = set()

    async def note(q: Question, wanted: dict, body: dict, who: Who) -> None:
        """In the audit log what is in it for this server alone: once for a
        search, and not each time that its page asks how far it is."""
        if q.says is None or body.get("wait") is True and both.waits(
                q, wanted, who):
            return
        if q.daily:
            it = (who.page, q.name, day_of(time.time()))
            if it in said_today:
                return
            said_today.difference_update(
                [x for x in said_today if x[2] != it[2]])
            said_today.add(it)
        ctx = both.ctx(who, False)
        action, what = await asyncio.to_thread(q.says, ctx, wanted)
        await asyncio.to_thread(
            state.store.audit, who.user, action, "applied", what[:255],
            actor_ip=who.ip, detail=f"both servers: {what}"[:2000])

    @app.post("/api/both/{name}")
    async def api_both_ask(name: str, request: Request,
                           sess: dict = Depends(anybody)):
        q, wanted, body, who = await asked(name, request, sess)
        try:
            await note(q, wanted, body, who)
            got = await both.view(q, wanted, who, wait=body.get("wait")
                                  is True, press=body.get("press") is True)
        except NotAnswered as exc:
            raise HTTPException(403 if exc.code == "role" else 409, exc.msg
                                ) from None
        except Stopped as exc:
            raise HTTPException(503, TOO_LONG if exc.late else
                                CANCELLED) from None
        except (BadQuery, BadArgument) as exc:
            raise HTTPException(getattr(exc, "status", 400), exc.msg
                                ) from None
        return await asyncio.to_thread(guards.shown, sess, q.seen, got) \
            if q.seen else got

    @app.post("/api/both/{name}/file")
    async def api_both_file(name: str, request: Request,
                            sess: dict = Depends(anybody)):
        """A question's answer as a file, once the page has waited for both.
        In the audit log how many rows went out."""
        q, wanted, _body, who = await asked(name, request, sess)
        if q.file is None:
            raise HTTPException(404, "no such file")
        try:
            title, text, said = await both.file(
                q, wanted, who, request.is_disconnected)
        except NotAnswered as exc:
            raise HTTPException(403 if exc.code == "role" else 409, exc.msg
                                ) from None
        except Stopped as exc:
            raise HTTPException(503, TOO_LONG if exc.late else
                                CANCELLED) from None
        action, what = await asyncio.to_thread(
            q.says, both.ctx(who, False), wanted) if q.says else (name, "")

        async def stream():
            rows, ended = 0, False
            try:
                while (bit := await both.next_of(text)) is not None:
                    rows += sum(1 for line in bit.splitlines()
                                if not line.startswith("#"))
                    yield bit
                ended = True
            finally:
                await asyncio.shield(asyncio.to_thread(
                    state.store.audit, who.user, action, "applied",
                    what[:255], actor_ip=who.ip, detail=(
                        f"CSV of {'both servers' if said['state'] == 'both' else 'this server alone'}"
                        f" {what}: {max(0, rows - 1)} rows"
                        + ("" if ended else " (cancelled)"))[:2000]))
        return StreamingResponse(stream(), media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="{title}"',
            "Cache-Control": "no-store"})

    @app.post("/api/both/{name}/stop")
    async def api_both_stop(name: str, request: Request,
                            sess: dict = Depends(anybody)):
        q, wanted, _body, who = await asked(name, request, sess)
        return {"ok": True, "stopped": both.stop(q, wanted, who)}

    @app.post("/api/both-again")
    async def api_both_again(request: Request,
                             sess: dict = Depends(anybody)):
        """Ask the other server now, however long it has not answered."""
        try:
            guards.csrf(request, sess)
        except HTTPException as exc:
            await refused(request, sess, "again", exc.detail)
            raise
        both.again()
        return {"ok": True}

    return both, answers
