"""The receiving side of the signed peer API (see peerapi).

A few calls, and nothing else: `hello` (pairing, with the offer's secret),
`version`, `domains`, `apply` (a change made to both, or a whole-file sync),
`event` (an audit row: something the other server did that concerns this
one), `moved` (the other dashboard's new port), `way` (neighbour.py),
`same` and `sealed` (what is the same on both, same.py), `turn` (whose
services may restart, turns.py) and `update` (peerupdate.py). None of them
knows a session or a CSRF token; each needs the signature. What can be
refused without the body is refused before the body is read. Every write and every refusal of the paired
server is in the audit log, with its name as the actor; what anybody else can
cause as often as they like, once a minute for each source and reason.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import difflib
import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import Response
from starlette.requests import ClientDisconnect

from . import __version__, auth, bodylimit, i18n, peerapi, sealed, settings
from . import config as configmod
from .activity.search import low_priority
from .both.answer import Answers
from .config import Config
from .i18n import M
from .sources import domains as dom
from .state import AppState

_SHA = re.compile(r"[0-9a-f]{64}")
MORE = " (more from this address in the next minute are not written down)"


def route_path(request: Request, cfg: Config) -> str:
    """The path as the other server signed it: without root_path. Never
    request.url for what may be done: that is made with the Host header, so
    whoever asks can write another path into it."""
    path = request.scope["path"]
    if cfg.root_path and path.startswith(cfg.root_path + "/"):
        path = path[len(cfg.root_path):]
    return path


async def read_body(request: Request, most: int) -> bytes:
    """The body, or HTTPException 413 as soon as it is longer than `most`,
    408 when it has not arrived whole after BODY_S seconds."""
    async def read() -> bytes:
        parts, size = [], 0
        async for part in request.stream():
            size += len(part)
            if size > most:
                raise HTTPException(413, M("too large", "خیلی بزرگ"))
            parts.append(part)
        return b"".join(parts)
    try:
        return await asyncio.wait_for(read(), peerapi.BODY_S)
    except asyncio.TimeoutError:
        raise HTTPException(408, peerapi.TOO_SLOW) from None


async def discard_body(request: Request, seconds: float = 10) -> None:
    """Let what is being sent arrive, and keep none of it: a sender that is
    cut off in the middle would not see the answer."""
    async def read() -> None:
        async for _ in request.stream():
            pass
    with contextlib.suppress(asyncio.TimeoutError, HTTPException,
                             ClientDisconnect):
        await asyncio.wait_for(read(), seconds)


def register(app: FastAPI, cfg: Config, state: AppState,
             client_addr: Callable[[Request], str], answers: Answers
             ) -> Callable[[], None]:
    """Returns what ends its threads."""
    gate = peerapi.Gate()
    limiter = peerapi.Limiter()
    pairing = threading.Lock()
    once = auth.OncePer(60)
    desk = sealed.Desk()
    # Some of what is asked there waits a moment for its answer: not in the
    # threads that the rest of the dashboard needs.
    waiting = ThreadPoolExecutor(6, "sealed", low_priority)
    large = 0           # bodies over SMALL_BODY held now

    def audit(who: str, action: str, outcome: str, target: str = "",
              ip: str = "", detail: str = "", diff: str = "",
              backup: str = "") -> None:
        state.store.audit(who, action, outcome, target, actor_ip=ip,
                          detail=detail[:2000], diff=diff,
                          backup=os.path.basename(backup))

    def answer(caller: peerapi.Caller | None, nonce: str, status: int,
               payload: dict) -> Response:
        body = json.dumps(payload).encode()
        headers = {}
        if caller is not None:
            headers[peerapi.H_SIG] = peerapi.answer_signature(
                caller.secret, nonce, status, body)
        return Response(body, status_code=status, headers=headers,
                        media_type="application/json")

    async def gated(request: Request, name: str,
                    most: int = peerapi.SMALL_BODY):
        """(caller, body), or the refusal to send back. The body comes last,
        and at most `most` bytes of it. One that may be over SMALL_BODY takes
        one of LARGE_AT_ONCE places; its route gives it back (release)."""
        nonlocal large
        caller, refused = await opened(request, name)
        if refused:
            return None, refused
        size = request.headers.get("content-length", "")
        if size.isdecimal() and int(size) <= peerapi.SMALL_BODY:
            most = peerapi.SMALL_BODY       # and no more of it is read
        if most > peerapi.SMALL_BODY:
            if large >= peerapi.LARGE_AT_ONCE:
                await discard_body(request)
                return None, await refuse(request, name, peerapi.Refusal(
                    429, "receiving", peerapi.RECEIVING, caller))
            large += 1
            request.state.large = True
        try:
            body = await read_body(request, most)
            caller = gate.check(callers_of(name), client_addr(request),
                                request.method, route_path(request, cfg),
                                request.headers, body)
        except peerapi.Refusal as exc:
            return None, await refuse(request, name, exc)
        except HTTPException as exc:
            return None, await refuse(request, name, peerapi.Refusal(
                exc.status_code, "size" if exc.status_code == 413 else "slow",
                exc.detail, caller))
        except ClientDisconnect:
            # Nobody is left to hear it: for the audit log.
            return None, await refuse(request, name, peerapi.Refusal(
                400, "cut off", peerapi.TOO_SLOW, caller))
        return (caller, body), None

    def release(request: Request) -> None:
        nonlocal large
        if getattr(request.state, "large", False):
            request.state.large = False
            large -= 1

    def callers_of(name: str) -> list[peerapi.Caller]:
        """Whoever it could be. Nobody: then nothing is read."""
        if name != "hello":
            return peerapi.callers(cfg)
        offer = peerapi.read_offer(cfg.path)
        return ([peerapi.Caller(offer["secret"], "?", None, "offer")]
                if offer else [])

    async def refuse(request: Request, name: str,
                     exc: peerapi.Refusal) -> Response:
        ip = client_addr(request)
        who = f"peer:{exc.caller.name}" if exc.caller else "peer:?"
        # With the pair's key and from its address: each of them counts.
        theirs = (exc.caller is not None and exc.caller.kind == "paired"
                  and exc.code != "address")
        if theirs or once.first((exc.code, auth.source_of(ip))):
            await asyncio.to_thread(
                audit, who, f"peer-api:{name}", "refused", ip=ip,
                detail=f"{exc.code}: {exc.msg['en']}"
                + ("" if theirs else MORE))
        payload = {"detail": exc.msg, "code": exc.code}
        if exc.skew is not None:
            payload["skew"] = exc.skew
        return answer(exc.caller, request.headers.get(peerapi.H_NONCE, ""),
                      exc.status, payload)

    async def opened(request: Request, name: str):
        """What needs no body: how often, who it could be, from where and
        when. (caller, None), or (None, the refusal)."""
        ip = client_addr(request)
        if not limiter.allow(ip):
            if once.first(("rate", auth.source_of(ip))):
                await asyncio.to_thread(
                    audit, "peer:?", f"peer-api:{name}", "refused", ip=ip,
                    detail="rate limit: " + peerapi.TOO_MANY["en"] + MORE)
            return None, answer(None, "", 429, {"detail": peerapi.TOO_MANY,
                                                "code": "rate"})
        try:
            return gate.look(callers_of(name), ip, request.headers)[0], None
        except peerapi.Refusal as exc:
            if exc.caller is not None:
                # It has the secret's name: let it hear why.
                await discard_body(request)
            return None, await refuse(request, name, exc)

    def nonce_of(request: Request) -> str:
        return request.headers.get(peerapi.H_NONCE, "")

    # -- what this server is -------------------------------------------
    @app.get(peerapi.PREFIX + "version")
    async def peer_version(request: Request):
        got, refused = await gated(request, "version")
        if refused:
            return refused
        caller, _ = got
        mine = peerapi.me(cfg)
        return answer(caller, nonce_of(request), 200, {
            k: mine[k] for k in ("version", "name", "hostname", "public_ip",
                                 "role")})

    # -- the list, for the diff ----------------------------------------
    @app.get(peerapi.PREFIX + "domains")
    async def peer_domains(request: Request):
        got, refused = await gated(request, "domains")
        if refused:
            return refused
        caller, _ = got

        def read() -> bytes:
            with open(cfg.domains, "rb") as fh:
                return fh.read()
        try:
            raw = await asyncio.to_thread(read)
        except OSError as exc:
            return answer(caller, nonce_of(request), 500, {
                "detail": i18n.failed_with("The list cannot be read",
                                           "لیست خوانده نمی‌شود", exc),
                "code": "read"})
        return answer(caller, nonce_of(request), 200, {
            "content": base64.b64encode(raw).decode(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "lines": len(raw.splitlines())})

    # -- pairing -------------------------------------------------------
    @app.post(peerapi.PREFIX + "hello")
    async def peer_hello(request: Request):
        got, refused = await gated(request, "hello")
        if refused:
            return refused
        caller, body = got
        ip = client_addr(request)
        nonce = nonce_of(request)

        def no(why) -> Response:
            audit(f"peer:{name or '?'}", "peer:pair", "refused", ip, ip=ip,
                  detail=i18n.pick(why))
            return answer(caller, nonce, 400, {"detail": why,
                                               "code": "pair"})
        them = bodylimit.parse(body) or {}
        name = str(them.get("name") or "").strip()[:60]
        port = them.get("port")

        def store() -> Response:
            if not peerapi.valid_name(name):
                return no(M("The other server's name is not usable.",
                            "نام سرور دیگر قابل استفاده نیست."))
            if (not isinstance(port, int) or isinstance(port, bool)
                    or not 1 <= port <= 65535):
                return no(M("The other server gave no usable port.",
                            "سرور دیگر پورت قابل استفاده‌ای نداد."))
            if not peerapi.is_ip(ip) or configmod.is_this_server(cfg, ip):
                return no(M("The hello came from this server itself.",
                            "این درخواست از خود همین سرور آمده است."))
            hostname = str(them.get("hostname") or "")[:253]
            public_ip = str(them.get("public_ip") or "")[:64]
            if not all(c.isprintable() for c in hostname + public_ip):
                return no(M("The other server's identity is not usable.",
                            "مشخصات سرور دیگر قابل استفاده نیست."))
            with pairing, state.trial.lock:
                offer = peerapi.read_offer(cfg.path)
                if not offer or offer["secret"] != caller.secret:
                    return no(M("This offer to pair was taken up already.",
                                "این پیشنهاد جفت‌شدن قبلاً استفاده شده است."))
                # A pairing changes the allow-list, and would end a change of
                # it that waits to be kept or undone. The offer stays.
                if settings.pending(cfg.path):
                    return no(M("A settings change on this server is waiting "
                                "to be kept or undone. Try again when that "
                                "is decided.",
                                "یک تغییر تنظیمات روی این سرور منتظر تأیید یا "
                                "برگرداندن است. وقتی تکلیفش روشن شد دوباره "
                                "امتحان کن."))
                plain, secret = peerapi.pair_changes(
                    cfg, ip, port, name, caller.secret,
                    "https" if them.get("https") is True else "http",
                    hostname, public_ip)
                old = [(s, k, settings.current(cfg, s, k))
                       for s, k, _ in plain]
                try:
                    backup = state.trial.change(plain + secret,
                                                f"peer:{name}")
                finally:
                    # Used once, whatever came of it.
                    peerapi.drop_offer(cfg.path)
            audit(f"peer:{name}", "peer:pair", "applied", ip, ip=ip,
                  detail=f"paired with {name} ({hostname or '?'}, "
                  f"{public_ip or '?'}) through its hello; offer made by "
                  f"{offer['by'] or '?'}; [peer] api_secret stored",
                  diff=settings.describe(old, plain), backup=backup)
            return answer(caller, nonce, 200, peerapi.me(cfg))
        try:
            return await asyncio.to_thread(store)
        except (settings.SettingsError, OSError) as exc:
            msg = getattr(exc, "msg", None) or i18n.failed_with(
                "The settings could not be written",
                "تنظیمات نوشته نشد", exc)
            await asyncio.to_thread(
                audit, f"peer:{name or '?'}", "peer:pair", "failed", ip,
                ip=ip, detail=i18n.pick(msg))
            return answer(caller, nonce, 500, {"detail": msg,
                                               "code": "pair"})
        finally:
            state.status_cache = await asyncio.to_thread(state._status_or_why)

    # -- "apply to both", this server's half ---------------------------
    @app.post(peerapi.PREFIX + "apply")
    async def peer_apply(request: Request):
        try:
            return await take_change(request)
        finally:
            release(request)

    async def take_change(request: Request) -> Response:
        got, refused = await gated(request, "apply", peerapi.MAX_BODY)
        if refused:
            return refused
        caller, body = got
        ip = client_addr(request)
        nonce = nonce_of(request)
        who = f"peer:{caller.name}"
        req = bodylimit.parse(body) or {}
        action = str(req.get("action") or "")[:40]
        target = str(req.get("target") or "")[:255]
        by = str(req.get("by") or "")[:60]
        act = f"mirror:{action or '?'}"
        try:
            content = base64.b64decode(req.get("content") or "",
                                       validate=True)
        except (TypeError, ValueError):
            content = None
        expected = str(req.get("expected_sha256") or "")
        if (content is None or not _SHA.fullmatch(expected)
                or hashlib.sha256(content).hexdigest() != req.get("sha256")
                or len(content) > peerapi.MAX_BODY):
            why = M("The change did not arrive whole.",
                    "تغییر کامل نرسید.")
            await asyncio.to_thread(audit, who, act, "refused", target,
                                    ip=ip, detail=why["en"])
            return answer(caller, nonce, 400, {
                "detail": why, "code": "body", "state": "unchanged"})

        # A whole-file sync is never written smaller than half without
        # the second confirmation the other side asked for.
        sync = action == "sync"
        busy = state.start_writing(theirs=True)
        # Both pressed their button at once, and this server's own job finds
        # that it is the other one's turn: in a moment it is over.
        until = time.monotonic() + 10
        while busy and state.turns.running() and time.monotonic() < until:
            await asyncio.sleep(0.05)
            busy = state.start_writing(theirs=True)
        if busy:
            await asyncio.to_thread(audit, who, act, "refused", target,
                                    ip=ip, detail=i18n.pick(busy))
            return answer(caller, nonce, 200, {
                "ok": False, "state": "unchanged", "differs": False,
                "steps": [], "error": busy})
        try:
            def before() -> str:
                try:
                    with open(cfg.domains, encoding="utf-8",
                              errors="replace") as fh:
                        return fh.read()
                except OSError:
                    return ""
            old_text = await asyncio.to_thread(before)
            result = await asyncio.to_thread(
                dom.apply_from_peer, content, expected, cfg.domains,
                cfg.backup_dir, cfg.update_script, cfg.restart,
                suffix=".sync" if sync else ".peer",
                allow_shrink=not sync or req.get("shrink") is True,
                table=cfg.generated_proxy)
            if sync and result["ok"]:
                # The other server's own list, as it is.
                await asyncio.to_thread(state.other_has, hashlib.sha256(
                    content).hexdigest())
        finally:
            state.write_lock.release()

        refused_here = result["differs"] or not result["ok"] and (
            not result["steps"] or result["steps"][-1]["name"] == "guard")
        outcome = ("refused" if refused_here
                   else "applied" if result["ok"] else "failed")
        diff = "".join(difflib.unified_diff(
            old_text.splitlines(True),
            content.decode("utf-8", "replace").splitlines(True),
            "domains.txt", "domains.txt (from the other server)", n=1))
        if outcome != "refused":
            await asyncio.to_thread(state.record_change, {
                "action": f"{action} (from {caller.name})", "target": target,
                "ok": result["ok"], "backup": result.get("backup"),
                "error": result.get("error"), "by": f"{by}@{caller.name}"},
                result, action, both=not sync)
        await asyncio.to_thread(
            audit, who, act, outcome, target, ip=ip,
            detail=(f"by {by or '?'} on {caller.name}"
                    + (f": {i18n.pick(result['error'])}"
                       if result.get("error") else
                       f": {i18n.NAMES_SAME['en']}"
                       if result.get("names_same") else "")),
            diff=diff[:20000] if outcome != "refused" else "",
            backup=result.get("backup") or "")
        state.status_cache = await asyncio.to_thread(state._status_or_why)
        return answer(caller, nonce, 200, {
            "ok": result["ok"], "state": result["state"],
            "differs": result["differs"], "steps": result["steps"],
            "names_same": bool(result.get("names_same")),
            "backup": result.get("backup"),
            "rolled_back": bool(result.get("rolled_back")),
            "error": result.get("error"), "version": __version__})

    # -- what the other server did that concerns this one --------------
    @app.post(peerapi.PREFIX + "event")
    async def peer_event(request: Request):
        got, refused = await gated(request, "event")
        if refused:
            return refused
        caller, body = got
        ip = client_addr(request)
        req = bodylimit.parse(body) or {}
        if req.get("kind") not in peerapi.EVENTS:
            await asyncio.to_thread(
                audit, f"peer:{caller.name}", "peer-api:event", "refused",
                ip=ip, detail="not a known kind of event")
            return answer(caller, nonce_of(request), 400, {
                "detail": M("Not a known kind of event.",
                            "نوع رویداد شناخته نیست."), "code": "event"})
        kind = req["kind"]
        sha = str(req.get("sha256") or "")
        by = str(req.get("by") or "")[:60]
        detail = ""
        if kind == "synced-from-me":
            detail = (f"{caller.name} made its list identical to this "
                      f"server's, at the request of {by or '?'}"
                      + (f"; SHA-256 {sha}" if _SHA.fullmatch(sha) else ""))
        await asyncio.to_thread(audit, f"peer:{caller.name}",
                                f"peer:{kind}", "applied", ip=ip,
                                detail=detail)
        if kind == "synced-from-me" and _SHA.fullmatch(sha):
            await asyncio.to_thread(state.other_has, sha)
        return answer(caller, nonce_of(request), 200, {"ok": True})

    # -- how the way out of each of the two is ------------------------
    @app.post(peerapi.PREFIX + "way")
    async def peer_way(request: Request):
        got, refused = await gated(request, "way")
        if refused:
            return refused
        caller, body = got
        ip = client_addr(request)

        def work() -> dict:
            mine = state.neighbour.status()
            if state.neighbour.hear(bodylimit.parse(body) or {}):
                down = state.neighbour.other["down"]
                audit(f"peer:{caller.name}", "peer:way", "applied", ip=ip,
                      detail=f"{caller.name} says that its way out is "
                      + ("down" if down else "open again"))
            return mine
        return answer(caller, nonce_of(request), 200,
                      await asyncio.to_thread(work))

    # -- whose services may restart (turns.py) -------------------------
    @app.post(peerapi.PREFIX + "turn")
    async def peer_turn(request: Request):
        got, refused = await gated(request, "turn")
        if refused:
            return refused
        caller, body = got
        return answer(caller, nonce_of(request), 200, await asyncio.to_thread(
            state.turns.hear, bodylimit.parse(body) or {}))

    # -- this dashboard's own update (peerupdate.py) -------------------
    @app.post(peerapi.PREFIX + "update")
    async def peer_update(request: Request):
        got, refused = await gated(request, "update")
        if refused:
            return refused
        caller, body = got
        return answer(caller, nonce_of(request), 200, await asyncio.to_thread(
            state.peer_update.hear, bodylimit.parse(body) or {},
            f"peer:{caller.name}"))

    # -- what is the same on both (same.py) ----------------------------
    @app.post(peerapi.PREFIX + "same")
    async def peer_same(request: Request):
        got, refused = await gated(request, "same")
        if refused:
            return refused
        caller, body = got
        theirs = str((bodylimit.parse(body) or {}).get("digest") or "")
        return answer(caller, nonce_of(request), 200, {
            "same": await asyncio.to_thread(state.same.same, theirs)})

    @app.post(peerapi.PREFIX + "sealed")
    async def peer_sealed(request: Request):
        """What nobody else may read. The body is TLS, twice (sealed.py)."""
        try:
            got, refused = await gated(request, "sealed", sealed.MOST_BODY)
            if refused:
                return refused
            caller, body = got
            nonce, ip = nonce_of(request), client_addr(request)
            loop = asyncio.get_running_loop()

            def hear(said: dict) -> dict:
                if said.get("what") == "both":
                    return answers.hear(said, caller.name, ip)
                return asyncio.run_coroutine_threadsafe(asyncio.to_thread(
                    state.same.hear, said), loop).result()
            try:
                back = await loop.run_in_executor(
                    waiting, lambda: desk.answer(
                        peerapi.key_id(caller.secret),
                        bodylimit.parse(body) or {}, hear))
            except sealed.NotSealed as exc:
                if not isinstance(exc, sealed.Gone):
                    await asyncio.to_thread(
                        audit, f"peer:{caller.name}", "peer-api:sealed",
                        "refused", ip=ip, detail=exc.msg["en"])
                return answer(caller, nonce, 400, {"detail": exc.msg,
                                                   "code": "sealed"})
            return answer(caller, nonce, 200, back)
        finally:
            release(request)

    # -- the other dashboard now answers on another port ---------------
    @app.post(peerapi.PREFIX + "moved")
    async def peer_moved(request: Request):
        got, refused = await gated(request, "moved")
        if refused:
            return refused
        caller, body = got
        ip = client_addr(request)
        nonce = nonce_of(request)
        who = f"peer:{caller.name}"
        req = bodylimit.parse(body) or {}
        port, scheme = req.get("port"), req.get("scheme")
        if not peerapi.usable_move(port, scheme):
            await asyncio.to_thread(
                audit, who, "peer:moved", "refused", ip=ip,
                detail=f"not a usable port and scheme: {str(port)[:12]} "
                       f"{str(scheme)[:12]}")
            return answer(caller, nonce, 400, {
                "detail": M("That port or scheme cannot be used.",
                            "آن پورت یا پروتکل قابل استفاده نیست."),
                "code": "moved"})
        if port == cfg.peer_port and scheme == cfg.peer_scheme:
            return answer(caller, nonce, 200, {"ok": True, "changed": False})

        def store() -> str:
            plain = [("peer", "api_port", str(port)),
                     ("peer", "api_scheme", scheme)]
            old = [(sct, k, settings.current(cfg, sct, k))
                   for sct, k, _ in plain]
            with state.trial.lock:
                backup = state.trial.change(plain, who)
            audit(who, "peer:moved", "applied", ip=ip,
                  detail=f"{caller.name} now answers on {scheme} port "
                         f"{port}; the pairing is kept",
                  diff=settings.describe(old, plain), backup=backup)
            return backup
        try:
            await asyncio.to_thread(store)
        except (settings.SettingsError, OSError) as exc:
            msg = getattr(exc, "msg", None) or i18n.failed_with(
                "The settings could not be written",
                "تنظیمات نوشته نشد", exc)
            await asyncio.to_thread(audit, who, "peer:moved", "failed",
                                    ip=ip, detail=i18n.pick(msg))
            return answer(caller, nonce, 500, {"detail": msg,
                                               "code": "moved"})
        return answer(caller, nonce, 200, {"ok": True, "changed": True})

    return lambda: waiting.shutdown(wait=False, cancel_futures=True)
