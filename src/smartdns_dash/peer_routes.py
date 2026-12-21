"""The receiving side of the signed peer API (see peerapi).

Six calls, and nothing else: `hello` (pairing, with the offer's secret),
`version`, `domains`, `apply` (a change made to both, or a whole-file sync),
`event` (an audit row: something the other server did that concerns this
one) and `moved` (the other dashboard's new port). None of them knows a session or a CSRF
token; each needs the signature. Every refusal and every write is in the
audit log, with the other server's name as the actor.
"""

from __future__ import annotations

import asyncio
import base64
import difflib
import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable

from fastapi import FastAPI, Request
from fastapi.responses import Response

from . import __version__, i18n, peerapi, settings
from . import config as configmod
from .config import Config
from .i18n import M
from .sources import domains as dom
from .state import AppState

_SHA = re.compile(r"[0-9a-f]{64}")


def route_path(request: Request, cfg: Config) -> str:
    """The path as the other server signed it: without root_path."""
    path = request.url.path
    if cfg.root_path and path.startswith(cfg.root_path + "/"):
        path = path[len(cfg.root_path):]
    return path


def register(app: FastAPI, cfg: Config, state: AppState,
             client_addr: Callable[[Request], str]) -> None:
    gate = peerapi.Gate()
    limiter = peerapi.Limiter()
    pairing = threading.Lock()
    said_too_many: dict[str, float] = {}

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

    async def gated(request: Request, name: str):
        """(caller, body), or the refusal to send back."""
        ip = client_addr(request)
        now = time.time()
        if not limiter.allow(ip, now):
            # Once a minute in the log, not once a request.
            if now - said_too_many.get(ip, 0) > peerapi.RATE_PER_S:
                said_too_many[ip] = now
                await asyncio.to_thread(
                    audit, "peer:?", f"peer-api:{name}", "refused", ip=ip,
                    detail="rate limit: " + peerapi.TOO_MANY["en"])
            return None, answer(None, "", 429, {"detail": peerapi.TOO_MANY,
                                                "code": "rate"})
        size = request.headers.get("content-length", "")
        if size.isdigit() and int(size) > peerapi.MAX_BODY:
            return None, answer(None, "", 413, {
                "detail": M("too large", "خیلی بزرگ"), "code": "size"})
        body = await request.body()
        if name == "hello":
            offer = peerapi.read_offer(cfg.path)
            callers = ([peerapi.Caller(offer["secret"], "?", None, "offer")]
                       if offer else [])
        else:
            callers = peerapi.callers(cfg)
        try:
            caller = gate.check(callers, ip, request.method,
                                route_path(request, cfg), request.headers,
                                body)
        except peerapi.Refusal as exc:
            who = f"peer:{exc.caller.name}" if exc.caller else "peer:?"
            await asyncio.to_thread(
                audit, who, f"peer-api:{name}", "refused", ip=ip,
                detail=f"{exc.code}: {exc.msg['en']}")
            payload = {"detail": exc.msg, "code": exc.code}
            if exc.skew is not None:
                payload["skew"] = exc.skew
            return None, answer(exc.caller,
                                request.headers.get(peerapi.H_NONCE, ""),
                                exc.status, payload)
        return (caller, body), None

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
        try:
            them = json.loads(body or b"{}")
        except ValueError:
            them = None
        if not isinstance(them, dict):
            them = {}
        name = str(them.get("name") or "").strip()[:60]
        port = them.get("port")

        def store() -> Response:
            if not peerapi.valid_name(name):
                return no(M("The other server's name is not usable.",
                            "نام سرور دیگر قابل استفاده نیست."))
            if not isinstance(port, int) or not 1 <= port <= 65535:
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
            state.status_cache = await asyncio.to_thread(state._status_once)

    # -- "apply to both", this server's half ---------------------------
    @app.post(peerapi.PREFIX + "apply")
    async def peer_apply(request: Request):
        got, refused = await gated(request, "apply")
        if refused:
            return refused
        caller, body = got
        ip = client_addr(request)
        nonce = nonce_of(request)
        who = f"peer:{caller.name}"
        try:
            req = json.loads(body or b"{}")
        except ValueError:
            req = None
        if not isinstance(req, dict):
            req = {}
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
        if busy := state.start_writing():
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
                allow_shrink=not sync or req.get("shrink") is True)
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
            state.record_change({
                "action": f"{action} (from {caller.name})", "target": target,
                "ok": result["ok"], "backup": result.get("backup"),
                "error": result.get("error"), "by": f"{by}@{caller.name}"})
        await asyncio.to_thread(
            audit, who, act, outcome, target, ip=ip,
            detail=(f"by {by or '?'} on {caller.name}"
                    + (f": {i18n.pick(result['error'])}"
                       if result.get("error") else "")),
            diff=diff[:20000] if outcome != "refused" else "",
            backup=result.get("backup") or "")
        state.status_cache = await asyncio.to_thread(state._status_once)
        return answer(caller, nonce, 200, {
            "ok": result["ok"], "state": result["state"],
            "differs": result["differs"], "steps": result["steps"],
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
        try:
            req = json.loads(body or b"{}")
        except ValueError:
            req = None
        if not isinstance(req, dict) or req.get("kind") not in peerapi.EVENTS:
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
        return answer(caller, nonce_of(request), 200, {"ok": True})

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
        try:
            req = json.loads(body or b"{}")
        except ValueError:
            req = None
        if not isinstance(req, dict):
            req = {}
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

