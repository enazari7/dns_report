"""The routes of the API tokens (Settings -> Users and API), and of the
webhook, Telegram, the neighbour and the reference servers (Settings -> Other
systems): for admins only, reading as well.
The API tokens (what they open is apiv1.py), the webhook (webhooks.py),
Telegram (telegram.py), the neighbour (neighbour.py) and the reference servers
(references.py). Comparing with one of these is for the read-only account as
well, which is not told where it is."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor

from fastapi import Depends, FastAPI, HTTPException, Request

from . import (
    certs,
    choices,
    i18n,
    oplock,
    outbound,
    peerapi,
    shortcache,
    systems,
    telegram,
)
from .bodylimit import body_of
from .config import Config
from .i18n import M
from .settings import SettingsError
from .settings_api import Guards, recorder
from .state import AppState


def changing(state: AppState) -> Callable:
    """`with changing(state)():` around writing systems.json."""
    @contextlib.contextmanager
    def held() -> Iterator[None]:
        if busy := state.updating():
            raise HTTPException(409, busy)
        with oplock.held("api"):
            yield
    return held


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             tokens: systems.Tokens) -> None:
    session, operator = guards.session, guards.operator
    recorded = recorder(state, guards)
    one_at_a_time = changing(state)

    def not_while_updating() -> None:
        if busy := state.updating():
            raise HTTPException(409, busy)

    # -- the tokens ----------------------------------------------------
    def fingerprint() -> str:
        """SHA-256 of the certificate that this dashboard shows: the other
        side pins it when nobody it knows has signed it."""
        if not cfg.serving_https:
            return ""
        try:
            return hashlib.sha256(certs.first_der(cfg.tls_cert)).hexdigest()
        except (OSError, ValueError):
            return ""

    def tokens_view() -> dict:
        return {"fingerprint": fingerprint(),
                "tokens": tokens.view(state.store.get_meta),
                "scopes": systems.SCOPES, "days": systems.DAYS,
                "https": cfg.serving_https or cfg.behind_proxy,
                "trouble": tokens.file.trouble}

    @app.get("/api/settings/tokens")
    def api_tokens(sess: dict = Depends(operator)):
        return tokens_view()

    @app.post("/api/settings/tokens/add")
    async def api_token_add(request: Request, sess: dict = Depends(operator)):
        """`token` is in this answer only."""
        async with recorded(request, sess, "token:add") as entry:
            body = await body_of(request, name=str, scopes=list, sources=str,
                                 days=int)
            name = (body.get("name") or "").strip()
            entry.target = name if systems.NAME.fullmatch(name) else "?"

            def work() -> str:
                not_while_updating()
                with oplock.held("api"):
                    token, row = tokens.add(
                        name, [s for s in body.get("scopes") or []
                               if isinstance(s, str)],
                        body.get("sources") or "",
                        systems.DAYS if body.get("days") is None
                        else body["days"], entry.actor)
                entry.detail = systems.said(row)
                state.firewall_sync(cfg, entry.actor)
                return token
            token = await asyncio.to_thread(work)
            return {**await asyncio.to_thread(tokens_view), "token": token}

    @app.post("/api/settings/tokens/extend")
    async def api_token_extend(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "token:extend") as entry:
            body = await body_of(request, name=str, days=int)
            name = (body.get("name") or "").strip()
            entry.target = name if systems.NAME.fullmatch(name) else "?"

            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    row = tokens.extend(name, body.get("days") or 0)
                entry.detail = systems.said(row)
                # One that had expired: its addresses are let in again.
                state.firewall_sync(cfg, entry.actor)
            await asyncio.to_thread(work)
            return await asyncio.to_thread(tokens_view)

    @app.post("/api/settings/tokens/revoke")
    async def api_token_revoke(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "token:revoke") as entry:
            body = await body_of(request, name=str)
            name = (body.get("name") or "").strip()
            entry.target = name if systems.NAME.fullmatch(name) else "?"

            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    entry.detail = systems.said(tokens.revoke(name))
                state.firewall_sync(cfg, entry.actor)
            await asyncio.to_thread(work)
            return await asyncio.to_thread(tokens_view)

    # -- the webhook ---------------------------------------------------
    @app.get("/api/settings/webhook")
    def api_webhook(sess: dict = Depends(operator)):
        return state.webhook.view()

    @app.post("/api/settings/webhook/set")
    async def api_webhook_set(request: Request,
                              sess: dict = Depends(operator)):
        """`secret` is in this answer only."""
        async with recorded(request, sess, "webhook:set") as entry:
            body = await body_of(request, url=str, pin=str)

            def work() -> str:
                not_while_updating()
                url = outbound.check_url(body.get("url") or "")
                entry.target = outbound.host_of(url)
                with oplock.held("api"):
                    return state.webhook.set(url, body.get("pin") or "",
                                             entry.actor)
            secret = await asyncio.to_thread(work)
            return {**await asyncio.to_thread(state.webhook.view),
                    "secret": secret}

    @app.post("/api/settings/webhook/secret")
    async def api_webhook_secret(request: Request,
                                 sess: dict = Depends(operator)):
        """`secret` is in this answer only."""
        async with recorded(request, sess, "webhook:secret"):
            def work() -> str:
                not_while_updating()
                with oplock.held("api"):
                    return state.webhook.new_secret()
            secret = await asyncio.to_thread(work)
            return {**await asyncio.to_thread(state.webhook.view),
                    "secret": secret}

    @app.post("/api/settings/webhook/remove")
    async def api_webhook_remove(request: Request,
                                 sess: dict = Depends(operator)):
        async with recorded(request, sess, "webhook:remove") as entry:
            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    entry.target = state.webhook.remove()
            await asyncio.to_thread(work)
            return await asyncio.to_thread(state.webhook.view)

    @app.post("/api/settings/webhook/test")
    async def api_webhook_test(request: Request,
                               sess: dict = Depends(operator)):
        """One message now. Nothing is changed by it."""
        async with recorded(request, sess, "webhook:test"):
            return await asyncio.to_thread(state.webhook.test)

    # -- Telegram: the token goes in, and never comes out --------------
    @app.get("/api/settings/telegram")
    def api_telegram(sess: dict = Depends(operator)):
        return state.telegram.view()

    @app.post("/api/settings/telegram/set")
    async def api_telegram_set(request: Request,
                               sess: dict = Depends(operator)):
        """The bot, the group and the topics. What is not there stays."""
        async with recorded(request, sess, "telegram:set") as entry:
            body = await body_of(request, token=str, chat=(str, int),
                                 topic=(str, int), critical=(str, int),
                                 kinds=dict, on=bool, how=dict)
            asked = {k: v for k, v in body.items() if v is not None and k in (
                "token", "chat", "topic", "critical", "kinds", "on", "how")}
            # Which of them, and not what: the log is for more than admins.
            entry.detail = ", ".join(
                f"on: {'yes' if v else 'no'}" if k == "on" else k
                for k, v in asked.items() if v != "" or k != "token")

            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    was = state.telegram.how()
                    state.telegram.set(entry.actor, **asked)
                    said = telegram.changed(was, state.telegram.how())
                entry.detail += f" ({said})" if said else ""
            await asyncio.to_thread(work)
            return await asyncio.to_thread(state.telegram.view)

    @app.post("/api/settings/telegram/how")
    async def api_telegram_how(request: Request,
                               sess: dict = Depends(operator)):
        """The grades, the quiet hours, the zone, the language, the link."""
        async with recorded(request, sess, "telegram:how") as entry:
            body = await body_of(request, lang=str, zone=str, link=str,
                                 quiet=dict, grades=dict)
            asked = {k: v for k, v in body.items() if v is not None and k in (
                "lang", "zone", "link", "quiet", "grades")}

            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    was = state.telegram.how()
                    now = state.telegram.set_how(asked)
                entry.detail = telegram.changed(was, now)
            await asyncio.to_thread(work)
            return await asyncio.to_thread(state.telegram.view)

    @app.post("/api/settings/telegram/remove")
    async def api_telegram_remove(request: Request,
                                  sess: dict = Depends(operator)):
        async with recorded(request, sess, "telegram:remove"):
            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    state.telegram.remove()
            await asyncio.to_thread(work)
            return await asyncio.to_thread(state.telegram.view)

    @app.post("/api/settings/telegram/test")
    async def api_telegram_test(request: Request,
                                sess: dict = Depends(operator)):
        """One message to each place that is set, or to that of one `row`.
        Nothing is changed."""
        async with recorded(request, sess, "telegram:test") as entry:
            # Without a body, as before 1.19.0: every place.
            row = ((await body_of(request, row=str)).get("row") or ""
                   if await request.body() else "")
            entry.target = row if row in telegram.ROWS else ""
            tested = await asyncio.to_thread(state.telegram.test, row)
            entry.detail = (f"{sum(r['ok'] for r in tested)} of "
                            f"{len(tested)} arrived")
            return {**await asyncio.to_thread(state.telegram.view),
                    "tested": tested}

    @app.post("/api/settings/telegram/topics")
    async def api_telegram_topics(request: Request,
                                  sess: dict = Depends(operator)):
        """Let the bot make a topic for each of `rows` that has none."""
        async with recorded(request, sess, "telegram:topics") as entry:
            rows = (await body_of(request, rows=list)).get("rows")
            if not (isinstance(rows, list) and rows
                    and all(r in telegram.ROWS and r != "default"
                            for r in map(str, rows))):
                raise HTTPException(400, M("Which topics?", "کدام تاپیک‌ها؟"))

            def save(what: dict) -> None:
                state.telegram.set(entry.actor, **what)

            def work() -> list[dict]:
                with state.same.alone("telegram"):
                    return state.telegram.topics(
                        list(map(str, rows)), save,
                        lambda: oplock.held("api"))
            not_while_updating()
            made = await asyncio.to_thread(work)
            entry.detail = ", ".join(
                f"{m['row']}: {'made' if m['ok'] else 'not made'}"
                for m in made)
            if any(not m["ok"] for m in made):
                entry.outcome = "failed"
            return {**await asyncio.to_thread(state.telegram.view),
                    "made": made}

    @app.get("/api/settings/telegram/preview")
    async def api_telegram_preview(lang: str = "", zone: str = "",
                                   link: str = "",
                                   sess: dict = Depends(operator)):
        """How a message would look. Nothing is kept or sent."""
        try:
            return {"messages": await asyncio.to_thread(
                state.telegram.preview,
                {"lang": lang, "zone": zone, "link": link})}
        except SettingsError as exc:
            raise HTTPException(400, exc.msg) from None

    # -- what a pair does not have yet ---------------------------------
    def offers() -> dict:
        """After the pairing, until it is set or declined. To be paired anew
        is another pairing."""
        try:
            since = float(cfg.peer_paired_at or 0)
        except ValueError:
            since = 0.0
        no = state.choices.declined
        return {
            "neighbour": None if no("neighbour", since)
            else state.neighbour.offer(),
            "alerts": peerapi.paired(cfg) and not no("alerts", since)
            and not state.telegram.current() and not state.webhook.current()}

    @app.get("/api/offers")
    def api_offers(sess: dict = Depends(operator)):
        return offers()

    @app.post("/api/offers/decline")
    async def api_offers_decline(request: Request,
                                 sess: dict = Depends(operator)):
        async with recorded(request, sess, "offer:decline") as entry:
            body = await body_of(request, what=str)

            def work() -> dict:
                not_while_updating()
                try:
                    entry.target = state.choices.decline(
                        body.get("what") or "", entry.actor)
                except choices.Refused as exc:
                    raise HTTPException(400, exc.msg) from None
                return offers()
            return await asyncio.to_thread(work)

    # -- the neighbour -------------------------------------------------
    @app.get("/api/settings/neighbour")
    def api_neighbour(sess: dict = Depends(operator)):
        return state.neighbour.view()

    @app.post("/api/settings/neighbour/set")
    async def api_neighbour_set(request: Request,
                                sess: dict = Depends(operator)):
        async with recorded(request, sess, "neighbour:set") as entry:
            body = await body_of(request, host=str, port=(str, int), name=str)

            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    entry.target = state.neighbour.set(
                        body.get("host") or "", body.get("port") or "",
                        body.get("name") or "")["name"]
            await asyncio.to_thread(work)
            return await asyncio.to_thread(state.neighbour.view)

    @app.post("/api/settings/neighbour/remove")
    async def api_neighbour_remove(request: Request,
                                   sess: dict = Depends(operator)):
        async with recorded(request, sess, "neighbour:remove") as entry:
            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    entry.target = state.neighbour.remove()["name"]
                # Whoever takes it away is not asked to take it back.
                state.choices.decline("neighbour", entry.actor)
            await asyncio.to_thread(work)
            return await asyncio.to_thread(state.neighbour.view)

    @app.post("/api/settings/neighbour/test")
    async def api_neighbour_test(request: Request,
                                 sess: dict = Depends(operator)):
        """One ping, its dashboard, and the pairing. Nothing is changed."""
        async with recorded(request, sess, "neighbour:test"):
            tested = await asyncio.to_thread(state.neighbour.test)
            return {**await asyncio.to_thread(state.neighbour.view),
                    "tested": tested}

    # -- the reference servers -----------------------------------------
    refs = state.references
    recent = shortcache.Recent(5)
    # Another server may take its time: that is not to use up the threads
    # that all of the dashboard shares.
    comparing = ThreadPoolExecutor(1, "references")
    going: dict[str, asyncio.Future] = {}

    @app.get("/api/references")
    def api_references(sess: dict = Depends(session)):
        return {"references": refs.view(admin=sess.get("r") == "operator")}

    @app.get("/api/references/diff")
    async def api_references_diff(id: str, sess: dict = Depends(session)):
        def work() -> tuple[dict | None, SettingsError | None]:
            try:
                return refs.diff(id), None
            except SettingsError as exc:
                return None, exc
        # Ten who press the button are one question to the other server.
        try:
            key = refs.get(id)["id"]
        except SettingsError as exc:
            got, why = None, exc
        else:
            if key not in going:
                going[key] = asyncio.get_running_loop().run_in_executor(
                    comparing, recent.get, key, work)
                going[key].add_done_callback(
                    lambda _done: going.pop(key, None))
            got, why = await asyncio.shield(going[key])
        if why:
            raise HTTPException(502, why.msg if sess.get("r") == "operator"
                                else i18n.M(
                "The comparison did not work. An admin sees why, in "
                "Settings -> Other systems.",
                "مقایسه انجام نشد. دلیلش را مدیر در تنظیمات ← سیستم‌های دیگر "
                "می‌بیند."))
        return got

    @app.post("/api/settings/references/add")
    async def api_reference_add(request: Request,
                                sess: dict = Depends(operator)):
        """It is asked before it is kept. `diff` is what came of that."""
        async with recorded(request, sess, "reference:add") as entry:
            body = await body_of(request, name=str, url=str, token=str,
                                 pin=str)
            name = (body.get("name") or "").strip()
            entry.target = name if systems.NAME.fullmatch(name) else "?"

            def work() -> dict:
                not_while_updating()
                url = outbound.check_url(body.get("url") or "")
                entry.detail = outbound.host_of(url)
                return refs.add(name, url, body.get("token") or "",
                                body.get("pin") or "", entry.actor,
                                held=one_at_a_time)
            diff = await asyncio.to_thread(work)
            return {"references": await asyncio.to_thread(refs.view, True),
                    "diff": diff}

    @app.post("/api/settings/references/remove")
    async def api_reference_remove(request: Request,
                                   sess: dict = Depends(operator)):
        async with recorded(request, sess, "reference:remove") as entry:
            body = await body_of(request, id=str)

            def work() -> None:
                not_while_updating()
                with oplock.held("api"):
                    entry.target = refs.remove(body.get("id") or "")["name"]
            await asyncio.to_thread(work)
            return {"references": await asyncio.to_thread(refs.view, True)}

    @app.post("/api/settings/references/auto")
    async def api_reference_auto(request: Request,
                                 sess: dict = Depends(operator)):
        """Whether it is compared by itself, once a night."""
        async with recorded(request, sess, "reference:auto") as entry:
            body = await body_of(request, id=str, on=bool)

            def work() -> None:
                not_while_updating()
                on = bool(body.get("on"))
                with oplock.held("api"):
                    entry.target = refs.set_auto(body.get("id") or "",
                                                 on)["name"]
                entry.detail = "on" if on else "off"
            await asyncio.to_thread(work)
            return {"references": await asyncio.to_thread(refs.view, True)}
