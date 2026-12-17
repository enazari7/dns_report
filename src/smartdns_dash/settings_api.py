"""The routes of the Settings panel.

Reading is for every session. Every change is for the operator only, checked
here and not in the page, and leaves an audit entry whether it was made or
refused.
"""

from __future__ import annotations

import asyncio
import dataclasses
import os
import socket
from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass

from fastapi import Depends, FastAPI, HTTPException, Request

from . import config as configmod
from . import expose, i18n, identity, settings, update
from .config import Config
from .i18n import M
from .sources import peer as peermod
from .state import AppState
from .updater import UpdateError


@dataclass
class Guards:
    """What create_app knows about sessions and roles."""
    session: Callable
    operator: Callable
    csrf: Callable
    actor: Callable
    client_addr: Callable


class Refused(HTTPException):
    def __init__(self, status: int, en: str, fa: str):
        super().__init__(status, M(en, fa))


@dataclass
class Entry:
    """What the audit log will say."""
    target: str = ""
    outcome: str = "applied"
    detail: str = ""
    diff: str = ""
    backup: str = ""


def recorder(state: AppState, guards: Guards):
    """`async with recorded(...)` around one action: it checks the CSRF token
    and writes the audit entry, also if the action is refused or fails."""

    @asynccontextmanager
    async def recorded(request: Request, sess: dict, action: str,
                       only_refusals: bool = False):
        entry = Entry()
        who, ip = guards.actor(sess, request)

        def note(outcome: str, detail: str) -> None:
            state.store.audit(who, action, outcome, entry.target, actor_ip=ip,
                              detail=detail[:2000], diff=entry.diff,
                              backup=os.path.basename(entry.backup))
        try:
            guards.csrf(request, sess)
            yield entry
        except HTTPException as exc:
            note("refused", i18n.pick(exc.detail))
            raise
        except (settings.SettingsError, expose.ExposeError) as exc:
            note("refused", i18n.pick(exc.msg))
            raise HTTPException(400, exc.msg) from None
        except UpdateError as exc:
            note("failed", str(exc))
            raise HTTPException(502, str(exc)) from None
        except Exception as exc:
            note("failed", str(exc))
            raise
        if not only_refusals:
            note(entry.outcome, entry.detail)
    return recorded


async def body_of(request: Request) -> dict:
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise HTTPException(400, "the request has no JSON object")
    return body


def register(app: FastAPI, cfg: Config, state: AppState,
             guards: Guards) -> None:
    session, operator = guards.session, guards.operator
    recorded = recorder(state, guards)

    # -- what is set ---------------------------------------------------
    def access_now() -> dict:
        outside = cfg.is_public_bind
        return {
            "allow_ips": cfg.allow_ips,
            "bind": cfg.bind, "port": cfg.port, "https": cfg.serving_https,
            "behind_proxy": cfg.behind_proxy,
            "outside": outside,
            "can_restart": state.trial.restart is not None,
            "reminder": (expose.reminder(cfg)
                         if outside and not cfg.behind_proxy else None),
            "trial": state.trial.state(),
        }

    def identity_now() -> dict:
        name = cfg.name.strip().lower()
        local = cfg.local_ip.strip().lower()
        auto = dataclasses.replace(cfg, name="auto", public_ip="auto",
                                   local_ip="auto", _public=None, _local=None)

        def values(c: Config, pinned_name: bool, pinned_local: bool) -> dict:
            return {
                "name": c.display_name,
                "name_source": ("[server] name" if pinned_name
                                else "hostname"),
                "public_ip": c.spoof_ip, "public_ip_source": c.spoof_source,
                "local_ip": c.resolved_local_ip,
                "local_ip_source": (
                    "[server] local_ip" if pinned_local
                    else f"smartdns.env ({configmod.BIND_IPS_VAR})"
                    if c.bind_ips() else "network interface"),
            }
        return {
            "now": values(cfg, name not in ("", "auto"),
                          local not in ("", "auto")),
            "auto": values(auto, False, False),
            "hostname": socket.gethostname(),
            "clone": identity.clone_warning(cfg),
            "mismatch": cfg.public.mismatch,
            "copied": [c["detail"] for c in configmod.copied_values(cfg)],
            "is_auto": {name, cfg.public_ip.strip().lower(),
                        local} <= {"", "auto"},
        }

    def peer_now() -> dict:
        return {
            "enabled": cfg.peer_enabled, "host": cfg.peer_host,
            "name": cfg.peer_name, "ssh_user": cfg.peer_ssh_user,
            "ssh_port": cfg.peer_ssh_port, "has_key": bool(cfg.peer_ssh_key),
            "min_version": peermod.MIN_VERSION,
            "test": state.last_peer_test(),
        }

    @app.get("/api/settings")
    def api_settings(request: Request, sess: dict = Depends(session)):
        return {"you": guards.client_addr(request), "access": access_now(),
                "identity": identity_now(), "peer": peer_now(),
                "health": {"enabled": cfg.health_enabled,
                           "role": cfg.health_role}}

    # -- who may open it -----------------------------------------------
    def access_plan(body: dict, addr: str, preview: bool) -> dict:
        """What the change is and whom it would lock out. Refuses by raising;
        with `preview` it touches nothing."""
        what = body.get("what")
        notes: list = []
        if what == "allow":
            raw = body.get("allow_ips")
            if not isinstance(raw, list) or len(raw) > 200:
                raise HTTPException(400, "allow_ips must be a list")
            text = " ".join(map(str, raw))
            if not text.strip() and cfg.is_public_bind and not cfg.behind_proxy:
                raise Refused(400, "The dashboard can be reached from outside, "
                              "so the list cannot be empty: only the password "
                              "would be left. Switch that access off first.",
                              "داشبورد از بیرون در دسترس است، پس لیست نمی‌تواند "
                              "خالی باشد؛ فقط رمز می‌ماند. اول دسترسی از بیرون "
                              "را خاموش کن.")
            allow = expose.with_loopback(
                expose.parse_allow_ips(text) if text.strip() else [])
            changes = [("server", "allow_ips", ", ".join(allow))]
        elif what in ("open", "close"):
            if state.trial.restart is None:
                raise Refused(409, "This needs a restart, which this process "
                              "cannot do.", "این کار به راه‌اندازی دوباره نیاز "
                              "دارد که این پردازه نمی‌تواند انجام دهد.")
            if what == "open":
                port = body.get("port")
                if not isinstance(port, int) or isinstance(port, bool):
                    raise Refused(400, "The port must be a number.",
                                  "پورت باید عدد باشد.")
                admins = [a for a in cfg.allow_ips if a != expose.LOOPBACK]
                changes, notes = expose.turn_on(
                    cfg, port, " ".join(admins), service_pid=os.getpid(),
                    preview=preview)
            else:
                if not cfg.is_public_bind:
                    raise Refused(400, "It is only reachable from this "
                                  "machine already.", "همین حالا هم فقط از "
                                  "خود این ماشین در دسترس است.")
                changes, notes = expose.turn_off(cfg)
        else:
            raise HTTPException(400, "what must be allow, open or close")

        new = {(s, k): v for s, k, v in changes}
        allow = configmod._split_list(
            new.get(("server", "allow_ips"), ", ".join(cfg.allow_ips)))
        after = dataclasses.replace(
            cfg, allow_ips=allow,
            bind=[new.get(("server", "bind"), ",".join(cfg.bind))],
            port=int(new.get(("server", "port"), cfg.port)),
            tls_cert=new.get(("server", "tls_cert"), cfg.tls_cert),
            tls_key=new.get(("server", "tls_key"), cfg.tls_key))
        out = not configmod.allowed_client(after, addr) or (
            what == "close" and addr not in configmod.LOOPBACK)
        before = [(s, k, settings.current(cfg, s, k)) for s, k, _ in changes]
        diff = settings.describe(before, changes)
        if not diff:
            raise Refused(400, "That is how it is set already.",
                          "همین حالا هم همین‌طور تنظیم است.")
        return {"what": what, "changes": changes, "notes": notes,
                "diff": diff, "locks_out": addr if out else None,
                "https": after.serving_https, "port": after.port,
                "allow_ips": allow,
                "reminder": (expose.reminder(after) if what != "close"
                             and after.is_public_bind
                             and not cfg.behind_proxy else None)}

    def public(plan: dict) -> dict:
        return {k: v for k, v in plan.items() if k != "changes"}

    @app.post("/api/settings/access/preview")
    async def api_access_preview(request: Request,
                                 sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:access",
                            only_refusals=True):
            body = await body_of(request)
            return public(await asyncio.to_thread(
                access_plan, body, guards.client_addr(request), True))

    @app.post("/api/settings/access/apply")
    async def api_access_apply(request: Request,
                               sess: dict = Depends(operator)):
        addr = guards.client_addr(request)
        async with recorded(request, sess, "settings:access") as entry:
            body = await body_of(request)
            entry.target = str(body.get("what"))[:20]

            def work() -> dict:
                run = update.last_run(cfg)
                if run and run["running"]:
                    raise Refused(409, "The dashboard is being updated. Try "
                                  "again in a minute.", "داشبورد در حال "
                                  "به‌روزرسانی است. یک دقیقهٔ دیگر دوباره "
                                  "امتحان کن.")
                with state.trial.lock:
                    # Refused before a certificate is created for nothing.
                    plan = access_plan(body, addr, True)
                    entry.diff = plan["diff"]
                    if plan["locks_out"] and body.get("confirm") != addr:
                        raise Refused(
                            409, f"This would lock out {addr}, the address "
                            "you are connected from. Type it to confirm.",
                            f"این تغییر راه {addr} را می‌بندد؛ یعنی همان آدرسی "
                            "که از آن وصلی. برای تأیید همان را تایپ کن.")
                    if plan["what"] != "allow":
                        plan = access_plan(body, addr, False)
                    trial = state.trial.begin(plan["changes"], "access",
                                              sess.get("u") or "?")
                    entry.backup = trial["backup"]
                    return plan
            plan = await asyncio.to_thread(work)
            state.trial.watch()
            entry.detail = "on trial until it is confirmed"
            return {**public(plan), "trial": state.trial.state()}

    async def decide(request: Request, sess: dict, how: str) -> dict:
        async with recorded(request, sess, "settings:access") as entry:
            trial_id = str((await body_of(request)).get("id"))
            entry.outcome = how

            def work() -> None:
                with state.trial.lock:
                    if how == "kept":
                        p = settings.keep(cfg.path, trial_id)
                    else:
                        p = settings.pending(cfg.path)
                        if not p or p["id"] != trial_id:
                            raise Refused(
                                409, "It has been undone or kept already.",
                                "قبلاً برگردانده یا نگه داشته شده است.")
                        state.trial.revert()
                    entry.diff = settings.describe(p["before"], p["after"])
            await asyncio.to_thread(work)
            state.trial.stop()
            return {"ok": True}

    @app.post("/api/settings/access/keep")
    async def api_access_keep(request: Request,
                              sess: dict = Depends(operator)):
        return await decide(request, sess, "kept")

    @app.post("/api/settings/access/undo")
    async def api_access_undo(request: Request,
                              sess: dict = Depends(operator)):
        return await decide(request, sess, "undone")

    # -- one change without a trial ------------------------------------
    async def save(entry: Entry, changes: list[settings.Change]) -> None:
        before = [(s, k, settings.current(cfg, s, k)) for s, k, _ in changes]
        entry.diff = settings.describe(before, changes)

        def work() -> None:
            with state.trial.lock:
                entry.backup = state.trial.change(changes)
        await asyncio.to_thread(work)
        state.status_cache = await asyncio.to_thread(state._status_once)

    # -- who this server is --------------------------------------------
    @app.post("/api/settings/identity/auto")
    async def api_identity_auto(request: Request,
                                sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:identity") as entry:
            body = await body_of(request)
            auto = (await asyncio.to_thread(identity_now))["auto"]
            shown = body.get("expected")
            if not isinstance(shown, dict) or any(
                    shown.get(k) != auto[k]
                    for k in ("name", "public_ip", "local_ip")):
                raise Refused(409, "The detected values have changed. Look at "
                              "them again.", "مقدارهای تشخیص‌داده‌شده عوض "
                              "شده‌اند. دوباره نگاهشان کن.")
            if not auto["public_ip"]:
                raise Refused(409, "No public address was found on this "
                              "server, so the one that is set was kept.",
                              "روی این سرور آدرس عمومی پیدا نشد، پس مقدار "
                              "فعلی نگه داشته شد.")
            await save(entry, [("server", "name", "auto"),
                               ("server", "public_ip", "auto"),
                               ("server", "local_ip", "auto")])
            return {"ok": True}

    @app.post("/api/settings/identity/accept")
    async def api_identity_accept(request: Request,
                                  sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:accept-identity") as entry:
            if not identity.clone_warning(cfg):
                raise Refused(409, "There is no clone warning to accept.",
                              "هشدار کلونی برای پذیرفتن نیست.")
            was, now = identity.recorded(cfg), identity.current(cfg)
            entry.detail = (f"{was.get('hostname')} / {was.get('public_ip')} "
                            f"-> {now['hostname']} / {now['public_ip']}")
            await asyncio.to_thread(identity.record, cfg)
            state.status_cache = await asyncio.to_thread(state._status_once)
            return {"ok": True}

    # -- what this server is for ---------------------------------------
    @app.post("/api/settings/health")
    async def api_role_save(request: Request, sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:health") as entry:
            role = str((await body_of(request)).get("role"))
            entry.target = role[:40]
            if role not in configmod.ROLES:
                raise HTTPException(400, "role must be one of: "
                                    + ", ".join(configmod.ROLES))
            if role == cfg.health_role:
                raise Refused(400, "That is how it is set already.",
                              "همین حالا هم همین‌طور تنظیم است.")
            await save(entry, [("health", "role", role)])
            state.health.soon()
            return {"ok": True}

    # -- the other server ----------------------------------------------
    @app.post("/api/settings/peer")
    async def api_peer_save(request: Request, sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:peer") as entry:
            body = await body_of(request)
            on = body.get("enabled") is True
            host = str(body.get("host") or "").strip()
            name = str(body.get("name") or "").strip()
            entry.target = host[:253]
            if on and not host:
                raise Refused(400, "Enter the address of the other server.",
                              "آدرس سرور دیگر را وارد کن.")
            if host and not peermod.valid_host(host):
                raise Refused(400, "That is neither an address nor a "
                              "hostname.", "این نه آدرس است و نه نام میزبان.")
            if host and configmod.is_this_server(cfg, host):
                raise Refused(400, "That is this server itself. It would be "
                              "compared with itself.",
                              "این همین سرور است؛ با خودش مقایسه می‌شد.")
            if not 1 <= len(name) <= 60:
                raise Refused(400, "Give the other server a name of at most "
                              "60 characters.", "برای سرور دیگر نامی با حداکثر "
                              "۶۰ کاراکتر بنویس.")
            await save(entry, [("peer", "enabled", "true" if on else "false"),
                               ("peer", "host", host),
                               ("peer", "name", name)])
            return peer_now()

    @app.post("/api/settings/peer/test")
    async def api_peer_test(request: Request, sess: dict = Depends(operator)):
        async with recorded(request, sess, "peer-test") as entry:
            entry.target = cfg.peer_host
            got = await asyncio.to_thread(state.check_peer, True)
            entry.outcome = "ok" if got["ok"] else "failed"
            entry.detail = (i18n.pick(got["reason"])
                            or f"version {got['version']}")
            return got

    @app.get("/api/peer/ready")
    async def api_peer_ready(sess: dict = Depends(operator)):
        """May a change go to both servers? Tested again if the last answer
        is too old. `apply-both` asks the same question itself."""
        return await asyncio.to_thread(state.check_peer)

    # -- a newer version -----------------------------------------------
    def update_now(force: bool = False) -> dict:
        run = update.last_run(cfg)
        if run and run["running"]:
            # GitHub can wait; this is asked every second or so.
            return {"run": run, "unavailable": None}
        return {**state.releases.check(force), "run": run,
                "unavailable": update.unavailable()}

    @app.get("/api/update")
    async def api_update(sess: dict = Depends(session)):
        return await asyncio.to_thread(update_now)

    @app.post("/api/update/check")
    async def api_update_check(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "update-check") as entry:
            got = await asyncio.to_thread(update_now, True)
            entry.outcome = "failed" if got.get("error") else "ok"
            entry.detail = got.get("error") or f"latest {got.get('latest')}"
            return got

    @app.post("/api/update/start")
    async def api_update_start(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "update") as entry:
            body = await body_of(request)
            version = entry.target = str(body.get("version") or "")[:20]
            latest = (await asyncio.to_thread(state.releases.check))["latest"]
            if not version or version != latest:
                raise Refused(409, "That is not the latest release. Check "
                              "again.", "این آخرین نسخه نیست. دوباره بررسی "
                              "کن.")
            if body.get("confirm") != version:
                raise Refused(400, f"Type {version} exactly to confirm.",
                              f"برای تأیید دقیقاً {version} را تایپ کن.")
            if why := update.unavailable():
                raise HTTPException(409, why)
            if state.trial.state():
                raise Refused(409, "A settings change is waiting to be kept "
                              "or undone. Decide about that first.",
                              "یک تغییر تنظیمات منتظر تأیید یا برگرداندن است. "
                              "اول تکلیف آن را روشن کن.")
            if busy := state.start_writing():
                raise HTTPException(409, busy)
            try:
                await asyncio.to_thread(update.start, cfg, version,
                                        sess.get("u") or "?")
            finally:
                state.write_lock.release()
            entry.outcome = "started"
            return {"run": update.last_run(cfg)}
