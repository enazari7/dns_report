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
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass

from fastapi import Depends, FastAPI, HTTPException, Request

from . import config as configmod
from . import (
    expose,
    firewall,
    i18n,
    identity,
    oplock,
    peerapi,
    ping,
    pingset,
    settings,
    shortcache,
    update,
    users,
)
from .bodylimit import NUMBER, body_of
from .config import Config
from .i18n import M, ltr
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
    # (session, kind, data) -> what that session may see; blocking.
    shown: Callable = lambda sess, kind, data: data


class Refused(HTTPException):
    def __init__(self, status: int, en: str, fa: str):
        super().__init__(status, M(en, fa))


class Failed(HTTPException):
    """Not refused: it was tried, and did not work."""


@dataclass
class Entry:
    """What the audit log will say."""
    target: str = ""
    outcome: str = "applied"
    detail: str = ""
    diff: str = ""
    backup: str = ""
    actor: str = ""


def staged_refusal(which: list[str] | None = None) -> Refused:
    """The file is not what the service runs: a restart would take all of
    it, without a trial and without a diff."""
    keys = f" ({', '.join(which)})" if which else ""
    fa_keys = f" ({'، '.join(which)})" if which else ""
    return Refused(
        409, f"The config file has changes that are not active yet{keys}. "
        "Restart the dashboard first, so that what runs is what the file "
        "says: systemctl restart smartdns-dashboard",
        f"فایل تنظیمات تغییراتی دارد که هنوز فعال نیست{fa_keys}. اول داشبورد "
        "را دوباره راه‌اندازی کن تا آنچه اجرا می‌شود همان باشد که در فایل "
        "است: systemctl restart smartdns-dashboard")


def who_said(sess: dict, it: dict | None) -> dict | None:
    """Who it was is for the admins."""
    return it if not it or (sess.get("r") or "operator") == "operator" \
        else {**it, "by": ""}


def recorder(state: AppState, guards: Guards):
    """`async with recorded(...)` around one action: it checks the CSRF token
    and writes the audit entry, also if the action is refused or fails."""

    @asynccontextmanager
    async def recorded(request: Request, sess: dict, action: str,
                       only_refusals: bool = False):
        entry = Entry()
        who, ip = guards.actor(sess, request)
        entry.actor = who

        async def note(outcome: str, detail: str) -> None:
            # The history is SQLite: not on the event loop.
            await asyncio.to_thread(
                state.store.audit, who, action, outcome, entry.target,
                actor_ip=ip, detail=detail[:2000], diff=entry.diff,
                backup=os.path.basename(entry.backup))
        try:
            guards.csrf(request, sess)
            yield entry
        except HTTPException as exc:
            await note("failed" if isinstance(exc, Failed) else "refused",
                       i18n.pick(exc.detail))
            raise
        except (settings.SettingsError, expose.ExposeError) as exc:
            await note("refused", i18n.pick(exc.msg))
            raise HTTPException(400, exc.msg) from None
        except oplock.Busy as exc:
            # Not a failure: an install, an update or reconfigure is running.
            await note("refused", i18n.pick(exc.msg))
            raise HTTPException(409, exc.msg) from None
        except UpdateError as exc:
            await note("failed", str(exc))
            raise HTTPException(502, exc.msg) from None
        except Exception as exc:
            await note("failed", str(exc))
            raise
        if not only_refusals:
            await note(entry.outcome, entry.detail)
    return recorded


@contextmanager
def refusals():
    """What pingset refuses, as an answer to the page."""
    try:
        yield
    except pingset.Refusal as exc:
        raise HTTPException(400, exc.msg) from None


def register(app: FastAPI, cfg: Config, state: AppState,
             guards: Guards) -> None:
    session, operator = guards.session, guards.operator
    recorded = recorder(state, guards)
    # ufw and `ip` are processes: a few seconds of their answers are kept.
    recent = shortcache.Recent(5)

    def addresses() -> list[str]:
        return recent.get("addresses", configmod.local_addresses)

    # -- what is set ---------------------------------------------------
    def access_now() -> dict:
        return {
            **cfg.listening(),
            "trusted_proxy": (cfg.forwarded_allow_ips if cfg.behind_proxy
                              else ""),
            "allow_ips": cfg.allow_ips,
            "addresses": addresses(),
            "can_restart": state.trial.restart is not None,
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
        offer = peerapi.read_offer(cfg.path)
        return {
            "enabled": cfg.peer_enabled, "host": cfg.peer_host,
            "accept_updates": cfg.peer_accept_updates,
            "accept_view": cfg.peer_accept_view,
            "name": cfg.peer_name, "ssh_user": cfg.peer_ssh_user,
            "ssh_port": cfg.peer_ssh_port, "has_key": bool(cfg.peer_ssh_key),
            "min_version": peermod.MIN_VERSION,
            "api_min_version": peerapi.MIN_VERSION,
            # How the two talk: api (paired), ssh (not paired yet) or none.
            "method": peerapi.method(cfg),
            # Never the secret: only that there is one.
            "pairing": {
                "port": cfg.peer_port, "scheme": cfg.peer_scheme,
                "hostname": cfg.peer_remote_hostname,
                "public_ip": cfg.peer_remote_public_ip,
                "since": cfg.peer_paired_at,
                "added_allow": cfg.peer_added_allow,
            } if peerapi.paired(cfg) else None,
            "offer": {"until": offer["until"]} if offer else None,
            "test": state.last_peer_test(),
            # How the two lists compared the last time, and whether they are
            # compared by themselves (about once an hour).
            "compared": (state.last_comparison()
                         if cfg.peer_enabled and cfg.peer_host else None),
            "compares": bool(cfg.peer_enabled and cfg.peer_host
                             and state.compares_itself()),
            # This dashboard's new port, not yet known to the other one.
            "moved_pending": ({k: v for k, v in
                               state.peer_moved_pending.items()
                               if k != "error"}
                              if state.peer_moved_pending else None),
        }

    def firewall_now() -> dict:
        """The dashboard's own ufw rules as they are now (read only), and
        what the last change of them said."""
        last = state.firewall_report or {}
        # A change of the rules is seen at once: it makes a new report.
        now = recent.get(("ufw", last.get("ts")),
                         lambda: firewall.status().public())
        return {**now, "warnings": last.get("warnings", []),
                "failed": last.get("failed", []), "checked": last.get("ts"),
                "urls": firewall.urls(cfg)}

    def ping_now() -> dict:
        return {"interval": cfg.ping_interval,
                "targets": [dataclasses.asdict(t) for t in cfg.ping_targets],
                "sources": addresses()}

    @app.get("/api/settings")
    def api_settings(request: Request, sess: dict = Depends(session)):
        return guards.shown(sess, "settings", {
            "you": guards.client_addr(request), "access": access_now(),
            "firewall": firewall_now(),
            "last_trial": state.last_trial,
            "identity": identity_now(), "peer": peer_now(),
            "ping": ping_now(),
            "health": {"enabled": cfg.health_enabled,
                       "role": cfg.health_role}})

    @app.post("/api/settings/ping/test")
    async def api_ping_test(request: Request, sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:ping-test") as entry:
            body = await body_of(
                request, slot=int, host=str, label=str, method=str,
                port=NUMBER, source=str, enabled=bool, ok_ms=NUMBER,
                warn_ms=NUMBER, loss_warn=NUMBER, loss_bad=NUMBER)
            entry.target = str(body.get("host") or "")[:80]
            with refusals():
                target = await asyncio.to_thread(
                    pingset.target_from, body.get("slot"), body, cfg)
            entry.target, entry.outcome = target.key, "ran"
            mine = await asyncio.to_thread(pingset.own_addresses, cfg)
            got = await ping.test(target, mine, cfg.probe_resolver)
            entry.detail = (f"{got['sent'] - got['lost']} of {got['sent']} "
                            f"answered")
            return got

    @app.post("/api/settings/ping")
    async def api_ping_save(request: Request, sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:ping") as entry:
            body = await body_of(request, interval=NUMBER, targets=list)
            with refusals():
                interval = pingset.interval_from(body.get("interval"))
                targets = await asyncio.to_thread(
                    pingset.targets_from, body.get("targets"), cfg)
                changes = pingset.changes(cfg, targets, interval)
            entry.target = ", ".join(dict.fromkeys(s for s, *_ in changes))
            entry.detail = pingset.said(targets, interval)
            # Taken over as it is: no restart, and nothing else changes.
            await save(entry, changes)
            return await asyncio.to_thread(ping_now)

    # -- who may open it -----------------------------------------------
    def access_plan(body: dict, addr: str, local: str = "") -> dict:
        """What the change is and whom it would lock out. Refuses by raising;
        changes nothing."""
        listen, port = body.get("listen"), body.get("port")
        allow, proxy = body.get("allow_ips"), body.get("trusted_proxy")
        if (not isinstance(listen, str | None)
                or not isinstance(proxy, str | None)
                or not isinstance(allow, list | None)
                or len(allow or ()) > 200):
            raise HTTPException(400, "listen and trusted_proxy must be text, "
                                "allow_ips a list")
        if not isinstance(port, int | None) or isinstance(port, bool):
            raise Refused(400, "The port must be a number.",
                          "پورت باید عدد باشد.")
        settings.refuse_during_trial(cfg.path)
        # The restart takes the whole file, so nothing may wait in it that this
        # form does not show and nobody would be asked to confirm.
        try:
            in_file = configmod.load(cfg.path)
        except configmod.ConfigError as exc:
            raise Refused(400, f"The config file does not load: {exc}",
                          f"فایل تنظیمات بارگذاری نمی‌شود: {exc}") from exc
        # Not only the keys of this form: a restart would bring every staged
        # change (a password, root_path, ...) live without a trial or a diff.
        if settings.staged(cfg):
            raise staged_refusal([k for k in expose.KEYS if settings.current(
                in_file, "server", k) != settings.current(cfg, "server", k)])
        changes, notes = expose.plan(
            cfg, listen, port,
            None if allow in (None, cfg.allow_ips) else " ".join(
                map(str, allow)), proxy, service_pid=os.getpid())
        if not changes:
            raise Refused(400, "That is how it is set already.",
                          "همین حالا هم همین‌طور تنظیم است.")
        restart = state.trial.needs_restart(changes)
        if restart and state.trial.restart is None:
            raise Refused(409, "This needs a restart, which this process "
                          "cannot do.", "این کار به راه‌اندازی دوباره نیاز "
                          "دارد که این پردازه نمی‌تواند انجام دهد.")
        new = {k: v for _, k, v in changes}
        after = dataclasses.replace(
            cfg, bind=[new["bind"]] if "bind" in new else cfg.bind,
            port=int(new.get("port", cfg.port)),
            behind_proxy=new.get("behind_proxy",
                                 str(cfg.behind_proxy)).lower() == "true",
            allow_ips=configmod._split_list(
                new.get("allow_ips", ", ".join(cfg.allow_ips))))
        out = not configmod.allowed_client(after, seen_as(after, addr))
        if "bind" in new:
            bind = after.bind[0]
            if not after.is_public_bind:
                # Listening on loopback already, a proxy on this machine
                # brought them.
                out = out or not configmod.is_loopback(addr)
            elif bind not in ("0.0.0.0", "::") and local:
                # One address of this machine: the one they came to, or not.
                out = out or not same_address(bind, local)
        before = [(s, k, settings.current(cfg, s, k)) for s, k, _ in changes]
        return {"changes": changes, "notes": notes, "restart": restart,
                # Only what can cut the operator off has to be confirmed. Who
                # counts as whom matters once there is a list.
                "on_trial": bool({"bind", "port", "allow_ips"} & new.keys()
                                 or after.allow_ips),
                "diff": settings.describe(before, changes),
                "locks_out": addr if out else None,
                # The other server's own calls: the pair would work one way.
                "peer_note": (i18n.peer_shut_out(cfg.peer_name, cfg.peer_host)
                              if "allow_ips" in new and peerapi.paired(cfg)
                              and not configmod.allowed_client(
                                  after, cfg.peer_host) else None),
                **after.listening(), "allow_ips": after.allow_ips}

    def seen_as(after: Config, addr: str) -> str:
        """The operator's address as the server will see it after the change.
        Without the proxy it is the proxy's own."""
        if cfg.behind_proxy and not after.behind_proxy:
            proxies = configmod._split_list(cfg.forwarded_allow_ips)
            if len(proxies) == 1 and proxies[0] != "*":
                return proxies[0]
        return addr

    def same_address(a: str, b: str) -> bool:
        import ipaddress
        try:
            return ipaddress.ip_address(a) == ipaddress.ip_address(b)
        except ValueError:
            return a == b

    def local_addr(request: Request) -> str:
        server = request.scope.get("server") or ("", 0)
        return str(server[0] or "")

    def public(plan: dict) -> dict:
        return {k: v for k, v in plan.items() if k != "changes"}

    @app.post("/api/settings/access/preview")
    async def api_access_preview(request: Request,
                                 sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:access",
                            only_refusals=True):
            body = await body_of(request)
            return public(await asyncio.to_thread(
                access_plan, body, guards.client_addr(request),
                local_addr(request)))

    @app.post("/api/settings/access/apply")
    async def api_access_apply(request: Request,
                               sess: dict = Depends(operator)):
        addr = guards.client_addr(request)
        local = local_addr(request)
        async with recorded(request, sess, "settings:access") as entry:
            body = await body_of(request, confirm=str)

            def work() -> dict:
                if busy := state.updating():
                    raise HTTPException(409, busy)
                with state.trial.lock:
                    plan = access_plan(body, addr, local)
                    entry.target = ", ".join(k for _, k, _ in plan["changes"])
                    entry.diff = plan["diff"]
                    if plan["locks_out"] and body.get("confirm") != addr:
                        raise Refused(
                            409, f"This would lock out {addr}, the address "
                            "you are connected from. Type it to confirm.",
                            f"این تغییر راه {addr} را می‌بندد؛ یعنی همان آدرسی "
                            "که از آن وصلی. برای تأیید همان را تایپ کن.")
                    if plan["on_trial"]:
                        entry.backup = state.trial.begin(
                            plan["changes"], "access",
                            sess.get("u") or "?")["backup"]
                        entry.detail = "on trial until it is confirmed"
                    else:
                        entry.backup = state.trial.change(
                            plan["changes"], sess.get("u") or "?")
                    return plan
            plan = await asyncio.to_thread(work)
            state.trial.watch()
            return {**public(plan), "trial": state.trial.state()}

    async def decide(request: Request, sess: dict, how: str) -> dict:
        async with recorded(request, sess, "settings:access") as entry:
            trial_id = str((await body_of(request, id=str)).get("id"))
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
                        if (state.trial.needs_restart(p["after"])
                                and settings.staged(cfg)):
                            raise staged_refusal()
                        state.trial.revert(sess.get("u") or "?")
                    entry.diff = settings.describe(p["before"], p["after"])
                    state.trial_decided(p, how, sess.get("u") or "?")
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
                entry.backup = state.trial.change(changes,
                                                  entry.actor or "?")
        await asyncio.to_thread(work)
        state.status_cache = await asyncio.to_thread(state._status_or_why)

    # -- who this server is --------------------------------------------
    @app.post("/api/settings/identity/auto")
    async def api_identity_auto(request: Request,
                                sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:identity") as entry:
            body = await body_of(request, expected=dict)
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
            state.status_cache = await asyncio.to_thread(state._status_or_why)
            return {"ok": True}

    # -- what this server is for ---------------------------------------
    @app.post("/api/settings/health")
    async def api_role_save(request: Request, sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:health") as entry:
            role = str((await body_of(request, role=str)).get("role"))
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
            body = await body_of(request, enabled=bool, host=str, name=str)
            on = body.get("enabled") is True
            host = str(body.get("host") or "").strip()
            name = str(body.get("name") or "").strip()
            entry.target = host[:253]
            if on and not host:
                raise Refused(400, "Enter the address of the other server.",
                              "آدرس سرور دیگر را وارد کن.")
            if peerapi.paired(cfg) and host != cfg.peer_host:
                raise Refused(409, "The two servers are paired at this "
                              "address. Unpair first to use another one.",
                              "دو سرور با همین آدرس جفت شده‌اند. برای آدرس "
                              "دیگر اول جفت را بردار.")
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

    def where_to_reach() -> list[str]:
        """This server's addresses for the other one, as the panel shows
        them; empty if the dashboard listens on loopback only."""
        if not cfg.is_public_bind:
            return []
        bound = cfg.bind[0]
        if bound not in ("0.0.0.0", "::"):
            return [bound]
        return [a for a in dict.fromkeys(
            [cfg.resolved_local_ip, *configmod.local_addresses()])
            if a and not configmod.is_loopback(a)]

    async def save_pairing(entry: Entry, make: Callable[[], tuple]) -> None:
        """Like save, but the secret is never in the audit log's diff. Not
        while a change of who may connect is on trial: a pairing changes the
        allow-list too, and would end the trial without anybody deciding.
        `make` gives (plain, secret) from the settings as they are when
        nobody else can change them any more: the allow-list of a moment ago
        would undo what was allowed meanwhile."""
        def work() -> None:
            with state.trial.lock:
                settings.refuse_during_trial(cfg.path)
                plain, secret = make()
                before = [(s, k, settings.current(cfg, s, k))
                          for s, k, _ in plain]
                entry.diff = settings.describe(before, plain)
                entry.backup = state.trial.change(plain + secret,
                                                  entry.actor or "?")
        await asyncio.to_thread(work)
        state.status_cache = await asyncio.to_thread(state._status_or_why)

    @app.post("/api/settings/peer/offer")
    async def api_peer_offer(request: Request,
                             sess: dict = Depends(operator)):
        """Pairing, on the first server: a secret for the other one, shown
        this once."""
        async with recorded(request, sess, "settings:peer-offer") as entry:
            # Its hello would be refused until the trial is decided.
            await asyncio.to_thread(settings.refuse_during_trial, cfg.path)
            addresses = where_to_reach()
            if not addresses:
                raise Refused(409, "The dashboard listens on this machine "
                              "only (127.0.0.1), so the other server cannot "
                              "reach it. Let it listen on the local network "
                              "first (Access, above).",
                              "داشبورد فقط روی همین ماشین (127.0.0.1) گوش "
                              "می‌دهد، پس سرور دیگر به آن نمی‌رسد. اول بگذار روی "
                              "شبکهٔ محلی گوش دهد (دسترسی، بالاتر).")
            offer = await asyncio.to_thread(peerapi.make_offer, cfg.path,
                                            entry.actor)
            entry.detail = ("offer to pair made, valid for "
                            f"{peerapi.OFFER_S // 60} minutes (the secret is "
                            "shown once and not logged)")
            return {"secret": offer["secret"], "until": offer["until"],
                    "addresses": addresses, "port": cfg.port,
                    "scheme": "https" if cfg.serving_https else "http"}

    @app.post("/api/settings/peer/offer/cancel")
    async def api_peer_offer_cancel(request: Request,
                                    sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:peer-offer") as entry:
            if not await asyncio.to_thread(peerapi.drop_offer, cfg.path):
                raise Refused(409, "There is no open offer to pair.",
                              "پیشنهاد جفت‌شدن بازی وجود ندارد.")
            entry.detail = "offer to pair withdrawn"
            return peer_now()

    @app.post("/api/settings/peer/pair")
    async def api_peer_pair(request: Request, sess: dict = Depends(operator)):
        """Pairing, on the second server: the first one's address, port and
        secret. It says hello with them; if that works, both keep the
        pairing."""
        async with recorded(request, sess, "settings:peer-pair") as entry:
            body = await body_of(request, host=str, port=(int, str),
                                 secret=str)
            host = str(body.get("host") or "").strip()
            port = body.get("port")
            secret = str(body.get("secret") or "").strip().lower()
            entry.target = host[:253]
            if not peerapi.is_ip(host):
                raise Refused(400, "Enter the other server's address in the "
                              "local network (an IP address).",
                              "آدرس سرور دیگر در شبکهٔ محلی را وارد کن (یک "
                              "آدرس IP).")
            if configmod.is_this_server(cfg, host):
                raise Refused(400, "That is this server itself.",
                              "این همین سرور است.")
            if (isinstance(port, str) and port.strip().isdecimal()
                    and len(port) < 20):
                port = int(port)
            if not isinstance(port, int) or not 1 <= port <= 65535:
                raise Refused(400, "Enter the other dashboard's port.",
                              "پورت داشبورد دیگر را وارد کن.")
            if not peerapi.valid_secret(secret):
                raise Refused(400, "The secret is 64 characters, 0-9 and "
                              "a-f, as the other server showed it.",
                              "رمز ۶۴ نویسه است، از 0 تا 9 و a تا f، همان‌طور "
                              "که سرور دیگر نشان داد.")
            # Before the other server is asked: it would keep the pairing.
            await asyncio.to_thread(settings.refuse_during_trial, cfg.path)
            try:
                scheme, them = await asyncio.to_thread(
                    peerapi.hello, host, port, secret, peerapi.me(cfg),
                    cfg.peer_ssh_timeout)
            except peerapi.Refused as exc:
                raise HTTPException(exc.status if exc.status < 500 else 502,
                                    exc.msg) from None
            except peermod.PeerError as exc:
                raise Refused(502, f"The other server could not be reached: "
                              f"{exc}. If its firewall lets only listed "
                              "addresses in, put this server's address on "
                              "its allow-list first.",
                              f"به سرور دیگر نشد وصل شد: {exc}. اگر "
                              "فایروالش فقط آدرس‌های فهرست‌شده را راه می‌دهد، "
                              "اول آدرس این سرور را در فهرست مجاز آن بگذار.") \
                    from None
            name = str(them.get("name") or "").strip()[:60]
            if not peerapi.valid_name(name):
                name = host
            await save_pairing(entry, lambda: peerapi.pair_changes(
                cfg, host, port, name, secret, scheme,
                str(them.get("hostname") or "")[:253],
                str(them.get("public_ip") or "")[:64]))
            entry.detail = (f"paired with {name} "
                            f"({them.get('hostname') or '?'}, "
                            f"{them.get('public_ip') or '?'}, version "
                            f"{them.get('version') or '?'}) over {scheme}; "
                            "[peer] api_secret stored")
            state.peer_test = None
            await asyncio.to_thread(state.peer_paired,
                                    str(them.get("version") or ""))
            return peer_now()

    @app.post("/api/settings/peer/unpair")
    async def api_peer_unpair(request: Request,
                              sess: dict = Depends(operator)):
        async with recorded(request, sess, "settings:peer-unpair") as entry:
            entry.target = cfg.peer_host
            if not peerapi.paired(cfg) and not cfg.peer_api_secret:
                raise Refused(409, "This server is not paired.",
                              "این سرور جفت نشده است.")
            await asyncio.to_thread(settings.refuse_during_trial, cfg.path)
            await save_pairing(entry, lambda: peerapi.unpair_changes(cfg))
            await asyncio.to_thread(state.same.drop)
            entry.detail = ("pairing removed; [peer] api_secret cleared. "
                            "Unpair the other server as well.")
            state.peer_test = None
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
                "unavailable": update.unavailable(),
                "config_problem": update.config_problem(cfg)}

    @app.get("/api/update")
    async def api_update(sess: dict = Depends(session)):
        def now() -> dict:
            got = update_now()
            if sess.get("r") in users.READ_ONLY:    # it quotes config.ini
                got.pop("config_problem", None)
            return guards.shown(sess, "update", got)
        return await asyncio.to_thread(now)

    @app.post("/api/update/check")
    async def api_update_check(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "update-check") as entry:
            got = await asyncio.to_thread(update_now, True)
            entry.outcome = "failed" if got.get("error") else "ok"
            entry.detail = (i18n.pick(got.get("error"))
                            or f"latest {got.get('latest')}")
            return got

    # -- the other server's (peerupdate.py) ----------------------------
    @app.get("/api/peer/update")
    async def api_peer_update(sess: dict = Depends(operator)):
        return await asyncio.to_thread(state.peer_update.look)

    @app.post("/api/peer/update")
    async def api_peer_update_start(request: Request,
                                    sess: dict = Depends(operator)):
        async with recorded(request, sess, "update-peer") as entry:
            version = entry.target = str((await body_of(
                request, version=str)).get("version") or "")[:20]
            got = await asyncio.to_thread(state.peer_update.start, version,
                                          sess.get("u") or "?")
            entry.outcome = "started"
            entry.detail = cfg.peer_name
            return got

    @app.post("/api/settings/peer/updates")
    async def api_peer_updates(request: Request,
                               sess: dict = Depends(operator)):
        """May the other server update this dashboard?"""
        async with recorded(request, sess, "settings:peer-updates") as entry:
            on = (await body_of(request, accept=bool)).get("accept") is True
            entry.target = "yes" if on else "no"
            await save(entry, [("peer", "accept_updates",
                                "true" if on else "false")])
            return peer_now()

    @app.post("/api/settings/peer/view")
    async def api_peer_view(request: Request,
                            sess: dict = Depends(operator)):
        """May the other dashboard show this server's data (both/)?"""
        async with recorded(request, sess, "settings:peer-view") as entry:
            on = (await body_of(request, accept=bool)).get("accept") is True
            entry.target = "yes" if on else "no"
            await save(entry, [("peer", "accept_view",
                                "true" if on else "false")])
            return peer_now()

    @app.post("/api/settings/peer/same")
    async def api_peer_same(request: Request,
                            sess: dict = Depends(operator)):
        """May settings be kept the same with the other server at all?"""
        async with recorded(request, sess, "settings:peer-same") as entry:
            on = (await body_of(request, accept=bool)).get("accept") is True
            entry.target = "yes" if on else "no"
            await save(entry, [("peer", "accept_same",
                                "true" if on else "false")])
            return await asyncio.to_thread(state.same.view)

    @app.post("/api/update/start")
    async def api_update_start(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "update") as entry:
            body = await body_of(request, version=str, confirm=str)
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
            if state.peer_update.pending:
                raise Refused(409, f"{cfg.peer_name} is being updated just "
                              "now. One after the other.",
                              f"{ltr(cfg.peer_name)} همین حالا دارد به‌روز "
                              "می‌شود. یکی بعد از دیگری.")
            if why := state.turns.running():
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
