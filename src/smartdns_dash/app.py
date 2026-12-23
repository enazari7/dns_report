"""FastAPI application: routes, auth, SSE.

Everything that changes state goes through a two-phase preview/apply with a
CSRF token and a single-use plan token. Everything else is read-only.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import os
import re
import secrets
import time
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Form, HTTPException, Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import (
    __version__,
    activity_routes,
    auth,
    bodylimit,
    checks,
    healthcenter,
    i18n,
    peer_routes,
    peerapi,
    ping,
    settings_api,
    shortcache,
    viewer,
)
from . import config as configmod
from . import probe as probemod
from .config import Config
from .sources import dnsdist as dd
from .sources import domains as dom
from .sources import peer as peermod
from .sources import portwatch as pwmod
from .sources import sysinfo
from .state import AppState, sse_frame

HERE = os.path.dirname(os.path.abspath(__file__))
# Seconds to stall a failed login before answering. Slows password guessing;
# the per-source rate limit is the real defence. Tests set this to 0.
FAILED_LOGIN_DELAY = 0.5

# What the login page may say. The address carries only the key: a link can
# not put words of its own on the real login page.
LOGIN_ERRORS = {
    "bad": i18n.M("Invalid credentials.",
                  "نام کاربری یا رمز عبور درست نیست."),
    "locked": i18n.M("Too many failed attempts. Try again in {n}.",
                     "تلاش ناموفق بیش از حد. {n} دیگر دوباره امتحان کن."),
}


def minutes_said(n: int, lang: str) -> str:
    """1 minute, 15 minutes; in Persian with Persian digits."""
    if lang == "fa":
        return f"{i18n.fa(n)} دقیقهٔ"
    return "1 minute" if n == 1 else f"{n} minutes"

# The audit rows of the Logs place (activity_routes): what was searched for,
# exported or downloaded.
LOGS_AUDIT = "logs:"

# A refused CSRF token is written down under the action's own name where it
# has one; otherwise under its path, as a viewer's refusal is.
CSRF_ACTIONS = {"/api/health/run": "health-check", "/api/events/ack": "ack-event",
                "/api/probe": "probe", "/api/backups/restore": "restore",
                "/api/backups/restore/preview": "preview:restore",
                "/logout": "logout"}


def _utc_offset() -> int:
    """Seconds east of UTC on this server now: the page writes every time
    in the server's zone, not in the browser's."""
    return int(time.localtime().tm_gmtoff or 0)


def viewer_status(data: dict) -> dict:
    """The status as the read-only account sees it: whether the activity
    log records, and nothing about what is in it."""
    if not isinstance(data, dict) or "activity" not in data:
        return data
    from .activity import overview
    return {**data, "activity": overview.viewer_summary(data["activity"])}


def status_frame(data: dict, seen: viewer.Filter | None) -> str:
    """The live stream's status event: every one goes through here. `seen`:
    the read-only account's filter, for that account's streams; None for
    the others."""
    if seen is not None:
        data = seen.view("status", viewer_status(data), refresh=False)
    return _sse("status", data)


# What the page says to a refused token; the audit log keeps its own words.
CSRF_REFUSED = i18n.M(
    "Refused: this page's security token is missing or out of date. Reload "
    "the page and try again.",
    "رد شد: نشانهٔ امنیتی این صفحه نیست یا کهنه شده است. صفحه را دوباره "
    "بارگذاری کن و دوباره امتحان کن.")


class CsrfRefused(HTTPException):
    """A missing or wrong CSRF token. Audited by the handler in create_app."""

    def __init__(self, who: str, ip: str, action: str):
        super().__init__(status_code=403, detail=CSRF_REFUSED)
        self.who, self.ip, self.action = who, ip, action
        self.why = "bad or missing CSRF token"


class Static(StaticFiles):
    """Files from static/, always revalidated.

    Without a Cache-Control a browser guesses how long a file stays fresh, and
    after an update it would run last month's script against today's page.
    """

    def __init__(self, *args, scope: str, **kwargs):
        super().__init__(*args, **kwargs)
        self._scope = scope

    async def get_response(self, path: str, scope) -> Response:
        resp = await super().get_response(path, scope)
        resp.headers["Cache-Control"] = "no-cache"
        if path == "sw.js":
            # It is served from static/ but has to cover the page above it.
            resp.headers["Service-Worker-Allowed"] = self._scope
        return resp


def create_app(cfg: Config) -> FastAPI:
    state = AppState(cfg)
    throttle = auth.LoginThrottle(max_attempts=cfg.max_login_attempts)
    # Refusals that anybody can cause as often as they like are written down
    # once a minute for each address, not once a request.
    once = auth.OncePer(60)
    # Signed-out sessions, kept beside the history so a restart keeps them.
    revoked = auth.Revoked(os.path.join(
        os.path.dirname(cfg.history_path) or ".", "signed-out.json"))
    # What the read-only account is shown: one place decides it, for every
    # answer and every event of the live stream.
    seen = viewer.Filter(cfg)
    state.broadcaster.for_viewer = lambda event, data: (
        status_frame(data, seen) if event == "status"
        else _sse(event, seen.view(event, data, refresh=False)))
    # A few seconds of the answers that start a process on every call. Not
    # over a change of the list: they were of the one before.
    recent = shortcache.Recent(5)
    state.after_change = recent.clear
    templates = Jinja2Templates(directory=os.path.join(HERE, "templates"))
    templates.env.filters["fa_digits"] = i18n.fa
    templates.env.globals["version"] = __version__     # static files: ?v=

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        # A backup is taken before every change; if it cannot be written, every
        # apply will be refused. Say so at startup rather than at the first
        # apply. (The usual cause is systemd's ProtectHome without a matching
        # ReadWritePaths - see deploy/smartdns-dashboard.service.)
        if not (os.path.isdir(cfg.backup_dir)
                and os.access(cfg.backup_dir, os.W_OK)):
            print(f"WARNING: backup_dir {cfg.backup_dir} is not a writable "
                  "directory - changes from the dashboard will be refused "
                  "until it is.", flush=True)
        await asyncio.to_thread(dom.tidy, cfg.domains, cfg.backup_dir)
        await state.start()
        await asyncio.to_thread(seen.refresh)
        await asyncio.to_thread(known_logins)
        try:
            yield
        finally:
            await state.stop()

    app = FastAPI(title="Smart DNS Dashboard", docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan,
                  root_path=cfg.root_path)
    app.mount("/static", Static(directory=os.path.join(HERE, "static"),
                                scope=cfg.root_path + "/"), name="static")
    app.state.cfg = cfg
    app.state.dash = state

    serving_https = cfg.serving_https
    cookies = {https: auth.cookie_name(cfg.secret_key, https)
               for https in (True, False)}

    # role -> (user name, password hash, mark of a current session)
    accounts = {"operator": (cfg.username, cfg.password_hash)}
    if cfg.viewer_username:
        accounts["viewer"] = (cfg.viewer_username, cfg.viewer_password_hash)
    # Sees the activity log and nothing else (1.7.0).
    if cfg.logs_username:
        accounts["logs"] = (cfg.logs_username, cfg.logs_password_hash)
    marks = {role: auth.account_mark(cfg.secret_key, *account)
             for role, account in accounts.items()}

    # -- helpers -------------------------------------------------------
    def client_addr(request: Request) -> str:
        """Real client address, for the login rate limiter.

        Behind a reverse proxy every request appears to come from the proxy,
        which would make the per-IP lockout global. Trust X-Forwarded-For only
        when behind_proxy is set and the immediate peer is an allowed proxy -
        otherwise a client could set the header itself and sidestep the limit.
        """
        # Some proxies write the port too. It is new for every connection, and
        # so would be the count of failed logins.
        def bare(a: str) -> str:
            return re.sub(r"^(\d+(?:\.\d+){3}):\d+$", r"\1", a)

        peer = bare(request.client.host if request.client else "?")
        if not cfg.behind_proxy or not from_proxy(peer):
            return peer
        # Each proxy adds the address it saw at the end; what is before that
        # is only what the client said.
        # A proxy may also add a line of its own; they count as one list.
        fwd = [bare(a.strip()) for a in
               ",".join(request.headers.getlist("x-forwarded-for")).split(",")
               if a.strip()]
        return next((a for a in reversed(fwd) if not from_proxy(a)),
                    fwd[0] if fwd else peer)

    def from_proxy(addr: str) -> bool:
        trusted = configmod._split_list(cfg.forwarded_allow_ips)
        return "*" in trusted or addr in trusted

    def over_https(request: Request) -> bool:
        """Does the browser see HTTPS? We serve it ourselves, or a proxy does
        and passes plain HTTP on. What carries no X-Forwarded-For came straight
        to our port, also from the proxy's address: a browser would drop a
        Secure cookie there, and nobody could log in."""
        if serving_https or request.url.scheme == "https":
            return True
        return (cfg.behind_proxy and "x-forwarded-for" in request.headers
                and request.headers.get("x-forwarded-proto", "https")
                != "http")

    def sessions_of(request: Request) -> list[dict]:
        """Every session whose cookie came with the request, the one that
        counts first."""
        https = over_https(request)
        out = []
        # The other name too: up to 1.5.0 there was only one.
        for name in (cookies[https], cookies[not https]):
            sess = auth.read_token(cfg.secret_key, request.cookies.get(name))
            mark = marks.get(sess.get("r")) if sess else None
            if mark and sess.get("m") == mark \
                    and sess.get("jti") not in revoked:
                out.append(sess)
        return out

    def session_of(request: Request) -> dict | None:
        return next(iter(sessions_of(request)), None)

    def known_logins() -> None:
        """Where each account signed in from lately, from the audit log: a
        restart does not make the operator a stranger to the throttle."""
        try:
            rows = state.store.sign_ins()
        except Exception:  # noqa: BLE001 - only a convenience
            return
        for e in rows:
            if e["account"] in accounts:
                throttle.remember(e["ip"], e["account"],
                                  time.time() - float(e["ts"] or 0))

    def is_viewer(sess: dict) -> bool:
        return sess.get("r") == "viewer"

    async def shown(sess: dict, kind: str, data):
        """`data` as this session may see it (see viewer.py)."""
        if not is_viewer(sess):
            return data
        return await asyncio.to_thread(seen.view, kind, data)

    async def may_name(resolver: str, ours: str) -> bool:
        """May the read-only account name this resolver? Only the one it gets
        anyway; and if that one is not shown to it, none: the answer would
        say that it is the one."""
        return resolver == ours and (
            await asyncio.to_thread(seen.view, "error", ours) == ours)

    def viewer_health(view: dict) -> dict:
        """The Health panel for the read-only account: the activity log's
        tile says whether it records, in one line, and nothing else."""
        from .activity import overview
        on = overview.viewer_summary(
            (state.status_cache or {}).get("activity") or {})
        line = (i18n.M("Recording.", "در حال ثبت.") if on.get("recording")
                else i18n.M("Not recording.", "ثبت نمی‌شود."))
        return {**view, "checks": [
            {**c, "summary": line, "details": [], "problems": [],
             "fixes": [], "stopped": []} if c.get("id") == "activity" else c
            for c in view.get("checks", [])]}

    def require_session(request: Request) -> dict:
        sess = session_of(request)
        if not sess:
            raise HTTPException(status_code=401, detail="not authenticated")
        if sess.get("r") == "logs":
            # The logs account sees the activity log (activity_routes) and
            # nothing else of the dashboard. A try to change something is
            # written down, as the read-only account's is.
            if request.method != "GET":
                who, ip = actor(sess, request)
                path = request.url.path.removeprefix(cfg.root_path)
                state.store.audit(who, path.removeprefix("/api/"), "refused",
                                  actor_ip=ip, detail="logs account")
            raise HTTPException(status_code=403, detail=i18n.LOGS_ONLY)
        return sess

    def require_operator(request: Request) -> dict:
        """A session allowed to change things.

        The read-only role exists so someone can be given the dashboard to look
        at without being able to touch the allow-list. Enforced on the server,
        not by hiding buttons.
        """
        sess = require_session(request)
        if sess.get("r") == "viewer":
            if request.method != "GET":
                who, ip = actor(sess, request)
                path = request.url.path.removeprefix(cfg.root_path)
                state.store.audit(who, path.removeprefix("/api/"), "refused",
                                  actor_ip=ip, detail="read-only account")
            raise HTTPException(status_code=403, detail=i18n.READ_ONLY)
        return sess

    def actor(sess: dict, request: Request) -> tuple:
        return (sess.get("u") or "?", client_addr(request))

    def require_csrf(request: Request, sess: dict) -> None:
        given = request.headers.get("X-CSRF-Token")
        if not auth.check_csrf(cfg.secret_key, sess.get("jti", ""), given):
            path = request.url.path.removeprefix(cfg.root_path)
            raise CsrfRefused(*actor(sess, request), CSRF_ACTIONS.get(
                path, path.removeprefix("/api/")))

    def settings_csrf(request: Request, sess: dict) -> None:
        """The settings record their own refusals, under the action's name."""
        try:
            require_csrf(request, sess)
        except CsrfRefused as exc:
            raise HTTPException(exc.status_code, exc.detail) from None

    @app.exception_handler(CsrfRefused)
    async def csrf_refused(request: Request, exc: CsrfRefused):
        await asyncio.to_thread(state.store.audit, exc.who, exc.action,
                                "refused", actor_ip=exc.ip, detail=exc.why)
        return await http_exception_handler(request, exc)

    async def refused(request: Request, sess: dict, action: str,
                      target: str, status: int, why) -> HTTPException:
        """Write down a refused change; returns the answer to raise. Every
        attempt is in the audit log, refusals too."""
        who, ip = actor(sess, request)
        await asyncio.to_thread(state.store.audit, who, action, "refused",
                                target, actor_ip=ip,
                                detail=i18n.pick(why)[:2000])
        return HTTPException(status, why)

    # Counted before anything else reads a body: a sign-in form is small, a
    # whole list from the other server is not.
    app.add_middleware(bodylimit.BodyLimit, root_path=cfg.root_path, limits=(
        ("/login", bodylimit.LOGIN), ("/logout", bodylimit.LOGIN),
        (peerapi.PREFIX + "apply", peerapi.MAX_BODY),
        (peerapi.PREFIX, peerapi.SMALL_BODY)))

    async def json_object(request: Request, sess: dict, action: str, /,
                          **kinds) -> dict:
        """The body, which has to be a JSON object with fields of these
        `kinds` (bodylimit.body_of); anything else is refused with 400, and
        written down."""
        try:
            return await bodylimit.body_of(request, **kinds)
        except HTTPException as exc:
            raise await refused(request, sess, action, "", exc.status_code,
                                exc.detail) from None

    @app.middleware("http")
    async def ip_allowlist(request: Request, call_next):
        """Reject disallowed source addresses before auth even runs.

        This is the substitute for a reverse proxy's `allow`/`deny` when there
        is no proxy on the box. It is a second lock in front of the password,
        never a replacement for it.
        """
        path = peer_routes.route_path(request, cfg)
        # While an offer to pair is open, the other server says hello from
        # an address that is not on the list yet. The hello needs the
        # offer's secret, and nothing else is let through.
        hello = (path == peerapi.PREFIX + "hello"
                 and request.method == "POST"
                 and peerapi.read_offer(cfg.path) is not None)
        addr = client_addr(request)
        if (cfg.allow_ips and not hello
                and not configmod.allowed_client(cfg, addr)):
            # The address as this server sees it: behind a NAT or a proxy it
            # is not the one the visitor thinks they have.
            return PlainTextResponse(
                f"forbidden: this server sees you as {addr}, which is not on "
                "the dashboard's allow-list\n", status_code=403)
        if not path.startswith(peerapi.PREFIX) and any(
                h in request.headers for h in peerapi.HEADERS):
            # A signature opens the peer API and nothing else; whatever else
            # the request carries, it is not looked at.
            if once.first(("peer-api:other", auth.source_of(addr))):
                await asyncio.to_thread(
                    state.store.audit, "peer:?", "peer-api:other", "refused",
                    path[:255], actor_ip=addr,
                    detail="a signed request outside the peer API (more "
                    "from this address in the next minute are not written "
                    "down)")
            return PlainTextResponse("forbidden: a signed request goes to "
                                     f"{peerapi.PREFIX} only\n",
                                     status_code=403)
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        # Still no external origins anywhere: manifest-src and worker-src are
        # needed for the installable-to-home-screen behaviour and are 'self'
        # like everything else.
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; font-src 'self'; "
            "connect-src 'self'; form-action 'self'; "
            "manifest-src 'self'; worker-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'")
        if serving_https:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    # -- auth ----------------------------------------------------------
    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request, error: str = "",
                         minutes: str = ""):
        if session_of(request):
            return RedirectResponse(cfg.root_path + "/", status_code=302)
        lang = i18n.normalize_lang(cfg.language)
        # Whole minutes, rounded up: never more than the lockout itself.
        n = max(1, min(int(minutes) if re.fullmatch("[0-9]{1,9}", minutes)
                       else 1,
                       math.ceil(throttle.lockout_s / 60)))
        said = i18n.pick(LOGIN_ERRORS.get(error), lang).format(
            n=minutes_said(n, lang))
        return templates.TemplateResponse(request, "login.html", {
            "error": said,
            "server_name": cfg.display_name,
            "base": cfg.root_path,
            "lang": lang,
            "insecure": (cfg.is_public_bind and not over_https(request)
                         and client_addr(request) not in configmod.LOOPBACK),
        })

    @app.post("/login")
    async def login(request: Request, username: str = Form(""),
                    password: str = Form("")):
        ip = client_addr(request)
        role, stored = None, cfg.password_hash
        for r, (name, hashed) in accounts.items():
            if auth.constant_time_user_check(username, name):
                role, stored = r, hashed
        known = role is not None
        wait = throttle.locked_for(ip, role, name=username)
        if wait > 0:
            # Slowed down for the account, not for where it comes from.
            whose = ("" if throttle.locked_for(ip) > 0
                     else " for this account" if known else " for this name")
            if once.first(("login", auth.source_of(ip))):
                await asyncio.to_thread(
                    state.store.audit, username if known else "?", "login",
                    "refused", actor_ip=ip, detail="too many failed attempts"
                    f"{whose} (more from this address in the next minute are "
                    "not written down)")
            return RedirectResponse(
                cfg.root_path + "/login?error=locked"
                f"&minutes={max(1, math.ceil(wait / 60))}", status_code=302)

        named = role
        # Always one check, and not in a thread: the next attempt must find
        # this one counted.
        if not auth.verify_password(password, stored):
            role = None
        if role is None:
            throttle.record_failure(ip, named, name=username)
            # People do type a password into the name field, so a name that
            # does not exist is not written down.
            await asyncio.to_thread(
                state.store.audit, username if known else "?", "login",
                "failed", actor_ip=ip,
                detail="" if known else "unknown user name")
            await asyncio.sleep(FAILED_LOGIN_DELAY)  # blunt the guessing rate
            return RedirectResponse(cfg.root_path + "/login?error=bad",
                                    status_code=302)

        throttle.succeeded(ip, role)
        hours = (cfg.activity_session_hours if role == "logs"
                 else cfg.session_hours)
        token = auth.make_token(cfg.secret_key, username, hours,
                                role=role, mark=marks[role])
        await asyncio.to_thread(state.store.audit, username, "login", "ok",
                                actor_ip=ip, detail=role)
        resp = RedirectResponse(cfg.root_path + "/", status_code=302)
        https = over_https(request)
        resp.set_cookie(cookies[https], token,
                        max_age=hours * 3600,
                        **auth.secure_cookie_kwargs(
                            https, (cfg.root_path or "") + "/"))
        return resp

    @app.post("/logout")
    async def logout(request: Request, csrf: str = Form("")):
        # Without the token any page could sign the operator out.
        sessions = sessions_of(request)
        if sessions and not auth.check_csrf(
                cfg.secret_key, sessions[0].get("jti", ""), csrf):
            raise CsrfRefused(*actor(sessions[0], request), "logout")
        # Both, if the browser has signed in over HTTP and over HTTPS: the
        # cookies go, and nobody could end the other one any more.
        for sess in sessions:
            # The cookie may have been copied: the session itself ends, and
            # its live streams with it.
            jti = sess.get("jti", "")
            await asyncio.to_thread(revoked.add, jti, float(sess.get("exp")
                                                            or 0))
            state.broadcaster.end_session(jti)
            state.watches.set(jti, "")
            who, ip = actor(sess, request)
            await asyncio.to_thread(state.store.audit, who, "logout", "ok",
                                    actor_ip=ip, detail=sess.get("r") or "")
        resp = RedirectResponse(cfg.root_path + "/login", status_code=302)
        for name in cookies.values():
            resp.delete_cookie(name, path=(cfg.root_path or "") + "/")
        return resp

    # -- page ----------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        sess = session_of(request)
        if not sess:
            return RedirectResponse(cfg.root_path + "/login", status_code=302)
        if sess.get("r") == "logs":
            return templates.TemplateResponse(request, "activity.html", {
                "server_name": cfg.display_name,
                "csrf": auth.csrf_token(cfg.secret_key, sess.get("jti", "")),
                "lang": i18n.normalize_lang(cfg.language),
                "base": cfg.root_path,
                "user": sess.get("u") or "",
                "utc_offset": _utc_offset(),
            })
        ro = is_viewer(sess)
        return templates.TemplateResponse(request, "index.html", {
            "server_name": (seen.text(cfg.display_name) if ro
                            else cfg.display_name),
            "spoof_ip": cfg.spoof_ip,
            # Not for the read-only account: see viewer.py.
            "local_ip": "" if ro else cfg.resolved_local_ip,
            "peer_name": (cfg.peer_name if not ro else
                          "" if viewer.is_address(cfg.peer_name)
                          else seen.text(cfg.peer_name)),
            "csrf": auth.csrf_token(cfg.secret_key, sess.get("jti", "")),
            "lang": i18n.normalize_lang(cfg.language),
            "base": cfg.root_path,
            "single_server": not cfg.peer_enabled,
            "role": sess.get("r") or "operator",
            "probe_enabled": cfg.probe_enabled,
            "history_enabled": state.store.enabled,
            "alerts_enabled": cfg.alerts_enabled,
            "utc_offset": _utc_offset(),
        })

    @app.get("/api/overview")
    async def api_overview(sess: dict = Depends(require_session)):
        return await shown(sess, "overview",
                           await asyncio.to_thread(state.overview))

    @app.get("/api/doctor")
    async def api_doctor(sess: dict = Depends(require_session)):
        from . import preflight
        return await shown(sess, "doctor", await asyncio.to_thread(
            recent.get, "doctor", lambda: preflight.run(cfg)))


    # A route that reads the history or goes through the whole allow-list is a
    # plain `def`: FastAPI then runs it in a thread, and everything else, the
    # live feed included, does not wait for it.

    # -- groups --------------------------------------------------------
    @app.get("/api/groups")
    def api_groups(sess: dict = Depends(require_session)):
        pf = dom.parse(cfg.domains)
        return {
            "groups": pf.groups(),
            "ungrouped": pf.ungrouped_count(),
            "disabled": [{"suffix": e.suffix, "lineno": e.lineno,
                          "group": e.group, "comment": e.comment}
                         for e in pf.disabled],
            "error": pf.error,
            "howto": i18n.GROUP_HOWTO,
        }

    # -- history, charts, events ---------------------------------------
    @app.get("/api/history")
    def api_history(sess: dict = Depends(require_session)):
        return state.store.stats()

    @app.get("/api/traffic")
    def api_traffic(sess: dict = Depends(require_session),
                    hours: float = 6, client_ip: str = ""):
        hours = max(0.25, min(float(hours), 24 * 30))
        if client_ip and not _plausible_ip(client_ip):
            raise HTTPException(400, i18n.NOT_AN_IP)
        return {
            "hours": hours,
            "ts": time.time(),          # the charts end now, by this clock
            "client_ip": client_ip,
            "bucket_seconds": _bucket_seconds(),
            "series": state.store.traffic_series(hours, client_ip),
            # Not a pause of which the proxy's logs told afterwards.
            "down": state.store.traffic_pauses(time.time() - hours * 3600,
                                               time.time()),
            "top_clients": state.store.top_talkers(hours),
            "top_snis": state.store.top_snis(hours),
            "problem_rate": state.store.problem_rate(minutes=hours * 60),
            "disclaimer": i18n.NOT_ACCOUNTING,
        }

    # -- health checks -------------------------------------------------
    @app.get("/api/health")
    def api_health(sess: dict = Depends(require_session)):
        view = state.health.view()
        return (seen.view("health", viewer_health(view)) if is_viewer(sess)
                else view)

    @app.post("/api/health/run")
    async def api_health_run(request: Request,
                             sess: dict = Depends(require_session)):
        # For viewers too: the checks only read.
        require_csrf(request, sess)
        if not cfg.health_enabled:
            raise await refused(request, sess, "health-check", "", 409, i18n.M(
                "The health checks are switched off ([health] enabled).",
                "بررسی‌های سلامت خاموش‌اند ([health] enabled)."))
        try:
            await state.check_now()
        except healthcenter.Busy as exc:
            raise await refused(request, sess, "health-check", "", 429,
                                exc.msg) from None
        who, ip = actor(sess, request)
        await asyncio.to_thread(state.store.audit, who, "health-check", "ok",
                                actor_ip=ip)
        return {"ok": True}

    @app.get("/api/ping")
    def api_ping(sess: dict = Depends(require_session), hours: int = 6):
        if hours not in ping.STEPS:
            raise HTTPException(400, "hours must be 1, 6, 24 or 168")
        got = state.ping_view(hours, is_viewer(sess))
        return seen.view("ping", got) if is_viewer(sess) else got

    @app.get("/api/resources")
    def api_resources(sess: dict = Depends(require_session),
                      hours: int = 3):
        if hours not in (3, 24, 168):
            raise HTTPException(400, "hours must be 3, 24 or 168")
        return {"enabled": cfg.health_enabled, "ts": time.time(),
                **state.sampler.view(hours)}

    @app.get("/api/events")
    def api_events(sess: dict = Depends(require_session),
                   limit: int = 100, open_only: bool = False):
        limit = max(1, min(int(limit), 500))
        got = {
            "enabled": cfg.alerts_enabled,
            "open": state.store.open_events(),
            "recent": [] if open_only else state.store.recent_events(limit),
            "summary": state.alert_summary,
            "notifiers": [n.name for n in state.notifiers if n.enabled()],
            "min_severity": cfg.alerts_min_severity,
        }
        return seen.view("events", got) if is_viewer(sess) else got

    @app.post("/api/events/ack")
    async def api_event_ack(request: Request,
                            sess: dict = Depends(require_operator)):
        require_csrf(request, sess)
        body = await json_object(request, sess, "ack-event", id=(int, str))
        raw = body.get("id")
        who, ip = actor(sess, request)
        # Of at most 18 digits: a longer one is no number SQLite has.
        if not re.fullmatch(r"[0-9]{1,18}", str(raw)):
            raise await refused(request, sess, "ack-event", str(raw)[:40],
                                400, i18n.M("That is not an event id.",
                                            "این شمارهٔ رویداد نیست."))
        ok = await asyncio.to_thread(state.store.ack_event, int(raw))
        await asyncio.to_thread(
            state.store.audit, who, "ack-event", "ok" if ok else "not-found",
            str(body.get("id")), actor_ip=ip)
        return {"ok": ok}

    @app.get("/api/audit")
    def api_audit(sess: dict = Depends(require_session),
                  limit: int = 200, action: str = "", who: str = ""):
        # What was looked up in the activity log is not for the read-only
        # account, whoever looked.
        got = {
            "entries": state.store.audit_log(
                max(1, min(int(limit), 1000)), action=action.strip(),
                actor=who.strip(), hide_prefix=(
                    LOGS_AUDIT if is_viewer(sess) else "")),
            "history_enabled": state.store.enabled,
        }
        if is_viewer(sess):
            got = seen.view("audit", {**got, "who": who.strip()})
        # Of what this account is shown: nothing that was left out comes back.
        for row in got["entries"]:
            if fa := i18n.other_words(row.get("detail") or ""):
                row["detail_fa"] = fa
        return got

    @app.get("/api/registry")
    def api_registry(sess: dict = Depends(require_session),
                     limit: int = 300, contains: str = "",
                     upstream_only: bool = False):
        pf = dom.parse(cfg.domains)
        rows = state.store.domains_seen(max(1, min(int(limit), 2000)),
                                        contains.strip(), upstream_only)
        for r in rows:
            r["matched_suffix"] = dom.match_suffix(r["name"], pf)
        return {"domains": rows, "history_enabled": state.store.enabled,
                "disclaimer": i18n.NOT_ACCOUNTING}

    # -- probe ---------------------------------------------------------
    @app.post("/api/probe")
    async def api_probe(request: Request,
                        sess: dict = Depends(require_session)):
        """Active reachability test for a candidate domain.

        Read-only and side-effect free, so a viewer may run it - the point is
        to make the human decision better informed, and that helps whoever is
        looking. Like Lookup, a viewer asks the configured resolver only.
        """
        require_csrf(request, sess)
        if not cfg.probe_enabled:
            raise await refused(request, sess, "probe", "", 403,
                                i18n.PROBE_OFF)
        body = await json_object(request, sess, "probe", domain=str,
                                 resolver=str)
        name = dom.normalize(body.get("domain") or "")
        if not name or not dom.valid_hostname(name):
            raise await refused(request, sess, "probe", name[:255], 400,
                                i18n.NOT_A_HOSTNAME)
        resolver = (body.get("resolver") or cfg.probe_resolver).strip()
        if not _plausible_ip(resolver):
            raise await refused(request, sess, "probe", name, 400,
                                i18n.RESOLVER_NOT_IP)
        if is_viewer(sess) and body.get("resolver") and not (
                await may_name(resolver, cfg.probe_resolver)):
            raise await refused(request, sess, "probe", name, 403,
                                i18n.PROBE_RESOLVER)
        # The read-only account is not told that an address is one of this
        # server's own (viewer.py): it is an address like any other then.
        result = await asyncio.to_thread(
            probemod.probe, name, resolver, probemod.EXTRA_PORTS,
            cfg.probe_timeout,
            {cfg.spoof_ip} if is_viewer(sess) else cfg.self_ips())
        pf = await asyncio.to_thread(dom.parse, cfg.domains)
        result["matched_suffix"] = dom.match_suffix(name, pf)
        result["already_listed"] = bool(result["matched_suffix"])
        who, ip = actor(sess, request)
        await asyncio.to_thread(
            state.store.audit, who, "probe", str(result.get("proxyable")),
            name, actor_ip=ip, detail=i18n.pick(result.get("verdict")))
        return await shown(sess, "probe", result)

    # -- metrics -------------------------------------------------------
    @app.get("/metrics", response_class=PlainTextResponse)
    async def api_metrics(request: Request, token: str = ""):
        """Prometheus text format. Off unless enabled in config.

        Deliberately not behind the session cookie, because a scraper cannot
        log in; a token is the access control instead, so without one there
        is no access.
        """
        if not cfg.metrics_enabled:
            raise HTTPException(404, "metrics are disabled")
        if not cfg.metrics_token:
            raise HTTPException(403, "set [metrics] token in config.ini")
        given = token or request.headers.get("Authorization", "")
        given = given.replace("Bearer ", "").strip()
        if not auth.constant_time_user_check(given, cfg.metrics_token):
            raise HTTPException(403, "bad metrics token")
        return await asyncio.to_thread(_render_metrics, cfg, state)

    # -- client triage -------------------------------------------------
    @app.get("/triage", response_class=HTMLResponse)
    async def triage_page(request: Request):
        """Unauthenticated self-service page for a player.

        It reports only what the dashboard has observed about the caller's own
        address, and is careful about what it can and cannot know: the
        MikroTik's Permited list is not readable from here, so the verdict is
        phrased as a likelihood with the evidence shown, never as a fact.
        """
        if not cfg.triage_enabled:
            raise HTTPException(404, "the triage page is disabled")
        ip = client_addr(request)
        data = await asyncio.to_thread(_triage_for, state, cfg, ip)
        return templates.TemplateResponse(request, "triage.html", {
            "lang": i18n.normalize_lang(cfg.language),
            "base": cfg.root_path,
            "server_name": cfg.display_name,
            "d": data,
        })

    @app.get("/api/triage")
    async def api_triage(request: Request, client_ip: str = ""):
        """Same data as the triage page. Operators may ask about any address;
        an anonymous caller only ever gets their own."""
        s = session_of(request)
        if s and s.get("r") == "logs":
            s = None                     # no other address for this one
        target = client_addr(request)
        if s and client_ip:
            if not _plausible_ip(client_ip):
                raise HTTPException(400, i18n.NOT_AN_IP)
            target = client_ip
        elif not s and not cfg.triage_enabled:
            raise HTTPException(404, "the triage page is disabled")
        got = await asyncio.to_thread(_triage_for, state, cfg, target)
        return await shown(s, "triage", got) if s else got

    @app.get("/healthz")
    async def healthz(request: Request):
        """Up or not, for anyone. How it is set up only for this machine
        (the installer and the updater ask from here) or the operator."""
        addr = client_addr(request)
        sess = session_of(request)
        if sess and sess.get("r") != "operator":
            return {"status": "ok"}
        if (configmod.is_loopback(addr) or sess
                or addr in await asyncio.to_thread(
                    recent.get, "addresses", configmod.local_addresses)):
            return {"status": "ok", **cfg.listening()}
        return {"status": "ok"}

    # -- read-only API -------------------------------------------------
    @app.get("/api/status")
    async def api_status(sess: dict = Depends(require_session)):
        if not state.status_cache.get("ts"):
            state.status_cache = await asyncio.to_thread(state._status_once)
        data = (await shown(sess, "status", viewer_status(state.status_cache))
                if is_viewer(sess) else state.status_cache)
        # A Settings change waiting to be kept or undone: every panel shows
        # it, and the page need not load the whole Settings to find out.
        return {**data, "trial": await asyncio.to_thread(state.trial.state)}

    @app.get("/api/feed")
    async def api_feed(sess: dict = Depends(require_session),
                       limit: int = 200, client_ip: str = "", sni: str = "",
                       problems_only: bool = False, since_seq: int = 0):
        limit = max(1, min(limit, 2000))
        rows = state.recent(limit=limit, client_ip=client_ip.strip(),
                            sni=sni.strip().lower(),
                            problems_only=problems_only, since_seq=since_seq)
        got = {"rows": rows, "seq": state.feed_seq, "total": len(state.feed)}
        return await shown(sess, "feed", got)

    @app.get("/api/clients")
    async def api_clients(sess: dict = Depends(require_session)):
        return {"clients": state.feed_clients()}

    @app.get("/api/watch")
    async def api_watch_get(sess: dict = Depends(require_session)):
        ip = state.watches.of(sess.get("jti", ""))
        return await shown(sess, "watch", {"client_ip": ip,
                                           "cache": state.grepq_cache.get(ip)})

    @app.post("/api/watch")
    async def api_watch_set(request: Request,
                            sess: dict = Depends(require_session)):
        require_csrf(request, sess)
        body = await json_object(request, sess, "watch", client_ip=str)
        ip = (body.get("client_ip") or "").strip()
        if ip and not _plausible_ip(ip):
            raise HTTPException(400, i18n.NOT_AN_IP)
        state.watches.set(sess.get("jti", ""), ip)
        got = None
        if ip:
            # As api_client: a moment's answer is kept, and shared.
            got = await asyncio.to_thread(recent.get, ("grepq", ip),
                                          lambda: state.grepq(ip))
            state.grepq_cache[ip] = got
        return await shown(sess, "watch", {"client_ip": ip or None,
                                           "cache": got})

    @app.get("/api/client/{client_ip}")
    async def api_client(client_ip: str,
                         sess: dict = Depends(require_session),
                         limit: int = 300):
        """The combined view: proxied traffic and unproxied queries for one
        client, side by side. This is the primary debugging workflow."""
        if not _plausible_ip(client_ip):
            raise HTTPException(400, i18n.NOT_AN_IP)
        proxied_rows = state.recent(limit=limit, client_ip=client_ip)
        grep = (state.grepq_cache.get(client_ip)
                if client_ip in state.watches.clients() else None)
        if grep is None:
            # Every call would ask dnsdist again: a moment's answer is kept.
            grep = await asyncio.to_thread(
                recent.get, ("grepq", client_ip),
                lambda: state.grepq(client_ip))

        state.mark_seen(grep.get("unproxied", []), proxied_rows)
        return await shown(sess, "client", {
            "client_ip": client_ip,
            "proxy_rows": proxied_rows,
            "grepq": grep,
            "proxy_sni_count": len({r["sni"] for r in proxied_rows
                                    if r["sni"]}),
            "permitted_hint": i18n.PERMITTED_HINT,
        })

    @app.get("/api/domains")
    def api_domains(sess: dict = Depends(require_session)):
        pf = dom.parse(cfg.domains)
        return {
            "path": cfg.domains,
            "error": pf.error,
            "mtime": pf.mtime,
            "entries": [{"lineno": e.lineno, "suffix": e.suffix,
                         "comment": e.comment} for e in pf.entries],
            "duplicates": pf.duplicates,
            "invalid": pf.invalid,
            "redundant": pf.redundant(),
        }

    @app.get("/api/lookup")
    async def api_lookup(name: str, sess: dict = Depends(require_session),
                         resolver: str = ""):
        target = dom.normalize(name)
        if not dom.valid_hostname(target):
            raise HTTPException(400, i18n.invalid_hostname(target))
        pf = await asyncio.to_thread(dom.parse, cfg.domains)
        matched = dom.match_suffix(target, pf)
        own = cfg.resolved_local_ip or "127.0.0.1"
        server = resolver.strip() or own
        if not _plausible_ip(server):
            raise HTTPException(400, i18n.RESOLVER_NOT_IP)
        if is_viewer(sess) and resolver.strip() and not (
                await may_name(server, own)):
            raise HTTPException(403, i18n.LOOKUP_RESOLVER)

        def dig_all() -> dict:
            return {qtype: dd.dig(target, server, qtype)
                    for qtype in ("A", "AAAA", "HTTPS")}
        # By the list too, which may be changed by hand: an answer from
        # before is not judged by the list of now.
        results = await asyncio.to_thread(
            recent.get, ("dig", target, server, pf.sha256), dig_all)
        a_answers = [a for a in results["A"]["answers"] if _plausible_ip(a)]
        # "Is this being spoofed to us?" is judged against every address that
        # counts as this deployment, so a clone with a different public IP
        # needs no config change.
        # The read-only account hears of the public one only, unless this
        # server answers for the name: else it could ask which are ours.
        ours = (cfg.self_ips() if matched or not is_viewer(sess)
                else {cfg.spoof_ip})
        spoofed_to = [a for a in a_answers if a in ours]
        # None: dig got no answer, so that is not known.
        spoofed = bool(spoofed_to) if a_answers or not (
            results["A"]["error"]) else None
        spoof_ip = cfg.spoof_ip

        verdict = (i18n.verdict_proxied(matched, spoof_ip) if matched
                   else i18n.verdict_not_proxied())

        warns = []
        if matched and spoofed is None:
            why = results["A"]["error"]
            warns.append(i18n.failed_with(
                "This server's own DNS did not answer: clients that use it "
                "may get no answer either",
                "DNS خود این سرور جواب نداد؛ شاید کلاینت‌هایش هم جواب نگیرند",
                why) if server == own else i18n.failed_with(
                "The resolver did not answer, so it is not known where it "
                "sends this name",
                "resolver جواب نداد، پس معلوم نیست این نام را به کجا می‌برد",
                why))
        if matched and spoofed is False:
            warns.append(i18n.warn_matched_not_spoofed(target, matched,
                                                       spoof_ip))
        if not matched and spoofed:
            warns.append(i18n.warn_spoofed_not_matched(target,
                                                       spoofed_to[0]))
        if matched and results["AAAA"]["answers"]:
            warns.append(i18n.warn_aaaa_present())
        if dom.is_bare_root(target) and not matched:
            warns.append(i18n.warn_bare_root_lookup(target))

        return await shown(sess, "lookup", {
            "name": target,
            "matched_suffix": matched,
            "is_proxied": bool(matched),
            "is_bare_root": dom.is_bare_root(target),
            "resolver": server,
            "dig": results,
            "spoofed_now": spoofed,
            "spoofed_to": spoofed_to,
            "spoof_ip": spoof_ip,
            "spoof_source": cfg.spoof_source,
            "verdict": verdict,
            "warnings": warns,
            "covering_candidates": sorted(
                s for s in pf.active if dom.matches(target, s)),
        })

    @app.get("/api/logs/{which}", response_class=PlainTextResponse)
    async def api_logs(which: str, sess: dict = Depends(require_session),
                       lines: int = 200):
        lines = max(10, min(lines, 2000))
        mapping = {
            "sniproxy-error": cfg.error_log,
            "update": cfg.update_log,
        }
        if which in mapping:
            text = await asyncio.to_thread(sysinfo.tail_file, mapping[which],
                                           lines)
        elif which in set(cfg.restart) | {cfg.staleness_unit, "unbound"}:
            # journalctl, a process: a moment's answer is kept.
            text = await asyncio.to_thread(
                recent.get, ("journal", which, lines),
                lambda: sysinfo.journal(which, lines))
        else:
            raise HTTPException(404, i18n.UNKNOWN_LOG)
        return await shown(sess, "logs", text)

    @app.get("/api/services/{unit}/last-stop")
    async def api_last_stop(unit: str,
                            sess: dict = Depends(require_operator)):
        # Operators only: these are lines of the whole system's journal.
        if unit not in {*cfg.restart, cfg.staleness_unit, *checks.UNITS}:
            raise HTTPException(404, i18n.NOT_WATCHED_UNIT)
        return await asyncio.to_thread(sysinfo.before_last_stop, unit)

    # -- two-server diff -----------------------------------------------
    @app.get("/api/peer/probe")
    async def api_peer_probe(sess: dict = Depends(require_session)):
        # SSH or the signed API, every call: a moment's answer is kept.
        got = await asyncio.to_thread(
            recent.get, ("peer-probe", cfg.peer_enabled, cfg.peer_name,
                         *state._peer_args()), peer_probe)
        # Not from that moment: how the two lists compared is known here.
        got = {**got, "compared": (
            await asyncio.to_thread(state.last_comparison)
            if got["enabled"] else None)}
        return await shown(sess, "peer_probe", got)

    def peer_probe() -> dict:
        """Blocking: from a thread."""
        if not cfg.peer_enabled or not cfg.peer_host:
            return {"enabled": False, "reachable": False,
                    "message": i18n.PEER_PASTE,
                    "paste_hint": i18n.PASTE_HINT}
        if link := peerapi.link_of(cfg):
            got = peerapi.test(link)
            return {"enabled": True, "reachable": got["ok"],
                    "method": "api",
                    "message": got["reason"] or i18n.peer_said("ok"),
                    "host": cfg.peer_host, "name": cfg.peer_name,
                    "paste_hint": i18n.PASTE_HINT}
        ok, msg = peermod.check_ssh(
            cfg.peer_host, cfg.peer_ssh_user, cfg.peer_ssh_port,
            cfg.peer_ssh_key, cfg.peer_ssh_timeout)
        return {"enabled": True, "reachable": ok, "method": "ssh",
                "message": i18n.peer_said(msg),
                "host": cfg.peer_host, "name": cfg.peer_name,
                "paste_hint": i18n.PASTE_HINT}

    @app.get("/api/peer/diff")
    async def api_peer_diff(sess: dict = Depends(require_session)):
        if not cfg.peer_enabled or not cfg.peer_host:
            raise HTTPException(400, i18n.PEER_PASTE)
        # SSH or the signed API, as api_peer_probe. A failure is kept too.
        got, why = await asyncio.to_thread(
            recent.get, ("peer-diff", cfg.peer_name, *state._peer_args()),
            peer_compared)
        if why:
            raise HTTPException(502, await shown(
                sess, "error", i18n.peer_failed(why)))
        return await shown(sess, "peer_diff", got)

    def peer_compared() -> tuple[dict | None, peermod.PeerError | None]:
        """Blocking: from a thread."""
        try:
            return state.peer_diff(), None
        except peermod.PeerError as exc:
            return None, exc

    @app.post("/api/peer/paste")
    async def api_peer_paste(request: Request,
                             sess: dict = Depends(require_session)):
        require_csrf(request, sess)
        body = await json_object(request, sess, "peer-paste", text=str,
                                 peer_name=str)
        text = body.get("text") or ""
        if len(text) > 2_000_000:
            raise HTTPException(400, i18n.PASTE_TOO_LARGE)
        try:
            named = body.get("peer_name")
            return await shown(
                sess, "peer_paste_named" if named else "peer_paste",
                await asyncio.to_thread(
                    peermod.compare, cfg.domains, text, cfg.display_name,
                    named or cfg.peer_name))
        except peermod.PeerError as exc:
            raise HTTPException(400, await shown(
                sess, "error", i18n.peer_failed(exc))) from None

    # -- guarded write path --------------------------------------------
    @app.post("/api/domains/preview")
    async def api_preview(request: Request,
                          sess: dict = Depends(require_operator)):
        require_csrf(request, sess)
        body = await json_object(request, sess, "domains/preview", action=str,
                                 domain=str, comment=str, group=str,
                                 names=list)
        action = (body.get("action") or "add").strip()
        target = (body.get("domain") or "").strip()
        note = (body.get("comment") or "").strip()

        if action == "add":
            observed = _observed_names(state)
            plan = await asyncio.to_thread(dom.build_add_plan, cfg.domains,
                                           target, observed, note)
        elif action == "disable":
            plan = await asyncio.to_thread(dom.build_disable_plan,
                                           cfg.domains, target, note)
        elif action == "enable":
            plan = await asyncio.to_thread(dom.build_enable_plan,
                                           cfg.domains, target, note)
        elif action in ("group-disable", "group-enable"):
            plan = await asyncio.to_thread(
                dom.build_group_plan, cfg.domains, target,
                action.split("-", 1)[1], note)
        elif action == "tag":
            plan = await asyncio.to_thread(
                dom.build_tag_plan, cfg.domains, target,
                (body.get("group") or "").strip())
        elif action == "dedupe":
            plan = await asyncio.to_thread(dom.build_dedupe_plan, cfg.domains)
            target = plan.target
        elif action == "redundant":
            names = body.get("names")
            plan = await asyncio.to_thread(
                dom.build_redundant_plan, cfg.domains,
                names if isinstance(names, list) else [])
            target = plan.target
        else:
            raise await refused(request, sess, str(action)[:40], target[:255],
                                400,
                                i18n.PREVIEW_ACTIONS)

        who, ip = actor(sess, request)
        if plan.ok:
            state.plans.put(plan)
        else:
            # Refusals are recorded too: "who tried to add a bare root and was
            # stopped" is as interesting as what succeeded.
            await asyncio.to_thread(
                state.store.audit, who, f"preview:{action}", "refused",
                target, actor_ip=ip,
                detail=" | ".join(i18n.pick(b) for b in plan.blockers)[:2000])
        payload = plan.to_dict()
        payload["restart_units"] = cfg.restart
        payload["update_script"] = cfg.update_script
        payload["backup_dir"] = cfg.backup_dir
        payload["peer_reminder"] = (i18n.peer_reminder(cfg.peer_name)
                                    if cfg.peer_enabled else None)
        # A change made to one list is made to both. Tidying up is not one:
        # the names stay the same, and the peer's lines are its own.
        payload["both"] = cfg.peer_enabled and action != "dedupe"
        if cfg.peer_enabled and action == "dedupe":
            payload["peer_reminder"] = i18n.DEDUPE_ONE_SERVER
        return payload

    def written_here(result: dict) -> None:
        """After a write to this server's list alone (or one that began):
        how the other server's compares now, is asked in the background.
        `can_sync`: the page may offer to make the other list the same. It
        only leads there: the preview, the name to type and every check of a
        sync are that route's own."""
        if result["ok"] or result.get("backup"):
            state.compare_soon()
        result["can_sync"] = bool(result["ok"] and peerapi.link_of(cfg))

    @app.post("/api/domains/apply")
    async def api_apply(request: Request,
                        sess: dict = Depends(require_operator)):
        require_csrf(request, sess)
        body = await json_object(request, sess, "domains/apply", token=str,
                                 confirm=str)
        token = body.get("token") or ""
        confirm = (body.get("confirm") or "").strip()

        plan = state.plans.take(token)
        if plan is None:
            raise await refused(request, sess, "domains/apply", "", 400,
                                i18n.PLAN_EXPIRED)
        if plan.action not in dom.LOCAL_ACTIONS:
            # Made for another route (a sync): it stays for that one.
            state.plans.put(plan)
            raise await refused(request, sess, "domains/apply", plan.target,
                                400, i18n.PLAN_OTHER_ROUTE)
        if confirm != plan.target:
            # A typo should not force a re-preview; put the plan back. It is
            # still CSRF-protected and expires on its own.
            state.plans.put(plan)
            raise await refused(request, sess, plan.action, plan.target, 400,
                                i18n.type_to_confirm(plan.target))

        if busy := state.start_writing():
            state.plans.put(plan)           # nor should a moment's wait
            raise await refused(request, sess, plan.action, plan.target, 409,
                                busy)
        try:
            result = await asyncio.to_thread(
                dom.apply_plan, plan, cfg.domains, cfg.backup_dir,
                cfg.update_script, cfg.restart)
        finally:
            state.write_lock.release()

        who, ip = actor(sess, request)
        state.record_change({
            "action": plan.action, "target": plan.target,
            "ok": result["ok"], "backup": result.get("backup"),
            "error": result.get("error"), "by": who,
        })
        await asyncio.to_thread(
            state.store.audit,
            who, plan.action, "applied" if result["ok"] else "failed",
            plan.target, actor_ip=ip,
            detail=i18n.pick(result.get("error")) if result.get("error") else "",
            diff=plan.diff, backup=result.get("backup") or "")
        written_here(result)
        result["plan"] = plan.to_dict()
        # Applying to both servers is /api/domains/apply-both, not a flag here.
        state.status_cache = await asyncio.to_thread(state._status_once)
        return result

    def mirror(plan: dom.Plan, who: str = "") -> tuple[dict, str]:
        """The two writes of apply-both, in a thread. Returns the answer and
        the outcome for the audit log: `refused` (nothing was written
        anywhere), `peer-failed`, `applied` or `failed`."""
        out: dict = {"ok": False, "peer": None, "local": None, "error": None,
                     "plan": plan.to_dict()}
        try:
            # Everything that can refuse the change here comes first. Once
            # the peer is written, a refusal leaves the two different.
            out["error"] = dom.not_applicable(plan, cfg.domains)
            if out["error"]:
                return out, "refused"
            with open(cfg.domains, "rb") as fh:
                old_sha256 = hashlib.sha256(fh.read()).hexdigest()

            # Refuse if the two files already differ: a mirrored write assumes
            # a common starting point, and silently overwriting a peer that
            # someone else edited would destroy their change.
            link = peerapi.link_of(cfg)
            if link:
                peer_raw, peer_sha256 = peerapi.fetch(link)
                peer_text = peer_raw.decode("utf-8", "surrogateescape")
            else:
                peer_text = peermod.fetch_via_ssh(
                    cfg.peer_host, cfg.peer_ssh_user, cfg.peer_ssh_port,
                    cfg.peer_ssh_key, cfg.peer_ssh_timeout, cfg.domains)
            if dom.normalize_text(peer_text) != dom.parse(
                    cfg.domains).normalized():
                out["error"] = i18n.MIRROR_DIVERGED
                # Seen just now: the alert need not wait for a compare.
                state.note_diff({
                    **peermod.compare(cfg.domains, peer_text,
                                      cfg.display_name, cfg.peer_name),
                    "compared_at": time.time()})
                return out, "refused"

            if link:
                # The same names, and now the same bytes too; the peer
                # writes only if its file is still the one just read.
                if peer_sha256 != old_sha256:
                    out["error"] = i18n.MIRROR_FILES_DIFFER
                    return out, "refused"
                out["peer"] = peerapi.apply(
                    link, plan.rendered, peer_sha256, plan.action,
                    plan.target, who,
                    timeout=180 + dom.RESTART_TIMEOUT_S * 2
                    * max(1, len(cfg.restart)))
                out["peer"]["method"] = "api"
            else:
                out["peer"] = peermod.apply_remote(
                    cfg.peer_host, cfg.peer_ssh_user, cfg.peer_ssh_port,
                    cfg.peer_ssh_key, cfg.peer_ssh_timeout, cfg.domains,
                    cfg.backup_dir, cfg.update_script, cfg.restart,
                    plan.rendered, old_sha256)
                out["peer"]["method"] = "ssh"
            if out["peer"]["differs"]:
                out["error"] = (i18n.PEER_LIST_CHANGED if link
                                else i18n.MIRROR_FILES_DIFFER)
                return out, "refused"
            if not out["peer"]["ok"]:
                out["error"] = (
                    i18n.MIRROR_PEER_ROLLED_BACK
                    if out["peer"].get("rolled_back") else {
                        "changed": i18n.MIRROR_PEER_CHANGED,
                        "unknown": i18n.MIRROR_PEER_UNKNOWN,
                    }.get(out["peer"]["state"], i18n.MIRROR_PEER_FAILED))
                return out, "peer-failed"

            out["local"] = dom.apply_plan(plan, cfg.domains, cfg.backup_dir,
                                          cfg.update_script, cfg.restart)
            out["ok"] = bool(out["local"]["ok"])
            if not out["ok"]:
                # Not put back: then the new list is on both.
                out["error"] = (out["local"]["error"]
                                if out["local"].get("not_restored")
                                else i18n.MIRROR_LOCAL_FAILED)
        except (peermod.PeerError, OSError) as exc:
            out["error"] = i18n.mirror_stopped(exc)
        return out, "applied" if out["ok"] else "failed"

    @app.post("/api/domains/apply-both")
    async def api_apply_both(request: Request,
                             sess: dict = Depends(require_operator)):
        """Apply one change to this server and the peer in a single action.

        Order matters: the peer is written first. If it fails, this server is
        left untouched and the pair stays matched (both old). Writing locally
        first would risk ending up with exactly the divergence this feature
        exists to prevent. If it stops half-way all the same, the two are
        marked as different until a compare finds them the same again.
        """
        require_csrf(request, sess)
        if not (cfg.peer_enabled and cfg.peer_host):
            raise await refused(request, sess, "domains/apply-both", "", 400,
                                i18n.PEER_NOT_SET)
        body = await json_object(request, sess, "domains/apply-both",
                                 token=str, confirm=str)
        token = body.get("token") or ""
        confirm = (body.get("confirm") or "").strip()

        plan = state.plans.take(token)
        if plan is None:
            raise await refused(request, sess, "domains/apply-both", "", 400,
                                i18n.PLAN_EXPIRED)
        if plan.action not in dom.LOCAL_ACTIONS:
            state.plans.put(plan)
            raise await refused(request, sess, "domains/apply-both",
                                plan.target, 400, i18n.PLAN_OTHER_ROUTE)
        action = f"mirror:{plan.action}"
        if confirm != plan.target:
            state.plans.put(plan)
            raise await refused(request, sess, action, plan.target, 400,
                                i18n.type_to_confirm(plan.target))
        if plan.action == "dedupe":
            state.plans.put(plan)
            raise await refused(request, sess, action, plan.target, 400,
                                i18n.DEDUPE_ONE_SERVER)

        peer_check = await asyncio.to_thread(state.check_peer)
        if not peer_check["ok"]:
            state.plans.put(plan)
            raise await refused(request, sess, action, plan.target, 409,
                                peer_check["reason"])

        if busy := state.start_writing():
            state.plans.put(plan)
            raise await refused(request, sess, action, plan.target, 409, busy)
        try:
            out, outcome = await asyncio.to_thread(mirror, plan,
                                                   actor(sess, request)[0])
            peer = out["peer"] or {}
            if not out["ok"] and peer.get("state") in ("changed", "unknown"):
                # The peer has, or may have, the new list; this one may not.
                await asyncio.to_thread(state.note_split, plan, peer["state"])
            elif out["ok"]:
                # They were the same, to the byte, and got the same change.
                await asyncio.to_thread(state.other_has, hashlib.sha256(
                    dom.to_bytes(plan.rendered)).hexdigest())
        finally:
            state.write_lock.release()

        who, ip = actor(sess, request)
        if outcome != "refused":
            state.record_change({
                "action": f"{plan.action} (both)", "target": plan.target,
                "ok": out["ok"], "error": out.get("error"), "by": who,
                "backup": (out.get("local") or {}).get("backup"),
            })
        detail = (i18n.pick(out["peer"].get("error"))
                  if outcome == "peer-failed"
                  else i18n.pick(out["error"]) if out["error"] else "")
        await asyncio.to_thread(
            state.store.audit, who, action, outcome, plan.target, actor_ip=ip,
            detail=detail[:2000], diff=plan.diff,
            backup=(out.get("local") or {}).get("backup") or "")
        # Nothing was written on either server: shown as a note, not an
        # error, with the way to make the two files identical.
        out["refused"] = outcome == "refused"
        out["can_sync"] = bool(
            out["refused"] and peerapi.link_of(cfg) and out["error"] in (
                i18n.MIRROR_FILES_DIFFER, i18n.MIRROR_DIVERGED))
        state.status_cache = await asyncio.to_thread(state._status_once)
        return out

    # -- making one server's file identical to the other's --------------
    def sync_files(link: peerapi.Link) -> tuple[bytes, bytes, str]:
        """(this server's list, the other's, the other's SHA-256)."""
        with open(cfg.domains, "rb") as fh:
            here = fh.read()
        there, there_sha = peerapi.fetch(link)
        return here, there, there_sha

    @app.post("/api/peer/sync/preview")
    async def api_sync_preview(request: Request,
                               sess: dict = Depends(require_operator)):
        """What "make the other server's file identical to this one" (push)
        or "make this server's file identical to the other's" (pull) would
        change on the target. Paired servers only."""
        require_csrf(request, sess)
        body = await json_object(request, sess, "preview:sync",
                                 direction=str)
        direction = body.get("direction")
        if direction not in ("push", "pull"):
            raise await refused(request, sess, "preview:sync", "", 400, i18n.M(
                "The direction is push or pull.",
                "جهت یا push است یا pull."))
        link = peerapi.link_of(cfg)
        if not link:
            raise await refused(request, sess, "preview:sync", "", 400,
                                i18n.SYNC_NEEDS_PAIRING)
        too_old = await asyncio.to_thread(peerapi.sync_refusal, link)
        if too_old:
            raise await refused(request, sess, "preview:sync",
                                cfg.peer_name, 409, too_old)
        try:
            here, there, there_sha = await asyncio.to_thread(sync_files, link)
        except peermod.PeerError as exc:
            raise HTTPException(502, i18n.peer_failed(exc)) from None
        except OSError as exc:
            raise HTTPException(500, i18n.failed_with(
                "The two files could not be read",
                "دو فایل خوانده نشد", exc)) from None
        source, target = (here, there) if direction == "push" else (there,
                                                                    here)
        name = cfg.peer_name if direction == "push" else cfg.display_name
        info = await asyncio.to_thread(dom.sync_changes, source, target)
        plan = dom.Plan(token=secrets.token_urlsafe(18), action="sync",
                        target=name, ok=False, direction=direction,
                        file_sha256=hashlib.sha256(here).hexdigest(),
                        peer_sha256=there_sha, shrink=info["shrink"],
                        rendered=source.decode("utf-8", "surrogateescape"),
                        diff=info["diff"][:200000])
        if info["same"]:
            plan.blockers.append(i18n.SYNC_SAME)
        elif info["empty"]:
            plan.blockers.append(i18n.SYNC_EMPTY)
        else:
            plan.ok = True
            if info["shrink"]:
                plan.warnings.append(i18n.sync_shrink(info))
        who, ip = actor(sess, request)
        if plan.ok:
            state.plans.put(plan)
        elif not info["same"]:
            await asyncio.to_thread(
                state.store.audit, who, "preview:sync", "refused", name,
                actor_ip=ip, detail=" | ".join(
                    i18n.pick(b) for b in plan.blockers)[:2000])
        return {**plan.to_dict(), "direction": direction,
                "here": cfg.display_name, "there": cfg.peer_name,
                "start": info["start"], "stop": info["stop"],
                "other": info["other"], "lines": info["lines"],
                "shrink": info["shrink"], "shrink_word": dom.SHRINK_WORD,
                "counts": {k: info[k] for k in (
                    "source_lines", "target_lines", "source_names",
                    "target_names")}}

    def sync_now(plan: dom.Plan, link: peerapi.Link, who: str) -> dict:
        """The write of a sync, in a thread. Each file is checked against
        the hash it had in the preview, at the moment it is used."""
        out: dict = {"ok": False, "state": "unchanged", "error": None,
                     "steps": [], "backup": None, "told": None}
        if plan.direction == "push":
            with open(cfg.domains, "rb") as fh:
                here = fh.read()
            if hashlib.sha256(here).hexdigest() != plan.file_sha256:
                out["error"] = i18n.SYNC_SOURCE_CHANGED
                return out
            got = peerapi.apply(
                link, plan.rendered, plan.peer_sha256, "sync", plan.target, who,
                timeout=180 + dom.RESTART_TIMEOUT_S * 2
                * max(1, len(cfg.restart)), shrink=plan.shrink)
            out.update({k: got.get(k) for k in (
                "ok", "state", "steps", "backup", "error", "rolled_back",
                "differs")})
            if got.get("differs"):
                out["error"] = i18n.PEER_LIST_CHANGED
            return out
        there, there_sha = peerapi.fetch(link)
        if there_sha != plan.peer_sha256:
            out["error"] = i18n.SYNC_SOURCE_CHANGED
            return out
        got = dom.apply_from_peer(
            there, plan.file_sha256, cfg.domains, cfg.backup_dir,
            cfg.update_script, cfg.restart, suffix=".sync",
            allow_shrink=plan.shrink)
        out.update(got)
        if got["differs"]:
            out["error"] = i18n.file_changed()
        if got["ok"] and got["state"] == "changed":
            try:
                peerapi.tell(link, "synced-from-me",
                             {"sha256": there_sha, "by": who})
                out["told"] = True
            except peermod.PeerError as exc:
                out["told"] = False
                out["told_error"] = str(exc)[:300]
        return out

    @app.post("/api/peer/sync/apply")
    async def api_sync_apply(request: Request,
                             sess: dict = Depends(require_operator)):
        require_csrf(request, sess)
        body = await json_object(request, sess, "sync", token=str,
                                 confirm=str, shrink=str)
        plan = state.plans.take(body.get("token") or "")
        if plan is None:
            raise await refused(request, sess, "sync", "", 400,
                                i18n.PLAN_EXPIRED)
        if plan.action != "sync":
            # Made for another route: it stays for that one.
            state.plans.put(plan)
            raise await refused(request, sess, "sync", plan.target, 400,
                                i18n.PLAN_OTHER_ROUTE)
        action = f"sync:{plan.direction}"
        if (body.get("confirm") or "").strip() != plan.target:
            state.plans.put(plan)
            raise await refused(request, sess, action, plan.target, 400,
                                i18n.type_to_confirm(plan.target))
        if plan.shrink and (body.get("shrink") or "").strip() != \
                dom.SHRINK_WORD:
            state.plans.put(plan)
            raise await refused(request, sess, action, plan.target, 400,
                                i18n.type_to_confirm(dom.SHRINK_WORD))
        link = peerapi.link_of(cfg)
        if not link:
            raise await refused(request, sess, action, plan.target, 400,
                                i18n.SYNC_NEEDS_PAIRING)
        if busy := state.start_writing():
            state.plans.put(plan)
            raise await refused(request, sess, action, plan.target, 409, busy)
        who, ip = actor(sess, request)
        try:
            out = await asyncio.to_thread(sync_now, plan, link, who)
            if out["ok"]:
                # What was read there, or what was written there.
                await asyncio.to_thread(
                    state.other_has, plan.file_sha256
                    if plan.direction == "push" else plan.peer_sha256)
        except (peermod.PeerError, OSError) as exc:
            out = {"ok": False, "state": "unknown", "steps": [],
                   "error": i18n.mirror_stopped(exc)}
        finally:
            state.write_lock.release()
        nothing = not out["ok"] and out.get("state") == "unchanged"
        outcome = ("applied" if out["ok"] else
                   "refused" if nothing and not out.get("rolled_back")
                   and not any(st.get("name") == "write"
                               for st in out.get("steps") or [])
                   else "failed")
        if outcome != "refused":
            state.record_change({
                "action": action, "target": plan.target, "ok": out["ok"],
                "backup": out.get("backup") if plan.direction == "pull"
                else None, "error": out.get("error"), "by": who})
        detail = (i18n.pick(out["error"]) if isinstance(out.get("error"),
                                                        dict)
                  else str(out.get("error") or ""))
        if out.get("told") is False:
            detail += (" | the other server could not be told: "
                       + out.get("told_error", ""))
        await asyncio.to_thread(
            state.store.audit, who, action, outcome, plan.target,
            actor_ip=ip, detail=detail[:2000], diff=plan.diff,
            backup=os.path.basename(out.get("backup") or "")
            if plan.direction == "pull" else "")
        if not out["ok"] and out.get("state") != "unchanged":
            await asyncio.to_thread(state.comparisons.outdated,
                                    state._peer_args())
            state.compare_soon()
        state.status_cache = await asyncio.to_thread(state._status_once)
        return {**out, "outcome": outcome, "direction": plan.direction,
                "target": plan.target}

    @app.get("/api/backups")
    def api_backups(sess: dict = Depends(require_session)):
        base = os.path.basename(cfg.domains)
        return {"dir": cfg.backup_dir,
                "backups": dom.list_backups(cfg.backup_dir, base)}

    @app.get("/api/backups/diff", response_class=PlainTextResponse)
    def api_backup_diff(name: str, sess: dict = Depends(require_session)):
        path = _backup_path(cfg, name)
        return dom.diff_backup(path, cfg.domains) or "(identical)"

    @app.post("/api/backups/restore/preview")
    async def api_restore_preview(request: Request,
                                  sess: dict = Depends(require_operator)):
        """Putting a backup back is a change like any other: first what it
        would change in the list as it is now, and a plan to confirm."""
        require_csrf(request, sess)
        body = await json_object(request, sess, "preview:restore", name=str)
        name = str(body.get("name") or "")
        try:
            path = await asyncio.to_thread(_backup_path, cfg, name)
        except HTTPException as exc:
            raise await refused(request, sess, "preview:restore", name[:255],
                                exc.status_code, exc.detail) from None
        plan = await asyncio.to_thread(dom.build_restore_plan, path,
                                       cfg.domains, name)
        if plan.ok:
            state.plans.put(plan)
        else:
            who, ip = actor(sess, request)
            await asyncio.to_thread(
                state.store.audit, who, "preview:restore", "refused", name,
                actor_ip=ip, detail=" | ".join(
                    i18n.pick(b) for b in plan.blockers)[:2000])
        return {**plan.to_dict(), "restart_units": cfg.restart,
                "update_script": cfg.update_script,
                "backup_dir": cfg.backup_dir,
                "peer_reminder": (i18n.restore_one_server(
                    cfg.peer_name, state.compares_itself())
                    if cfg.peer_enabled else None)}

    @app.post("/api/backups/restore")
    async def api_backup_restore(request: Request,
                                 sess: dict = Depends(require_operator)):
        require_csrf(request, sess)
        body = await json_object(request, sess, "restore", token=str,
                                 confirm=str)
        plan = state.plans.take(str(body.get("token") or ""))
        if plan is None:
            raise await refused(request, sess, "restore", "", 400,
                                i18n.PLAN_EXPIRED)
        if plan.action != dom.RESTORE_ACTION:
            # Made for another route: it stays for that one.
            state.plans.put(plan)
            raise await refused(request, sess, "restore", plan.target, 400,
                                i18n.PLAN_OTHER_ROUTE)
        if str(body.get("confirm") or "").strip() != plan.target:
            # A typo does not cost the preview.
            state.plans.put(plan)
            raise await refused(request, sess, "restore", plan.target, 400,
                                i18n.type_to_confirm(plan.target))
        if busy := state.start_writing():
            state.plans.put(plan)
            raise await refused(request, sess, "restore", plan.target, 409,
                                busy)
        try:
            result = await asyncio.to_thread(
                dom.apply_restore_plan, plan, cfg.domains, cfg.backup_dir,
                cfg.update_script, cfg.restart)
        finally:
            state.write_lock.release()
        who, ip = actor(sess, request)
        outcome = ("applied" if result["ok"]
                   else "failed" if result["steps"] else "refused")
        if outcome != "refused":
            state.record_change({"action": "restore", "target": plan.target,
                                 "ok": result["ok"],
                                 "error": result.get("error"), "by": who,
                                 "backup": result.get("backup")})
        await asyncio.to_thread(
            state.store.audit, who, "restore", outcome, plan.target,
            actor_ip=ip, detail=(i18n.pick(result["error"])
                                 if result.get("error") else "")[:2000],
            diff=plan.diff, backup=result.get("backup") or "")
        written_here(result)
        result["plan"] = plan.to_dict()
        state.status_cache = await asyncio.to_thread(state._status_once)
        return result

    @app.get("/api/changes")
    async def api_changes(sess: dict = Depends(require_session)):
        return await shown(sess, "changes",
                           {"changes": list(state.change_log)})

    # -- port watcher --------------------------------------------------
    @app.get("/api/portwatch")
    async def api_portwatch(sess: dict = Depends(require_session)):
        snap = state.portwatcher.snapshot()
        snap["available"] = pwmod.available() is None
        snap["unavailable_reason"] = pwmod.available()
        snap["config_enabled"] = cfg.pw_enabled
        return await shown(sess, "portwatch", snap)

    @app.post("/api/portwatch")
    async def api_portwatch_ctl(request: Request,
                                sess: dict = Depends(require_operator)):
        require_csrf(request, sess)
        body = await json_object(request, sess, "portwatch", action=str,
                                 client_ip=str)
        action = body.get("action")
        who, addr = actor(sess, request)
        if action == "stop":
            state.portwatcher.stop()
            await asyncio.to_thread(state.store.audit, who, "portwatch:stop",
                                    "ok", actor_ip=addr)
            return state.portwatcher.snapshot()
        if action != "start":
            raise await refused(request, sess, "portwatch", "", 400,
                                i18n.PW_ACTIONS)
        if not cfg.pw_enabled:
            raise await refused(request, sess, "portwatch:start", "", 403,
                                i18n.PW_OFF)
        ip = (body.get("client_ip") or "").strip() or None
        if ip and not _plausible_ip(ip):
            raise await refused(request, sess, "portwatch:start", ip[:64],
                                400, i18n.NOT_AN_IP)
        try:
            await asyncio.to_thread(state.portwatcher.start, ip)
        except pwmod.CaptureError as exc:
            await asyncio.to_thread(
                state.store.audit, who, "portwatch:start", "failed", ip or "",
                actor_ip=addr, detail=str(exc)[:2000])
            raise HTTPException(500, i18n.portwatch_failed(exc.msg)) from None
        await asyncio.to_thread(state.store.audit, who, "portwatch:start",
                                "ok", ip or "", actor_ip=addr)
        return state.portwatcher.snapshot()

    settings_api.register(app, cfg, state, settings_api.Guards(
        require_session, require_operator, settings_csrf, actor, client_addr,
        lambda sess, kind, data: (seen.view(kind, data) if is_viewer(sess)
                                  else data)))
    peer_routes.register(app, cfg, state, client_addr)
    activity_routes.register(app, cfg, state, session_of, actor, require_csrf)

    # -- SSE -----------------------------------------------------------
    @app.get("/events")
    async def events(request: Request, sess: dict = Depends(require_session)):
        ro = is_viewer(sess)
        jti = sess.get("jti", "")
        until = float(sess.get("exp") or 0)

        def ended() -> bool:
            """Signed out, or expired, as read_token says it."""
            return jti in revoked or until < time.time()
        if ro:
            await asyncio.to_thread(seen.refresh)

        async def gen():
            q = await state.broadcaster.subscribe(jti, ro)
            state.watches.connected(jti)
            try:
                # `started` tells a restarted server, which counts from 1
                # again, from one that goes on.
                yield _sse("hello", {"ts": time.time(),
                                     "started": state.started,
                                     "seq": state.feed_seq,
                                     "version": __version__})
                if state.status_cache.get("ts"):
                    yield status_frame(state.status_cache,
                                       seen if ro else None)
                last_ping = time.time()
                while not state.broadcaster.closing:
                    if await request.is_disconnected() or ended():
                        break
                    try:
                        item = await asyncio.wait_for(q.get(), timeout=max(
                            0.05, min(15, until - time.time())))
                        if item is None:
                            if not (state.broadcaster.closing or ended()):
                                # Cut off, but welcome: no lost connection.
                                yield _sse("again", {})
                            break
                        # Made once in publish() for every tab; the
                        # read-only account's own copy for its tabs.
                        yield getattr(item, "frame", None) or _sse(*item)
                    except asyncio.TimeoutError:
                        pass
                    if time.time() - last_ping > 15:
                        last_ping = time.time()
                        yield ": ping\n\n"
            finally:
                state.watches.disconnected(jti)
                await state.broadcaster.unsubscribe(q)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no",
                                          "Connection": "keep-alive"})

    return app


# ----------------------------------------------------------------------
def _sse(event: str, data) -> str:
    return sse_frame(event, data)



def _bucket_seconds() -> int:
    from .store import BUCKET_SECONDS
    return BUCKET_SECONDS


def _esc_label(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _render_metrics(cfg, state) -> str:
    """Prometheus text format from what the dashboard already computes.

    Only aggregate series: no per-connection detail, and no per-client byte
    counters, because those would be an accounting record by the back door.
    """
    st = state.status_cache or {}
    lines: list[str] = []

    def metric(name, typ, help_text, samples):
        if not samples:
            return
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} {typ}")
        for labels, value in samples:
            lbl = ("{" + ",".join(f'{k}="{_esc_label(v)}"'
                                  for k, v in labels.items()) + "}") if labels else ""
            lines.append(f"{name}{lbl} {value}")

    server = _esc_label(cfg.display_name)

    metric("smartdns_dashboard_up", "gauge",
           "1 when the dashboard is serving.",
           [({"server": server}, 1)])

    metric("smartdns_service_healthy", "gauge",
           "1 when a managed unit runs and, where that can be checked, "
           "answers.",
           [({"server": server, "unit": sv.get("unit", "?")},
             1 if sv.get("healthy") else 0)
            for sv in st.get("services") or []
            # Not known is neither; there is no sample then.
            if sv.get("healthy") or sv.get("state") != "unknown"])

    stale = (st.get("staleness") or {})
    metric("smartdns_config_stale", "gauge",
           "1 when a service is running a config older than the files on disk.",
           [({"server": server, "unit": stale.get("unit", "?")},
             1 if stale.get("stale") else 0)])
    metric("smartdns_config_stale_seconds", "gauge",
           "How far behind the running config is.",
           [({"server": server}, int(stale.get("lag_s") or 0))])

    d = st.get("domains") or {}
    metric("smartdns_allowlist_entries", "gauge",
           "Active suffixes in the allow-list.",
           [({"server": server}, d.get("count") or 0)])
    metric("smartdns_allowlist_problems", "gauge",
           "Duplicate, invalid or redundant allow-list lines.",
           [({"server": server, "kind": k}, d.get(k) or 0)
            for k in ("duplicates", "invalid", "redundant")])

    metric("smartdns_events_open", "gauge",
           "Currently open alert conditions.",
           [({"server": server, "severity": sev},
             len([e for e in state.store.open_events()
                  if e["severity"] == sev]))
            for sev in ("critical", "warning", "info")])

    rate = state.store.problem_rate(minutes=15)
    metric("smartdns_proxy_connections_recent", "gauge",
           "Proxied connections seen in the last 15 minutes.",
           [({"server": server}, rate.get("conns") or 0)])
    metric("smartdns_proxy_failures_recent", "gauge",
           "Of those, ones with no origin or no SNI.",
           [({"server": server}, rate.get("problems") or 0)])
    metric("smartdns_proxy_failure_ratio", "gauge",
           "Failure share of recent proxied connections.",
           [({"server": server}, round(rate.get("rate") or 0.0, 4))])

    metric("smartdns_feed_buffered_rows", "gauge",
           "Access-log rows held in memory.",
           [({"server": server}, st.get("feed_len") or 0)])
    metric("smartdns_log_unparsed_lines", "counter",
           "Access-log lines the parser did not recognise.",
           [({"server": server, "log": lg.get("label", "?")},
             lg.get("lines_unparsed") or 0)
            for lg in st.get("logs") or []])
    metric("smartdns_log_rotations", "counter",
           "Log rotations detected by the tailer.",
           [({"server": server, "log": lg.get("label", "?")},
             lg.get("rotations") or 0)
            for lg in st.get("logs") or []])

    return "\n".join(lines) + "\n"


def _triage_for(state, cfg, ip: str) -> dict:
    """What the dashboard can honestly say about one client address.

    The important limitation, stated plainly: the MikroTik's `Permited`
    address-list gates the DNAT for 80/443 and is NOT readable from this
    server. So when DNS is clearly working and no proxy connection ever
    arrives, that is *evidence pointing at* the Permited list, not proof. The
    wording reflects that.
    """
    proxied = state.recent(limit=50, client_ip=ip)
    grep = (state.grepq_cache.get(ip)
            if ip in state.watches.clients() else None)
    dns_seen = bool(grep and (grep.get("unproxied") or grep.get("proxied")))

    hours_of_traffic = state.store.traffic_series(hours=6, client_ip=ip)
    ever_seen = bool(proxied or hours_of_traffic or dns_seen)

    findings = []
    verdict = None
    if proxied:
        failures = [r for r in proxied if r["problem"]]
        if failures and len(failures) == len(proxied):
            verdict = i18n.TRIAGE_ALL_FAILING
        elif failures:
            verdict = i18n.TRIAGE_PARTIAL
        else:
            verdict = i18n.TRIAGE_WORKING
        findings.append(i18n.triage_saw_connections(len(proxied),
                                                    len(failures)))
    elif dns_seen:
        verdict = i18n.TRIAGE_DNS_BUT_NO_PROXY
        findings.append(i18n.triage_dns_only())
    elif ever_seen:
        verdict = i18n.TRIAGE_STALE
    else:
        verdict = i18n.TRIAGE_NOTHING

    return {
        "client_ip": ip,
        "server": cfg.display_name,
        "ts": time.time(),
        "seen": ever_seen,
        "proxied_count": len(proxied),
        "failed_count": len([r for r in proxied if r["problem"]]),
        "dns_seen": dns_seen,
        "today": time.strftime("%Y-%m-%d"),
        "recent": [{"date": r["date"], "time": r["time"], "sni": r["sni"],
                    "ok": not r["problem"]} for r in proxied[-10:]],
        "verdict": verdict,
        "findings": findings,
        "limitation": i18n.TRIAGE_LIMITATION,
    }


def _plausible_ip(s: str) -> bool:
    """An address, and only that. An IPv6 scope id (`%...`) is free text."""
    import ipaddress
    if "%" in s:
        return False
    try:
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False


def _backup_path(cfg, name: str) -> str:
    """The file behind a name from the backup list, and from nowhere else."""
    for b in dom.list_backups(cfg.backup_dir, os.path.basename(cfg.domains)):
        if b["name"] == name:
            return b["path"]
    raise HTTPException(404, i18n.BACKUP_NOT_FOUND)


def _observed_names(state: AppState) -> list:
    """Every hostname this server has actually seen, from both the proxy log
    and the dnsdist ring. Used to show what a bare root would capture."""
    names = set()
    for rec in list(state.feed):
        if rec["sni"]:
            names.add(rec["sni"])
    for cache in list(state.grepq_cache.values()):
        for e in cache["unproxied"] + cache["proxied"]:
            names.add(e["name"])
    return sorted(names)
