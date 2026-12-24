"""/api/v1: what other systems may read of this server.

Read-only, and it gives way to everything else. An answer is made from what
the dashboard has computed already and kept for some seconds, so ten systems
that ask cost what one does. What takes long (the activity log, more than a
day of traffic) runs one at a time in one thread, at the lowest priority, with
a limit on its time; and not at all while programs wait for a processor. A
token may ask so often a minute, and whoever is refused waits a second for it.

A token (systems.py) is the only way in: no session, no signature of the
pair. The addresses of the tokens open this prefix and nothing else
(app.ip_allowlist). Over plain HTTP one is taken from a private address only:
from anywhere else somebody on the way could read it.

The fields are in apidoc.py, which makes the OpenAPI document; the guide for
developers is docs/API-v1.md. Within v1 a field is never removed or given
another meaning.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import queue
import re
import secrets
import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from . import __version__, apidoc, auth, health, i18n, outbound, ping
from .activity import reads as logs
from .activity import search, views
from .config import Config
from .shortcache import Recent
from .sources import domains as dom
from .state import AppState
from .store import BUCKET_SECONDS, changed_at
from .systems import Tokens
from .webhooks import alert, iso

PREFIX = "/api/v1/"
DAY_S = 86400
MOST_DAYS = 31
# Requests that are looked at, or made to wait, at the same moment.
AT_ONCE = 8
# What /alerts gives as `next`: milliseconds, or a time and an event's number.
SINCE = re.compile(r"([0-9]{1,15})|([0-9]{1,11}\.[0-9]{1,9})-([0-9]{1,15})")
# Percent of the last 10 s in which some program waited for a processor.
BUSY = 60.0
# In clear text a token is taken from these only: a LAN, a tunnel, this
# machine.
OWN = tuple(ipaddress.ip_network(n) for n in (
    "169.254.0.0/16", "127.0.0.0/8", "fe80::/10", "::1/128"))


class ApiError(Exception):
    """An answer that says no. `code` is for programs and never changes."""

    def __init__(self, status: int, code: str, text: str,
                 retry: float = 0):
        super().__init__(text)
        self.status, self.code, self.text = status, code, text
        self.headers = {"Retry-After": str(max(1, round(retry + 0.5)))} \
            if retry else {}

    def answer(self) -> JSONResponse:
        return JSONResponse({"code": self.code, "message": self.text},
                            self.status, self.headers)


def when(text: str) -> int:
    """ISO-8601 to seconds; without an offset it is UTC."""
    try:
        at = dt.datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
        return int((at if at.tzinfo else
                    at.replace(tzinfo=dt.timezone.utc)).timestamp())
    except (ValueError, OverflowError, OSError):
        raise ApiError(422, "time", f"{text[:40]!r} is not a time like "
                       "2026-12-24T16:00:00Z.") from None


def private(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return outbound.private(addr) or any(
        ip.version == n.version and ip in n for n in OWN)


def pressure() -> float:
    try:
        with open("/proc/pressure/cpu", encoding="ascii") as fh:
            return float(fh.readline().split("avg10=")[1].split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0                  # not told: older kernels, containers


class Bucket:
    """So many a minute for each token, `burst` of them at once."""

    def __init__(self, per_minute: int, burst: int):
        self.rate, self.burst = per_minute / 60, burst
        self._have: dict[str, tuple[float, float]] = {}

    def wait(self, who: str) -> float:
        """0: this one may go on. Else after how many seconds."""
        now = time.monotonic()
        left, at = self._have.get(who, (self.burst, now))
        left = min(self.burst, left + (now - at) * self.rate)
        ok = left >= 1
        self._have[who] = (left - ok, now)
        return 0 if ok else (1 - left) / self.rate


class Job:
    def __init__(self, owner: str, work: Callable[[Callable[[], bool]], dict]):
        self.id, self.owner, self.work = secrets.token_hex(8), owner, work
        self.cancel, self.done = threading.Event(), threading.Event()
        self.result: dict | None = None
        self.error = ""
        self.finished = 0.0


class Long:
    """What takes long: one at a time, for all tokens together. Each may
    have one running and one waiting; `WAITING` wait in all."""
    MAX_S, KEEP_S, WAITING, EACH = 60.0, 300.0, 4, 2

    def __init__(self) -> None:
        self._queue: queue.Queue[Job] = queue.Queue(self.WAITING)
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def _run(self) -> None:
        search.low_priority()
        while True:
            job = self._queue.get()
            until = time.monotonic() + self.MAX_S

            def stop(job: Job = job, until: float = until) -> bool:
                return job.cancel.is_set() or time.monotonic() > until
            try:
                if not job.cancel.is_set():
                    got = job.work(stop)
                    if time.monotonic() > until:
                        job.error = "too_long"
                    elif not job.cancel.is_set():
                        job.result = got
            except ApiError as exc:
                job.error = f"{exc.code}:{exc.text}"
            except Exception as exc:  # noqa: BLE001 - said, not raised
                print(f"api: a long query failed: {type(exc).__name__}: "
                      f"{exc}", flush=True)
                job.error = "failed"
            job.finished = time.monotonic()
            job.done.set()

    def put(self, owner: str, work: Callable) -> Job:
        now = time.monotonic()
        with self._lock:
            self._jobs = {k: j for k, j in self._jobs.items()
                          if not j.done.is_set()
                          or now - j.finished < self.KEEP_S}
            mine = [j for j in self._jobs.values() if j.owner == owner
                    and not j.done.is_set()]
            if len(mine) >= self.EACH:
                raise ApiError(429, "busy", "One long query of this token is "
                               "running and one is waiting.", 5)
            if pressure() > BUSY:
                raise ApiError(429, "server_busy", "The server is short of "
                               "processor time, and DNS goes first.", 30)
            job = Job(owner, work)
            try:
                self._queue.put_nowait(job)
            except queue.Full:
                raise ApiError(429, "busy", "Long queries of other systems "
                               "are waiting.", 10) from None
            self._jobs[job.id] = job
            if self._thread is None:
                self._thread = threading.Thread(
                    target=self._run, name="api-long", daemon=True)
                self._thread.start()
        return job

    def get(self, owner: str, job_id: str) -> Job:
        job = self._jobs.get(job_id)
        if (job is None or job.owner != owner or job.cancel.is_set()
                or (job.done.is_set()
                    and time.monotonic() - job.finished > self.KEEP_S)):
            raise ApiError(404, "job", "No such query, or its answer is gone "
                           "by now.")
        return job


# ---------------------------------------------------------------------------
# rows, as other systems get them
# ---------------------------------------------------------------------------

def counted(r: dict) -> dict:
    return {"conns": r["conns"] or 0, "problems": r["problems"] or 0,
            "bytes_down": r["from_origin"] or 0,
            "bytes_up": r["to_origin"] or 0}


def total(rows: list[dict]) -> dict:
    keys = ("conns", "problems", "from_origin", "to_origin")
    return counted({k: sum(r[k] or 0 for r in rows) for k in keys})


def level(name: str) -> str:
    """As the document lists them: what is not looked at here is off."""
    return "off" if name == "idle" else name


def used(r: dict | None) -> dict | None:
    """A sample of the resources; the network in Mb/s."""
    if not r:
        return None

    def mbps(x: float | None) -> float | None:
        return None if x is None else round(x * 8 / 1e6, 3)
    return {"at": iso(r["ts"]), "rx_mbps": mbps(r["net_rx"]),
            "tx_mbps": mbps(r["net_tx"]), "cpu_pct": r["cpu"],
            "load1": r["load1"], "mem_pct": r["mem"],
            "disk_root_pct": r["disk_root"], "disk_log_pct": r["disk_log"]}


def pinged(t: dict) -> dict:
    return {k: t[k] for k in ("slot", "label", "method", "host", "port",
                              "level", "why", "avg_ms", "p95_ms",
                              "jitter_ms")} | {"loss_pct": t["loss_percent"]}


def log_row(r: dict) -> dict:
    out = {"at": iso(r["t"]), "ip": r["ip"], "kind": r["kind"],
           "name": r["name"], "proxied": bool(r.get("proxied", True))}
    if r["kind"] == "dns":
        return {**out, "type": r["type"], "rcode": r["rcode"],
                "count": r["count"]}
    return {**out, "bytes_down": r["down"], "bytes_up": r["up"],
            "seconds": r["seconds"], "result": r["result"]}


def cursor(link: dict | None) -> str | None:
    if not link:
        return None
    raw = json.dumps([link["offset"], link["after"]], separators=(",", ":"))
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def uncursor(text: str) -> dict:
    try:
        offset, after = json.loads(base64.urlsafe_b64decode(
            text + "=" * (-len(text) % 4)))
        if type(offset) is int and isinstance(after, str) and after:
            return {"offset": offset, "after": after}
    except (ValueError, TypeError):
        pass
    raise ApiError(422, "query", "That cursor is not one of this server's.")


def register(app: FastAPI, cfg: Config, state: AppState, tokens: Tokens,
             client_addr: Callable[[Request], str],
             over_https: Callable[[Request], bool]) -> Callable:
    """The routes. Returns what the app's first middleware hands a request
    for PREFIX to."""
    started = time.time()
    # Bad tokens, by where they come from. Not the sign-in's own count: a
    # system with an old token must not lock out the people behind the same
    # address.
    wrong = auth.LoginThrottle(max_attempts=cfg.max_login_attempts)
    once = auth.OncePer(60)
    kept, kept_traffic = Recent(5), Recent(60)
    often, seldom, long = Bucket(60, 30), Bucket(6, 3), Long()
    # Not the threads that all of the dashboard shares: whoever waits there
    # for a turn keeps the sign-in waiting.
    one_at_a_time = ThreadPoolExecutor(1, "api-traffic")
    app.state.api = {"often": often, "seldom": seldom, "long": long,
                     "kept": kept}
    inside = [0]

    @app.exception_handler(ApiError)
    async def said_no(_request: Request, exc: ApiError):
        return exc.answer()

    async def gate(request: Request, call_next: Callable) -> Response:
        addr = client_addr(request)
        if not tokens.known_address(addr):
            return ApiError(403, "address", "No token may be used from here. "
                            f"This server sees you as {addr}.").answer()
        if inside[0] >= AT_ONCE:
            return ApiError(429, "busy", "Too many requests at the same "
                            "moment.", 5).answer()
        inside[0] += 1
        try:
            got = await call_next(request)
            if got.status_code in (401, 403, 429):
                # Whoever asks in a loop is slowed down by it.
                await asyncio.sleep(app.state.api.get("pause", 1))
            return got
        finally:
            inside[0] -= 1

    async def token_of(request: Request, scope: str = "") -> dict:
        addr = client_addr(request)
        head = request.headers.get("authorization", "")
        t = (tokens.find(head[7:].strip())
             if head[:7].lower() == "bearer " else None)
        if t is None:
            if head and once.first(("token", auth.source_of(addr))):
                await asyncio.to_thread(
                    state.store.audit, "api:?", "token:use", "refused",
                    actor_ip=addr, detail="a token that is wrong, revoked or "
                    "expired (more from this address in the next minute are "
                    "not written down)")
            if wait := wrong.locked_for(addr):
                raise ApiError(429, "rate", "Too many wrong tokens from this "
                               "address.", wait)
            if head:
                wrong.record_failure(addr)
            raise ApiError(401, "token", "No token, or one that is wrong, "
                           "revoked or expired. Send it as: Authorization: "
                           "Bearer sd1_...")
        if not tokens.allowed(t, addr):
            raise ApiError(403, "address", "This token may not be used from "
                           f"{addr}.")
        if not over_https(request) and not private(addr):
            raise ApiError(403, "https", "A token is taken over plain HTTP "
                           "from a private address only. Use HTTPS.")
        if scope and scope not in t["scopes"]:
            raise ApiError(403, "scope", "This token does not have the scope "
                           f"'{scope}'.")
        if wait := often.wait(t["id"]):
            raise ApiError(429, "rate", "Too many requests in a minute.",
                           wait)
        if tokens.note_use(t, addr):
            await asyncio.to_thread(tokens.write_used, state.store)
        return t

    def params(request: Request, *names: str) -> dict[str, str]:
        """What was asked. A name that is not known is refused: left out in
        silence, the answer would be to another question."""
        got = dict(request.query_params)
        if other := set(got) - set(names):
            raise ApiError(422, "query", "Unknown parameter: "
                           + ", ".join(sorted(other))[:80])
        return got

    def one_of(got: dict, name: str, choices: tuple, default: Any) -> Any:
        if name not in got:
            return default
        for c in choices:
            if str(c) == got[name]:
                return c
        raise ApiError(422, "query", f"{name} is one of "
                       + ", ".join(map(str, choices)) + ".")

    def number(got: dict, name: str, default: int, most: int) -> int:
        text = got.get(name, str(default))
        if not (text.isascii() and text.isdigit() and len(text) < 10
                and 1 <= int(text) <= most):
            raise ApiError(422, "query", f"{name} is a number from 1 to "
                           f"{most}.")
        return int(text)

    def span(got: dict) -> tuple[int, int]:
        t1 = when(got["end"]) if "end" in got else int(time.time())
        t0 = when(got["start"]) if "start" in got else t1 - 3600
        if t0 >= t1:
            raise ApiError(422, "range", "The end is not after the start.")
        if t1 - t0 > MOST_DAYS * DAY_S:
            raise ApiError(422, "range",
                           f"At most {MOST_DAYS} days at once.")
        return t0, t1

    def answer(request: Request, data: dict, max_age: int = 5) -> Response:
        # When an answer was made does not make it another one.
        same = {k: v for k, v in data.items() if k != "generated_at"}
        tag = '"' + hashlib.sha256(json.dumps(
            same, sort_keys=True).encode()).hexdigest()[:24] + '"'
        head = {"ETag": tag, "Cache-Control": f"private, max-age={max_age}"}
        if tag in request.headers.get("if-none-match", ""):
            return Response(status_code=304, headers=head)
        return Response(json.dumps(data, ensure_ascii=False,
                                   separators=(",", ":")),
                        media_type="application/json", headers=head)

    async def quick(request: Request, key: Any, make: Callable[[], dict],
                    max_age: int = 5) -> Response:
        return answer(request, await asyncio.to_thread(kept.get, key, make),
                      max_age)

    # -- monitor -------------------------------------------------------
    def server() -> dict:
        exits = state.health.exits()
        return {"name": cfg.display_name, "hostname": socket.gethostname(),
                "version": __version__, "api_version": "1",
                "role": cfg.health_role, "public_ip": cfg.spoof_ip,
                "exit_ip": exits["public"],
                "exit_ip_google": exits["google"],
                "started_at": iso(started),
                "utc_offset": time.strftime("%z")}

    def pair() -> dict:
        out: dict = {"paired": False, "name": None, "reachable": None,
                     "lists": "unknown", "compared_at": None}
        if not (cfg.peer_enabled and cfg.peer_host):
            return out
        test, last = state.last_peer_test(), state.last_comparison() or {}
        auto = last.get("auto") or {}
        if not last.get("ts"):
            last = auto
        if last.get("ts") and not last.get("unknown"):
            out["lists"] = ("differ" if not last["in_sync"] else
                            "same" if last["same_file"] else "same-names")
        return {**out, "paired": bool(cfg.peer_api_secret),
                "name": cfg.peer_name,
                "reachable": test["ok"] if test else None,
                "compared_at": iso(last.get("ts"))}

    def status() -> dict:
        v = health.verdict(state.overview())
        now = state.status_cache
        log = now.get("activity") or {}
        return {
            "generated_at": iso(time.time()), "server": server(),
            "health": {"verdict": level(v["level"]), "failing": v["problems"],
                       "checks": {
                           k: {"level": level(c["level"]),
                               "summary": c["summary"],
                               "ran_at": iso(c["ran_at"])}
                           for k, c in state.health.brief().items()}},
            "services": [{
                "unit": s["unit"], "state": s["state"],
                "healthy": s["healthy"], "since": iso(s.get("started_at")),
                "restarts_24h": s.get("restarts_24h") or 0}
                for s in now.get("services") or []],
            "ping": [pinged(t) for t in ping.brief(
                cfg, state.store, time.time(),
                ping.live_of(state.pinger))["targets"]],
            "resources": used(state.sampler.recent[-1]
                              if state.sampler.recent else None),
            "peer": pair(),
            "activity_log": {"recording": bool(log.get("recording")),
                             "days_kept": log.get("days_kept") or 0},
            "open_alerts": len(state.store.open_events())}

    @app.get(PREFIX + "server")
    async def v1_server(request: Request):
        await token_of(request, "monitor")
        params(request)
        return await quick(request, "server", server, 60)

    @app.get(PREFIX + "status")
    async def v1_status(request: Request):
        await token_of(request, "monitor")
        params(request)
        return await quick(request, "status", status)

    @app.get(PREFIX + "health")
    async def v1_health(request: Request):
        await token_of(request, "monitor")
        params(request)

        def make() -> dict:
            return {
                "verdict": level(health.verdict(state.overview())["level"]),
                "checks": [{
                    "id": c["id"], "level": level(c["level"]),
                    "summary": i18n.pick(c["summary"]),
                    "details": [i18n.pick(d) for d in c["details"]],
                    "problems": [{"severity": p["severity"],
                                  "detail": i18n.pick(p["detail"])}
                                 for p in c["problems"]],
                    "ran_at": iso(c["ran_at"]), "every_s": int(c["every_s"])}
                    for c in state.health.view()["checks"]]}
        return await quick(request, "health", make)

    @app.get(PREFIX + "ping")
    async def v1_ping(request: Request):
        await token_of(request, "monitor")
        hours = one_of(params(request, "hours"), "hours", (1, 6, 24, 168), 1)

        def make() -> dict:
            now = {t["slot"]: pinged(t) for t in ping.brief(
                cfg, state.store, time.time(),
                ping.live_of(state.pinger))["targets"]}
            got = state.ping_view(hours)
            return {"hours": hours, "step_s": got["step"], "targets": [
                {**now[t["slot"]], "series": [{
                    "at": iso(m["ts"]), "sent": m["sent"], "lost": m["lost"],
                    "loss_pct": m["loss"], "min_ms": m["min"],
                    "avg_ms": m["avg"], "max_ms": m["max"],
                    "p95_ms": m["p95"], "jitter_ms": m["jitter"]}
                    for m in t["series"]]}
                for t in got["targets"] if t["slot"] in now]}
        return await quick(request, ("ping", hours), make)

    @app.get(PREFIX + "resources")
    async def v1_resources(request: Request):
        await token_of(request, "monitor")
        hours = one_of(params(request, "hours"), "hours",
                       (1, 3, 6, 24, 168), 1)

        def make() -> dict:
            got = state.sampler.view(hours)
            peaks = got["peaks"]
            return {"hours": hours, "step_s": got["step"],
                    "series": [used(r) for r in got["series"]],
                    "peaks_7d": {name: (round(peaks[f]["value"] * k, 3)
                                        if f in peaks else None)
                                 for name, f, k in (
                                     ("rx_mbps", "net_rx", 8 / 1e6),
                                     ("tx_mbps", "net_tx", 8 / 1e6),
                                     ("cpu_pct", "cpu", 1),
                                     ("mem_pct", "mem", 1))}}
        return await quick(request, ("resources", hours), make)

    # -- alerts --------------------------------------------------------
    @app.get(PREFIX + "alerts")
    async def v1_alerts(request: Request):
        await token_of(request, "alerts")
        got = params(request, "since", "limit")
        limit = number(got, "limit", 100, 500)
        since = got.get("since", "0")
        # A time; or, in the middle of many, the last one that was told.
        if not (m := SINCE.fullmatch(since)):
            raise ApiError(422, "query", "since is the `next` of an answer.")
        at = float(m[2]) if m[2] else int(m[1]) / 1000
        told = int(m[3]) if m[3] else None

        def make() -> dict:
            rows = state.store.events_changed(at, limit, told)
            last = changed_at(rows[-1]) if rows else at if m[2] else 0
            # From a little before the last one: two changes at the same
            # moment are not told in the order they are written.
            after = f"{last!r}-{rows[-1]['id']}" if len(rows) == limit \
                else str(max(int(m[1] or 0), int((last - 5) * 1000)))
            return {"open": [alert(e) for e in state.store.open_events()],
                    "changed": [alert(e) for e in rows], "next": after}
        return await quick(request, ("alerts", since, limit), make)

    # -- traffic -------------------------------------------------------
    async def traffic(request: Request, t: dict, key: tuple, t0: int, t1: int,
                      make: Callable[[], dict]) -> Response:
        """At once for a day at most; more is a long query."""
        if t1 - t0 <= DAY_S:
            return answer(request, await asyncio.get_running_loop()
                          .run_in_executor(one_at_a_time, kept_traffic.get,
                                           key, make), 60)
        return await wait_for(request, t, lambda _stop: make())

    def steps(got: dict) -> tuple[int, int]:
        """The range, in whole steps of the history."""
        t0, t1 = span(got)
        return (t0 // BUCKET_SECONDS * BUCKET_SECONDS,
                -(-t1 // BUCKET_SECONDS) * BUCKET_SECONDS)

    @app.get(PREFIX + "traffic")
    async def v1_traffic(request: Request):
        t = await token_of(request, "traffic")
        t0, t1 = steps(params(request, "start", "end"))

        def make() -> dict:
            rows = state.store.traffic_between(t0, t1)
            return {
                "counted_by": "ip", "start": iso(t0), "end": iso(t1),
                "step_s": BUCKET_SECONDS, "total": total(rows),
                "series": [{"at": iso(r["bucket"]), **counted(r)}
                           for r in rows],
                "gaps": [{"start": iso(g[0]), "end": iso(g[1])} for g in
                         state.store.traffic_pauses(t0, min(t1,
                                                            time.time()))]}
        return await traffic(request, t, ("all", t0, t1), t0, t1, make)

    @app.get(PREFIX + "traffic/clients")
    async def v1_clients(request: Request):
        t = await token_of(request, "traffic")
        got = params(request, "start", "end", "limit", "sort")
        t0, t1 = steps(got)
        limit = number(got, "limit", 50, 1000)
        by = one_of(got, "sort", tuple(state.store.CLIENTS_BY), "bytes")

        def make() -> dict:
            return {"counted_by": "ip", "start": iso(t0), "end": iso(t1),
                    "clients": [{
                        "ip": r["client_ip"], **counted(r),
                        "last_seen": iso(r["last_bucket"])}
                        for r in state.store.clients_between(
                            t0, t1, limit, by)]}
        return await traffic(request, t, ("clients", t0, t1, limit, by),
                             t0, t1, make)

    @app.get(PREFIX + "traffic/clients/{ip}")
    async def v1_client(request: Request, ip: str):
        t = await token_of(request, "traffic")
        t0, t1 = steps(params(request, "start", "end"))
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            raise ApiError(422, "query", "That is not an IP address."
                           ) from None

        def make() -> dict:
            rows = state.store.traffic_between(t0, t1, ip)
            return {"counted_by": "ip", "ip": ip, "start": iso(t0),
                    "end": iso(t1), "step_s": BUCKET_SECONDS,
                    "total": total(rows),
                    "series": [{"at": iso(r["bucket"]), **counted(r)}
                               for r in rows]}
        return await traffic(request, t, ("client", ip, t0, t1), t0, t1, make)

    # -- the activity log ----------------------------------------------
    async def wait_for(request: Request, t: dict, work: Callable,
                       action: str = "", what: str = "") -> Response:
        if wait := seldom.wait(t["id"]):
            raise ApiError(429, "rate", "Too many long queries in a minute.",
                           wait)
        job = long.put(t["id"], work)
        if action:
            await asyncio.to_thread(
                state.store.audit, f"api:{t['name']}", action, "applied",
                what[:255], actor_ip=client_addr(request),
                detail=f"over the API: {what}"[:2000])
        until = time.monotonic() + app.state.api.get("wait", 10)
        while not job.done.is_set() and time.monotonic() < until:
            if await request.is_disconnected():
                job.cancel.set()
                break
            await asyncio.sleep(0.05)
        return job_answer(request, job)

    def job_answer(request: Request, job: Job) -> Response:
        if not job.done.is_set():
            return JSONResponse(
                {"job": job.id, "done": False}, 202, {
                    "Location": f"{cfg.root_path}{PREFIX}jobs/{job.id}",
                    "Retry-After": "2"})
        if job.error == "too_long":
            raise ApiError(422, "too_long", f"Given up after {long.MAX_S:g} "
                           "seconds: ask for a shorter range.")
        code, _, text = job.error.partition(":")
        if text:
            raise ApiError(422, code, text)
        if job.error or job.result is None:
            raise ApiError(500, "failed", "The query failed. The server's "
                           "journal says why.")
        return answer(request, job.result)

    @app.get(PREFIX + "jobs/{job_id}")
    async def v1_job(request: Request, job_id: str):
        t = await token_of(request)
        params(request)
        return job_answer(request, long.get(t["id"], job_id))

    @app.delete(PREFIX + "jobs/{job_id}")
    async def v1_job_cancel(request: Request, job_id: str):
        t = await token_of(request)
        long.get(t["id"], job_id).cancel.set()
        return Response(status_code=204)

    def query(ip: str, domain: str, t0: int, t1: int):
        try:
            return search.make_query(ip, domain, t0, t1)
        except search.BadQuery as exc:
            raise ApiError(422, "query", exc.msg["en"]) from None

    def notes(res: dict) -> list[str]:
        return [i18n.pick(n) for n in [*(res.get("notes") or []),
                                       *(res.get("warnings") or [])]]

    @app.get(PREFIX + "logs/search")
    async def v1_logs(request: Request):
        t = await token_of(request, "logs")
        got = params(request, "ip", "domain", "start", "end", "kind",
                     "failed", "cursor", "limit")
        t0, t1 = span(got)
        q = query(got.get("ip", ""), got.get("domain", ""), t0, t1)
        if not q.ip and not q.domain:
            raise ApiError(422, "query", "Give an ip, a domain, or both.")
        if not q.ip and t1 - t0 > search.MAX_DOMAIN_ROWS_S:
            raise ApiError(422, "range", "With a domain and no ip, at most "
                           "24 hours at once.")
        f = views.Filters(
            kind=one_of(got, "kind", ("dns", "conn"), "all"),
            failed=one_of(got, "failed", ("true", "false"), "false")
            == "true")
        at = uncursor(got["cursor"]) if got.get("cursor") else {}
        try:
            page = search.Paging.of(at)
        except search.BadQuery as exc:
            raise ApiError(422, "query", exc.msg["en"]) from None
        page.size = number(got, "limit", search.PAGE, search.PAGE)

        def work(stop: Callable[[], bool]) -> dict:
            res = logs.rows(cfg, q, f, stop, paging=page)
            return {"start": iso(t0), "end": iso(t1),
                    "rows": [log_row(r) for r in res["rows"]],
                    "total": res["total"], "next": cursor(res["next"]),
                    "notes": notes(res)}
        what = "rows " + logs.say(q, f) + (
            f", rows from {page.offset}" if page.offset else "")
        return await wait_for(request, t, work, "logs:search", what)

    @app.get(PREFIX + "logs/complaint")
    async def v1_complaint(request: Request):
        t = await token_of(request, "logs")
        got = params(request, "ip", "at", "window_s", "site")
        if not got.get("ip") or not got.get("at"):
            raise ApiError(422, "query", "Both ip and at are needed.")
        at = when(got["at"])
        window = one_of(got, "window_s", views.COMPLAINT_WINDOWS,
                        views.COMPLAINT_WINDOW_S)
        q = query(got["ip"], got.get("site", ""), at - window,
                  at + window + 1)

        def work(stop: Callable[[], bool]) -> dict:
            res = logs.complaint(cfg, q.ip, at, window, q.domain, stop)
            return {"ip": q.ip, "at": iso(at), "window_s": window,
                    "site": q.domain,
                    "findings": [{"level": x["level"], "code": x["code"],
                                  "text": i18n.pick(x["text"]),
                                  "fix": i18n.pick(x.get("fix"))}
                                 for x in res["findings"]],
                    "totals": {"dns": res["totals"]["dns"],
                               "conns": res["totals"]["conn"],
                               "failed": res["totals"]["failed"]},
                    "rows": [log_row(r) for r in res["rows"]],
                    "rows_total": res["rows_total"], "notes": notes(res)}
        return await wait_for(request, t, work, "logs:search",
                              logs.say_complaint(q, at, window))

    # -- the domain list, for a server that compares its own with it ----
    @app.get(PREFIX + "domains")
    async def v1_domains(request: Request):
        await token_of(request, "domains:read")
        params(request)

        def make() -> dict:
            with open(cfg.domains, "rb") as fh:
                raw = fh.read()
            pf = dom.parse(cfg.domains)
            return {"sha256": hashlib.sha256(raw).hexdigest(),
                    "names": len(set(pf.active)),
                    "text": raw.decode("utf-8", "replace")}
        try:
            return await quick(request, "domains", make)
        except OSError:
            raise ApiError(500, "failed", "The list cannot be read."
                           ) from None

    @app.get(PREFIX + "openapi.json")
    async def v1_openapi(request: Request):
        await token_of(request)
        params(request)
        return answer(request, apidoc.document(cfg.root_path), 3600)

    return gate
