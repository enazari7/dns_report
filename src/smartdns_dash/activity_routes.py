"""The activity log's routes, for the `logs` account and nobody else.

The operator and the viewer get 403 here, and the logs account gets 403
everywhere else (app.require_session). Every search and every export is in
the audit log with what was searched for and how many rows it found, so the
operator sees who looked at what.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import StreamingResponse

from . import i18n
from .activity import collector, search, store
from .config import Config
from .i18n import M
from .state import AppState

NOT_YOURS = M("Only the logs account can see the activity log.",
              "فقط حساب «گزارش‌ها» می‌تواند گزارش فعالیت را ببیند.")
OFF = M("The activity log is off on this server. Root switches it on with: "
        "smartdns-dashboard activity on",
        "گزارش فعالیت روی این سرور خاموش است. root آن را با این فرمان روشن "
        "می‌کند: smartdns-dashboard activity on")


def parse_local(value: str) -> int:
    """`YYYY-MM-DDTHH:MM` in the server's time zone -> seconds."""
    value = (value or "").strip().replace(" ", "T")
    for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return int(time.mktime(time.strptime(value, fmt)))
        except ValueError:
            continue
    raise search.BadQuery("A time is not in the form 2026-12-05 14:20.",
                          "زمان به شکل 2026-12-05 14:20 نیست.")


def register(app: FastAPI, cfg: Config, state: AppState,
             session_of: Callable[[Request], dict | None],
             actor: Callable[[dict, Request], tuple],
             require_csrf: Callable[[Request, dict], None]) -> None:
    jobs = search.Jobs(cfg.activity_dir)

    async def require_logs(request: Request) -> dict:
        sess = session_of(request)
        if not sess:
            raise HTTPException(401, "not authenticated")
        if sess.get("r") != "logs":
            who, ip = actor(sess, request)
            path = request.url.path.removeprefix(cfg.root_path)
            await asyncio.to_thread(
                state.store.audit, who, "activity", "refused",
                path.removeprefix("/api/")[:255], actor_ip=ip,
                detail=f"{sess.get('r') or '?'} account: the activity log "
                       "is for the logs account only")
            raise HTTPException(403, NOT_YOURS)
        return sess

    def query_of(body: dict) -> store.Query:
        t1 = parse_local(body.get("to")) if body.get("to") else int(
            time.time()) + 60
        t0 = parse_local(body.get("from")) if body.get("from") else t1 - 86400
        return search.make_query(str(body.get("ip") or ""),
                                 str(body.get("domain") or ""), t0, t1)

    def describe(q: store.Query) -> str:
        return (f"ip={q.ip or '*'} domain={q.domain or '*'} "
                f"from={search._local(q.t0)} to={search._local(q.t1)}")

    @app.get("/api/activity/status")
    async def activity_status(sess: dict = Depends(require_logs)):
        def read() -> dict:
            have = store.days(cfg.activity_dir) if search.available(
                cfg.activity_dir) else {}
            st = collector.read_status(cfg)
            return {
                "enabled": cfg.activity_enabled,
                "hot_days": cfg.activity_hot_days,
                "keep_days": cfg.activity_keep_days,
                "days": [{"day": d, **e} for d, e in sorted(have.items())],
                "collector": {k: st.get(k) for k in (
                    "state", "updated", "dropped", "not_kept", "disk")}
                if st else None,
                "timezone": time.strftime("%Z"),
                # The page's defaults, in the server's time, not the
                # browser's.
                "now": time.strftime("%Y-%m-%dT%H:%M"),
                "day_ago": time.strftime("%Y-%m-%dT%H:%M", time.localtime(
                    time.time() - 86400)),
                "notice": i18n.ACTIVITY_NOTICE,
                "limits": {"page": search.PAGE,
                           "all_hours": search.MAX_ALL_HOURS,
                           "export": search.EXPORT_MAX},
                "off": None if cfg.activity_enabled else OFF,
            }
        return await asyncio.to_thread(read)

    @app.post("/api/activity/search")
    async def activity_search(request: Request,
                              sess: dict = Depends(require_logs)):
        require_csrf(request, sess)
        body = await request.json()
        who, ip = actor(sess, request)
        try:
            q = query_of(body if isinstance(body, dict) else {})
        except search.BadQuery as exc:
            raise HTTPException(400, exc.msg) from None
        offset = body.get("offset") or 0
        if not isinstance(offset, int) or offset < 0:
            offset = 0
        job = jobs.start(sess.get("jti", ""), q, offset)
        await asyncio.to_thread(
            state.store.audit, who, "activity:search", "applied",
            describe(q)[:255], actor_ip=ip,
            detail=f"search {describe(q)}"
                   + (f", rows from {offset}" if offset else ""))
        # A search of hot days is usually done by now.
        for _ in range(20):
            if job.done:
                break
            await asyncio.sleep(0.05)
        return job.public()

    @app.get("/api/activity/jobs/{job_id}")
    async def activity_job(job_id: str, sess: dict = Depends(require_logs)):
        job = jobs.get(sess.get("jti", ""), job_id)
        if job is None:
            raise HTTPException(404, M("No such search (it may have expired).",
                                       "چنین جست‌وجویی نیست (شاید منقضی شده)."))
        return job.public()

    @app.post("/api/activity/jobs/{job_id}/cancel")
    async def activity_cancel(job_id: str, request: Request,
                              sess: dict = Depends(require_logs)):
        require_csrf(request, sess)
        job = jobs.get(sess.get("jti", ""), job_id)
        if job:
            job.cancel.set()
        return {"ok": bool(job)}

    @app.post("/api/activity/export")
    async def activity_export(request: Request,
                              sess: dict = Depends(require_logs)):
        require_csrf(request, sess)
        body = await request.json()
        who, ip = actor(sess, request)
        try:
            q = query_of(body if isinstance(body, dict) else {})
        except search.BadQuery as exc:
            raise HTTPException(400, exc.msg) from None
        lines, count = search.csv_lines(cfg.activity_dir, q)
        done = asyncio.Event()

        async def stream():
            try:
                it = iter(lines)
                while True:
                    chunk = await asyncio.to_thread(next, it, None)
                    if chunk is None:
                        break
                    yield chunk
            finally:
                done.set()
                await asyncio.to_thread(
                    state.store.audit, who, "activity:export", "applied",
                    describe(q)[:255], actor_ip=ip,
                    detail=f"CSV export {describe(q)}: {count['rows']} rows"
                           + (" (stopped at the limit)" if count["capped"]
                              else ""))
        stamp = time.strftime("%Y%m%d-%H%M")
        return StreamingResponse(stream(), media_type="text/csv", headers={
            "Content-Disposition":
                f'attachment; filename="activity-{stamp}.csv"',
            "Cache-Control": "no-store"})

