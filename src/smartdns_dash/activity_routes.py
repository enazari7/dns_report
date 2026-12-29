"""The Logs place's routes (1.8.0): the activity log in the panel.

Who sees what, checked here and not in the page:

    operator   everything: the header, every search, the export, the
               settings, recording on and off, an archived day's file
    support    the header and every search; the export unless an admin has
               switched that off (choices.py)
    logs       the header, every search and the export: the log and
               nothing else of the dashboard (app.require_session)
    viewer     nothing; refused, and the refusal is in the audit log

Every search, export, download and change is in the audit log with who did
it and what was asked, so History shows who looked at what. What is read is
read by the functions of activity/reads.py.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse

from . import bodylimit, i18n, names_api, settings, users
from .activity import (
    collector,
    compare,
    control,
    overview,
    reads,
    search,
    store,
    views,
)
from .config import Config
from .i18n import M
from .state import AppState

NOT_YOURS = M("A viewer cannot see the activity log.",
              "کاربر فقط مشاهده نمی‌تواند گزارش فعالیت را ببیند.")
OPERATOR_ONLY = M("Only an admin can change how the log is kept.",
                  "فقط مدیر می‌تواند نحوهٔ نگه‌داری لاگ را عوض کند.")
NO_EXPORT = M("An admin has switched the CSV off for support.",
              "مدیر خروجی CSV را برای پشتیبانی خاموش کرده است.")
# What a search or an export, and the settings, have in their bodies.
ASKED = {"view": str, "ip": str, "domain": str, "at": str, "window": int,
         "range": str, "from": str, "to": str, "filters": dict, "user": str}
LIMITS = {**dict.fromkeys(("hot_days", "keep_days", "max_gb", "max_share"),
                          bodylimit.NUMBER), "at_limit": str}


def register(app: FastAPI, cfg: Config, state: AppState,
             session_of: Callable[[Request], dict | None],
             actor: Callable[[dict, Request], tuple],
             require_csrf: Callable[[Request, dict], None],
             without_access: Callable[[str], str]) -> None:
    """`without_access`: a text without who may open the dashboard."""
    jobs = search.Jobs(cfg.activity_dir)
    base = cfg.activity_dir

    async def refuse(sess: dict, request: Request, why: str,
                     detail: M) -> None:
        who, ip = actor(sess, request)
        path = request.scope["path"].removeprefix(cfg.root_path)
        await asyncio.to_thread(
            state.store.audit, who, "logs", "refused",
            path.removeprefix("/api/")[:255], actor_ip=ip,
            detail=f"{sess.get('r') or 'operator'} account: {why}")
        raise HTTPException(403, detail)

    async def reader(request: Request) -> dict:
        sess = session_of(request)
        if not sess:
            raise HTTPException(401, "not authenticated")
        if sess.get("r") == "viewer":
            await refuse(sess, request, "the read-only account does not see "
                         "the activity log", NOT_YOURS)
        return sess

    async def operator(request: Request) -> dict:
        sess = await reader(request)
        if sess.get("r") in users.READS_THE_LOG:
            await refuse(sess, request, "only the operator changes how the "
                         "log is kept", OPERATOR_ONLY)
        return sess

    async def audit(sess: dict, request: Request, action: str, target: str,
                    detail: str, outcome: str = "applied", **kw) -> None:
        who, ip = actor(sess, request)
        await asyncio.to_thread(state.store.audit, who, action, outcome,
                                target[:255], actor_ip=ip,
                                detail=detail[:2000], **kw)

    async def body_of(sess: dict, request: Request, action: str, /,
                      **kinds) -> dict:
        """bodylimit.body_of; what it refuses is written down."""
        try:
            return await bodylimit.body_of(request, **kinds)
        except HTTPException as exc:
            await audit(sess, request, action, "", i18n.pick(exc.detail),
                        "refused")
            raise

    # -- the header ----------------------------------------------------
    def updates() -> list[dict]:
        return state.store.audit_log(limit=1000, action="update")

    @app.get("/api/activity/header")
    async def logs_header(sess: dict = Depends(reader)):
        role = sess.get("r") or "operator"
        h = await asyncio.to_thread(lambda: reads.header(
            cfg, updates() if role == "operator" else None))
        h["role"] = role
        h["export"] = role != "support" or state.choices.support_export()
        h["names"] = await asyncio.to_thread(names_api.brief, state.names,
                                             role)
        if role != "operator":
            # Said on every page; the operator's has it from its status.
            w = await asyncio.to_thread(state.planned.now)
            h["planned"] = w and {"until": w["until"],
                                  "reason": without_access(w["reason"])}
            # What the recorder lost is the operator's to act on.
            h.pop("losses", None)
            h["problems"] = [p for p in h["problems"]
                             if p["code"] != "drops"]
        return h

    @app.post("/api/activity/notice/gap")
    async def logs_gap_seen(request: Request,
                            sess: dict = Depends(operator)):
        """The notice about days that may miss rows: "Got it", for this
        server, for good."""
        require_csrf(request, sess)
        action = "activity:gap-notice"
        if collector.read_notes(cfg).get("gap_dismissed"):
            await refused_change(sess, request, action, "dismissed", M(
                "The notice was dismissed already.",
                "این اعلان پیش‌تر کنار گذاشته شده."))
        who, _ip = actor(sess, request)

        def note() -> None:
            notes = collector.read_notes(cfg)
            notes["gap_dismissed"] = {"by": who or "?", "ts": time.time()}
            store.ensure_dirs(base)
            collector.write_notes(cfg, notes)
        await asyncio.to_thread(note)
        await audit(sess, request, action, "dismissed",
                    "the notice that days recorded before this server ran "
                    "1.9.0 may miss rows was dismissed for this server")
        return {"ok": True}

    now_view, seen_now = overview.Now(cfg), set()

    @app.get("/api/activity/now")
    async def logs_now(request: Request, sess: dict = Depends(reader)):
        """Before any search. In the audit log once a day for each sign-in:
        the page asks again by itself."""
        who = (sess.get("jti", ""), store.day_of(time.time()))
        if who not in seen_now:
            seen_now.difference_update(
                [w for w in seen_now if w[1] != who[1]])
            seen_now.add(who)
            await audit(sess, request, "logs:now", "today",
                        "today's busiest addresses and names, and the "
                        "newest rows")
        return await asyncio.to_thread(lambda: now_view.view(whom(sess)))

    # -- searching -----------------------------------------------------
    def of_user(sess: dict, body: dict) -> reads.Whose | None:
        """The addresses of the user that a search is for; blocking."""
        view, user = body.get("view"), body.get("user") or ""
        if view == "complaint" and user:
            at, _ = reads._asked_complaint(body)
            # With the hours around it, and what was on since the day before.
            t0, t1 = at - 43200 - store.LONG_S, at + 43200
        elif view == "user":
            t0, t1 = reads.time_range(body, time.time())
        else:
            return None
        return names_api.whose(state.names, sess.get("r") or "operator",
                               user, t0, t1)

    def whom(sess: dict) -> views.Whom | None:
        return names_api.whom(state.names, sess.get("r") or "operator")

    others = compare.everybody_else(
        state.store, cfg.history_retention_days, time.time)

    @app.post("/api/activity/search")
    async def logs_search(request: Request, sess: dict = Depends(reader)):
        require_csrf(request, sess)
        body = await body_of(sess, request, "logs:search", **ASKED, site=str,
                             archive=bool, offset=int, after=str, back=list)
        try:
            p = reads.plan(
                cfg, body, whose=await asyncio.to_thread(of_user, sess, body),
                whom=await asyncio.to_thread(whom, sess), others=others)
        except search.BadQuery as exc:
            raise HTTPException(400, exc.msg) from None
        job = jobs.run(sess.get("jti", ""), p.query, p.work)
        await audit(sess, request, "logs:search", p.what, "search " + p.what)
        for _ in range(20):          # a search of fast days is done by now
            if job.done:
                break
            await asyncio.sleep(0.05)
        return job.public()

    @app.get("/api/activity/jobs/{job_id}")
    async def logs_job(job_id: str, sess: dict = Depends(reader)):
        job = jobs.get(sess.get("jti", ""), job_id)
        if job is None:
            raise HTTPException(404, M("No such search (it may have expired).",
                                       "چنین جست‌وجویی نیست (شاید منقضی شده)."))
        return job.public()

    @app.post("/api/activity/jobs/{job_id}/cancel")
    async def logs_cancel(job_id: str, request: Request,
                          sess: dict = Depends(reader)):
        require_csrf(request, sess)
        job = jobs.get(sess.get("jti", ""), job_id)
        if job:
            job.cancel.set()
        return {"ok": bool(job)}

    @app.post("/api/activity/export")
    async def logs_export(request: Request, sess: dict = Depends(reader)):
        """CSV of exactly what the search shows, with its filters."""
        require_csrf(request, sess)
        body = await body_of(sess, request, "logs:export", **ASKED)
        role = sess.get("r") or "operator"
        if role == "support" and not await asyncio.to_thread(
                state.choices.support_export):
            await refuse(sess, request, "the CSV is switched off for support",
                         NO_EXPORT)
        try:
            p = reads.plan_export(cfg, body, whose=await asyncio.to_thread(
                of_user, sess, body))
        except search.BadQuery as exc:
            raise HTTPException(400, exc.msg) from None
        what = p.what
        # Who asked is written down before anything is read: an export cut
        # short is in the audit log too.
        await audit(sess, request, "logs:export", what,
                    f"CSV export {what}: started", "started")
        # A job like a search: counted among the session's, at the lowest
        # priority, and stopped when the client goes away.
        exp = reads.export(cfg, jobs, sess.get("jti", ""), p,
                           names_api.column(state.names, role),
                           bool((await asyncio.to_thread(
                               names_api.brief, state.names, role) or {}
                               ).get("first")))

        async def stream():
            ended = False
            try:
                while True:
                    chunk = await asyncio.to_thread(exp.next)
                    if chunk is None:
                        ended = True
                        break
                    yield chunk
            finally:
                if not ended:
                    exp.stop()
                count = exp.count
                end = audit(sess, request, "logs:export", what,
                            f"CSV export {what}: {count['rows']} rows"
                            + (" (stopped at the limit)" if count["capped"]
                               else "")
                            + (f" (stopped by an error: {exp.error})"
                               if exp.error else " (cancelled)" if not ended
                               or exp.job.cancel.is_set() else "")
                            + "".join(f" ({w['en']})" for w in
                                      search.warnings(p.query)),
                            "failed" if exp.error else "applied")
                # Also when the stream was cancelled: the row is written.
                await asyncio.shield(asyncio.ensure_future(end))
        stamp = time.strftime("%Y%m%d-%H%M")
        return StreamingResponse(stream(), media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="logs-{stamp}.csv"',
            "Cache-Control": "no-store"})

    # -- settings (the operator) ---------------------------------------
    @app.get("/api/activity/settings")
    async def logs_settings(sess: dict = Depends(operator)):
        return await asyncio.to_thread(reads.settings_now, cfg)

    @app.post("/api/activity/settings/preview")
    async def logs_preview(request: Request, sess: dict = Depends(operator)):
        """What the settings would keep, and what they would delete now.
        Nothing is changed."""
        require_csrf(request, sess)
        body = await body_of(sess, request, "activity:settings", **LIMITS)
        try:
            pol = control.policy_from(body)
        except control.Refusal as exc:
            raise HTTPException(400, exc.msg) from None
        return await asyncio.to_thread(control.preview, cfg, pol)

    async def write(sess: dict, request: Request, ch: control.Change,
                    target: str) -> dict:
        """The change through the running service: a backup of the config,
        the audit entry with the diff, then the restart that applies it."""
        if state.trial.restart is None:
            raise control.Refusal(
                "This change needs a restart, which this process cannot do.",
                "این تغییر به راه‌اندازی دوباره نیاز دارد که این پردازه "
                "نمی‌تواند انجام دهد.")
        if busy := await asyncio.to_thread(state.updating):
            await audit(sess, request, ch.action, target, i18n.pick(busy),
                        "refused")
            raise HTTPException(409, busy)
        who, ip = actor(sess, request)
        before = [(s_, k, control.current(cfg, s_, k))
                  for s_, k, _ in ch.changes]
        diff = settings.describe(before, ch.changes)

        def work() -> str:
            with state.trial.lock:
                return state.trial.change(ch.changes, who or "?")
        backup = await asyncio.to_thread(work)
        await audit(sess, request, ch.action, target,
                    "; ".join([ch.detail, *ch.said]), diff=diff,
                    backup=os.path.basename(backup))
        return {"ok": True, "restarting": True, "detail": ch.detail}

    async def refused_change(sess: dict, request: Request, action: str,
                             target: str, msg) -> None:
        await audit(sess, request, action, target, i18n.pick(msg), "refused")
        raise HTTPException(400, msg)

    @app.post("/api/activity/switch")
    async def logs_switch(request: Request, sess: dict = Depends(operator)):
        """Recording on (after the capture self-test) or off (typed
        confirmation: the server's name)."""
        require_csrf(request, sess)
        body = await body_of(sess, request, "activity:switch", on=bool,
                             confirm=str)
        on = body.get("on")
        action = "activity:" + ("on" if on else "off")
        if not isinstance(on, bool):
            raise HTTPException(400, "on must be true or false")
        if on == cfg.activity_enabled:
            await refused_change(sess, request, action, base, M(
                "It is already " + ("on." if on else "off."),
                "همین حالا " + ("روشن" if on else "خاموش") + " است."))
        if not on and not control.confirmed(cfg, body.get("confirm")):
            await refused_change(sess, request, action, base,
                                 i18n.type_to_confirm(cfg.display_name))
        try:
            ch = await asyncio.to_thread(control.switch, cfg, on)
            return await write(sess, request, ch, base)
        except control.Refusal as exc:
            await refused_change(sess, request, action, base, exc.msg)
        except settings.SettingsError as exc:
            await refused_change(sess, request, action, base, exc.msg)

    @app.post("/api/activity/settings")
    async def logs_settings_save(request: Request,
                                 sess: dict = Depends(operator)):
        """How much is kept. When it deletes days at once, the server's name
        must be typed."""
        require_csrf(request, sess)
        action = "activity:settings"
        body = await body_of(sess, request, action, **LIMITS,
                             interfaces=(str, list), confirm=str)
        try:
            pol = control.policy_from(body)
            names = (control.interfaces_from(body.get("interfaces"))
                     if "interfaces" in body else None)
            ch = control.changes(cfg, pol, names)
            pv = await asyncio.to_thread(control.preview, cfg, pol)
            if pv["needs_confirm"]:
                if not control.confirmed(cfg, body.get("confirm")):
                    await refused_change(
                        sess, request, action, base,
                        i18n.type_to_confirm(cfg.display_name))
                ch.said.append(
                    f"deletes {len(pv['delete_now'])} days at once "
                    f"({', '.join(pv['delete_now'][:10])}"
                    + (", ..." if len(pv["delete_now"]) > 10 else "")
                    + f"; {pv['delete_bytes']} bytes)")
            return await write(sess, request, ch, base)
        except control.Refusal as exc:
            await refused_change(sess, request, action, base, exc.msg)
        except settings.SettingsError as exc:
            await refused_change(sess, request, action, base, exc.msg)

    @app.get("/api/activity/archive/{day}")
    async def logs_archive(day: str, request: Request,
                           sess: dict = Depends(operator)):
        """One archived day, as it is on the disk: gzip of tab-separated
        text. Fast days are not files to hand over; they are archived when
        they get old."""
        if not store.DAY_RE.match(day + ".tsv.gz"):
            raise HTTPException(400, "not a day")
        path = store.archive_path(base, day)
        if not os.path.isfile(path):
            await audit(sess, request, "logs:download", day,
                        "no archived file for this day", "refused")
            raise HTTPException(404, M("No archived file for that day.",
                                       "برای آن روز فایل بایگانی نیست."))
        await audit(sess, request, "logs:download", day,
                    f"archived day {day} downloaded "
                    f"({store.size_of(path)} bytes)")
        return FileResponse(path, media_type="application/gzip",
                            filename=f"activity-{day}.tsv.gz",
                            headers={"Cache-Control": "no-store"})
