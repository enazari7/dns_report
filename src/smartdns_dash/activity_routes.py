"""The Logs place's routes (1.8.0): the activity log in the panel.

Who sees what, checked here and not in the page:

    operator   everything: the header, every search, the export, the
               settings, recording on and off, an archived day's file
    logs       the header, every search and the export: the log and
               nothing else of the dashboard (app.require_session)
    viewer     nothing; refused, and the refusal is in the audit log

Every search, export, download and change is in the audit log with who did
it and what was asked, so History shows who looked at what.
"""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import Callable

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse

from . import bodylimit, i18n, settings
from .activity import collector, control, interfaces, overview, search, store, views
from .config import Config
from .i18n import M
from .sources import domains as dom
from .state import AppState

NOT_YOURS = M("The read-only account cannot see the activity log.",
              "حساب فقط‌خواندنی نمی‌تواند گزارش فعالیت را ببیند.")
OPERATOR_ONLY = M("Only the operator can change how the log is kept.",
                  "فقط اپراتور می‌تواند نحوهٔ نگه‌داری لاگ را عوض کند.")
RANGES = ("1h", "today", "yesterday", "7d", "30d", "custom")
VIEWS = ("ip", "domain", "slice", "rows", "complaint")
# What a search or an export, and the settings, have in their bodies.
ASKED = {"view": str, "ip": str, "domain": str, "at": str, "window": int,
         "range": str, "from": str, "to": str, "filters": dict}
LIMITS = {**dict.fromkeys(("hot_days", "keep_days", "max_gb", "max_share"),
                          bodylimit.NUMBER), "at_limit": str}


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


def midnight(now: float, days_back: int = 0) -> int:
    t = time.localtime(now)
    return int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday - days_back, 0, 0,
                            0, 0, 0, -1)))


def time_range(body: dict, now: float) -> tuple[int, int]:
    """The range a search asks for, by name or from-to, in the server's
    time: 'today' is the server's today, not the browser's."""
    r = body.get("range") or "today"
    if r not in RANGES:
        raise search.BadQuery("Unknown time range.", "بازهٔ زمانی ناشناخته.")
    end = int(now) + 60
    if r == "1h":
        return int(now) - 3600, end
    if r == "today":
        return midnight(now), end
    if r == "yesterday":
        return midnight(now, 1), midnight(now)
    if r == "7d":
        return midnight(now, 6), end
    if r == "30d":
        return midnight(now, 29), end
    t1 = parse_local(body.get("to")) if body.get("to") else end
    t0 = parse_local(body.get("from")) if body.get("from") else t1 - 86400
    return t0, t1


def register(app: FastAPI, cfg: Config, state: AppState,
             session_of: Callable[[Request], dict | None],
             actor: Callable[[dict, Request], tuple],
             require_csrf: Callable[[Request, dict], None]) -> None:
    jobs = search.Jobs(cfg.activity_dir)
    base = cfg.activity_dir

    async def refuse(sess: dict, request: Request, why: str,
                     detail: M) -> None:
        who, ip = actor(sess, request)
        path = request.url.path.removeprefix(cfg.root_path)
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
        if sess.get("r") == "logs":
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

    def listed() -> Callable[[str], bool]:
        pf = dom.parse(cfg.domains)
        active = frozenset(pf.active) if not pf.error else frozenset()

        def test(name: str) -> bool:
            parts = name.split(".")
            return any(".".join(parts[i:]) in active
                       for i in range(len(parts)))
        return test

    # -- the header ----------------------------------------------------
    def updates() -> list[dict]:
        return state.store.audit_log(limit=1000, action="update")

    @app.get("/api/activity/header")
    async def logs_header(sess: dict = Depends(reader)):
        h = await asyncio.to_thread(overview.header, cfg)
        h["role"] = sess.get("r") or "operator"
        h["notice"] = i18n.ACTIVITY_NOTICE
        h["limits"] = {"page": search.PAGE, "all_hours": search.MAX_ALL_HOURS,
                       "export": search.EXPORT_MAX,
                       "windows": list(views.COMPLAINT_WINDOWS)}
        h["local_now"] = time.strftime("%Y-%m-%dT%H:%M")
        if h["role"] == "operator":
            h["gap"] = await asyncio.to_thread(
                lambda: overview.gap_notice(cfg, updates()))
        else:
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
        return await asyncio.to_thread(now_view.view)

    # -- searching -----------------------------------------------------
    def plan_search(body: dict, now: float) -> tuple[str, store.Query,
                                                    Callable, str]:
        """(view, query, work, what the audit log says)."""
        view = body.get("view")
        if view not in VIEWS:
            raise search.BadQuery("Unknown view.", "نمای ناشناخته.")
        f = views.Filters.of(body.get("filters"))
        paging = search.Paging.of(body)
        offset = paging.offset
        ip, domain = str(body.get("ip") or ""), str(body.get("domain") or "")
        if view == "complaint":
            at = parse_local(str(body.get("at") or ""))
            window = body.get("window") if body.get("window") in \
                views.COMPLAINT_WINDOWS else views.COMPLAINT_WINDOW_S
            site = str(body.get("site") or "")[:253]
            q = search.make_query(ip, site, at - window, at + window + 1)
            if not q.ip:
                raise search.BadQuery("A complaint needs the address.",
                                      "برای شکایت آدرس لازم است.")
            test = listed()
            return view, q, lambda c, p: views.complaint(
                base, q.ip, at, window, q.domain, test, c, p,
                overview.gaps_in(overview.log_gaps(cfg), q.t0, q.t1)), (
                f"complaint ip={q.ip} at={search._local(at)} "
                f"+-{window // 60} min" + (f" site={q.domain}" if q.domain
                                           else ""))
        t0, t1 = time_range(body, now)
        q = search.make_query(ip, domain, t0, t1)
        if view == "ip" and not q.ip:
            raise search.BadQuery("An address profile needs the address.",
                                  "نمای آدرس به آدرس نیاز دارد.")
        if view == "domain" and not q.domain:
            raise search.BadQuery("A domain profile needs the domain.",
                                  "نمای دامنه به دامنه نیاز دارد.")
        what = (f"{view} ip={q.ip or '*'} domain={q.domain or '*'} "
                f"from={search._local(q.t0)} to={search._local(q.t1)} "
                f"{f.describe()}")
        if view == "ip":
            return view, q, lambda c, p: views.ip_profile(base, q, f, c, p), \
                what
        if view == "domain":
            arch = body.get("archive") is True
            # The range asked for: the timeline is drawn over all of it.
            return view, q, lambda c, p: {**views.domain_profile(
                base, q, f, c, p, arch), "t0": q.t0, "t1": q.t1}, what + (
                    " with archive" if arch else "")

        def with_gaps(rows: Callable[[], dict]) -> dict:
            """What of the range is not in the log, or not yet, is a note."""
            gaps = overview.gaps_in(overview.log_gaps(cfg), q.t0, q.t1)
            res = rows()
            return {**res, "notes": [
                *(M(*(f"{g.text[x]} {g.fix[x]}" for x in ("en", "fa")))
                  for g in gaps), *(res.get("notes") or [])]}
        if view == "slice":
            return view, q, lambda c, p: with_gaps(lambda: views.time_slice(
                base, q, f, c, p, paging)), what
        keep = None if f == views.Filters() else f.keep
        return view, q, lambda c, p: with_gaps(lambda: {
            "view": "rows", **search.search(base, q, paging, c, p, keep)}), \
            what + (f", rows from {offset}" if offset else "")

    @app.post("/api/activity/search")
    async def logs_search(request: Request, sess: dict = Depends(reader)):
        require_csrf(request, sess)
        body = await body_of(sess, request, "logs:search", **ASKED, site=str,
                             archive=bool, offset=int, after=str, back=list)
        try:
            view, q, work, what = plan_search(body, time.time())
        except search.BadQuery as exc:
            raise HTTPException(400, exc.msg) from None
        job = jobs.run(sess.get("jti", ""), q, work)
        await audit(sess, request, "logs:search", what, "search " + what)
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
        try:
            if body.get("view") == "complaint":
                at = parse_local(str(body.get("at") or ""))
                window = body.get("window") if body.get("window") in \
                    views.COMPLAINT_WINDOWS else views.COMPLAINT_WINDOW_S
                q = search.make_query(str(body.get("ip") or ""), "",
                                      at - window, at + window + 1)
                # The page's rows, all of them: no filters there.
                q = views.complaint_window(at, window, q.ip)
                body = {**body, "filters": None}
            else:
                t0, t1 = time_range(body, time.time())
                q = search.make_query(str(body.get("ip") or ""),
                                      str(body.get("domain") or ""), t0, t1)
        except search.BadQuery as exc:
            raise HTTPException(400, exc.msg) from None
        f = views.Filters.of(body.get("filters"))
        what = (f"ip={q.ip or '*'} domain={q.domain or '*'} "
                f"from={search._local(q.t0)} to={search._local(q.t1)} "
                f"{f.describe()}")
        # Who asked is written down before anything is read: an export cut
        # short is in the audit log too.
        await audit(sess, request, "logs:export", what,
                    f"CSV export {what}: started", "started")
        # A job like a search: counted among the session's, at the lowest
        # priority, and stopped when the client goes away.
        exp = search.Export(jobs, sess.get("jti", ""), base, q, f.keep)

        async def stream():
            ended = False
            try:
                while True:
                    chunk = await asyncio.to_thread(exp.next)
                    if chunk is None:
                        ended = True
                        if exp.error:
                            yield ("# stopped: the log could not be read to "
                                   f"the end ({exp.error}); there may be "
                                   "more rows\n")
                        elif exp.job.cancel.is_set():
                            yield "# stopped before the end: cancelled\n"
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
                                      search.warnings(q)),
                            "failed" if exp.error else "applied")
                # Also when the stream was cancelled: the row is written.
                await asyncio.shield(asyncio.ensure_future(end))
        stamp = time.strftime("%Y%m%d-%H%M")
        return StreamingResponse(stream(), media_type="text/csv", headers={
            "Content-Disposition": f'attachment; filename="logs-{stamp}.csv"',
            "Cache-Control": "no-store"})

    # -- settings (the operator) ---------------------------------------
    def settings_now() -> dict:
        have = store.days(base) if os.path.isdir(base) else {}
        today = store.day_of(time.time())
        total, free = overview._disk(base)
        pol = overview.Policy.of(cfg)
        p = overview.plan(have, today, pol, total)
        st = collector.read_status(cfg) or {}
        if st.get("state") == "recording" and st.get("interfaces"):
            # What the recorder uses now, rather than a new guess.
            found = {**st["interfaces"], "error": ""}
        else:
            choice = interfaces.find(cfg)
            found = {**choice.as_dict(), "error": choice.error}
        return {
            "enabled": cfg.activity_enabled,
            "policy": {"hot_days": pol.hot_days, "keep_days": pol.keep_days,
                       "max_gb": pol.max_gb, "max_share": pol.max_share,
                       "at_limit": pol.at_limit},
            "interfaces": cfg.activity_interfaces,
            "found": found,
            "disk": {"total": total, "free": free,
                     "used": sum(e["bytes"] for e in have.values())},
            "plan": p,
            "days": [{"day": d, **e} for d, e in sorted(have.items(),
                                                       reverse=True)],
            "status": {k: v for k, v in st.items()
                       if k in ("state", "updated", "error")},
        }

    @app.get("/api/activity/settings")
    async def logs_settings(sess: dict = Depends(operator)):
        return await asyncio.to_thread(settings_now)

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
