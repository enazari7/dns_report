"""The Logs of both servers: every view of a search, the CSV, and what is
there before a search.

The times of the other server's rows are put right where they are read (its
clock against that of the page's server; an answer has only its minute), so
that the rows of both are one list in time order, page by page. Whose a row is
was judged by the clock that wrote it, as on that server alone.

    rows, totals, names    added
    addresses, users       each once
    "only this user, or    the user's connections of both against everybody
    everybody?"            else's of both
"""

from __future__ import annotations

import heapq
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator

from ... import i18n, names_api
from ...activity import compare, overview, reads, search, store, views
from ...activity.store import Query
from ...bodylimit import refused_kind
from ...i18n import M, Msg
from ..questions import LOGS, LONG, Ctx, Part, Question
from ..together import number, server
from .history import joined_found

DAY = 86400
DEAR_S = 31 * DAY
ROWS_A_PIECE = 4000
SOMEBODY_ELSE = M("There that text is another user, who is left out.",
                  "آنجا این متن کاربر دیگری است که حساب نشده.")
KINDS = {"view": str, "ip": str, "domain": str, "at": (str, int),
         "window": int, "range": str, "from": str, "to": str, "t0": int,
         "t1": int, "filters": dict, "user": str, "site": str,
         "archive": bool, "offset": int, "after": str, "back": list}


# -- what is asked -----------------------------------------------------------------

def _of_our_time(*times: int) -> None:
    if not all(0 <= t < 2**33 for t in times):
        raise search.BadQuery("There is no such time.",
                              "چنین زمانی نیست.")


def _clean(body: dict) -> dict:
    """As /api/activity/search takes it, with its times as seconds. Of what
    this gives it gives the same again: the page asks with it for the rest."""
    refused_kind(body, KINDS)
    now, view = time.time(), body.get("view")
    if view not in reads.VIEWS:
        raise search.BadQuery("Unknown view.", "نمای ناشناخته.")
    f = views.Filters.of(body.get("filters"))
    user = (body.get("user") or "").strip()[:200] \
        if view in ("complaint", "user") else ""
    out: dict = {"view": view, "user": user, "filters": {
        "kind": f.kind, "side": f.side, "failed": f.failed,
        "no_name": f.no_name}}
    if body.get("ahead") is not None:       # as the first page had it
        out["ahead"] = int(number(body["ahead"], 0, -DAY, DAY))
    if view == "complaint":
        at = body.get("at")
        at = at if isinstance(at, int) else reads.parse_local(at or "")
        window = body.get("window")
        if window not in views.COMPLAINT_WINDOWS:
            window = views.COMPLAINT_WINDOW_S
        _of_our_time(at)
        q = search.make_query(
            "" if user else body.get("ip") or "",
            (body.get("site") or body.get("domain") or "")[:253],
            at - window, at + window + 1)
        if not q.ip and not user:
            raise search.BadQuery("A complaint needs the address.",
                                  "برای شکایت آدرس لازم است.")
        return {**out, "at": at, "window": window, "ip": q.ip,
                "site": q.domain}
    if isinstance(body.get("t0"), int) and isinstance(body.get("t1"), int):
        t0, t1 = body["t0"], body["t1"]
    else:
        t0, t1 = reads.time_range(body, now)
    _of_our_time(t0, t1)
    ip, domain = body.get("ip") or "", body.get("domain") or ""
    if view == "user":
        if not user:
            raise search.BadQuery("Unknown view.", "نمای ناشناخته.")
        q = search.make_query("", domain or "example.com", t0, t1)
        ip, domain = "", q.domain if domain else ""
    else:
        q = search.make_query(ip, domain, t0, t1)
        ip, domain = q.ip, q.domain
        if view == "ip" and not ip:
            raise search.BadQuery("An address profile needs the address.",
                                  "نمای آدرس به آدرس نیاز دارد.")
        if view == "domain" and not domain:
            raise search.BadQuery("A domain profile needs the domain.",
                                  "نمای دامنه به دامنه نیاز دارد.")
    p = search.Paging.of(body)
    return {**out, "t0": q.t0, "t1": q.t1, "ip": ip, "domain": domain,
            "archive": view == "domain" and body.get("archive") is True,
            "offset": p.offset, "after": p.after, "back": p.back}


def _times(ctx: Ctx, body: dict) -> tuple[int, int]:
    """The time that names are wanted of."""
    if body["view"] == "complaint":
        t0, t1 = body["at"] - DAY // 2 - store.LONG_S, body["at"] + DAY // 2
    else:
        t0, t1 = body["t0"] - 2 * DAY, body["t1"]
    return t0, min(t1, int(ctx.now))


def _dear(body: dict) -> bool:
    return body["view"] != "complaint" and (
        body["archive"] or body["t1"] - body["t0"] > DEAR_S)


def _says(ctx: Ctx, body: dict) -> str:
    f = views.Filters.of(body["filters"])
    whose = _whose(ctx, body) if body["user"] else None
    if body["user"] and not isinstance(whose, reads.Whose):
        return f"{body['view']} of a user who is not known here"
    if body["view"] == "complaint":
        w = body["window"]
        q = search.make_query(body["ip"], body["site"], body["at"] - w,
                              body["at"] + w + 1)
        return reads.say_complaint(q, body["at"], w, whose)
    q = Query(body["t0"], body["t1"], body["ip"], body["domain"])
    what = f"{whose.say()} {reads.say(q, f)}" if whose else \
        f"{body['view']} {reads.say(q, f)}"
    return what + (" with archive" if body["archive"] else "") + (
        f", rows from {body['offset']}" if body["offset"] else "")


def _whose(ctx: Ctx, body: dict) -> reads.Whose | dict | None:
    """The user's addresses; or why there is no such user, in words."""
    if not body["user"]:
        return None
    s = round(ctx.ahead)
    if body["view"] == "complaint":
        t0, t1 = body["at"] - DAY // 2 - store.LONG_S, body["at"] + DAY // 2
    else:
        t0, t1 = body["t0"], body["t1"]
    try:
        return names_api.whose(ctx.names, ctx.role, body["user"], t0 + s,
                               t1 + s)
    except search.BadQuery as exc:
        return exc.msg


# -- clocks ------------------------------------------------------------------------

class _Clock:
    """The times of this server's log as those of the page's server."""

    def __init__(self, ahead: float):
        self.s = round(ahead)
        self.m = int((self.s + 30) // 60 * 60)

    def row(self, r: dict) -> dict:
        if not self.s:
            return r
        return {**r, "t": r["t"] - (self.m if r["kind"] == "dns"
                                    else self.s)}

    def t(self, t: int | None) -> int | None:
        return None if t is None else t - self.s

    def ends(self, e: dict) -> dict:
        return {**e, "first": e["first"] - self.s, "last": e["last"] - self.s
                } if self.s else e


class _Near(search.Paging):
    """The rows that the page can have, as they are; the page itself is made
    of those of both."""

    clock = _Clock(0)

    def page(self, rows, n=0):
        near = self.near(map(self.clock.row, rows), n)
        return near, {"next": None, "prev": None, "offset": 0}


def _paging(body: dict, clock: _Clock) -> _Near:
    p = _Near(body["offset"], body["after"], body["back"])
    p.clock = clock
    return p


def _bare(rows: list[dict]) -> list[dict]:
    return [{k: v for k, v in r.items() if k != "when"} for r in rows]


# -- what a server reads -------------------------------------------------------------

def _others(ctx: Ctx, q: Query, mine: Iterable[tuple[str, int, int]]
            ) -> dict | None:
    return compare.everybody_else(
        ctx.state.store, ctx.cfg.history_retention_days, time.time,
        sorted)(q.t0, q.t1, mine)


def _gaps(ctx: Ctx, q: Query) -> list[dict]:
    return [{"text": g.text, "fix": g.fix, "dns_only": g.dns_only}
            for g in overview.gaps_in(overview.log_gaps(ctx.cfg), q.t0,
                                      q.t1)]


def _days(ctx: Ctx, q: Query) -> list[list[str]]:
    return [[d, k] for d, k in search.days_of(ctx.cfg.activity_dir, q)]


def read(ctx: Ctx, body: dict) -> Iterator[dict]:
    whose = _whose(ctx, body)
    if isinstance(whose, dict):
        yield {"unknown": whose}
        return
    if body["view"] == "complaint":
        yield from _read_complaint(ctx, body, whose)
        return
    clock, base = _Clock(ctx.ahead), ctx.cfg.activity_dir
    f = views.Filters.of(body["filters"])
    t0, t1 = body["t0"] + clock.s, body["t1"] + clock.s
    q = whose.query(t0, t1, body["domain"]) if whose else Query(
        t0, t1, body["ip"], body["domain"])
    out: dict = {"gaps": _gaps(ctx, q)}        # before the rows are read
    paging, view = _paging(body, clock), body["view"]
    whom = names_api.whom_known(ctx.names) if ctx.by_user else None
    if view == "ip":
        p = views.Profile()
        for r in search.rows(base, q, ctx.stop, ctx.progress):
            if f.keep(r):
                p.add(clock.row(r))
        out["profile"] = p.dump()
        if f == views.Filters() and not q.domain:
            out["others"] = [_others(ctx, q, [(q.ip, q.t0, q.t1)])]
    elif view == "domain":
        raw = views.DomainRaw()
        got = views.domain_profile(base, q, f, ctx.stop, ctx.progress,
                                   body["archive"], whom, raw)
        out["domain"] = _on_our_clock(raw.dump(), clock)
        out.update({k: got[k] for k in ("counts_all", "archived")},
                   notes=got["notes"])
    elif view == "slice":
        s = views.Slice()
        if whom:
            with whom(q.t0 - 60, q.t1) as key:
                rows, _ = paging.page(s.counted(search.rows(
                    base, q, ctx.stop, ctx.progress), f, key))
        else:
            rows, _ = paging.page(s.counted(search.rows(
                base, q, ctx.stop, ctx.progress), f, None))
        out.update(rows=rows, slice=s.dump())
    else:
        keep = None if f == views.Filters() else f.keep
        if whose:
            count = _User(whose, q, f, paging, clock)
            keep = reads._both(f.keep, count.mine)
        got = search.search(base, q, paging, ctx.stop, ctx.progress, keep,
                            None)
        out.update(
            rows=_bare(got["rows"]), total=got["total"],
            summary=[clock.ends({k: v for k, v in e.items() if k not in (
                "first_when", "last_when")}) for e in got["summary"]],
            rows_shown=got["rows_shown"], notes=got["notes"])
        if whose:
            out.update(count.said(ctx, q))
    out.update(warnings=search.warnings(q), days=_days(ctx, q))
    yield out


class _User:
    """What reads.user_rows adds to the rows of a user, before it is
    judged."""

    def __init__(self, whose: reads.Whose, q: Query, f: views.Filters,
                 paging: search.Paging, clock: _Clock):
        first = not (paging.after or paging.offset)
        all_names = not any(p.domain for p in q.parts or ())
        self.whose, self.clock = whose, clock
        self.profile = views.Profile() if whose.whole and first and \
            all_names else None
        self.whole = first and all_names and f == views.Filters()
        self.unsure = self.conns = self.failed = 0

    def mine(self, r: dict) -> bool:
        its, sure = self.whose.judge(r)
        if its and sure and r["kind"] == "conn" and r["result"] != "unused":
            self.conns += 1
            self.failed += views.failed(r)
        if its and self.profile:
            if sure:
                self.profile.add(self.clock.row(r))
            else:
                self.unsure += 1
        return its

    def said(self, ctx: Ctx, q: Query) -> dict:
        w = self.whose
        out: dict = {"user": w.user, "spans": w.spans, "spans_more": w.more,
                     "unknown_before": w.unknown(q.t0),
                     "unsure": self.unsure}
        if self.profile:
            out["profile"] = self.profile.dump()
        if self.whole:
            out.update(mine=[self.conns, self.failed], others=[_others(
                ctx, q, [(p.ip, p.t0, p.t1) for p in q.parts or ()])])
        return out


def _on_our_clock(d: dict, clock: _Clock) -> dict:
    """What a domain's profile is made of. An hour is moved only by whole
    hours."""
    if not clock.s:
        return d
    hours = (clock.s + 1800) // 3600

    def moved(days: dict[str, dict[str, int]]) -> dict:
        if not hours:
            return days
        out: dict[str, dict[str, int]] = {}
        for day, masks in days.items():
            first = store._utc_midnight(day) // 3600 - hours
            for ip, m in masks.items():
                for h in range(24):
                    if m >> h & 1:
                        d2 = store.day_of((first + h) * 3600)
                        to = out.setdefault(d2, {})
                        to[ip] = to.get(ip, 0) | 1 << (first + h) % 24
        return out
    return {**d, "ips": [clock.ends(e) for e in d["ips"]],
            "hours": moved(d["hours"]),
            "whose": [[kind, value, [clock.ends(e) for e in its], {
                day: m[""] for day, m in moved(
                    {k: {"": v} for k, v in of.items()}).items()}]
                for kind, value, its, of in d["whose"]]}


def _read_complaint(ctx: Ctx, body: dict, whose: reads.Whose | None
                    ) -> Iterator[dict]:
    clock, base = _Clock(ctx.ahead), ctx.cfg.activity_dir
    at = body["at"] + clock.s
    w = views.complaint_window(at, body["window"], body["ip"])
    if whose:
        w = whose.on(w.t0, w.t1)
    gaps = _gaps(ctx, w)
    rows = [clock.row(r) for r in search.rows(base, w, ctx.stop,
                                              ctx.progress)
            if not whose or whose.keep(r)]
    around = None
    if not rows:
        before, after, lost = views._around(base, body["ip"], at, w,
                                            ctx.stop, whose)
        around = [clock.t(before), clock.t(after), lost]
    mine = [(p.ip, p.t0, p.t1) for p in whose.query(w.t0, w.t1).parts or ()
            ] if whose else [(body["ip"], w.t0, w.t1)]
    yield {"gaps": gaps, "warnings": search.warnings(w), "around": around,
           "others": [_others(ctx, w, mine)], "days": _days(ctx, w),
           "user": whose.user if whose else "",
           "ips": whose.ips(w.t0, w.t1) if whose else [], "rows": []}
    for i in range(0, len(rows), ROWS_A_PIECE):
        yield {"rows": rows[i:i + ROWS_A_PIECE]}


# -- the answer ------------------------------------------------------------------------

def _of(parts: list[Part], p: Part, text: dict) -> dict:
    """A text about one of the servers, with its name."""
    return text if len(parts) == 1 else M(
        f"{p.name}: {text['en']}", f"{i18n.ltr(p.name)}: {text['fa']}")


def _texts(parts: list[Part], of: Callable[[dict], list[dict]]
           ) -> list[dict]:
    """What the servers say, each under its name; what all of them say,
    once."""
    each = [of(p.data) for p in parts]
    out = []
    for i, p in enumerate(parts):
        for text in each[i]:
            if all(text in e for e in each):
                if not i:
                    out.append(text)
            else:
                out.append(_of(parts, p, text))
    return out


def _kinds(parts: list[Part]) -> dict:
    """The days: archived on one of them, kept by neither. What only one has
    kept nothing of is said."""
    of: dict[str, list[str]] = {}
    notes = []
    for p in parts:
        for day, kind in p.data["days"]:
            of.setdefault(day, []).append(kind)
    for p in parts:
        n = sum(1 for day, kind in p.data["days"] if kind == "missing"
                and set(of[day]) != {"missing"})
        if n:
            notes.append(_of(parts, p, M(
                f"nothing is kept for {n} of these days.",
                f"برای {i18n.fa(n)} روز از این روزها چیزی نگه داشته نشده.")))

    def kind(kinds: list[str]) -> str:
        return ("missing" if set(kinds) == {"missing"} else
                "archive" if "archive" in kinds else "hot")
    days = [{"day": d, "kind": kind(k)} for d, k in sorted(of.items())]
    return {"days": days, "kept": notes,
            "archived": sum(1 for d in days if d["kind"] == "archive"),
            "missing": sum(1 for d in days if d["kind"] == "missing")}


def _notes(parts: list[Part], kinds: dict) -> list[dict]:
    return [*_texts(parts, lambda d: [M(*(f"{g['text'][x]} {g['fix'][x]}"
                                          for x in ("en", "fa")))
                                      for g in d["gaps"]]), *kinds["kept"],
            *_texts(parts, lambda d: d.get("notes") or [])]


def _compared(parts: list[Part], conns: int, failed: int) -> dict:
    """compare.result() over all of them; nothing where it was not asked."""
    each = [p.data["others"][0] for p in parts if p.data.get("others")]
    if len(each) < len(parts):
        return {}
    others = None if None in each else {
        "conns": sum(e["conns"] for e in each),
        "failed": sum(e["failed"] for e in each),
        "clients": len({c for e in each for c in e["clients"]})}
    return {"compare": compare.result(conns, failed, others)}


def _rows(ctx: Ctx, body: dict, parts: list[Part]) -> tuple[list, dict]:
    """The page, and the links to its neighbours."""
    p = search.Paging(body["offset"], body["after"], body["back"])
    rows = (({**r, "server": part.name} if len(parts) > 1 else r)
            for part in parts for r in part.data["rows"])
    return p.page(rows)


def _named(ctx: Ctx, rows: Iterable[dict]) -> list[dict]:
    of = ctx.groups.group
    return [{**r, "group": (of(r["name"]) or "") if r["name"] else ""}
            for r in rows]


def _known(parts: list[Part]) -> tuple[list[Part], list[tuple[Part, Msg]]]:
    """Those that know the user; and why the others are left out. A part of
    a name may be one user's here and another one's there."""
    out: list[Part] = []
    no: list[tuple[Part, Msg]] = []
    for p in parts:
        if "unknown" in p.data:
            no.append((p, p.data["unknown"]))
        elif out and p.data.get("user") != out[0].data.get("user"):
            no.append((p, SOMEBODY_ELSE))
        else:
            out.append(p)
    return out, no


def join(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    known, no = _known(parts)
    view = body["view"]
    if not known:
        return {"view": view, "unknown": parts[0].data["unknown"],
                "user": body["user"], "rows": [], "notes": [],
                "warnings": [], "cancelled": False}
    got = _joined(ctx, body, known)
    if no:
        got["notes"] = [*(got.get("notes") or []),
                        *(_of(parts, p, why) for p, why in no)]
    return {**got, "cancelled": False}


def _joined(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    view = body["view"]
    if view == "complaint":
        return _join_complaint(ctx, body, parts)
    q = Query(body["t0"], body["t1"], body["ip"], body["domain"])
    f = views.Filters.of(body["filters"])
    kinds = _kinds(parts)
    out: dict = {"view": view, "t0": q.t0, "t1": q.t1,
                 "warnings": _texts(parts, lambda d: d["warnings"]),
                 "notes": _notes(parts, kinds), "days": kinds["days"]}
    if view in ("ip", "domain", "slice"):
        out.update({k: kinds[k] for k in ("archived", "missing")})
    if view == "ip":
        got = _profile(parts, q)
        t = got["totals"]
        return {**out, "ip": q.ip, **got, **_compared(
            parts, t["conn"], t["conn_failed"] + t["no_sni"])}
    if view == "domain":
        raw = views.DomainRaw()
        for p in parts:
            raw.load(p.data["domain"])
        return {**out, "domain": q.domain, **raw.result(f, ctx.by_user),
                "names_least": len(parts) > 1,
                "counts_all": parts[0].data["counts_all"],
                "archived": max(p.data["archived"] for p in parts),
                "archive_read": body["archive"]}
    page, links = _rows(ctx, body, parts)
    if view == "slice":
        s = views.Slice()
        for p in parts:
            s.load(p.data["slice"])
        got = s.result(page, links, ctx.by_user)
        return {**out, **got, "rows": _named(ctx, got["rows"])}
    out.update(
        rows=_named(ctx, map(search.shown, page)), page=search.PAGE,
        offset=links["offset"], next=links["next"], prev=links["prev"],
        rows_shown=all(p.data["rows_shown"] for p in parts),
        **_summary(body, parts))
    out["total"] = sum(p.data["total"] for p in parts) \
        if out["rows_shown"] else None
    return {**out, **_of_user(ctx, q, parts, out["notes"])} \
        if view == "user" else out


def _profile(parts: list[Part], q: Query) -> dict:
    p = views.Profile()
    for part in parts:
        p.load(part.data["profile"])
    return p.result(q)


def _summary(body: dict, parts: list[Part]) -> dict:
    """Per name for an address, per address for a name, as search.search."""
    by: dict[str, dict] = {}
    key = "name" if body["ip"] else "ip"
    for p in parts:
        for e in p.data["summary"]:
            x = by.get(e[key])
            if x is None:
                by[e[key]] = {**e}
                continue
            x["first"] = min(x["first"], e["first"])
            x["last"] = max(x["last"], e["last"])
            for k in ("dns", "conn", "n"):
                if k in e:
                    x[k] += e[k]
            if "proxied" in e:
                x["proxied"] = x["proxied"] or e["proxied"]
    rows = sorted(by.values(), key=(lambda e: -e["last"]) if body["ip"]
                  else lambda e: -e["n"])
    for e in rows:
        e["first_when"] = search._local(e["first"])
        e["last_when"] = search._local(e["last"])
    return {"summary": rows[:2000], "summary_total": len(rows)}


def _of_user(ctx: Ctx, q: Query, parts: list[Part], notes: list) -> dict:
    data = [p.data for p in parts]
    found = joined_found(ctx, [{
        "user": d["user"], "users": [d["user"]], "more": False,
        "spans": d["spans"], "spans_more": d["spans_more"]} for d in data])
    before = _texts(parts, lambda d: d["unknown_before"])
    unsure = sum(d["unsure"] for d in data)
    if unsure:
        before.append(reads.unsure_note(unsure))
    out: dict = {"user": found["user"], "spans": found["spans"],
                 "spans_more": found["spans_more"],
                 "notes": [*before, *notes]}
    if all("profile" in d for d in data):
        out["profile"] = _profile(parts, q)
    if all("mine" in d for d in data):
        out.update(_compared(parts, sum(d["mine"][0] for d in data),
                             sum(d["mine"][1] for d in data)))
    return out


def _join_complaint(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    at, window = body["at"], body["window"]
    w = views.complaint_window(at, window, body["ip"])
    rows, gaps = [], []
    for p in parts:
        for piece in p.each():
            rows += [{**r, "server": p.name} for r in piece["rows"]] \
                if len(parts) > 1 else piece["rows"]
        gaps += [overview.Gap(w.t0, w.t1, _of(parts, p, g["text"]),
                              g["fix"], g["dns_only"])
                 for g in p.data["gaps"]]

    def around() -> dict:
        each = [p.data["around"] for p in parts if p.data["around"]]
        lost = [t for a in each for t in a[2]]
        return views._around_said((
            max((a[0] for a in each if a[0] is not None), default=None),
            min((a[1] for a in each if a[1] is not None), default=None),
            lost))
    users = [p.data["user"] for p in parts if p.data["user"]]
    ips = list(dict.fromkeys(ip for p in parts for ip in p.data["ips"]))
    got = views.complaint_of(
        rows, body["ip"], at, w, body["site"], reads.listed(ctx.cfg), gaps,
        (users[0], ips) if users else None,
        _texts(parts, lambda d: d["warnings"]), around)
    t, kinds = got["totals"], _kinds(parts)
    got["games"] = reads._games(ctx.cfg, got.pop("conn_names"),
                                lambda n: ctx.groups.group(n) or "")
    return {"t0": w.t0, "t1": w.t1, **got,
            "rows": _named(ctx, got["rows"]), "notes": kinds["kept"],
            **{k: kinds[k] for k in ("days", "archived", "missing")},
            **_compared(parts, t["conn"], t["conn_failed"]),
            **({"by": [{**server(p), "rows": sum(
                len(x["rows"]) for x in p.each())} for p in parts]}
               if len(parts) > 1 else {})}


# -- as a CSV ----------------------------------------------------------------------------

def _clean_export(body: dict) -> dict:
    return {**_clean(body), "offset": 0, "after": "", "back": []}


def read_export(ctx: Ctx, body: dict) -> Iterator[dict]:
    """The lines, in time order by this server's clock."""
    whose = _whose(ctx, body)
    clock = _Clock(ctx.ahead)
    if isinstance(whose, dict):
        yield {"said": [], "unknown": whose["en"], "count": {}}
        return
    f = views.Filters.of(body["filters"])
    said: list[dict] = []
    keep: Callable[[dict], bool] = f.keep
    if body["view"] == "complaint":
        at, w = body["at"] + clock.s, body["window"]
        q = whose.on(at - w, at + w + 1) if whose else \
            views.complaint_window(at, w, body["ip"])
        keep = whose.keep if whose else views.Filters().keep
    else:
        t0, t1 = body["t0"] + clock.s, body["t1"] + clock.s
        if whose:
            q = whose.query(t0, t1, body["domain"])
            keep, said = reads._both(f.keep, whose.keep), whose.unknown(q.t0)
        else:
            q = Query(t0, t1, body["ip"], body["domain"])
    column = names_api.column(ctx.names, ctx.role)
    yield {"user": whose.user if whose else "",
           "said": [*(n["en"] for n in said),
                    *(g["text"]["en"] for g in _gaps(ctx, q))],
           "users": column is not None, "first": ctx.by_user}
    count = {"rows": 0, "capped": False}
    try:
        for chunk in search.lines_of(ctx.cfg.activity_dir, q,
                                     search.EXPORT_MAX, ctx.stop, keep,
                                     count):
            ctx.progress(count["rows"], 0)
            yield {"end": chunk} if isinstance(chunk, str) else {
                "lines": search.line_shift(chunk, clock.s, clock.m),
                "whose": column(chunk) if column else None}
    except store.ERRORS as exc:
        yield {"end": "stopped: the log could not be read to the end "
                      f"({type(exc).__name__}); there may be more rows"}


def join_export(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    """How much there is: the file itself is fetched on its own."""
    if any("said" not in p.data for p in parts):
        raise ValueError
    parts, _ = _known(parts)
    return {"rows": min(search.EXPORT_MAX, sum(
        len(x.get("lines", ())) for p in parts for x in p.each()))}


Line = tuple[tuple, str, str]           # (the line, whose it is, the server)


def _settled(p: Part, tail: list[str]) -> Iterator[Line]:
    """A part's lines in time order: what was moved by a minute and what was
    moved by seconds may have passed each other."""
    held: list = []
    n = 0
    for piece in p.each():
        if "end" in piece:
            tail.append(f"{p.name}: {piece['end']}")
        lines = piece.get("lines")
        if not lines:
            continue
        for line, who in zip(lines, piece["whose"] or [""] * len(lines),
                             strict=True):
            n += 1
            heapq.heappush(held, (tuple(line[:4]), n, tuple(line), who))
        while held and held[0][0][0] < lines[-1][0] - 60:
            _, _, line, who = heapq.heappop(held)
            yield line, who, p.name
    while held:
        _, _, line, who = heapq.heappop(held)
        yield line, who, p.name


def file_export(ctx: Ctx, body: dict, parts: list[Part], missing: list[str]
                ) -> tuple[str, Iterator[str]]:
    """`missing`: what the file is without, for its top."""
    parts, no = _known(parts)
    heads = [p.data for p in parts]
    users = any(h.get("users") for h in heads)
    first = users and any(h.get("first") for h in heads)

    def gen() -> Iterator[str]:
        said = [*missing, *(f"{p.name}: {i18n.pick(why)}" for p, why in no), *(
            f"{p.name}: {text}" for p, h in zip(parts, heads, strict=True)
            for text in h["said"])]
        yield search.csv_head(said, first, users, ("server",))
        tail: list[str] = []
        lines = heapq.merge(*(_settled(p, tail) for p in parts),
                            key=lambda x: (x[0][:4], x[2]))
        chunk: list[Line] = []
        more = False
        for n, x in enumerate(lines):
            if n >= search.EXPORT_MAX:
                more = True
                break
            chunk.append(x)
            if len(chunk) >= search.EXPORT_CHUNK:
                yield _csv(chunk, users, first)
                chunk = []
        if chunk:
            yield _csv(chunk, users, first)
        if more:
            yield f"# stopped at {search.EXPORT_MAX} rows\n"
        for text in tail:
            yield f"# {text}\n"
    return f"logs-{time.strftime('%Y%m%d-%H%M')}.csv", gen()


def _csv(chunk: list[Line], users: bool, first: bool) -> str:
    return search.csv_rows([x[0] for x in chunk],
                           [x[1] for x in chunk] if users else None, first,
                           [(search.cell(x[2]),) for x in chunk])


# -- before a search -----------------------------------------------------------------------

def read_now(ctx: Ctx, body: dict) -> dict:
    clock = _Clock(ctx.ahead)
    whom = names_api.whom_known(ctx.names) if ctx.by_user else None
    got, shares = overview.Now(ctx.cfg).read_all(whom, ctx.now, None)
    return {"ips": got["ips"], "names": got["names"],
            "rows": _bare([clock.row(r) for r in got["rows"]]),
            "warnings": got["warnings"],
            "whose": shares.dump() if shares else None}


def join_now(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    ips: Counter = Counter()
    names: Counter = Counter()
    shares, rows = views.Shares("n"), []
    for p in parts:
        for ip, n in p.data["ips"]:
            ips[ip] += n
        for name, n in p.data["names"]:
            names[name] += n
        if p.data["whose"]:
            shares.load(p.data["whose"])
        rows += [{**r, "server": p.name} if len(parts) > 1 else r
                 for r in p.data["rows"]]
    top = overview.Now.TOP
    rows.sort(key=search.order, reverse=True)
    return {"ts": time.time(),
            "ips": [{"ip": ip, "n": n} for ip, n in ips.most_common(top)],
            "names": [{"name": x, "n": n} for x, n in
                      names.most_common(top)],
            "rows": [search.shown(r) for r in rows[:overview.Now.ROWS]],
            "warnings": _texts(parts, lambda d: d["warnings"]),
            **(shares.result(top) if ctx.by_user else {})}


def _may_export(ctx: Ctx):
    return i18n.NO_EXPORT if ctx.role == "support" and \
        not ctx.state.choices.support_export() else None


QUESTIONS = (
    Question("logs", read, join, lane=LONG, who=LOGS, fresh=30, pages=True,
             clean=_clean, dear=_dear, times=_times,
             says=lambda ctx, body: ("logs:search", _says(ctx, body))),
    Question("logs-export", read_export, join_export, lane=LONG, who=LOGS,
             fresh=180, clean=_clean_export, dear=_dear, times=_times,
             file=file_export, may=_may_export,
             says=lambda ctx, body: ("logs:export", _says(ctx, body))),
    Question("logs-now", read_now, join_now, lane=LONG, who=LOGS, fresh=60,
             clean=lambda body: {}, times=lambda ctx, body: (
                 int(ctx.now) - 3 * DAY, int(ctx.now)),
             says=lambda ctx, body: (
                 "logs:now", "today's busiest addresses and names, and the "
                 "newest rows")),
)
