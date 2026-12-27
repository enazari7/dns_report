"""What can be read of the activity log, as plain functions: the panel's
routes call them, and so can anything else that answers for this server.

Nothing here knows of a request, a session or an account. Who may ask, what
the audit log says of it and what an account does not see is the caller's:
these return everything. What is asked for in a wrong way raises
search.BadQuery, a ValueError whose `msg` says it in both languages.

    header        the top of the Logs place
    settings_now  how the log is kept, and what that comes to
    plan          a search, from what the page (or a caller) asks:
                  {view, ip, domain, range | from, to | at, window, site,
                  filters, offset, after, back, archive}; with `whose`
                  the rows of one user, wherever that one was
    plan_export   the same as rows of a CSV; `export` starts it as a job

`plan(...).work(cancelled, progress)` is the search itself, and may take
minutes over archived days: run it in a thread (search.Jobs). It calls

    complaint, ip_profile, domain_profile, time_slice, rows

which can be called as well, with a store.Query (search.make_query). Each
says in `notes`, a complaint in its findings, of what in its range the log
does not have everything (overview.log_gaps).
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass, replace

from .. import i18n
from ..config import Config
from ..i18n import M
from ..sources import domains as dom
from . import collector, interfaces, overview, search, store, views
from .views import Cancel, Filters, Progress, _never, _quiet

RANGES = ("1h", "today", "yesterday", "7d", "30d", "custom")
VIEWS = ("ip", "domain", "slice", "rows", "complaint", "user")


# -- times -------------------------------------------------------------------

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


# -- the top, and the settings -----------------------------------------------

def header(cfg: Config, updates: list[dict] | None = None) -> dict:
    """What the top of the Logs place shows, `losses` included. With
    `updates` (the audit log's entries of updates) also `gap`: the notice
    about days that may miss rows (overview.gap_notice)."""
    h = overview.header(cfg)
    h["notice"] = i18n.ACTIVITY_NOTICE
    h["limits"] = {"page": search.PAGE, "all_hours": search.MAX_ALL_HOURS,
                   "export": search.EXPORT_MAX,
                   "windows": list(views.COMPLAINT_WINDOWS)}
    h["local_now"] = time.strftime("%Y-%m-%dT%H:%M")
    if updates is not None:
        h["gap"] = overview.gap_notice(cfg, updates)
    return h


def settings_now(cfg: Config) -> dict:
    base = cfg.activity_dir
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


# -- the searches ------------------------------------------------------------

def listed(cfg: Config) -> Callable[[str], bool]:
    """Whether a name is on the domain list, as it is now."""
    pf = dom.parse(cfg.domains)
    active = frozenset(pf.active) if not pf.error else frozenset()

    def test(name: str) -> bool:
        parts = name.split(".")
        return any(".".join(parts[i:]) in active for i in range(len(parts)))
    return test


def _gaps(cfg: Config, q: store.Query) -> list[overview.Gap]:
    """Read before the rows are: what is written meanwhile is there then."""
    return overview.gaps_in(overview.log_gaps(cfg), q.t0, q.t1)


def _with_gaps(cfg: Config, q: store.Query, read: Callable[[], dict]) -> dict:
    """What of the range is not in the log, or not yet, is a note."""
    gaps = _gaps(cfg, q)
    res = read()
    return {**res, "notes": [
        *(M(*(f"{g.text[x]} {g.fix[x]}" for x in ("en", "fa")))
          for g in gaps), *(res.get("notes") or [])]}


def complaint(cfg: Config, ip: str, at: int,
              window: int = views.COMPLAINT_WINDOW_S, site: str = "",
              cancelled: Cancel = _never, progress: Progress = _quiet
              ) -> dict:
    """views.complaint, with the domain list as it is now."""
    q = views.complaint_window(at, window, ip)
    return views.complaint(cfg.activity_dir, ip, at, window, site,
                           listed(cfg), cancelled, progress, _gaps(cfg, q))


def ip_profile(cfg: Config, q: store.Query, f: Filters = Filters(),
               cancelled: Cancel = _never, progress: Progress = _quiet
               ) -> dict:
    return _with_gaps(cfg, q, lambda: views.ip_profile(
        cfg.activity_dir, q, f, cancelled, progress))


def domain_profile(cfg: Config, q: store.Query, f: Filters = Filters(),
                   cancelled: Cancel = _never, progress: Progress = _quiet,
                   archive: bool = False) -> dict:
    """With the range asked for: the timeline is drawn over all of it."""
    return _with_gaps(cfg, q, lambda: {**views.domain_profile(
        cfg.activity_dir, q, f, cancelled, progress, archive),
        "t0": q.t0, "t1": q.t1})


def time_slice(cfg: Config, q: store.Query, f: Filters = Filters(),
               cancelled: Cancel = _never, progress: Progress = _quiet,
               paging: search.Paging | int = 0) -> dict:
    return _with_gaps(cfg, q, lambda: views.time_slice(
        cfg.activity_dir, q, f, cancelled, progress, paging))


def rows(cfg: Config, q: store.Query, f: Filters = Filters(),
         cancelled: Cancel = _never, progress: Progress = _quiet,
         paging: search.Paging | int = 0,
         only: Callable[[dict], bool] | None = None) -> dict:
    keep = None if f == Filters() else f.keep
    if only:
        keep = _both(f.keep, only)
    return _with_gaps(cfg, q, lambda: {"view": "rows", **search.search(
        cfg.activity_dir, q, paging, cancelled, progress, keep)})


@dataclass(frozen=True)
class Whose:
    """One user's addresses, each with the times that user had it. Who that
    was is the caller's to know (ipnames/): nothing of it is written here."""
    user: str
    spans: list[dict]           # {ip, start, end}, the newest first
    keep: Callable[[dict], bool]        # is a row that user's?
    more: bool = False          # there are more of them than these

    def query(self, t0: int, t1: int) -> store.Query:
        """Of each address all of its times at once; `keep` has the rest. A
        DNS row's time is the minute it is in."""
        of: dict[str, tuple[int, int]] = {}
        for s in self.spans:
            a = max(t0, s["start"] // 60 * 60)
            b = t1 if s["end"] is None else min(t1, s["end"] + 1)
            was = of.get(s["ip"], (a, b))
            of[s["ip"]] = min(a, was[0]), max(b, was[1])
        return store.Query.of_parts(t0, t1, [
            (ip, a, b) for ip, (a, b) in of.items() if a < b])

    def say(self) -> str:
        """For the audit log: the addresses, not the name."""
        ips = list(dict.fromkeys(s["ip"] for s in self.spans))
        return (f"one user's addresses={','.join(ips[:20]) or '-'}"
                + (f" and {len(ips) - 20} more" if len(ips) > 20 else ""))


@dataclass(frozen=True)
class Plan:
    """A search that is asked for in a right way, and not begun."""
    view: str
    query: store.Query
    work: Callable[[Cancel, Progress], dict]
    what: str                   # for the audit log


def _asked_complaint(body: dict) -> tuple[int, int]:
    """(the moment, the seconds on each side of it)."""
    window = body.get("window")
    return parse_local(str(body.get("at") or "")), window \
        if window in views.COMPLAINT_WINDOWS else views.COMPLAINT_WINDOW_S


def say_complaint(q: store.Query, at: int, window: int) -> str:
    """What was asked, for the audit log. The same for a search is `say`."""
    return (f"complaint ip={q.ip} at={search._local(at)} "
            f"+-{window // 60} min" + (f" site={q.domain}" if q.domain
                                       else ""))


def say(q: store.Query, f: Filters) -> str:
    return (f"ip={q.ip or '*'} domain={q.domain or '*'} "
            f"from={search._local(q.t0)} to={search._local(q.t1)} "
            f"{f.describe()}")


def user_rows(cfg: Config, q: store.Query, whose: Whose,
              f: Filters = Filters(), cancelled: Cancel = _never,
              progress: Progress = _quiet, paging: search.Paging | int = 0
              ) -> dict:
    return {**rows(cfg, q, f, cancelled, progress, paging, whose.keep),
            "view": "user", "user": whose.user, "spans": whose.spans,
            "spans_more": whose.more}


def plan(cfg: Config, body: dict, now: float | None = None,
         whose: Whose | None = None) -> Plan:
    """What `body` asks for (see above), checked; BadQuery says why not."""
    now = time.time() if now is None else now
    view = body.get("view")
    if view not in VIEWS:
        raise search.BadQuery("Unknown view.", "نمای ناشناخته.")
    p = _plan(cfg, body, now, whose, str(view))
    # Of which time it is: the page asks who had an address then.
    return replace(p, work=lambda c, on: {
        "t0": p.query.t0, "t1": p.query.t1, **p.work(c, on)})


def _plan(cfg: Config, body: dict, now: float, whose: Whose | None, view: str
          ) -> Plan:
    f = Filters.of(body.get("filters"))
    paging = search.Paging.of(body)
    ip, domain = str(body.get("ip") or ""), str(body.get("domain") or "")
    if view == "complaint":
        at, window = _asked_complaint(body)
        site = str(body.get("site") or "")[:253]
        q = search.make_query(ip, site, at - window, at + window + 1)
        if not q.ip:
            raise search.BadQuery("A complaint needs the address.",
                                  "برای شکایت آدرس لازم است.")
        return Plan(view, q, lambda c, p: complaint(
            cfg, q.ip, at, window, q.domain, c, p),
            say_complaint(q, at, window))
    if view == "user":
        if whose is None:
            raise search.BadQuery("Unknown view.", "نمای ناشناخته.")
        t0, t1 = time_range(body, now)
        search.make_query("", "example.com", t0, t1)    # is the range one?
        q = whose.query(t0, t1)
        what = f"{whose.say()} {say(q, f)}"
        return Plan(view, q, lambda c, p: user_rows(
            cfg, q, whose, f, c, p, paging), what + (
                f", rows from {paging.offset}" if paging.offset else ""))
    q = search.make_query(ip, domain, *time_range(body, now))
    if view == "ip" and not q.ip:
        raise search.BadQuery("An address profile needs the address.",
                              "نمای آدرس به آدرس نیاز دارد.")
    if view == "domain" and not q.domain:
        raise search.BadQuery("A domain profile needs the domain.",
                              "نمای دامنه به دامنه نیاز دارد.")
    what = f"{view} {say(q, f)}"
    if view == "ip":
        return Plan(view, q, lambda c, p: ip_profile(cfg, q, f, c, p), what)
    if view == "domain":
        arch = body.get("archive") is True
        return Plan(view, q, lambda c, p: domain_profile(
            cfg, q, f, c, p, arch), what + (" with archive" if arch else ""))
    if view == "slice":
        return Plan(view, q, lambda c, p: time_slice(cfg, q, f, c, p, paging),
                    what)
    return Plan(view, q, lambda c, p: rows(cfg, q, f, c, p, paging),
                what + (f", rows from {paging.offset}" if paging.offset
                        else ""))


# -- the same as a CSV --------------------------------------------------------

@dataclass(frozen=True)
class ExportPlan:
    query: store.Query
    keep: Callable[[dict], bool]
    what: str                   # for the audit log


def _both(one: Callable[[dict], bool], other: Callable[[dict], bool]
          ) -> Callable[[dict], bool]:
    return lambda r: one(r) and other(r)


def plan_export(cfg: Config, body: dict, now: float | None = None,
                whose: Whose | None = None) -> ExportPlan:
    """Exactly the rows the search of `body` shows, with its filters."""
    now = time.time() if now is None else now
    ip, f = str(body.get("ip") or ""), Filters.of(body.get("filters"))
    if body.get("view") == "complaint":
        at, window = _asked_complaint(body)
        q = search.make_query(ip, "", at - window, at + window + 1)
        # The page's rows, all of them: no filters there.
        q, f = views.complaint_window(at, window, q.ip), Filters()
    elif body.get("view") == "user":
        p = plan(cfg, {**body, "offset": 0}, now, whose)
        return ExportPlan(p.query, _both(f.keep, whose.keep), p.what)
    else:
        q = search.make_query(ip, str(body.get("domain") or ""),
                              *time_range(body, now))
    return ExportPlan(q, f.keep, say(q, f))


def export(cfg: Config, jobs: search.Jobs, owner: str, p: ExportPlan,
           users: Callable[[list[tuple]], list[str]] | None = None
           ) -> search.Export:
    """Started: `next()` until it is None is the whole file, from the lines
    that say what the log does not have of the range to one that says why it
    ended before its end."""
    return search.Export(jobs, owner, cfg.activity_dir, p.query, p.keep,
                         said=lambda: [g.text["en"] for g in
                                       _gaps(cfg, p.query)], users=users)
