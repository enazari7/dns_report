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
                  the rows of one user, wherever that one was, and with
                  `whom` lists that count users (views.Whom)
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
from dataclasses import dataclass, field, replace

from .. import i18n
from ..config import Config
from ..games import AMBER, Groups
from ..i18n import M
from ..sources import domains as dom
from . import collector, compare, interfaces, overview, search, store, views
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


def grouped(cfg: Config) -> Callable[[str], str]:
    """The group that a name is in, by the domain list as it is now."""
    groups = Groups()
    groups.take(dom.parse(cfg.domains))
    return lambda name: groups.group(name) if name else ""


def _games(cfg: Config, conns: dict[str, list[int]],
           of: Callable[[str], str]) -> list[dict]:
    """{name: [connections, failed]} of one user, by group: the worst
    first. Red and amber mean the same as on the first page, but for how
    many it takes: they are one user's."""
    by: dict[str, list[int]] = {}
    for name, (n, bad) in conns.items():
        g = by.setdefault(of(name), [0, 0])
        g[0] += n
        g[1] += bad

    def level(n: int, bad: int) -> str:
        return ("few" if n < cfg.overview_failing_least else
                "bad" if bad / n >= cfg.alerts_problem_threshold else
                "warn" if bad / n >= AMBER else "ok")
    out = [{"group": g, "conns": n, "problems": bad, "level": level(n, bad)}
           for g, (n, bad) in by.items()]
    return sorted(out, key=lambda t: (
        ("bad", "warn", "ok", "few").index(t["level"]),
        -t["problems"] / t["conns"], -t["conns"], t["group"]))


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
              cancelled: Cancel = _never, progress: Progress = _quiet,
              whose: Whose | None = None,
              others: compare.Others | None = None) -> dict:
    """views.complaint, with the domain list as it is now. `whose`: about a
    user, and not about `ip`. `others`: with `compare`, how it was for
    everybody else."""
    q = views.complaint_window(at, window, ip)
    res = views.complaint(cfg.activity_dir, ip, at, window, site,
                          listed(cfg), cancelled, progress, _gaps(cfg, q),
                          whose)
    t = res["totals"]
    res["games"] = _games(cfg, res.pop("conn_names"), grouped(cfg))
    if others and not res["cancelled"]:
        # What was on in the window, and only that.
        res["compare"] = compare.result(t["conn"], t["conn_failed"], others(
            q.t0, q.t1, [(p.ip, p.t0, p.t1) for p in whose.query(
                q.t0, q.t1).parts or ()] if whose else [(ip, q.t0, q.t1)]))
    return res


def ip_profile(cfg: Config, q: store.Query, f: Filters = Filters(),
               cancelled: Cancel = _never, progress: Progress = _quiet,
               others: compare.Others | None = None) -> dict:
    res = _with_gaps(cfg, q, lambda: views.ip_profile(
        cfg.activity_dir, q, f, cancelled, progress))
    if others and f == Filters() and not q.domain and not res["cancelled"]:
        t = res["totals"]
        res["compare"] = compare.result(
            t["conn"], t["conn_failed"] + t["no_sni"],
            others(q.t0, q.t1, [(q.ip, q.t0, q.t1)]))
    return res


def domain_profile(cfg: Config, q: store.Query, f: Filters = Filters(),
                   cancelled: Cancel = _never, progress: Progress = _quiet,
                   archive: bool = False, whom: views.Whom | None = None
                   ) -> dict:
    """With the range asked for: the timeline is drawn over all of it."""
    return _with_gaps(cfg, q, lambda: {**views.domain_profile(
        cfg.activity_dir, q, f, cancelled, progress, archive, whom),
        "t0": q.t0, "t1": q.t1})


def time_slice(cfg: Config, q: store.Query, f: Filters = Filters(),
               cancelled: Cancel = _never, progress: Progress = _quiet,
               paging: search.Paging | int = 0,
               whom: views.Whom | None = None) -> dict:
    return _with_gaps(cfg, q, lambda: views.time_slice(
        cfg.activity_dir, q, f, cancelled, progress, paging, whom))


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
    judge: Callable[[dict], tuple[bool, bool]]  # a row: that user's? surely?
    more: bool = False          # there are more of them than these
    since: int | None = None    # before then nobody is known
    whole: bool = False         # all that is shown of an address, of a user
    gap: int = 0                # so long after a time its rows may be, too

    def keep(self, row: dict) -> bool:
        return self.judge(row)[0]

    def query(self, t0: int, t1: int, domain: str = "") -> store.Query:
        """Each address in the times in which it was that user's; `keep` has
        the last word. A DNS row's time is the minute it is in: two times of
        an address in one minute are read as one."""
        of: dict[str, list[list[int]]] = {}
        for s in sorted(self.spans, key=lambda s: s["start"]):
            a = max(t0, s["start"] // 60 * 60)
            b = t1 if s["end"] is None else min(t1, s["end"] + 1 + self.gap)
            if a >= b:
                continue
            had = of.setdefault(s["ip"], [])
            if had and a < had[-1][1]:
                had[-1][1] = max(had[-1][1], b)
            else:
                had.append([a, b])
        return store.Query.of_parts(t0, t1, [
            (ip, a, b) for ip, had in of.items() for a, b in had], domain)

    def ips(self, t0: int, t1: int) -> list[str]:
        """The user's addresses at any moment from `t0` until `t1`; also
        between two times of one that are not further apart than `gap`."""
        def lasts(s: dict) -> bool:
            return s["end"] is None or s["end"] >= t0 or any(
                n["ip"] == s["ip"] and s["end"] < n["start"]
                <= s["end"] + 1 + self.gap and n["start"] > t0
                for n in self.spans if self.gap)
        return list(dict.fromkeys(s["ip"] for s in self.spans
                                  if s["start"] < t1 and lasts(s)))

    def on(self, t0: int, t1: int) -> store.Query:
        """What was on in that time: also what began before it, on an address
        of before."""
        return store.Query.of_parts(t0, t1, [
            (ip, t0, t1) for ip in self.ips(t0 - store.LONG_S, t1)], on=True)

    def unknown(self, t0: int) -> list[dict]:
        """How far back users are known, when the range begins before that."""
        if not self.whole or self.since is None or t0 >= self.since:
            return []
        at = i18n.at(self.since, "%Y-%m-%d %H:%M")
        return [M(f"Which user had which address is known from {at['en']} "
                  "on. Of the time before then only addresses are here that "
                  "this user still had at that time: search for the rest by "
                  "the address.",
                  f"این‌که هر آدرس مال کدام کاربر بوده از {at['fa']} به بعد معلوم "
                  "است. از پیش از آن فقط آدرس‌هایی اینجاست که این کاربر در آن زمان "
                  "هنوز داشته: بقیه را با آدرس دنبال کن.")]

    def say(self, t0: int = 0, t1: int = 1 << 40) -> str:
        """For the audit log: the addresses, not the name."""
        ips = self.ips(t0, t1)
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


def say_complaint(q: store.Query, at: int, window: int,
                  whose: Whose | None = None) -> str:
    """What was asked, for the audit log. The same for a search is `say`."""
    of = whose.say(q.t0, q.t1) if whose else f"ip={q.ip}"
    return (f"complaint {of} at={search._local(at)} "
            f"+-{window // 60} min" + (f" site={q.domain}" if q.domain
                                       else ""))


def say(q: store.Query, f: Filters) -> str:
    return (f"ip={q.ip or '*'} domain={q.domain or '*'} "
            f"from={search._local(q.t0)} to={search._local(q.t1)} "
            f"{f.describe()}")


def unsure_note(n: int) -> dict:
    return M(
        f"{n} rows are of a minute in which the address changed hands, of a "
        "time for which another user is noted, too, or of one after the names "
        "were last fetched: they are in the list, with a ?, and not in the "
        "numbers.",
        f"{i18n.fa(n)} ردیف مال دقیقه‌ای است که آدرس دست به دست شده، یا زمانی "
        "که کاربر دیگری هم برایش ثبت شده، یا بعد از آخرین دریافت نام‌ها: در "
        "فهرست با ? هستند و در عددها نیستند.")


def user_rows(cfg: Config, q: store.Query, whose: Whose,
              f: Filters = Filters(), cancelled: Cancel = _never,
              progress: Progress = _quiet, paging: search.Paging | int = 0,
              others: compare.Others | None = None) -> dict:
    """The rows and, with the first of them, what an address's profile has:
    both of one reading."""
    first = not (paging.after or paging.offset if isinstance(
        paging, search.Paging) else paging)
    p = views.Profile() if whose.whole and first and not any(
        part.domain for part in q.parts or ()) else None
    unsure = conns = bad = 0
    # All of that user's, or it cannot be compared.
    whole = first and f == Filters() and not any(
        part.domain for part in q.parts or ())

    def mine(r: dict) -> bool:
        nonlocal unsure, conns, bad
        its, sure = whose.judge(r)
        if its and sure and r["kind"] == "conn" and r["result"] != "unused":
            conns += 1
            bad += views.failed(r)
        if its and p:
            if sure:
                p.add(r)
            else:
                unsure += 1
        return its
    got = rows(cfg, q, f, cancelled, progress, paging, mine)
    notes = whose.unknown(q.t0)
    if unsure:
        notes.append(unsure_note(unsure))
    return {**got, "notes": [*notes, *(got.get("notes") or [])],
            **({"profile": p.result(q)} if p else {}),
            **({"compare": compare.result(conns, bad, others(
                q.t0, q.t1, [(p.ip, p.t0, p.t1) for p in q.parts or ()]))}
               if others and whole and not got.get("cancelled") else {}),
            "view": "user", "user": whose.user, "spans": whose.spans,
            "spans_more": whose.more}


def plan(cfg: Config, body: dict, now: float | None = None,
         whose: Whose | None = None, whom: views.Whom | None = None,
         others: compare.Others | None = None) -> Plan:
    """What `body` asks for (see above), checked; BadQuery says why not.
    `others`: a complaint and a user's page say how it was for everybody
    else, too."""
    now = time.time() if now is None else now
    view = body.get("view")
    if view not in VIEWS:
        raise search.BadQuery("Unknown view.", "نمای ناشناخته.")
    p = _plan(cfg, body, now, whose, str(view), whom, others)

    def work(cancelled: Cancel, progress: Progress) -> dict:
        got = p.work(cancelled, progress)
        if rows := got.get("rows"):
            of = grouped(cfg)
            got["rows"] = [{**r, "group": of(r["name"])} for r in rows]
        # Of which time it is: the page asks who had an address then.
        return {"t0": p.query.t0, "t1": p.query.t1, **got}
    return replace(p, work=work)


def _plan(cfg: Config, body: dict, now: float, whose: Whose | None, view: str,
          whom: views.Whom | None, others: compare.Others | None) -> Plan:
    f = Filters.of(body.get("filters"))
    paging = search.Paging.of(body)
    ip, domain = str(body.get("ip") or ""), str(body.get("domain") or "")
    if view == "complaint":
        at, window = _asked_complaint(body)
        site = str(body.get("site") or "")[:253]
        q = search.make_query("" if whose else ip, site, at - window,
                              at + window + 1)
        if not q.ip and not whose:
            raise search.BadQuery("A complaint needs the address.",
                                  "برای شکایت آدرس لازم است.")
        return Plan(view, q, lambda c, p: complaint(
            cfg, q.ip, at, window, q.domain, c, p, whose, others),
            say_complaint(q, at, window, whose))
    if view == "user":
        if whose is None:
            raise search.BadQuery("Unknown view.", "نمای ناشناخته.")
        t0, t1 = time_range(body, now)
        # Is the range one, and the name of which only the rows are wanted?
        q = search.make_query("", domain or "example.com", t0, t1)
        q = whose.query(t0, t1, q.domain if domain else "")
        what = f"{whose.say()} {say(q, f)}"
        return Plan(view, q, lambda c, p: user_rows(
            cfg, q, whose, f, c, p, paging, others), what + (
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
        return Plan(view, q, lambda c, p: ip_profile(
            cfg, q, f, c, p, others), what)
    if view == "domain":
        arch = body.get("archive") is True
        return Plan(view, q, lambda c, p: domain_profile(
            cfg, q, f, c, p, arch, whom), what + (
                " with archive" if arch else ""))
    if view == "slice":
        return Plan(view, q, lambda c, p: time_slice(cfg, q, f, c, p, paging,
                                                     whom), what)
    return Plan(view, q, lambda c, p: rows(cfg, q, f, c, p, paging),
                what + (f", rows from {paging.offset}" if paging.offset
                        else ""))


# -- the same as a CSV --------------------------------------------------------

@dataclass(frozen=True)
class ExportPlan:
    query: store.Query
    keep: Callable[[dict], bool]
    what: str                   # for the audit log
    notes: list[dict] = field(default_factory=list)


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
        # The page's rows, all of them: no filters there.
        if whose:
            q = whose.on(at - window, at + window + 1)
            return ExportPlan(q, whose.keep, say_complaint(q, at, window,
                                                           whose))
        q = search.make_query(ip, "", at - window, at + window + 1)
        q, f = views.complaint_window(at, window, q.ip), Filters()
    elif body.get("view") == "user":
        p = plan(cfg, {**body, "offset": 0}, now, whose)
        return ExportPlan(p.query, _both(f.keep, whose.keep), p.what,
                          whose.unknown(p.query.t0))
    else:
        q = search.make_query(ip, str(body.get("domain") or ""),
                              *time_range(body, now))
    return ExportPlan(q, f.keep, say(q, f))


def export(cfg: Config, jobs: search.Jobs, owner: str, p: ExportPlan,
           users: Callable[[list[tuple]], list[str]] | None = None,
           user_first: bool = False) -> search.Export:
    """Started: `next()` until it is None is the whole file, from the lines
    that say what the log does not have of the range to one that says why it
    ended before its end."""
    return search.Export(jobs, owner, cfg.activity_dir, p.query, p.keep,
                         said=lambda: [*(n["en"] for n in p.notes),
                                       *(g.text["en"] for g in
                                         _gaps(cfg, p.query))],
                         users=users, user_first=user_first)
