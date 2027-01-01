"""The user names in the panel: who had an address at a time, a user's
addresses, and Settings -> Other systems -> User names.

A name is in these answers, in a search of the activity log by user, in the
panel's CSV, and nowhere else: not in the lists that the pages are made of,
which other systems and the read-only account get, too. So the page asks here
for the addresses that it shows (static/names.js); and, while users are shown
instead of addresses, for the lists that count users.

    admin, support, logs    yes
    viewer                  while Settings says so, and no further back than
                            its pages go
    everybody else          no
"""

from __future__ import annotations

import asyncio
import bisect
import contextlib
import ipaddress
import time
from collections.abc import Callable, Hashable, Iterable, Iterator

from fastapi import Depends, FastAPI, HTTPException, Request

from . import i18n, outbound, shortcache, systems_api
from .activity import reads
from .activity.search import BadQuery
from .activity.views import UNSURE, Key, Whom, row_times
from .bodylimit import NUMBER, body_of
from .config import Config
from .i18n import M
from .ipnames import shares, table
from .ipnames.source import VIEWER_DAYS, Names
from .reads import BadArgument, Reads, plausible_ip
from .settings_api import Guards, recorder
from .state import AppState
from .store import BUCKET_SECONDS, Unreadable

MOST_ASKED = 500            # addresses with a time, in one question
MOST_SHOWN = 20             # users of one of them
MOST_SPANS = 50             # addresses of a user, added up of the history
MOST_SEARCHED = 1000        # and searched in the log: more than there are days
TOP = 15                    # users in a list, as addresses with the mode off
MOST_PARTS = 40             # addresses under one of them


def brief(names: Names, role: str) -> dict | None:
    """For the page: are there names for this role, and how good are they?"""
    return names.brief() if names.seen_by(role) else None


def whose(names: Names, role: str, user: str, t0: int, t1: int
          ) -> reads.Whose:
    """A user's addresses for a search of the activity log."""
    if not names.seen_by(role):
        raise BadQuery("User names are not set up here.",
                       "نام کاربرها اینجا تنظیم نشده است.")
    gap = table.GAP_S if names.table.infer else 0
    got = names.find(user, t0 - gap, t1, role, MOST_SEARCHED)
    if not got["user"]:
        raise BadQuery(
            "More than one user has this in the name: choose one."
            if got["users"] else "No such user is known here.",
            "نام بیش از یک کاربر این را دارد: یکی را انتخاب کن."
            if got["users"] else "چنین کاربری اینجا شناخته نیست.")
    # What is known of each address, read once and not for each row.
    known = {ip: names.table.times(rows) for ip, rows in names.table.rows_of(
        {s["ip"] for s in got["spans"]}, t0 - 60, t1 + 60).items()}
    nobody, how = names.table.times(), names.brief()
    certain = names.certain_to()

    def judge(row: dict) -> tuple[bool, bool]:
        a, b = row_times(row)
        users, sure = known.get(row["ip"], nobody).whose(a, b)
        return got["user"] in users, bool(sure) and a <= certain
    return reads.Whose(got["user"], got["spans"], judge, got["spans_more"],
                       how["since"], how["first"], gap)


def whom(names: Names, role: str) -> Whom | None:
    """For lists that count users: None while they count addresses."""
    return whom_or_none(names) if brief(names, role) else None


def whom_or_none(names: Names) -> Whom | None:
    """For what is counted for nobody in particular: users if they are
    known, else addresses."""
    return whom_known(names) if names.on() and names.brief()["first"] \
        else None


def whom_known(names: Names) -> Whom:
    """The user of an address then, whatever the pages show now. For a role
    that sees the names."""
    @contextlib.contextmanager
    def asking(t0: int, t1: int) -> Iterator[Key]:
        now, certain = int(time.time()), names.certain_to()
        with names.table.asking(t0, t1) as of:
            yield _Key(of, now, certain)
    return asking


class _Key:
    """views.Key; and what it goes by for an address: as long as that is the
    same, so is every answer about a time that is over."""

    def __init__(self, of: Callable[[str], table.Times], now: int,
                 certain: int):
        self.of, self.now, self.certain = of, now, certain

    def __call__(self, ip: str, a: int, b: int) -> tuple[str, str]:
        b = max(a, min(b, self.now))
        users, sure = self.of(ip).whose(a, b)
        return UNSURE if users and not (sure and b <= self.certain) else (
            ("user", users[0]) if users else ("ip", ip))

    def known(self, ip: str) -> tuple:
        return self.certain, tuple(self.of(ip).rows)


def at(names: Names, role: str, asks: list) -> dict:
    """For each of `asks`, [address, from, to]: the users that had it."""
    how = brief(names, role)
    if how is None:
        return {"names": None, "who": []}
    who = names.who(asks, role)
    return {"names": how, **({"called": names.table.called(
        h.user for had, _ in who for h in had)} if how["first"] else {}),
        "who": [{"sure": bool(sure), "inferred": sure == table.INFERRED,
                 "more": len(had) > MOST_SHOWN,
                 "had": [{"user": h.user, "start": h.start, "end": h.end,
                          "shared": h.shared} for h in had[:MOST_SHOWN]]}
                for had, sure in who]}


def said(had: list[table.Had], sure: bool | str) -> str:
    """As text, for the CSV."""
    users = list(dict.fromkeys(h.user for h in had))
    return users[0] + (" (inferred)" if sure == table.INFERRED else ""
                       ) if sure else (
        f"{' | '.join(users)} (not certain)" if users else "")


def column(names: Names, role: str
           ) -> Callable[[list[tuple]], list[str]] | None:
    """The users of rows of the CSV, or None: no such column."""
    if not names.seen_by(role):
        return None

    def users(rows: list[tuple]) -> list[str]:
        certain = names.certain_to()
        got = names.who([(ip, *row_times({"t": t, "kind": kind}))
                         for t, ip, kind, *_ in rows], role)
        return [said(had, row[0] <= certain and sure)
                for row, (had, sure) in zip(rows, got, strict=True)]
    return users


PARTS = ("conns", "problems", "from_origin", "to_origin")
NOT_SURE = ("unsure", "")


def _spans(times: table.Times, user: str, t0: float) -> list[list]:
    return [[a, b] for a, b, u in times.rows
            if u == user and (b is None or b >= t0)]


def busiest(state: AppState, role: str, hours: float, limit: int = TOP
            ) -> dict:
    """The busiest users, each with all addresses of that one's own times
    (ipnames/shares.py), and among them the addresses that nobody is known
    for. The rest is `unsure` and, of those that are not in the list, `rest`:
    together what the history has."""
    try:
        rows = [*read_busiest(state, state.names, role, hours)]
    except Unreadable:          # nothing, as the other lists have then
        rows = []
    return busiest_of(state.names, role, hours, lambda: rows, limit)


What = tuple[str, str]                  # ("user", who), and so on
Counted = tuple[What, str, list[int]]   # an address, its numbers as in PARTS


def read_busiest(state: AppState, names: Names, role: str, hours: float
                 ) -> Iterator[Counted]:
    """Whose each address's traffic is, a share of the addresses after the
    other. One address can be more than one's."""
    now = int(time.time())
    certain = names.certain_to()
    keys: list[tuple[str, str | None]] = []

    def pieces(ips: list[str], since: int, step: int
               ) -> list[tuple[str, int, int]]:
        # Whoever is not told of the time before `first` sees the addresses
        # there. Who had one just before it counts all the same: a connection
        # after it may be that one's.
        first = max(since, -(-names.since(role) // step) * step)
        known = names.table.spans(first - shares.CARRY_S, now, ips)
        keys.clear()
        out = []
        for ip in ips:
            its = known.get(ip)
            of = [(first, table.FOR_EVER, "")] if its is None else \
                shares.pieces(names.table.times(its), first, now, step,
                              certain)
            for a, b, user in ([(since, first, "")] if since < first else []
                               ) + of:
                keys.append((ip, user))
                out.append((ip, a, b))
        return out
    for share in state.store.traffic_in(hours, pieces):
        rows: dict[tuple[What, str], list[int]] = {}
        for got in share:
            ip, user = keys[got["n"]]
            what = (NOT_SURE if user is shares.UNSURE else
                    ("user", user) if user else ("client_ip", ip))
            add(rows, (what, ip), [got[k] or 0 for k in PARTS])
        for (what, ip), n in rows.items():
            yield what, ip, n


def add(to: dict, key: Hashable, more: list[int]) -> None:
    had = to.get(key)
    if had is None:
        to[key] = [*more]
    else:
        for i, n in enumerate(more):
            had[i] += n


def size(row: dict) -> int:
    return row["from_origin"] + row["to_origin"]


def busiest_of(names: Names, role: str, hours: float,
               read: Callable[[], Iterable[Counted]], limit: int = TOP
               ) -> dict:
    """`read()`: all rows from the beginning. They are gone through twice, so
    that the addresses are kept only of those that are shown."""
    now = int(time.time())
    t0 = max(now - hours * 3600, names.since(role))
    of_all: dict[What, list[int]] = {}
    for what, _ip, n in read():
        add(of_all, what, n)
    order = sorted((w for w in of_all if w != NOT_SURE),
                   key=lambda w: (-sum(of_all[w][2:]), w))
    rows: dict[What, dict[str, list[int]]] = {
        w: {} for w in (*order[:limit], NOT_SURE)}
    for what, ip, n in read():
        if what in rows:
            add(rows[what], ip, n)

    def shown(what: tuple[str, str]) -> dict:
        kind, value = what
        of = sorted(((ip, dict(zip(PARTS, n, strict=True)))
                     for ip, n in rows[what].items()),
                    key=lambda e: -size(e[1]))
        out = {**dict(zip(PARTS, of_all[what], strict=True)),
               kind: value or True}
        if kind != "client_ip":
            out["ips"] = len(of)
            out["of"] = [{"client_ip": ip, **part, **(
                {"spans": _spans(names.table.times(known.get(ip, ())),
                                 value, t0)} if value else {})}
                for ip, part in of[:MOST_PARTS]]
        return out
    rest = {"rows": max(0, len(order) - limit),
            **{k: sum(of_all[what][i] for what in order[limit:])
               for i, k in enumerate(PARTS)}}
    known = names.table.rows_of(dict.fromkeys(
        ip for what in order[:limit] if what[0] == "user"
        for ip in rows[what]), int(t0) - shares.CARRY_S, now)
    top = [shown(what) for what in order[:limit]]
    called = names.table.called(r["user"] for r in top if "user" in r)
    for r in top:
        if r.get("user") in called:
            r["shown"] = called[r["user"]]
    return {"top_users": top, "rest": rest,
            "unsure": shown(NOT_SURE) if NOT_SURE in of_all else None}


def traffic(state: AppState, user: str, hours: float, role: str) -> dict:
    """The history of one user: of each address the steps that are certainly
    that one's (ipnames/shares.py)."""
    return traffic_of(state, *read_traffic(state, state.names, user, hours,
                                           role))


def read_traffic(state: AppState, names: Names, user: str, hours: float,
                 role: str) -> tuple[dict, float, dict[int, dict], list[dict],
                                     int]:
    """(who it is, the hours, the sums of each step, of each address, how
    many connections were not used)."""
    now, step = time.time(), BUCKET_SECONDS
    if role == "viewer":
        hours = min(hours, VIEWER_DAYS * 24)
    t0 = int(now - hours * 3600) // step * step
    found = names.find(user, t0, now, role)
    ips = list(dict.fromkeys(s["ip"] for s in found["spans"]))
    found["spans_more"] = found["spans_more"] or len(ips) > MOST_SPANS
    ips = ips[:MOST_SPANS]
    known = names.table.rows_of(
        ips, t0 - shares.CARRY_S, int(now) + step)
    certain = names.certain_to()
    steps: dict[int, dict] = {}
    clients, unused = [], 0
    for ip in ips:
        mine = dict.fromkeys(PARTS, 0)
        whose = shares.pieces(names.table.times(known.get(ip, [])),
                              t0, int(now),
                              step, certain)
        starts = [a for a, _b, _user in whose]
        for r in state.store.traffic_series(hours, ip):
            i = bisect.bisect_right(starts, r["bucket"]) - 1
            if i < 0 or whose[i][2] != found["user"]:
                continue
            unused += r["unused"] or 0
            at = steps.setdefault(r["bucket"], {
                "bucket": r["bucket"], **dict.fromkeys(PARTS, 0)})
            for k in PARTS:
                at[k] += r[k] or 0
                mine[k] += r[k] or 0
        clients.append({"client_ip": ip, **mine})
    return found, hours, steps, clients, unused


def traffic_of(state: AppState, found: dict, hours: float,
               steps: dict[int, dict], clients: list[dict], unused: int
               ) -> dict:
    now, step = time.time(), BUCKET_SECONDS
    clients.sort(key=lambda c: -(c["from_origin"] + c["to_origin"]))
    conns = sum(c["conns"] for c in clients)
    bad = sum(c["problems"] for c in clients)
    return {
        **found, "hours": hours, "ts": now, "bucket_seconds": step,
        "series": [steps[b] for b in sorted(steps)],
        "down": state.store.traffic_pauses(now - hours * 3600, now),
        "top_clients": clients, "top_snis": [],
        "problem_rate": {"conns": conns, "problems": bad,
                         "rate": bad / conns if conns else 0.0,
                         "unused": unused},
        "unused_since": state.store.unused_since()}


def _asked(items: object) -> list[tuple[str, int, int]]:
    """[[address, from, to], ...] as the page sends it."""
    out = []
    try:
        if len(items) > MOST_ASKED:
            raise ValueError
        for ip, t0, t1 in items:
            if type(t0) is not int or type(t1) is not int or \
                    not 0 <= t0 <= t1 < table.FOR_EVER:
                raise ValueError
            out.append((str(ipaddress.ip_address(str(ip)[:64])), t0, t1))
    except (TypeError, ValueError):
        raise HTTPException(400, M("That is not a list of addresses with "
                                   "their times.", "این فهرستی از آدرس‌ها با "
                                   "زمانشان نیست.")) from None
    return out


def _number(value: object, usual: float, least: float, most: float) -> float:
    """Typed into a field: what is none is the usual one."""
    try:
        got = float(value)      # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return usual
    return max(least, min(got, most)) if got == got else usual


def register(app: FastAPI, cfg: Config, state: AppState, guards: Guards,
             session_of: Callable[[Request], dict | None],
             lists: Reads) -> None:
    operator, names = guards.operator, state.names
    recent = shortcache.Recent(20, slow=100)
    recorded = recorder(state, guards)
    changing = systems_api.changing(state)

    def anybody(request: Request) -> dict:
        """Each role; what it may see is Names.seen_by."""
        sess = session_of(request)
        if not sess:
            raise HTTPException(401, "not authenticated")
        return sess

    async def asked(request: Request, sess: dict, **kinds) -> dict:
        """What the page asks. What is refused is written down, as anywhere;
        an answer is not: it would be a line for every look at a page."""
        try:
            guards.csrf(request, sess)
            body = await body_of(request, **kinds)
            if "asks" in kinds:
                body["asks"] = _asked(body.get("asks") or [])
            return body
        except HTTPException as exc:
            who, ip = guards.actor(sess, request)
            await asyncio.to_thread(
                state.store.audit, who,
                request.scope["path"].removeprefix(cfg.root_path)
                .removeprefix("/api/"), "refused", actor_ip=ip,
                detail=i18n.pick(exc.detail)[:2000])
            raise

    def role_of(sess: dict) -> str:
        return sess.get("r") or "operator"

    # -- for the pages ---------------------------------------------------
    @app.post("/api/names/at")
    async def api_names_at(request: Request, sess: dict = Depends(anybody)):
        """Nothing is changed and no other system is asked. For each of the
        asked: the users that had the address in that time, with theirs,
        and whether it is certain."""
        body = await asked(request, sess, asks=list)
        role = role_of(sess)

        return await asyncio.to_thread(at, names, role, body["asks"])

    @app.post("/api/names/find")
    async def api_names_find(request: Request, sess: dict = Depends(anybody)):
        """A user by name, and that one's addresses with their times: of
        the last `days`, which is all that the asker may see at most."""
        body = await asked(request, sess, user=str, days=NUMBER)
        days = _number(body.get("days"), 7, 1, 366)
        now = time.time()
        return await asyncio.to_thread(
            names.find, body.get("user") or "", int(now - days * 86400), now,
            role_of(sess))

    @app.post("/api/names/clients")
    async def api_names_clients(request: Request,
                                sess: dict = Depends(guards.session)):
        """What /api/traffic says of every address, with the busiest users
        in place of the busiest addresses. Null while addresses are shown."""
        body = await asked(request, sess, hours=NUMBER, client_ip=str)
        role = role_of(sess)
        hours = round(_number(body.get("hours"), 6, 0.25, 24 * 30), 2)
        ip = body.get("client_ip") or ""
        if ip and not plausible_ip(ip):
            raise HTTPException(400, i18n.NOT_AN_IP)

        def work() -> dict:
            how = brief(names, role)
            if not how or not how["first"]:
                return {"names": how, "traffic": None}
            # The same for everybody who looks, for a moment.
            return {"names": how, "traffic": lists.traffic(
                hours, ip, clients=lambda h: recent.get(
                    (h, role == "viewer", how["ok"], how["since"]),
                    lambda: busiest(state, role, h)))}
        try:
            return await asyncio.to_thread(work)
        except BadArgument as exc:
            raise HTTPException(exc.status, exc.msg) from None

    @app.post("/api/names/traffic")
    async def api_names_traffic(request: Request,
                                sess: dict = Depends(guards.session)):
        """What /api/traffic says, for one user: of each address the steps of
        the history that lie wholly in that user's own time."""
        body = await asked(request, sess, user=str, hours=NUMBER)
        return await asyncio.to_thread(
            traffic, state, body.get("user") or "",
            _number(body.get("hours"), 6, 0.25, 24 * 30), role_of(sess))

    # -- Settings: admins only -------------------------------------------
    @app.get("/api/settings/names")
    def api_names(sess: dict = Depends(operator)):
        return names.view()

    async def change(request: Request, sess: dict, what: str,
                     work: Callable, **kinds) -> dict:
        async with recorded(request, sess, f"names:{what}") as entry:
            body = await body_of(request, **kinds)
            more = await asyncio.to_thread(work, body, entry)
            return {**await asyncio.to_thread(names.view), **(more or {})}

    def typed(body: dict, entry) -> dict:
        it = names.wanted(body.get("url") or "", body.get("token") or "",
                          body.get("pin") or "")
        entry.target = outbound.host_of(it["url"])
        return it

    @app.post("/api/settings/names/test")
    async def api_names_test(request: Request,
                             sess: dict = Depends(operator)):
        """What is typed in, or else what is set up. Nothing is changed."""
        def work(body: dict, entry) -> dict:
            it = typed(body, entry) if body.get("url") else None
            steps = names.test(it)
            if not all(s["ok"] for s in steps):
                entry.outcome = "failed"
            return {"steps": steps}
        return await change(request, sess, "test", work, url=str, token=str,
                            pin=str)

    @app.post("/api/settings/names/set")
    async def api_names_set(request: Request, sess: dict = Depends(operator)):
        def work(body: dict, entry) -> dict:
            return {"steps": names.set(typed(body, entry), entry.actor,
                                       held=changing)}
        return await change(request, sess, "set", work, url=str, token=str,
                            pin=str)

    @app.post("/api/settings/names/switch")
    async def api_names_switch(request: Request,
                               sess: dict = Depends(operator)):
        """On or off; may the viewers see the names; and `first`: users are
        shown instead of addresses."""
        def work(body: dict, entry) -> None:
            what = {k: body[k] for k in ("on", "viewers", "first")
                    if isinstance(body.get(k), bool)}
            if not what:
                raise HTTPException(400, "on, viewers or first must be true "
                                         "or false")
            entry.detail = ", ".join(f"{k}: {'yes' if v else 'no'}"
                                     for k, v in what.items())
            entry.target = outbound.host_of(
                names.change(changing, **what)["url"])
        return await change(request, sess, "switch", work, on=bool,
                            viewers=bool, first=bool)

    @app.post("/api/settings/names/remove")
    async def api_names_remove(request: Request,
                               sess: dict = Depends(operator)):
        """The address and the token; with `forget` the stored names too."""
        def work(body: dict, entry) -> None:
            entry.target = outbound.host_of(names.remove(changing)["url"])
            if body.get("forget"):
                names.forget()
                entry.detail = "with the stored names"
        return await change(request, sess, "remove", work, forget=bool)

    @app.post("/api/settings/names/forget")
    async def api_names_forget(request: Request,
                               sess: dict = Depends(operator)):
        """Delete the stored names. Only while it is off: else they would
        come again."""
        def work(_body: dict, entry) -> None:
            with changing():
                if names.on():
                    raise HTTPException(409, M(
                        "Switch it off first: else the names come again.",
                        "اول خاموشش کن: وگرنه نام‌ها دوباره می‌آیند."))
                entry.detail = f"{names.forget()} files"
        return await change(request, sess, "forget", work)
