"""DNS queries, and unusual use.

Each server says for every hour how much each user, or address, asked, and
its minutes with many questions one by one; the hours are laid beside each
other and added up by the code that does it for one server. So the busiest
hour and day are those of the sum. The busiest minute is, too, as far as the
minutes are known: one with less than asked.BIG questions on one server is
only in the sum of its hour, so the busiest minute of both may be a little
more than is said. A limit counts what a user asked of both.
"""

from __future__ import annotations

import base64
import contextlib
import dataclasses
import ipaddress
import struct
import time
import zlib
from array import array
from collections.abc import Iterator

from fastapi import HTTPException

from ... import i18n, names_api
from ...activity import asked, store, usage
from ...reads import plausible_ip
from ...settings_api import who_said
from ...unusual_api import NO_NAMES, UNKNOWN_HOURS
from ...usage_api import (
    MOST_ROWS,
    NOT_A_LIMIT,
    SORTS,
    TOO_LOW,
    csv_of,
    hours_back,
    notes,
    order,
    shown_row,
    whole,
)
from ..questions import ALL, HEAVY, LOGS, NOT_WHOLE, Ctx, NotAnswered, Part, Question
from ..together import named, one_of, server, text
from .history import joined_found

HOURS_A_PIECE = 6
HOUR = usage.HOUR


# -- the hours of a server, over the line -----------------------------------------------

def _hours(ctx: Ctx, t0: int, whom) -> Iterator[dict]:
    """Pieces: {who: [[what, value]], hours: [[hour, its columns, who each
    row is]]}."""
    done = 0
    for day, hours in usage.days(ctx.cfg.activity_dir, t0, int(ctx.now) + 1,
                                 whom, ctx.stop):
        at: dict[tuple, int] = {}
        out: list = []
        with contextlib.suppress(*store.ERRORS):    # damaged: its head is there
            for hour, h in hours:
                who = [at.setdefault(k, len(at)) for k in day.owners(hour, h)]
                packed = asked.Hour(
                    range(len(who)), h.n, h.bad, h.nx, h.top_at, h.top,
                    [b - a for a, b in zip(h.start, h.start[1:],
                                           strict=False)],
                    h.big_at, h.big_n).pack()
                out.append([hour, base64.b64encode(packed).decode(),
                            base64.b64encode(asked._pack([who])).decode()])
                done += 1
                ctx.progress(done, 0)
                if len(out) == HOURS_A_PIECE:
                    yield {"who": list(at), "hours": out}
                    at, out = {}, []
        if out:
            yield {"who": list(at), "hours": out}


class _Beside:
    """An hour of every server, as usage.Day says it of one."""

    def __init__(self, sums: list[dict[tuple, int]]):
        self.who: list[tuple] = []
        self.ips: list[str] = []        # every address so far
        self._at: dict[str, int] = {}
        self._sums = sums

    def lay(self, of: list[tuple[int, asked.Hour, list[tuple]]]
            ) -> asked.Hour:
        cols = [array("I") for _ in range(8)]
        self.who = []
        for i, h, who in of:
            self.who += who
            starts = [b - a for a, b in zip(h.start, h.start[1:],
                                            strict=False)]
            for c, more in zip(cols, (h.n, h.bad, h.nx, h.top_at, h.top,
                                      starts, h.big_at, h.big_n),
                               strict=True):
                c.extend(more)
            sums = self._sums[i]
            for k, n in zip(who, h.n, strict=True):
                sums[k] = sums.get(k, 0) + n
        ips = [self._at.setdefault(v, len(self._at)) for _, v in self.who]
        if len(self._at) != len(self.ips):
            self.ips = list(self._at)
        return asked.Hour(ips, *cols)

    def whose(self, hour: int, h: asked.Hour):
        out: list = [*self.who]
        return out, usage.together(out, h)

    def each_once(self, h: asked.Hour, counts: list[int]) -> list[int]:
        out: dict[tuple, int] = {}
        for k, n in zip(self.who, counts, strict=True):
            out[k] = out.get(k, 0) + n
        return list(out.values())


def _unpacked(p: Part) -> Iterator[tuple[int, asked.Hour, list]]:
    """(hour by the clock of this server, its columns, who each row is)."""
    s = p.shift(HOUR) // HOUR
    try:
        for piece in p.each():
            who = [tuple(w) for w in piece["who"]]
            for hour, columns, whose in piece["hours"]:
                w, = asked._unpack(base64.b64decode(whose))
                if type(hour) is not int:
                    raise ValueError
                yield (hour - s, asked.Hour.unpack(base64.b64decode(
                    columns)), [who[j] for j in w])
    except (ValueError, KeyError, IndexError, TypeError, struct.error,
            zlib.error):
        # Never half of it, as of a damaged day here.
        raise NotAnswered("failed", NOT_WHOLE) from None


def beside(parts: list[Part], sums: list[dict[tuple, int]]) -> usage.Days:
    """usage.days() of all of them. `sums` gets the questions of each user
    on each server. Never more than one piece of each server is unpacked."""
    day = _Beside(sums)

    def hours() -> Iterator[tuple[int, asked.Hour]]:
        its = [_unpacked(p) for p in parts]
        next_ = [next(g, None) for g in its]
        while any(next_):
            hour = min(n[0] for n in next_ if n)
            of = []
            for i, n in enumerate(next_):
                if n and n[0] == hour:
                    of.append((i, n[1], n[2]))
                    next_[i] = next(its[i], None)
            yield hour, day.lay(of)
    yield day, hours()


def _with_about(ctx: Ctx, pieces: Iterator[dict], about: dict
                ) -> Iterator[dict]:
    """The first piece says what the others are of."""
    yield {**about, "since": usage.since(ctx.cfg.activity_dir),
           "enabled": ctx.cfg.activity_enabled}
    yield from pieces


def _rest(parts: list[Part]) -> list[Part]:
    """The hours alone."""
    return [dataclasses.replace(p, pieces=p.pieces[1:]) for p in parts]


def _abouts(parts: list[Part]) -> dict:
    """Of the answer: since when there are counts on every one of them."""
    since = [p.data["since"] for p in parts]
    return {"enabled": any(p.data["enabled"] for p in parts),
            "since": None if None in since else max(since),
            **({"by": [{**server(p), "enabled": p.data["enabled"],
                        "since": p.data["since"]} for p in parts]}
               if len(parts) > 1 else {})}


def _by(parts: list[Part], sums: list[dict[tuple, int]], key: tuple) -> dict:
    return {"by": [{**server(p), "n": s.get(key, 0)}
                   for p, s in zip(parts, sums, strict=True)]} \
        if len(parts) > 1 else {}


def _whom(ctx: Ctx):
    return names_api.whom_known(ctx.names) if ctx.by_user else None


def _notes(ctx: Ctx, t0: float) -> list:
    return [] if ctx.role == "viewer" else notes(ctx.cfg, t0, ctx.now)


def _noted(parts: list[Part]) -> list:
    out = []
    for p in parts:
        for n in p.data["notes"]:
            out.append(n if len(parts) == 1 else i18n.M(
                f"{p.name}: {n['en']}", f"{i18n.ltr(p.name)}: {n['fa']}"))
    return out


# -- everybody -----------------------------------------------------------------------------

def _clean_table(body: dict) -> dict:
    return {"hours": one_of(body.get("hours"), usage.WINDOWS, 24),
            "sort": one_of(body.get("sort"), SORTS, "n"),
            "down": body.get("down") is not False,
            "q": text(body.get("q"), 200).lower()}


def read_table(ctx: Ctx, body: dict) -> Iterator[dict]:
    t0 = hours_back(ctx.now, body["hours"])
    yield from _with_about(ctx, _hours(ctx, t0, _whom(ctx)), {
        "t0": t0, "t1": int(ctx.now) + 1, "notes": _notes(ctx, t0)})


def table_of(ctx: Ctx, body: dict, parts: list[Part]
             ) -> tuple[usage.Table, list[int], list[dict[tuple, int]]]:
    """(the table of both, its rows in the order that was asked for, what
    each server has of each row)."""
    a = parts[0].data
    sums: list[dict[tuple, int]] = [{} for _ in parts]
    t = usage.table_of(beside(_rest(parts), sums), a["t0"], a["t1"],
                       ctx.by_user)
    find, had = body["q"], set()
    if plausible_ip(find):
        (who, _sure), = ctx.names.who([(find, t.t0, t.t1)], ctx.role)
        had = {h.user for h in who}
    return t, order(t, body["sort"], body["down"], find, had), sums


def join_table(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    t, rows, sums = table_of(ctx, body, parts)
    top = [{**shown_row(t.get(r)), **_by(parts, sums, t.who[r])}
           for r in rows[:MOST_ROWS]]
    return {"hours": body["hours"], "t0": t.t0, "ts": t.t1,
            **_abouts(parts), "rows": named(ctx, top), "found": len(rows),
            "found_others": t.others(rows), "unsure": t.unsure,
            "by_user": ctx.by_user, "spread": t.spread(), "big": asked.BIG,
            "notes": _noted(parts)}


# -- would a limit have been passed? -----------------------------------------------------------

def _clean_what_if(body: dict) -> dict:
    per, limit = body.get("per"), whole(body.get("limit"), 1, 10**9)
    if per not in usage.PER or limit is None:
        raise HTTPException(400, NOT_A_LIMIT)
    if per == "minute" and limit < asked.BIG:
        raise HTTPException(400, TOO_LOW)
    return {"per": per, "limit": limit}


def _days_back(now: float) -> int:
    d = time.localtime(now)
    return int(time.mktime((d.tm_year, d.tm_mon, d.tm_mday
                            - usage.WHAT_IF_DAYS, 0, 0, 0, 0, 0, -1)))


def read_what_if(ctx: Ctx, body: dict) -> Iterator[dict]:
    t0 = _days_back(ctx.now)
    yield from _with_about(ctx, _hours(ctx, t0, _whom(ctx)), {"t0": t0})


def join_what_if(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    got = usage.what_if_of(beside(_rest(parts), [{} for _ in parts]),
                           body["per"], body["limit"])
    return {**got, "t0": parts[0].data["t0"], "ts": time.time(),
            # What is asked of both in a minute, and of neither often, is
            # not known: there may be more of them.
            **({"least": body["per"] == "minute"} if len(parts) > 1 else {}),
            **{k: v for k, v in _abouts(parts).items() if k != "enabled"},
            "who": named(ctx, [shown_row(r) for r in got["who"]])}


# -- one user or address -------------------------------------------------------------------------

def _clean_one(body: dict) -> dict:
    ip, user = text(body.get("client_ip"), 64), text(body.get("user"), 200)
    hours = one_of(body.get("hours"), usage.WINDOWS, 24)
    if bool(ip) == bool(user) or ip and not plausible_ip(ip):
        raise HTTPException(400, i18n.NOT_AN_IP)
    return {"client_ip": str(ipaddress.ip_address(ip)) if ip else "",
            "user": user, "hours": hours}


def read_one(ctx: Ctx, body: dict) -> Iterator[dict]:
    now = int(ctx.now)
    t0 = hours_back(now, body["hours"])
    about: dict = {"t0": t0, "t1": now + 1, "ips": [body["client_ip"]],
                   "found": None}
    if not body["user"]:
        yield from _with_about(ctx, _hours(ctx, t0, None), about)
        return
    names = ctx.names
    found = names.find(body["user"], t0, now, ctx.role)
    ips = {s["ip"] for s in found["spans"]}
    known = {a: names.table.times(rows) for a, rows in names.table.rows_of(
        ips, t0 - HOUR, now + 60).items()}
    certain = names.certain_to()
    # Of each address the hours that are certainly that one's.
    mine: dict[str, list[int]] = {}
    for hour in range(t0 // HOUR, now // HOUR + 1):
        end = min(hour * HOUR + HOUR - 1, max(now, hour * HOUR))
        for a, times in known.items():
            users, sure = times.whose(hour * HOUR, end)
            if sure and end <= certain and users == [found["user"]]:
                mine.setdefault(a, []).append(hour)
    yield from _with_about(ctx, _hours(ctx, t0, None), {
        **about, "ips": sorted(known), "mine": mine, "found": found})


def join_one(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    a = parts[0].data
    more: dict = {}
    ips = set(a["ips"])
    mine: dict[str, set[int]] = {}
    if body["user"]:
        found = joined_found(ctx, [p.data["found"] for p in parts])
        more = {k: found[k] for k in ("users", "more", "user")}
        same = [p for p in parts if p.data["found"]["user"] == found["user"]]
        # Both of them say so, or the one that knows of the address at all.
        for ip in {ip for p in same for ip in p.data["ips"]}:
            of = [{h - p.shift(HOUR) // HOUR
                   for h in p.data["mine"].get(ip, ())}
                  for p in same if ip in p.data["ips"]]
            mine[ip] = set.intersection(*of)
        ips = set(mine)
    each = [_of_these(p, ips, _is(mine, body)) for p in _rest(parts)] \
        if len(parts) > 1 else []
    got = usage.one_of(beside(_rest(parts), [{} for _ in parts]), a["t0"],
                       a["t1"], ips, _is(mine, body))
    out = {**got, **more, "span": body["hours"], **_abouts(parts)}
    if each:
        for row, e in zip(out["by"], each, strict=True):
            row.update(e)
    return out


def _of_these(p: Part, ips: set[str], mine) -> dict:
    """What one server has of these addresses."""
    out = dict.fromkeys(("n", "failed", "nx"), 0)
    for hour, h, who in _unpacked(p):
        for i, (_, ip) in enumerate(who):
            if ip in ips and mine(ip, hour):
                out["n"] += h.n[i]
                out["failed"] += h.bad[i]
                out["nx"] += h.nx[i]
    return out


def _is(mine: dict[str, set[int]], body: dict):
    if not body["user"]:
        return lambda ip, hour: True
    return lambda ip, hour: hour in mine.get(ip, ())


# -- unusual use --------------------------------------------------------------------------------

def read_unusual(ctx: Ctx, body: dict) -> dict:
    from ...unusual_api import view
    return {**view(ctx.state, {"r": ctx.role}), "notes": []}


def join_unusual(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    """What is unusual is said by each server of what it saw itself: whose it
    is stands beside it. What an admin knows of is known on this one, and
    left out for both."""
    out = {k: v for k, v in parts[0].data.items() if k != "notes"}
    if len(parts) == 1:
        return out
    known = ctx.state.choices.known()
    rows: dict[str, list[dict]] = {"on": [], "ended": []}
    kinds: dict[str, set[str]] = {}
    for p in parts:
        s = p.shift()

        def mine(e: dict, s=s, p=p) -> dict:
            e = {**e, **server(p)}
            for k in ("since", "last", "ended"):
                if e.get(k):
                    e[k] -= s
            return e
        for what, all_of in rows.items():
            all_of += [mine(e) for e in p.data[what]
                       if e["client_ip"] not in known]
        for r in p.data["known"]:
            kinds.setdefault(r["client_ip"], set()).update(r["now"])
        if not p.here:          # what is not known of over there
            for e in p.data["on"]:
                if e["client_ip"] in known:
                    kinds.setdefault(e["client_ip"], set()).add(e["kind"])
    rows["on"].sort(key=lambda e: (-e["since"], e["client_ip"], e["kind"]))
    rows["ended"].sort(key=lambda e: -e["ended"])
    at = [p.data["at"] for p in parts]
    return {**out, **rows, "ts": time.time(),
            "enabled": any(p.data["enabled"] for p in parts),
            "recording": any(p.data["recording"] for p in parts),
            "fresh": all(p.data["fresh"] for p in parts if p.data["enabled"]),
            "at": None if None in at else min(at),
            "known": [{"client_ip": ip, **(who_said(
                {"r": ctx.role}, it) or {}), "now": sorted(kinds.get(ip, ()))}
                for ip, it in sorted(known.items(),
                                     key=lambda x: -x[1]["at"])],
            "by": [{**server(p), "at": p.data["at"],
                    "enabled": p.data["enabled"], "fresh": p.data["fresh"],
                    "recording": p.data["recording"]} for p in parts]}


def read_unknown(ctx: Ctx, body: dict) -> Iterator[dict]:
    how = names_api.brief(ctx.names, ctx.role)
    if not how:
        raise NotAnswered("asked", NO_NAMES)
    since = how.get("since")
    t0 = max(hours_back(ctx.now, UNKNOWN_HOURS), -int(
        -(since or 0) // HOUR) * HOUR)
    yield from _with_about(ctx, _hours(ctx, t0, names_api.whom_known(
        ctx.names)), {"t0": t0, "t1": int(ctx.now) + 1, "ok": how.get("ok"),
                      "first": since})


def join_unknown(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    a = parts[0].data
    sums: list[dict[tuple, int]] = [{} for _ in parts]
    t = usage.table_of(beside(_rest(parts), sums), a["t0"], a["t1"], True)
    col = t.col["n"]
    rows = sorted((r for r, (kind, _) in enumerate(t.who) if kind == "ip"),
                  key=lambda r: -col[r])
    return {"hours": UNKNOWN_HOURS, "t0": t.t0, "ts": t.t1,
            "since": a["first"], "ok": a["ok"], "found": len(rows),
            "n": sum(col[r] for r in rows), "all": sum(col) + t.unsure,
            "unsure": t.unsure, "rows": [
                {**shown_row(t.get(r)), **_by(parts, sums, t.who[r])}
                for r in rows[:MOST_ROWS]]}


def join_export(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    return {"rows": len(table_of(ctx, body, parts)[1])}


def file_export(ctx: Ctx, body: dict, parts: list[Part], missing: list[str]
                ) -> tuple[str, Iterator[str]]:
    """The table of all rows; what each server has of a row is at its end."""
    t, rows, sums = table_of(ctx, body, parts)
    more = [(f"queries_{p.name}", [s.get(t.who[r], 0) for r in rows])
            for p, s in zip(parts, sums, strict=True)]
    said = [*missing, *(n["en"] for n in _noted(parts))]
    return f"queries-{store.day_of(t.t1)}.csv", iter(
        [csv_of(t, rows, said, more)])


def _may_export(ctx: Ctx):
    return i18n.NO_EXPORT if ctx.role == "support" and \
        not ctx.state.choices.support_export() else None


def _times(hours):
    return lambda ctx, body: (int(ctx.now) - (hours(body) + 1) * HOUR,
                              int(ctx.now))


def _dear(body: dict) -> bool:
    return body["hours"] >= 7 * 24


QUESTIONS = (
    Question("usage-table", read_table, join_table, lane=HEAVY, fresh=60,
             clean=_clean_table, dear=_dear, seen="usage",
             times=_times(lambda b: b["hours"])),
    Question("usage-export", read_table, join_export, lane=HEAVY, fresh=60,
             who=LOGS, clean=_clean_table, dear=_dear, may=_may_export,
             file=file_export, times=_times(lambda b: b["hours"]),
             says=lambda ctx, body: (
                 "usage:export", f"{body['hours']} hours")),
    Question("usage-what-if", read_what_if, join_what_if, lane=HEAVY,
             fresh=60, clean=_clean_what_if, dear=lambda body: True,
             seen="usage", times=_times(
                 lambda b: 24 * (usage.WHAT_IF_DAYS + 1))),
    Question("usage-one", read_one, join_one, lane=HEAVY, fresh=60,
             who=ALL, clean=_clean_one, dear=_dear, seen="usage",
             times=_times(lambda b: b["hours"])),
    Question("unusual", read_unusual, join_unusual, fresh=30, seen="unusual",
             acts=True, clean=lambda body: {}),
    Question("unusual-unknown", read_unknown, join_unknown, lane=HEAVY,
             fresh=60, seen="unusual", acts=True, clean=lambda body: {},
             times=_times(lambda b: UNKNOWN_HOURS)),
)
