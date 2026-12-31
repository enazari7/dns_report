"""Traffic by group: the history and the activity log of both servers.

Connections, failures and data are added; what is a download and what is play
is judged by the sum, as if one server had seen it all. Users are counted
once: each server says who came, and not only how many.
"""

from __future__ import annotations

import time

from fastapi import HTTPException

from ... import groupuse, names_api
from ...groupuse_api import NO_GROUP, NO_HISTORY, NO_WINDOW
from ...settings_api import who_said
from ...store import Stopped as StoppedReading
from ...store import Unreadable
from ..lane import Stopped
from ..questions import HEAVY, Ctx, NotAnswered, Part, Question
from ..together import Rows, named, pauses, server, text

SUMS = ("conns", "problems", "from_origin", "to_origin")
DATA = ("conns", "from_origin", "to_origin")


def _window(body: dict) -> dict:
    hours = body.get("hours", 24)
    if hours not in groupuse.WINDOWS or isinstance(hours, bool):
        raise HTTPException(400, NO_WINDOW)
    return {"hours": hours}


def _dear(body: dict) -> bool:
    return body["hours"] >= 7 * 24


def _judge(ctx: Ctx) -> groupuse.Judge:
    parts = ctx.state.choices.about.parts()
    return groupuse.judge(ctx.cfg.groups_download_mb, ctx.cfg.groups_play_mb,
                          {n: it["part"] for n, it in parts.items()})


class _History:
    """What the history says when it cannot be read, in the page's words."""

    def __enter__(self) -> None:
        pass

    def __exit__(self, kind, exc, trace) -> None:
        if isinstance(exc, StoppedReading):
            raise Stopped from None
        if isinstance(exc, Unreadable):
            raise NotAnswered("history", NO_HISTORY) from None


# -- all groups ----------------------------------------------------------------------

def read_use(ctx: Ctx, body: dict) -> dict:
    t0 = ctx.now - body["hours"] * 3600
    with _History(), ctx.state.store.each_name(t0, ctx.now, ctx.stop) as rows:
        known, series = groupuse.read_table(
            rows, body["hours"], ctx.groups.group, ctx.stop)
    return {"names": [[n, *t[:5]] for n, t in known.items()],
            "series": {g: sorted(s.items()) for g, s in series.items()},
            "down": ctx.state.store.traffic_pauses(t0, ctx.now)}


def join_use(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    hours, state = body["hours"], ctx.state
    step = groupuse.step_of(hours)
    known: dict[str, list] = {}
    series: dict[str, dict[int, int]] = {}
    names = Rows(parts, SUMS)
    groups = Rows(parts, SUMS)
    for i, p in enumerate(parts):
        d, s = p.data, p.shift(step)
        for name, *values, group in d["names"]:
            row = dict(zip(SUMS, values, strict=True))
            names.add(i, name, row)
            groups.add(i, group, row)
            t = known.setdefault(name, [0, 0, 0, 0, group])
            for j, v in enumerate(values):
                t[j] += v
        for group, steps in d["series"].items():
            to = series.setdefault(group, {})
            for at, n in steps:
                to[at - s] = to.get(at - s, 0) + n
    got = groupuse.table_of(known, series, hours, _judge(ctx))
    for r in got["groups"]:
        r.update(groups.by(r["group"]))
    for r in got["downloads"]:
        r.update(names.by(r["sni"]))
    if len(parts) > 1:
        got["total"]["by"] = [{**server(p), **{k: sum(
            n[j + 1] for n in p.data["names"]) for j, k in enumerate(SUMS)}}
            for p in parts]
    have = state.groups.names()
    return {**got, "down": pauses(parts), "ts": time.time(),
            "kinds": {g: k for g, k in state.choices.kinds().items()
                      if g in have},
            "limits": {"download_mb": ctx.cfg.groups_download_mb,
                       "play_mb": ctx.cfg.groups_play_mb},
            "users": ctx.cfg.activity_enabled}


# -- how many used each ----------------------------------------------------------------

def _clean_users(body: dict) -> dict:
    also = body.get("also")
    return {**_window(body), "also": sorted({
        text(n) for n in also[:groupuse.MOST_DOWNLOADS]
        if isinstance(n, str)}) if isinstance(also, list) else []}


def read_users(ctx: Ctx, body: dict) -> dict:
    hours = min(body["hours"], groupuse.USERS_HOURS)
    whom = names_api.whom_known(ctx.names) if ctx.by_user else None
    who, of_groups, of_names, unsure = groupuse.read_users(
        ctx.cfg.activity_dir, int(ctx.now) - hours * 3600, int(ctx.now) + 1,
        ctx.groups.listed, whom, ctx.stop, body["also"])
    return {"who": who, "unsure": sorted(unsure),
            "groups": {g: f"{b:x}" for g, b in of_groups.items()},
            "names": {n: f"{b:x}" for n, b in of_names.items()}}


def join_users(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    at: dict[tuple[str, str], int] = {}
    sets: dict[str, dict[str, set[int]]] = {"groups": {}, "names": {}}
    unsure: set[str] = set()
    each = []
    for p in parts:
        d = p.data
        who = [tuple(w) for w in d["who"]]
        its = [at.setdefault(w, len(at)) for w in who]
        for what, all_of in sets.items():
            for key, text_ in d[what].items():
                bits = bin(int(text_, 16))[:1:-1]
                all_of.setdefault(key, set()).update(
                    its[i] for i, b in enumerate(bits) if b == "1")
        unsure.update(d["unsure"])
        each.append(groupuse.count_users(
            who, {g: int(b, 16) for g, b in d["groups"].items()},
            {n: int(b, 16) for n, b in d["names"].items()}, set(d["unsure"]),
            ctx.by_user))

    def bits_of(of: dict[str, set[int]]) -> dict[str, int]:
        return {k: groupuse.bits(i in its for i in range(len(at)))
                for k, its in of.items()}
    got = groupuse.count_users(list(at), bits_of(sets["groups"]),
                               bits_of(sets["names"]), unsure, ctx.by_user)
    return {**got, "hours": min(body["hours"], groupuse.USERS_HOURS),
            "by_user": ctx.by_user, **({"by": [
                {**server(p), "groups": e["groups"], "names": e["names"],
                 "all": e["all"]} for p, e in zip(parts, each, strict=True)]}
                if len(parts) > 1 else {})}


# -- one of them ------------------------------------------------------------------------

def _clean_open(body: dict) -> dict:
    return {**_window(body), "group": text(body.get("group"), 200)}


def read_open(ctx: Ctx, body: dict) -> dict:
    group, now = body["group"], int(ctx.now)
    with _History(), ctx.state.store.reading(ctx.stop) as read:
        rows = [r for r in ctx.state.store.name_totals(
            read, ctx.now - body["hours"] * 3600)
            if (ctx.groups.group(r["sni"]) or "") == group]
    out: dict = {"names": [[r["sni"], *(r[k] for k in SUMS)] for r in rows],
                 "who": None}
    if ctx.cfg.activity_enabled:
        lately = min(body["hours"], groupuse.BIGGEST_HOURS)
        out["who"] = [[*w, *t] for w, t in groupuse.read_biggest(
            ctx.cfg.activity_dir, now - lately * 3600, now + 1, group,
            ctx.groups.listed, names_api.whom_known(ctx.names)
            if ctx.by_user else None, ctx.stop).items()]
    return out


def join_open(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    group, state = body["group"], ctx.state
    if group and group not in state.groups.names():
        raise HTTPException(404, NO_GROUP)
    names, who = Rows(parts, SUMS), Rows(parts, DATA)
    recorded = False
    for i, p in enumerate(parts):
        for sni, *values in p.data["names"]:
            names.add(i, sni, {"sni": sni, **dict(zip(SUMS, values,
                                                      strict=True))})
        if p.data["who"] is not None:
            recorded = True
            for kind, value, *values in p.data["who"]:
                who.add(i, (kind, value), dict(zip(DATA, values,
                                                   strict=True)))
    got = groupuse.names_of(names.all.values(), group, lambda name: group,
                            _judge(ctx))
    said = state.choices.about.parts()
    sess = {"r": ctx.role}
    out = {**got, "group": group, "hours": body["hours"],
           "user_hours": min(body["hours"], groupuse.BIGGEST_HOURS),
           "by_user": ctx.by_user, "ts": time.time(), "users": None,
           "names": [{**r, "said": who_said(sess, said.get(r["sni"])),
                      **names.by(r["sni"])} for r in got["names"]]}
    if recorded:
        big = groupuse.biggest_of({k: [r[x] for x in DATA]
                                   for k, r in who.all.items()})
        for r in big["users"]:
            r.update(who.by(("ip", r["client_ip"]) if "client_ip" in r
                            else ("user", r["user"])))
        out.update(big, users=named(ctx, big["users"]))
    return out


def _times(most: int):
    return lambda ctx, body: (int(ctx.now) - min(
        body["hours"], most) * 3600 - 3600, int(ctx.now)) \
        if ctx.by_user else None


QUESTIONS = (
    Question("groups-use", read_use, join_use, lane=HEAVY, fresh=60,
             clean=_window, dear=_dear, seen="groups"),
    Question("groups-users", read_users, join_users, lane=HEAVY, fresh=60,
             clean=_clean_users, dear=_dear,
             times=_times(groupuse.USERS_HOURS)),
    Question("groups-open", read_open, join_open, lane=HEAVY, fresh=60,
             clean=_clean_open, dear=_dear, seen="groups",
             times=_times(groupuse.BIGGEST_HOURS)),
)
