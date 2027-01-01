"""Traffic: the history of both servers.

Connections, failures and data of a step, an address or a name are added. A
user is one, with the addresses that each server knows it had there. "Share
that failed" is worked out from the sums, never from the two shares.
"""

from __future__ import annotations

import itertools
import time
from collections.abc import Iterator

from fastapi import HTTPException

from ... import games, health, i18n, names_api
from ...gametests_api import with_series
from ...names_api import PARTS
from ...reads import plausible_ip
from ...store import BUCKET_SECONDS, Unreadable
from ..questions import (
    HEAVY,
    NO_HISTORY,
    QUICK,
    Ctx,
    NotAnswered,
    Part,
    Question,
)
from ..together import Rows, latest, number, pauses, server, text

TOP = 15
LONG_H = 24
STEP = (*PARTS, "unused")


def _back(ctx: Ctx, hours: float) -> int:
    return int((ctx.now - hours * 3600) // BUCKET_SECONDS * BUCKET_SECONDS)


def _hours(body: dict) -> float:
    return round(number(body.get("hours"), 6, 0.25, 24 * 30), 2)


def _dear(body: dict) -> bool:
    return body["hours"] >= 7 * 24


def _lane(body: dict) -> str:
    return HEAVY if body["hours"] > LONG_H else QUICK


# -- everybody ---------------------------------------------------------------------

def _clean(body: dict) -> dict:
    ip = text(body.get("client_ip"), 64)
    if ip and not plausible_ip(ip):
        raise HTTPException(400, i18n.NOT_AN_IP)
    return {"hours": _hours(body), "client_ip": ip,
            "users": body.get("users") is not False}


def _rows(rows: list[dict], what: str, *keys: str) -> list[list]:
    """`what` as it is: a name may be empty."""
    return [[r[what], *(r[k] or 0 for k in keys)] for r in rows]


A_PIECE = 2000                  # addresses


def read_traffic(ctx: Ctx, body: dict) -> Iterator[dict]:
    store, hours, ip = ctx.state.store, body["hours"], body["client_ip"]
    with store.aside() as read:
        out = {
            "series": _rows(store.traffic_series(hours, ip, read=read),
                            "bucket", *STEP),
            "snis": _rows(store.name_totals(read, _back(ctx, hours)), "sni",
                          *PARTS)}
        ctx.turn.check()
        rate = store.problem_rate(minutes=hours * 60, read=read)
        out["rate"] = {k: rate.get(k) or 0 for k in (
            "conns", "problems", "unused")}
        by_user = ctx.by_user and body["users"]
        if not by_user:
            out["clients"] = _rows(store.top_talkers(
                hours, 1_000_000, read=read, least=0), "client_ip", *PARTS,
                "last_bucket")
    if by_user:
        out["users"] = []
    yield {**out, "by_user": by_user, "ts": ctx.now,
           "down": store.traffic_pauses(ctx.now - hours * 3600, ctx.now),
           "unused_since": store.unused_since()}
    if by_user:
        rows = names_api.read_busiest(ctx.state, ctx.names, ctx.role, hours)
        try:
            while some := list(itertools.islice(rows, A_PIECE)):
                yield {"users": [[*what, ip, *n] for what, ip, n in some]}
        except Unreadable:
            if not ctx.here:        # its page says so; a sum does not
                raise NotAnswered("history", NO_HISTORY) from None


def _series(parts: list[Part]) -> list[dict]:
    at: dict[int, dict] = {}
    for p in parts:
        s = p.shift(BUCKET_SECONDS)
        for bucket, *values in p.data["series"]:
            row = at.setdefault(bucket - s, {
                "bucket": bucket - s, **dict.fromkeys(STEP, 0)})
            for k, v in zip(STEP, values, strict=False):
                row[k] += v
    return [at[b] for b in sorted(at)]


def _size(r: dict) -> int:
    return r["from_origin"] + r["to_origin"]


def join_traffic(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    by_user = parts[0].data["by_user"]
    snis = Rows(parts, PARTS)
    seen: dict[str, int] = {}               # an address, when last
    each = [p.data for p in parts]

    def rows(p: Part) -> Iterator[names_api.Counted]:
        for d in p.each():
            for ip, *values, _last in d.get("clients", ()):
                # Of a server that says no names here: addresses, in a list
                # of users as well.
                yield ("client_ip", ip), ip, values
            for kind, value, ip, *values in d.get("users", ()):
                yield (kind, value), ip, values
    for i, (p, d) in enumerate(zip(parts, each, strict=True)):
        for sni, *values in d["snis"]:
            snis.add(i, sni, {"sni": sni, **dict(zip(PARTS, values,
                                                     strict=True))})
        for ip, *_values, last in d.get("clients", ()):
            seen[ip] = max(seen.get(ip, 0), last - p.shift(BUCKET_SECONDS))

    def by(few: dict[names_api.What, dict]) -> None:
        """What each server has of the few that are shown."""
        if len(parts) < 2:
            return
        for p in parts:
            of: dict[names_api.What, list[int]] = {w: [0] * 4 for w in few}
            for what, _ip, values in rows(p):
                if what in few:
                    names_api.add(of, what, values)
            for what, r in few.items():
                r.setdefault("by", []).append(
                    {**server(p), **dict(zip(PARTS, of[what], strict=True))})
    rate = {k: sum(d["rate"][k] for d in each)
            for k in ("conns", "problems", "unused")}
    top = sorted(snis.all.values(), key=lambda r: -_size(r))[:TOP]
    out = {
        "hours": body["hours"], "ts": time.time(),
        "client_ip": body["client_ip"], "bucket_seconds": BUCKET_SECONDS,
        "series": _series(parts),
        "top_snis": [{**r, **snis.by(r["sni"])} for r in top],
        "problem_rate": {
            "conns": rate["conns"], "problems": rate["problems"],
            "rate": rate["problems"] / rate["conns"] if rate["conns"]
            else 0.0, "unused": rate["unused"]},
        "down": pauses(parts),
        "unused_since": latest(p.data["unused_since"] for p in parts),
        "disclaimer": i18n.NOT_ACCOUNTING}
    if len(parts) > 1:
        out["by"] = [{**server(p), **p.data["rate"]} for p in parts]
    if not by_user:
        who: dict[str, list[int]] = {}
        for p in parts:
            for _what, ip, values in rows(p):
                names_api.add(who, ip, values)
        most = sorted((ip for ip, n in who.items() if n[0]),
                      key=lambda ip: -sum(who[ip][2:]))[:TOP]
        out["top_clients"] = [
            {"client_ip": ip, **dict(zip(PARTS, who[ip], strict=True)),
             "last_bucket": seen[ip]} for ip in most]
        by({("client_ip", r["client_ip"]): r for r in out["top_clients"]})
        return {"names": names_api.brief(ctx.names, ctx.role), "by_user":
                False, "traffic": out}
    got = names_api.busiest_of(
        ctx.names, ctx.role, body["hours"],
        lambda: itertools.chain.from_iterable(map(rows, parts)))
    by({("user", r["user"]) if "user" in r else ("client_ip", r["client_ip"]):
        r for r in got["top_users"]} | (
            {names_api.NOT_SURE: got["unsure"]} if got["unsure"] else {}))
    return {"names": names_api.brief(ctx.names, ctx.role), "by_user": True,
            "traffic": {**out, **got}}


def times_traffic(ctx: Ctx, body: dict) -> tuple[int, int] | None:
    return (_back(ctx, body["hours"]) - 8100, int(ctx.now)) \
        if ctx.by_user and body.get("users", True) else None


# -- one user ----------------------------------------------------------------------

def _clean_user(body: dict) -> dict:
    return {"user": text(body.get("user"), 200), "hours": _hours(body)}


def read_user(ctx: Ctx, body: dict) -> dict:
    found, hours, steps, clients, unused = names_api.read_traffic(
        ctx.state, ctx.names, body["user"], body["hours"], ctx.role)
    return {"found": found, "hours": hours, "unused": unused,
            "series": [[s["bucket"], *(s[k] for k in PARTS)]
                       for s in steps.values()], "clients": clients,
            "down": ctx.state.store.traffic_pauses(
                ctx.now - hours * 3600, ctx.now)}


def joined_found(ctx: Ctx, founds: list[dict], most: int = 500) -> dict:
    """names.find() of each server as one: a user that only one of them
    knows, or an address of a time that only one has kept."""
    out = {**founds[0]}
    for f in founds[1:]:
        out["users"] = list(dict.fromkeys([*out["users"], *f["users"]]))
        out["more"] = out["more"] or f["more"]
        if f.get("shown"):
            out["shown"] = {**f["shown"], **out.get("shown", {})}
        if not out["user"] and f["user"]:
            out.update(user=f["user"], spans=f["spans"],
                       spans_more=f["spans_more"])
        elif out["user"] and f["user"] == out["user"]:
            has = {(s["ip"], s["start"]) for s in out["spans"]}
            out["spans"] = sorted([*out["spans"], *(
                s for s in f["spans"] if (s["ip"], s["start"]) not in has)],
                key=lambda s: (-s["start"], s["ip"]))
            out["spans_more"] = (out["spans_more"] or f["spans_more"]
                                 or len(out["spans"]) > most)
            out["spans"] = out["spans"][:most]
    return out


def join_user(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    found = joined_found(ctx, [p.data["found"] for p in parts])
    # Of another user than ours: a text that can mean two of them.
    same = [p for p in parts if p.data["found"]["user"] in (
        "", found["user"])]
    clients = Rows(same, PARTS)
    for i, p in enumerate(same):
        for r in p.data["clients"]:
            clients.add(i, r["client_ip"], r)
    steps = {s["bucket"]: {k: v for k, v in s.items() if k != "unused"}
             for s in _series(same)}
    out = names_api.traffic_of(
        ctx.state, found, max(p.data["hours"] for p in parts), steps,
        [{**r, **clients.by(ip)} for ip, r in clients.all.items()],
        sum(p.data["unused"] for p in same))
    out["down"] = pauses(same)
    if len(parts) > 1:
        out["by"] = [{**server(p), **{k: sum(
            r[k] for r in p.data["clients"]) for k in PARTS}} for p in same]
    return out


# -- a game --------------------------------------------------------------------------

def _clean_game(body: dict) -> dict:
    return {"group": text(body.get("group"), 200)}


def read_game(ctx: Ctx, body: dict) -> dict:
    state = ctx.state
    names, failed, steps, down = games.read_group(
        body["group"], state.store, state.names_in(health.WINDOW_MINUTES),
        ctx.groups, state.window, state.choices.hidden(), ctx.now, well=True)
    return {"names": names, "failed": failed, "down": down,
            "steps": [[b, *v] for b, v in steps.items()],
            "tests": ctx.shown("games", with_series(
                state, body["group"], games.CHART_HOURS))}


def join_game(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    names = Rows(parts, ("conns", "problems"))
    clients = Rows(parts, ("problems",))
    failed: dict[str, dict[str, int]] = {}
    steps: dict[int, list[int]] = {}
    tests = []
    for i, p in enumerate(parts):
        d, s = p.data, p.shift(BUCKET_SECONDS)
        for r in d["names"]:
            names.add(i, r["sni"], r)
        for name, by in d["failed"].items():
            to = failed.setdefault(name, {})
            for ip, n in by.items():
                to[ip] = to.get(ip, 0) + n
                clients.add(i, ip, {"problems": n})
        for bucket, conns, problems in d["steps"]:
            at = steps.setdefault(bucket - s, [0, 0])
            at[0] += conns
            at[1] += problems
        tests += [{**t, **(server(p) if len(parts) > 1 else {})}
                  for t in d["tests"]]
    out = games.opened_of(
        body["group"], [r for r in names.all.values() if r["problems"]],
        failed, steps, pauses(parts), time.time())
    for r in out["names"]:
        r.update(names.by(r["sni"]))
    for r in out["clients"]:
        r.update(clients.by(r["client_ip"]))
    return {**out, "tests": tests}


QUESTIONS = (
    Question("traffic", read_traffic, join_traffic, clean=_clean, fresh=20,
             lane=_lane, times=times_traffic, dear=_dear),
    Question("user-traffic", read_user, join_user, clean=_clean_user,
             fresh=10, dear=_dear, times=lambda ctx, body: (
                 _back(ctx, body["hours"]) - 8100, int(ctx.now))),
    Question("game", read_game, join_game, clean=_clean_game, fresh=10),
)
