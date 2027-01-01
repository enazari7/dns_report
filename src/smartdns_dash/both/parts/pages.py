"""The pages that put rows side by side: Live, one address, problems, the
game tests, network quality, speed and components, and what is known of users.

Nothing is added up here but counts of rows. Every row has its server.
"""

from __future__ import annotations

import time

from fastapi import HTTPException

from ... import i18n, names_api, ping, resources
from ...i18n import M
from ...reads import plausible_ip
from ..questions import ALL, Ctx, Part, Question
from ..together import number, server, text
from .history import joined_found

FEED_ROWS = 200
MOST_EVENTS = 100
FAR_APART_S = 120           # the same trouble, seen a little later over there


def _tag(parts: list[Part], p: Part) -> dict:
    return server(p) if len(parts) > 1 else {}


def _moved(row: dict, s: int, keys: tuple[str, ...]) -> dict:
    return {**row, **{k: row[k] - s for k in keys if row.get(k)}} \
        if s else dict(row)


# -- Live ------------------------------------------------------------------------------

def _clean_feed(body: dict) -> dict:
    return {"limit": int(number(body.get("limit"), FEED_ROWS, 1, 2000)),
            "client_ip": text(body.get("client_ip"), 64),
            "sni": text(body.get("sni")).lower(),
            "problems_only": body.get("problems_only") is True}


def read_feed(ctx: Ctx, body: dict) -> dict:
    state = ctx.state
    return {"rows": state.recent(**body), "seq": state.feed_seq,
            "total": len(state.feed)}


def join_feed(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    """The oldest first, as the feed of one server."""
    rows = [{**_moved(r, p.shift(), ("ts",)), **_tag(parts, p)}
            for p in parts for r in p.data["rows"]]
    rows.sort(key=lambda r: r["ts"])
    return {"rows": rows[-body["limit"]:], "seq": parts[0].data["seq"],
            "total": sum(p.data["total"] for p in parts)}


def read_clients(ctx: Ctx, body: dict) -> dict:
    return {"clients": ctx.state.feed_clients()}


def join_clients(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    seen: dict[str, dict] = {}
    for p in parts:
        s = p.shift()
        for r in p.data["clients"]:
            had = seen.get(r["client_ip"])
            if had is None:
                seen[r["client_ip"]] = _moved(r, s, ("last_ts",))
                continue
            had["last_ts"] = max(had["last_ts"], r["last_ts"] - s)
            for k in ("count", "problems", "bytes", "unused"):
                had[k] += r[k]
    return {"clients": sorted(seen.values(), key=lambda x: -x["last_ts"])}


# -- one address ---------------------------------------------------------------------------

def _clean_client(body: dict) -> dict:
    ip = text(body.get("client_ip"), 64)
    if not plausible_ip(ip):
        raise HTTPException(400, i18n.NOT_AN_IP)
    return {"client_ip": ip,
            "limit": int(number(body.get("limit"), 300, 1, 2000))}


def read_client(ctx: Ctx, body: dict) -> dict:
    return ctx.shown("client", ctx.reads.client(body["client_ip"],
                                                body["limit"]))


def join_client(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    """Which of the two did not take a name through itself is what is looked
    for here: a name has a row for each server."""
    if len(parts) == 1:
        return parts[0].data
    rows, names, errors = [], {"unproxied": [], "proxied": []}, []
    for p in parts:
        s, grep = p.shift(), p.data["grepq"]
        rows += [{**_moved(r, s, ("ts",)), **server(p)}
                 for r in p.data["proxy_rows"]]
        for which, all_of in names.items():
            all_of += [{**_moved(e, s, ("first_seen", "last_seen",
                                        "client_seen")), **server(p)}
                       for e in grep.get(which, [])]
        if e := grep.get("error"):
            e = e if isinstance(e, dict) else M(str(e), str(e))
            errors.append(M(f"{p.name}: {e['en']}",
                            f"{i18n.ltr(p.name)}: {e['fa']}"))
    rows.sort(key=lambda r: r["ts"])
    for all_of in names.values():
        all_of.sort(key=lambda e: -(e.get("client_seen") or 0))
    grep = parts[0].data["grepq"]
    return {**parts[0].data, "proxy_rows": rows[-body["limit"]:],
            "proxy_sni_count": len({r["sni"] for r in rows if r["sni"]}),
            "grepq": {**grep, **names,
                      "rows": sum(p.data["grepq"]["rows"] for p in parts),
                      # Of one of them the names are there all the same.
                      "error": errors[0] if len(errors) == len(parts)
                      else None, "part_error": errors[0] if errors
                      and len(errors) < len(parts) else None}}


# -- problems -------------------------------------------------------------------------------

_EVENT_TIMES = ("started_at", "last_seen", "resolved_at", "acked_at",
                "notified_at")


def _clean_events(body: dict) -> dict:
    return {"limit": int(number(body.get("limit"), MOST_EVENTS, 1, 500)),
            "open_only": body.get("open_only") is True}


def read_events(ctx: Ctx, body: dict) -> dict:
    return ctx.shown("events", ctx.reads.events(body["limit"],
                                                body["open_only"]))


_RANK = {"critical": 0, "warning": 1}


def _same_time(a: dict, b: dict) -> bool:
    def ends(e: dict) -> float:
        return e["resolved_at"] or float("inf")
    return a["started_at"] <= ends(b) + FAR_APART_S and \
        b["started_at"] <= ends(a) + FAR_APART_S


def _events(lists: list[tuple[Part, list[dict]]]) -> list[dict]:
    """The rows of this server's own, each with the one of the other server
    that is the same trouble at the same time; and the others."""
    out: list[dict] = []
    for p, rows in lists:
        s, taken = p.shift(), set()
        for e in rows:
            e = {**_moved(e, s, _EVENT_TIMES), "server": p.name,
                 "here": p.here}
            mine = {**server(p), **{k: e.get(k) for k in (
                "id", "started_at", "last_seen", "resolved_at", "severity",
                "detail_en", "detail_fa", "parts", "subject")}}
            same = None if p.here else next(
                (i for i, x in enumerate(out) if i not in taken
                 and x["here"] and x["fingerprint"] == e["fingerprint"]
                 and _same_time(x, e)), None)
            if same is None:
                out.append({**e, "by": [mine]})
            else:
                taken.add(same)
                x = out[same]
                x["by"].append(mine)
                if _RANK.get(e["severity"], 2) < _RANK.get(x["severity"], 2):
                    x["severity"] = e["severity"]
    return out


def join_events(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    """What is done with a problem (seen, a note) is done on the server that
    has it."""
    here = parts[0].data
    if len(parts) == 1:
        return here
    def ended(e: dict) -> float:
        return max(x["resolved_at"] or x["last_seen"] or 0 for x in e["by"])
    notes = {}
    for p in reversed(parts):
        notes.update(p.data["notes"])
    return {**here, "notes": notes,
            "open": sorted(_events([(p, p.data["open"]) for p in parts]),
                           key=lambda e: (_RANK.get(e["severity"], 2),
                                          -e["started_at"])),
            "recent": sorted(_events([(p, p.data["recent"]) for p in parts]),
                             key=ended, reverse=True)[:body["limit"]],
            "planned_by": [{**server(p), "planned": p.data["planned"]}
                           for p in parts]}


# -- the game tests ---------------------------------------------------------------------------

def read_tests(ctx: Ctx, body: dict) -> dict:
    return ctx.shown("games", {
        "minutes": ctx.cfg.tests_minutes,
        "tests": ctx.state.tests.view(ctx.groups.listed)})


def join_tests(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    """The tests of this server, each with what the same one says on the
    other, and those that only the other has."""
    out: list[dict] = []
    at: dict[tuple, dict] = {}
    for p in parts:
        s = p.shift()
        for t in p.data["tests"]:
            t = _moved(t, s, ("ts", "since"))
            key = t["sni"], t["port"], t["kind"]
            row = at.get(key)
            if row is None:
                row = at[key] = {**t, **_tag(parts, p)}
                out.append(row)
                if len(parts) > 1:
                    row["by"] = []
            if len(parts) > 1:
                row["by"].append({**server(p), **{k: t[k] for k in (
                    "id", "state", "since", "ts", "failed", "place", "why",
                    "ms", "steps")}})
    from ...gametests import MOST
    return {"ts": time.time(), "minutes": parts[0].data["minutes"],
            "most": MOST, "tests": out}


# -- side by side ----------------------------------------------------------------------------

STATUS = ("ts", "dnsdist", "services", "domains", "staleness", "activate",
          "logs", "activity", "history", "server", "identity", "error")


def _clean_side(body: dict) -> dict:
    what = body.get("what")
    if what not in ("ping", "net", "status"):
        raise HTTPException(400, "no such question")
    hours = body.get("hours") or 6
    if what == "status":
        return {"what": what, "hours": 0}
    if type(hours) is not int or hours not in ping.STEPS:
        raise HTTPException(400, "hours must be 1, 6, 24 or 168")
    return {"what": what, "hours": hours}


def read_side(ctx: Ctx, body: dict) -> dict:
    state, what = ctx.state, body["what"]
    if what == "ping":
        return ctx.shown("ping", state.ping_view(body["hours"]))
    if what == "net":
        fields = tuple(f for f in resources.FIELDS if f.startswith("net_"))
        return {"enabled": ctx.cfg.health_enabled, "ts": time.time(),
                **state.sampler.view(body["hours"], fields)}
    from ...app import viewer_status
    got = {k: v for k, v in state.status_cache.items() if k in STATUS}
    return {**ctx.shown("status", viewer_status(got) if ctx.role == "viewer"
                        else got), "names": state.first._names(time.time())}


def join_side(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    """Each as that server says it; its clock against ours beside it."""
    if not all(p.data for p in parts):
        raise ValueError
    return {"by": [{**server(p), "ahead": p.ahead, "data": p.data}
                   for p in parts]}


# -- users ----------------------------------------------------------------------------------------

def _clean_find(body: dict) -> dict:
    return {"user": text(body.get("user"), 200),
            "days": number(body.get("days"), 7, 1, 366)}


def read_find(ctx: Ctx, body: dict) -> dict:
    return ctx.names.find(body["user"], int(ctx.now - body["days"] * 86400),
                          ctx.now, ctx.role)


def join_find(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    return joined_found(ctx, [p.data for p in parts])


def _clean_at(body: dict) -> dict:
    asks = body.get("asks")
    if not isinstance(asks, list):
        raise HTTPException(400, i18n.NOT_AN_IP)
    return {"asks": [list(a) for a in names_api._asked(asks)]}


def read_at(ctx: Ctx, body: dict) -> dict:
    s = ctx.ahead
    return names_api.at(ctx.names, ctx.role, [
        [a[0], a[1] + s, a[2] + s] for a in body["asks"]])


def join_at(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    """Who had an address: where the two do not say the same user, it is not
    certain. One that has not heard of a time says nothing about it."""
    known = [p.data for p in parts if p.data["names"]]
    if not known:
        return parts[0].data
    out = {**known[0]}
    if len(known) == 1:
        return out
    out["called"] = {k: v for d in reversed(known)
                     for k, v in d.get("called", {}).items()}
    who = []
    for each in zip(*(d["who"] for d in known), strict=True):
        had = [w for w in each if w["had"]]
        first = had[0] if had else each[0]
        users = {h["user"] for w in had for h in w["had"]}
        if len(users) > 1 and any({h["user"] for h in w["had"]} != users
                                  for w in had):
            more = [h for w in had[1:] for h in w["had"]
                    if h["user"] not in {x["user"] for x in first["had"]}]
            first = {**first, "sure": False, "inferred": False,
                     "had": [*first["had"], *more]}
        who.append(first)
    return {**out, "who": who}


QUESTIONS = (
    Question("feed", read_feed, join_feed, fresh=2, clean=_clean_feed,
             seen="feed"),
    Question("clients", read_clients, join_clients, fresh=3,
             clean=lambda body: {}),
    Question("client", read_client, join_client, fresh=3, seen="client",
             clean=_clean_client),
    Question("events", read_events, join_events, fresh=10, seen="events", acts=True,
             clean=_clean_events),
    Question("tests", read_tests, join_tests, fresh=10, seen="games", acts=True,
             clean=lambda body: {}),
    Question("side", read_side, join_side, fresh=20, seen="side",
             clean=_clean_side),
    Question("names-find", read_find, join_find, fresh=10, who=ALL,
             clean=_clean_find),
    Question("names-at", read_at, join_at, fresh=10, who=ALL,
             clean=_clean_at),
)
