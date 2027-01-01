"""The first page: the four numbers, the games, what fails, and how the two
servers are.

    users now      each once, whichever of the two they came to
    connections    of the last 15 minutes: added
    DNS a minute   added, and marked as about: the two minutes are not the same
    network        not added: each server has a line of its own
    games, names   connections and failures added; a client of both once
    the states     the worse of the two, and whose it is
"""

from __future__ import annotations

import time

from ... import games, health
from ..questions import Ctx, Part, Question
from ..together import Rows, added, latest, server

FRESH_S = 30
_LEVELS = ("idle", "ok", "warn", "bad")
OF_NOW = ("problems", "conns", "rate")


def read_first(ctx: Ctx, body: dict) -> dict:
    state = ctx.state
    first, now = state.first, ctx.now
    owners, have, addresses = first._by(now, ctx.by_user)
    heard, active, dns, net = first.lately(now)
    masks, bits = state.window.used(now)
    failed = state.window.failed(now)
    ips = {*active, *masks, *(ip for by in failed.values() for ip in by)}
    also = getattr(ctx.names.table, "also", {})
    said = state.overview()
    return {
        "names": [[r["sni"], r["conns"], r["problems"]]
                  for r in state.names_in(health.WINDOW_MINUTES)],
        "failed": failed, "active": sorted(active), "heard": heard,
        "used": masks, "bits": {str(b): g for b, g in bits.items()},
        # In dispute: whoever it was, it counts as an address.
        "owners": {ip: u for ip in ips if ip not in also
                   and (u := owners(ip)) != ip} if ctx.by_user else {},
        "have": have, "addresses": addresses,
        "conns": first._conns(), "dns": dns, "net": net,
        "states": ctx.shown("overview", {
            k: said[k] for k in ("server", "proxy")}),
        "last": said["last_connection"], "since": state.window.groups_since,
        "tests": ctx.shown("overview", first.tests())}


class _Seen:
    """What games.tiles() asks the window of one server."""

    def __init__(self, parts: list[Part]):
        self._failed: dict[str, dict[str, int]] = {}
        self._used: dict[str, set[str]] = {}
        self.hits: dict[str, dict[str, int]] = {}
        for p in parts:
            d = p.data
            who = d["owners"].get
            for name, by in d["failed"].items():
                to = self._failed.setdefault(name, {})
                raw = self.hits.setdefault(name, {})
                for ip, n in by.items():
                    key = who(ip, ip)
                    to[key] = to.get(key, 0) + n
                    raw[ip] = raw.get(ip, 0) + n
            bits = {int(b): g for b, g in d["bits"].items()}
            for ip, mask in d["used"].items():
                its = self._used.setdefault(who(ip, ip), set())
                while mask:
                    its.add(bits[mask & -mask])
                    mask &= mask - 1

    def failed(self, now=None) -> dict[str, dict[str, int]]:
        return self._failed

    def users(self, who=str, now=None) -> dict[str, int]:
        out: dict[str, int] = {}
        for groups in self._used.values():
            for g in groups:
                out[g] = out.get(g, 0) + 1
        return out


_SAID = ("severity", "subject", "detail", "parts", "short")
_RANK = {"critical": 0, "warning": 1}


def _problems(lists: list[tuple[Part, list[dict]]]) -> list[dict]:
    """What is wrong on both is one row, as in the history (pages._events),
    with what each of them says; the worse of the two is what it is."""
    out: dict[tuple[str, bool], dict] = {}
    for p, rows in lists:
        for f in rows:
            # What is only noted here may be a problem there: that is two.
            key = f["id"], f["severity"] == "info"
            mine = {**server(p), **{k: f.get(k) for k in _SAID}}
            had = out.get(key)
            if had is None:
                out[key] = {**f, "server": p.name, "by": [mine]}
                continue
            had["by"].append(mine)
            if _RANK.get(f["severity"], 2) < _RANK.get(had["severity"], 2):
                had.update({k: v for k, v in f.items() if k != "id"})
    return list(out.values())


def _worse(parts: list[Part], which: str) -> dict:
    """The state of both: the worse one, whose it is, and what is wrong on
    each."""
    its = [p.data["states"][which] for p in parts]
    worst = max(its, key=lambda s: _LEVELS.index(s["level"])
                if s["level"] in _LEVELS else len(_LEVELS))
    if len(parts) == 1:
        return its[0]
    out = {**worst, "findings": _problems(
        [(p, s["findings"]) for p, s in zip(parts, its, strict=True)]), "by": [
            {**server(p), "level": s["level"]}
            for p, s in zip(parts, its, strict=True)]}
    if "conns" in worst:
        out.update(added(its, ("conns", "problems")))
        out["rate"] = out["problems"] / out["conns"] if out["conns"] else 0.0
    return out


def _four(ctx: Ctx, parts: list[Part]) -> dict:
    data = [p.data for p in parts]
    first, now = ctx.state.first, time.time()
    what = "users" if ctx.by_user else "addresses"
    n = len({d["owners"].get(ip, ip) for d in data for ip in d["active"]})
    alone = len(parts) == 1
    conns = {**data[0]["conns"]} if alone else {
        "n": sum(d["conns"]["n"] for d in data),
        "failed": sum(d["conns"]["failed"] for d in data),
        "change": None if any(d["conns"]["change"] is None for d in data)
        else sum(d["conns"]["change"] for d in data)}
    out = {
        "users": {"n": n, "what": what, "dns": any(d["heard"] for d in data),
                  "of": (data[0]["have"] if ctx.by_user
                         else data[0]["addresses"]) or None,
                  "change": first._change(
                      now, what if alone else f"both:{what}", n)},
        "conns": conns}
    dns = [d["dns"] for d in data]
    if alone:
        out["dns"], out["net"] = dns[0], data[0]["net"]
        return out

    def by(values: list) -> list[dict]:
        return [{**server(p), **(v or {"n": None})}
                for p, v in zip(parts, values, strict=True)]
    out["users"]["by"] = by([{"n": len({
        d["owners"].get(ip, ip) for ip in d["active"]})} for d in data])
    conns["by"] = by([d["conns"] for d in data])
    there = [d for d in dns if d]
    if there:
        total = sum(d["n"] for d in there)
        known = [d for d in there if d["cached"] is not None]
        weight = sum(d["n"] for d in known)
        out["dns"] = {
            "n": total, "of": there[0]["of"], "about": True,
            "missing": len(there) < len(dns),
            "cached": sum(d["cached"] * d["n"] for d in known) / weight
            if weight and len(known) == len(there) else None,
            "change": None, "by": by(dns)}
    else:
        out["dns"] = None
    out["net"] = {"n": None, "peak": None, "by": by(
        [d["net"] for d in data])}
    return out


def join_first(ctx: Ctx, body: dict, parts: list[Part]) -> dict:
    state, cfg = ctx.state, ctx.cfg
    names = Rows(parts, ("conns", "problems"))
    for i, p in enumerate(parts):
        for sni, conns, problems in p.data["names"]:
            names.add(i, sni, {"sni": sni, "conns": conns,
                               "problems": problems})
    rows = list(names.all.values())
    seen, hidden = _Seen(parts), state.choices.hidden()
    tiles = games.tiles(
        rows, state.groups, seen, hidden, str, cfg.overview_games_least,
        cfg.alerts_problem_threshold, None, state.choices.kinds(),
        cfg.overview_games_clients)
    failing = games.failing(rows, seen.hits, hidden,
                            cfg.overview_failing_least,
                            cfg.overview_failing_clients)
    if len(parts) > 1:
        each = [games.sums([{"sni": s, "conns": c, "problems": f}
                            for s, c, f in p.data["names"]], state.groups,
                           hidden)
            for p in parts]
        for t in tiles:
            t["by"] = [{**server(p), "conns": of.get(t["group"], (0, 0))[0],
                        "problems": of.get(t["group"], (0, 0))[1]}
                       for p, of in zip(parts, each, strict=True)]
        for r in failing["failing"]:
            r.update(names.by(r["sni"]))
    if ctx.role != "operator":          # who hid it is for the admins
        failing["hidden"] = [{**h, "by": ""} for h in failing["hidden"]]
    return {
        "ts": time.time(), "window_minutes": health.WINDOW_MINUTES,
        "threshold": cfg.alerts_problem_threshold,
        "last_connection": latest(
            None if p.data["last"] is None else p.data["last"] - p.shift()
            for p in parts),
        **failing, "server": _worse(parts, "server"),
        "proxy": _worse(parts, "proxy"), "now": _four(ctx, parts),
        "games": {
            "tiles": tiles, "least": cfg.overview_games_least,
            "clients": cfg.overview_games_clients,
            "groups": state.groups.count(), "by_user": ctx.by_user,
            "said": state.said_version(),
            "since": latest(p.data["since"] for p in parts),
            "tests": [{**t, **(server(p) if len(parts) > 1 else {})}
                      for p in parts for t in p.data["tests"]]},
        "names": state.first._names(time.time())}


QUESTIONS = (
    Question("first", read_first, join_first, fresh=FRESH_S, seen="overview", acts=True,
             clean=lambda body: {}, times=lambda ctx, body: (
                 int(ctx.now) - 1800, int(ctx.now)) if ctx.by_user else None),
)
