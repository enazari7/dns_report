"""A pair with traffic, and a third dashboard that saw all of it.

What a pair says of both servers together has to be what one server says that
had all of the traffic (WHOLE), and what the two say alone, added up. The
traffic is made up at random, each time from the same number: some users are
on both servers at once, some addresses changed hands, some names failed on
one of the two only.
"""

from __future__ import annotations

import csv
import functools
import io
import json
import pathlib
import random
import re
import time
from types import SimpleNamespace

import pytest

from pair import change, from_header, pair, second_tree
from smartdns_dash import auth
from smartdns_dash.activity import store as log
from smartdns_dash.config import load
from smartdns_dash.ipnames import adapter
from smartdns_dash.state import AppState
from smartdns_dash.store import Store

WORD = "Made-up-Word-2026"
hashed_once = functools.lru_cache(maxsize=None)(auth.hash_password)
HOUR, DAY, BUCKET = 3600, 86400, 300
LIST = """# @group racer
racer.example.com
cars.example.net
# @endgroup
# @group shop
shop.example.org
# @endgroup
loose.example.com
"""
NAMES = [f"{h}.{d}" for d in ("racer.example.com", "cars.example.net",
                              "shop.example.org") for h in "abcd"
         ] + ["loose.example.com", "far.example.info", "x.y.example.co.uk"]
IPS = [f"198.51.100.{n}" for n in range(10, 50)]
PEOPLE = [f"user{n:02}" for n in range(14)]


class Traffic:
    """What came to a server: connections (when, address, name, down, up,
    seconds, result) and answers (minute, address, name, type, code, ours)."""

    def __init__(self) -> None:
        self.conns: list[tuple] = []
        self.dns: list[tuple] = []

    def __add__(self, other: Traffic) -> Traffic:
        out = Traffic()
        out.conns = [*self.conns, *other.conns]
        out.dns = [*self.dns, *other.dns]
        return out

    def later(self, s: int) -> Traffic:
        """The same, by a clock that is `s` seconds ahead."""
        out = Traffic()
        out.conns = [(t + s, *r) for t, *r in self.conns]
        out.dns = [(t + s, *r) for t, *r in self.dns]
        return out


def made_up(rng: random.Random, now: int, ips: list[str], n: int = 900,
            days: float = 6) -> Traffic:
    out = Traffic()
    for _ in range(n):
        back = rng.uniform(0, 5 * HOUR) if rng.random() < .5 else \
            rng.uniform(0, days * DAY)
        t, ip = int(now - 90 - back), rng.choice(ips)
        name = rng.choice(NAMES)
        if rng.random() < .55:
            result = rng.choices((0, 1, 2, 3), (30, 5, 1, 2))[0]
            out.conns.append((
                t, ip, "" if result == 2 else name,
                0 if result else rng.randrange(1, 9_000_000),
                0 if result else rng.randrange(1, 90_000),
                rng.randrange(1, 300) / 10, result))
        else:
            for _ in range(rng.choice((1, 1, 2, 25, 40))):
                out.dns.append((t, ip, name, rng.choice((1, 28)),
                                rng.choice((0, 0, 0, 2, 3, 5)),
                                rng.random() < .7))
    return out


def fill(side, traffic: Traffic) -> None:
    """Into the activity log and into the history."""
    w = log.Writer(side.cfg.activity_dir)
    for t, ip, name, down, up, seconds, result in traffic.conns:
        w.add_conn(t, ip, name, down, up, seconds, result)
    for r in traffic.dns:
        w.add_dns(*r)
    w.flush()
    w.close()
    s = Store(side.cfg.history_path)
    for t, ip, name, down, up, _, result in traffic.conns:
        at, bad, none = t // BUCKET * BUCKET, result in (1, 2), result == 3
        for tab, key, value in (("traffic", "client_ip", ip),
                                ("sni_traffic", "sni", name)):
            if none and tab == "sni_traffic":
                continue
            unused = ", unused" if tab == "traffic" else ""
            s._conn.execute(
                f"INSERT INTO {tab}(bucket, {key}, conns, problems, "
                f"from_origin, to_origin{unused}) VALUES (?, ?, ?, ?, ?, ?"
                f"{', ?' if unused else ''}) ON CONFLICT DO UPDATE SET "
                "conns = conns + excluded.conns, problems = problems + "
                "excluded.problems, from_origin = from_origin + "
                "excluded.from_origin, to_origin = to_origin + excluded."
                "to_origin" + (", unused = unused + excluded.unused"
                               if unused else ""),
                (at, value, int(not none), int(bad), down, up,
                 *([int(none)] if unused else [])))
    s._conn.commit()
    s.close()


def busiest_minutes(got: list[dict], want: list[dict]) -> None:
    """Taken out of the rows of both. A server knows single minutes only from
    20 queries on: what one of them does not know of a minute is missing in
    the sum."""
    for a, b in zip(got, want, strict=True):
        for r in (a, b):
            r.pop("minute_at", None)
        n, most = a.pop("minute") or 0, b.pop("minute") or 0
        assert n <= most < n + 2 * 20, (n, most, b)


def named(side, rows: list[tuple], now: int, first: bool = True,
          viewers: bool = True) -> None:
    """Who had which address: (address, user, from, to)."""
    names = side.state.names
    with names.file.changing() as d:
        d["names"] = {
            "id": "one", "url": "https://panel.example.com", "pin": "",
            "token": "made-up-token-0123456789", "kind": adapter.KIND,
            "on": True, "viewers": viewers, "first": first, "by": "admin",
            "created": now}
    with names.table.writing() as w:
        w.put([adapter.Row(*r, shown=f"Shown {r[1]}") for r in rows])
        w.note({"id": "one", "ok": now, "since": w.first()})


def spans(rng: random.Random, now: int) -> list[tuple]:
    """Three of four addresses are somebody's, a few of two one after the
    other."""
    out = []
    for i, ip in enumerate(IPS):
        if i % 4 == 3:
            continue
        a, b = rng.sample(PEOPLE, 2)
        if i % 5 == 0:
            t = now - rng.randrange(2 * HOUR, 3 * DAY)
            out += [(ip, a, now - 30 * DAY, t), (ip, b, t + 1, None)]
        else:
            out.append((ip, a, now - 30 * DAY, None))
    # These are asked for by name.
    free = iter(IPS[23::4])
    return out + [(next(free), who, now - 30 * DAY, None)
                  for who in ("user03", "user06")
                  if who not in {r[1] for r in out}]


@pytest.fixture
def steady_clock(monkeypatch):
    """Now is in the middle of a step and of a minute, on every run: what is
    asked one after the other is of the same time."""
    real, at = time.time, time.time()
    ahead = (at // HOUR * HOUR + 1000 - at) % HOUR
    monkeypatch.setattr(time, "time", lambda: real() + ahead)


@pytest.fixture
def quiet_names(monkeypatch):
    async def quiet(_self):
        return None
    monkeypatch.setattr(AppState, "_poll_names", quiet)


@pytest.fixture
def three(steady_clock, quiet_names, deployment, tmp_path_factory, two):
    """ALPHA and BRAVO, paired, and WHOLE; nothing is in them yet."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    pathlib.Path(deployment.root / "etc" / "domains.txt").write_text(LIST)
    root = tmp_path_factory.mktemp("whole")
    path = second_tree(deployment, root)
    change(path, ("server", "name", "WHOLE"), ("server", "bind", "127.0.0.1"),
           ("server", "allow_ips", ""), ("server", "exposed", "false"),
           ("activity", "dir", str(root / "activity")))
    pair(two)
    with TestClient(from_header(create_app(load(str(path))))) as cw:
        app = next(c.cell_contents for c in cw.app.__closure__
                   if callable(c.cell_contents))
        two.whole = SimpleNamespace(
            client=cw, app=app, state=app.state.dash, cfg=app.state.cfg,
            path=path)
        for name in ("a", "b", "whole"):
            side = getattr(two, name)
            side.name = side.cfg.display_name
            pathlib.Path(side.cfg.domains).write_text(LIST)
            side.state.regroup()
            side.cfg.activity_enabled = True
            people = side.app.state.users
            with pytest.MonkeyPatch.context() as mp:
                mp.setattr(auth, "hash_password", hashed_once)
                for role in ("viewer", "logs", "support"):
                    people.add(f"one-{role}", WORD, role)
            sign_in(side, "operator", deployment.password)
        two.now = int(time.time())
        yield two


def sign_in(side, role: str, password: str = WORD) -> None:
    c = side.client
    c.headers["x-test-from"] = "127.0.0.1" if side.name == "WHOLE" else \
        "198.51.100.7"
    c.cookies.clear()
    c.post("/login", data={"username": "admin" if role == "operator"
                           else f"one-{role}", "password": password})
    side.h = {"X-CSRF-Token": re.search(r'data-csrf="([^"]+)"',
                                        c.get("/").text)[1]}


@pytest.fixture
def busy(three):
    """The three with traffic: `.traffic` has each one's."""
    rng = random.Random(120)
    here = made_up(rng, three.now, IPS[:30])
    there = made_up(rng, three.now, IPS[10:])
    three.traffic = {"a": here, "b": there, "whole": here + there}
    three.spans = spans(rng, three.now)
    for name, its in three.traffic.items():
        fill(getattr(three, name), its)
        named(getattr(three, name), three.spans, three.now)
    return three


def ask(side, q: str, body: dict | None = None, code: int = 200, **more
        ) -> dict:
    """One request, as the page makes it."""
    r = side.client.post(f"/api/both/{q}", headers=side.h,
                         json={"q": body or {}, **more})
    assert r.status_code == code, r.text
    return r.json()


def whole(side, q: str, body: dict | None = None, state: str = "both"
          ) -> dict:
    """The answer once nothing is on its way any more."""
    got = ask(side, q, body, press=True)
    until = time.monotonic() + 20
    while got["both"]["state"] == "coming":
        assert time.monotonic() < until, got["both"]
        got = ask(side, q, got["both"]["q"], wait=True, press=True)
    assert got["both"]["state"] == state, got["both"]
    return got


def post(side, path: str, **body) -> dict:
    r = side.client.post(path, headers=side.h, json=body)
    assert r.status_code == 200, r.text
    return r.json()


def get(side, path: str) -> dict:
    r = side.client.get(path)
    assert r.status_code == 200, r.text
    return r.json()


def look(side, **body) -> dict:
    """A search of the Logs of one server."""
    j = post(side, "/api/activity/search", **body)
    while not j["done"]:
        time.sleep(0.02)
        j = get(side, f"/api/activity/jobs/{j['id']}")
    assert not j["error"], j
    return j["result"]


def rows_of(text: str) -> tuple[list[str], list[dict]]:
    """(what a CSV says at its top and end, its rows)."""
    lines = text.splitlines()
    return [x for x in lines if x.startswith("#")], list(csv.DictReader(
        io.StringIO("\n".join(x for x in lines if not x.startswith("#")))))


# What only an answer about two servers has.
ADDED = {"by", "server", "here", "both", "kept"}
# Of the moment in which it was asked.
MOMENT = {"ts", "now", "t1"}


# Sorted by a number alone: which of two with the same comes first is not said.
ANY_ORDER = {"names", "ips", "top_ips", "top_names", "summary", "clients"}


def plain(x, skip=frozenset()):
    if isinstance(x, dict):
        return {k: plain(v, skip) for k, v in x.items()
                if k not in ADDED | MOMENT | set(skip)}
    return [plain(v, skip) for v in x] if isinstance(x, (list, tuple)) else x


def apart(a, b, skip=frozenset(), at="") -> list[str]:
    """Where two answers are not the same: nothing, it is hoped."""
    if isinstance(a, dict) and isinstance(b, dict):
        drop = ADDED | MOMENT | set(skip)
        out = []
        for k in sorted({*a, *b} - drop, key=str):
            out += [f"{at}.{k}: only in one"] if k not in a or k not in b \
                else apart(a[k], b[k], skip, f"{at}.{k}")
        return out
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        name = at.rsplit(".", 1)[-1]
        timed = name == "rows" and a and "t" in a[0] and [
            r["t"] for r in a]
        if timed and timed != [r["t"] for r in b]:
            return [f"{at}: other times"]
        if timed or name in ANY_ORDER:
            a, b = (sorted(x, key=lambda r: (timed and r["t"], json.dumps(
                plain(r, skip), sort_keys=True))) for x in (a, b))
        if len(a) != len(b):
            return [f"{at}: {len(a)} and {len(b)} of them"]
        return [x for i, (p, q) in enumerate(zip(a, b, strict=True))
                for x in apart(p, q, skip, f"{at}[{i}]")][:9]
    return [] if a == b else [f"{at}: {a!r} and {b!r}"[:300]]
