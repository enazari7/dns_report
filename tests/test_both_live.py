"""Both servers in one view (1.20.0): what changes from one minute to the
next. The first page, Live, one address, problems and the game tests."""

from __future__ import annotations

import json
import os
import random
import time

import pytest

from smartdns_dash.activity import unusual
from smartdns_dash.both.questions import Ctx, Part
from twins import IPS, NAMES, apart, get, post, whole

TOGETHER = ("a", "b", "whole")


def lines(rng: random.Random, now: float, ips: list[str], n: int) -> list:
    """(seconds ago, a line as the proxy writes it), the oldest first."""
    out = []
    for back in sorted((rng.uniform(2, 780) for _ in range(n)), reverse=True):
        name, bad = rng.choice(NAMES), rng.random() < .3
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now - back))
        down, up = (0, 0) if bad else (rng.randrange(1, 90_000),
                                       rng.randrange(1, 5_000))
        out.append((back, f"{when} {rng.choice(ips)}:39460 -> 192.0.2.46:443"
                    f" -> {'NONE' if bad else '203.0.113.156:443'} [{name}] "
                    f"{down}/{down} bytes tx {up}/{up} bytes rx "
                    "0.751 seconds\n"))
    return out


@pytest.fixture
def lively(busy, wait_for):
    rng = random.Random(21)
    now = time.time()
    here = lines(rng, now, IPS[:12], 90)
    there = lines(rng, now, IPS[6:20], 70)
    for name, its in (("a", here), ("b", there), ("whole", sorted(
            here + there, key=lambda x: -x[0]))):
        side = getattr(busy, name)
        side.lines = len(its)
        with open(side.cfg.https_log, "a") as fh:
            fh.write("".join(x for _, x in its))
        side.was = side.state.feed_seq
    for name in TOGETHER:
        side = getattr(busy, name)
        assert wait_for(lambda s=side: s.state.feed_seq >= s.was + s.lines)
    return busy


def test_live_has_the_rows_of_both(lively):
    got = whole(lively.a, "feed", {"limit": 2000})
    want = get(lively.whole, "/api/feed?limit=2000")

    def shape(rows):
        return sorted([r["ts"], r["client_ip"], r["sni"], r["from_origin"],
                       r["group"]] for r in rows)
    # What was in the log at the start is on each of them.
    mine = [r for r in got["rows"] if r["ts"] > lively.now - 800]
    assert shape(mine) == shape(r for r in want["rows"]
                                if r["ts"] > lively.now - 800)
    assert len(mine) == 160
    assert [r["ts"] for r in got["rows"]] == sorted(
        r["ts"] for r in got["rows"])
    assert {r["server"] for r in mine} == {"ALPHA", "BRAVO"}
    for body in ({"client_ip": IPS[8]}, {"sni": "shop.example.org"},
                 {"problems_only": True}):
        rows = whole(lively.a, "feed", {**body, "limit": 2000})["rows"]
        args = "&".join(f"{k}={v}" for k, v in body.items())
        assert shape(r for r in rows if r["ts"] > lively.now - 800) == shape(
            r for r in get(lively.whole, f"/api/feed?limit=2000&{args}")[
                "rows"] if r["ts"] > lively.now - 800)
    got = whole(lively.a, "clients")["clients"]
    want = get(lively.whole, "/api/clients")["clients"]
    by_ip = {r["client_ip"]: r for r in want}
    for r in got:
        if r["client_ip"] not in ("198.51.100.20", "198.51.100.21"):
            assert not apart(r, by_ip[r["client_ip"]], {"ago"})


def test_the_first_page_is_that_of_both(lively):
    got = whole(lively.a, "first")
    want = get(lively.whole, "/api/overview")
    # The first line of the log, of the day it was written, is on each.
    for part in ("users", "conns"):
        for k in ("n", "failed"):
            assert got["now"][part].get(k) == want["now"][part].get(k), part
    assert got["now"]["conns"]["n"] == sum(
        b["n"] for b in got["now"]["conns"]["by"]) >= 160
    # Some users are on both: they are not two.
    assert got["now"]["users"]["n"] < sum(
        b["n"] for b in got["now"]["users"]["by"])
    assert not apart(got["games"]["tiles"], want["games"]["tiles"],
                     {"change"})
    assert not apart(got["failing"], want["failing"])
    for t in got["games"]["tiles"]:
        assert sum(b["conns"] for b in t["by"]) == t["conns"]
    for r in got["failing"]:
        assert sum(b["problems"] for b in r["by"]) == r["problems"]
    assert got["last_connection"] == want["last_connection"]
    assert got["proxy"]["conns"] == want["proxy"]["conns"]
    assert got["proxy"]["problems"] == want["proxy"]["problems"]
    # The two speeds are never added.
    assert got["now"]["net"]["n"] is None
    assert [b["server"] for b in got["now"]["net"]["by"]] == [
        "ALPHA", "BRAVO"]


def test_a_game_that_is_opened(lively):
    for group in ("racer", "shop", ""):
        got = whole(lively.a, "game", {"group": group})
        want = get(lively.whole, f"/api/games?group={group}")
        assert not apart(got, want), group
        # What failed on one of them went well on the other, too.
        for n in got["names"]:
            assert sum(b["conns"] for b in n["by"]) == n["conns"]


@pytest.mark.parametrize("bad", ("a", "b"))
def test_the_state_is_the_worse_one_and_says_whose(lively, bad, monkeypatch):
    side = getattr(lively, bad)
    real = side.state.overview

    def ill():
        got = real()
        return {**got, "server": {"level": "bad", "findings": [
            {"id": "x", "severity": "critical", "title": {
                "en": "It is ill", "fa": "بیمار است"}}]}}
    monkeypatch.setattr(side.state, "overview", ill)
    got = whole(lively.a, "first")["server"]
    assert got["level"] == "bad"
    levels = {b["server"]: b["level"] for b in got["by"]}
    assert levels.pop(side.name) == "bad" and "bad" not in levels.values()
    assert [f["server"] for f in got["findings"] if f["id"] == "x"] == [
        side.name]


def test_the_same_trouble_on_both_is_one_row(lively, monkeypatch):
    """As in the history: with both servers beside it, and counted once."""
    def says(side, *found):
        monkeypatch.setattr(side.state, "overview", lambda real=(
            side.state.overview): {**real(), "proxy": {
                **real()["proxy"], "level": "warn", "findings": [
                    {"id": i, "severity": s, "subject": i, "short": None,
                     "detail": {"en": f"{i} {t}", "fa": t}, "parts": []}
                    for i, s, t in found]}})
    says(lively.a, ("peer:list", "warning", "differs"),
         ("disk", "warning", "91%"), ("only-a", "warning", "x"),
         ("noted", "info", "a little"))
    says(lively.b, ("peer:list", "warning", "differs"),
         ("disk", "critical", "99%"), ("noted", "warning", "much"))
    got = {(f["id"], f["severity"]): f
           for f in whole(lively.a, "first")["proxy"]["findings"]}
    assert sorted(got) == [("disk", "critical"), ("noted", "info"),
                           ("noted", "warning"), ("only-a", "warning"),
                           ("peer:list", "warning")]
    assert {k: [b["server"] for b in f["by"]] for k, f in got.items()} == {
        ("peer:list", "warning"): ["ALPHA", "BRAVO"],
        ("disk", "critical"): ["ALPHA", "BRAVO"],
        ("only-a", "warning"): ["ALPHA"], ("noted", "info"): ["ALPHA"],
        ("noted", "warning"): ["BRAVO"]}
    # What each says is there, and the worse of them is what the row says.
    disk = got["disk", "critical"]
    assert disk["detail"]["en"] == "disk 99%"
    assert [(b["severity"], b["detail"]["fa"]) for b in disk["by"]] == [
        ("warning", "91%"), ("critical", "99%")]


def test_one_address_has_the_rows_of_both(lively):
    ip = IPS[8]
    got = whole(lively.a, "client", {"client_ip": ip})
    want = get(lively.whole, f"/api/client/{ip}")
    assert sorted((r["ts"], r["sni"]) for r in got["proxy_rows"]) == sorted(
        (r["ts"], r["sni"]) for r in want["proxy_rows"])
    assert got["proxy_sni_count"] == want["proxy_sni_count"]
    assert {r["server"] for r in got["proxy_rows"]} == {"ALPHA", "BRAVO"}


# --------------------------------------------------------------------------
# problems
# --------------------------------------------------------------------------

def trouble(side, mark, began, ended=None, severity="warning"):
    s = side.state.store
    s.open_event(mark, "service", severity, subject=mark, now=began,
                 detail={"en": f"{mark} on {side.name}", "fa": mark})
    if ended:
        s.close_event(mark, now=ended)
    s.write_events()


def test_the_same_trouble_at_the_same_time_is_one_row(three):
    now = three.now
    trouble(three.a, "service:dnsdist", now - 600)
    trouble(three.b, "service:dnsdist", now - 540, severity="critical")
    trouble(three.a, "disk", now - 5000, now - 4000)
    trouble(three.b, "disk", now - 2000, now - 1000)
    trouble(three.b, "sniproxy", now - 300)
    got = whole(three.a, "events")
    ours = [e for e in got["open"] if e["fingerprint"] in (
        "service:dnsdist", "sniproxy")]
    assert [(e["fingerprint"], [b["server"] for b in e["by"]], e["here"])
            for e in ours] == [
        ("service:dnsdist", ["ALPHA", "BRAVO"], True),
        ("sniproxy", ["BRAVO"], False)]
    # Not at the same time: two rows.
    was = [e for e in got["recent"] if e["fingerprint"] == "disk"]
    assert [e["by"][0]["server"] for e in was] == ["BRAVO", "ALPHA"]
    # Marked as seen on this one, it is this one's that is.
    mine = ours[0]
    assert mine["id"] == next(b["id"] for b in mine["by"]
                              if b["server"] == "ALPHA")
    # A warning here and critical there: the row says the worse one.
    assert mine["severity"] == "critical"
    assert [b["severity"] for b in mine["by"]] == ["warning", "critical"]


def test_what_is_done_on_the_page_is_seen_at_once(lively):
    """Not after the 10 to 30 seconds that an answer is as good as new."""
    a = lively.a
    trouble(a, "disk", time.time() - 60)

    def of(name, key, what):
        return [r[what] for r in whole(a, name)[key]]
    event = next(e for e in whole(a, "events")["open"]
                 if e["fingerprint"] == "disk")
    assert not event["acked_at"]
    post(a, "/api/events/ack", id=event["id"])
    assert next(e for e in whole(a, "events")["open"]
                if e["fingerprint"] == "disk")["acked_at"]

    known = "198.51.100.12"
    assert known not in of("unusual", "known", "client_ip")
    post(a, "/api/unusual/known", client_ip=known)
    assert known in of("unusual", "known", "client_ip")

    name = of("first", "failing", "sni")[0]
    post(a, "/api/destinations/hide", name=name)
    assert name not in of("first", "failing", "sni")


@pytest.mark.parametrize("name, body", (
    ("feed", {"limit": 2000}), ("clients", {}),
    ("client", {"client_ip": IPS[8]}), ("events", {}), ("tests", {})))
def test_the_times_of_the_other_one_are_by_the_clock_of_this_one(
        lively, monkeypatch, name, body):
    """BRAVO's part as it is, and as a clock five minutes ahead writes it."""
    now = lively.now
    for side, state in ((lively.a, "ok"), (lively.b, "bad")):
        monkeypatch.setattr(side.state.tests, "view", lambda *a, s=state: [
            {**a_test(1, s), "ts": now - 60, "since": now - 3600}])
    trouble(lively.a, "disk", now - 600, now - 500)
    trouble(lively.b, "disk", now - 590, now - 480)
    trouble(lively.b, "sniproxy", now - 300)
    read = []
    for side in (lively.a, lively.b):
        answers = side.app.state.answers
        q = answers.book.all[name]
        pieces: list = []
        answers.read(q, q.clean(body), role="operator", user="admin",
                     by_user=False, names=side.state.names,
                     groups=side.state.groups, here=side is lively.a,
                     cancelled=lambda: False, put=pieces.append,
                     progress=lambda done, of: None)
        read.append(json.loads(json.dumps(pieces)))

    def later(x):
        if isinstance(x, dict):
            return {k: later(v) for k, v in x.items()}
        if isinstance(x, list):
            return [later(v) for v in x]
        return x + 300 if type(x) in (int, float) and \
            1.7e9 < x < now + 86400 else x
    assert later(read[1]) != read[1]
    ctx = Ctx(lively.a.state, None, "operator", "admin", False,
              lively.a.state.names, lively.a.state.groups, now, None)

    def join(theirs, ahead):
        got = q.join(ctx, q.clean(body), [
            Part("ALPHA", True, json.loads(json.dumps(read[0])), 0, False),
            Part("BRAVO", False, json.loads(json.dumps(theirs)), ahead,
                 False)])
        return {k: v for k, v in got.items() if k != "ts"}  # of this moment
    assert join(later(read[1]), 300) == join(read[1], 0)


def test_two_troubles_in_a_row_are_not_mixed_up(three):
    """Of each begin of the other one there is one here at most."""
    now = three.now
    for n in range(3):
        t = now - 9000 + n * 1000
        trouble(three.a, "flap", t, t + 60)
        trouble(three.b, "flap", t + 20, t + 90)
    rows = [e for e in whole(three.a, "events")["recent"]
            if e["fingerprint"] == "flap"]
    assert len(rows) == 3
    for e in rows:
        a, b = e["by"]
        assert (a["server"], b["server"]) == ("ALPHA", "BRAVO")
        assert b["started_at"] - a["started_at"] == 20


# --------------------------------------------------------------------------
# what is beside each other
# --------------------------------------------------------------------------

def a_test(n, state="ok", name="play.racer.example.com"):
    return {"id": n, "sni": name, "port": 443, "kind": "tls",
            "group": "racer", "state": state, "since": 1_790_000_000,
            "ts": 1_790_000_100, "failed": 0 if state == "ok" else 3,
            "place": "", "why": None, "ms": 40 + n, "steps": [1, 2, 3],
            "series": []}


def test_the_results_of_both_are_beside_each_other(three, monkeypatch):
    monkeypatch.setattr(three.a.state.tests, "view", lambda *a: [
        a_test(1), a_test(2, name="only.shop.example.org")])
    monkeypatch.setattr(three.b.state.tests, "view", lambda *a: [
        a_test(7, "bad"), a_test(8, name="over.shop.example.org")])
    got = whole(three.a, "tests")["tests"]
    assert [(t["sni"], [(b["server"], b["state"]) for b in t["by"]])
            for t in got] == [
        ("play.racer.example.com", [("ALPHA", "ok"), ("BRAVO", "bad")]),
        ("only.shop.example.org", [("ALPHA", "ok")]),
        ("over.shop.example.org", [("BRAVO", "ok")])]


@pytest.mark.parametrize("what", ("ping", "net", "status"))
def test_ping_speed_and_components_are_never_added(three, what):
    got = whole(three.a, "side", {"what": what, "hours": 24})
    assert [(b["server"], b["here"]) for b in got["by"]] == [
        ("ALPHA", True), ("BRAVO", False)]
    assert all(b["data"] for b in got["by"])


def unusual_of(side, *on, ended=()):
    path = os.path.join(side.cfg.activity_dir, unusual.FILE)
    os.makedirs(side.cfg.activity_dir, exist_ok=True)
    now = time.time()

    def e(ip, kind, **more):
        most = {"rate": 4000, "limit": 600, "queries": 4000,
                "domain": "hidden.example.com"}
        return {"ip": ip, "kind": kind, "since": now - 900, "last": now - 30,
                "most": most, "now": most, **more}
    with open(path, "w") as fh:
        json.dump({"v": 1, "on": [e(*x) for x in on], "ended": [
            e(*x, ended=now - 7200) for x in ended]}, fh)


def test_unusual_use_says_on_which_server(three):
    unusual_of(three.a, (IPS[0], "flood"), (IPS[1], "nx"))
    unusual_of(three.b, (IPS[0], "flood"), (IPS[2], "tunnel"),
               ended=[(IPS[3], "large")])
    got = whole(three.a, "unusual")
    assert sorted((e["client_ip"], e["server"]) for e in got["on"]) == [
        (IPS[0], "ALPHA"), (IPS[0], "BRAVO"), (IPS[1], "ALPHA"),
        (IPS[2], "BRAVO")]
    assert [e["server"] for e in got["ended"]] == ["BRAVO"]
    # Whom an admin of this one knows of is left out for both.
    post(three.a, "/api/unusual/known", client_ip=IPS[0])
    time.sleep(0.1)
    got = three.a.app.state.both
    got.again()
    got._readings.clear()
    got = whole(three.a, "unusual")
    assert IPS[0] not in {e["client_ip"] for e in got["on"]}
    assert [k["client_ip"] for k in got["known"]] == [IPS[0]]


def test_addresses_that_neither_knows_a_user_for(busy):
    got = whole(busy.a, "unusual-unknown")
    want = post(busy.whole, "/api/unusual/unknown")
    from twins import busiest_minutes
    busiest_minutes(got["rows"], want["rows"])
    assert not apart(got, want, {"ts"})
    assert got["n"] > 0


def test_a_user_that_only_one_of_them_knows_is_found(three):
    from twins import named
    day = 86400
    named(three.a, [(IPS[0], "ali", three.now - day, None)], three.now)
    named(three.b, [(IPS[1], "alina", three.now - day, None),
                    (IPS[2], "ali", three.now - 2 * day, three.now - day)],
          three.now)
    got = whole(three.a, "names-find", {"user": "ali"})
    assert got["user"] == "ali"
    assert {s["ip"] for s in got["spans"]} == {IPS[0], IPS[2]}
    assert set(got["users"]) >= {"ali", "alina"}
