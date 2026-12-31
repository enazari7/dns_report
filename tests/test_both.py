"""Both servers in one view (1.20.0): what the two show together is what one
server would show that had all of it."""

from __future__ import annotations

import json
import time

import pytest

from smartdns_dash import names_api
from twins import Traffic, apart, busiest_minutes, fill, get, look, post, rows_of, whole

HOURS = (1, 6, 24, 168)


@pytest.mark.parametrize("hours", HOURS)
def test_traffic_is_that_of_a_server_that_had_all(busy, hours):
    got = whole(busy.a, "traffic", {"hours": hours})
    want = post(busy.whole, "/api/names/clients", hours=hours)
    assert got["by_user"] is True
    assert not apart(got["traffic"], want["traffic"])
    assert not apart(got["names"], want["names"])
    got = whole(busy.a, "traffic", {"hours": hours, "users": False})
    want = get(busy.whole, f"/api/traffic?hours={hours}")
    assert not apart(got["traffic"], want)
    # And each row says what each of them has of it.
    for r in (*got["traffic"]["top_snis"], *got["traffic"]["top_clients"]):
        assert [b["server"] for b in r["by"]] == ["ALPHA", "BRAVO"]
        for k in ("conns", "problems", "from_origin", "to_origin"):
            assert sum(b[k] for b in r["by"]) == r[k]


@pytest.mark.parametrize("user", ("user03", "user06"))
@pytest.mark.parametrize("hours", HOURS)
def test_a_users_traffic_is_that_of_both(busy, hours, user):
    got = whole(busy.b, "user-traffic", {"user": user, "hours": hours})
    want = post(busy.whole, "/api/names/traffic", user=user, hours=hours)
    assert not apart(got, want)
    assert sum(b["conns"] for b in got["by"]) == sum(
        c["conns"] for c in want["top_clients"])


@pytest.mark.parametrize("hours", (6, 24, 168))
def test_the_groups_are_those_of_both(busy, hours):
    got = whole(busy.a, "groups-use", {"hours": hours})
    want = get(busy.whole, f"/api/groups/use?hours={hours}")
    assert not apart(got, want)
    also = [r["sni"] for r in got["downloads"]]
    got = whole(busy.a, "groups-users", {"hours": hours, "also": also})
    want = get(busy.whole, f"/api/groups/users?hours={hours}")
    assert not apart(got, want)
    for group in ("racer", "shop", ""):
        got = whole(busy.a, "groups-open", {"hours": hours, "group": group})
        want = get(busy.whole,
                   f"/api/groups/open?group={group}&hours={hours}")
        assert not apart(got, want)


def recorded_since(busy) -> float:
    """Queries of both are there from when the later one began."""
    return max(post(s, "/api/usage/table", hours=168)["since"]
               for s in (busy.a, busy.b))


@pytest.mark.parametrize("hours", (6, 24, 168))
def test_dns_queries_are_those_of_both(busy, hours):
    since = recorded_since(busy)
    for sort in ("n", "minute", "hour", "day", "failed"):
        got = whole(busy.a, "usage-table", {"hours": hours, "sort": sort})
        want = post(busy.whole, "/api/usage/table", hours=hours, sort=sort)
        for r in got["rows"]:
            assert sum(b["n"] for b in r["by"]) == r["n"]
        for x in (got, want):
            x["spread"].pop("minute")
            if sort == "minute":
                x["rows"].sort(key=lambda r: (
                    r["n"], r.get("user") or r.get("client_ip") or ""))
        busiest_minutes(got["rows"], want["rows"])
        assert got.pop("since") == since >= want.pop("since")
        assert not apart(got, want, {"notes"})
    for body in ({"user": "user03"}, {"client_ip": "198.51.100.30"}):
        got = whole(busy.a, "usage-one", {**body, "hours": hours})
        want = post(busy.whole, "/api/usage/one", **body, hours=hours)
        assert got.pop("since") == since >= want.pop("since")
        busiest_minutes([got, *got["hours"]], [want, *want["hours"]])
        assert not apart(got, want)


@pytest.mark.parametrize("per, limit", (
    ("minute", 20), ("minute", 45), ("hour", 40), ("day", 30), ("day", 90)))
def test_a_limit_counts_what_was_asked_of_both(busy, per, limit):
    got = whole(busy.a, "usage-what-if", {"per": per, "limit": limit})
    want = post(busy.whole, "/api/usage/what-if", per=per, limit=limit)
    assert got.pop("since") == recorded_since(busy) >= want.pop("since")
    # A minute with less than 20 on one server is not known singly.
    assert got["least"] is (per == "minute")
    assert got["over"] <= want["over"] if got["least"] else not apart(
        got, want, {"least"})
    alone = [post(s, "/api/usage/what-if", per=per, limit=limit)
             for s in (busy.a, busy.b)]
    assert got["over"] >= max(a["over"] for a in alone)


SEARCHES = [
    {"view": "ip", "ip": "198.51.100.30", "range": "7d"},
    {"view": "ip", "ip": "198.51.100.30", "range": "7d",
     "filters": {"kind": "conn", "failed": True}},
    {"view": "ip", "ip": "198.51.100.30", "range": "7d",
     "domain": "racer.example.com"},
    {"view": "rows", "ip": "198.51.100.31", "range": "7d"},
    {"view": "rows", "domain": "shop.example.org", "range": "1h"},
    {"view": "rows", "domain": "shop.example.org", "range": "7d"},
    {"view": "domain", "domain": "racer.example.com", "range": "7d"},
    {"view": "domain", "domain": "example.net", "range": "today",
     "filters": {"kind": "conn"}},
    {"view": "slice", "range": "1h"},
    {"view": "slice", "range": "1h", "filters": {"kind": "dns"}},
    {"view": "user", "user": "user03", "range": "7d"},
    {"view": "user", "user": "user06", "range": "7d",
     "filters": {"kind": "dns"}},
    {"view": "user", "user": "user06", "range": "today",
     "domain": "racer.example.com"},
]


def asked_of_both(busy, t0: int, t1: int) -> int:
    a, b = ({(t // 60, *r) for t, *r in busy.traffic[x].dns
             if t0 // 60 <= t // 60 and t < t1} for x in ("a", "b"))
    return len(a & b)


def as_of_one(rows: list[dict], n: str = "count") -> list[dict]:
    """What was asked of both in one minute is one row on one server."""
    out: dict[str, dict] = {}
    for i, r in enumerate(rows):
        r = {k: v for k, v in r.items() if k != "server"}
        key = json.dumps({k: v for k, v in r.items() if k != n}) if r[
            "kind"] == "dns" else str(i)
        if key in out:
            out[key][n] = type(r[n])(int(out[key][n]) + int(r[n]))
        else:
            out[key] = r
    return list(out.values())


@pytest.mark.parametrize("n", range(len(SEARCHES)))
def test_a_search_of_the_logs_has_the_rows_of_both(busy, n):
    body = SEARCHES[n]
    got, want = whole(busy.a, "logs", body), look(busy.whole, **body)
    # Of how many addresses a name is, is only known to be this at least.
    skip = {"t0", "t1", "notes"}
    if body["view"] == "domain":
        # The part of an hour that a server saw may be one user's where the
        # whole hour is of two: then two know better than one.
        a, b = ({u.get("user") or ("?" if u.get("unsure") else u["ip"]): u[
            "n"] for u in (*x.pop("top_users"), *filter(None, [x.pop(
                "unsure")]))} for x in (got, want))
        assert sum(a.values()) == sum(b.values())
        assert a.pop("?", 0) <= b.pop("?", 0)
        assert a.keys() == b.keys() and all(a[k] >= b[k] for k in a)
        ips = {r["name"]: r.pop("ips") for r in want["names"]}
        for r in want["names"]:
            r.pop("least")
        for r in got["names"]:
            n, least = r.pop("ips"), r.pop("least")
            assert n <= ips[r["name"]] and (least or n == ips[r["name"]])
    if body["view"] == "slice" and "total" in got:
        # The same was asked of both in one minute: a row of each server.
        assert got.pop("total") == want.pop("total") + asked_of_both(
            busy, got["t0"], got["t1"])
    assert ("compare" in got) is ("compare" in want)
    if body["view"] == "user" and "compare" in want:
        # An address that was also somebody else's, and failed for both: one
        # server leaves it out, the other one saw it only with that other.
        a, b = (x["compare"]["others"].pop("clients") for x in (got, want))
        assert b <= a <= b + len({s["ip"] for s in post(
            busy.whole, "/api/names/find", user=body["user"])["spans"]})
    assert not apart(got, want, skip)
    if body["view"] != "domain":
        rows = [r["server"] for r in got.get("rows", ())]
        assert set(rows) <= {"ALPHA", "BRAVO"}


def test_a_filter_by_whose_answer_finds_what_either_finds(busy):
    """An address that only had connections on a server went through it,
    whatever the other one answered it."""
    body = {"view": "domain", "domain": "example.net", "range": "7d",
            "filters": {"side": "ours"}}
    each = [look(s, **body) for s in (busy.a, busy.b)]
    got = whole(busy.a, "logs", body)
    assert {r["ip"] for r in got["ips"]} == {
        r["ip"] for a in each for r in a["ips"]}
    assert got["totals"]["names"] == len(
        {r["name"] for a in each for r in a["names"]})


def pages(ask_for, body: dict) -> list[dict]:
    """Every page of a search, by the links from one to the next, and back
    again: the rows of all of them."""
    out, more, back = [], {}, []
    while True:
        got = ask_for({**body, **more})
        out.append(got["rows"])
        back.append(got["prev"])
        if not got["next"]:
            break
        more = got["next"]
    if len(out) > 1:
        got = ask_for({**body, **back[-1]})
        assert not apart(got["rows"], out[-2])
    return [r for rows in out for r in rows]


@pytest.mark.parametrize("body", (
    {"view": "rows", "ip": "198.51.100.30", "range": "7d"},
    {"view": "user", "user": "user06", "range": "7d"},
    {"view": "slice", "range": "1h"},
    {"view": "slice", "range": "1h", "filters": {"kind": "conn"}}))
def test_every_page_of_a_search_is_that_of_both(busy, monkeypatch, body):
    from smartdns_dash.activity import search
    monkeypatch.setattr(search, "PAGE", 25)
    monkeypatch.setattr(search.Paging.__init__, "__defaults__",
                        (0, "", search.Paging.__init__.__defaults__[2], 25))
    got = pages(lambda b: whole(busy.a, "logs", b), body)
    want = pages(lambda b: look(busy.whole, **b), body)
    alone = [pages(lambda b, s=s: look(s, **b), body)
             for s in (busy.a, busy.b)]
    # An hour that is over does not begin at the same second for all.
    if body.get("range") == "1h":
        got, want, *alone = ([r for r in rows if r["t"] > busy.now - 3500]
                             for rows in (got, want, *alone))
    assert not apart({"rows": as_of_one(got)}, {"rows": want})
    for name, rows in zip(("ALPHA", "BRAVO"), alone, strict=True):
        assert not apart([r for r in got if r["server"] == name], rows)


@pytest.mark.parametrize("of", ({"ip": "198.51.100.30"}, {"user": "user06"}))
@pytest.mark.parametrize("site", ("", "racer.example.com"))
def test_a_complaint_looks_at_both(busy, of, site):
    for back in (400, 4000, 3 * 86400):
        at = time.strftime("%Y-%m-%dT%H:%M", time.localtime(busy.now - back))
        body = {"view": "complaint", **of, "at": at, "window": 3600,
                "site": site}
        got, want = whole(busy.a, "logs", body), look(busy.whole, **body)
        assert not apart(got, want, {"t0", "t1", "days", "archived",
                                     "missing", "notes", "by"})


def test_only_this_user_or_everybody_counts_both(busy):
    got = whole(busy.a, "logs", {"view": "ip", "ip": "198.51.100.30",
                                 "range": "7d"})["compare"]
    each = [look(s, view="ip", ip="198.51.100.30", range="7d")["compare"]
            for s in (busy.a, busy.b)]
    for who in ("mine", "others"):
        for k in ("conns", "failed"):
            assert got[who][k] == sum(e[who][k] for e in each)
    assert got["others"]["clients"] <= sum(
        e["others"]["clients"] for e in each)


@pytest.mark.parametrize("body", (
    {"view": "rows", "ip": "198.51.100.30", "range": "7d"},
    {"view": "user", "user": "user06", "range": "7d"},
    {"view": "slice", "range": "1h", "filters": {"failed": True}},
    {"view": "complaint", "user": "user06", "at": "", "window": 3600}))
def test_the_csv_has_the_rows_of_both_and_their_server(busy, body):
    if "at" in body:
        ips = {s["ip"] for s in post(busy.whole, "/api/names/find",
                                     user=body["user"])["spans"]}
        last = max(t for t, ip, *_ in busy.traffic["whole"].conns
                   if ip in ips)
        body = {**body, "at": time.strftime(
            "%Y-%m-%dT%H:%M", time.localtime(last))}
    n = whole(busy.a, "logs-export", body)["rows"]

    def text(side, path, **b):
        r = side.client.post(path, headers=side.h, json=b)
        assert r.status_code == 200, r.text
        return rows_of(r.text)
    _, got = text(busy.a, "/api/both/logs-export/file", q=body)
    _, want = text(busy.whole, "/api/activity/export", **body)
    assert len(got) == n > 0
    assert list(got[0]) == [*want[0], "server"]
    assert {r["server"] for r in got} <= {"ALPHA", "BRAVO"}
    alone = {s.name: text(s, "/api/activity/export", **body)[1]
             for s in (busy.a, busy.b)}
    for name, rows in alone.items():
        its = [{k: v for k, v in r.items() if k != "server"}
               for r in got if r["server"] == name]
        assert its == rows
    assert [r["time"] for r in as_of_one(got)] == [r["time"] for r in want]


def test_the_table_of_queries_as_a_csv(busy):
    body = {"hours": 24, "sort": "n"}
    whole(busy.a, "usage-export", body)
    r = busy.a.client.post("/api/both/usage-export/file", headers=busy.a.h,
                           json={"q": body})
    _, got = rows_of(r.text)
    r = busy.whole.client.post("/api/usage/export", headers=busy.whole.h,
                               json=body)
    _, want = rows_of(r.text)
    for r in got:
        each = [r.pop(f"queries_{n}") for n in ("ALPHA", "BRAVO")]
        if r["address"] or not r["user"].startswith("("):
            assert int(r["queries"]) == sum(map(int, each))
    for rows in (got, want):
        for r in rows:
            r.pop("busiest_minute"), r.pop("minute")
    assert got == want
    entry = next(e for e in busy.a.state.store.audit_log(limit=20)
                 if e["action"] == "usage:export")
    assert "both servers" in entry["detail"]


def test_what_is_there_before_a_search(busy):
    got = whole(busy.a, "logs-now")
    want = get(busy.whole, "/api/activity/now")
    for r in want["names"]:
        r.pop("ips"), r.pop("failed")
    # Which of two is the last one in a list, if both are as many or as old.
    for part, by in (("ips", "n"), ("names", "n"), ("rows", "t")):
        last = min(r[by] for r in want[part])
        assert [r[by] for r in got[part]] == [r[by] for r in want[part]]
        for x in (got, want):
            x[part] = [r for r in x[part] if r[by] > last]
    assert not apart(got, want)


@pytest.mark.parametrize("which", ("a", "b"))
def test_this_servers_part_alone_is_what_its_page_says(busy, which):
    """While the other one's part is not there."""
    side = getattr(busy, which)
    side.cfg.peer_api_secret = ""
    for hours in (6, 168):
        for q, body, want in (
                ("traffic", {"hours": hours}, post(
                    side, "/api/names/clients", hours=hours)),
                ("groups-use", {"hours": hours}, get(
                    side, f"/api/groups/use?hours={hours}")),
                ("groups-open", {"hours": hours, "group": "racer"}, get(
                    side, f"/api/groups/open?hours={hours}&group=racer")),
                ("usage-table", {"hours": hours}, post(
                    side, "/api/usage/table", hours=hours)),
                ("usage-what-if", {"per": "hour", "limit": 40}, post(
                    side, "/api/usage/what-if", per="hour", limit=40)),
                ("usage-one", {"user": "user03", "hours": hours}, post(
                    side, "/api/usage/one", user="user03", hours=hours)),
                ("user-traffic", {"user": "user03", "hours": hours}, post(
                    side, "/api/names/traffic", user="user03",
                    hours=hours)),
                ("unusual", {}, get(side, "/api/unusual")),
                ("events", {}, get(side, "/api/events")),
                ("tests", {}, get(side, "/api/tests")),
                ("feed", {}, get(side, "/api/feed")),
                ("clients", {}, get(side, "/api/clients")),
                ("client", {"client_ip": "198.51.100.30"}, get(
                    side, "/api/client/198.51.100.30")),
                ("game", {"group": "racer"}, get(
                    side, "/api/games?group=racer")),
                ("first", {}, get(side, "/api/overview")),
                ("names-find", {"user": "user03"}, post(
                    side, "/api/names/find", user="user03")),
                ("names-at", {"asks": [["198.51.100.30", busy.now - 60,
                                        busy.now]]}, post(
                    side, "/api/names/at", asks=[
                        ["198.51.100.30", busy.now - 60, busy.now]]))):
            got = whole(side, q, body, "missing")
            got.pop("both")
            if q == "traffic":
                assert got.pop("by_user") is True
            assert not apart(got, want, {"minute_at", "at"}), q
            assert "by" not in got
    for body in SEARCHES:
        got = whole(side, "logs", body, "missing")
        want = look(side, **body)
        assert not apart(got, want, {"t0", "t1"}), body


def test_traffic_by_user_is_the_same_in_whatever_shares_it_is_read(
        busy, monkeypatch):
    """Of 6 hours only the addresses that were there, and never all of the
    history at once."""
    store, asked = busy.a.state.store, []

    def of(hours):
        return names_api.busiest(busy.a.state, "operator", hours)
    want = {h: of(h) for h in (6, 24, 336)}
    assert want[6]["top_users"] != want[336]["top_users"]
    real = store.traffic_in
    monkeypatch.setattr(store, "traffic_in", lambda hours, pieces: real(
        hours, lambda ips, *a: (asked.append(len(ips)), pieces(ips, *a))[1]))
    for share in (1, 3):
        monkeypatch.setattr(store, "SHARE", share)
        for hours in want:
            asked.clear()
            assert of(hours) == want[hours]
            assert asked and max(asked) <= share
    asked.clear()
    of(6)
    since = int((time.time() - 6 * 3600) // 300 * 300)
    assert sum(asked) == store._read(
        "SELECT COUNT(DISTINCT client_ip) AS n FROM traffic WHERE bucket >= "
        "?", (since,))[0]["n"]


def test_when_an_address_was_last_there_is_by_both(three):
    """On one of them it only opened a connection and never used it."""
    now, ip = three.now, "198.51.100.30"
    used = (now - 1800, ip, "a.racer.example.com", 9, 9, 1.0, 0)
    not_used = (now - 600, ip, "", 0, 0, 1.0, 3)
    only = (now - 600, "198.51.100.31", "", 0, 0, 1.0, 3)
    for side, its in ((three.a, [used]), (three.b, [not_used, only]),
                      (three.whole, [used, not_used, only])):
        t = Traffic()
        t.conns = its
        fill(side, t)
    got = whole(three.a, "traffic", {"hours": 1, "users": False})["traffic"]
    want = get(three.whole, "/api/traffic?hours=1")
    assert not apart(got, want)
    assert [(r["client_ip"], r["last_bucket"]) for r in got["top_clients"]
            ] == [(ip, (now - 600) // 300 * 300)]


def test_a_name_that_was_not_sent_stays_an_empty_name(three):
    for side in (three.a, three.b, three.whole):
        its = Traffic()
        its.conns = [
            (three.now - 600, "198.51.100.30", "a.racer.example.com", 9, 9,
             1.0, 0), (three.now - 600, "198.51.100.30", "", 0, 0, 1.0, 2)]
        fill(side, its)
    got = whole(three.a, "traffic", {"hours": 1})["traffic"]["top_snis"]
    want = get(three.whole, "/api/traffic?hours=1")["top_snis"]
    assert [r["sni"] for r in got] == [r["sni"] for r in want] == [
        "a.racer.example.com", ""]
    assert [b["conns"] for b in got[1]["by"]] == [1, 1]
