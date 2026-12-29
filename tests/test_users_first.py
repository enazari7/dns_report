"""Users instead of addresses (1.14.0): the switch, lists that count users,
and a search of the log by user. What is added up is what the history has."""

from __future__ import annotations

import contextlib
import csv
import json
import pathlib
import random
import re
import time

import pytest
from fastapi.testclient import TestClient

from smartdns_dash import names_api, settings, users
from smartdns_dash.activity import overview, views
from smartdns_dash.activity import store as log
from smartdns_dash.app import create_app
from smartdns_dash.config import load
from smartdns_dash.ipnames import adapter, shares, source, table
from smartdns_dash.ipnames.adapter import Row
from smartdns_dash.state import AppState

A, B, C = "198.51.100.7", "198.51.100.8", "198.51.100.9"
T0 = 1_790_000_000 // 300 * 300
STEP, HOUR = 300, 3600


# --------------------------------------------------------------------------
# whose a step of the history is
# --------------------------------------------------------------------------

def slowly(rows, bucket, now, known=table.FOR_EVER, infer=False):
    """The rule as it is said, a second at a time where it matters."""
    last = min(bucket + STEP - 1, max(now, bucket))
    had, sure = table.judge(rows, bucket, last)
    before, _ = table.judge(rows, bucket - shares.CARRY_S, bucket)
    users = {h.user for h in (*had, *before)}
    return "" if not users else (*had, *before)[0].user if (
        sure or infer) and len(users) == 1 and bucket + STEP <= known else None


def of(pieces, bucket):
    got, = [key for a, b, key in pieces if a <= bucket < b]
    return got


def test_each_step_is_one_users_or_said_to_be_unsure():
    """Every way in which times can touch, overlap and leave gaps."""
    rng = random.Random(14)
    since, seen = T0 - 6 * HOUR, set()
    for _ in range(1500):
        near = [T0 - rng.randrange(8 * HOUR) for _ in range(3)] + [
            min(T0, T0 - rng.randrange(24) * STEP + rng.choice((-1, 0, 1)))
            for _ in range(3)]
        rows = []
        for _ in range(rng.randrange(1, 5)):
            a = rng.choice(near)
            b = rng.choice([None, a, a + 1, a + STEP, a + rng.randrange(HOUR),
                            max(a, rng.choice(near)),
                            max(a, rng.choice(near) - 1)])
            rows.append((a, b, rng.choice(("ali", "sara", "omid"))))
        infer = rng.random() < .5
        times = table.Times(rows, infer)
        known = rng.choice((table.FOR_EVER, table.FOR_EVER, *near))
        got = shares.pieces(times, since, T0, STEP, known)
        assert [p[0] for p in got] == [since, *[p[1] for p in got[:-1]]]
        assert got[-1][1] == table.FOR_EVER
        for bucket in range(since, T0 + STEP, STEP):
            want = slowly(rows, bucket, T0, known, infer)
            assert of(got, bucket) == want, (rows, bucket)
            seen.add(want)
        # And the quick answer is the careful one.
        t = rng.choice(near)
        for t1 in (t, t + 59):
            had, sure = times.at(t, t1)
            assert times.whose(t, t1) == (
                list(dict.fromkeys(h.user for h in had)), sure)
    assert seen == {"", None, "ali", "sara", "omid"}


def test_what_lies_between_two_times_of_a_user_is_that_ones(monkeypatch):
    """Second by second, with small limits, against the rule as it is said:
    a part without a user is inferred between two times of the same one, or
    where it is short, at the edge, and nobody else is near."""
    gap, edge = 9, 4
    monkeypatch.setattr(table, "GAP_S", gap)
    monkeypatch.setattr(table, "EDGE_S", edge)
    rng, seen = random.Random(141), {}
    for _ in range(6000):
        rows = []
        for _ in range(rng.randrange(1, 6)):
            a = rng.randrange(60)
            rows.append((a, rng.choice([None, a, a + 1, a + rng.randrange(20)]
                                       ), rng.choice(("ali", "ali", "sara"))))
        plain, times = table.Times(rows), table.Times(rows, True)
        t0 = rng.randrange(70)
        t1 = t0 + rng.choice((0, 0, 3, 12, 25))
        by = [set(plain.whose(s, s)[0]) for s in range(130)]
        inside = set(plain.whose(t0, t1)[0])
        got, s = set(inside), t0
        while s <= t1 and got is not None:
            if by[s]:
                s += 1
                continue
            end = next((x for x in range(s, t1 + 1) if by[x]), t1 + 1)
            left = next((x for x in range(s, -1, -1) if by[x]), None)
            right = next((x for x in range(end - 1, 130) if by[x]), None)
            sides = [(by[x], abs(x - y)) for x, y in (
                (left, s), (right, end - 1)) if x is not None]
            if (len(sides) == 2 and sides[0][0] == sides[1][0]
                    and right - left - 1 <= gap):
                got |= sides[0][0]
            elif not inside or end - s > edge or any(
                    u != inside and far <= gap for u, far in sides):
                got = None
            s = end
        users, sure = times.whose(t0, t1)
        was = plain.whose(t0, t1)
        if was[1]:
            assert (users, sure) == was
        elif got and len(got) == 1:
            assert (users, sure) == (list(got), table.INFERRED), (rows, t0, t1)
        else:
            assert (users, sure) == was, (rows, t0, t1)
        had, how = times.at(t0, t1)
        assert (list(dict.fromkeys(h.user for h in had)), how) == (users, sure)
        seen[sure] = seen.get(sure, 0) + 1
    assert min(seen.values()) > 200 and set(seen) == {
        True, False, table.INFERRED}


def test_a_user_who_registers_again_keeps_the_time_between(site):
    """The real case: again on the same address, 23 seconds later. And the
    limits: an hour, somebody else, and a network that lets everybody in."""
    t = T0
    site.had(A, "ali", t - 7000, t)
    site.had(A, "ali", t + 23, t + 5000)
    site.had(B, "ali", t - 7000, t)
    site.had(B, "sara", t + 23, t + 5000)
    site.had(C, "ali", t - 7000, t)
    site.had(C, "ali", t + 3702, t + 5000)

    def ask(names, *asks):
        return [([h.user for h in had], sure)
                for had, sure in names.who(list(asks), "operator")]
    asks = [(ip, t + 9, t + 9) for ip in (A, B, C)]
    assert ask(site.names, *asks) == [
        (["ali", "ali"], table.INFERRED), ([], False), ([], False)]
    # The minute in which it changed hands, of a DNS answer.
    assert ask(site.names, (A, t - 20, t + 39), (B, t - 20, t + 39)) == [
        (["ali", "ali"], table.INFERRED), (["ali", "sara"], False)]
    site.cfg.names_only_assigned = False
    strict = source.Names(site.cfg)
    assert ask(strict, *asks) == [([], False)] * 3


def test_a_dead_connection_is_not_counted_for_the_next_user(as_role, site):
    """The user before is gone without a word, and the kernel ends the
    connection 7,875 seconds later: under somebody else by then."""
    now = site.now // STEP * STEP
    left = now - 4 * HOUR
    site.had(A, "ali", left - DAY, left)
    site.had(A, "sara", left + 60)
    c = as_role("operator")
    ended = (left + 7875) // STEP * STEP
    traffic(c, ended, A, 1000)
    traffic(c, ended + 2 * STEP, A, 7)
    got = c.ask("/api/names/clients", hours=6)["traffic"]
    assert got["unsure"]["from_origin"] == 1000
    assert [(r["user"], r["from_origin"]) for r in got["top_users"]] == [
        ("sara", 7)]


def test_rows_of_a_gap_are_the_users_in_logs_and_say_so(as_role, site):
    t = site.now - 2 * HOUR
    site.had(A, "ali", t - 7000, t)
    site.had(A, "ali", t + 40)
    site.log((t - 60, A, "before.example.com"), (t + 20, A, "gap.example.com"),
             (t + 90, A, "after.example.com"))
    c = as_role("operator")
    got = c.look(view="user", user="ali", range="7d")
    assert [r["name"] for r in got["rows"]] == [
        "before.example.com", "gap.example.com", "after.example.com"]
    assert got["profile"]["totals"]["conn"] == 3
    whose = names_api.whose(site.names, "operator", "ali", t - DAY, site.now)
    assert whose.ips(t + 10, t + 30) == [A]         # a complaint of just then
    assert whose.ips(t - 7200, t - 7100) == []
    one, = c.ask("/api/names/at", asks=[[A, t + 20, t + 20]])["who"]
    assert (one["sure"], one["inferred"]) == (True, True)
    had, sure = site.names.who([(A, t + 20, t + 20)], "operator")[0]
    assert names_api.said(had, sure) == "ali (inferred)"


# --------------------------------------------------------------------------
# a server with a made-up system of users
# --------------------------------------------------------------------------

LOGS_PASSWORD = "only the logs, please"
DAY = 86400


@pytest.fixture
def site(deployment, tmp_path, monkeypatch):
    """`site.had(address, user, from, to, called)`: written as the fetching
    would. The switch is on; `since` is when the notes begin."""
    p = pathlib.Path(deployment.config)
    p.write_text(settings.set_ini(p.read_text(), "activity", "dir",
                                  str(tmp_path / "activity")))
    cfg = load(str(p))

    async def quiet(_self):
        return None
    monkeypatch.setattr(AppState, "_poll_names", quiet)

    class Site:
        now = int(time.time())
        names = source.Names(cfg)

        def had(self, ip, user, start, end=None, shown=""):
            with self.names.table.writing() as w:
                w.put([Row(ip, user, start, end, shown=shown)])
                w.note({"id": "one", "ok": self.now, "since": w.first()})

        def log(self, *rows):
            """(time, address, name[, bytes]): a connection; with "dns" in
            place of the bytes an answer."""
            w = log.Writer(cfg.activity_dir)
            for t, ip, name, *n in rows:
                if n == ["dns"]:
                    w.add_dns(t, ip, name, 1, 0, True)
                else:
                    w.add_conn(t, ip, name, 10, *(n or [10]), 0.1, 0)
            w.flush()
            w.close()
    s = Site()
    s.cfg = cfg
    with s.names.file.changing() as d:
        d["names"] = {
            "id": "one", "url": "https://panel.example.com", "pin": "",
            "token": "made-up-token-0123456789", "kind": adapter.KIND,
            "on": True, "viewers": True, "first": True, "by": "admin",
            "created": s.now}
    return s


@pytest.fixture
def as_role(site):
    """as_role("viewer"): that one, signed in. `c.ask(path, **body)`."""
    people = users.Users(site.cfg)
    for role in ("viewer", "logs", "support"):
        people.add(f"one-{role}", LOGS_PASSWORD, role)
    with TestClient(create_app(site.cfg)) as c:
        def sign_in(role):
            c.cookies.clear()
            c.post("/login", data={
                "username": "admin" if role == "operator" else f"one-{role}",
                "password": "correct horse battery staple"
                if role == "operator" else LOGS_PASSWORD})
            c.h = {"X-CSRF-Token": re.search(r'data-csrf="([^"]+)"',
                                             c.get("/").text)[1]}
            return c

        def ask(path, **body):
            r = c.post(path, headers=c.h, json=body)
            assert r.status_code == 200, r.text
            return r.json()

        def look(**body):
            j = ask("/api/activity/search", **body)
            while not j["done"]:
                time.sleep(0.05)
                j = c.get(f"/api/activity/jobs/{j['id']}").json()
            assert not j["error"], j
            return j["result"]
        c.ask, c.look, c.store = ask, look, c.app.state.dash.store
        yield sign_in


def local(t):
    """As the page sends a time: the server's, to the minute."""
    return time.strftime("%Y-%m-%dT%H:%M", time.localtime(t))


def traffic(c, bucket, ip, down, up=0, conns=1):
    c.store._exec("INSERT INTO traffic(bucket, client_ip, conns, problems, "
                  "from_origin, to_origin) VALUES(?,?,?,?,?,?)",
                  (bucket, ip, conns, 0, down, up))


# --------------------------------------------------------------------------
# the switch
# --------------------------------------------------------------------------

def test_the_switch_waits_for_names_and_is_an_admins(as_role, site):
    c = as_role("operator")

    def switch(first):
        return c.post("/api/settings/names/switch", headers=c.h,
                      json={"first": first})
    assert switch(True).status_code == 400          # nothing has come yet
    assert c.get("/api/settings/names").json()["came"] is False
    site.had(A, "ali", site.now - DAY)
    assert switch(False).json()["first"] is False
    assert c.get("/api/status").json()["names"]["first"] is False
    assert switch(True).json()["first"] is True
    assert c.get("/api/status").json()["names"]["first"] is True
    entry = c.store.audit_log(limit=5)[0]
    assert (entry["action"], entry["detail"]) == ("names:switch", "first: yes")
    for role in ("viewer", "logs", "support"):
        as_role(role)
        assert switch(False).status_code == 403
    # Nothing to show any more: addresses, as before.
    site.names.forget()
    assert site.names.brief()["first"] is False


def test_it_is_off_until_somebody_switches_it_on(site):
    """Also after another system's address was typed in."""
    asked = source.Names(site.cfg, lambda *a, **k: None)
    asked.test = lambda it=None: [{"what": "all", "ok": True, "said": ""}]
    old = site.names.setup()
    asked.set({k: old[k] for k in ("kind", "url", "token", "pin")})
    assert site.names.setup()["first"] is True
    asked.set({**{k: old[k] for k in ("kind", "token", "pin")},
               "url": "https://other.example.com"})
    assert site.names.setup()["first"] is False


# --------------------------------------------------------------------------
# the lists of the pages
# --------------------------------------------------------------------------

def test_the_busiest_users_add_up_to_what_the_addresses_did(as_role, site):
    """One user with three addresses, one address with three users, both at
    once, and addresses that nobody is known for."""
    c = as_role("operator")
    now, rng = site.now, random.Random(3)
    base = now // STEP * STEP - 40 * HOUR // STEP * STEP

    def at(h):
        return base + h * HOUR
    for ip, user, a, b in (
            (A, "ali", at(-9), at(10)), (B, "ali", at(8), at(20)),
            (C, "ali", at(20), None),
            (A, "sara", at(10), at(20)), (A, "omid", at(20) + 77, None),
            (B, "sara", at(30), None), (B, "omid", at(35), None)):
        site.had(ip, user, a, b, "Ali of <Karaj>" if user == "ali" else "")
    others = ["203.0.113.5", "2001:db8::5"]
    want, whole = {}, 0
    rows = {ip: [(a, b, u) for i, u, a, b in (
        (A, "ali", at(-9), at(10)), (B, "ali", at(8), at(20)),
        (C, "ali", at(20), None), (A, "sara", at(10), at(20)),
        (A, "omid", at(20) + 77, None), (B, "sara", at(30), None),
        (B, "omid", at(35), None)) if i == ip] for ip in (A, B, C)}
    for bucket in range(base, now, STEP):
        for ip in (A, B, C, *others):
            n = rng.randrange(1, 10 ** 9)
            traffic(c, bucket, ip, n, n // 7)
            who = slowly(rows.get(ip, []), bucket, now, infer=True)
            key = "?" if who is None else who or ip
            want[key] = want.get(key, 0) + n + n // 7
            whole += n + n // 7

    def bytes_of(row):
        return row["from_origin"] + row["to_origin"]
    got = c.ask("/api/names/clients", hours=48)["traffic"]
    shown = {r.get("user") or r["client_ip"]: bytes_of(r)
             for r in got["top_users"]}
    assert shown == {k: v for k, v in want.items() if k != "?"}
    assert list(shown.values()) == sorted(shown.values(), reverse=True)
    assert bytes_of(got["unsure"]) == want["?"] > 0
    assert got["rest"] == {"rows": 0, "conns": 0, "problems": 0,
                           "from_origin": 0, "to_origin": 0}
    # Rows open to their addresses, which are all of the row.
    ali = next(r for r in got["top_users"] if r.get("user") == "ali")
    assert ali["ips"] == 3 and {p["client_ip"] for p in ali["of"]} == {A, B, C}
    assert ali["shown"] == "Ali of <Karaj>"
    assert next(p for p in ali["of"] if p["client_ip"] == A)["spans"] == [
        [at(-9), at(10)]]
    for r in (*got["top_users"], got["unsure"]):
        if "of" in r:
            assert sum(map(bytes_of, r["of"])) == bytes_of(r)
    # The same as the pages with addresses have, and the same rest of them.
    old = c.get("/api/traffic?hours=48").json()
    assert sum(map(bytes_of, old["top_clients"])) == whole
    assert got["series"] == old["series"] and "top_clients" not in got
    assert got["top_snis"] == old["top_snis"]


def test_what_a_viewer_is_not_told_still_makes_it_uncertain(as_role, site):
    """Who had an address just before the days that a viewer sees may be the
    one of whom a connection in them is."""
    step = site.now // STEP * STEP
    edge = step - 14 * DAY
    site.had(A, "omid", edge - 5 * DAY, edge - 120)
    site.had(A, "ali", edge - 120)
    site.had(B, "sara", edge - 9 * DAY, edge - 3 * DAY)
    site.had(B, "ali", edge - 3 * DAY)

    def size(rows, who):
        return sum(r["from_origin"] for r in rows if r.get("user") == who)
    for role in ("operator", "viewer"):
        c = as_role(role)
        if role == "operator":
            traffic(c, edge + 3 * STEP, A, 1000)
            traffic(c, edge + 5 * HOUR, A, 70)
            traffic(c, edge - DAY, B, 500)
        got = c.ask("/api/names/traffic", user="ali", hours=336)
        assert sum(r["from_origin"] for r in got["series"]) == 70, role
        got = c.ask("/api/names/clients", hours=336)["traffic"]
        assert size(got["top_users"], "ali") == 70, role
        assert got["unsure"]["from_origin"] == 1000, role
        # Further back a viewer has the addresses, as without the switch.
        got = c.ask("/api/names/clients", hours=720)["traffic"]
        assert size(got["top_users"], "ali") == (
            570 if role == "operator" else 70)
        plain = [r["from_origin"] for r in got["top_users"]
                 if r.get("client_ip") == B]
        assert plain == ([] if role == "operator" else [500])


def test_nothing_is_counted_for_one_after_the_names_were_last_fetched(
        as_role, site):
    """The other system is down for two hours: the address may have another
    user by now. What was before then stays that one's."""
    now = site.now
    site.had(A, "ali", now - 9 * DAY)
    ok = now - 2 * HOUR
    with site.names.table.writing() as w:
        w.note({"id": "one", "ok": ok, "since": w.first()})
    site.log((ok - 600, A, "before.example.com"),
             (now - 60, A, "after.example.com"))
    c = as_role("operator")
    for bucket, n in ((ok // STEP * STEP - STEP, 5),
                      (now // STEP * STEP - STEP, 7)):
        traffic(c, bucket, A, n)
    got = c.ask("/api/names/clients", hours=6)["traffic"]
    assert [(r["user"], r["from_origin"]) for r in got["top_users"]] == [
        ("ali", 5)]
    assert got["unsure"]["from_origin"] == 7
    got = c.ask("/api/names/traffic", user="ali", hours=6)
    assert [r["from_origin"] for r in got["series"]] == [5]
    # The log knows the second. Both rows are there, and one is counted.
    got = c.look(view="user", user="ali", range="7d")
    assert len(got["rows"]) == 2 and got["profile"]["totals"]["conn"] == 1
    got = c.look(view="slice", **{"range": "custom", "from": local(ok - 900),
                                  "to": local(now + 60)})
    assert [(r["user"], r["conn"]) for r in got["top_users"]] == [("ali", 1)]
    assert got["unsure"]["conn"] == 1
    # Heard again: all of it is.
    with site.names.table.writing() as w:
        w.note({"id": "one", "ok": now, "since": w.first()})
    got = c.ask("/api/names/clients", hours=6)["traffic"]
    assert got["unsure"] is None and got["top_users"][0]["from_origin"] == 12


def test_without_a_history_the_list_is_empty_as_the_other_one(as_role, site):
    site.had(A, "ali", site.now - DAY)
    c = as_role("operator")
    c.store.enabled = False
    assert c.get("/api/traffic?hours=6").json()["top_clients"] == []
    got = c.ask("/api/names/clients", hours=6)["traffic"]
    assert (got["top_users"], got["unsure"], got["rest"]["rows"]) == (
        [], None, 0)


def test_only_the_top_ones_and_the_rest_as_a_sum(as_role, site):
    c, bucket = as_role("operator"), site.now // STEP * STEP - 4 * STEP
    for i in range(1, 41):
        ip = f"198.51.100.{i}"
        if i % 2:
            site.had(ip, f"user-{i // 4}", site.now - DAY)  # two each
        traffic(c, bucket, ip, i * 1000)
    got = c.ask("/api/names/clients", hours=6)["traffic"]
    top = [r["from_origin"] for r in got["top_users"]]
    assert len(top) == 15 and top == sorted(top, reverse=True)
    # The adding up comes before the choice of the top ones.
    assert got["top_users"][0]["user"] == "user-9"
    assert top[0] == (37 + 39) * 1000
    assert got["rest"]["rows"] == 30 - 15 and got["unsure"] is None
    assert sum(top) + got["rest"]["from_origin"] == 820 * 1000


def test_no_list_of_users_for_who_may_not_see_them(as_role, site):
    site.had(A, "ali", site.now - DAY)
    c = as_role("operator")
    traffic(c, site.now // STEP * STEP - STEP, A, 5)
    for role in ("operator", "viewer"):
        as_role(role)
        assert c.ask("/api/names/clients")["traffic"]["top_users"][0][
            "user"] == "ali"
    as_role("logs")
    assert c.post("/api/names/clients", headers=c.h, json={}
                  ).status_code == 403
    site.names.change(viewers=False)
    as_role("viewer")
    assert c.ask("/api/names/clients") == {"names": None, "traffic": None}
    site.names.change(first=False)
    as_role("operator")
    assert c.ask("/api/names/clients")["traffic"] is None
    c.cookies.clear()
    assert c.post("/api/names/clients", json={}).status_code == 401


@pytest.mark.parametrize("role", ["operator", "viewer"])
def test_a_list_of_users_needs_the_page_that_asks(as_role, role):
    c = as_role(role)
    assert c.post("/api/names/clients", json={"hours": 6}).status_code == 403


def test_the_display_name_comes_only_while_users_are_shown(as_role, site):
    site.had(A, "ali", site.now - DAY, shown="علی کرجی ۱۲")
    c = as_role("operator")
    ask = {"asks": [[A, site.now, site.now]]}
    assert c.ask("/api/names/at", **ask)["called"] == {"ali": "علی کرجی ۱۲"}
    # And is searched for, however its digits and letters are typed.
    for text in ("كرجي", "12", "ALI"):
        got = c.ask("/api/names/find", user=text)
        assert got["user"] == "ali" and got["shown"] == {
            "ali": "علی کرجی ۱۲"}, text
    site.names.change(first=False)
    assert "called" not in c.ask("/api/names/at", **ask)
    got = c.ask("/api/names/find", user="کرجی")
    assert got["users"] == [] and "shown" not in got


# --------------------------------------------------------------------------
# the log, by user
# --------------------------------------------------------------------------

@pytest.fixture
def moved(site):
    """ali leaves A at `change` for B; sara has A from then on, and B is
    omid's before. Rows each second around both."""
    now = site.now
    site.change = change = now // 60 * 60 - 1800 + 30
    site.had(A, "ali", now - 9 * DAY, change)
    site.had(A, "sara", change)
    site.had(B, "omid", now - 9 * DAY, change)
    site.had(B, "ali", change)
    site.log(*[(t, ip, f"{who}.example.com") for t in range(
        change - 3, change + 3) for ip, who in (
        (A, "ali" if t < change else "sara"),
        (B, "omid" if t < change else "ali"))],
        (change - 90, A, "dns-ali.example.com", "dns"),
        (change - 20, A, "dns-both.example.com", "dns"),
        (change + 90, A, "dns-sara.example.com", "dns"))
    return site


def test_a_user_has_the_rows_of_both_addresses_in_one_list(as_role, moved):
    c = as_role("logs")
    got = c.look(view="user", user="ali", range="7d")
    assert [(r["t"] - moved.change, r["ip"]) for r in got["rows"]
            if r["kind"] == "conn"] == [
        (-3, A), (-2, A), (-1, A), (0, B), (1, B), (2, B)]
    names = [r["name"] for r in got["rows"]]
    assert set(names) == {"ali.example.com", "dns-ali.example.com",
                          "dns-both.example.com"}
    assert {s["ip"] for s in got["spans"]} == {A, B}
    # What the address page has, of that user; what may be another's is in
    # the list and not in the numbers.
    p = got["profile"]
    assert (p["totals"]["conn"], p["totals"]["dns"]) == (6, 1)
    assert any("1 rows are of a minute" in n["en"] for n in got["notes"])
    assert {n["name"]: n["conn"] for n in p["names"]} == {
        "ali.example.com": 6, "dns-ali.example.com": 0}
    # The rows of one name only, and then no profile of it.
    got = c.look(view="user", user="ali", range="7d",
                 domain="dns-ali.example.com")
    assert [r["name"] for r in got["rows"]] == ["dns-ali.example.com"]
    assert "profile" not in got


def test_the_search_says_how_far_back_users_are_known(as_role, moved):
    c = as_role("operator")
    moved.log((moved.now - 10 * DAY, A, "nobodys.example.com"))
    got = c.look(view="user", user="ali", range="30d")
    assert "nobodys.example.com" not in {r["name"] for r in got["rows"]}
    assert any("is known from" in n["en"] for n in got["notes"])
    # Since the first end that is known: one who has the same address for
    # years says nothing of who had the others.
    site = moved
    site.had("192.0.2.77", "omid", site.now - 700 * DAY)
    assert site.names.brief()["since"] == site.change
    site.had("192.0.2.78", "omid", site.now - 9 * DAY, site.now - 8 * DAY)
    assert site.names.brief()["since"] == site.now - 8 * DAY
    got = c.look(view="user", user="ali", range="7d")
    assert not any("is known from" in n["en"] for n in got["notes"])


def test_more_addresses_than_there_are_days_are_searched(as_role, site):
    """One that gets a new address every hour."""
    now = site.now
    rows = [(now - (i + 1) * HOUR, now - i * HOUR if i else None,
             f"198.51.{i // 200}.{i % 200 + 1}") for i in range(160)]
    with site.names.table.writing() as w:
        w.put([Row(ip, "ali", a, b) for a, b, ip in rows])
        w.note({"id": "one", "ok": now, "since": w.first()})
    site.log(*[(a + 5, ip, "x.example.com") for a, b, ip in rows],
             *[(a - 5, ip, "not-his.example.com") for a, b, ip in rows])
    c = as_role("operator")
    got = c.look(view="user", user="ali", range="30d")
    assert {r["name"] for r in got["rows"]} == {"x.example.com"}
    assert got["profile"]["totals"]["conn"] == 160
    assert not got["spans_more"]


def test_lists_of_the_log_count_users(as_role, moved):
    c = as_role("operator")
    around = {"range": "custom", "from": local(moved.change - 60),
              "to": local(moved.change + 60)}
    got = c.look(view="slice", **around)
    rows = {r.get("user") or r.get("ip"): r for r in got["top_users"]}
    assert {k: r["conn"] for k, r in rows.items()} == {
        "ali": 6, "sara": 3, "omid": 3}
    assert {p["ip"]: p["conn"] for p in rows["ali"]["of"]} == {A: 3, B: 3}
    assert got["unsure"]["dns"] == 1 and got["users_total"] == 3
    assert sum(r["conn"] + r["dns"] for r in (*rows.values(), got["unsure"])
               ) == sum(r["dns"] + r["conn"] for r in got["top_ips"])
    # A name's counts know the hours: A and B changed hands in that one, so
    # their rows are read.
    got = c.look(view="domain", domain="ali.example.com", range="7d")
    ali, = got["top_users"]
    assert (ali["user"], ali["n"], ali["ips"], got["unsure"]) == (
        "ali", 6, 2, None)
    assert (ali["ours"], ali["hours"]) == (True, len(
        {(moved.change + i) // HOUR for i in range(-3, 3)}))
    got = c.look(view="domain", domain="example.com", range="7d")
    assert {r["user"]: r["n"] for r in got["top_users"]} == {
        "ali": 7, "sara": 4, "omid": 3}
    assert got["unsure"]["n"] == 1
    assert got["totals"]["n"] == sum(e["n"] for e in got["ips"]) == 15
    # Without the right, or with the switch off, nothing of it.
    moved.names.change(first=False)
    got = c.look(view="slice", **around)
    assert "top_users" not in got
    assert "top_users" not in c.look(view="domain", domain="ali.example.com",
                                     range="7d")


def test_an_address_that_changed_hands_today_is_split(as_role, site,
                                                       monkeypatch):
    now = site.now
    site.had(A, "ali", now - 3 * DAY, now - 40)
    site.had(A, "sara", now - 40)
    site.log(*[(now - 45 - i, A, "x.example.com") for i in range(3)],
             (now - 30, A, "y.example.com"),
             (now - 41, A, ""))         # no name: in no count
    c = as_role("operator")
    got = c.get("/api/activity/now").json()
    assert [(r["user"], r["n"]) for r in got["top_users"]] == [
        ("ali", 3), ("sara", 1)]
    assert got["unsure"] is None
    # What is not read stays open, and nothing is lost.
    monkeypatch.setattr(views, "SPLIT", 0)
    out = overview.Now(site.cfg).view(names_api.whom(
        c.app.state.dash.names, "operator"))
    assert out["top_users"] == [] and out["unsure"]["n"] == 4


def test_a_split_day_has_the_hours_and_the_number_of_each_part(site):
    first, base = T0 // DAY * DAY, site.cfg.activity_dir
    site.log(*[(first + h * HOUR, A, "x.example.com") for h in (2, 3, 9)])
    change, day = first + 5 * HOUR, log.day_of(first)

    @contextlib.contextmanager
    def whom(_t0, _t1):
        yield lambda _ip, a, b: ("user", "ali") if b < change else (
            "user", "sara") if a >= change else views.UNSURE
    got = views.domain_profile(base, log.Query(
        first, first + DAY, domain="x.example.com"), whom=whom)
    assert [(r["user"], r["n"], r["hours"]) for r in got["top_users"]] == [
        ("ali", 2, 2), ("sara", 1, 1)]
    # The rows are not what was counted: no part of them is taken.
    hd = log.HotDay(log.hot_path(base, day), day)
    try:
        with whom(0, 0) as key:
            assert len(views.split(hd, day, A, 3, key)) == 2
            assert views.split(hd, day, A, 2, key) == {}
    finally:
        hd.close()


def test_the_rest_of_a_list_of_the_log_is_said_as_a_sum():
    got = views.Shares("dns", "conn")
    for i in range(9):
        got.add(("user", f"user-{i}"), A, 10 + i, 1)
        got.add(("user", f"user-{i}"), B, 0, 1)
    got.add(views.UNSURE, C, 5, 5)
    out = got.result(6, by=2)
    assert [r["user"] for r in out["top_users"]] == [
        f"user-{i}" for i in (8, 7, 6, 5, 4, 3)]
    assert out["rest"] == {"rows": 3, "dns": 33, "conn": 6}
    assert (out["users_total"], out["unsure"]["dns"]) == (9, 5)


def test_todays_busiest_are_users(as_role, site):
    now = site.now
    site.had(A, "ali", now - 3 * DAY)
    site.had(B, "ali", now - 3 * DAY)
    site.had("2001:db8::9", "ali", now - 3 * DAY, now - 2 * DAY)
    site.had("2001:db8::9", "sara", now - 2 * DAY)
    site.log(*[(now - 5 - i, ip, "x.example.com") for ip, n in (
        (A, 2), (B, 3), (C, 4), ("2001:db8::9", 1)) for i in range(n)])
    c = as_role("operator")
    got = c.get("/api/activity/now").json()
    assert [(r.get("user") or r["ip"], r["n"]) for r in got["top_users"]] == [
        ("ali", 5), (C, 4), ("sara", 1)]
    assert got["unsure"] is None and got["users_total"] == 2
    site.names.change(first=False)
    assert "top_users" not in c.get("/api/activity/now").json()


def test_todays_list_knows_when_a_long_connection_began(site):
    """What is kept by the half hour is when they ended."""
    first = T0 // DAY * DAY
    w = log.Writer(site.cfg.activity_dir)
    w.add_conn(first + 13 * HOUR, A, "x.example.com", 1, 1, 7200.0, 0)
    w.flush()
    w.close()
    day = log.day_of(first)
    hd = log.HotDay(log.hot_path(site.cfg.activity_dir, day), day)
    try:
        (ip, n, a, b), = hd.of_each()
    finally:
        hd.close()
    assert (ip, n) == (A, 1)
    assert a == first + 13 * HOUR and b >= first + 15 * HOUR


def test_a_names_list_by_row_counts_the_minute_of_an_answer(as_role, moved):
    """With a filter a day is read row by row; an answer's row is of a
    whole minute, in which the address changed hands."""
    c = as_role("operator")
    got = c.look(view="domain", domain="dns-both.example.com", range="7d",
                 filters={"kind": "dns"})
    assert got["top_users"] == [] and got["unsure"]["n"] == 1


def test_a_complaint_about_a_user_is_about_the_address_of_the_time(
        as_role, moved):
    c = as_role("logs")
    t = moved.change

    def complaint(user, at, **more):
        return c.look(view="complaint", user=user, at=local(at), window=60,
                      **more)
    got = complaint("ali", t)
    assert (got["user"], got["ips"], got["ip"]) == ("ali", [B, A], "")
    assert {r["name"] for r in got["rows"]} == {
        "ali.example.com", "dns-ali.example.com", "dns-both.example.com"}
    assert complaint("sara", t)["ips"] == [A]
    # Nobody's address then: said, and not looked for under another's.
    got = complaint("sara", t - 7200)
    assert got["rows"] == [] and got["ips"] == []
    assert "no_address" in [f["code"] for f in got["findings"]]
    # The CSV of it has the same rows.
    r = c.post("/api/activity/export", headers=c.h, json={
        "view": "complaint", "user": "ali", "at": local(t), "window": 60})
    assert r.status_code == 200 and "sara.example.com" not in r.text
    assert "omid.example.com" not in r.text and "ali.example.com" in r.text


def test_the_csv_has_the_user_before_the_address(as_role, moved):
    def head(c):
        r = c.post("/api/activity/export", headers=c.h, json={
            "view": "rows", "ip": A, "range": "7d"})
        rows = [x for x in r.text.splitlines() if not x.startswith("#")]
        return next(csv.reader(rows[:1])), list(csv.DictReader(rows))
    c = as_role("operator")
    cols, rows = head(c)
    assert cols[:4] == ["when", "time", "user", "ip"]
    by = {r["name"]: (r["user"], r["ip"]) for r in rows}
    assert by["ali.example.com"] == ("ali", A)
    assert by["sara.example.com"] == ("sara", A)
    assert by["dns-both.example.com"] == ("ali | sara (not certain)", A)
    moved.names.change(first=False)
    cols, rows = head(c)
    assert cols[-1] == "user" and cols[:3] == ["when", "time", "ip"]
    assert {r["name"]: (r["user"], r["ip"]) for r in rows} == by


def test_the_audit_log_has_no_user(as_role, moved):
    c = as_role("operator")
    c.look(view="complaint", user="ali", at=local(moved.change), window=60)
    c.look(view="user", user="ali", range="7d")
    text = json.dumps(c.store.audit_log(limit=50))
    assert A in text and "ali" not in text


# --------------------------------------------------------------------------
# it shows more to nobody, and off it is as it was
# --------------------------------------------------------------------------

def everything(c, ip):
    """(path, status, text) of each route that reads, and of each question
    that a page sends in a body."""
    for r in c.app.routes:
        path = getattr(r, "path", "")
        # Kept open until the page goes; and the way out.
        if "GET" not in getattr(r, "methods", ()) or path in (
                "/events", "/logout"):
            continue
        path = re.sub(r"\{(\w*ip\w*)(:\w+)?\}", ip, path)
        path = re.sub(r"\{\w+(:\w+)?\}", "x", path)
        got = c.get(path)
        yield path, got.status_code, got.text
    now = {"at": local(time.time()), "window": 600}
    for path, body in (
            ("/api/names/at", {"asks": [[ip, 0, 1 << 32]]}),
            ("/api/names/find", {"user": "zz", "days": 14}),
            ("/api/names/traffic", {"user": "zzwho", "hours": 6}),
            ("/api/names/clients", {"hours": 6}),
            *[("/api/activity/search", b) for b in (
                {"view": "user", "user": "zzwho", "range": "7d"},
                {"view": "ip", "ip": ip, "range": "7d"},
                {"view": "rows", "ip": ip, "range": "7d"},
                {"view": "complaint", "user": "zzwho", **now},
                {"view": "complaint", "ip": ip, **now},
                {"view": "domain", "domain": "a.example.com",
                 "range": "7d"})],
            ("/api/activity/export", {"view": "rows", "ip": ip,
                                      "range": "7d"})):
        got = c.post(path, headers=c.h, json=body)
        text = got.text
        while got.status_code == 200 and "/search" in path and not got.json()[
                "done"]:
            time.sleep(0.02)
            got = c.get(f"/api/activity/jobs/{got.json()['id']}")
            text += got.text
        yield f"{path} {body}", got.status_code, text


def test_no_route_says_a_name_to_who_may_not_see_it(as_role, site):
    """Whatever the switch says: whoever has not the right sees addresses."""
    site.had(A, "zzwho", site.now - DAY, shown="Zz-Shown")
    site.log((site.now - 60, A, "a.example.com"))
    c = as_role("operator")
    traffic(c, site.now // STEP * STEP - STEP, A, 5)
    # That the walk finds them where they are: an admin sees them.
    said = [p for p, _, text in everything(c, A) if "zzwho" in text]
    for path in ("/api/activity/now", "/api/names/at", "/api/names/find",
                 "/api/names/clients", "/api/names/traffic"):
        assert any(p.startswith(path) for p in said), path
    # Also the log of a user, a complaint, the list of a name, and the CSV.
    assert sum(p.startswith("/api/activity/") for p in said) == 5
    site.names.change(viewers=False)
    as_role("viewer")
    seen = 0
    for path, status, text in everything(c, A):
        assert "zzwho" not in text and "Zz-Shown" not in text, path
        seen += status == 200
    assert seen > 20
    assert c.get("/api/status").json()["names"] is None


def test_off_every_answer_has_only_what_it_had(as_role, moved):
    """Nothing of the new lists comes with the switch off, for nobody has
    asked for it; what the rows say is the same either way."""
    c = as_role("operator")
    asks = [{"view": "ip", "ip": A, "range": "7d"},
            {"view": "rows", "ip": A, "range": "7d"},
            {"view": "domain", "domain": "ali.example.com", "range": "7d"},
            {"view": "user", "user": "ali", "range": "7d"},
            {"view": "complaint", "ip": A, "at": local(moved.change),
             "window": 600}]
    on = [c.look(**a) for a in asks]
    moved.names.change(first=False)
    new = {"top_users", "users_total", "unsure", "rest", "profile", "user",
           "ips", "notes"}
    for a, was in zip(asks, on, strict=True):
        now = c.look(**a)
        assert set(was) - set(now) <= new, a
        assert not set(now) - set(was), a
        for key in set(now) - {"notes", "t1", "took"}:
            assert now[key] == was[key], (a, key)
    find = c.ask("/api/names/find", user="ali", days=14)
    assert "shown" not in find


def test_the_command_switches_it(site, capsys):
    from smartdns_dash.__main__ import main

    def run(word):
        rc = main(["--config", site.cfg.path, "api", "names", "users-first",
                   word])
        return rc, "".join(capsys.readouterr())
    assert run("off")[0] == 0 and not site.names.setup()["first"]
    rc, said = run("on")            # no names yet: nothing to show
    assert rc == 2 and "refused" in said and not site.names.setup()["first"]
    site.had(A, "ali", site.now - DAY)
    assert run("on")[0] == 0 and site.names.setup()["first"]
    with TestClient(create_app(site.cfg)) as c:
        said = c.app.state.dash.store.audit_log(limit=5)[0]
    assert (said["action"], said["detail"]) == ("names:switch", "first: yes")


# --------------------------------------------------------------------------
# a viewer who is not to see the names
# --------------------------------------------------------------------------

NAME, CALLED = "zaq-7781", "Zaquelle Wintermute"
READS = [
    "/", "/triage", "/api/status", "/api/overview", "/api/feed", "/api/clients",
    "/api/traffic?hours=6", "/api/traffic?hours=6&client_ip={ip}",
    "/api/client/{ip}", "/api/watch", "/api/domains",
    "/api/domains/last-change", "/api/groups", "/api/events",
    "/api/events/before?id={event}", "/api/audit", "/api/audit?action=logs",
    "/api/changes", "/api/health", "/api/history", "/api/resources",
    "/api/ping", "/api/portwatch", "/api/backups", "/api/triage",
    "/api/settings", "/api/settings/names", "/api/settings/users",
    "/api/settings/tokens", "/api/references", "/api/update", "/api/doctor",
    "/api/registry", "/api/lookup?name=example.com", "/api/logs/sniproxy",
    "/api/logs/dnsdist", "/api/activity/header", "/api/activity/now",
    "/api/activity/settings"]


def shape(x):
    """What an answer has, without the numbers that differ by the second."""
    if isinstance(x, dict):
        return {k: shape(v) for k, v in x.items() if k not in ("load", "disk")}
    if isinstance(x, list):
        return [shape(v) for v in x]
    return x if isinstance(x, str) and re.fullmatch(
        r"(?:\d+\.){3}\d+", x) else type(x).__name__


@pytest.mark.parametrize("gone", ["not for viewers", "switched off",
                                  "taken away"])
def test_a_viewer_never_gets_a_name(as_role, site, gone, deployment, log_line):
    """With "viewers see the names, too" off, users are shown to admins
    instead of addresses, and a viewer has the pages of before: by address,
    the same with that switch on as off, and nowhere a name; not in what an
    admin typed either."""
    c = as_role("operator")
    site.had(A, NAME, site.now - DAY, shown=CALLED)
    site.names.change(viewers=False, first=True)
    traffic(c, site.now // STEP * STEP - STEP, A, 1000)
    with open(deployment.https_log, "a", encoding="utf-8") as f:
        f.write(log_line(5, "play.example.com", 500, 200, A))
    site.log((site.now - 60, A, "play.example.com"))
    event = 77
    c.store._exec("INSERT INTO events(id, fingerprint, kind, severity, "
                  "subject, detail_en, started_at, last_seen, resolved_at) "
                  "VALUES(?, 'x:9', 'x', 'warning', 'x', 'x', ?, ?, ?)",
                  (event, site.now - 60, site.now, site.now))
    c.ask("/api/events/note", id=event, text=f"asked by {NAME}, {CALLED}.")
    c.ask("/api/planned", minutes=10, reason=f"for {CALLED} ({NAME.upper()})")
    c.look(view="user", user=NAME, range="today")
    c.ask("/api/names/find", user=NAME)
    path = pathlib.Path(deployment.domains)
    path.write_text(path.read_text() + f"\nwanted.example.com # {CALLED}\n")

    def answers(role):
        c, out = as_role(role), {}
        for p in READS:
            p = p.format(ip=A, event=event)
            r = c.get(p)
            out[p] = r.status_code, r.text, json.dumps(dict(r.headers))
        return out

    def named(text):
        low = text.lower()
        if text[:1] in "{[":
            low = json.dumps(json.loads(text), ensure_ascii=False).lower()
        return [w for w in (NAME, CALLED.lower(), "zaquelle") if w in low]
    # The names are there to be found: an admin is given them.
    admin = answers("operator")
    assert {"/api/events", "/api/status", "/api/domains", "/api/audit"} <= {
        p for p, (_s, text, _h) in admin.items() if named(text)}
    if gone == "switched off":
        site.names.change(on=False)
    elif gone == "taken away":
        site.names.remove()
    first = answers("viewer")
    for p, (_status, text, headers) in first.items():
        assert not named(text), p
        assert not named(headers), p
    seen = json.loads(first["/api/events"][1])
    assert "asked by •••, •••." in json.dumps(seen, ensure_ascii=False)
    assert json.loads(first["/api/status"][1])["planned"]["reason"] == (
        "for ••• (•••)")
    assert A in first["/api/traffic?hours=6"][1]
    assert json.loads(first["/api/status"][1]).get("names") is None
    # What the pages ask besides: no name, no suggestion, no list of users.
    c = as_role("viewer")
    t = site.now
    for path_, body, want in (
            ("at", {"asks": [[A, t - 60, t]]}, {"names": None, "who": []}),
            ("clients", {"hours": 6}, {"names": None, "traffic": None})):
        assert c.ask(f"/api/names/{path_}", **body) == want
    for text in (NAME, NAME[:3], CALLED, ""):
        got = c.ask("/api/names/find", user=text)
        assert (got["users"], got["spans"], got["user"]) == ([], [], "")
        assert c.ask("/api/names/traffic", user=text, hours=6)["series"] == []
    # The activity log and its CSV are not for a viewer, with a name or none.
    for path_ in ("search", "export"):
        r = c.post(f"/api/activity/{path_}", headers=c.h,
                   json={"view": "user", "user": NAME, "range": "today"})
        assert r.status_code == 403 and CALLED not in r.text
    # Nor is it in what is sent to an open page.
    dash = c.app.state.dash
    sent = dash.broadcaster.for_viewer("status", {
        **dash.status_cache, "planned": dash.planned.now()})
    data = sent.split("data: ", 1)[1].strip()
    assert json.loads(data)["planned"]["reason"] == "for ••• (•••)"
    assert not named(data)
    if gone != "not for viewers":
        return
    # The same pages with users in place of addresses as without that.
    site.names.change(first=False)
    for p, (status, text, _h) in answers("viewer").items():
        assert status == first[p][0], p
        if text[:1] in "{[" and p.startswith("/api") and "audit" not in p:
            assert shape(json.loads(text)) == shape(json.loads(first[p][1])), p
