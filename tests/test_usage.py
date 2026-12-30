"""How much each user asks (1.16.0): the counts of the recorder, against an
example that is counted by hand and against the rows themselves."""

from __future__ import annotations

import contextlib
import random
import sqlite3
import time
from collections import Counter

import pytest

from smartdns_dash import groupuse, usage_api
from smartdns_dash.activity import asked, store, usage
from smartdns_dash.activity.views import UNSURE
from smartdns_dash.ipnames import table

A, B, C = "198.51.100.7", "198.51.100.8", "198.51.100.9"
HOUR = 3600
# The beginning of a day of the log, and of an hour of it.
DAY = 1_790_035_200
H = DAY + 10 * HOUR
PROXIED, NX, SERVFAIL, REFUSED = True, 3, 2, 5


def ask(w, ts, ip, n, rcode=0, name="game.example.com", qtype=1):
    for _ in range(n):
        w.add_dns(ts, ip, name, qtype, rcode, False)


@pytest.fixture
def by_hand(tmp_path):
    """Two hours, the first one over and merged:
        A  10:00 25, 10:01 30 (2 failed), 10:59 5;  11:00 7
        B  10:00 40 (10 no such name)
        C  11:10 3 (1 refused)"""
    base = str(tmp_path)
    w = store.Writer(base)
    ask(w, H, A, 25)
    ask(w, H + 60, A, 11)
    ask(w, H, B, 30)
    w.flush()                       # the minute 10:01 is in two pieces
    ask(w, H + 119, A, 17)
    ask(w, H + 90, A, 2, SERVFAIL)
    ask(w, H + 5, B, 10, NX, "typo.example.com", 28)
    ask(w, H + 59 * 60, A, 5)
    w.flush()
    assert w.compact(H // HOUR + 1) == 1
    ask(w, H + HOUR, A, 7)
    ask(w, H + HOUR + 600, C, 2)
    ask(w, H + HOUR + 601, C, 1, REFUSED)
    w.flush()
    w.close()
    return base


def of(t, who, *keys):
    r = t.get(t.index(who))
    assert r[who[0]] == who[1]
    return tuple(r[k] for k in keys)


def row(t, ip):
    n, failed, nx, day, hour, hour_at, minute, minute_at = of(
        t, ("ip", ip), "n", "failed", "nx", "day", "hour", "hour_at",
        "minute", "minute_at")
    return n, failed, nx, day, hour, hour_at - H, minute, minute_at - H


def test_the_counts_are_those_counted_by_hand(by_hand):
    t = usage.table(by_hand, H, H + 2 * HOUR)
    assert row(t, A) == (67, 2, 0, 67, 60, 0, 30, 60)
    assert row(t, B) == (40, 0, 10, 40, 40, 0, 40, 0)
    assert row(t, C) == (3, 1, 0, 3, 3, HOUR, 3, HOUR + 600)
    assert t.hours == 2 and t.unsure == 0 and len(t.who) == 3
    # Three users: 3, 30, 40 in their busiest minute; 3, 40, 60 an hour.
    s = t.spread()
    assert s["of"] == 3
    assert s["minute"] == {"median": 30, "p95": 40, "p99": 40, "most": 40}
    assert s["hour"] == {"median": 40, "p95": 60, "p99": 60, "most": 60}
    assert s["day"] == {"median": 40, "p95": 67, "p99": 67, "most": 67}
    # And of the second hour alone.
    t = usage.table(by_hand, H + HOUR, H + 2 * HOUR)
    assert row(t, A)[:1] == (7,) and t.index(("ip", B)) is None


def test_a_limit_counts_who_would_have_been_over_it(by_hand):
    def over(per, limit):
        got = usage.what_if(by_hand, per, limit, H, H + 2 * HOUR)
        assert got["of"] == 3
        return got["over"], got["times"], got["queries"], [
            (w["ip"], w["times"], w["most"], w["most_at"] - H, w["above"])
            for w in got["who"]]
    assert over("minute", 24) == (2, 3, 23, [
        (A, 2, 30, 60, 7), (B, 1, 40, 0, 16)])
    # Exactly the limit is not over it.
    assert over("minute", 30) == (1, 1, 10, [(B, 1, 40, 0, 10)])
    assert over("minute", 40) == (0, 0, 0, [])
    assert over("hour", 39) == (2, 2, 22, [(A, 1, 60, 0, 21),
                                           (B, 1, 40, 0, 1)])
    assert over("day", 60)[:3] == (1, 1, 7)
    assert over("day", 67)[0] == 0
    for per, limit in (("minute", asked.BIG - 1), ("hour", 0), ("week", 5)):
        with pytest.raises(ValueError):
            usage.what_if(by_hand, per, limit, H, H + 2 * HOUR)


def test_a_user_is_shown_hour_by_hour_beside_the_others(by_hand):
    got = usage.one(by_hand, H, H + 2 * HOUR, {A})
    assert [(h["at"] - H, h["n"], h["minute"], h["of"], h["median"], h["p95"])
            for h in got["hours"]] == [(0, 60, 30, 1, 40, 40),
                                       (HOUR, 7, 7, 1, 3, 3)]
    assert (got["n"], got["failed"], got["hour"], got["minute"],
            got["minute_at"] - H, got["ips"]) == (67, 2, 60, 30, 60, 1)


def test_the_busiest_minute_is_kept_however_few_it_had(tmp_path):
    w = store.Writer(str(tmp_path))
    ask(w, H, A, 19)
    ask(w, H + 60, A, 2)
    w.flush()
    w.compact(H // HOUR + 1)
    w.close()
    t = usage.table(str(tmp_path), H, H + HOUR, None)
    assert of(t, ("ip", A), "n", "minute") == (21, 19)


def test_every_query_is_counted_once_however_it_was_written(tmp_path):
    """At random, against a plain count: flushes in the middle of a minute,
    an hour that is merged or not, a row that comes late for one that is."""
    rng = random.Random(16)
    base = str(tmp_path)
    w = store.Writer(base)
    minutes, bad, nx = Counter(), Counter(), Counter()
    ips = [f"192.0.2.{i}" for i in range(1, 12)]
    for hour in range(4):
        for _ in range(3000):
            ts = H + hour * HOUR + int(rng.random() ** 2 * HOUR)
            if hour == 3 and rng.random() < .02:
                ts -= 3 * HOUR              # a clock that was set back
            ip, rcode = rng.choice(ips[:2] * 9 + ips), rng.choice(
                (0, 0, 0, 0, 1, NX, SERVFAIL, REFUSED))
            w.add_dns(ts, ip, rng.choice("abc") + ".example", 1, rcode, False)
            minutes[ip, ts // 60] += 1
            bad[ip] += rcode in (SERVFAIL, REFUSED)
            nx[ip] += rcode == NX
            if rng.random() < .01:
                w.flush()
        w.flush()
        if hour < 3:
            w.compact(H // HOUR + hour + 1)
    w.close()
    t = usage.table(base, H, H + 4 * HOUR)
    hours = Counter()
    for (ip, m), n in minutes.items():
        hours[ip, m // 60] += n
    late = 0
    for ip in ips:
        n, failed, no, hour, minute = of(t, ("ip", ip), "n", "failed", "nx",
                                         "hour", "minute")
        assert (n, failed, no) == (sum(
            n for (i, _), n in minutes.items() if i == ip), bad[ip], nx[ip])
        assert hour <= max(n for (i, _), n in hours.items() if i == ip)
        # A minute of which a part came after its hour was merged is two:
        # of the last hour, and of those without a late row, it is whole.
        most = max(n for (i, _), n in minutes.items() if i == ip)
        assert minute <= most
        late += minute != most
    assert late <= 1
    for limit in (asked.BIG, 40):
        got = usage.what_if(base, "minute", limit, H + HOUR, H + 4 * HOUR)
        want = [k for k, n in minutes.items() if n > limit
                and k[1] * 60 >= H + HOUR]
        assert got["times"] == len(want) > 0
        assert got["over"] == len({ip for ip, _ in want})


def test_a_flood_of_one_name_is_counted_whole(tmp_path):
    """More than a row of the log can say: that one stops at 65,535."""
    w = store.Writer(str(tmp_path))
    ask(w, H, A, 70_000)
    w.flush()
    w.compact(H // HOUR + 1)
    w.close()
    assert of(usage.table(str(tmp_path), H, H + HOUR), ("ip", A), "minute",
              "n") == (70_000, 70_000)


# --------------------------------------------------------------------------
# users
# --------------------------------------------------------------------------

def whom_of(times):
    """{address: [(start, end, user)]} as names_api.whom() makes it."""
    of = {ip: table.Times(rows, True) for ip, rows in times.items()}

    @contextlib.contextmanager
    def asking(_t0, _t1):
        def key(ip, a, b):
            users, sure = of.get(ip, table.Times([])).whose(a, b)
            return ("user", users[0]) if sure else UNSURE if users else (
                "ip", ip)
        yield key
    return asking


def test_a_users_addresses_are_one_row_and_a_shared_hour_is_nobodys(
        tmp_path):
    base = str(tmp_path)
    w = store.Writer(base)
    ask(w, H, A, 30)                    # both ali's, in the same minute
    ask(w, H, B, 25)
    ask(w, H + HOUR, A, 50)             # ali, and from the middle on sara
    ask(w, H + 2 * HOUR, A, 21)         # sara
    ask(w, H, C, 9)                     # nobody is known for it
    w.flush()
    w.compact(H // HOUR + 2)
    w.close()
    whom = whom_of({A: [(DAY, H + HOUR + 1800, "ali"),
                        (H + HOUR + 1801, None, "sara")],
                    B: [(DAY, None, "ali")]})
    t = usage.table(base, DAY, DAY + 24 * HOUR, whom)
    assert {k: of(t, k, "n", "minute", "hour", "day") for k in t.who} == {
        ("user", "ali"): (55, 55, 55, 55), ("user", "sara"): (21, 21, 21, 21),
        ("ip", C): (9, 9, 9, 9)}
    assert t.unsure == 50
    got = usage.what_if(base, "minute", 30, DAY, DAY + 24 * HOUR, whom)
    # Neither address alone was over it, the two together were; and what
    # is nobody's for certain blames nobody.
    assert [(x["user"], x["times"], x["most"]) for x in got["who"]] == [
        ("ali", 1, 55)]


# --------------------------------------------------------------------------
# versions
# --------------------------------------------------------------------------

def test_a_day_of_an_older_version_has_no_counts_and_gets_them_from_now_on(
        tmp_path):
    base = str(tmp_path)
    w = store.Writer(base)
    ask(w, H, A, 30)
    w.flush()
    w.close()
    db = sqlite3.connect(store.hot_path(base, store.day_of(H)))
    db.execute("DROP TABLE asked")
    db.commit()
    db.close()
    assert usage.table(base, H, H + HOUR).who == []
    assert usage.since(base) is None
    w = store.Writer(base)
    ask(w, H + HOUR, A, 5)
    w.flush()
    assert w.compact(H // HOUR + 2) == 2
    w.close()
    assert of(usage.table(base, DAY, DAY + 24 * HOUR), ("ip", A), "n") == (5,)
    assert usage.since(base) == H + HOUR
    # And an archived day has none any more.
    assert store.housekeeping(base, H + 40 * 86400, store.Policy(1, 100),
                              1 << 40)
    assert usage.table(base, DAY, DAY + 24 * HOUR).who == []


def test_a_day_begins_at_the_servers_midnight(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "Etc/GMT-3")       # three hours ahead of UTC
    time.tzset()
    try:
        w = store.Writer(str(tmp_path))
        ask(w, DAY + 20 * HOUR, A, 10)
        ask(w, DAY + 21 * HOUR, A, 30)          # after midnight there
        ask(w, DAY + 26 * HOUR, A, 40)
        w.flush()
        w.close()
        t = usage.table(str(tmp_path), DAY, DAY + 48 * HOUR)
        assert of(t, ("ip", A), "n", "day", "day_at") == (
            80, 70, DAY + 21 * HOUR)
        got = usage.what_if(str(tmp_path), "day", 60, DAY, DAY + 48 * HOUR)
        assert [(w["most"], w["most_at"]) for w in got["who"]] == [
            (70, DAY + 21 * HOUR)]
    finally:
        monkeypatch.undo()
        time.tzset()


# --------------------------------------------------------------------------
# the routes
# --------------------------------------------------------------------------

@pytest.fixture
def asked_site(site):
    """In the hour before this one ali asks 50 times in one minute with A
    and 25 with B, sara 30 times; nobody is known for C."""
    site.hour = h = (site.now // HOUR - 1) * HOUR
    site.had(A, "ali", h - 9 * 86400)
    site.had(B, "ali", h - 9 * 86400)
    site.had("192.0.2.10", "sara", h - 9 * 86400, shown="Sara of the shop")
    w = store.Writer(site.cfg.activity_dir)
    ask(w, h + 60, A, 45)
    ask(w, h + 60, A, 5, SERVFAIL)
    ask(w, h + 60, B, 25)
    ask(w, h + 60, "192.0.2.10", 30, NX)
    ask(w, h + 60, C, 21)
    w.flush()
    w.close()
    return site


def test_the_table_counts_users_and_a_viewer_addresses(as_role, asked_site):
    h = asked_site.hour
    for role in ("operator", "support"):
        got = as_role(role).ask("/api/usage/table", hours=24)
        assert [(r.get("user") or r["client_ip"], r["n"], r["minute"],
                 r["minute_at"] - h, r["failed"], r["nx"])
                for r in got["rows"]] == [
            ("ali", 75, 75, 60, 5, 0), ("sara", 30, 30, 60, 0, 30),
            (C, 21, 21, 60, 0, 0)]
        assert got["rows"][1]["shown"] == "Sara of the shop"
        assert got["by_user"] and got["spread"]["minute"]["median"] == 30
    c = as_role("operator")
    assert [r["n"] for r in c.ask("/api/usage/table", hours=6, sort="nx",
                                  )["rows"]] == [30, 75, 21]
    assert [r["n"] for r in c.ask("/api/usage/table", hours=24, down=False)[
        "rows"]] == [21, 30, 75]
    # By a part of the name, and by an address that the user had.
    for q in ("AL", A):
        got = c.ask("/api/usage/table", hours=24, q=q)
        assert ([r["user"] for r in got["rows"]], got["found"]) == (["ali"], 1)
        assert got["spread"]["of"] == 3         # the search changes nothing
    # The viewers do not see names: addresses, and no name anywhere.
    c.ask("/api/settings/names/switch", viewers=False)
    c = as_role("viewer")
    got = c.ask("/api/usage/table", hours=24)
    assert {r["client_ip"]: r["n"] for r in got["rows"]} == {
        A: 50, B: 25, C: 21, "192.0.2.10": 30}
    assert not got["by_user"]
    over = c.ask("/api/usage/what-if", per="minute", limit=20)
    assert over["over"] == 4
    one = c.ask("/api/usage/one", client_ip=A, hours=24)
    assert one["n"] == 50
    none = c.ask("/api/usage/one", user="ali", hours=24)
    assert none["n"] == 0 and none["user"] == ""
    for said in (got, over, one, none, c.ask("/api/usage/table", q="ali")):
        assert "ali" not in str(said) and "ara" not in str(said)


def test_what_if_says_who_and_refuses_what_is_not_kept(as_role, asked_site):
    c = as_role("operator")
    got = c.ask("/api/usage/what-if", per="minute", limit="50")
    assert [(r["user"], r["times"], r["most"]) for r in got["who"]] == [
        ("ali", 1, 75)]
    assert (got["over"], got["of"]) == (1, 3)
    # Another limit is another question, however soon it comes.
    assert c.ask("/api/usage/what-if", per="minute", limit=20)["over"] > 1
    for body, words in (({"per": "minute", "limit": 19}, "20 or more"),
                        ({"per": "week", "limit": 50}, "whole number"),
                        ({"per": "hour", "limit": "many"}, "whole number"),
                        ({"per": "hour", "limit": 2.5}, "whole number"),
                        ({"per": "hour", "limit": 3e7 + .5}, "whole number"),
                        ({"per": "hour", "limit": "nan"}, "whole number"),
                        ({"per": "hour", "limit": "inf"}, "whole number")):
        r = c.post("/api/usage/what-if", headers=c.h, json=body)
        assert r.status_code == 400 and words in r.json()["detail"]["en"]


def test_a_users_hours_are_shown_to_the_logs_account_too(as_role, asked_site):
    c = as_role("logs")
    got = c.ask("/api/usage/one", user="ali", hours=24)
    assert (got["user"], got["n"], got["failed"], got["minute"],
            got["ips"]) == ("ali", 75, 5, 75, 2)
    (hour,) = got["hours"]
    assert (hour["at"], hour["of"], hour["median"], hour["p95"]) == (
        asked_site.hour, 2, 21, 30)
    r = c.post("/api/usage/table", headers=c.h, json={"hours": 24})
    assert r.status_code == 403


def test_the_csv_is_for_those_who_may_export(as_role, asked_site):
    def csv_for(role):
        c = as_role(role)
        return c.post("/api/usage/export", headers=c.h, json={"hours": 24})
    r = csv_for("support")
    rows = [line.split(",") for line in r.text.splitlines()
            if not line.startswith("#")]
    assert rows[0][:3] == ["user", "address", "queries"]
    assert [row[:3] for row in rows[1:]] == [
        ["ali", "", "75"], ["sara", "", "30"], ["", C, "21"]]
    c = as_role("operator")
    assert len(c.store.audit_log(9, action="usage:export")) == 1
    c.ask("/api/settings/users/support", export=False)
    assert csv_for("support").status_code == 403
    assert csv_for("viewer").status_code == 403
    assert csv_for("logs").status_code == 200


def test_a_number_is_judged_at_once(monkeypatch):
    """Whatever its size: this runs on the loop that answers every page."""
    t = time.process_time()
    for n, want in ((0, None), (-1, None), (5e8 + .5, None),
                    (2 * 10 ** 9, None), (10 ** 9, 10 ** 9), (1, 1)):
        assert usage_api._whole(n, 1, 10 ** 9) == want
    assert time.process_time() - t < 0.5


def test_an_address_that_comes_while_a_day_is_read(tmp_path, monkeypatch):
    """The recorder writes once a minute. All that is read of a day is of
    one moment, or the new address has no number here."""
    base = str(tmp_path)
    w = store.Writer(base)
    w.add_dns(H + 5, A, "a.example", 1, 0, False)
    w.add_conn(H + 5, A, "a.example", 100, 0, 1, 0)
    w.flush()
    came = []

    @contextlib.contextmanager
    def whom(t0, t1):
        came.append(1)
        new = f"198.51.100.{100 + len(came)}"
        w.add_dns(H + 9, new, "a.example", 1, 0, False)
        w.add_conn(H + 9, new, "a.example", 100, 0, 1, 0)
        w.flush()
        yield lambda ip, a, b: ("user", ip)
    t = usage.table(base, H, H + HOUR, whom)
    assert came and [who for _, who in t.who] == [A]
    got = groupuse.biggest(base, H, H + HOUR, "g", lambda n: "g", whom)
    assert {r["user"] for r in got["users"]} == {A, "198.51.100.101"}
    w.close()


def test_the_page_offers_no_csv_that_support_may_not_have(as_role):
    for role, on, there in (("operator", False, True), ("support", True, True),
                            ("support", False, False),
                            ("viewer", True, False)):
        c = as_role(role)
        c.dash.choices.let_support_export(on)
        assert ('id="uqCsv"' in c.get("/").text) is there, (role, on)


# --------------------------------------------------------------------------
# 1.17.1
# --------------------------------------------------------------------------

def test_the_spread_says_how_many_are_no_known_user(as_role, asked_site):
    c = as_role("operator")
    got = c.ask("/api/usage/table", hours=24)
    others = sum("client_ip" in r for r in got["rows"])
    assert got["by_user"] and others
    assert (got["found_others"], got["spread"]["others"]) == (others, others)
    assert got["spread"]["of"] == len(got["rows"])


def test_by_address_there_are_no_others(as_role, asked_site, monkeypatch):
    """Nobody was looked for: "0 + 40 addresses" would be wrong."""
    c = as_role("operator")
    monkeypatch.setattr("smartdns_dash.names_api.whom", lambda *_a: None)
    got = c.ask("/api/usage/table", hours=24)
    assert not got["by_user"] and got["found"] == got["spread"]["of"] > 0
    assert (got["found_others"], got["spread"]["others"]) == (0, 0)


def test_a_damaged_day_of_counts_is_left_out(by_hand):
    w = store.Writer(by_hand)
    ask(w, DAY - 6 * HOUR, C, 9)
    w.flush()
    w.close()
    path = store.hot_path(by_hand, store.day_of(H))
    db = sqlite3.connect(path)
    page, = db.execute("SELECT rootpage FROM sqlite_master "
                       "WHERE name = 'asked'").fetchone()
    size, = db.execute("PRAGMA page_size").fetchone()
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    with open(path, "r+b") as fh:
        fh.seek((page - 1) * size)
        fh.write(b"\xff" * size)
    t0, t1 = DAY - 12 * HOUR, H + 2 * HOUR
    assert usage.table(by_hand, t0, t1).spread()["day"]["most"] == 9
    assert usage.what_if(by_hand, "hour", 5, t0, t1)["over"] == 1
    assert usage.one(by_hand, t0, t1, {C})["n"] == 9
