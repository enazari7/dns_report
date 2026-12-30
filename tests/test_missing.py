"""Names that may be missing from the domain list (1.16.0): what is
suggested, why, and that nothing is added by it."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time

import pytest

from smartdns_dash import missing, probe
from smartdns_dash.activity import store as log
from smartdns_dash.activity.views import UNSURE
from smartdns_dash.sources import domains as dom

LIST = """# @group racer
play.racer.example.com
cars.example.net
# DISABLED via dashboard 2026-08-03 22:49:22 - old | racer-old.example.net
# @endgroup
# @group shop
shop.example.net
# @endgroup
"""
LOGIN, STATS = "login.racer.example.com", "stats.racer.example.com"
MIXED, ALONE = "new.example.net", "only.racer.example.com"
DAY = 86400


@pytest.fixture
def asked(site, monkeypatch):
    """Yesterday and the day before: three users ask for LOGIN, two for
    STATS and MIXED, one a hundred times for ALONE."""
    with open(site.cfg.domains, "w") as fh:
        fh.write(LIST)
    people = {f"u{i}": f"198.51.100.{i}" for i in (1, 2, 3)}
    for who, ip in people.items():
        site.had(ip, who, site.now - 9 * DAY)
    site.had("198.51.100.4", "u3", site.now - 9 * DAY)      # two of one user
    w = log.Writer(site.cfg.activity_dir)
    t = site.now - DAY

    def ask(ip, name, n=1, ours=False, at=t):
        for _ in range(n):
            w.add_dns(at, f"198.51.100.{ip}", name, 1, 0, ours)
    for ip in (1, 2, 3, 4):
        ask(ip, LOGIN)
    ask(1, LOGIN, 5, at=t - DAY)
    ask(1, STATS, 9)
    ask(2, STATS)
    ask(1, MIXED)
    ask(3, MIXED)
    ask(2, ALONE, 100)
    ask(1, "play.racer.example.com", 50, ours=True)     # listed
    ask(1, "racer-old.example.net", 50)                 # switched off
    ask(1, "elsewhere.example.org", 50)                 # of no site of ours
    ask(1, "x.googleapis.com", 50)
    ask(1, "not_a-name-.racer.example.com", 50)
    w.flush()
    w.close()
    monkeypatch.setattr(probe, "resolve_via", lambda name, *a: {
        "addresses": [] if name == STATS else ["203.0.113.9"],
        "error": None})
    site.path = site.cfg.domains
    return site


def test_what_is_suggested_and_in_which_order(asked, as_role):
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    assert c.get("/api/missing").json()["at"] is None
    got = c.ask("/api/missing/look")
    assert [(r["name"], r["users"], r["asked"], r["days"])
            for r in got["names"]] == [
        (LOGIN, 3, 9, 2), (STATS, 2, 10, 1), (MIXED, 2, 2, 1),
        (ALONE, 1, 100, 1)]                 # one user's name is the last
    of = {r["name"]: r for r in got["names"]}
    assert of[LOGIN]["groups"] == ["racer"]
    assert "racer.example.com" in of[LOGIN]["why"]["en"]
    assert of[MIXED]["groups"] == ["racer", "shop"]
    assert (of[LOGIN]["address"], of[STATS]["address"]) == (True, False)
    assert got["by_user"] is True
    # Nothing was added, and there is no user in what is kept.
    with open(asked.path) as fh:
        assert fh.read() == LIST
    with open(os.path.join(asked.cfg.activity_dir, missing.FILE)) as fh:
        kept = fh.read()
    assert "u1" not in kept and "198.51" not in kept


def test_one_entry_for_several(asked, as_role):
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    (b,) = c.ask("/api/missing/look")["broader"]
    assert (b["name"], b["group"], b["covers"], b["root"]) == (
        "racer.example.com", "racer", sorted((LOGIN, STATS, ALONE)), False)
    # Not where another group has names.
    listed = missing.Listed(dom.parse(asked.path))
    rows = [{"name": f"{x}.example.net", "groups": ["racer"]} for x in "ab"]
    assert missing.broader(rows, listed) == []


def test_no_entry_that_brings_back_what_was_refused(asked, as_role):
    """One above a name that an admin said no to, or has switched off."""
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    name = "track.racer.example.com"
    assert c.ask("/api/missing/look")["broader"]
    c.dash.choices.not_this(name, "admin")
    assert c.get("/api/missing").json()["broader"] == []
    c.dash.choices.maybe_this(name)
    assert c.get("/api/missing").json()["broader"]
    with open(asked.path) as fh:
        text = fh.read()
    with open(asked.path, "w") as fh:
        fh.write(text.replace("old | racer-old.example.net",
                              "ads | ads.racer.example.com"))
    assert c.get("/api/missing").json()["broader"] == []


def test_users_are_counted_only_where_they_are_known(asked, as_role):
    """Else a week of changing addresses would be called users."""
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    assert c.ask("/api/missing/look")["by_user"] is True
    c.dash.names.forget()
    got = c.ask("/api/missing/look")
    assert (got["by_user"], got["names"][0]["users"]) == (False, 4)


def test_an_hour_of_nobody_knows_who_is_no_user(asked):
    @contextlib.contextmanager
    def whom(t0, t1):
        yield lambda ip, a, b: UNSURE if ip.endswith(".4") else ("user", ip)
    got = missing.look(asked.cfg.activity_dir, asked.now,
                       dom.parse(asked.path), whom)
    assert (got["names"][0]["name"], got["names"][0]["users"]) == (LOGIN, 3)


def test_added_or_said_no_to_it_leaves_the_list(asked, as_role):
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    c.ask("/api/missing/look")

    def names():
        return [r["name"] for r in c.get("/api/missing").json()["names"]]
    got = c.ask("/api/missing/not-this", name=LOGIN)
    assert LOGIN not in names() and got["not_this"][0]["by"] == "admin"
    c.ask("/api/missing/look")
    assert LOGIN not in names()             # for good
    c.ask("/api/missing/maybe-this", name=LOGIN)
    assert LOGIN in names()
    c.ask("/api/missing/maybe-this", 400, name=LOGIN)
    # Added in the ordinary way: written here as that way writes it.
    plan = dom.build_add_plan(asked.path, STATS)
    assert plan.ok, plan.blockers
    with open(asked.path, "w") as fh:
        fh.write(plan.rendered)
    assert STATS not in names() and LOGIN in names()
    c.ask("/api/missing/not-this", name=MIXED)
    for role in ("support", "viewer"):
        c = as_role(role)
        not_this, = c.get("/api/missing").json()["not_this"]
        assert (not_this["name"], not_this["by"]) == (MIXED, "")
        for path in ("look", "not-this", "maybe-this"):
            c.ask(f"/api/missing/{path}", 403, name=LOGIN)


def test_without_names_it_is_the_most_addresses_of_a_day(asked):
    got = missing.look(asked.cfg.activity_dir, asked.now,
                       dom.parse(asked.path))
    assert (got["by_user"], got["names"][0]["name"],
            got["names"][0]["users"]) == (False, LOGIN, 4)


def test_the_last_seven_days_are_seven_with_today(asked):
    """The log's days are UTC days: one more would say "8 of 7 days"."""
    w = log.Writer(asked.cfg.activity_dir)
    name = "daily.racer.example.com"
    for back in range(10):
        w.add_dns(asked.now - back * DAY, "198.51.100.1", name, 1, 0, False)
    w.flush()
    w.close()
    got = missing.look(asked.cfg.activity_dir, asked.now,
                       dom.parse(asked.path))
    row, = [x for x in got["names"] if x["name"] == name]
    assert (row["days"], row["asked"]) == (7, 7)


def test_nobody_answers_is_not_no_address(asked, monkeypatch):
    got = missing.look(asked.cfg.activity_dir, asked.now,
                       dom.parse(asked.path))
    n = []
    monkeypatch.setattr(probe, "resolve_via", lambda name, *a: n.append(
        name) or {"addresses": [], "error": "no answer"})
    missing.resolve(got, "resolver", set())
    assert len(n) == missing.SILENT
    assert [r.get("address") for r in got["names"]] == [None] * 4


def test_once_a_day_at_the_quiet_hour_and_not_while_it_is_busy(
        asked, monkeypatch):
    base = asked.cfg.activity_dir
    hour = time.localtime(asked.now).tm_hour
    monkeypatch.setattr(missing, "busy", lambda: False)
    monkeypatch.setattr(log, "quiet_hour", lambda *a: hour)
    assert missing.due(base, asked.now)
    monkeypatch.setattr(log, "quiet_hour", lambda *a: (hour - 3) % 24)
    assert missing.due(base, asked.now)
    monkeypatch.setattr(log, "quiet_hour", lambda *a: (hour + 1) % 24)
    assert not missing.due(base, asked.now)
    monkeypatch.setattr(log, "quiet_hour", lambda *a: hour)
    monkeypatch.setattr(missing, "busy", lambda: True)
    assert not missing.due(base, asked.now)
    monkeypatch.setattr(missing, "busy", lambda: False)
    missing.keep(base, {"v": 1, "names": []})
    now = time.time()
    assert not missing.due(base, now)
    os.utime(os.path.join(base, missing.FILE), (now - DAY, now - DAY))
    monkeypatch.setattr(log, "quiet_hour",
                        lambda *a: time.localtime(now).tm_hour)
    assert missing.due(base, now)


def test_a_damaged_result_is_none(asked):
    path = os.path.join(asked.cfg.activity_dir, missing.FILE)
    for text in ("", "{", "[]", '{"v": 2, "names": []}'):
        with open(path, "w") as fh:
            fh.write(text)
        assert missing.kept(asked.cfg.activity_dir) is None


# --------------------------------------------------------------------------
# 1.17.1
# --------------------------------------------------------------------------

def test_users_and_unknown_addresses_are_two_numbers(asked, as_role):
    w = log.Writer(asked.cfg.activity_dir)
    for i in range(20, 25):
        w.add_dns(asked.now - DAY, f"198.51.100.{i}", STATS, 1, 0, False)
    w.flush()
    w.close()
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    got = c.ask("/api/missing/look")
    assert got["apart"] is True
    assert [(r["name"], r["users"], r["others"]) for r in got["names"]][:2] \
        == [(STATS, 2, 5), (LOGIN, 3, 0)]       # the most asked for it
    # What was looked at before the update has one number for both.
    path = os.path.join(asked.cfg.activity_dir, missing.FILE)
    with open(path) as fh:
        kept = json.load(fh)
    for r in kept["names"]:
        r["users"] += r.pop("others")
    with open(path, "w") as fh:
        json.dump(kept, fh)
    old = c.get("/api/missing").json()
    assert (old["apart"], old["names"][0]["users"]) == (False, 7)


def test_an_entry_for_a_whole_site_is_the_last(asked, tmp_path):
    path = tmp_path / "list"
    path.write_text("# @group a\nx.big.example\n# @endgroup\n"
                    "# @group b\np.q.small.example\n# @endgroup\n")
    listed = missing.Listed(dom.parse(str(path)))
    rows = [{"name": f"{x}.big.example", "groups": ["a"]} for x in "abcde"] + [
        {"name": f"{x}.q.small.example", "groups": ["b"]} for x in "ab"]
    assert [(b["name"], b["root"]) for b in missing.broader(rows, listed)] \
        == [("q.small.example", False), ("big.example", True)]


def test_a_damaged_day_does_not_stop_the_look(asked):
    path = log.hot_path(asked.cfg.activity_dir, log.day_of(asked.now - 2 * DAY))
    if not os.path.exists(path):
        w = log.Writer(asked.cfg.activity_dir)
        w.add_dns(asked.now - 2 * DAY, "198.51.100.1", LOGIN, 1, 0, False)
        w.flush()
        w.close()
    db = sqlite3.connect(path)
    page, = db.execute("SELECT rootpage FROM sqlite_master "
                       "WHERE name = 'seen'").fetchone()
    size, = db.execute("PRAGMA page_size").fetchone()
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    with open(path, "r+b") as fh:
        fh.seek((page - 1) * size)
        fh.write(b"\xff" * size)

    @contextlib.contextmanager
    def whom(t0, t1):
        yield lambda ip, a, b: ("user", ip)
    got = missing.look(asked.cfg.activity_dir, asked.now,
                       dom.parse(asked.path), whom)
    assert got["names"][0]["name"] == LOGIN
