"""What the network is used for (1.16.0): the data of each group of the
domain list, who used it, and what kind of thing it is."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import threading
import time

import pytest
from fastapi import HTTPException

from smartdns_dash import choices, games, groupuse, usage_api
from smartdns_dash.activity import store as log
from smartdns_dash.sources import domains as dom
from smartdns_dash.store import Store

A, B, C = "198.51.100.7", "198.51.100.8", "198.51.100.9"
LIST = """# @group racer
racer.example.com
cars.example.net
# @endgroup
# @group shop
shop.example.org
# @endgroup
loose.example.com
"""
OTHER = "never.example.com"             # on no list


@pytest.fixture
def used(site):
    """In the hour before this one, by data: racer 900 (A 600 with two
    names, B 300), shop 80 (C), no group 20 (A)."""
    with open(site.cfg.domains, "w") as fh:
        fh.write(LIST)
    now = site.now
    site.t = t = (now // 3600 - 1) * 3600 + 600
    rows = [(A, "a.racer.example.com", 500), (A, "cars.example.net", 100),
            (B, "a.racer.example.com", 300), (C, "shop.example.org", 80),
            (A, "loose.example.com", 20)]
    site.log(*((t, ip, name, n - 10) for ip, name, n in rows),
             (t, C, "a.racer.example.com", "dns"), (t, B, OTHER, "dns"))
    for who, ip in (("ali", A), ("ali", B), ("sara", C)):
        site.had(ip, who, t - 9 * 86400)
    s = Store(site.cfg.history_path)
    s._conn.executemany(
        "INSERT INTO sni_traffic(bucket, sni, conns, problems, from_origin, "
        "to_origin) VALUES (?, ?, 1, 0, ?, 10)",
        [(t - t % 300 + 300 * i, name, n - 10)
         for i, (_, name, n) in enumerate(rows)])
    s._conn.commit()
    s.close()
    site.cfg.history_enabled = True
    return site


def test_each_groups_data_names_and_users(used, as_role):
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    c.dash.groups.take(dom.parse(used.cfg.domains))
    got = c.get("/api/groups/use?hours=6").json()
    assert [(g["group"], g["from_origin"] + g["to_origin"], g["conns"])
            for g in got["groups"]] == [
        ("racer", 900, 3), ("shop", 80, 1), ("", 20, 1)]
    assert got["total"] == {"conns": 5, "problems": 0, "from_origin": 950,
                            "to_origin": 50}
    # Over time it is the same data.
    assert {g: sum(n for _, n in s) for g, s in got["series"].items()} == {
        "racer": 900, "shop": 80, "": 20}
    assert len(got["series"]["racer"]) == 3
    # ali has two addresses, sara only asked for a name of racer.
    assert c.get("/api/groups/users?hours=6").json() == {
        "groups": {"racer": 2, "shop": 1, "": 1}, "all": 2, "unsure": 0,
        "others": {"groups": {}, "names": {}, "all": 0},
        "names": {}, "hours": 6, "by_user": True}
    one = c.get("/api/groups/open?group=racer&hours=6").json()
    assert [(n["sni"], n["from_origin"]) for n in one["names"]] == [
        ("a.racer.example.com", 780), ("cars.example.net", 90)]
    assert [(u["user"], u["conns"], u["from_origin"] + u["to_origin"])
            for u in one["users"]] == [("ali", 3, 900)]
    assert c.get("/api/groups/open?group=&hours=6").json()["names"][0][
        "sni"] == "loose.example.com"
    for path in ("use", "users", "open"):
        assert c.get(f"/api/groups/{path}?hours=7").status_code == 400


def test_the_chart_has_the_biggest_five_and_the_sum_of_the_others():
    rows = [(at, f"n.g{g}.example", 1, 0, 100 * g, g)
            for g in range(1, 9) for at in (3000, 3300)]
    got = groupuse.table(rows, 6, lambda n: n.split(".")[1],
                         groupuse.judge(1, .25, {}))
    assert list(got["series"]) == ["g8", "g7", "g6", "g5", "g4"]
    assert got["series"]["g8"] == [(3000, 808), (3300, 808)]
    assert got["rest"] == [(3000, 606), (3300, 606)]
    assert len(got["groups"]) == 8


def test_a_viewer_gets_addresses_while_names_are_not_for_viewers(
        used, as_role):
    with used.names.file.changing() as d:
        d["names"]["viewers"] = False
    c = as_role("viewer")
    c.dash.cfg.activity_enabled = True
    c.dash.groups.take(dom.parse(used.cfg.domains))
    users = c.get("/api/groups/users?hours=6").json()
    assert (users["by_user"], users["groups"]["racer"]) == (False, 3)
    r = c.get("/api/groups/open?group=racer&hours=6")
    assert [u["client_ip"] for u in r.json()["users"]] == [A, B]
    # Not the answer of an admin who asked a moment before, either.
    as_role("operator").get("/api/groups/open?group=racer&hours=6")
    r = as_role("viewer").get("/api/groups/open?group=racer&hours=6")
    assert "ali" not in r.text and "sara" not in r.text


def test_an_address_that_changes_hands_is_each_ones_in_its_own_hours(
        used, tmp_path):
    base, h = str(tmp_path / "own"), (used.now // 86400 - 3) * 86400
    w = log.Writer(base)
    for hour, name in ((2, "racer.example.com"), (5, "shop.example.org"),
                       (9, "racer.example.com")):
        w.add_conn(h + hour * 3600 + 100, "192.0.2.1", name, 100, 0, 0.1, 0)
    w.flush()
    w.close()
    used.had("192.0.2.1", "early", h, h + 4 * 3600)
    used.had("192.0.2.1", "late", h + 4 * 3600)
    g = games.Groups()
    g.take(dom.parse(used.cfg.domains))
    from smartdns_dash import names_api
    whom = names_api.whom_known(used.names)
    got = groupuse.users(base, h, h + 86400, g.listed, whom)
    assert got == {"groups": {"racer": 2, "shop": 1}, "all": 2, "unsure": 0,
                   "names": {}, "others": {"groups": {}, "names": {},
                                           "all": 0}}
    assert groupuse.users(base, h + 3 * 3600, h + 6 * 3600, g.listed, whom
                          )["groups"] == {"shop": 1}
    top = groupuse.biggest(base, h, h + 86400, "racer", g.listed, whom)
    assert {u["user"]: u["conns"] for u in top["users"]} == {
        "early": 1, "late": 1}


# --------------------------------------------------------------------------
# the kinds
# --------------------------------------------------------------------------

def test_an_admin_says_what_a_group_is(used, as_role):
    c = as_role("operator")
    c.dash.groups.take(dom.parse(used.cfg.domains))
    c.ask("/api/groups/kind", group="shop", kind="download")
    assert c.get("/api/groups/use?hours=6").json()["kinds"] == {
        "shop": "download"}
    tiles = c.dash.first._make(False)["games"]["tiles"]
    assert {t["group"]: t["kind"] for t in tiles}.get("shop",
                                                      "download") == "download"
    c.ask("/api/groups/kind", 404, group="nobody", kind="game")
    c.ask("/api/groups/kind", 400, group="shop", kind="toy")
    c.ask("/api/groups/kind", group="shop", kind="")
    assert c.dash.choices.kinds() == {}
    # The domain list says nothing of it.
    with open(used.cfg.domains) as fh:
        assert fh.read() == LIST
    for role in ("support", "viewer"):
        as_role(role).ask("/api/groups/kind", 403, group="shop", kind="game")


def test_a_kind_survives_a_rename_a_merge_and_taking_it_back(tmp_path):
    path, own = tmp_path / "domains.txt", choices.Choices(
        str(tmp_path / "config.ini"))
    g = games.Groups()
    g.moved = own.about.moved

    def now(text):
        path.write_text(text)
        g.take(dom.parse(str(path)))
        return {k: v for k, v in own.kinds().items() if k in g.names()}
    now(LIST)
    own.set_kind("racer", "game")
    own.set_kind("shop", "download")
    # As the dashboard writes a rename.
    plan = dom.build_rename_plan(str(path), "racer", "fast-cars")
    assert plan.ok, plan.blockers
    assert now(plan.rendered) == {"fast-cars": "game", "shop": "download"}
    assert now(LIST) == {"racer": "game", "shop": "download"}
    # Into another one, which keeps its own.
    plan = dom.build_rename_plan(str(path), "racer", "shop")
    assert now(plan.rendered) == {"shop": "download"}
    assert now(LIST) == {"racer": "game", "shop": "download"}
    # One of its names in another group is no rename.
    own.set_kind("shop", None)
    assert now(LIST.replace("cars.example.net\n", "").replace(
        "shop.example.org", "shop.example.org\ncars.example.net")) == {
            "racer": "game"}
    # A group that is switched off is still there.
    off = "# DISABLED via dashboard 2026-08-03 22:49:22 - | "
    now(LIST.replace("racer.ex", off + "racer.ex").replace(
        "cars.ex", off + "cars.ex"))
    assert own.kinds() == {"racer": "game", "fast-cars": "game"}


def test_the_kinds_stay_out_of_the_way_of_a_damaged_file(tmp_path):
    own = choices.Choices(str(tmp_path / "config.ini"))
    own.set_kind("shop", "other")
    with open(own.file.path, "a") as fh:
        fh.write("x")
    os.utime(own.file.path, (time.time() + 5,) * 2)
    assert own.kinds() == {"shop": "other"}     # as it was read last


# --------------------------------------------------------------------------
# 1.17.1
# --------------------------------------------------------------------------

def test_an_address_that_nobody_is_known_for_is_no_user(used, as_role):
    """A week of changing addresses made many "users" of one."""
    D = "198.51.100.77"
    used.log((used.t, D, "a.racer.example.com", 50),
             (used.t, D, "loose.example.com", 50))
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    c.dash.groups.take(dom.parse(used.cfg.domains))
    got = c.get("/api/groups/users?hours=6").json()
    assert (got["groups"], got["all"]) == (
        {"racer": 2, "shop": 1, "": 1}, 2)
    assert got["others"] == {"groups": {"racer": 1, "": 1}, "all": 1,
                             "names": {}}
    # Where addresses are counted there is nobody apart.
    with used.names.file.changing() as d:
        d["names"]["viewers"] = False
    v = as_role("viewer").get("/api/groups/users?hours=6").json()
    assert (v["groups"]["racer"], v["others"]["all"]) == (4, 0)


@pytest.mark.parametrize("table", ["seen", "name", "conn", "blob"])
def test_a_damaged_day_is_left_out_and_not_the_others(used, as_role, table):
    """What is damaged is found while it is read: that made it an error of
    the whole page."""
    day = 86400
    used.log((used.t - day, A, "a.racer.example.com", 100))
    base = used.cfg.activity_dir
    path = log.hot_path(base, log.day_of(used.t - day))
    db = sqlite3.connect(path)
    if table == "blob":
        db.execute("UPDATE conn SET rows = x'00112233'")
        db.commit()
    page, = db.execute("SELECT rootpage FROM sqlite_master WHERE name = ?",
                       ("conn" if table == "blob" else table,)).fetchone()
    size, = db.execute("PRAGMA page_size").fetchone()
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.close()
    if table != "blob":
        with open(path, "r+b") as fh:
            fh.seek((page - 1) * size)
            fh.write(b"\xff" * size)
    c = as_role("operator")
    c.dash.cfg.activity_enabled = True
    c.dash.groups.take(dom.parse(used.cfg.domains))
    got = c.get("/api/groups/users?hours=168")
    assert got.status_code == 200, got.text
    assert got.json()["groups"]["shop"] == 1
    one = c.get("/api/groups/open?group=racer&hours=24")
    assert one.status_code == 200, one.text
    assert "ali" in {u.get("user") for u in one.json()["users"]}


def test_what_is_not_there_is_refused_before_it_waits(used, as_role):
    """Each invented group was a whole reading of the history, one after
    the other, before everybody else's question."""
    c = as_role("viewer")
    c.dash.groups.take(dom.parse(used.cfg.domains))
    was = c.get("/api/groups/use?hours=6").json()
    for path, code in (("open?group=nobody&hours=6", 404),
                       ("open?group=racer&hours=5", 400),
                       ("use?hours=5", 400), ("users?hours=0", 400)):
        assert c.get(f"/api/groups/{path}").status_code == code, path
    # And the answer that was kept is still that one.
    assert c.get("/api/groups/use?hours=6").json()["ts"] == was["ts"]


def test_only_so_many_wait_for_the_heavy_readings():
    async def go():
        quiet, free = usage_api.Quiet(), threading.Event()
        turns = [asyncio.create_task(quiet.get(i, lambda late: free.wait(20)))
                 for i in range(usage_api.MOST_WAITING)]
        await asyncio.sleep(0)
        try:
            with pytest.raises(HTTPException) as no:
                await asyncio.wait_for(quiet.get("one more", lambda late: 1),
                                       2)
        finally:
            free.set()
        assert no.value.status_code == 503
        assert all(await asyncio.gather(*turns))
        assert await quiet.get("one more", lambda late: 7) == 7
        quiet.stop()
    asyncio.run(go())
