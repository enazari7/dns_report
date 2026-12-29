"""1.15.0: the first page. What is counted in memory, the games, the four
numbers, the destinations that fail, and the ones that an admin has hidden."""

from __future__ import annotations

import os
import re
import time

import pytest

from smartdns_dash import alerts, choices, games, settings
from smartdns_dash.activity import compare, lately
from smartdns_dash.config import ConfigError, load
from smartdns_dash.sources import domains as dom
from smartdns_dash.state import AppState
from smartdns_dash.store import Store
from smartdns_dash.window import MOST_PAIRS, NO_NAME, Window

NOW = 1_800_000_010.0

LIST = """\
# @group shooter
shooter.example
# @endgroup
# @group racer
racer.example
eu.shooter.example
# @endgroup
loose.example
"""


def conn(name="play.shooter.example", client="192.0.2.9", problem=False,
         ts=None, unused=False):
    return {"ts": time.time() if ts is None else ts, "client_ip": client,
            "sni": name, "from_origin": 0 if problem else 100,
            "to_origin": 10, "problem": problem, "unused": unused}


def client_ip(n):
    return f"192.0.2.{n + 1}"


def grouped(tmp_path, text=LIST):
    path = tmp_path / "list.txt"
    path.write_text(text)
    got = games.Groups()
    got.take(dom.parse(str(path)))
    return got


# --------------------------------------------------------------------------
# which group a name belongs to
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name,group", [
    ("play.shooter.example", "shooter"), ("shooter.example", "shooter"),
    ("a.eu.shooter.example", "racer"),          # the most specific entry
    ("loose.example", ""), ("nowhere.example", ""),
    ("notshooter.example", "")])
def test_the_most_specific_entry_says_the_group(tmp_path, name, group):
    assert grouped(tmp_path).group(name) == group


def test_a_list_that_cannot_be_read_changes_no_group(tmp_path):
    got = grouped(tmp_path)
    got.take(dom.parse(str(tmp_path / "gone.txt")))
    assert got.group("play.shooter.example") == "shooter"
    assert got.count() == 2


def test_who_used_a_group_is_counted_anew_when_names_move(tmp_path):
    got = grouped(tmp_path)
    w = Window(got.group)
    got.regrouped = w.regrouped
    w.add([conn(ts=NOW)], NOW)
    assert w.users(now=NOW) == {"shooter": 1}
    # The same names in the same groups: nothing is forgotten.
    path = tmp_path / "list.txt"
    path.write_text(LIST + "# a remark\n")
    got.take(dom.parse(str(path)))
    assert w.users(now=NOW) == {"shooter": 1}
    path.write_text(LIST.replace("group shooter", "group arena"))
    got.take(dom.parse(str(path)))
    assert w.users(now=NOW) == {}
    w.add([conn(ts=NOW)], NOW)
    assert w.users(now=NOW) == {"arena": 1}


# --------------------------------------------------------------------------
# the last minutes, in memory
# --------------------------------------------------------------------------

def test_the_window_counts_each_client_once_and_forgets(tmp_path):
    w = Window(grouped(tmp_path).group)
    w.add([conn(client=client_ip(n % 3), ts=NOW - n) for n in range(30)]
          + [conn("a.racer.example", client_ip(0), ts=NOW - 400),
             conn("a.racer.example", client_ip(7), ts=NOW - 4000)], NOW)
    assert w.users(now=NOW) == {"shooter": 3, "racer": 1}
    assert w.active(NOW) == {client_ip(n) for n in range(3)}
    # Two addresses of one user are one user.
    who = {client_ip(0): "ada", client_ip(1): "ada"}
    assert w.users(lambda ip: who.get(ip, ip), NOW)["shooter"] == 2
    later = NOW + 1200
    w.add([conn(client=client_ip(9), ts=later)], later)
    assert w.users(now=later) == {"shooter": 1}
    assert w.active(later) == {client_ip(9)}
    assert len(w._steps) == 1 and len(w._last) == 1


def test_a_connection_that_was_never_used_is_nobody(tmp_path):
    w = Window(grouped(tmp_path).group)
    w.add([conn("", unused=True, ts=NOW)], NOW)
    assert (w.active(NOW), w.users(now=NOW), w.failed(NOW)) == (set(), {}, {})


def test_an_outage_of_everything_does_not_fill_the_memory(tmp_path):
    w = Window(grouped(tmp_path).group)
    w.add([conn(f"n{n % 300}.shooter.example", f"10.0.{n // 250}.{n % 250}",
                True, NOW) for n in range(MOST_PAIRS + 5000)], NOW)
    assert sum(len(of) for of in w.failed(NOW).values()) == MOST_PAIRS


def test_what_a_start_still_reads_of_the_logs_is_counted(tmp_path):
    g = grouped(tmp_path).group
    w = Window(g)
    assert not w.covers(15, NOW)
    w.seed([conn(ts=NOW - 1000), conn(ts=NOW - 5)], NOW)
    assert w.covers(15, NOW) and not w.covers(20, NOW)
    assert w.groups_since == NOW - 1000 and w.users(now=NOW) == {"shooter": 1}
    # The log of another port that is only longer than what is read of it.
    w.seed([{**conn(ts=NOW - 90), "cut": True}, conn(ts=NOW - 5)], NOW)
    assert w.since == NOW - 90
    w.seed([conn(ts=NOW - 4000)], NOW)
    w.seed([], NOW)
    assert w.since == NOW - 90


def test_a_start_reads_the_end_of_a_long_log(deployment, cfg):
    def line(ago, name):
        at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(
            time.time() - ago))
        return (f"{at} 192.0.2.9:4000 -> 192.0.2.46:443 -> "
                f"203.0.113.9:443 [{name}] 10/10 bytes tx 5/5 bytes rx "
                "0.100 seconds\n")
    deployment.domains.write_text(LIST)
    old = line(500, "racer.example")
    with open(deployment.https_log, "w") as fh:
        fh.write(old * (2 * 1024 * 1024 // len(old) + 50))
        fh.write(line(20, "play.shooter.example") * 30)
    state = AppState(cfg)
    try:
        state.regroup()
        state.seed_window()
        assert state.window.users() == {"racer": 1, "shooter": 1}
        assert state.window.covers(5) and not state.window.covers(15)
        assert not state.feed           # nothing else is done with them
    finally:
        state.store.close()


# --------------------------------------------------------------------------
# the tiles
# --------------------------------------------------------------------------

def tiles(tmp_path, records, hidden=(), least=20, limit=0.25, who=str,
          clients=2):
    g = grouped(tmp_path)
    w = Window(g.group)
    w.add(records, NOW)
    names = {}
    for r in records:
        if not r["unused"]:
            e = names.setdefault(r["sni"] or NO_NAME, [0, 0])
            e[0] += 1
            e[1] += r["problem"]
    return games.tiles(
        [{"sni": n, "conns": c, "problems": p} for n, (c, p) in names.items()],
        g, w, hidden, who, least, limit, NOW, clients=clients)


def test_a_group_whose_every_client_fails_is_red_and_first(tmp_path):
    got = tiles(tmp_path, [
        conn(client=client_ip(n % 10), problem=n % 2 == 0, ts=NOW)
        for n in range(40)] + [
        conn("racer.example", client_ip(n), ts=NOW) for n in range(60)])
    assert [(t["group"], t["level"], t["users"]) for t in got] == [
        ("shooter", "bad", 10), ("racer", "ok", 60)]
    assert (got[0]["conns"], got[0]["problems"]) == (40, 20)


def test_one_broken_client_makes_no_group_red(tmp_path):
    fine = [conn(client=client_ip(n % 10), ts=NOW) for n in range(30)]
    broken = [conn(client=client_ip(99), problem=True, ts=NOW)] * 60
    t, = tiles(tmp_path, fine + broken)
    assert t["problems"] / t["conns"] > .6
    assert (t["level"], t["failed_users"]) == ("one", 1)     # nor amber
    # Nor if it is the only one that came at all.
    t, = tiles(tmp_path, broken)
    assert t["level"] == "one"
    # Nor one user with two addresses.
    two = [conn(client=client_ip(98 + n % 2), problem=True, ts=NOW)
           for n in range(60)]
    assert tiles(tmp_path, fine + two)[0]["level"] == "bad"
    t, = tiles(tmp_path, fine + two, who=lambda ip: "ada" if ip in (
        client_ip(98), client_ip(99)) else ip)
    assert (t["level"], t["failed_users"]) == ("one", 1)


@pytest.mark.parametrize("hit,clients,level", [
    (1, 2, "one"), (2, 2, "warn"), (2, 3, "one"), (3, 3, "warn"),
    (1, 1, "warn")])
def test_amber_needs_failures_of_so_many_clients(tmp_path, hit, clients,
                                                 level):
    """27 connections of one user, 1.17.0. How many it takes is in the
    config."""
    fine = [conn(client=client_ip(n % 10), ts=NOW) for n in range(60)]
    bad = [conn(client=client_ip(90 + n), problem=True, ts=NOW)
           for n in range(hit) for _ in range(6 // hit)]
    t, = tiles(tmp_path, fine + bad, clients=clients)
    assert (t["level"], t["failed_users"]) == (level, hit)


def test_red_needs_as_many_clients_as_amber(tmp_path):
    bad = [conn(client=client_ip(n % 2), problem=True, ts=NOW)
           for n in range(40)]
    assert tiles(tmp_path, bad)[0]["level"] == "bad"
    assert tiles(tmp_path, bad, clients=3)[0]["level"] == "one"


def test_failures_of_nobody_knows_whom_may_be_of_many(tmp_path):
    """After a start, or in an outage with more of them than are counted:
    the history has the failures, the window not whose they were."""
    g = grouped(tmp_path)
    w = Window(g.group)
    w.add([conn(problem=True, ts=NOW)], NOW)
    t, = games.tiles([{"sni": "shooter.example", "conns": 100,
                       "problems": 9}], g, w, (), str, 20, .25, NOW)
    assert (t["level"], t["failed_users"]) == ("warn", 1)


@pytest.mark.parametrize("n,level", [(19, "few"), (20, "bad")])
def test_under_the_least_connections_a_tile_has_no_colour(tmp_path, n, level):
    t, = tiles(tmp_path, [conn(client=client_ip(i), problem=True, ts=NOW)
                          for i in range(n)])
    assert t["level"] == level


def test_names_without_a_group_are_one_tile_and_no_name_is_none(tmp_path):
    got = tiles(tmp_path, [conn("loose.example", ts=NOW),
                           conn("elsewhere.example", ts=NOW),
                           conn("", problem=True, ts=NOW)])
    assert [(t["group"], t["conns"], t["problems"]) for t in got] == [
        ("", 2, 0)]


def test_a_hidden_destination_colours_no_game(tmp_path):
    records = [conn("dead.shooter.example", client_ip(n), True, NOW)
               for n in range(50)] + [
        conn(client=client_ip(n), ts=NOW) for n in range(30)]
    assert tiles(tmp_path, records)[0]["level"] == "bad"
    t, = tiles(tmp_path, records, hidden={"dead.shooter.example"})
    assert (t["conns"], t["problems"], t["level"]) == (30, 0, "ok")


# --------------------------------------------------------------------------
# the page's answer
# --------------------------------------------------------------------------

@pytest.fixture
def grouped_list(deployment):
    deployment.domains.write_text(LIST)


@pytest.fixture
def quiet(monkeypatch):
    """No poller: what the dashboard knows is what a test has told it."""
    async def idle(self):
        pass
    for name in [n for n in vars(AppState) if n.startswith("_poll_")]:
        monkeypatch.setattr(AppState, name, idle)


def told(state, records):
    """As state._poll_logs takes them."""
    state.regroup()
    state.window.add(records)
    if state.store.enabled:
        state.store.add_traffic(records)
    for r in records:
        state._into_feed(r)
    state.first.clear()


def test_with_no_traffic_at_all_the_page_still_has_its_answer(
        grouped_list, quiet, client):
    got = client.get("/api/overview").json()
    now = got["now"]
    assert (now["users"]["n"], now["conns"]["n"], now["conns"]["failed"]) == (
        0, 0, 0)
    assert now["conns"]["change"] is None and now["dns"] is None
    assert got["games"]["tiles"] == [] and got["games"]["groups"] == 2
    assert got["failing"] == [] and got["hidden"] == []
    assert got["names"] is None             # no system that knows the users
    opened = client.get("/api/games?group=shooter").json()
    assert opened["names"] == opened["clients"] == opened["series"] == []


def test_the_numbers_and_the_games_of_the_page(grouped_list, quiet, client):
    state = client.app.state.dash
    told(state, [conn(client=client_ip(n % 7), problem=n % 10 == 0)
                 for n in range(40)]
         + [conn("loose.example", client_ip(3))])
    got = client.get("/api/overview").json()
    assert got["now"]["users"] == {"n": 7, "what": "addresses", "dns": False,
                                   "of": None, "change": None}
    assert (got["now"]["conns"]["n"], got["now"]["conns"]["failed"]) == (41, 4)
    assert [(t["group"], t["conns"], t["users"], t["level"])
            for t in got["games"]["tiles"]] == [
        ("shooter", 40, 7, "warn"), ("", 1, 1, "few")]
    opened = client.get("/api/games", params={"group": "shooter"}).json()
    assert [(r["sni"], r["conns"], r["problems"]) for r in opened["names"]
            ] == [("play.shooter.example", 40, 4)]
    assert sum(r["problems"] for r in opened["clients"]) == 4
    assert sum(b["conns"] for b in opened["series"]) == 40
    # The names of the feed say theirs.
    assert {r["sni"]: r["group"] for r in state.feed if r["sni"] in (
        "play.shooter.example", "loose.example")} == {
        "play.shooter.example": "shooter", "loose.example": ""}


def test_the_dns_counts_users_too_while_the_log_records(
        tmp_path, grouped_list, quiet, client):
    state = client.app.state.dash
    state.cfg.activity_dir = state.lately.base = str(tmp_path)
    told(state, [conn(client=client_ip(1))])
    client.get("/api/overview")
    asked = os.path.join(state.cfg.activity_dir, lately.ASKED)
    assert os.path.exists(asked)                # the recorder is told
    r = lately.Lately(state.cfg.activity_dir)
    now = time.time()
    r.note({client_ip(1): 100, client_ip(2): 20}, now - 60)
    r.note({client_ip(2): 60}, now)
    assert r.write(now)
    state.first.clear()
    got = client.get("/api/overview").json()["now"]
    assert (got["users"]["n"], got["users"]["dns"]) == (2, True)
    assert got["dns"]["of"] == "answers"
    assert got["dns"]["n"] == pytest.approx(180, abs=5)


def test_the_recorder_writes_nothing_while_no_page_is_open(tmp_path):
    r = lately.Lately(str(tmp_path))
    r.note({"192.0.2.1": 5}, NOW)
    assert not r.write(NOW) and not list(tmp_path.iterdir())
    lately.Reader(str(tmp_path)).ask()
    os.utime(tmp_path / lately.ASKED, (NOW - 60, NOW - 60))
    assert r.write(NOW)
    assert oct((tmp_path / lately.FILE).stat().st_mode & 0o777) == "0o600"
    os.utime(tmp_path / lately.ASKED, (NOW - 600, NOW - 600))
    assert not r.write(NOW)
    # What is five minutes old is of nobody who is here now.
    for n in range(1, 8):
        r.note({f"192.0.2.{10 + n}": 1}, NOW + 60 * n)
    assert "192.0.2.1" not in r._ips and len(r._ips) == 5
    assert lately.Reader(str(tmp_path)).read(NOW + 1000) is None


def test_a_clock_that_is_set_back_leaves_no_wrong_numbers(tmp_path):
    r = lately.Lately(str(tmp_path))
    lately.Reader(str(tmp_path)).ask()
    for n in range(8):
        r.note({"192.0.2.1": 1000}, NOW + 60 * n)
    for n in range(1, 4):           # and it is an hour earlier
        r.note({"192.0.2.2": 1000}, NOW - 3600 + 60 * n)
    os.utime(tmp_path / lately.ASKED, (NOW - 3420, NOW - 3420))
    assert r.write(NOW - 3420)
    got = lately.Reader(str(tmp_path)).read(NOW - 3420)
    assert got["ips"] == ["192.0.2.2"]
    assert (got["answers"], got["seconds"]) == (3000, 120)
    w = Window(str)
    w.add([conn(client="192.0.2.1", ts=NOW), conn(client="192.0.2.2",
                                                  ts=NOW)], NOW)
    w.add([conn(client="192.0.2.2", ts=NOW - 3600)], NOW - 3600)
    assert w.active(NOW - 3600) == {"192.0.2.2"}
    # By ten minutes: the steps are all there still.
    w = Window(str)
    for ts in (NOW - 600, NOW):
        w.add([conn(client="192.0.2.1", ts=ts)], NOW)
    w.add([conn(client="192.0.2.1", ts=NOW - 599)], NOW - 599)
    assert w.active(NOW - 598) == {"192.0.2.1"}


@pytest.mark.parametrize("into", [5, 60, 150, 299])
def test_steady_traffic_is_no_change(tmp_path, monkeypatch, into):
    """The step of five minutes that has just begun is compared with as
    much of the one an hour ago, and not with all of it."""
    s = Store(str(tmp_path / "h.db"))
    step = NOW // 300 * 300
    s._conn.executemany(
        "INSERT INTO traffic(bucket, client_ip, conns, problems, unused) "
        "VALUES (?, '192.0.2.1', ?, ?, 0)",
        [(step - 300 * n, 300 if n else into, 30 if n else into // 10)
         for n in range(20)])
    s._conn.execute("INSERT INTO sni_traffic(bucket, sni, conns, problems) "
                    "VALUES (?, 'hidden.example', 60, 0)", (step - 3600,))
    s._conn.commit()
    monkeypatch.setattr("smartdns_dash.store.time.time", lambda: step + into)
    now, was = s.problem_rate(15), s.problem_rate(15, (), 3600)
    assert now["conns"] == was["conns"] == 900 + into
    assert abs(now["problems"] - was["problems"]) <= 1
    less = s.problem_rate(15, ("hidden.example",), 3600)["conns"]
    assert less == was["conns"] - round(60 * into / 300)
    s.close()


def test_support_and_a_viewer_are_not_told_who_hid_a_destination(
        grouped_list, quiet, viewer_client):
    state = viewer_client.app.state.dash
    state.choices.hide("dead.example", "admin")
    told(state, [conn(client=client_ip(n)) for n in range(3)])
    r = viewer_client.get("/api/overview")
    assert r.json()["hidden"][0]["by"] == ""
    assert "admin" not in r.text
    assert r.json()["now"]["users"]["what"] == "addresses"


# --------------------------------------------------------------------------
# the destinations that fail
# --------------------------------------------------------------------------

def test_one_of_two_is_no_news_and_the_most_clients_come_first(
        grouped_list, quiet, client):
    state = client.app.state.dash
    told(state, [conn("rare.example", problem=n < 1) for n in range(2)]
         + [conn("one.example", client_ip(0), True) for _ in range(9)]
         + [conn("many.example", client_ip(n), True) for n in range(5)])
    def failing():
        got = client.get("/api/overview").json()
        return got["failing_alone"], [(r["sni"], r["clients"], r["problems"])
                                      for r in got["failing"]]
    assert client.get("/api/overview").json()["failing_least"] == 5
    # What failed for one client only is counted, and not in the list.
    assert failing() == (1, [("many.example", 5, 5)])
    state.cfg.overview_failing_clients = 6
    assert failing() == (2, [])
    state.cfg.overview_failing_clients = 1
    assert failing() == (0, [("many.example", 5, 5), ("one.example", 1, 9)])


def test_a_destination_whose_clients_are_not_known_is_not_left_out(
        grouped_list, quiet, client):
    """The history has its failures, and the window was not counting yet."""
    state = client.app.state.dash
    told(state, [conn("one.example", client_ip(0), True) for _ in range(9)])
    assert client.get("/api/overview").json()["failing_alone"] == 1
    state.window = Window(state.groups.group)
    got = client.get("/api/overview").json()
    assert got["failing_alone"] == 0
    assert [r["sni"] for r in got["failing"]] == ["one.example"]


def test_a_hidden_destination_leaves_the_list_and_the_rate_and_comes_back(
        deployment, grouped_list, quiet, client):
    state = client.app.state.dash
    before = deployment.domains.read_bytes()
    told(state, [conn("dead.example", client_ip(n % 8), True)
                 for n in range(30)] + [conn(client=client_ip(n % 8))
                                        for n in range(30)])
    assert state.rate(15)["rate"] == .5
    r = client.post("/api/destinations/hide", headers=client.h,
                    json={"name": "Dead.example."})
    assert r.status_code == 200, r.text
    got = client.get("/api/overview").json()
    assert got["failing"] == [] and got["now"]["conns"]["failed"] == 0
    assert state.rate(15)["rate"] == 0
    hidden, = got["hidden"]
    assert (hidden["sni"], hidden["by"], hidden["conns"], hidden["problems"],
            hidden["works"]) == ("dead.example", "admin", 30, 30, False)
    assert time.time() - hidden["at"] < 60
    # Against an hour ago without it, then as well.
    ago = int(time.time()) - 4000   # not in the step that has just begun
    state.store.add_traffic([conn("dead.example", ts=ago)] * 500
                            + [conn(ts=ago)] * 10)
    state.first.clear()
    assert client.get("/api/overview").json()["now"]["conns"]["change"] == 20
    # It works again: that is said, and showing it is for an admin to do.
    told(state, [conn("dead.example", client_ip(n % 8)) for n in range(900)])
    hidden, = client.get("/api/overview").json()["hidden"]
    assert hidden["works"] is True
    assert client.post("/api/destinations/show", headers=client.h, json={
        "name": "dead.example"}).status_code == 200
    got = client.get("/api/overview").json()
    assert got["hidden"] == []
    assert [r["sni"] for r in got["failing"]] == ["dead.example"]
    said = [(e["action"], e["target"], e["actor"]) for e in
            state.store.audit_log(limit=5)
            if e["action"].startswith("destination:")]
    assert sorted(said) == [("destination:hide", "dead.example", "admin"),
                            ("destination:show", "dead.example", "admin")]
    assert deployment.domains.read_bytes() == before


@pytest.mark.parametrize("body", [
    {}, {"name": ""}, {"name": "(none)"}, {"name": "../../etc"},
    {"name": "a b"}])
def test_only_a_name_can_be_hidden(quiet, client, body):
    r = client.post("/api/destinations/hide", headers=client.h, json=body)
    assert r.status_code == 400, r.text
    assert client.app.state.dash.choices.hidden() == {}


def test_the_choices_are_kept_and_a_damaged_file_hides_nothing(tmp_path):
    ini = str(tmp_path / "config.ini")
    c = choices.Choices(ini)
    assert c.support_export() and c.hidden() == {}
    c.hide("dead.example", "ada")
    c.let_support_export(False)
    other = choices.Choices(ini)
    assert set(other.hidden()) == {"dead.example"}
    assert not other.support_export()
    path = choices.path_of(ini)
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    with pytest.raises(choices.Refused):
        c.hide("dead.example", "ada")
    with pytest.raises(choices.Refused):
        c.show("other.example")


# --------------------------------------------------------------------------
# the failure warning does not come and go at its limit
# --------------------------------------------------------------------------

def test_the_warning_ends_only_below_a_lower_limit(deployment, grouped_list,
                                                   quiet, client):
    state = client.app.state.dash
    limit = state.cfg.alerts_problem_threshold
    names = ("a.example", "b.example", "c.example")

    def look(failed, of=1000):
        """An hour later: `failed` of so many."""
        state.store._exec("DELETE FROM traffic")
        state.store._exec("DELETE FROM sni_traffic")
        state.store.add_traffic([conn(names[n % 3], client_ip(n % 20),
                                      n < failed) for n in range(of)])
        rate = state.rate(15)
        found = list(alerts.rule_problem_rate(rate, limit,
                                              ends=rate["ends"]))
        if found and not state._rate_stands():
            f = found[0]
            state.store.open_event(f.fingerprint, f.kind, f.severity,
                                   f.subject, f.detail)
        if not found and state._rate_stands():
            state.store.close_event("traffic:problem_rate")
        return bool(found)
    over, under = int(1000 * limit) + 10, int(1000 * limit) - 10
    assert [look(n) for n in (under, over, under, over, under)] == [
        False, True, True, True, True]
    assert not look(int(800 * limit) - 10)      # well below it
    assert not look(under)                      # and no new one for that


def test_the_lower_limit_is_in_the_config(deployment, cfg):
    assert cfg.alerts_problem_ends == 0
    with open(deployment.config) as fh:
        text = fh.read()
    limit = cfg.alerts_problem_threshold

    def with_(section, key, value):
        with open(deployment.config, "w") as fh:
            fh.write(settings.set_ini(text, section, key, value))
        return load(deployment.config)
    assert with_("alerts", "problem_ends", "0.1").alerts_problem_ends == .1
    assert with_("overview", "failing_least", "9").overview_failing_least == 9
    assert with_("overview", "games_least", "50").overview_games_least == 50
    for section, key, value in (("alerts", "problem_ends", str(limit + .1)),
                                ("overview", "failing_least", "0"),
                                ("overview", "games_least", "none")):
        with pytest.raises((ConfigError, ValueError)):
            with_(section, key, value)


# --------------------------------------------------------------------------
# only this user, or everybody?
# --------------------------------------------------------------------------

@pytest.mark.parametrize("mine,others,verdict", [
    ((40, 24), (1900, 38, 9), "only"),
    ((40, 24), (1900, 800, 90), "all"),
    ((40, 24), (1900, 800, 2), "only"),         # two others are not everybody
    ((40, 1), (1900, 38, 9), "none"),
    ((9, 9), (1900, 38, 9), "few"),
    ((40, 24), (19, 0, 0), "few"),
    ((0, 0), (1900, 38, 9), "few")])
def test_the_verdict_of_a_complaint(mine, others, verdict):
    got = compare.result(*mine, dict(zip(("conns", "failed", "clients"),
                                         others, strict=True)))
    assert got["verdict"] == verdict
    assert got["mine"] == {"conns": mine[0], "failed": mine[1]}


def test_everybody_else_is_without_this_user_and_the_unused(client):
    store = client.app.state.dash.store
    now = int(time.time())
    t0, t1 = now - 600, now + 60
    store.add_traffic(
        [conn(client=client_ip(0), problem=True) for _ in range(10)]
        + [conn(client=client_ip(1 + n % 5), problem=n < 5)
           for n in range(50)]
        + [conn("", client_ip(4), unused=True) for _ in range(70)])
    ask = compare.everybody_else(store, 14, time.time)
    assert ask(t0, t1, [(client_ip(0), t0, t1)]) == {
        "conns": 50, "failed": 5, "clients": 5}
    # Of a user, only while the address was that one's.
    assert ask(t0, t1, [(client_ip(0), t0 - 9000, t0 - 8000)])["conns"] == 60
    assert ask(now - 15 * 86400, now, []) is None


def test_the_page_has_its_new_places(client):
    page = client.get("/").text
    for it in ("nums", "strip", "find", "findQ", "findList", "ovGames",
               "ovGame", "ovHidden"):
        assert page.count(f'id="{it}"') == 1, it
    side = page[page.index('class="left"'):page.index('class="page"')
                if 'class="page"' in page else page.index("<main")]
    # The numbers, and under them the states, at the end of the menu.
    assert side.index('id="nums"') < side.index('id="strip"')
    assert not re.search(r"\sstyle=", page)
