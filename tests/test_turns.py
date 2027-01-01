"""One of the two servers after the other (turns.py): the domain list on both,
or on one as on the other, with the steps that the page shows.

Two whole dashboards (pair.py). Three minutes are six tenths of a second here,
and each server's DNS is what the test says.
"""

from __future__ import annotations

import json
import pathlib
import threading
import time

import pytest

from pair import audit, pair
from smartdns_dash import i18n, identity, peerapi, turns
from smartdns_dash.settings import SettingsError
from smartdns_dash.sources import peer as peermod

NEW = "dl.newgame.net"
WAIT = 0.6
# As they are without conftest.py's.
DNS, HERE = turns.Turns.dns, turns.answers_here
STOPPED = turns.Turns.stopped


@pytest.fixture
def both(two, monkeypatch, tmp_path):
    """Paired. `ran()`: (which, when) of each restart; `dns`: how each of the
    two answers, by its name."""
    pair(two)
    log = tmp_path / "ran.log"
    for which in "ab":
        script = pathlib.Path(getattr(two, which).cfg.update_script)
        script.write_text(f"#!/bin/sh\necho {which} $(date +%s.%N) >> {log}\n"
                          )
    two.ran = lambda: [(w, float(t)) for w, t in (
        line.split() for line in log.read_text().splitlines())
        ] if log.exists() else []
    two.dns = {"ALPHA": (True, None), "BRAVO": (True, None)}
    monkeypatch.setattr(turns, "WAIT_S", WAIT)
    monkeypatch.setattr(turns, "DNS_S", 0.3)
    monkeypatch.setattr(turns.Turns, "dns",
                        lambda self: two.dns[self.cfg.display_name])
    return two


def preview(side, name: str = NEW) -> dict:
    r = side.client.post("/api/domains/preview", headers=side.h, json={
        "action": "add", "domain": name, "force": True})
    assert r.status_code == 200 and r.json()["ok"], r.text
    return r.json()


def apply_both(side, p: dict | None = None, name: str = NEW) -> dict:
    p = p or preview(side, name)
    return side.client.post("/api/domains/apply-both", headers=side.h, json={
        "token": p["token"], "confirm": p["target"]}).json()


def sync(side, direction: str) -> dict:
    p = side.client.post("/api/peer/sync/preview", headers=side.h,
                         json={"direction": direction}).json()
    assert p["ok"], p
    return side.client.post("/api/peer/sync/apply", headers=side.h, json={
        "token": p["token"], "confirm": p["target"],
        "shrink": p["shrink_word"]}).json()


def steps(side) -> list[tuple[str, str]]:
    job = side.client.get("/api/pair/job").json()["job"]
    return [(s["id"], s["state"]) for s in job["steps"]]


# --------------------------------------------------------------------------
# both servers
# --------------------------------------------------------------------------

def test_the_second_only_after_the_first_has_answered_for_a_while(both):
    r = apply_both(both.b)
    assert r["ok"] is True, r
    (first, t0), (second, t1) = both.ran()
    assert (first, second) == ("a", "b") and t1 - t0 >= WAIT
    assert steps(both.b) == [(s, "done") for s in turns.WAYS["both"]]
    assert NEW in both.a.domains.read_text()
    assert both.a.domains.read_bytes() == both.b.domains.read_bytes()
    job = both.b.state.turns.job.view()
    assert job["ok"] is True and job["by"] == "admin" and not job["running"]


def test_without_dns_on_the_first_the_second_is_not_touched(both):
    real = both.a.state.record_change

    def broken(*a, **kw):
        both.dns["ALPHA"] = (False, turns.NO_ANSWER)
        return real(*a, **kw)
    both.a.state.record_change = broken
    was = both.b.domains.read_bytes()
    r = apply_both(both.b)
    assert r["ok"] is False and r["local"] is None, r
    assert "ALPHA has the new list" in r["error"]["en"]
    assert "goes on answering with the old list" in r["error"]["en"]
    assert both.b.domains.read_bytes() == was
    assert [w for w, _ in both.ran()] == ["a"]
    assert steps(both.b) == [
        ("check", "done"), ("wait-here", "done"), ("there", "done"),
        ("there-dns", "failed"), ("wait-there", "left"), ("here", "left"),
        ("here-dns", "left")]
    row = next(e for e in audit(both.b) if e["action"] == "mirror:add")
    assert row["outcome"] == "peer-failed" and "ALPHA has" in row["detail"]
    # They differ now, and that is said by itself.
    assert both.b.state.last_peer_diff["split"]["peer"] == "changed"
    # And the turn is given back.
    assert both.a.state.turns.blocked() is None


def test_dns_that_is_lost_while_it_waits_stops_it_too(both, monkeypatch):
    monkeypatch.setattr(turns, "WAIT_S", 1.0)

    def later() -> None:
        while not both.b.state.turns.job.reached("wait-there"):
            time.sleep(0.02)
        both.dns["ALPHA"] = (False, turns.NO_ANSWER)
    t = threading.Thread(target=later)
    t.start()
    r = apply_both(both.b)
    t.join()
    assert r["ok"] is False and [w for w, _ in both.ran()] == ["a"]
    assert dict(steps(both.b))["wait-there"] == "failed"


@pytest.mark.parametrize("who", ["ALPHA", "BRAVO"])
def test_nothing_is_begun_while_one_of_the_two_does_not_answer(both, who):
    both.dns[who] = (False, turns.NO_ANSWER)
    r = apply_both(both.b)
    assert r["refused"] is True and who in r["error"]["en"], r
    assert both.ran() == []
    assert both.a.state.turns.blocked() is None
    assert not both.b.state.write_lock.locked()


def test_a_failed_change_there_leaves_this_one_alone(both):
    pathlib.Path(both.a.cfg.update_script).write_text("#!/bin/sh\nexit 1\n")
    was = both.b.domains.read_bytes()
    r = apply_both(both.b)
    assert r["ok"] is False and r["local"] is None
    assert both.b.domains.read_bytes() == was
    assert both.ran() == []
    assert dict(steps(both.b))["there"] == "failed"


def test_the_first_waits_for_a_restart_of_this_one(both):
    """Two changes one after the other: the other server is not restarted
    while this one has only just been."""
    assert apply_both(both.b)["ok"]
    assert apply_both(both.b, name="dl.second.net")["ok"]
    ran = both.ran()
    assert [w for w, _ in ran] == ["a", "b", "a", "b"]
    for (_, t0), (_, t1) in zip(ran, ran[1:], strict=False):
        assert t1 - t0 >= WAIT


def test_a_restart_by_hand_during_the_wait_counts(both, monkeypatch):
    """Somebody restarts the services there: three minutes from then."""
    started = []

    def later() -> None:
        while not both.ran():
            time.sleep(0.02)
        time.sleep(WAIT / 2)
        started.append(time.time())
        both.a.state.restarted_at = started[0]
    t = threading.Thread(target=later)
    t.start()
    assert apply_both(both.b)["ok"]
    t.join()
    assert both.ran()[1][1] - started[0] >= WAIT


def test_when_the_services_were_started_is_read_from_the_status(both):
    t = both.a.state.turns
    both.a.state.restarted_at = 0
    unit = both.a.cfg.staleness_unit
    both.a.state.status_cache = {**both.a.state.status_cache, "services": [
        {"unit": unit, "started_at": time.time() - 30},
        {"unit": "something-else", "started_at": time.time() - 1}]}
    assert 29 < t.restarted_ago() < 32
    both.a.state.status_cache = {"services": []}
    assert t.restarted_ago() is None


def test_what_restarts_nothing_waits_for_nothing(both):
    began = time.monotonic()
    both.dns["ALPHA"] = (False, turns.NO_ANSWER)
    c, h = both.b.client, both.b.h
    p = c.post("/api/domains/preview", headers=h, json={
        "action": "move", "names": ["codmwest.com"], "group": "west"}).json()
    r = c.post("/api/domains/apply-both", headers=h, json={
        "token": p["token"], "confirm": "west"}).json()
    assert r["ok"] is True, r
    assert steps(both.b) == [(s, "done") for s in turns.QUIET]
    assert both.ran() == [] and time.monotonic() - began < 5


def test_the_page_follows_it_while_it_runs(both, monkeypatch, wait_for):
    monkeypatch.setattr(turns, "ANSWER_S", 0.05)
    monkeypatch.setattr(turns, "WAIT_S", 1.5)
    r = apply_both(both.b)
    assert r["running"] is True and "token" not in r["job"], r

    def job() -> dict:
        return both.b.client.get("/api/pair/job").json()["job"]

    def left() -> float | None:
        """Known a moment after the step has begun."""
        now = next(s for s in job()["steps"] if s["id"] == "wait-there")
        assert now["state"] in ("waits", "now")
        return now["until"] and now["until"] - time.time()
    seen: list = []
    assert wait_for(lambda: seen.append(left()) or seen[-1])
    assert 0 < seen[-1] <= 1.6
    # Meanwhile: no other change here nor there, and no restart of it.
    for side in (both.a, both.b):
        p = preview(side, "dl.third.net")
        r = side.client.post("/api/domains/apply", headers=side.h, json={
            "token": p["token"], "confirm": p["target"]})
        assert r.status_code == 409, r.text
    with pytest.raises(SettingsError, match="both servers is running"):
        both.b.state.trial.restart = lambda: None
        both.b.state.trial.change([("alerts", "warn_after", "5")])
    assert wait_for(lambda: not job()["running"])
    assert job()["ok"] is True and job()["result"]["ok"] is True
    assert both.a.domains.read_bytes() == both.b.domains.read_bytes()
    assert not both.b.state.write_lock.locked()


def test_a_dashboard_that_ends_in_between_says_how_far_it_was(
        both, monkeypatch, wait_for):
    monkeypatch.setattr(turns, "ANSWER_S", 0.05)
    monkeypatch.setattr(turns, "WAIT_S", 60)
    was = both.b.domains.read_bytes()
    apply_both(both.b)
    assert wait_for(lambda: dict(steps(both.b))["wait-there"] == "now")
    both.b.state.turns.stopping.set()
    assert wait_for(lambda: not both.b.state.turns.job.data["running"])
    assert both.b.domains.read_bytes() == was
    assert "starting again" in both.b.state.turns.job.data["error"]["en"]
    assert wait_for(lambda: any(
        e["action"] == "mirror:add" and e["outcome"] == "peer-failed"
        for e in audit(both.b)))
    assert both.a.state.turns.blocked() is None


def test_one_that_was_killed_in_between_is_known_at_the_next_start(both):
    t = both.b.state.turns
    token = "ab" * 16
    peerapi.call(peerapi.link_of(both.b.cfg), "POST", "turn",
                 {"do": "ask", "token": token})
    assert both.a.state.turns.blocked()
    t.job.begin("both", False, NEW, "admin")
    t.job.data["token"] = token
    t.job.at("wait-there")
    again = turns.Turns(both.b.state)           # what the next start reads
    assert again.job.data["running"] and again.was_cut_off() is True
    assert again.job.view()["running"] is False
    assert "middle" in again.job.view()["error"]["en"]
    assert both.a.state.turns.blocked() is None
    assert turns.Turns(both.b.state).was_cut_off() is False


# --------------------------------------------------------------------------
# one as the other
# --------------------------------------------------------------------------

@pytest.mark.parametrize("direction", ["push", "pull"])
def test_one_list_like_the_other_waits_for_the_server_that_stays(both,
                                                                 direction):
    stays, changes = ((both.b, "a") if direction == "push"
                      else (both.a, "b"))
    stays.domains.write_text(stays.domains.read_text() + NEW + "\n")
    stays.state.restarted_at = began = time.time()
    r = sync(both.b, direction)
    assert r["ok"] is True and not r["dns"], r
    [(which, when)] = both.ran()
    assert which == changes and when - began >= WAIT
    assert steps(both.b) == [(s, "done") for s in turns.WAYS[direction]]
    assert both.a.domains.read_bytes() == both.b.domains.read_bytes()


@pytest.mark.parametrize("direction", ["push", "pull"])
def test_not_while_the_server_that_stays_has_no_dns(both, direction):
    both.b.domains.write_text(both.b.domains.read_text() + NEW + "\n")
    both.dns["BRAVO" if direction == "push" else "ALPHA"] = (
        False, turns.NO_ANSWER)
    r = sync(both.b, direction)
    assert r["ok"] is False and r["outcome"] == "refused", r
    assert both.ran() == []


def test_it_is_said_when_dns_does_not_come_back(both):
    both.b.domains.write_text(both.b.domains.read_text() + NEW + "\n")
    real = both.a.state.record_change

    def broken(*a, **kw):
        both.dns["ALPHA"] = (False, turns.NO_ANSWER)
        return real(*a, **kw)
    both.a.state.record_change = broken
    r = sync(both.b, "push")
    assert r["ok"] is True and "ALPHA" in r["dns"]["en"], r
    assert steps(both.b)[-1] == ("there-dns", "failed")
    row = next(e for e in audit(both.b) if e["action"] == "sync:push")
    assert "DNS on ALPHA" in row["detail"]


# --------------------------------------------------------------------------
# whose turn it is
# --------------------------------------------------------------------------

@pytest.mark.parametrize("round_", range(5))
def test_both_buttons_on_both_servers_at_the_same_time(both, round_):
    plans = {side.cfg.display_name: preview(side, f"dl.{name}.net")
             for side, name in ((both.a, "one"), (both.b, "two"))}
    got = {}

    def press(side) -> None:
        got[side.cfg.display_name] = apply_both(
            side, plans[side.cfg.display_name])
    threads = [threading.Thread(target=press, args=(s,))
               for s in (both.a, both.b)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    done = [n for n, r in got.items() if r.get("ok")]
    if len(done) != 1:
        pytest.fail(" ## ".join(
            f"{n}: {r.get('error') and r['error']['en']} "
            f"{json.dumps(r.get('peer'))}" for n, r in got.items()))
    ran = both.ran()
    assert len(ran) == 2 and abs(ran[1][1] - ran[0][1]) >= WAIT
    assert both.a.domains.read_bytes() == both.b.domains.read_bytes()
    for side in (both.a, both.b):
        assert not side.state.write_lock.locked()
        assert side.state.turns.blocked() is None


def test_of_two_that_ask_at_once_the_smaller_one_has_it(both):
    t = both.a.state.turns
    far = time.monotonic() + 60
    for mine, theirs, theirs_wins in (("5", "4", True), ("4", "5", False)):
        t._turn = {"here": True, "token": mine, "sure": False, "until": far}
        assert t.hear({"do": "ask", "token": theirs})["ok"] is theirs_wins
        assert (t.blocked() is not None) is theirs_wins
    # One that both have agreed on is taken from nobody.
    t._turn = {"here": True, "token": "5", "sure": True, "until": far}
    assert t.hear({"do": "ask", "token": "4"})["ok"] is False


def test_a_turn_ends_by_itself_and_is_given_back_only_by_its_owner(
        both, monkeypatch):
    t = both.a.state.turns
    assert t.hear({"do": "ask", "token": "x"})["ok"]
    assert t.hear({"do": "done", "token": "y"})["ok"] and t.blocked()
    assert t.hear({"do": "look", "token": "y"})["dns"] is True
    assert t.hear({"do": "done", "token": "x"})["ok"] and not t.blocked()
    assert t.hear({"do": "ask", "token": "x"})["ok"] and t.blocked()
    later = time.monotonic() + turns.HOLD_S + 1
    monkeypatch.setattr(turns.time, "monotonic", lambda: later)
    assert not t.blocked()
    assert t.hear({"do": "dance"})["ok"] is False


# --------------------------------------------------------------------------
# a server that cannot be asked
# --------------------------------------------------------------------------

def running(both, monkeypatch, wait_for):
    """BRAVO changes both, and waits for three minutes that take longer."""
    monkeypatch.setattr(turns, "WAIT_S", 5.0)
    out: list[dict] = []
    t = threading.Thread(target=lambda: out.append(apply_both(both.b)))
    t.start()
    job = both.b.state.turns.job
    wait_for(lambda: job.reached("wait-there"))
    return t, job


def let_it_end(monkeypatch, t, job, wait_for) -> None:
    monkeypatch.setattr(turns, "WAIT_S", WAIT)
    t.join(30)
    wait_for(lambda: not job.data["running"])


def test_nothing_short_takes_the_turn_from_what_is_running(
        both, monkeypatch, wait_for):
    """Topics are made one after the other for the pair, too."""
    t, job = running(both, monkeypatch, wait_for)
    mine = dict(both.b.state.turns._turn)
    with pytest.raises(turns.Stopped, match="already running"), \
            both.b.state.turns.alone():
        pytest.fail("two at once")
    assert both.b.state.turns._turn["token"] == mine["token"]
    assert both.a.state.turns.blocked()
    let_it_end(monkeypatch, t, job, wait_for)
    assert [w for w, _ in both.ran()] == ["a", "b"]


def test_whoever_waits_knows_it_also_after_a_start(both, monkeypatch,
                                                   wait_for):
    t, job = running(both, monkeypatch, wait_for)
    fresh = turns.Turns(both.a.state)       # as at the start
    assert fresh.blocked()
    both.a.state.turns._turn = None         # forgotten altogether
    wait_for(lambda: both.a.state.turns.blocked())
    let_it_end(monkeypatch, t, job, wait_for)
    assert not both.a.state.turns.blocked()
    assert not turns.Turns(both.a.state).blocked()


def test_a_job_that_has_lost_its_turn_changes_nothing_more(
        both, monkeypatch, wait_for):
    t, job = running(both, monkeypatch, wait_for)
    was = both.b.domains.read_bytes()
    both.b.state.turns._turn = {"here": False, "token": "x", "sure": True,
                                "until": time.monotonic() + 60}
    let_it_end(monkeypatch, t, job, wait_for)
    assert job.data["ok"] is False
    assert both.b.domains.read_bytes() == was
    assert [w for w, _ in both.ran()] == ["a"]


def test_a_forgotten_turn_does_not_come_back_into_a_change_here(both):
    hear, state = both.a.state.turns.hear, both.a.state
    with state.write_lock:
        got = hear({"do": "look", "token": "t"})
        assert got["ok"] is False and "ALPHA" in got["busy"]["en"]
        assert not state.turns.blocked()
    assert hear({"do": "look", "token": "t"})["ok"]
    assert state.turns.blocked()


def test_a_question_that_comes_after_the_end_takes_no_turn(both):
    hear = both.a.state.turns.hear
    assert hear({"do": "ask", "token": "t"})["ok"]
    assert hear({"do": "done", "token": "t"})["ok"]
    assert hear({"do": "look", "token": "t"})["ok"]
    assert not both.a.state.turns.blocked()


@pytest.mark.parametrize("kept", [
    "", "[]", "{", '{"token": "x"}', '{"token": "x", "until": 1}',
    '{"token": "x", "until": 1e300}', '{"token": "x", "until": "soon"}'])
def test_a_kept_turn_that_says_nothing_blocks_nothing(both, kept):
    pathlib.Path(both.a.state.turns._turn_path).write_text(kept)
    assert not turns.Turns(both.a.state).blocked()


def older(both, monkeypatch) -> None:
    """ALPHA runs a version that knows no turns."""
    net = both.net

    def line(method, url, *rest):
        if url.endswith("/turn"):
            return 404, {}, b'{"detail":"Not Found"}'
        return net(method, url, *rest)
    monkeypatch.setattr(peerapi, "transport", line)


def test_an_older_one_is_asked_over_dns_and_waited_for(both, monkeypatch):
    older(both, monkeypatch)
    asked = []
    monkeypatch.setattr(turns, "answers_here",
                        lambda host: asked.append(host) or True)
    assert apply_both(both.b)["ok"] is True
    ran = both.ran()
    assert ran[1][1] - ran[0][1] >= WAIT
    assert len(asked) > 2 and set(asked) == {both.a.addr}


def test_an_older_one_that_stops_answering_stops_it(both, monkeypatch):
    older(both, monkeypatch)
    monkeypatch.setattr(turns, "answers_here", lambda host: not both.ran())
    r = apply_both(both.b)
    assert r["ok"] is False and [w for w, _ in both.ran()] == ["a"]


def test_an_older_one_that_never_answers_this_one_says_nothing(both,
                                                               monkeypatch):
    """Its DNS may be closed for this server: then the wait is all there
    is, and the page says so."""
    older(both, monkeypatch)
    monkeypatch.setattr(turns, "answers_here", lambda host: False)
    assert apply_both(both.b)["ok"] is True
    ran = both.ran()
    assert ran[1][1] - ran[0][1] >= WAIT
    job = both.b.state.turns.job.view()
    note = next(s for s in job["steps"] if s["id"] == "there-dns")["note"]
    assert "could not be asked" in note["en"]


def test_a_line_that_is_gone_during_the_wait(both, monkeypatch):
    monkeypatch.setattr(turns, "LOST_S", 0.2)
    net = both.net

    def line(method, url, *rest):
        if url.endswith("/turn") and both.ran():
            raise peermod.PeerError("the line is cut")
        return net(method, url, *rest)
    monkeypatch.setattr(peerapi, "transport", line)
    r = apply_both(both.b)
    assert r["ok"] is False and [w for w, _ in both.ran()] == ["a"]
    assert both.b.state.last_peer_diff["split"]


def test_services_that_restart_again_and_again_end_the_wait(both,
                                                            monkeypatch):
    """Each restart begins the three minutes anew, but not for ever."""
    monkeypatch.setattr(turns, "MOST_S", 0.5)
    monkeypatch.setattr(turns, "LOOK_S", 0.02)
    asked = []

    def ago(self):
        if self.cfg.display_name != "ALPHA" or not both.ran():
            return 1e6
        asked.append(1)
        return 0.0 if len(asked) < 200 else 1e6
    monkeypatch.setattr(turns.Turns, "restarted_ago", ago)
    r = apply_both(both.b)
    assert r["ok"] is False and [w for w, _ in both.ran()] == ["a"]
    assert "again and again" in r["error"]["en"]


def test_a_line_that_is_gone_later_in_the_wait(both, monkeypatch):
    """DNS there has answered already, and then nothing is heard any more: a
    moment is waited for, not for ever, and this one is left alone."""
    monkeypatch.setattr(turns, "LOST_S", 0.2)
    net, job, cut = both.net, both.b.state.turns.job, []

    def line(method, url, *rest):
        if url.endswith("/turn") and job.reached("wait-there") \
                and len(cut) < 100:
            cut.append(1)
            raise peermod.PeerError("the line is cut")
        return net(method, url, *rest)
    monkeypatch.setattr(peerapi, "transport", line)
    monkeypatch.setattr(turns, "LOOK_S", 0.02)
    r = apply_both(both.b)
    assert r["ok"] is False and [w for w, _ in both.ran()] == ["a"]
    assert "does not answer any more" in r["error"]["en"]


# --------------------------------------------------------------------------
# this server's own check
# --------------------------------------------------------------------------

@pytest.mark.parametrize("rcode,right,ok", [
    (0, True, True), (3, True, True), (2, True, False), (None, True, False),
    (0, False, False)])
def test_what_counts_as_an_answer(both, monkeypatch, rcode, right, ok):
    state = both.a.state
    state.cfg.health_spoof_name = "codmwest.com"
    state.cfg.public_ip = "203.0.113.5"
    monkeypatch.setattr(state, "dns_targets", lambda again=False: ["::1"])
    asked = []

    def ask(name, targets):
        asked.append(name)
        if name == "codmwest.com":
            return {"rcode": 0, "addresses": [
                state.cfg.spoof_ip if right else "198.51.100.1"]}
        return {"rcode": rcode, "addresses": []}
    monkeypatch.setattr(turns.dd, "ask", ask)
    got, why = DNS(state.turns)
    assert got is ok and (why is None) is ok
    assert asked[0].endswith(".example.com")
    assert HERE("192.0.2.9") is (rcode in (0, 3))
    monkeypatch.setattr(state, "dns_targets", lambda again=False: [])
    assert DNS(state.turns) == (None, None)


def test_the_steps_are_for_admins_and_in_both_languages(both, client_from):
    assert apply_both(both.b)["ok"]
    job = both.b.client.get("/api/pair/job").json()["job"]
    for s in job["steps"]:
        assert s["title"]["en"] and s["title"]["fa"]
    both.b.client.cookies.clear()
    both.b.client.post("/login", data={
        "username": "viewer", "password": "read only account password"})
    assert both.b.client.get("/api/pair/job").status_code == 403
    assert "scrypt" not in json.dumps(job)
    assert i18n.pick(job["steps"][0]["title"])


def test_the_write_lock_is_given_back_once(both):
    """Whoever writes next, while this change is still being noted, keeps
    it."""
    state, real = both.b.state, both.b.state.record_change

    def next_one(*a, **kw):
        assert state.write_lock.acquire(blocking=False)
        return real(*a, **kw)
    state.record_change = next_one
    assert apply_both(both.b)["ok"] is True
    assert state.write_lock.locked()
    state.write_lock.release()


# --------------------------------------------------------------------------
# the line over the list
# --------------------------------------------------------------------------

def test_the_page_is_told_how_the_two_lists_differ(both):
    a, b = both.a, both.b
    first = a.client.get("/api/pair/list").json()
    assert first["paired"] is True and first["name"] == "BRAVO"
    a.domains.write_text("# @group shooter\none.example.com\n"
                         "two.example.com\n# @endgroup\nmine.example.com\n")
    b.domains.write_text("# @group films\none.example.com\n# @endgroup\n"
                         "two.example.com\n")
    assert a.client.get("/api/peer/diff").json()["regrouped"] == [
        "one.example.com", "two.example.com"]
    before = len(both.net.sent)
    got = a.client.get("/api/pair/list").json()["compared"]
    assert (got["only_here"], got["only_there"], got["regrouped"],
            got["in_sync"]) == (1, 0, 2, False)
    assert len(both.net.sent) == before, "it asks nobody"
    assert got["stale"] is False


def test_an_edit_by_hand_is_not_called_the_same(both):
    """Compared a moment ago, and then changed in the file: whether the two
    are the same is not known, and the page does not say so."""
    a, b = both.a, both.b
    for side in (a, b):
        side.domains.write_text("one.example.com\n")
    assert a.client.get("/api/peer/diff").json()["in_sync"] is True

    def said():
        got = a.client.get("/api/pair/list").json()["compared"]
        return got["in_sync"], got["stale"]
    assert said() == (True, False)
    a.domains.write_text("one.example.com\nby-hand.example.com\n")
    assert said() == (True, True)
    a.domains.write_text("one.example.com\n")
    assert said() == (True, False), "and back again"


def test_a_server_that_is_alone_has_no_line_over_its_list(client):
    got = client.get("/api/pair/list").json()
    assert got["paired"] is False and got["compared"] is None
    assert got["job"] is None


@pytest.mark.parametrize("path", ["/api/pair/list", "/api/pair/job"])
def test_only_an_admin_sees_the_changes_of_the_pair(viewer_client, path):
    assert viewer_client.get(path).status_code == 403


# --------------------------------------------------------------------------
# this server's list alone (1.20.1)
# --------------------------------------------------------------------------

def apply_here(side, p: dict | None = None):
    p = p or preview(side)
    return side.client.post("/api/domains/apply", headers=side.h, json={
        "token": p["token"], "confirm": p["target"]})


def why(r) -> str:
    assert r.status_code == 409, r.text
    return r.json()["detail"]["en"]


def test_a_click_on_each_of_the_two_restarts_one_after_the_other(
        both, tmp_path):
    """Each admin changes "this server only", in the same moment."""
    log = tmp_path / "both.log"
    for which in "ab":
        pathlib.Path(getattr(both, which).cfg.update_script).write_text(
            f"#!/bin/sh\necho {which} >> {log}\nsleep 0.4\necho {which} >> {log}"
            "\n")
    plans = {"a": preview(both.a), "b": preview(both.b)}
    got = {}
    clicks = [threading.Thread(target=lambda w=w: got.update(
        {w: apply_here(getattr(both, w), plans[w])})) for w in "ab"]
    for c in clicks:
        c.start()
    for c in clicks:
        c.join(30)
    assert sorted(r.status_code for r in got.values()) == [200, 409], got
    first, second = sorted("ab", key=lambda w: got[w].status_code)
    assert log.read_text().split() == [first] * 2
    # A moment later it goes, with the same preview.
    time.sleep(WAIT + 0.1)
    r = apply_here(getattr(both, second), plans[second])
    assert r.status_code == 200 and r.json()["ok"], r.text
    assert log.read_text().split() == [first] * 2 + [second] * 2


def test_not_right_after_a_restart_of_the_other(both, monkeypatch):
    monkeypatch.setattr(turns, "WAIT_S", 60)
    assert apply_here(both.a).json()["ok"]
    p = preview(both.b)
    said = why(apply_here(both.b, p))
    assert "ALPHA" in said and "Try again in" in said
    assert [w for w, _ in both.ran()] == ["a"]
    # Again on the same one: its own restart is nobody's loss.
    assert apply_here(both.a, preview(both.a, "dl.two.net")).json()["ok"]
    assert not both.a.state.turns._turn and not both.b.state.turns._turn


def test_what_restarts_nothing_waits_for_nobody(both, monkeypatch):
    monkeypatch.setattr(turns, "WAIT_S", 60)
    assert apply_here(both.a).json()["ok"]
    assert both.b.state.turns.for_one("x", quiet=True).note is None


def test_while_the_other_one_is_down_it_takes_a_second_press(both):
    both.dns["ALPHA"] = (False, turns.NO_ANSWER)
    p = preview(both.b)
    said = why(apply_here(both.b, p))
    assert "ALPHA" in said and "Press again" in said and not both.ran()
    assert apply_here(both.b, p).json()["ok"]
    # Another change is another question.
    assert "Press again" in why(apply_here(both.b, preview(
        both.b, "dl.two.net")))


def test_one_that_cannot_be_asked_holds_up_nothing(both):
    both.net.at.clear()
    r = apply_here(both.b).json()
    assert r["ok"] and "ALPHA could not be asked" in r["not_asked"]["en"]
    assert not both.b.state.turns._turn


def test_what_may_repair_this_server_is_not_held_up(both, monkeypatch):
    """BRAVO has changed both, ALPHA went down with it, and the line broke
    before the turn was given back."""
    monkeypatch.setattr(turns, "GIVE_BACK_S", (0.05,))
    real = peerapi.apply

    def then_gone(*a, **kw):
        r = real(*a, **kw)
        both.dns["ALPHA"] = (False, turns.NO_ANSWER)
        both.keep = dict(both.net.at)
        both.net.at.clear()
        return r
    monkeypatch.setattr(peerapi, "apply", then_gone)
    monkeypatch.setattr(turns, "LOST_S", 0.2)
    assert not apply_both(both.b)["ok"]
    assert both.a.state.turns.blocked()
    assert apply_here(both.a, preview(both.a, "dl.two.net")).json()["ok"]
    # And as soon as the line is there again, the turn is given back.
    both.net.at.update(both.keep)
    until = time.monotonic() + 10
    while both.a.state.turns.blocked() and time.monotonic() < until:
        time.sleep(0.02)
    assert not both.a.state.turns.blocked()


def test_a_proxy_that_died_on_the_first_ends_it(both, monkeypatch):
    """systemctl said that it restarted, and DNS answers all the same."""
    real = both.a.state.record_change

    def dies(*a, **kw):
        look = both.a.state.units.look
        monkeypatch.setattr(both.a.state.units, "look", lambda *a, **kw: [
            {**s, "state": "down", "active_state": "failed"}
            if s["unit"] == "sniproxy" else {**s, "state": "up"}
            for s in look(*a, **kw)])
        monkeypatch.setattr(turns.Turns, "stopped", lambda self: STOPPED(
            self) if self.cfg.display_name == "ALPHA" else "")
        return real(*a, **kw)
    both.a.state.record_change = dies
    r = apply_both(both.b)
    assert not r["ok"] and "sniproxy is not running" in r["error"]["en"]
    assert [w for w, _ in both.ran()] == ["a"]


def test_no_change_of_both_while_settings_are_tried_out(both, monkeypatch):
    """Their time runs out in the middle of it, and the dashboard would start
    again."""
    monkeypatch.setattr(both.b.state.trial, "state", lambda: {"id": "x"})
    p = preview(both.b)
    r = both.b.client.post("/api/domains/apply-both", headers=both.b.h, json={
        "token": p["token"], "confirm": p["target"]})
    assert "settings change is waiting" in why(r)
    assert not both.ran()


def test_the_steps_have_the_names_of_now(both):
    """The dashboards ran before they were paired."""
    assert apply_both(both.b)["ok"]
    titles = [s["title"]["en"] for s in
              both.b.state.turns.job.view()["steps"]]
    assert titles[2].startswith("ALPHA:") and titles[5].startswith("BRAVO:")


def test_a_new_identity_keeps_nothing_of_the_pair(both):
    a = both.a
    beside = pathlib.Path(a.cfg.history_path).parent
    names = ("pair-change.json", "pair-turn.json", "peer-update.json")
    for n in names:
        (beside / n).write_text("{}")
    a.state.store.close()
    identity.forget(a.cfg)
    assert not [n for n in names if (beside / n).exists()]
