"""The other dashboard of the pair, brought to this one's version
(peerupdate.py). BRAVO runs 99.1.0 here, ALPHA what is installed; the updater
itself is test_update.py's matter and is not started."""

from __future__ import annotations

import os
import subprocess
import threading
import time

import pytest

from pair import A_PORT, audit, pair
from smartdns_dash import __version__, peerapi, peerupdate, turns, update
from smartdns_dash.sources.peer import PeerError
from smartdns_dash.updater import Progress

NEW = "99.1.0"


@pytest.fixture
def both(two, monkeypatch):
    pair(two)
    two.started = []
    real = subprocess.run

    def run(cmd, *args, **kw):
        if cmd[0] == "systemd-run":
            two.started.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return real(cmd, *args, **kw)
    monkeypatch.setattr(update.subprocess, "run", run)
    monkeypatch.setattr(update, "unavailable", lambda: None)
    monkeypatch.setattr(update, "_unit_active", lambda: bool(two.started))
    two.b.state.peer_update.version = NEW
    two.b.state.started = time.time() - 3600
    return two


def look(side) -> dict:
    return side.client.get("/api/peer/update").json()


def start(side, version: str = NEW):
    return side.client.post("/api/peer/update", headers=side.h,
                            json={"version": version})


def ended(side, result: str, error=None) -> None:
    """The updater over there has come to its end."""
    run = update.last_run(side.cfg)
    p = Progress(update.folder(side.cfg), version=run["version"],
                 by=run["by"], started=run["started"],
                 **{"from": run["from"]})
    p.data.update(result=result, error=error)
    p.save()


def rows(side, action: str) -> list[tuple[str, str, str]]:
    return [(e["actor"], e["outcome"], e["target"]) for e in audit(side)
            if e["action"] == action][::-1]


def step(side) -> None:
    side.state.peer_update._next = 0
    assert side.state.peer_update.due()
    side.state.peer_update.step()


def test_the_other_one_updates_itself_to_this_ones_version(both):
    got = look(both.b)
    assert got["older"] and got["can"] and got["why"] is None, got
    assert (got["here"], got["there"]) == (NEW, __version__)
    r = start(both.b)
    assert r.status_code == 200 and r.json()["run"]["running"], r.text
    [cmd] = both.started
    assert cmd[cmd.index("--version") + 1] == NEW
    assert cmd[cmd.index("--by") + 1] == "peer:BRAVO"
    assert rows(both.a, "peer:update") == [("peer:BRAVO", "started", NEW)]
    assert rows(both.b, "update-peer") == [("admin", "started", NEW)]
    # While it runs: no second one, and none of this dashboard's own.
    assert look(both.b)["can"] is False and look(both.b)["run"]["running"]
    assert start(both.b).status_code == 400
    both.b.state.releases.check = lambda force=False: {"latest": NEW}
    r = both.b.client.post("/api/update/start", headers=both.b.h, json={
        "version": NEW, "confirm": NEW})
    assert r.status_code == 409 and "One after the other" in r.text
    step(both.b)
    assert both.b.state.peer_update.pending
    ended(both.a, "ok")
    step(both.b)
    assert both.b.state.peer_update.pending is None
    assert rows(both.b, "update-peer")[-1] == ("admin", "applied", NEW)
    assert not both.b.state.peer_update.due()


def test_one_that_failed_there_went_back_and_is_told_here(both):
    assert start(both.b).status_code == 200
    ended(both.a, "rolled-back", "it did not answer")
    step(both.b)
    row = next(e for e in audit(both.b) if e["action"] == "update-peer")
    assert row["outcome"] == "rolled-back"
    assert "did not answer" in row["detail"]
    got = look(both.b)
    assert got["run"]["result"] == "rolled-back" and got["can"] is True
    # The next try is not taken for the one that failed.
    both.started.clear()
    assert start(both.b).status_code == 200
    step(both.b)
    assert both.b.state.peer_update.pending


def test_a_run_of_some_time_ago_is_not_the_one_that_was_started(both):
    """To the same version, and it failed. Its file is still there when the
    new one has only just been asked for."""
    assert start(both.b).status_code == 200
    run = update.last_run(both.a.cfg)
    p = Progress(update.folder(both.a.cfg), version=NEW, by=run["by"],
                 started=time.time() - 3600, **{"from": run["from"]})
    p.data.update(result="rolled-back", error="it did not answer")
    p.save()
    step(both.b)
    assert both.b.state.peer_update.pending
    assert rows(both.b, "update-peer") == [("admin", "started", NEW)]


def test_a_dashboard_that_starts_again_is_waited_for(both, monkeypatch):
    assert start(both.b).status_code == 200
    app = both.net.at.pop((both.a.addr, A_PORT))
    step(both.b)
    assert both.b.state.peer_update.pending
    got = look(both.b)
    assert got["pending"] and got["why"] is None and got["run"]["running"]
    both.net.at[(both.a.addr, A_PORT)] = app
    ended(both.a, "ok")
    # And this one may have been started again itself.
    both.b.state.peer_update = peerupdate.PeerUpdate(both.b.state)
    assert both.b.state.peer_update.pending["version"] == NEW
    step(both.b)
    assert rows(both.b, "update-peer")[-1] == ("admin", "applied", NEW)


def test_one_that_never_says_how_it_ended_is_given_up(both, monkeypatch):
    assert start(both.b).status_code == 200
    del both.net.at[(both.a.addr, A_PORT)]
    both.b.state.peer_update.pending["ts"] -= peerupdate.GIVE_UP_S + 1
    step(both.b)
    assert rows(both.b, "update-peer")[-1] == ("admin", "unknown", NEW)


@pytest.mark.parametrize("run", [
    "x", 5, [], {"version": NEW, "running": False, "updated": "soon"},
    {"version": NEW, "running": False, "updated": 5, "started": "x"}])
def test_an_answer_that_cannot_be_read_does_not_keep_it_for_ever(
        both, monkeypatch, run):
    assert start(both.b).status_code == 200
    update_ = both.b.state.peer_update
    monkeypatch.setattr(update_, "_ask", lambda *a, **kw: {
        "ok": True, "version": __version__, "accepts": True, "run": run})
    step(both.b)
    assert update_.pending and look(both.b)["pending"]
    update_.pending["ts"] -= peerupdate.GIVE_UP_S + 1
    step(both.b)
    assert update_.pending is None
    assert rows(both.b, "update-peer")[-1] == ("admin", "unknown", NEW)


def test_the_other_server_can_refuse_it(both):
    r = both.a.client.post("/api/settings/peer/updates", headers=both.a.h,
                           json={"accept": False})
    assert r.status_code == 200 and r.json()["accept_updates"] is False
    got = look(both.b)
    assert got["can"] is False and "ALPHA does not accept" in got["why"]["en"]
    r = start(both.b)
    assert r.status_code == 400 and "does not let itself" in r.text
    assert both.started == [] and both.b.state.peer_update.pending is None
    assert rows(both.a, "peer:update") == [("peer:BRAVO", "refused", NEW)]
    both.a.client.post("/api/settings/peer/updates", headers=both.a.h,
                       json={"accept": True})
    assert start(both.b).status_code == 200


@pytest.mark.parametrize("version", ["99.2.0", __version__, "", "main"])
def test_never_to_another_version_than_this_ones(both, version):
    assert start(both.b, version).status_code == 400
    assert both.started == []


def test_never_backwards(both):
    """ALPHA, the older one, asks BRAVO."""
    both.a.state.started = time.time() - 3600
    got = look(both.a)
    assert got["older"] is got["can"] is False and got["there"] == NEW
    r = start(both.a, __version__)
    assert r.status_code == 400 and "not newer" in r.text
    assert both.started == []


def test_not_while_this_version_is_new_here(both):
    both.b.state.started = time.time() - 10
    assert "only just started" in look(both.b)["why"]["en"]
    assert start(both.b).status_code == 400


def test_not_while_this_one_is_updated_itself(both):
    os.makedirs(update.folder(both.b.cfg), exist_ok=True)
    Progress(update.folder(both.b.cfg), version="99.2.0", by="admin",
             **{"from": NEW}).save()
    assert "being updated itself" in look(both.b)["why"]["en"]
    assert start(both.b).status_code == 400 and both.started == []


@pytest.mark.parametrize("busy", ["list", "trial"])
def test_not_while_something_runs_there(both, busy):
    if busy == "list":
        both.a.state.write_lock.acquire()
    else:
        both.a.state.trial.state = lambda: {"what": "x"}
    assert start(both.b).status_code == 400
    assert both.started == [] and both.b.state.peer_update.pending is None


def test_not_while_a_list_goes_to_both(both, wait_for, monkeypatch):
    monkeypatch.setattr(turns, "WAIT_S", 1.0)
    p = both.b.client.post("/api/domains/preview", headers=both.b.h, json={
        "action": "add", "domain": "dl.newgame.net", "force": True}).json()
    t = threading.Thread(target=lambda: both.b.client.post(
        "/api/domains/apply-both", headers=both.b.h,
        json={"token": p["token"], "confirm": p["target"]}))
    t.start()
    assert wait_for(lambda: both.b.state.turns.job.reached("wait-there"))
    assert "on both servers is running" in look(both.b)["why"]["en"]
    assert start(both.b).status_code == 400
    t.join()


def test_an_older_one_has_to_be_updated_there_once(both, monkeypatch):
    net = both.net

    def line(method, url, *rest):
        if url.endswith("/update"):
            return 404, {}, b'{"detail":"Not Found"}'
        return net(method, url, *rest)
    monkeypatch.setattr(peerapi, "transport", line)
    both.b.state.check_peer(force=True)
    got = look(both.b)
    assert got["older"] and not got["can"], got
    assert "Update it there this once" in got["why"]["en"]
    assert start(both.b).status_code == 400


def test_a_line_that_breaks_at_the_start_is_not_a_failure(both, monkeypatch):
    """The other one has started, and its answer is lost."""
    net = both.net

    def line(method, url, *rest):
        got = net(method, url, *rest)
        if url.endswith("/update"):
            raise PeerError("cut")
        return got
    with monkeypatch.context() as m:
        m.setattr(peerapi, "transport", line)
        r = start(both.b)
        assert r.status_code == 200 and "cut" in r.text
    assert len(both.started) == 1
    ended(both.a, "ok")
    step(both.b)
    assert rows(both.b, "update-peer")[-1] == ("admin", "applied", NEW)


def test_what_the_other_says_is_only_taken_if_it_can_be_shown():
    from smartdns_dash.peerupdate import _usable
    said = {"en": "no room", "fa": "x"}
    assert _usable({"error": said})["error"] == said
    for odd in (5, ["x"], {"en": "x"}):
        assert _usable({"error": odd})["error"] is None
