"""Since when a service has been running an old config, when that becomes a
warning, and which restarts are somebody's work on the list."""

from __future__ import annotations

import os
import time

import pytest

from smartdns_dash import alerts
from smartdns_dash.sources import listchanges, sysinfo


@pytest.fixture
def web(cfg):
    """The app without its regular looks: one that began before a change of
    a test and ended after it would start the clock again."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    return TestClient(create_app(cfg))


@pytest.fixture
def state(web, monkeypatch):
    """Both services started a day ago, with the files of before that."""
    state = web.app.state.dash
    state.now = time.time()
    began = {"sniproxy": state.now - 86400, "dnsdist": state.now - 86400}

    def look(units, between=False):
        return [{"unit": u, "active_state": "active", "sub_state": "running",
                 "state": "up", "healthy": True, "pid": 7, "alive": True,
                 "pids": [], "stopped": False, "misses": 0,
                 "started_at": began[u], "last_start": began[u],
                 "start_key": f"{u} {began[u]}"} for u in units]
    monkeypatch.setattr(state.units, "look", look)
    monkeypatch.setattr(state, "_ask_services", lambda *a, **kw: (True, None))
    monkeypatch.setattr(state.restarts, "note", lambda sv: None)
    state.began = began
    state.change = lambda ago=0, path=None: os.utime(
        path or state.cfg.domains, (time.time() - ago,) * 2)
    with open(state.cfg.generated_proxy, "a", encoding="utf-8"):
        pass
    for path in (state.cfg.domains, state.cfg.generated_proxy):
        state.change(2 * 86400, path)
    return state


def stale(state) -> dict:
    return state._status_once()["staleness"]


def warned(state) -> list[str]:
    return [f.detail["en"] for f in alerts.rule_config_stale(
        state._status_once())]


def later(state, seconds: float) -> None:
    """As if that much time had passed since the last look."""
    clock = state._stale_clock
    clock._fine -= seconds
    clock._first = {u: (a, since - seconds)
                    for u, (a, since) in clock._first.items()}


def test_it_is_measured_from_the_change_and_not_from_the_start(state):
    """1.12.0 said 1440 minutes after one."""
    assert stale(state)["stale"] is False
    state.change()
    got = stale(state)
    assert got["stale"] is True and got["lag_s"] < 5 and got["settling"]
    assert warned(state) == []


def test_after_five_minutes_it_is_a_warning_with_the_right_number(state):
    stale(state)
    state.change()
    stale(state)
    later(state, 290)
    assert warned(state) == []
    later(state, 11)
    said, = warned(state)
    assert "for 5 minute(s)" in said
    later(state, 600)
    said, = warned(state)
    assert "for 15 minute(s)" in said


def test_restarted_within_a_minute_nothing_is_said(state):
    stale(state)
    state.change()
    assert stale(state)["stale"]
    state.began.update(sniproxy=time.time() + 1, dnsdist=time.time() + 1)
    assert stale(state)["stale"] is False and warned(state) == []


def test_the_first_change_counts_not_the_last(state):
    stale(state)
    state.change()
    stale(state)
    later(state, 400)
    state.change()                      # written once more, not restarted
    assert 395 < stale(state)["lag_s"] < 410
    # Started again, and then the list was changed: from there on.
    state.began.update(sniproxy=time.time() - 50, dnsdist=time.time() - 50)
    assert stale(state)["lag_s"] < 55


def test_a_file_with_a_time_of_its_own_is_not_old(state):
    """cp -p, rsync: written now, and says it is of an hour ago."""
    stale(state)
    state.change(ago=3600)
    assert stale(state)["lag_s"] < 5


def test_after_a_restart_of_the_dashboard_the_files_have_to_do(state):
    state.change(ago=900)
    state._stale_clock = sysinfo.StaleClock()
    assert 895 < stale(state)["lag_s"] < 910
    assert "for 15 minute(s)" in warned(state)[0]


def test_a_failed_change_from_here_is_said_at_once(state):
    """The mark that a restart is due: that is no work in progress."""
    from smartdns_dash.sources import domains as dom
    stale(state)
    state.change()
    dom._unread(state.cfg.domains, True, ("sniproxy",))
    assert stale(state)["settling"] is False and warned(state)


def test_the_metric_is_the_time_since_the_change(web, state):
    state.cfg.metrics_enabled, state.cfg.metrics_token = True, "t" * 20
    stale(state)
    state.change()
    stale(state)
    later(state, 120)
    state.status_cache = state._status_once()
    text = web.get("/metrics?token=" + "t" * 20).text
    line = next(x for x in text.splitlines()
                if x.startswith("smartdns_config_stale_seconds"))
    assert 119 <= int(line.rsplit(" ", 1)[1]) <= 125


# --------------------------------------------------------------------------
# when the list was changed
# --------------------------------------------------------------------------

@pytest.fixture
def watched(tmp_path):
    path = tmp_path / "domains.txt"
    changes = listchanges.ListChanges()
    now = time.time()

    def write(text, ago):
        path.write_text(text)
        os.utime(path, (now - ago, now - ago))
        changes.look([str(path), str(tmp_path / "not-there")], now)
    write("a.example\n", 9000)
    return changes, write, now


def test_a_restart_soon_after_a_change_is_explained(watched):
    changes, write, now = watched
    write("a.example\nb.example\n", 1000)
    write("a.example\nb.example\nc.example\n", 500)
    for ago, explained in ((1003, False), (999, True), (701, True),
                           (699, False), (499, True), (201, True),
                           (199, False)):
        assert changes.explain(now - ago) is explained, ago


def test_the_same_list_written_again_is_no_work_on_it(watched):
    """A job that makes the config every ten minutes and restarts dnsdist is
    a problem, not somebody's work."""
    changes, write, now = watched
    write("# made 10:00\na.example\n", 1000)
    write("# made 10:10\n\na.example\n", 400)
    assert not changes.explain(now - 999) and not changes.explain(now - 399)


def test_changes_are_not_kept_for_ever(watched):
    changes, write, now = watched
    for i in range(50):
        write(f"a{i}.example\n", 5000 - i)
    assert changes._times == []


def test_restarts_with_the_work_on_the_list_are_no_alert(state):
    """By hand, outside the dashboard, three times in an hour."""
    now, times = time.time(), []
    state.cfg.restart = ["dnsdist"]
    names = ""
    for i, ago in enumerate((3000, 2000, 1000)):
        names += f"n{i}.example\n"
        with open(state.cfg.domains, "w", encoding="utf-8") as fh:
            fh.write(names)
        state.change(ago)
        state.list_changes.look([state.cfg.domains])
        times.append(now - ago + 40)
    status = {"services": [{"unit": "dnsdist", "restart_times": times}]}

    def found():
        return [f.fingerprint for f in state._findings(status, {})
                if f.fingerprint.endswith(":restarts")]
    assert found() == []
    status["services"][0]["restart_times"] = [t - 600 for t in times]
    assert found() == ["service:dnsdist:restarts"]
