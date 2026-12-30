"""A game that is red is a problem of its own (redgames.py)."""

from __future__ import annotations

import time

import pytest

from smartdns_dash import alerts, redgames
from smartdns_dash.state import AppState


def tile(group, level="bad", kind="game"):
    return {"group": group, "level": level, "kind": kind, "conns": 40,
            "problems": 20, "users": 3, "failed_users": 3}


@pytest.fixture
def state(cfg):
    s = AppState(cfg)
    yield s
    s.store.close()


def test_two_looks_to_open_and_two_to_end(state):
    r = state.red_games
    r.take([tile("codm"), tile("clash", "ok")], {"codm"})
    assert not r.findings()
    r.take([tile("codm"), tile("clash")], {"codm"})
    f, = r.findings()
    assert f.severity == "critical" and [p["key"] for p in f.parts] == [
        "codm"]
    r.take([tile("codm", "ok"), tile("clash")], {"codm"})
    f, = r.findings()
    assert [(p["key"], p["severity"]) for p in f.parts] == [
        ("codm", "critical"), ("clash", "warning")]
    r.take([tile("clash", "warn")], {"codm"})
    f, = r.findings()
    assert [p["key"] for p in f.parts] == ["clash"]
    r.take([], set())
    assert not r.findings()


def test_only_games_and_what_is_pinned(state):
    r = state.red_games
    rows = [tile("shop", kind="other"), tile("dl", kind="download"),
            tile("new", kind=""), tile("")]
    for _ in range(2):
        r.take(rows, {"dl"})
    f, = r.findings()
    assert [p["key"] for p in f.parts] == ["dl", "new"]


def test_right_after_a_start_what_was_open_stands(state, cfg):
    for _ in range(2):
        state.red_games.take([tile("codm")], {"codm"})
    alerts.reconcile(state.store, state.red_games.findings())
    new = redgames.RedGames(state)
    assert [p["key"] for p in new.findings()[0].parts] == ["codm"]
    new.take([], set())
    assert new.findings()
    new.take([], set())
    assert not new.findings()


def test_it_has_the_numbers_of_the_tiles(state, cfg, log_line, monkeypatch):
    """The limits as well: enough connections, and of two clients."""
    state.regroup()
    now = time.time()

    def lines(clients, n):
        return [{"ts": now - 60, "sni": "gs.clashofclans.com", "unused": False,
                 "client_ip": f"198.51.100.{20 + i % clients}",
                 "problem": True, "origin": "NONE", "tx": 0, "rx": 0,
                 "seconds": 0.1, "upstream": "", "group": "clash"}
                for i in range(n)]
    for clients, n, red in ((1, 40, False), (3, 5, False), (3, 40, True)):
        rows = lines(clients, n)
        monkeypatch.setattr(state, "names_in", lambda m, n=n: [
            {"sni": "gs.clashofclans.com", "conns": n, "problems": n}])
        state.window._steps.clear()
        state.window.add(rows)
        r = redgames.RedGames(state)
        for _ in range(2):
            r._next = 0
            r.look()
        assert bool(r.findings()) is red, (clients, n)
        level = state.first.view("operator")["games"]["tiles"][0]["level"]
        assert (level == "bad") is red
        state.first.clear()


def test_nobody_is_looked_up_while_nothing_can_be_red(state, monkeypatch):
    """Once a minute, on a server with 10,000 users."""
    asked = []
    monkeypatch.setattr(state.first, "_tiles", lambda *a: asked.append(a) or [])
    least = state.cfg.overview_games_least
    limit = state.cfg.alerts_problem_threshold
    state.regroup()
    for conns, problems, looks in (
            (least, 0, 0), (least - 1, least - 1, 0),
            (1000, int(1000 * limit) - 1, 0), (1000, int(1000 * limit), 1)):
        monkeypatch.setattr(state, "names_in", lambda m, c=conns, p=problems: [
            {"sni": "gs.clashofclans.com", "conns": c, "problems": p}])
        asked.clear()
        state.first.red_tiles(time.time())
        assert len(asked) == looks, (conns, problems)
    # Exactly at the limit, where 0.07 * 100 is a little more than 7.
    state.cfg.alerts_problem_threshold = 0.07
    monkeypatch.setattr(state, "names_in", lambda m: [
        {"sni": "gs.clashofclans.com", "conns": 100, "problems": 7}])
    asked.clear()
    state.first.red_tiles(time.time())
    assert asked


def test_it_stays_on_the_dashboard(state):
    """Telegram has its own grades; a webhook, the API and the level of this
    server's health are as before."""
    from smartdns_dash import health
    assert redgames.RED in alerts.UNTOLD & alerts.HERE_ONLY & health.NOT_OURS
