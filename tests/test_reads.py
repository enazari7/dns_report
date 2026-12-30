"""The functions behind the read routes (reads.py) give what the routes give."""

from __future__ import annotations

import contextlib
import inspect
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

CLIENT = "198.51.100.20"

ROUTES = [
    ("/api/domains", {}, lambda r: r.domains()),
    ("/api/groups", {}, lambda r: r.groups()),
    ("/api/backups", {}, lambda r: r.backups()),
    ("/api/traffic", {"hours": 1000, "client_ip": CLIENT},
     lambda r: r.traffic(1000, CLIENT)),
    ("/api/traffic", {}, lambda r: r.traffic()),
    ("/api/events", {"limit": 0}, lambda r: r.events(0)),
    ("/api/events", {"open_only": True}, lambda r: r.events(open_only=True)),
    ("/api/registry", {"contains": " a ", "limit": -5},
     lambda r: r.registry(-5, " a ")),
    (f"/api/client/{CLIENT}", {}, lambda r: r.client(CLIENT)),
    (f"/api/client/{CLIENT}", {"limit": -5}, lambda r: r.client(CLIENT, -5)),
    ("/api/lookup", {"name": "sg.msdkfaas.com"},
     lambda r: r.lookup("sg.msdkfaas.com")),
    ("/api/lookup", {"name": "Example.org.", "resolver": " 192.0.2.53 "},
     lambda r: r.lookup("Example.org.", " 192.0.2.53 ")),
]


@pytest.fixture
def client(no_alerts, client):
    """Two answers, one after the other, are compared here."""
    return client


@pytest.fixture
def reads(client):
    from smartdns_dash import reads, shortcache
    dash = client.app.state.dash
    return reads.Reads(client.app.state.cfg, dash, shortcache.Recent(5))


def _timeless(x):
    if isinstance(x, dict):
        return {k: 0 if k in ("ts", "down") else _timeless(v)
                for k, v in x.items()}
    return [_timeless(v) for v in x] if isinstance(x, list | tuple) else x


@pytest.mark.parametrize("path, params, read", ROUTES,
                         ids=[f"{r[0]} {i}" for i, r in enumerate(ROUTES)])
def test_a_route_answers_what_its_function_gives(
        client, reads, stub_dig, path, params, read):
    stub_dig.answers = {("sg.msdkfaas.com", "A"): ["192.0.2.9"]}
    r = client.get(path, params=params)
    assert r.status_code == 200, r.text
    # Plain data: what JSON makes of it is the answer.
    assert _timeless(json.loads(json.dumps(read(reads)))) == _timeless(
        r.json())


def test_how_many_rows_of_a_client_is_kept_within_bounds(reads, monkeypatch):
    asked = []
    monkeypatch.setattr(reads.state, "recent",
                        lambda limit, client_ip: asked.append(limit) or [])
    for limit in (-5, 0, 7, 10**9):
        reads.client(CLIENT, limit)
    assert asked == [1, 1, 7, 2000]


def test_the_audit_rows_and_their_persian_words(client, reads):
    from smartdns_dash.reads import in_persian
    dash = client.app.state.dash
    dash.store.audit("dashboard", "update", "applied", "1.9.6",
                     detail="from 1.9.5")
    dash.store.audit("admin", "logs:search", "ok", CLIENT)
    got = reads.audit(limit=10)
    in_persian(got["entries"])
    assert json.loads(json.dumps(got)) == client.get(
        "/api/audit", params={"limit": 10}).json()
    assert any(e["action"] == "logs:search" for e in got["entries"])
    assert not any(e["action"] == "logs:search"
                   for e in reads.audit(hide_logs=True)["entries"])


def test_a_log_and_its_name(client, reads, cfg, deployment, monkeypatch):
    from smartdns_dash.sources import sysinfo
    monkeypatch.setattr(sysinfo, "journal", lambda u, n: f"{u} {n}")
    assert reads.logs("unbound", 5) == "unbound 10" == client.get(
        "/api/logs/unbound", params={"lines": 5}).text


def test_a_wrong_argument_is_said_in_both_languages(client, reads):
    from smartdns_dash.reads import BadArgument
    for path, call, status in (
            ("/api/traffic?client_ip=x", lambda: reads.traffic(1, "x"), 400),
            ("/api/client/x", lambda: reads.client("x"), 400),
            ("/api/lookup?name=-", lambda: reads.lookup("-"), 400),
            ("/api/lookup?name=a.example&resolver=x",
             lambda: reads.lookup("a.example", "x"), 400),
            ("/api/logs/other", lambda: reads.logs("other"), 404)):
        with pytest.raises(BadArgument) as e:
            call()
        assert isinstance(e.value, ValueError) and e.value.status == status
        assert e.value.msg["en"] and e.value.msg["fa"]
        r = client.get(path)
        assert (r.status_code, r.json()["detail"]) == (status, e.value.msg)


def test_no_function_knows_of_a_request_or_a_session():
    from smartdns_dash import reads
    src = inspect.getsource(reads)
    assert "fastapi" not in src and "starlette" not in src
    for name, f in inspect.getmembers(reads.Reads, inspect.isfunction):
        assert not {"request", "sess", "session"} & set(
            inspect.signature(f).parameters), name


# -- 1.17.1: traffic over a long time --------------------------------------
@pytest.fixture
def counted(client):
    """The dashboard's state, with connections in its history."""
    store = client.app.state.dash.store
    now = int(time.time()) // 300 * 300
    with store._lock, store._conn:
        store._conn.executemany(
            "INSERT OR REPLACE INTO traffic(bucket, client_ip, conns, problems"
            ", from_origin, to_origin, unused) VALUES (?, ?, ?, ?, ?, ?, 0)",
            [(now - h * 3600, CLIENT, 10 + h, h % 3, 1000 * h, 50)
             for h in range(1, 90)])
        store._conn.executemany(
            "INSERT OR REPLACE INTO sni_traffic(bucket, sni, conns, problems, "
            "from_origin, to_origin) VALUES (?, 'a.example', ?, 1, 9, 9)",
            [(now - h * 3600, 5 + h) for h in range(1, 90)])
    return client.app.state.dash


def test_a_long_time_is_not_read_where_the_quick_readings_wait(
        counted, reads, monkeypatch):
    """On 10,000 users two weeks take seconds, and the Overview and the alert
    rules read on the connection that all share."""
    shared, usual = [], counted.store._read

    def noted(sql, params=()):
        shared.append(sql)
        return usual(sql, params)
    monkeypatch.setattr(counted.store, "_read", noted)

    def of_traffic():
        return [s for s in shared if "SUM(conns" in s]
    reads.traffic(24)
    assert len(of_traffic()) == 4
    shared.clear()
    got = reads.traffic(80)
    assert not of_traffic()
    store = counted.store
    assert got["series"] == store.traffic_series(80) and got["series"]
    assert got["top_clients"] == store.top_talkers(80) and got["top_clients"]
    assert got["top_snis"] == store.top_snis(80) and got["top_snis"]
    assert got["problem_rate"] == store.problem_rate(minutes=80 * 60)


def test_only_so_many_long_times_are_asked_at_once(
        counted, reads, monkeypatch):
    """The same question is read once for all, and more than a few different
    ones are refused instead of each taking a thread for minutes."""
    from smartdns_dash.reads import MOST_LONG, BadArgument
    go, begun, usual = threading.Event(), [], counted.store.aside

    @contextlib.contextmanager
    def slow():
        begun.append(1)
        assert go.wait(20)
        with usual() as read:
            yield read
    monkeypatch.setattr(counted.store, "aside", slow)
    with ThreadPoolExecutor(MOST_LONG + 3) as pool:
        asked = [pool.submit(reads.traffic, 30 + n) for n in range(MOST_LONG)]
        try:
            until = time.monotonic() + 10
            while reads._places._value and time.monotonic() < until:
                time.sleep(.01)
            same = [pool.submit(reads.traffic, 30) for _ in range(2)]
            with pytest.raises(BadArgument) as no:
                pool.submit(reads.traffic, 99).result(5)
            assert no.value.status == 503
            assert reads.traffic(24)["series"]      # a day needs no turn
        finally:
            go.set()
        assert all(a.result(20)["series"] for a in asked + same)
    assert len(begun) == MOST_LONG
    assert reads.traffic(99)["series"]              # the places are free again


def test_a_long_time_without_a_history_is_empty(counted, reads, monkeypatch):
    from smartdns_dash.store import Unreadable

    @contextlib.contextmanager
    def reading(stop=None):
        raise Unreadable("gone")
        yield
    monkeypatch.setattr(counted.store, "reading", reading)
    assert reads.traffic(80)["series"]              # on the other connection

    @contextlib.contextmanager
    def ends(stop=None):
        def read(sql, params=()):
            raise Unreadable("ended")
        yield read
    monkeypatch.setattr(counted.store, "reading", ends)
    got = reads.traffic(81)
    assert (got["series"], got["top_snis"], got["problem_rate"]["conns"]) == (
        [], [], 0)
