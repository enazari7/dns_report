"""What the read-only account is shown: the clients' addresses, and not how
this server is set up (viewer.py). Every GET route and every kind of live
event is walked as that account, with a config whose values are written
nowhere else, so that looking for them in the answers is a real check."""

from __future__ import annotations

import asyncio
import json
import pathlib
import re
import time

import pytest

from smartdns_dash import settings

CLIENT = "198.51.100.20"          # a client in the access log (conftest)
ME = "198.51.100.5"               # where the read-only account comes from
PUBLIC = "203.0.113.7"            # where clients are sent (dnsdist.conf)

# Each of these is somewhere in the config or is one of the machine's own
# addresses, and nowhere else.
WITHHELD = {
    "allow-list network": "198.51.100.0/25",
    "allow-list address": "203.0.113.99",
    "trusted proxy": "192.0.2.202",
    "local address": "192.0.2.61",
    "second local address": "192.0.2.62",
    "listener address": "192.0.2.46",
    "dnsdist console": "192.0.2.64",
    "dns check address": "192.0.2.65",
    "peer address": "192.0.2.66",
    "peer user": "peeruser9",
    "peer hostname": "peerhost9.example.net",
    "peer public address": "203.0.113.67",
}

MINE = ["192.0.2.61", "192.0.2.62", "192.0.2.46"]


@pytest.fixture
def setup(deployment, monkeypatch):
    from smartdns_dash import addresses, expose
    from smartdns_dash import config as configmod
    for mod in (configmod, addresses, expose):
        monkeypatch.setattr(mod, "local_addresses", lambda: list(MINE))
    p = pathlib.Path(deployment.config)
    text = p.read_text()
    for s, k, v in (
            ("server", "local_ip", "192.0.2.61"),
            ("server", "behind_proxy", "true"),
            ("server", "forwarded_allow_ips", "testclient, 192.0.2.202"),
            ("server", "allow_ips", "198.51.100.0/25, 203.0.113.99"),
            ("dnsdist", "console", "192.0.2.64:5199"),
            ("dnsdist", "dns_check", "192.0.2.65"),
            ("peer", "enabled", "true"),
            ("peer", "host", "192.0.2.66"),
            ("peer", "ssh_user", "peeruser9"),
            ("peer", "ssh_port", "2222"),
            ("peer", "api_port", "18443"),
            ("peer", "api_secret", "ab" * 32),
            ("peer", "remote_hostname", "peerhost9.example.net"),
            ("peer", "remote_public_ip", "203.0.113.67"),
            ("peer", "paired_at", "2026-12-01 10:00"),
            ("peer", "added_allow", "203.0.113.99")):
        text = settings.set_ini(text, s, k, v)
    p.write_text(text)
    from smartdns_dash.config import load
    return load(str(p))


HEADERS = {"X-Forwarded-For": ME, "X-Forwarded-Proto": "http"}


def _signed_in(c, user, password):
    c.headers.update(HEADERS)
    r = c.post("/login", data={"username": user, "password": password},
               follow_redirects=False)
    assert r.status_code == 302 and "error" not in r.headers["location"]
    c.h = {"X-CSRF-Token": re.search(r'data-csrf="([^"]+)"',
                                     c.get("/").text).group(1)}


def _seed(app, deployment, log_line, wait_for):
    """Something of everything: traffic, an open event that names the
    console, audit rows about the access and the peer, a port-watch row, a
    Health tile that names a local address, and a backup."""
    from smartdns_dash import alerts as alertmod
    dash = app.state.dash
    with open(deployment.https_log, "a") as fh:
        fh.write(log_line(1, "sg.msdkfaas.com", 900, 1200, client=CLIENT))
    assert wait_for(lambda: len(dash.feed) >= 3)
    dash.status_cache = dash._status_once()
    alertmod.reconcile(dash.store, [alertmod.Finding(
        "dnsdist:console", "datasource", "warning", "dnsdist console",
        {"en": "The console at 192.0.2.64:5199 does not answer.",
         "fa": "کنسول 192.0.2.64:5199 جواب نمی‌دهد."})])
    st = dash.store
    st.audit("admin", "settings:access", "applied", "allow_ips",
             actor_ip="203.0.113.99",
             diff="-[server] allow_ips =\n+[server] allow_ips = 203.0.113.99")
    st.audit("admin", "settings:peer", "applied", "192.0.2.66",
             actor_ip="203.0.113.99", detail="peer at 192.0.2.66")
    st.audit("peer:PEER-01", "peer:apply", "applied", "x.example.com",
             actor_ip="192.0.2.66")
    st.audit("logs", "logs:search", "ok", CLIENT, actor_ip="203.0.113.99",
             detail="searched 198.51.100.20")
    with dash.portwatcher._lock:
        dash.portwatcher._results[(CLIENT, "192.0.2.46", 8080)] = {
            "client_ip": CLIENT, "dst_ip": "192.0.2.46", "dport": 8080,
            "unanswered": 2, "answered": 0, "first_ts": time.time(),
            "last_ts": time.time()}
    view = dash.health.view
    dash.health.view = lambda: {**view(), "checks": [
        {"id": "dns", "level": "ok", "ran_at": time.time(), "every_s": 60,
         "took_ms": 1, "summary": {"en": "dnsdist answers on 192.0.2.61",
                                   "fa": "dnsdist روی 192.0.2.61 جواب می‌دهد"},
         "details": ["192.0.2.65:53 answered"], "problems": [], "fixes": [],
         "waiting": False, "stopped": []}]}
    (deployment.backups / "domains.txt.20260101-000000").write_text(
        "sg.msdkfaas.com\n")
    from smartdns_dash.sources import dnsdist as dd

    def unreachable(*a, **k):
        raise dd.DnsdistError("cannot connect to 192.0.2.64:5199")
    dash.console.run = unreachable


def _get_routes(app) -> list[str]:
    paths = []
    for r in app.routes:
        if "GET" not in (getattr(r, "methods", None) or ()):
            continue
        p = r.path
        if p in ("/events", "/metrics", "/login"):
            continue                 # a stream; a token; the sign-in page
        for which in ("{which}",):
            if which in p:
                paths += [p.replace(which, w) for w in (
                    "sniproxy-error", "update", "sniproxy", "unbound")]
                break
        else:
            paths.append(p.replace("{client_ip}", CLIENT)
                         .replace("{unit}", "sniproxy")
                         .replace("{day}", "2026-12-05")
                         .replace("{job_id}", "x"))
    return paths


QUERY = {"/api/lookup": {"name": "sg.msdkfaas.com"},
         "/api/backups/diff": {"name": "domains.txt.20260101-000000"},
         "/api/traffic": {"hours": 6}}


def _walk(c, app) -> dict[str, str]:
    # A client being watched: what dnsdist said of it, or why it did not.
    r = c.post("/api/watch", headers=c.h, json={"client_ip": CLIENT})
    got = {"POST /api/watch": f"{r.status_code} {r.text}"}
    for path in _get_routes(app):
        r = c.get(path, params=QUERY.get(path), follow_redirects=False)
        got[path] = f"{r.status_code} {r.text}"
    return got


def test_the_read_only_account_sees_no_access_peer_or_own_address(
        setup, deployment, log_line, wait_for, stub_dig):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    stub_dig.answers = {("sg.msdkfaas.com", "A"): ["192.0.2.61"]}
    app = create_app(setup)
    with TestClient(app) as c:
        _seed(app, deployment, log_line, wait_for)
        _signed_in(c, "admin", deployment.password)
        operator = _walk(c, app)
        _signed_in(c, "viewer", deployment.viewer_password)
        seen = _walk(c, app)

    # The check is real: the routes answered, and the operator is shown
    # every one of them.
    answered = {p for p, text in seen.items() if text.startswith("200 ")}
    assert {"/", "/api/settings", "/api/status", "/api/health",
            "/api/events", "/api/audit", "/api/portwatch", "/api/lookup",
            "/api/peer/probe", "/api/doctor", "/api/overview", "/api/feed",
            "/api/update", "/api/logs/update", "/healthz",
            f"/api/client/{CLIENT}"} <= answered
    everything = "\n".join(operator.values())
    assert [k for k, v in WITHHELD.items() if v not in everything] == []

    for path in ("POST /api/watch", f"/api/client/{CLIENT}"):
        assert "192.0.2.64" in operator[path], path
    leaks = [f"{path}: {what}" for path, text in seen.items()
             for what, value in WITHHELD.items() if value in text]
    assert leaks == []
    # Nor anything that was looked up in the activity log.
    assert "logs:search" not in seen["/api/audit"]
    assert "searched" not in seen["/api/audit"]


def test_the_read_only_account_still_sees_the_clients_and_the_public_address(
        setup, deployment, log_line, wait_for):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    app = create_app(setup)
    with TestClient(app) as c:
        _seed(app, deployment, log_line, wait_for)
        _signed_in(c, "viewer", deployment.viewer_password)
        assert wait_for(lambda: c.get("/api/traffic").json()["top_clients"])
        for path in ("/api/feed", "/api/clients", "/api/traffic",
                     f"/api/client/{CLIENT}", "/api/portwatch",
                     f"/api/triage?client_ip={CLIENT}"):
            assert CLIENT in c.get(path).text, path
        assert ME in c.get("/api/settings").text            # "you"
        s = c.get("/api/settings").json()
        assert s["identity"]["now"]["public_ip"] == PUBLIC
        assert PUBLIC in c.get("/").text
        # What is withheld is said to be set, or how many there are.
        assert s["access"]["withheld"] == {
            "listen": False, "allow_ips": 2, "trusted_proxy": True,
            "addresses": 3}
        assert s["peer"]["enabled"] and s["peer"]["host_set"]
        assert s["peer"]["name"] == "PEER-01"
        assert c.get("/healthz").json() == {"status": "ok"}
        feed = c.get("/api/feed").json()["rows"]
        assert {r["listener_ip"] for r in feed} == {"•••"}
        rows = c.get("/api/audit").json()["entries"]
        quiet = [r for r in rows if r["action"].startswith("settings:")]
        assert quiet and all(r["withheld"] and r["diff"] == ""
                             for r in quiet)
        assert {r["actor_ip"] for r in rows} == {""}


def test_a_peer_named_by_its_address_is_not_named_to_the_read_only_account(
        setup, deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    setup.peer_name = "192.0.2.66"
    with TestClient(create_app(setup)) as c:
        _signed_in(c, "viewer", deployment.viewer_password)
        assert c.get("/api/settings").json()["peer"]["name"] == ""
        assert 'data-peer-name=""' in c.get("/").text
        assert 'data-local-ip=""' in c.get("/").text


def _frames(q) -> list[str]:
    out = []
    while not q.empty():
        item = q.get_nowait()
        out.append(item.frame)
    return out


def test_every_live_event_for_the_read_only_account_is_filtered(
        setup, deployment, log_line, wait_for):
    from fastapi.testclient import TestClient

    from smartdns_dash import app as appmod
    from smartdns_dash import viewer
    from smartdns_dash.app import create_app
    app = create_app(setup)
    with TestClient(app):
        _seed(app, deployment, log_line, wait_for)
        dash = app.state.dash
        feed = list(dash.feed)

        async def run():
            b = dash.broadcaster
            mine = await b.subscribe("v", viewer=True)
            theirs = await b.subscribe("o")
            await b.publish("status", dash.status_cache)
            await b.publish("events", {"open": dash.store.open_events(),
                                       "summary": {}})
            await b.publish("feed", feed)
            await b.publish("trouble", {"where": "logs",
                                        "message": "192.0.2.61 said no"})
            await b.publish("unproxied", {"client_ip": CLIENT,
                                          "unproxied": [], "proxied": []})
            await b.publish("health", {})
            return _frames(mine), _frames(theirs)
        mine, theirs = asyncio.run(run())
        first = appmod.status_frame(dash.status_cache, viewer.Filter(setup))

    assert len(mine) == len(theirs) == 6
    for frame in [*mine, first]:
        assert [k for k, v in WITHHELD.items() if v in frame] == [], frame
    assert CLIENT in mine[2] and CLIENT in mine[4]
    # The operator's frames are the ones made once for every tab.
    assert "192.0.2.64" in theirs[1] and "192.0.2.46" in theirs[2]
    status = json.loads(mine[0].split("data: ", 1)[1])
    assert set(status["activity"]) <= {"enabled", "recording", "state"}


def test_a_value_is_withheld_only_where_it_stands_alone():
    """192.0.2.6 is not 192.0.2.61, and a name inside another is not it."""
    from smartdns_dash import viewer

    class C:
        bind = ["127.0.0.1"]
        local_ip = "192.0.2.6"
        resolved_local_ip = "192.0.2.6"
        allow_ips = ["127.0.0.1"]
        forwarded_allow_ips = "*"
        peer_host = "dns2"
        peer_remote_hostname = peer_remote_public_ip = peer_added_allow = ""
        peer_name = "two"
        console = "127.0.0.1:5199"
        dns_check = "auto"
        spoof_ip = "203.0.113.7"

        def bind_ips(self):
            return []
    f = viewer.Filter(C())
    f._mine_at = time.monotonic()            # nothing more to look up
    said = f.text("192.0.2.6, 192.0.2.61, 192.0.2.6:53, [192.0.2.6]. dns2 "
                  "dns22 my-dns2 127.0.0.1:5199 127.0.0.1 203.0.113.7")
    assert said == ("•••, 192.0.2.61, •••:53, [•••]. ••• dns22 my-dns2 ••• "
                    "127.0.0.1 203.0.113.7")
