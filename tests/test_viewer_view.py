"""What a viewer is shown (viewer.py): everything but the Logs, and but who
may open the dashboard. Every GET route and every kind of live event is
walked as a viewer, with a config whose values are written nowhere else, so
that looking for them in the answers is a real check."""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import re
import socket
import time
import types

import pytest

from smartdns_dash import settings

CLIENT = "198.51.100.20"          # a client in the access log (conftest)
ME = "198.51.100.5"               # where the viewer comes from
PUBLIC = "203.0.113.7"            # where clients are sent (dnsdist.conf)

# Each of these is somewhere in the config or is one of the machine's own
# addresses, and nowhere else.
WITHHELD = {
    "allow-list network": "198.51.100.0/25",
    "allow-list address": "203.0.113.99",
    "trusted proxy": "192.0.2.202",
    # No setting names them any more: only what was written down.
    "address once allowed": "192.0.2.78",
    "address the firewall let in": "192.0.2.79",
}
# The approved change of 1.10.0: these a viewer sees.
SHOWN = {
    "local address": "192.0.2.61",
    "second local address": "192.0.2.62",
    "listener address": "192.0.2.46",
    "dnsdist console": "192.0.2.64",
    "dns check address": "192.0.2.65",
    "peer address": "192.0.2.66",
    "peer user": "peeruser9",
    "peer hostname": "peerhost9.example.net",
    "peer public address": "203.0.113.67",
    "peer port": "18443",
    "own IPv6 address": "2001:db8::61",
    # The other server of before.
    "old peer address": "192.0.2.77",
    "old peer port": "17443",
    "old peer user": "olduser9",
    "old peer hostname": "oldpeer9.example.net",
}

MINE = ["192.0.2.61", "192.0.2.62", "192.0.2.46"]
MINE_V6 = ["2001:db8::61", "fe80::61"]
# What answers on the two servers, by every address of theirs.
SERVERS = [*MINE, "192.0.2.66", "203.0.113.67", "203.0.113.99"]
OLD = "192.0.2.77"


@pytest.fixture
def setup(deployment, monkeypatch):
    from smartdns_dash import addresses, expose
    from smartdns_dash import config as configmod
    for mod in (configmod, addresses, expose):
        monkeypatch.setattr(mod, "local_addresses", lambda: list(MINE))
    monkeypatch.setattr(addresses, "local_addresses_v6",
                        lambda: list(MINE_V6), raising=False)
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
    # One that is over: the other server of before had another list.
    alertmod.reconcile(dash.store, [alertmod.Finding(
        "peer:diverged", "peer", "warning", OLD,
        {"en": f"On {OLD}: the new list", "fa": f"روی {OLD}: لیست جدید"})])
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
    (deployment.logs / "update.log").write_text(
        "listening on 2001:db8::61, 2001:DB8:0:0:0:0:0:61 and ::ffff:192.0.2.61#53\n"
        "not answered: ::FFFF:C000:242, 192.0.2.66/32\n"
        f"asked by {CLIENT}\n")
    _seed_old_pair(dash)


def _seed_old_pair(dash):
    """What was written down while the two servers were paired with others,
    before this pair: by the panel, the peer API, the firewall and the
    command line."""
    from smartdns_dash import i18n
    from smartdns_dash.sources.peer import PeerError
    st = dash.store
    gone = f"cannot reach http://{OLD}:17443: refused"
    for who, action, target, detail, diff in (
            (f"peer:{OLD}", "peer:pair", OLD, "paired with "
             f"{OLD} (oldpeer9.example.net)", f"+[peer] host = {OLD}"),
            ("admin", "settings:peer-pair", OLD, "over http port 17443",
             "-[server] allow_ips = 192.0.2.78\n"
             f"+[server] allow_ips = 192.0.2.78, {OLD}\n"
             "+[peer] api_port = 17443"),
            ("admin", "mirror:add", "kept.example.com",
             f"Stopped: {gone}", "+kept.example.com"),
            (f"peer:{OLD}", "mirror:add", "kept.example.com",
             f"by admin on {OLD}", "+kept.example.com"),
            ("admin", "sync:push", OLD,
             f"olduser9@{OLD}: Permission denied", "+kept.example.com"),
            ("admin", "firewall", "allow 192.0.2.79", "", ""),
            ("cli/root", "reconfigure", "allow_ips", "",
             "-[server] allow_ips = 192.0.2.79/32")):
        st.audit(who, action, "failed", target, detail=detail, diff=diff)
    dash.record_change({
        "action": "add (both)", "target": "kept.example.com", "ok": False,
        "error": i18n.mirror_stopped(PeerError(gone)), "by": "admin"})
    dash.record_change({
        "action": f"add (from {OLD})", "target": "kept.example.com",
        "ok": True, "error": None, "by": f"admin@{OLD}"})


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


def _a_failed_apply_to_both(c, app, monkeypatch):
    """The other server answers the test and then not any more: the reason
    names it, in the audit log and in the changes since the start."""
    from smartdns_dash import peerapi
    from smartdns_dash.sources.peer import PeerError

    def gone(method, url, *a, **k):
        raise PeerError(f"cannot reach {url.split('/api/')[0]}: refused")
    monkeypatch.setattr(peerapi, "transport", gone)
    monkeypatch.setattr(app.state.dash, "check_peer",
                        lambda *a, **k: {"ok": True})
    plan = c.post("/api/domains/preview", headers=c.h, json={
        "action": "add", "domain": "dl.newgame.net"}).json()
    out = c.post("/api/domains/apply-both", headers=c.h, json={
        "token": plan["token"], "confirm": "dl.newgame.net"}).json()
    assert "http://192.0.2.66:18443" in out["error"]["en"]


def _walk(c, app) -> dict[str, str]:
    # A client being watched: what dnsdist said of it, or why it did not.
    r = c.post("/api/watch", headers=c.h, json={"client_ip": CLIENT})
    got = {"POST /api/watch": f"{r.status_code} {r.text}"}
    r = c.post("/api/peer/paste", headers=c.h, json={"text": "a.example"})
    got["POST /api/peer/paste"] = f"{r.status_code} {r.text}"
    for path in _get_routes(app):
        r = c.get(path, params=QUERY.get(path), follow_redirects=False)
        got[path] = f"{r.status_code} {r.text}"
    return got


def test_a_viewer_sees_the_two_servers_and_not_who_may_open_the_dashboard(
        setup, deployment, log_line, wait_for, stub_dig, monkeypatch):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    stub_dig.answers = {("sg.msdkfaas.com", "A"): ["192.0.2.61"]}
    app = create_app(setup)
    with TestClient(app) as c:
        _seed(app, deployment, log_line, wait_for)
        _signed_in(c, "admin", deployment.password)
        _a_failed_apply_to_both(c, app, monkeypatch)
        operator = _walk(c, app)
        _signed_in(c, "viewer", deployment.viewer_password)
        seen = _walk(c, app)

    # The check is real: the routes answered, and the admin is shown every
    # one of them.
    answered = {p for p, text in seen.items() if text.startswith("200 ")}
    assert {"/", "/api/settings", "/api/status", "/api/health",
            "/api/events", "/api/audit", "/api/portwatch", "/api/lookup",
            "/api/peer/probe", "/api/doctor", "/api/overview", "/api/feed",
            "/api/update", "/api/logs/update", "/healthz",
            f"/api/client/{CLIENT}"} <= answered
    everything = "\n".join(operator.values())
    assert [k for k, v in WITHHELD.items() if v not in everything] == []
    everything = "\n".join(seen.values())
    assert [k for k, v in SHOWN.items() if v not in everything] == []

    for path in ("POST /api/watch", f"/api/client/{CLIENT}"):
        assert "192.0.2.64" in operator[path] and "192.0.2.64" in seen[path]
    leaks = [f"{path}: {what}" for path, text in seen.items()
             for what, value in WITHHELD.items() if value in text]
    assert leaks == []
    rows = json.loads(seen["/api/audit"][4:])["entries"]
    kept = [e for e in rows if e["target"] == "kept.example.com"]
    assert len(kept) == 2 and all(
        OLD in e["detail"] and e["diff"] == "+kept.example.com"
        for e in kept)
    # A pairing also changes the allow-list: that line goes, the rest stays.
    pair, = [e for e in rows if e["action"] == "settings:peer-pair"]
    assert pair["diff"] == "+[peer] api_port = 17443"
    # That something was done stays, also where no more is said.
    quiet = {e["action"] for e in rows if e.get("withheld")}
    assert {"settings:access", "firewall", "reconfigure"} <= quiet <= {
        "settings:access", "firewall", "reconfigure", "peer-api:version"}
    assert all(e["target"] in ("", "•••") and e["diff"] == "" for e in rows
               if e.get("withheld"))
    assert {e["actor_ip"] for e in rows} == {""}
    changes = json.loads(seen["/api/changes"][4:])["changes"]
    assert "http://192.0.2.66:18443" in changes[0]["error"]["en"]
    assert CLIENT in seen["/api/logs/update"]
    # Nor anything that was looked up in the activity log.
    assert "logs:search" not in seen["/api/audit"]
    assert "searched" not in seen["/api/audit"]


def test_a_viewer_sees_the_clients_and_that_something_is_withheld(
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
            "allow_ips": 2, "trusted_proxy": True}
        assert s["access"]["allow_ips"] == []
        assert s["access"]["trusted_proxy"] == ""
        assert s["identity"]["now"]["local_ip"] == "192.0.2.61"
        assert (s["peer"]["host"], s["peer"]["ssh_user"]) == (
            "192.0.2.66", "peeruser9")
        assert s["peer"]["pairing"]["added_allow"] == ""
        assert s["peer"]["offer"] is None
        assert c.get("/healthz").json() == {"status": "ok"}
        feed = c.get("/api/feed").json()["rows"]
        assert "192.0.2.46" in {r["listener_ip"] for r in feed}


def test_a_note_on_a_backup_names_no_address_of_an_admin(setup, deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    with TestClient(create_app(setup)) as c:
        _signed_in(c, "admin", deployment.password)
        note = "for 203.0.113.99, before the change"
        assert c.post("/api/backups/make", headers=c.h,
                      json={"note": note}).json()["ok"]
        [b] = c.get("/api/backups").json()["backups"]
        assert b["note"] == note
        c.cookies.clear()
        _signed_in(c, "viewer", deployment.viewer_password)
        [seen] = c.get("/api/backups").json()["backups"]
        assert seen == {**b, "note": "for •••, before the change"}


def test_a_viewer_does_not_hear_of_an_offer_to_pair(setup, deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash import peerapi
    from smartdns_dash.app import create_app
    with TestClient(create_app(setup)) as c:
        offer = peerapi.make_offer(setup.path, "admin")
        _signed_in(c, "admin", deployment.password)
        assert c.get("/api/settings").json()["peer"]["offer"]
        _signed_in(c, "viewer", deployment.viewer_password)
        r = c.get("/api/settings")
        assert r.json()["peer"]["offer"] is None
        assert offer["secret"] not in r.text


def test_a_change_of_a_user_is_seen_by_a_viewer_and_not_whose(
        setup, deployment):
    """And so are the tokens, the webhook and the reference servers."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    with TestClient(create_app(setup)) as c:
        store = c.app.state.dash.store
        actions = ("user:add", "token:revoke", "webhook:save",
                   "reference:add", "logs-account:set", "peer-api:other")
        for a in actions:
            store.audit("admin", a, "applied", "target9", detail="detail9")
        _signed_in(c, "viewer", deployment.viewer_password)
        r = c.get("/api/audit")
        assert set(actions) <= {e["action"] for e in r.json()["entries"]}
        assert "target9" not in r.text and "detail9" not in r.text


def _frames(q) -> list[str]:
    out = []
    while not q.empty():
        item = q.get_nowait()
        out.append(item.frame)
    return out


def test_every_live_event_for_a_viewer_is_filtered(
        setup, deployment, log_line, wait_for):
    from fastapi.testclient import TestClient

    from smartdns_dash import app as appmod
    from smartdns_dash import viewer
    from smartdns_dash.app import create_app
    from smartdns_dash.state import Broadcaster
    app = create_app(setup)
    with TestClient(app):
        _seed(app, deployment, log_line, wait_for)
        dash = app.state.dash
        feed = list(dash.feed)

        async def run():
            # Not the running app's own: that says something meanwhile, too.
            b = Broadcaster()
            b.for_viewer = dash.broadcaster.for_viewer
            assert b.for_viewer is not None
            mine = await b.subscribe("v", viewer=True)
            theirs = await b.subscribe("o")
            await b.publish("status", dash.status_cache)
            await b.publish("events", {"open": dash.store.open_events(),
                                       "summary": {}})
            await b.publish("feed", feed)
            await b.publish("trouble", {"where": "logs",
                                        "message": "192.0.2.202 said no"})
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
    # The admin's frames are the ones made once for every tab.
    assert "192.0.2.202" in theirs[3] and "192.0.2.46" in mine[2]
    status = json.loads(mine[0].split("data: ", 1)[1])
    assert set(status["activity"]) <= {"enabled", "recording", "state"}


def test_a_value_is_withheld_only_where_it_stands_alone():
    """192.0.2.6 is not 192.0.2.61, and a name inside another is not it."""
    f = _filter(allow_ips=["192.0.2.6", "dns2"], local_ip="192.0.2.5",
                resolved_local_ip="192.0.2.5")
    said = f.text("192.0.2.6, 192.0.2.61, 192.0.2.6:53, [192.0.2.6]. dns2 "
                  "dns22 my-dns2 127.0.0.1 203.0.113.7")
    assert said == ("•••, 192.0.2.61, •••:53, [•••]. ••• dns22 my-dns2 "
                    "127.0.0.1 203.0.113.7")


def test_the_names_of_the_two_servers_are_shown_also_when_they_are_host_names(
        setup, deployment):
    """The usual case: the other server is called what its host is called.
    Not a word of it is "•••"."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    setup.peer_name = setup.peer_remote_hostname = "PEERHOST9"
    setup.peer_host = "peerhost9"
    setup.name = "own-host7"
    setup.allow_ips = [*setup.allow_ips, "own-host7"]
    with TestClient(create_app(setup)) as c:
        _signed_in(c, "viewer", deployment.viewer_password)
        assert c.get("/api/settings").json()["peer"]["name"] == "PEERHOST9"
        st = c.get("/api/status").json()["server"]
        assert (st["name"], st["peer_name"]) == ("own-host7", "PEERHOST9")
        page = c.get("/").text
        assert 'data-peer-name="PEERHOST9"' in page and "own-host7" in page
        got = c.post("/api/peer/paste", headers=c.h,
                     json={"text": "a.example"}).json()
        assert (got["my_name"], got["their_name"]) == ("own-host7",
                                                       "PEERHOST9")


class _C:
    """As much of a config as the filter reads."""
    bind = ["127.0.0.1"]
    local_ip = resolved_local_ip = "192.0.2.6"
    # The last four are the two servers' own.
    allow_ips = ["198.51.100.20/32", "203.0.113.0/25", "2001:db8:5::9",
                 "192.0.2.99", "fw.example.net", "203.0.113.7/32",
                 "192.0.2.66", "::ffff:192.0.2.6", "2001:DB8:0::61"]
    forwarded_allow_ips = "192.0.2.202"
    peer_host = "192.0.2.66"
    peer_ssh_user = "peeruser9"
    peer_remote_hostname = "PeerHost9.example.net"
    peer_remote_public_ip = "2001:db8:6::66"
    peer_added_allow = ""
    peer_name = "two"
    display_name = "one"
    username, viewer_username, logs_username = "admin", "viewer", ""
    console = "127.0.0.1:5199"
    dns_check = "auto"
    spoof_ip = "203.0.113.7"

    def bind_ips(self):
        return []


def _filter(**changed):
    from smartdns_dash import viewer
    c = _C()
    for k, v in changed.items():
        setattr(c, k, v)
    f = viewer.Filter(c)
    f._mine, f._mine_at = ["2001:db8::61"], time.monotonic()
    return f


@pytest.mark.parametrize("said, shown", [
    ("::ffff:192.0.2.99", "•••"), ("::FFFF:c000:263", "•••"),
    ("192.0.2.99/32 192.0.2.99/24", "••• •••"),
    ("2001:DB8:5::9, 2001:0db8:5::0009%eth0 [2001:db8:5::9]:53",
     "•••, ••• [•••]:53"),
    ("198.51.100.20 ::ffff:198.51.100.20", "••• •••"),
    ("203.0.113.0/25 203.0.113.5/25 203.0.113.5", "••• ••• 203.0.113.5"),
    ("FW.EXAMPLE.NET fw.example.net.org", "••• fw.example.net.org"),
    # The two servers are shown, also where they are on the list.
    ("root@192.0.2.66: Permission denied",) * 2,
    ("http://[2001:db8:6:0::66]:9443/x PEERHOST9.EXAMPLE.NET",) * 2,
    ("192.0.2.6 ::ffff:192.0.2.6 2001:db8::61",) * 2,
    # Not these: another address, a time, a port, the public address.
    ("192.0.2.60 1.192.0.2.99 192.0.2.99.1 at 15:17:14 in 12:30",) * 2,
    ("203.0.113.7 ::ffff:203.0.113.7 127.0.0.1 admin two one",) * 2,
    ("2001:db8::62 2001:db8:5::6 ::1 a::b::c",) * 2,
])
def test_an_address_is_recognised_however_it_is_written(said, shown):
    assert _filter().text(said) == shown


def test_a_client_stays_visible_in_its_own_field_and_in_the_service_logs():
    """The admin's own address is on the allow-list, and theirs is a client
    too. In a text of the dashboard it is hidden; the services' logs and the
    live feed know no allow-list, only clients."""
    f = _filter()
    row = {"client_ip": "198.51.100.20", "note": "198.51.100.20"}
    assert f.view("health", {"rows": [row]}, refresh=False)["rows"] == [
        {"client_ip": "198.51.100.20", "note": "•••"}]
    for kind in ("logs", "feed"):
        assert f.view(kind, [row], refresh=False) == [row]


def test_the_own_ipv6_addresses_are_read_without_a_process(tmp_path):
    from smartdns_dash import addresses
    p = tmp_path / "if_inet6"
    p.write_text(
        "00000000000000000000000000000001 01 80 10 80       lo\n"
        "20010db8000000000000000000000061 02 40 00 80     eth0\n"
        "fe800000000000000000000000000061 02 40 20 80     eth0\n")
    assert addresses.local_addresses_v6(str(p)) == ["2001:db8::61",
                                                    "fe80::61"]
    assert addresses.local_addresses_v6(str(tmp_path / "none")) == []


def test_an_allowed_address_that_becomes_the_other_servers_is_shown():
    f = _filter(peer_host="", allow_ips=["192.0.2.66"])
    line = {"line": "192.0.2.66:4000 -> x"}
    assert "192.0.2.66" not in str(f.view("health", line, refresh=False))
    f.cfg.peer_host = "192.0.2.66"
    assert f.view("health", line, refresh=False) == line


def test_a_difference_from_the_server_of_before_is_not_kept(setup):
    """The pair was changed while "the two servers differ" was open. Until
    the first look at the new one it stayed, with the old one's address."""
    from smartdns_dash import alerts as alertmod
    from smartdns_dash.state import AppState
    dash = AppState(setup)

    def differs(name):
        return alertmod.Finding(
            "peer:diverged", "peer", "warning", name,
            {"en": f"{name} has another list", "fa": f"{name} لیست دیگر"})
    alertmod.reconcile(dash.store, [differs(OLD)])
    assert "peer:diverged" not in json.dumps(dash.overview())
    # The one it still is stays until somebody has looked again...
    alertmod.reconcile(dash.store, [])
    alertmod.reconcile(dash.store, [differs(setup.peer_name)])
    assert "peer:diverged" in json.dumps(dash.overview())
    dash.store.close()


# --------------------------------------------------------------------------
# what the read-only account sends comes back as it was
# --------------------------------------------------------------------------

def _asks(c, dig, value: str) -> dict[str, str]:
    """Everything this account can send a value with, and the answers, the
    value itself written VALUE and without what differs between any two."""
    from smartdns_dash import probe
    is_ip = value.replace(".", "").isdigit() or ":" in value

    def resolve(name, resolver, timeout=3.0, port=0):
        return {"addresses": [value] if is_ip else [], "error": None,
                "resolver": resolver}
    probe.resolve_via, real = resolve, probe.resolve_via
    # A name of the caller's choice points where the caller wants it to.
    dig.answers = {("points.example.org", "A"): [value],
                   ("points.example.org", "HTTPS"): [f"1 {value}. alpn=h2"]}
    c.app.state.dash.after_change()     # nothing is remembered of before
    out = {}

    def ask(what, method, path, **kw):
        r = getattr(c, method)(path, headers=c.h, **kw)
        out[what] = f"{r.status_code} {r.text}"
    try:
        ask("lookup", "get", "/api/lookup", params={"name": value})
        ask("lookup of what points to it", "get", "/api/lookup",
            params={"name": "points.example.org"})
        ask("lookup's resolver", "get", "/api/lookup",
            params={"name": "a.example.org", "resolver": value})
        ask("probe", "post", "/api/probe", json={"domain": value})
        ask("probe of what points to it", "post", "/api/probe",
            json={"domain": "points.example.org"})
        ask("probe's resolver", "post", "/api/probe",
            json={"domain": "a.example.org", "resolver": value})
        ask("pasted", "post", "/api/peer/paste",
            json={"text": f"a.example\n{value}\n{value} b.example\n"})
        ask("pasted name", "post", "/api/peer/paste",
            json={"text": "a.example", "peer_name": f"x {value}"})
        ask("client", "get", f"/api/client/{value}")
        ask("triage", "get", "/api/triage", params={"client_ip": value})
        ask("traffic", "get", "/api/traffic", params={"client_ip": value})
        ask("watch", "post", "/api/watch", json={"client_ip": value})
        ask("watched", "get", "/api/watch")
        # As the live stream has it: made anew for each status.
        dash = c.app.state.dash
        dash.status_cache = dash._status_once()
        ask("status", "get", "/api/status")
        ask("watch nothing", "post", "/api/watch", json={"client_ip": ""})
        dash.status_cache = dash._status_once()
        ask("feed", "get", "/api/feed", params={"sni": value})
        ask("feed of a client", "get", "/api/feed",
            params={"client_ip": value})
        ask("registry", "get", "/api/registry", params={"contains": value})
        ask("audit by whom", "get", "/api/audit", params={"who": value})
        ask("audit of what", "get", "/api/audit", params={"action": value})
        ask("backup", "get", "/api/backups/diff", params={"name": value})
        ask("log", "get", f"/api/logs/{value}")
        ask("not theirs", "get", f"/api/activity/jobs/{value}")
        ask("last stop", "get", f"/api/services/{value}/last-stop")
        ask("refused change", "post", "/api/domains/preview",
            json={"action": "add", "domain": value})
        ask("audit", "get", "/api/audit", params={
            "who": "viewer", "limit": 5})
    finally:
        probe.resolve_via = real

    def same(text: str) -> str:
        text = re.sub(re.escape(value), "VALUE", text, flags=re.I)
        text = re.sub(r'"(id|ts|age_s|ms|seq|mtime|first_ts|since|hours'
                      r'|bytes|rows|updated|audit|uptime_s)":\s*[-\d.e]+',
                      r'"\1":0', text)
        # Of the text that was sent, and so another for each.
        text = re.sub(r'"their_sha256":"\w+"', "", text)
        return re.sub(r"(?<![\d.])\d{9,}\.\d+", "0", text)
    return {k: same(v) for k, v in out.items()}


@pytest.fixture
def asking(no_alerts, setup, deployment, stub_dig, monkeypatch):
    """The read-only account, on a server where a probe finds something on the
    addresses of the two servers and nobody else answers. `reached`: where a
    connection was made to. Two answers, one after the other, are compared."""
    from fastapi.testclient import TestClient

    from smartdns_dash import probe
    from smartdns_dash.app import create_app
    setup.probe_enabled = True
    setup.probe_timeout = 0.05
    reached = []

    def connection(address, timeout=None, **kw):
        reached.append(address)
        if address[0] in SERVERS:
            a, b = socket.socketpair()
            b.close()
            return a
        time.sleep(timeout)
        raise TimeoutError("timed out")
    # Of the module's own, not of everybody's.
    monkeypatch.setattr(probe, "socket", types.SimpleNamespace(**{
        **vars(socket), "create_connection": connection}))
    with TestClient(create_app(setup)) as c:
        c.reached = reached
        dash = c.app.state.dash
        monkeypatch.setattr(dash.console, "run", lambda *a, **k: "")
        _signed_in(c, "viewer", deployment.viewer_password)
        yield c


@pytest.mark.parametrize("withheld, other", [
    ("203.0.113.99", "203.0.113.98"),           # on the allow-list
    ("192.0.2.202", "192.0.2.212"),             # the trusted proxy
    ("2001:db8:5::9", "2001:db8:5::8"),
    ("fw.example.net", "fx.example.net")])
def test_no_answer_tells_a_withheld_value_from_another(
        asking, setup, stub_dig, withheld, other):
    """A viewer may send any value with any request. Were the
    answer another one for a value that is withheld, it could ask for them
    one by one."""
    setup.allow_ips = [*setup.allow_ips, "2001:db8:5::9", "fw.example.net"]
    assert withheld in asking.app.state.seen.values()
    a, b = (_asks(asking, stub_dig, v) for v in (withheld, other))
    told = {}
    for k in a:
        if a[k] != b[k]:
            n = len(os.path.commonprefix([a[k], b[k]]))
            told[k] = (a[k][max(0, n - 60):n + 60], b[k][max(0, n - 60):n + 60])
    assert told == {}, "\n".join(f"{k}: {v}" for k, v in told.items())
    # It was asked something, and the value came back as it was sent.
    assert "VALUE" in a["pasted name"]
    if ":" not in withheld:
        assert "VALUE" in a["pasted"]
        assert a["lookup"].startswith("200") and "VALUE" in a["lookup"]
        assert a["probe"].startswith("200") and "VALUE" in a["probe"]
        assert "VALUE" in a["audit"]
    if withheld[0].isdigit():
        assert "VALUE" in a["watched"] and "VALUE" in a["client"]
        assert "VALUE" in a["status"]


def _points_to(monkeypatch, *addresses):
    from smartdns_dash import probe
    monkeypatch.setattr(probe, "resolve_via", lambda name, resolver, **k: {
        "addresses": list(addresses), "error": None, "resolver": resolver})


def _probed(c):
    t0 = time.monotonic()
    r = c.post("/api/probe", headers=c.h, json={"domain": "points.example.org"})
    assert r.status_code == 200, r.text
    return r.json(), time.monotonic() - t0


@pytest.mark.parametrize("address", [
    "192.0.2.61", "192.0.2.46", "192.0.2.66", "203.0.113.67"])
def test_a_probe_does_not_look_at_the_servers_from_the_inside(
        asking, setup, monkeypatch, address):
    """It reads like a host that answers on no port, and takes as long."""
    setup.probe_timeout = 0.2
    # An address of the internet, as these stand for.
    from smartdns_dash import probe
    assert probe._public(address)
    _points_to(monkeypatch, "198.51.100.77")
    other, _ = _probed(asking)
    assert {a[0] for a in asking.reached} == {"198.51.100.77"}
    assert len(asking.reached) == 2 + len(probe.EXTRA_PORTS)
    asking.reached.clear()
    _points_to(monkeypatch, address)
    ours, took = _probed(asking)
    assert asking.reached == []

    def alike(d, address):
        checks = [d["tls"], d["http"], *d["ports"]]
        assert all(x.pop("ms") >= 190 for x in checks)
        d.pop("ts")
        return json.dumps(d).replace(address, "ADDRESS")
    assert alike(ours, address) == alike(other, "198.51.100.77")
    assert ours["tls"]["error"] == "timed out" and ours["proxyable"] is False
    # Ten checks, six at a time.
    assert took >= 0.38
    rows = asking.get("/api/audit", params={"action": "probe"}).json()
    a, b = rows["entries"][:2]
    assert {**a, "id": 0, "ts": 0} == {**b, "id": 0, "ts": 0}


def test_a_probe_knows_the_other_server_by_its_name_too(
        asking, setup, monkeypatch):
    setup.peer_host = "peerhost9.example.net"
    asked = []

    def named(host, *a, **k):
        asked.append(host)
        return [(socket.AF_INET, 1, 6, "", ("192.0.2.166", 0))]
    monkeypatch.setattr(socket, "getaddrinfo", named)
    _points_to(monkeypatch, "192.0.2.166")
    _probed(asking)
    assert asked == ["peerhost9.example.net"] and asking.reached == []


def test_the_operator_s_probe_is_as_before(client, cfg, monkeypatch):
    from smartdns_dash import config as configmod
    from smartdns_dash import probe
    monkeypatch.setattr(configmod, "local_addresses", lambda: list(MINE))
    cfg.probe_enabled = True
    seen = []
    monkeypatch.setattr(probe, "tcp_connect", lambda host, port, t=0: (
        seen.append(host), {"port": port, "open": True, "ms": 1,
                            "error": None})[1])
    for name in ("tls_with_sni", "http_with_host"):
        monkeypatch.setattr(probe, name, lambda *a, **k: {
            "ok": False, "error": "refused"})
    _points_to(monkeypatch, MINE[0])
    got, _ = _probed(client)
    assert seen == [] and "this deployment's own address" in \
        got["verdict"]["en"]
    _points_to(monkeypatch, "192.0.2.66")
    got, _ = _probed(client)
    assert set(seen) == {"192.0.2.66"} and all(p["open"] for p in got["ports"])


INTERNAL = ["192.0.2.61", "192.0.2.161", "10.1.2.3", "172.16.4.5",
            "192.168.7.8", "100.64.7.7", "169.254.1.2", "127.0.0.5",
            "fe80::61", "fd00::7", "fec0::7", "::ffff:10.1.2.3",
            "2001:db8::61"]


@pytest.mark.parametrize("address", INTERNAL)
@pytest.mark.parametrize("name", ["me.lan", "sg.msdkfaas.com"])
def test_an_internal_address_in_the_dns_is_never_shown(
        asking, stub_dig, monkeypatch, name, address):
    """Whether it is ours or not: that would be the answer to "is it?". A
    name of the allow-list or any other."""
    qtype = "AAAA" if ":" in address else "A"
    stub_dig.answers = {
        (name, qtype): ["alias.example.org.", address, PUBLIC],
        (name, "HTTPS"): [f"1 . alpn=h2 ipv4hint={address},{PUBLIC}",
                          "\\# 4 0A010203"]}
    r = asking.get("/api/lookup", params={"name": name})
    # The resolver that was asked is this server's own, and shown.
    got = r.json()
    assert got.pop("resolver") == "192.0.2.61"
    assert {a.pop("server") for a in got["dig"].values()} == {"192.0.2.61"}
    # Of a name on the list it says so when it leads to this server.
    ours = got.pop("spoofed_to")
    assert set(ours) <= {PUBLIC, "192.0.2.61"}
    assert name == "sg.msdkfaas.com" or set(ours) <= {PUBLIC}
    assert address not in json.dumps(got) and "0A010203" not in r.text
    # How many there are, and the address clients are sent to, as they were.
    dig = r.json()["dig"]
    assert dig[qtype]["answers"] == ["alias.example.org.", "•••", PUBLIC]
    assert dig["HTTPS"]["answers"] == [
        f"1 . alpn=h2 ipv4hint=•••,{PUBLIC}", "•••"]
    if ":" not in address:
        _points_to(monkeypatch, address)
        asked = asking.post("/api/probe", headers=asking.h,
                            json={"domain": name})
        assert asked.status_code == 200 and address not in asked.text


@pytest.mark.parametrize("address", ["8.8.4.4", "2001:4860:4860::8844"])
def test_an_address_of_the_internet_is_shown_as_it_is(
        asking, stub_dig, address):
    """Nothing is connected to: a well-known resolver, only as a text."""
    qtype = "AAAA" if ":" in address else "A"
    stub_dig.answers = {("me.lan", qtype): [address],
                        ("me.lan", "HTTPS"): [f"1 {address} alpn=h2"]}
    dig = asking.get("/api/lookup", params={"name": "me.lan"}).json()["dig"]
    assert dig[qtype]["answers"] == [address]
    assert dig["HTTPS"]["answers"] == [f"1 {address} alpn=h2"]


def test_the_operator_sees_internal_addresses(client, stub_dig):
    stub_dig.answers = {("me.lan", "A"): INTERNAL[:8]}
    got = client.get("/api/lookup", params={"name": "me.lan"}).json()
    assert got["dig"]["A"]["answers"] == INTERNAL[:8]


def test_rows_of_an_admin_who_had_this_name_before(asking):
    """What a row says of who may come in is left out whoever is written
    there."""
    store = asking.app.state.dash.store
    for action, target in (
            ("settings:access", "allow_ips"), ("firewall", "allow 192.0.2.79"),
            ("settings:peer-pair", "x"), ("reconfigure", "192.0.2.79"),
            ("probe", "a.example.org")):
        store.audit("viewer", action, "applied", target,
                    detail="" if target == "x" else "192.0.2.79",
                    diff="-[server] allow_ips = 100.64.7.7\n"
                    "+[server] allow_ips = 100.64.7.8")
    r = asking.get("/api/audit", params={"who": "viewer", "limit": 5})
    rows = r.json()["entries"]
    assert len(rows) == 5 and "192.0.2." not in r.text
    assert "100.64.7." not in r.text
    # What a viewer does they still read, and what they were refused.
    _asked = asking.post("/api/domains/preview", headers=asking.h, json={})
    assert _asked.status_code == 403
    first = asking.get("/api/audit", params={"limit": 1}).json()["entries"][0]
    assert (first["action"], first["detail"]) == (
        "domains/preview", "read-only account")
    assert next(e for e in rows if e["action"] == "probe")["target"] == \
        "a.example.org"


def test_what_another_viewer_looked_up_is_shown_as_well(asking):
    people = asking.app.state.users
    people.add("view2", "another-password", "viewer")
    asking.app.state.dash.store.audit(
        "view2", "probe", "ok", "203.0.113.99", detail="at 192.168.7.8")
    row, = asking.get("/api/audit", params={
        "who": "view2"}).json()["entries"]
    assert (row["target"], row["detail"]) == ("203.0.113.99", "at •••")


def test_who_else_may_sign_in_is_not_shown(asking):
    """Neither the names, nor the roles, nor who is disabled."""
    app = asking.app
    app.state.users.add("nightowl", "another-password", "admin")
    app.state.users.add("view2", "another-password", "viewer")
    for name, outcome, said in (
            ("nightowl", "ok", "operator"),
            ("nightowl", "failed", "this user is disabled"),
            ("?", "failed", "unknown user name"), ("view2", "ok", "viewer")):
        app.state.dash.store.audit(name, "login", outcome, detail=said)
    app.state.dash.store.audit("nightowl", "logout", "ok")
    for q in ({"action": "login"}, {"action": "logout"}, {}):
        r = asking.get("/api/audit", params={"limit": 1000, **q})
        assert "nightowl" not in r.text and "disabled" not in r.text
        assert all(e["detail"] == "" for e in r.json()["entries"]
                   if e["action"] == "login")
    # Since 1.10.1 neither another viewer; its own sign-ins say its name.
    assert "view2" not in asking.get("/api/audit").text
    app.state.dash.store.audit("viewer", "login", "ok", detail="viewer")
    own = [e for e in asking.get("/api/audit", params={
        "action": "login"}).json()["entries"] if e["actor"] == "viewer"]
    assert own


def test_the_audit_log_does_not_say_which_hidden_names_there_are(asking):
    """Asked for by name, a hidden one gives what an invented one gives."""
    store = asking.app.state.dash.store
    asking.app.state.users.add("nightowl", "another-password", "admin")
    asking.app.state.users.add("view2", "another-password", "viewer")
    for name in ("nightowl", "view2"):
        store.audit(name, "login", "ok")
        store.audit(name, "login", "failed", detail="this user is disabled")

    def rows(**q):
        return asking.get("/api/audit", params=q).json()["entries"]
    for name in ("nightowl", "view2", "nobody-at-all"):
        assert rows(who=name) == [] == rows(who=name, action="login")
    # Whoever changed something is named, and can be asked for.
    store.audit("nightowl", "add", "applied", "one.example")
    store.audit("nightowl", "add", "applied", "two.example")
    assert [e["target"] for e in rows(who=" nightowl ")] == [
        "two.example", "one.example"]
    assert [e["target"] for e in rows(who="nightowl", limit=1)] == [
        "two.example"]


def test_a_lockout_does_not_say_whether_there_is_such_a_name(asking):
    store = asking.app.state.dash.store
    for whose in (" for this account", " for this name", ""):
        store.audit("?", "login", "refused", detail="too many failed attempts"
                    f"{whose} (more from this address in the next minute are "
                    "not written down)")
    rows = asking.get("/api/audit", params={"action": "login"}).json()[
        "entries"]
    assert {e["detail"] for e in rows if e["outcome"] == "refused"} == {
        "too many failed attempts"}


def test_of_the_firewalls_warnings_a_viewer_gets_the_number(asking):
    from smartdns_dash.i18n import M
    asking.app.state.dash.firewall_report = {
        "ts": 1.0, "failed": [], "warnings": [M(
            "Rule 4 of ufw keeps 198.51.100.77 away", "x 198.51.100.77")]}
    got = asking.get("/api/settings")
    assert "198.51.100.77" not in got.text
    fw = got.json()["firewall"]
    assert (fw["warnings"], fw["warnings_withheld"]) == ([], 1)


def test_every_action_of_its_own_is_one_this_account_can_do(asking):
    """Written down by what it really does, one after the other."""
    from smartdns_dash import viewer
    before = {e["id"] for e in asking.app.state.dash.store.audit_log(1000)}
    asking.post("/api/health/run", headers=asking.h, json={})
    asking.post("/api/probe", headers=asking.h, json={"domain": "-"})
    asking.post("/api/watch", headers=asking.h, json={"client_ip": 5})
    asking.post("/api/peer/paste", headers=asking.h, json={"text": 5})
    asking.get("/api/activity/jobs/1")
    asking.post("/logout", headers=asking.h)
    rows = [e for e in asking.app.state.dash.store.audit_log(1000)
            if e["id"] not in before]
    assert {e["actor"] for e in rows} == {"viewer"}
    assert {e["action"] for e in rows} | {"login"} == viewer.OWN_ACTIONS


def test_many_pasted_addresses_come_back_as_they_were(asking):
    import ipaddress
    sent = sorted(str(a) for net in ("192.0.2.0/24", "198.51.100.0/24",
                                     "203.0.113.0/24")
                  for a in ipaddress.ip_network(net))
    r = asking.post("/api/peer/paste", headers=asking.h,
                    json={"text": "\n".join(sent)}).json()
    assert r["only_theirs"] == sent and r["their_count"] == len(sent)


def test_what_is_withheld_is_hidden_also_beside_the_same_value_sent(
        asking, setup, stub_dig, monkeypatch):
    """By its place in the answer, not by its value."""
    from smartdns_dash.sources import dnsdist as dd
    monkeypatch.setattr(dd, "dig", lambda name, server, qtype="A", **k: {
        "error": "refused by 203.0.113.99", "server": server,
        "qtype": qtype, "answers": []})
    with open(setup.domains, "a") as fh:
        fh.write("203.0.113.99\n")
    r = asking.get("/api/lookup", params={"name": "203.0.113.99"}).json()
    assert r["name"] == r["matched_suffix"] == "203.0.113.99"
    assert r["dig"]["A"]["server"] == r["resolver"] == "192.0.2.61"
    assert "203.0.113.99" not in json.dumps([r["dig"], r["warnings"]])
    # A name of a server that nobody sent, and the names of the two.
    r = asking.post("/api/peer/paste", headers=asking.h, json={
        "text": "203.0.113.99\n192.0.2.66"}).json()
    # The list itself is the one that every user sees, as they see it.
    listed = {e["suffix"] for e in asking.get("/api/domains").json()["entries"]}
    assert set(r["only_mine"]) == listed - {"203.0.113.99"}
    assert r["both"] == ["203.0.113.99"]


def test_what_a_client_asked_for_is_shown_as_it_is(setup):
    """A client may ask for a name of the allow-list: it would tell."""
    from smartdns_dash import viewer
    setup.allow_ips = [*setup.allow_ips, "peerhost8.example.net"]
    f = viewer.Filter(setup)
    f.refresh()
    assert "peerhost8.example.net" in f.values()
    asked = {"client_ip": CLIENT, "proxied": [], "unproxied": [
        {"name": "peerhost8.example.net", "matched_suffix": None}],
        "error": "cannot connect to 192.0.2.202:5199"}
    for kind, data in (("unproxied", asked),
                       ("watch", {"client_ip": CLIENT, "cache": asked}),
                       ("client", {"proxy_rows": [], "grepq": asked})):
        said = json.dumps(f.view(kind, data, refresh=False))
        assert "peerhost8.example.net" in said and "192.0.2.202" not in said
    assert f.view("overview", {"failing": [
        {"sni": "peerhost8.example.net"}]}, refresh=False) == {
            "failing": [{"sni": "peerhost8.example.net"}]}


# --------------------------------------------------------------------------
# 1.11.0
# --------------------------------------------------------------------------

def test_the_name_of_a_token_is_not_in_the_audit_log(asking):
    asking.app.state.dash.store.audit(
        "api:billing-of-acme", "token:use", "refused", "billing-of-acme",
        actor_ip="192.0.2.9", detail="expired")
    got = asking.get("/api/audit")
    assert "billing" not in got.text
    row, = [e for e in got.json()["entries"] if e["action"] == "token:use"]
    assert (row["actor"], row["withheld"]) == ("api:?", True)
    # And asked for by name it is as good as an invented one.
    for name in ("api:billing-of-acme", "api:nobody"):
        assert asking.get("/api/audit", params={
            "who": name}).json()["entries"] == [], name


def test_who_may_come_in_is_not_told_by_a_comment_in_the_list(
        asking, deployment):
    text = ("# @group two\nin.example.com  # for 203.0.113.99\n# @endgroup\n"
            "# DISABLED via dashboard 2026-01-12 21:04:10 - x | "
            "off.example.com  # of 198.51.100.0/25\n203.0.113.99 no name\n")
    deployment.domains.write_text(text)
    deployment.backups.mkdir(exist_ok=True)
    (deployment.backups / "domains.txt.1").write_text("old.example.com\n")
    for path in ("/api/domains", "/api/groups",
                 "/api/backups/diff?name=domains.txt.1"):
        r = asking.get(path)
        assert r.status_code == 200 and "example.com" in r.text, path
        assert "203.0.113.99" not in r.text, path
        assert "198.51.100.0/25" not in r.text, path
    e, = asking.get("/api/domains").json()["entries"]
    assert (e["suffix"], e["comment"], e["group"]) == (
        "in.example.com", "for •••", "two")
    # An admin reads what is there.
    asking.cookies.clear()
    asking.post("/login", data={"username": "admin",
                                "password": deployment.password})
    assert "203.0.113.99" in asking.get("/api/domains").text


def test_nor_by_the_reason_of_planned_work_to_the_logs_user(asking):
    app = asking.app
    app.state.dash.planned.begin(30, "work from 203.0.113.99", "admin")
    app.state.users.add("nora", "a-long-enough-password", "logs")
    asking.cookies.clear()
    asking.post("/login", data={"username": "nora",
                                "password": "a-long-enough-password"})
    got = asking.get("/api/activity/header").json()
    assert got["planned"]["reason"] == "work from •••"
