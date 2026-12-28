"""What a page load costs the server: answers that start a process are kept
a few seconds and shared, nothing reads the history on the event loop, and
nothing is fetched that no page shows."""

from __future__ import annotations

import asyncio
import threading
import time
import urllib.request

import pytest

# --------------------------------------------------------------------------
# a few seconds of an answer
# --------------------------------------------------------------------------


def test_an_answer_is_shared_for_a_few_seconds(monkeypatch):
    from smartdns_dash import shortcache
    clock = [100.0]
    monkeypatch.setattr(shortcache.time, "monotonic", lambda: clock[0])
    r = shortcache.Recent(5)
    calls = []
    for _ in range(10):
        assert r.get("k", lambda: calls.append(1) or len(calls)) == 1
    clock[0] += 5.1
    assert r.get("k", lambda: calls.append(1) or len(calls)) == 2
    assert r.get("other", lambda: "x") == "x"
    assert len(calls) == 2


def test_an_answer_that_took_long_is_kept_longer(monkeypatch):
    from smartdns_dash import shortcache
    clock = [100.0]
    monkeypatch.setattr(shortcache.time, "monotonic", lambda: clock[0])
    r = shortcache.Recent(20, slow=100)
    calls = []

    def takes(seconds):
        def work():
            clock[0] += seconds
            calls.append(1)
        return work
    for key, seconds, kept in (("quick", 0.01, 20), ("slow", 0.4, 40),
                               ("very", 9, 60)):
        calls.clear()
        r.get(key, takes(seconds))
        clock[0] += kept - 0.1
        r.get(key, takes(seconds))
        assert len(calls) == 1, key
        clock[0] += 0.2
        r.get(key, takes(seconds))
        assert len(calls) == 2, key


def test_callers_at_the_same_time_wait_for_one_answer():
    from smartdns_dash import shortcache
    r = shortcache.Recent(5)
    started = threading.Event()
    calls = []

    def slow():
        calls.append(1)
        started.set()
        time.sleep(0.3)
        return "answer"
    got = []
    threads = [threading.Thread(target=lambda: got.append(r.get("k", slow)))
               for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert got == ["answer"] * 12 and len(calls) == 1


def test_a_failure_is_not_kept_and_the_size_is_bounded():
    from smartdns_dash import shortcache
    r = shortcache.Recent(5, most=3)

    def boom():
        raise OSError("no")
    with pytest.raises(OSError):
        r.get("k", boom)
    assert r.get("k", lambda: 1) == 1
    for i in range(10):
        r.get(i, lambda i=i: i)
    assert len(r._got) <= 3


# --------------------------------------------------------------------------
# the routes the read-only account can call
# --------------------------------------------------------------------------

def _counter(monkeypatch, obj, name, value=None):
    calls = []
    real = getattr(obj, name)

    def fake(*a, **k):
        calls.append(a)
        return value(*a, **k) if callable(value) else (
            real(*a, **k) if value is None else value)
    monkeypatch.setattr(obj, name, fake)
    return calls


def test_reloading_a_page_starts_a_process_once(viewer_client, cfg,
                                                monkeypatch, stub_dig):
    from smartdns_dash import firewall, preflight
    from smartdns_dash.sources import peer as peermod
    from smartdns_dash.sources import sysinfo
    state = viewer_client.app.state.dash
    ufw = _counter(monkeypatch, firewall, "status")
    doctor = _counter(monkeypatch, preflight, "run", {"ok": True})
    ssh = _counter(monkeypatch, peermod, "check_ssh", (False, "refused"))
    journal = _counter(monkeypatch, sysinfo, "journal", "a line")
    grepq = _counter(monkeypatch, state, "grepq", lambda ip: {
        "client_ip": ip, "unproxied": [], "proxied": [], "rows": 0,
        "error": None, "ts": 1})
    dig = _counter(monkeypatch, stub_dig.__class__, "__call__")
    cfg.peer_enabled, cfg.peer_host = True, "192.0.2.2"
    for _ in range(10):
        for path in ("/api/settings", "/api/doctor", "/api/peer/probe",
                     "/api/logs/sniproxy", "/api/client/198.51.100.20",
                     "/api/lookup?name=example.com"):
            assert viewer_client.get(path).status_code == 200, path
    assert (len(ufw), len(doctor), len(ssh), len(journal), len(grepq),
            len(dig)) == (1, 1, 1, 1, 1, 3)


def test_a_change_of_the_firewall_rules_is_seen_at_once(client, monkeypatch):
    from smartdns_dash import firewall
    ufw = _counter(monkeypatch, firewall, "status")
    client.get("/api/settings")
    client.app.state.dash.firewall_report = {"ts": time.time()}
    client.get("/api/settings")
    assert len(ufw) == 2


# --------------------------------------------------------------------------
# the history is not written on the event loop
# --------------------------------------------------------------------------

def test_the_settings_write_their_audit_rows_off_the_event_loop(
        client, viewer_client):
    for c in (client, viewer_client):
        store = c.app.state.dash.store
        real, seen = store.audit, []

        def audit(*a, _real=real, _seen=seen, **k):
            try:
                asyncio.get_running_loop()
                _seen.append("loop")
            except RuntimeError:
                _seen.append("thread")
            return _real(*a, **k)
        store.audit = audit
        # Refused: a role that is none, and a write by the read-only account.
        c.post("/api/settings/health", headers=c.h, json={"role": "x"})
        c.post("/api/settings/health", headers={}, json={"role": "dns"})
        assert seen and set(seen) == {"thread"}, seen


# --------------------------------------------------------------------------
# dnsdist's stats: nothing shows them
# --------------------------------------------------------------------------

def test_the_status_poller_does_not_ask_dnsdist_for_its_stats(
        client, cfg, monkeypatch):
    asked = []
    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda req, *a, **k: asked.append(req))
    cfg.api_url = "http://127.0.0.1:8083"
    got = client.app.state.dash._status_once()
    assert asked == [] and "stats" not in got["dnsdist"]
    for path in ("/api/dnsdist/top", "/api/dnsdist/servers"):
        assert client.get(path).status_code == 404


# --------------------------------------------------------------------------
# two more that every account can call, and a change of the list (1.9.6)
# --------------------------------------------------------------------------

def test_a_client_and_the_other_list_are_asked_for_once(viewer_client, cfg,
                                                        monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    from smartdns_dash.sources import peer as peermod
    c, state = viewer_client, viewer_client.app.state.dash

    def answer(ip):
        time.sleep(0.2)
        return {"client_ip": ip, "unproxied": [], "proxied": [], "rows": 0,
                "error": None, "ts": 1}
    grepq = _counter(monkeypatch, state, "grepq", answer)
    cfg.peer_enabled, cfg.peer_host = True, "192.0.2.2"

    def watch(_):
        return c.post("/api/watch", headers=c.h, json={
            "client_ip": "198.51.100.20"})

    def diff(_):
        return c.get("/api/peer/diff")
    for fails in (False, True):
        def fetch(*a, fails=fails):
            time.sleep(0.2)
            if fails:
                raise peermod.PeerError("refused")
            return "example.com\n"
        ssh = _counter(monkeypatch, peermod, "fetch_via_ssh", fetch)
        state.after_change()
        with ThreadPoolExecutor(8) as pool:
            got = [r.status_code for r in pool.map(diff, range(8))]
        got += [diff(0).status_code for _ in range(4)]
        assert set(got) == {502 if fails else 200} and len(ssh) == 1
    with ThreadPoolExecutor(8) as pool:
        assert {r.status_code for r in pool.map(watch, range(8))} == {200}
    assert watch(0).json()["cache"]["client_ip"] == "198.51.100.20"
    assert c.get("/api/client/198.51.100.20").status_code == 200
    assert len(grepq) == 1


def test_an_answer_from_before_a_change_is_not_kept():
    from smartdns_dash import shortcache
    r = shortcache.Recent(60)
    assert r.get("k", lambda: "old") == "old"

    def changed_meanwhile():
        r.clear()
        return "old"
    r.clear()
    assert r.get("k", changed_meanwhile) == "old"   # whoever asked before
    assert r.get("k", lambda: "new") == "new"
    assert r.get("k", lambda: "newer") == "new"


def test_a_lookup_after_a_change_asks_the_resolver_again(client, deployment,
                                                         stub_dig):
    """dnsdist knew nothing of the name a moment ago, and that answer is not
    held against the new list; nor when the list was changed by hand."""
    name, ours = "dl.newgame.net", "203.0.113.7"

    def look():
        d = client.get("/api/lookup", params={"name": name}).json()
        return d["matched_suffix"], d["spoofed_now"], len(d["warnings"])
    assert look() == (None, False, 0)
    p = client.post("/api/domains/preview", headers=client.h, json={
        "action": "add", "domain": name}).json()
    # Asked while it is being written: the file is new, dnsdist is not.
    deployment.update_script.write_text("#!/bin/sh\nexit 0\n")
    from smartdns_dash.sources import domains as dom
    real = dom._put_in_place

    def writing(*a):
        got = real(*a)
        assert look()[:2] == (name, False)
        stub_dig.answers = {(name, "A"): [ours]}
        return got
    dom._put_in_place = writing
    try:
        r = client.post("/api/domains/apply", headers=client.h, json={
            "token": p["token"], "confirm": name}).json()
    finally:
        dom._put_in_place = real
    assert r["ok"], r
    assert look() == (name, True, 0)
    stub_dig.answers = {}
    deployment.domains.write_text("sg.msdkfaas.com\n")      # by hand
    assert look() == (None, False, 0)
