"""The local demo: the real app against a simulated server.

These start the demo's own pieces - traffic writer, stand-in programs, fake
update script - and read the result through the app, so they fail if either
side drifts from the formats in docs/DATA-FORMATS.md.
"""

from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import re
import signal
import socket
import subprocess
import sys
import urllib.error
import urllib.request

import pytest

from smartdns_dash import __version__, report, update
from smartdns_dash.config import load
from smartdns_dash.demo import runner, stubs, world
from smartdns_dash.sources import sniproxy_log

DOCUMENTATION = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]


@pytest.fixture
def demo(monkeypatch):
    d = runner.Demo(port=19460, clients=3, rate=60, days=1)
    for name, value in d.environ().items():
        monkeypatch.setenv(name, value)
    d.start()
    yield d
    d.stop()


@pytest.fixture
def demo_client(demo):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    with TestClient(create_app(load(demo.config))) as c:
        c.post("/login", data={"username": runner.USER,
                               "password": runner.PASSWORD})
        c.h = {"X-CSRF-Token": re.search(
            r'data-csrf="([^"]+)"', c.get("/").text).group(1)}
        yield c


def test_new_connections_keep_arriving_in_the_feed(demo_client, wait_for):
    def last_seq():
        rows = demo_client.get("/api/feed").json()["rows"]
        return rows[-1]["seq"] if rows else 0

    first = last_seq()
    assert first > 0, "the feed should open populated"
    assert wait_for(lambda: last_seq() > first), "no new connections arrived"


def test_the_network_goes_on_like_the_seeded_week(monkeypatch):
    clock = [1_790_000_000.0]
    monkeypatch.setattr(world.time, "time", lambda: clock[0])
    cards = world.NetworkCards()
    assert cards.read() == (0, 0)
    clock[0] += 60
    load = world._daily_curve(clock[0])
    for got, usual in zip(cards.read(), (world.NET_RX, world.NET_TX),
                          strict=True):
        assert 0.69 * usual * load <= got / 60 <= 1.41 * usual * load


def test_every_access_log_line_is_understood_by_the_app(demo):
    for rel in ("log/https_access.log", "log/http_access.log"):
        with open(demo.path(rel)) as fh:
            lines = fh.read().splitlines()
        assert lines, rel
        # The last line may still be being written.
        bad = [x for x in lines[:-1] if sniproxy_log.parse_line(x) is None]
        assert bad == []


def test_the_console_separates_proxied_from_unproxied_names(demo_client):
    got = demo_client.post("/api/watch", headers=demo_client.h,
                           json={"client_ip": world.client_ip(0)}).json()
    assert got["cache"]["error"] is None
    unproxied = {e["name"] for e in got["cache"]["unproxied"]}
    proxied = {e["name"] for e in got["cache"]["proxied"]}
    assert unproxied and unproxied <= {h for h, _, _ in world.UNLISTED}
    assert proxied and proxied <= {h for h, _, _ in world.HOSTS}


def test_history_panels_and_report_open_with_data(demo, demo_client):
    traffic = demo_client.get("/api/traffic", params={"hours": 24}).json()
    assert traffic["series"] and traffic["top_clients"] and traffic["top_snis"]
    assert demo_client.get("/api/events").json()["recent"]
    data = report.collect(demo.path("history.db"),
                          demo.path("etc/domains.txt"), days=1)
    assert data["total_conns"] > 0
    assert {g["label"] for g in data["groups"]} >= {"codm", "steam"}


def test_the_pretend_proxy_is_reported_healthy(demo_client, wait_for):
    st = wait_for(lambda: (lambda s: s if s.get("services") else None)(
        demo_client.get("/api/status").json()))
    assert [(s["unit"], s["healthy"]) for s in st["services"]] == [
        ("sniproxy", True)]
    assert st["staleness"]["stale"] is False
    assert st["dnsdist"]["problem"] is None


def test_a_confirmed_change_is_backed_up_and_starts_being_proxied(
        demo, demo_client, wait_for):
    name = "game.brawlstars.com"
    with open(demo.path("log/https_access.log")) as fh:
        assert name not in fh.read()

    def preview():
        return demo_client.post("/api/domains/preview", headers=demo_client.h,
                                json={"action": "add", "domain": name}).json()

    refused = demo_client.post("/api/domains/apply", headers=demo_client.h,
                               json={"token": preview()["token"],
                                     "confirm": "something else"})
    assert refused.status_code == 400
    assert not os.listdir(demo.path("backups"))

    done = demo_client.post("/api/domains/apply", headers=demo_client.h,
                            json={"token": preview()["token"],
                                  "confirm": name}).json()
    assert done["ok"] is True, done
    assert [s["name"] for s in done["steps"]] == [
        "backup", "write", "update-script"]
    assert len(os.listdir(demo.path("backups"))) == 1
    assert demo_client.get("/api/status").json()["staleness"]["stale"] is False

    def proxied_now():
        with open(demo.path("log/https_access.log")) as fh:
            return f"[{name}]" in fh.read()

    assert wait_for(proxied_now), "the added name never reached the proxy"


def test_a_change_reaches_the_pretend_peer_and_no_real_one(demo_client, demo):
    c = demo_client
    other = pathlib.Path(demo.root, "peer/etc/domains.txt")
    before = other.read_text()
    c.post("/api/settings/peer", headers=c.h, json={
        "enabled": True, "host": "192.0.2.9", "name": "x"})
    assert c.get("/api/peer/ready").json()["ok"] is False
    c.post("/api/settings/peer", headers=c.h, json={
        "enabled": True, "host": stubs.PEER_HOST, "name": "x"})
    ready = c.get("/api/peer/ready").json()
    assert ready["ok"] is True, ready
    plan = c.post("/api/domains/preview", headers=c.h, json={
        "action": "add", "domain": "both.example.net", "comment": ""}).json()
    r = c.post("/api/domains/apply-both", headers=c.h, json={
        "token": plan["token"], "confirm": "both.example.net"}).json()
    assert r["peer"]["ok"] and r["local"]["ok"], r
    assert "both.example.net" in other.read_text()
    assert "both.example.net" not in before


def test_an_update_in_the_demo_installs_nothing_and_says_so(
        demo_client, monkeypatch, wait_for):
    c = demo_client
    monkeypatch.setattr(update, "unavailable", lambda: None)
    new = c.get("/api/update").json()["latest"]
    r = c.post("/api/update/start", headers=c.h,
               json={"version": new, "confirm": new})
    assert r.json()["run"]["running"], r.text
    wait_for(lambda: not c.get("/api/update").json()["run"]["running"],
             timeout=30)
    run = c.get("/api/update").json()["run"]
    assert run["result"] == "rolled-back" and "demo" in run["error"]


@pytest.mark.parametrize("trouble", [False, True])
def test_every_health_check_has_something_to_say_in_the_demo(
        monkeypatch, trouble):
    from smartdns_dash import healthcenter, resources
    from smartdns_dash.sources import dnsdist
    from smartdns_dash.store import Store

    d = runner.Demo(port=19462, clients=3, rate=60, days=2, trouble=trouble)
    for name, value in d.environ().items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(dnsdist, "DNS_PORT", d.dns.port)
    d.start()
    cfg = load(d.config)
    store = Store(cfg.history_path)
    try:
        sampler = resources.Sampler(store)
        assert sampler.view(168)["series"]
        center = healthcenter.HealthCenter(cfg, store, sampler)
        assert center.run()
        levels = {r["id"]: r["level"] for r in center.current()}
    finally:
        store.close()
        d.stop()
    # These depend on the machine, or need a second run.
    for name in ("server", "dashboard", "sniproxy"):
        del levels[name]
    wrong = {name for name, level in levels.items() if level != "ok"}
    assert wrong == ({"services", "dns", "relay", "timers", "unbound", "exit",
                      "kernel", "ping", "warnings"} if trouble else set())


def test_only_documentation_and_private_addresses_are_used(demo):
    text = ""
    for rel in ("log/https_access.log", "run/ring.jsonl", "etc/dnsdist.conf"):
        with open(demo.path(rel)) as fh:
            text += fh.read()
    found = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
    assert found
    outside = [a for a in found if not any(
        ipaddress.ip_address(a) in net for net in DOCUMENTATION)]
    assert outside == []


def test_nothing_on_a_page_says_which_machine_the_demo_runs_on(wait_for):
    """So that a screenshot of it can be shown to anybody."""
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    real = "a-real-server"
    p = subprocess.Popen(
        [sys.executable, "-c", "import socket, sys\n"
         f"socket.gethostname = lambda: {real!r}\n"
         "from smartdns_dash.__main__ import main\n"
         f"sys.exit(main(['demo', '--port', '{port}']))"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
    base = f"http://127.0.0.1:{port}"

    def get(path, data=None):
        try:
            return web.open(base + path, data, timeout=10).read().decode()
        except OSError:
            return ""
    try:
        assert wait_for(lambda: get("/healthz"), 30)
        get("/login", f"username={runner.USER}&password="
            f"{runner.PASSWORD}".encode())
        shown = "".join(get(path) for path in (
            "/", "/api/settings", "/api/status", "/api/doctor", "/api/health"))
        assert '"copied":[]' in shown, "no warning about another machine"
        assert real not in shown.lower()
    finally:
        p.send_signal(signal.SIGTERM)
        p.wait(20)


def test_trouble_mode_fails_enough_connections_to_raise_an_incident(tmp_path):
    (tmp_path / "generated").write_text("codmwest.com\nmsdkfaas.com\n")
    paths = {k: str(tmp_path / k) for k in ("https", "http", "ring",
                                            "generated")}

    def failed_share(trouble):
        w = world.World(paths, trouble=trouble, seed=1)
        rows = [sniproxy_log.parse_line(w.access_line(
            1_700_000_000, "10.0.0.2", "cdn.codmwest.com", 1000))
            for _ in range(500)]
        return sum(r["problem"] for r in rows) / len(rows)

    assert failed_share(False) < 0.25 < failed_share(True)


def test_the_stand_in_programs_refuse_what_the_demo_does_not_simulate(
        demo, tmp_path):
    def call(*args):
        return subprocess.run([demo.path(f"bin/{args[0]}"), *args[1:]],
                              capture_output=True, text=True, timeout=20)

    assert call("systemctl", "restart", "sniproxy").returncode != 0
    assert call("setup-udp-relay.sh").returncode != 0
    assert call("unbound-control", "reload").returncode != 0
    assert call("curl", "https://example.com").returncode != 0
    conf = tmp_path / "client.conf"
    conf.write_text('setKey("wrong")\n')
    wrong_key = call("dnsdist", "-c", "127.0.0.1:5199", "-C", str(conf),
                     "-e", "showServers()")
    assert wrong_key.returncode != 0
    assert wrong_key.stdout == ""


def test_stopping_removes_every_file_and_the_pretend_proxy():
    d = runner.Demo(port=19461, clients=1, rate=10, days=1)
    d.start()
    proxy = d._proxy
    assert proxy.poll() is None
    d.stop()
    assert proxy.poll() is not None
    assert not os.path.exists(d.root)


# The demo, with the signal in the moment between the stream's look at its empty
# queue and its waiting on it. What the signal's handler puts there itself wakes
# nobody, and the stream looks again only after 15 seconds.
BETWEEN = """
import runpy, signal, sys
from smartdns_dash import state
real = state._Stream._get_loop
def looked(self):
    state._Stream._get_loop = real
    signal.raise_signal(signal.SIGTERM)
    return real(self)
state._Stream._get_loop = looked
sys.argv[0] = "smartdns_dash"
runpy.run_module("smartdns_dash", run_name="__main__")
"""


@pytest.mark.parametrize("start", [["-m", "smartdns_dash"], ["-c", BETWEEN]],
                         ids=["any-time", "about-to-wait"])
def test_one_signal_stops_the_server_while_a_page_is_open(wait_for, start):
    """The live stream never ends by itself, so a browser tab left open used
    to keep the process alive until systemd killed it."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [sys.executable, *start, "demo", "--port", str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def answers():
            try:
                return urllib.request.urlopen(base + "/login", timeout=2).status
            except (urllib.error.URLError, OSError):
                return None

        assert wait_for(answers, timeout=60) == 200
        browser = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor())
        browser.open(base + "/login", timeout=5, data=(
            f"username={runner.USER}&password={runner.PASSWORD}").encode())
        stream = browser.open(base + "/events", timeout=5)
        assert stream.readline() == b"event: hello\n"
        # Which version answers: an open page sees that it has changed.
        hello = json.loads(stream.readline().decode().split("data: ", 1)[1])
        assert hello["version"] == __version__

        if start[0] == "-m":            # the other one sends it itself
            proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=8) == 0
    finally:
        proc.kill()
        proc.wait()


def test_no_pretend_client_has_the_address_of_a_server():
    servers = {world.LOCAL_IP, world.SPOOF_IP, stubs.PEER_HOST,
               *world.UPSTREAMS, *world.EXIT_IPS.values()}
    shown = [world.client_ip(i) for i in range(240)]
    assert not servers & set(shown)
    assert len(set(shown)) == len(shown)


def test_the_changes_of_the_demo_show_most_kinds_of_a_row(demo_client):
    rows = demo_client.get("/api/audit?limit=300").json()["entries"]
    kinds = {(r["action"], r["outcome"]) for r in rows}
    assert {("logs:search", "applied"), ("logs:export", "applied"),
            ("login", "failed"), ("add", "refused"),
            ("settings:access", "reverted")} <= kinds
    asked = [r["target"] for r in rows if r["action"] == "logs:search"]
    assert any(t.startswith("complaint ip=") for t in asked)
