"""The tests of the games through this server (1.16.0). A stand-in for the
proxy listens here and writes its lines as sniproxy does; the DNS and the
destinations are stand-ins too, so nothing leaves this machine."""

from __future__ import annotations

import socket
import ssl
import subprocess
import threading
import time

import pytest

from smartdns_dash import checks, gametests, probe
from smartdns_dash.__main__ import main
from smartdns_dash.choices import Choices, Refused
from smartdns_dash.config import load
from smartdns_dash.sources import dnsdist
from smartdns_dash.sources import domains as dom
from smartdns_dash.sources import sniproxy_log as slog
from smartdns_dash.store import Store

LIST = """# @group racer
racer.example.com
# @endgroup
# @group shop
shop.example.org
# @endgroup
"""
NAME, OURS = "play.racer.example.com", "127.0.0.1"
FAR = "198.51.100.77"


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    at = tmp_path_factory.mktemp("cert")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-nodes", "-keyout", at / "key", "-out", at / "crt",
                    "-days", "2", "-subj", "/CN=racer.example.com"],
                   check=True, capture_output=True)
    return at


class Proxy:
    """`does`: "ok"; "no way" (it reaches no destination); "bad" (it does,
    and that one hangs up)."""

    def __init__(self, cert, log):
        self.does, self.log, self.clients = "ok", log, []
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert / "crt", cert / "key")
        self.sock = socket.create_server((OURS, 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, (ip, port) = self.sock.accept()
            except OSError:
                return
            self.clients.append(ip)
            does = self.does
            with conn:
                if does == "ok":
                    try:
                        with self.ctx.wrap_socket(conn, server_side=True) \
                                as tls:
                            assert tls.recv(100) == b"", "it sent something"
                    except OSError:
                        pass
                else:
                    conn.recv(2000)
            self.line(ip, port, "NONE" if does == "no way"
                      else f"{FAR}:443")

    def line(self, ip, port, origin=f"{FAR}:443", name=NAME):
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(self.log, "a") as fh:
            fh.write(f"{now} {ip}:{port} -> {OURS}:443 -> {origin} [{name}] "
                     "4363/4363 bytes tx 517/517 bytes rx 0.151 seconds\n")


@pytest.fixture
def world(site, cert, monkeypatch, tmp_path):
    """`site` with a list, a proxy and a DNS that answers `world.dns`."""
    with open(site.cfg.domains, "w") as fh:
        fh.write(LIST)
    log = tmp_path / "access.log"
    log.write_text("")
    site.proxy = Proxy(cert, str(log))
    site.dns = {"rcode": 0, "addresses": [OURS]}
    site.asked = []

    def ask(name, servers, port=0, timeout=4.0):
        site.asked.append(name)
        return site.dns
    monkeypatch.setattr(dnsdist, "ask", ask)
    monkeypatch.setattr(probe, "resolve_via", lambda *a, **k: {
        "addresses": [FAR], "error": None})
    monkeypatch.setattr(gametests.addresses, "local_addresses",
                        lambda: [OURS])
    monkeypatch.setattr(gametests.addresses, "is_local",
                        lambda a: a == OURS)
    monkeypatch.setattr(gametests, "LOG_S", 0.8)
    site.log_file = str(log)
    site.tail = slog.MultiTailer({"sni": str(log)})
    site.tail.read_new()
    yield site
    site.proxy.sock.close()


def once(world, kind="tls", port=None):
    """A run, while the dashboard follows the proxy's log."""
    stop, rows = threading.Event(), []

    def follow():
        while not stop.wait(0.05):
            rows.extend(world.tail.read_new())
    t = threading.Thread(target=follow)
    t.start()
    try:
        return gametests.run(
            gametests.Test("t", 0, "Racer", NAME, port or world.proxy.port,
                           kind, "racer"), ["dns"], [OURS], OURS, "resolver")
    finally:
        time.sleep(0.15)
        stop.set()
        t.join()
        assert rows == []               # nobody's traffic


# --------------------------------------------------------------------------
# one run, step by step
# --------------------------------------------------------------------------

def test_all_steps_and_how_long_each_took(world):
    got = once(world)
    assert (got.failed, got.why) == ("", None)
    assert None not in (got.dns, got.proxy, got.far)
    assert world.asked == [NAME]
    assert world.proxy.clients == [slog.TEST_CLIENT]    # one attempt


@pytest.mark.parametrize("dns, why", [
    ({"rcode": None, "addresses": []}, "no answer"),
    ({"rcode": 0, "addresses": [FAR]}, "go past the proxy"),
    ({"rcode": 3, "addresses": []}, "no address")])
def test_the_dns_step_fails(world, dns, why):
    world.dns = dns
    got = once(world)
    assert (got.failed, got.proxy, got.far) == ("dns", None, None)
    assert why in got.why["en"] and got.why["fa"]
    assert world.proxy.clients == []


def test_the_proxy_step_fails(world):
    with socket.create_server((OURS, 0)) as s:
        nobody = s.getsockname()[1]
    got = once(world, port=nobody)
    assert (got.failed, got.far, got.reached) == ("proxy", None, None)
    assert got.dns is not None and got.why["en"]


def test_the_destination_fails_and_the_log_says_how(world):
    world.proxy.does = "bad"
    got = once(world)
    assert (got.failed, got.reached) == ("far", True)
    world.proxy.does = "no way"
    got = once(world)
    assert (got.failed, got.reached) == ("far", False)
    # No line in time: not known.
    world.proxy.line = lambda *a: None
    assert once(world).reached is None


def test_a_tcp_test_goes_to_the_proxy_and_to_the_destination(
        world, monkeypatch):
    real, to = probe.tcp_connect, []

    def connect(host, port, *a):
        to.append(host)
        return real(host, port, *a) if host == OURS else {
            "open": world.far, "ms": 7, "error": None if world.far
            else "timed out"}
    monkeypatch.setattr(probe, "tcp_connect", connect)
    monkeypatch.setattr(probe, "_public", lambda a: True)
    world.far = True
    got = once(world, "tcp")
    assert (got.failed, got.far, to) == ("", 7, [OURS, FAR])
    world.far = False
    assert once(world, "tcp").failed == "far"
    # Never into a network behind this server.
    monkeypatch.undo()
    monkeypatch.setattr(dnsdist, "ask", lambda *a, **k: world.dns)
    monkeypatch.setattr(probe, "resolve_via", lambda *a, **k: {
        "addresses": ["192.168.1.1"], "error": None})
    got = gametests.run(gametests.Test(
        "t", 0, "R", NAME, world.proxy.port, "tcp", ""), [], [OURS], OURS,
        "resolver")
    assert (got.failed, got.far) == ("far", None)


# --------------------------------------------------------------------------
# no trace in the traffic
# --------------------------------------------------------------------------

def test_only_the_lines_of_a_test_are_dropped(world):
    world.proxy.line(slog.TEST_CLIENT, 1)
    world.proxy.line("127.0.0.1", 2)
    world.proxy.line("198.51.100.7", 3)
    tail = slog.MultiTailer({"sni": world.log_file})
    assert [r["client_ip"] for r in tail.backfill(10)] == [
        "127.0.0.1", "198.51.100.7"]
    assert [r["client_ip"] for r in tail.tailers[0].recent()] == [
        "127.0.0.1", "198.51.100.7"]
    assert [r["client_ip"] for r in world.tail.read_new()] == [
        "127.0.0.1", "198.51.100.7"]
    # A proxy that listens on [::] writes the same address in another form.
    world.proxy.line(f"[::ffff:{slog.TEST_CLIENT}]", 4)
    world.proxy.line("[::ffff:198.51.100.7]", 5)
    assert [r["client_ip"] for r in world.tail.read_new()] == [
        "::ffff:198.51.100.7"]
    assert 4 in slog.tested
    assert slog.TEST_CLIENT not in str(tail.backfill(10))
    # They are lines like any other: the log is not "unreadable".
    assert world.tail.stats()[0]["lines_unparsed"] == 0


# --------------------------------------------------------------------------
# what follows from several
# --------------------------------------------------------------------------

def G(ts, failed="", reached=None):
    return gametests.Got(ts, failed, 1.0, 1.0, 1.0, reached)


def test_two_in_a_row_both_ways():
    s = gametests.State()
    ends = [(s.take(G(ts, f)), s.down, s.since) for ts, f in enumerate(
        ("", "far", "", "far", "dns", "far", "", "far", "", ""), 100)]
    assert [e[:2] for e in ends] == [
        (False, False), (False, False), (False, False), (False, False),
        (True, True), (False, True), (False, True), (False, True),
        (False, True), (True, False)]
    assert ends[4][2] == 103            # since the first of the two
    assert ends[9][2] == 108


def test_where_it_fails_as_far_as_it_can_be_told():
    def s(*a, **k):
        return gametests.State(G(1, *a, **k))
    ok, no, hung = s(), s("far", False), s("far", True)
    assert gametests.place(s("dns"), [ok]) == "dns"
    assert gametests.place(s("proxy"), [ok]) == "proxy"
    assert gametests.place(no, [ok, no]) == "destination"
    assert gametests.place(hung, []) == "destination"
    assert gametests.place(no, [no, no]) == "tunnel"
    assert gametests.place(no, []) == "unsure"
    assert gametests.place(no, [hung]) == "unsure"
    assert gametests.place(ok, [no]) == ""


def runner(world, n=3):
    c = Choices(world.cfg.path)
    tests = [c.add_test(f"Game {i}", f"g{i}.racer.example.com", 443, "tls",
                        "racer", "admin") for i in range(n)]
    store = Store(world.cfg.history_path)
    r = gametests.Runner(world.cfg, store, c.tests, lambda: ["dns"])
    return r, tests, store


def group_of(name):
    return "racer"


def test_all_at_once_is_one_problem_and_one_is_its_own(world):
    r, tests, store = runner(world)
    now = time.time()
    for i in range(2):
        for t in tests:
            r.take(t, G(now - 9 + i, "far", False))
    found = gametests.problems(r.view(group_of))
    assert [p["key"] for p in found] == ["all"]
    assert "All 3 tests" in found[0]["detail"]["en"]
    assert "the tunnel, or this server" in found[0]["detail"]["en"]
    for i in range(2):
        for t in tests[1:]:
            r.take(t, G(now - 5 + i))
    (one,) = gametests.problems(r.view(group_of))
    assert (one["key"], one["subject"]) == (tests[0].id, "Game 0")
    assert "the destination" in one["detail"]["en"]
    # A start later it is the same, from what was kept.
    again = gametests.Runner(world.cfg, store, r.tests, list)
    again.load()
    assert [(t["state"], t["since"]) for t in again.view(group_of)] == [
        (t["state"], t["since"] and int(t["since"]))
        for t in r.view(group_of)]
    store.close()


def test_the_problem_begins_in_health_and_ends(world, as_role):
    c = as_role("operator")
    state = c.dash
    state.groups.take(dom.parse(world.cfg.domains))
    assert "games" not in [k.id for k in state.health.checks()]
    t = state.choices.add_test("Racer", NAME, 443, "tls", "racer", "admin")

    def looked():
        state.health.run([k for k in checks.CHECKS if k.id == "games"])
        return [(f.fingerprint, f.severity) for f in state.health.findings()]
    now = time.time()
    state.tests.take(t, G(now - 9))
    state.tests.take(t, G(now - 8, "dns"))
    assert looked() == []
    state.tests.take(t, G(now - 7, "dns"))
    assert looked() == [("health:games", "warning")]
    # On the tile of the group, and on the opened group.
    (tile,) = state.first.view("operator")["games"]["tests"]
    assert (tile["group"], tile["state"]) == ("racer", "down")
    (opened,) = c.get("/api/games?group=racer").json()["tests"]
    assert [x["failed"] for x in opened["series"]] == [0, 1, 1]
    assert c.get("/api/games?group=shop").json()["tests"] == []
    state.tests.take(t, G(now - 6))
    assert looked() != []
    state.tests.take(t, G(now - 5))
    assert looked() == []


@pytest.mark.parametrize("phase", [0, 7, 24, 3599])
def test_each_at_a_second_of_its_own_and_a_new_one_at_once(world, phase):
    r, tests, store = runner(world, 12)
    r._phase = phase            # of 0, one has its turn at `now` itself
    step, now = r.step, 1_800_000_000.0
    r._begun = now - 9999
    assert len(r.due(now)) == 12        # all new
    ran = {t.id: [] for t in tests}
    for t in tests:
        r._states[t.id] = gametests.State(G(now))
    for s in range(1, 3 * step + 1):    # `now` has been
        for t in r.due(now + s):
            ran[t.id].append(s)
            r._states[t.id].take(G(now + s))
    assert all(len(v) == 3 for v in ran.values())
    assert all(b - a == step for v in ran.values()
               for a, b in zip(v, v[1:], strict=False))
    firsts = sorted(v[0] for v in ran.values())
    assert min(b - a for a, b in zip(firsts, firsts[1:], strict=False)
               ) == step // gametests.MOST
    store.close()


# --------------------------------------------------------------------------
# setting them
# --------------------------------------------------------------------------

def test_set_try_and_remove_in_the_settings(world, as_role):
    c = as_role("operator")
    c.dash.groups.take(dom.parse(world.cfg.domains))
    port = world.proxy.port
    got = c.ask("/api/tests/try", name=NAME, port=port, kind="tls")
    assert (got["ok"], got["group"], got["failed"]) == (True, "racer", "")
    assert c.get("/api/tests").json()["tests"] == []        # nothing is kept
    got = c.ask("/api/tests/add", name=NAME.upper(), label=" The  racer ")
    (t,) = got["tests"]
    assert (t["label"], t["sni"], t["port"], t["kind"], t["group"],
            t["state"], got["minutes"], got["most"]) == (
        "The racer", NAME, 443, "tls", "racer", "waiting", 5, 12)
    for bad in ({"name": NAME}, {"name": "never.example.net"},
                {"name": "no name"}, {"name": NAME, "port": 0},
                {"name": NAME, "port": 70000}, {"name": NAME, "kind": "udp"},
                {"name": NAME, "port": 80, "label": "x" * 41}):
        c.ask("/api/tests/add", 400, **bad)
    c.ask("/api/tests/remove", 404, id="nope")
    assert c.ask("/api/tests/remove", id=t["id"])["tests"] == []
    log = c.store.audit_log(20)
    assert [r["outcome"] for r in log if r["action"] == "test:add"
            ].count("applied") == 1
    for role in ("support", "viewer"):
        c = as_role(role)
        assert c.get("/api/tests").status_code == 200
        c.ask("/api/tests/add", 403, name=NAME)
        c.ask("/api/tests/remove", 403, id="x")
        c.ask("/api/tests/try", 403, name=NAME)
        assert c.get("/api/tests/names?group=racer").status_code == 403


def test_twelve_at_most_and_each_in_a_free_place(world):
    r, tests, store = runner(world, 12)
    store.close()
    c = Choices(world.cfg.path)
    with pytest.raises(Refused):
        c.add_test("x", "x.racer.example.com", 443, "tls", "racer", "admin")
    c.drop_test(tests[4].id)
    assert c.add_test("x", "x.racer.example.com", 443, "tls", "racer",
                      "admin").slot == 4


def test_the_busiest_names_of_the_group_are_offered(world, as_role):
    c = as_role("operator")
    c.dash.groups.take(dom.parse(world.cfg.domains))
    s = Store(world.cfg.history_path)
    at = int(time.time()) // 300 * 300 - 86400
    s._conn.executemany(
        "INSERT INTO sni_traffic(bucket, sni, conns, problems, from_origin, "
        "to_origin) VALUES (?, ?, ?, 0, ?, 1)",
        [(at, "a.racer.example.com", 5, 9000), (at, NAME, 50, 10),
         (at, "shop.example.org", 99, 1),
         (at - 9 * 86400, "old.racer.example.com", 99, 1)])
    s._conn.commit()
    s.close()
    got = c.get("/api/tests/names?group=racer").json()
    assert [n["sni"] for n in got["names"]] == [NAME, "a.racer.example.com"]


def test_by_the_command(world, capsys):
    base = ["--config", world.cfg.path, "gametest"]
    assert main([*base, "add", NAME, "--label", "Racer"]) == 0
    assert main([*base, "add", "never.example.net"]) == 2
    (t,) = Choices(world.cfg.path).tests()
    assert (t.label, t.name, t.port, t.kind, t.group) == (
        "Racer", NAME, 443, "tls", "racer")
    capsys.readouterr()
    assert main([*base, "list"]) == 0
    assert f"{t.id}  Racer (racer, tls {NAME}:443)" in capsys.readouterr().out
    assert main([*base, "try", NAME, "--port", str(world.proxy.port)]) in (
        0, 1)
    assert main([*base, "remove", t.id]) == 0
    assert Choices(world.cfg.path).tests() == []


def test_how_often_is_in_the_config(world):
    with open(world.cfg.path, "a") as fh:
        fh.write("\n[tests]\nminutes = 1\n")
    assert load(world.cfg.path).tests_minutes == 1
    with open(world.cfg.path, "a") as fh:
        fh.write("minutes = 0\n")
    with pytest.raises(Exception, match="minutes"):
        load(world.cfg.path)
