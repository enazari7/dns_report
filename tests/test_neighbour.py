"""The neighbour (neighbour.py): is it there, and what two dashboards that are
paired tell each other of their ways out."""

from __future__ import annotations

import http.server
import json
import threading

import pytest

from smartdns_dash import alerts, neighbour, peerapi, telegram
from smartdns_dash.settings import SettingsError
from smartdns_dash.sources.peer import PeerError
from smartdns_dash.store import Store
from test_telegram import T0, World


class Way:
    """wayout.WayOut, as far as it is asked here."""

    def __init__(self):
        self.down = self.last = None

    def over(self, now):
        return self.last[1] if self.last and self.down is None else None

    def between(self, since, now):
        if self.down is not None:
            return self.down, None
        return self.last if self.last and self.last[1] >= since - 60 else None


class Clock:
    def __init__(self):
        self.now = T0

    def time(self):
        return self.now

    def monotonic(self):
        return self.now


class Pair:
    """Two servers, each with a bot of its own way to Telegram. They are
    paired unless said otherwise; the private network can be cut."""

    def __init__(self, cfg, api, tmp_path, monkeypatch, telegrams="ab"):
        import copy
        self.clock, self.linked, self.api = Clock(), True, api
        monkeypatch.setattr(neighbour, "time", self.clock)
        monkeypatch.setattr(neighbour.peerapi, "paired",
                            lambda c: c.is_paired)
        self.talked = 0
        for which, name in (("a", "DNS-01"), ("b", "DNS-02")):
            (tmp_path / which).mkdir()
            c = copy.copy(cfg)
            c.path = str(tmp_path / which / "config.ini")
            c.name, c.is_paired = name, True
            c.peer_name = "DNS-02" if which == "a" else "DNS-01"
            c.peer_host = "10.20.0.2" if which == "a" else "10.20.0.1"
            w = World(c, api, store=Store(str(tmp_path / which / "h.db")),
                      on=which in telegrams)
            c.name = name                   # World has one of its own
            w.way = Way()
            w.out = True
            w.near = neighbour.Neighbour(c, w.store, w.way, w.tg,
                                         lambda: "203.0.113.9")
            w.tg.tunnel, w.tg.agreed = w.way.between, w.near.agreed
            w.own = {}
            setattr(self, which, w)
        for w in (self.a, self.b):
            def connect(_line=None, w=w, real=w.tg.line.connect):
                if not w.out:
                    raise telegram.NotSent(telegram.NOBODY)
                return real()
            w.tg.line.connect = connect
        monkeypatch.setattr(neighbour.peerapi, "link_of", lambda c: c)

        def call(link, method, name, payload, timeout):
            assert (method, name) == ("POST", "way")
            self.talked += 1
            if not self.linked:
                raise PeerError("no route")
            there = self.b if link is self.a.cfg else self.a
            mine = json.loads(json.dumps(there.near.status()))
            there.near.hear(json.loads(json.dumps(payload)))
            return mine
        monkeypatch.setattr(neighbour.peerapi, "call", call)

    def cut(self, *which):
        for w in which:
            w.out, w.way.down = False, self.clock.now
            w.tg.line.close()
            w.down("net:tunnel", subject="tunnel")

    def back(self, *which):
        for w in which:
            w.out = True
            w.way.last, w.way.down = (w.way.down, self.clock.now), None
            w.up("net:tunnel")
            w.tg.hurry()

    def go(self, minutes):
        for _ in range(int(minutes * 60)):
            second = self.clock.now = self.clock.now + 1
            for w in (self.a, self.b):
                w.now = second
                if second % 5 == 0 and w.near.due():
                    w.near.step()
                if second % 15 == 0:
                    for fp in [f for f in w.open if f.startswith("neighb")]:
                        del w.open[fp]
                    for f in w.near.findings():
                        w.down(f.fingerprint, f.severity, f.subject)
                    w.look()
                if w.tg.due(second):
                    w.tg.step(second)
        return self

    @property
    def texts(self):
        return self.api.texts


@pytest.fixture
def pair(cfg, telegram_api, tmp_path, monkeypatch):
    made = []

    def make(**kw):
        made.append(Pair(cfg, telegram_api, tmp_path, monkeypatch, **kw))
        return made[-1]
    yield make
    for p in made:
        for w in (p.a, p.b):
            w.tg.line.close()
            w.store.close()


# --------------------------------------------------------------------------
# one way out is down
# --------------------------------------------------------------------------

def test_the_other_one_tells_it(pair):
    p = pair().go(5)
    p.cut(p.a)
    p.go(3)
    assert len(p.texts) == 1
    assert p.texts[0].startswith(
        "🔴 DNS-02 · Critical\nThe way out of DNS-01 is down (told by "
        "DNS-01)\n") and p.texts[0].endswith("#DNS_02")
    p.go(10)
    p.back(p.a)
    p.go(10)
    # DNS-01 has nothing to add. DNS-02 says that it is over.
    assert len(p.texts) == 2 and all("DNS-02 ·" in t for t in p.texts)
    assert p.texts[0].startswith("✅")


def test_what_else_is_open_there_it_says_itself(pair):
    p = pair().go(5)
    p.cut(p.a)
    p.go(3)
    p.a.down()
    p.go(10)
    p.back(p.a)
    p.go(5)
    mine = [t for t in p.texts if "DNS-01 ·" in t]
    assert len(mine) == 1 and "sniproxy" in mine[0]
    assert "tunnel" not in mine[0]


def test_not_paired_it_comes_afterwards(pair):
    p = pair()
    p.a.cfg.is_paired = p.b.cfg.is_paired = False
    p.go(5)
    p.cut(p.a)
    p.go(10)
    assert not p.texts and not p.talked
    p.back(p.a)
    p.go(2)
    assert len(p.texts) == 1
    assert "The tunnel was down:" in p.texts[0]


def test_the_other_one_has_no_telegram(pair):
    p = pair(telegrams="a").go(5)
    p.cut(p.a)
    p.go(10)
    assert not p.texts
    p.back(p.a)
    p.go(2)
    assert len(p.texts) == 1 and "The tunnel was down:" in p.texts[0]


def test_the_private_network_is_cut_as_well(pair):
    p = pair().go(5)
    p.linked = False
    p.cut(p.a)
    p.go(10)
    p.back(p.a)
    p.go(5)
    assert len(p.texts) == 1 and p.texts[0].startswith("✅ DNS-01")


# --------------------------------------------------------------------------
# both are
# --------------------------------------------------------------------------

@pytest.mark.parametrize("first", ["both", "a", "b"])
def test_both_down_is_one_message(pair, first):
    """Whichever of them finds out first that it is over."""
    p = pair().go(5)
    p.cut(p.a, p.b)
    p.go(15)
    assert not p.texts
    if first == "both":
        p.back(p.a, p.b)
    else:
        one, two = (p.a, p.b) if first == "a" else (p.b, p.a)
        p.back(one)
        p.go(0.5)
        p.back(two)
    p.go(15)
    assert len(p.texts) == 1, p.texts
    assert "The tunnel was down, for DNS-0" in p.texts[0]


def test_exactly_one_of_them_tells(pair):
    """Also when both ask in the same moment."""
    p = pair().go(5)
    p.cut(p.a, p.b)
    p.go(15)
    p.back(p.a, p.b)
    p.a.near.talk(), p.b.near.talk()
    begin, end = p.a.way.last
    said = [w.near.agreed(begin, end) for w in (p.a, p.b)]
    assert sorted(s is None for s in said) == [False, True]


def test_when_what_the_other_one_says_counts(pair):
    p = pair().go(5)

    def told():
        return [f.fingerprint for f in p.b.near.findings()]
    now = p.clock.now
    p.b.near.hear({"down": now})
    assert not told()                       # it may be a moment
    p.clock.now = now + neighbour.SURE_S
    assert told() == ["neighbour:way"]
    p.b.way.down = now                      # the same trouble, most likely
    assert not told()
    p.b.way.down = None
    p.clock.now = now + neighbour.STALE_S + 1
    assert not told()                       # it says nothing any more


def test_the_one_that_should_tell_cannot(pair):
    p = pair(telegrams="b").go(5)
    p.cut(p.a, p.b)
    p.go(15)
    p.back(p.a, p.b)
    p.go(10)
    assert len(p.texts) == 1
    assert "#DNS_02" in p.texts[0] and "for DNS-01 as well" in p.texts[0]


def test_or_its_way_stays_closed(pair):
    p = pair().go(5)
    p.cut(p.a, p.b)
    p.go(15)
    p.back(p.b)                             # DNS-01 would have told it
    p.go(10)
    assert any("DNS-02 · " in t and "The tunnel was down:" in t
               for t in p.texts)
    # And now DNS-02 tells of the other one.
    assert any("The way out of DNS-01 is down" in t for t in p.texts)


# --------------------------------------------------------------------------
# is it there
# --------------------------------------------------------------------------

@pytest.fixture
def near(cfg, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(neighbour, "time", clock)
    store = Store(cfg.history_path)
    tg = telegram.Telegram(cfg, store)
    n = neighbour.Neighbour(cfg, store, Way(), tg)
    n.clock, n.ping, n.web, n.asked = clock, True, True, []

    def ask(what):
        n.asked.append(what)
        return getattr(n, what)
    monkeypatch.setattr(neighbour, "echoes", lambda host: ask("ping"))
    monkeypatch.setattr(neighbour, "answers", lambda host, port: ask("web"))

    def go(seconds):
        for _ in range(seconds // 5):
            clock.now += 5
            if n.due():
                n.step()
        return [f.subject for f in n.findings()]
    n.go = go
    yield n
    store.close()


def test_without_a_neighbour_nothing_is_done(near):
    assert near.go(3600) == [] and not near.asked


def test_it_is_off(near):
    near.set("10.20.0.2", 8443, "DNS-02")
    assert near.go(600) == [] and near.asked == ["ping"] * 10
    near.ping = near.web = False
    assert near.go(120) == []
    assert near.go(60) == ["DNS-02"] and near.asked[-2:] == ["ping", "web"]
    f, = near.findings()
    assert (f.fingerprint, f.severity) == ("neighbour:down", "critical")
    near.ping = True
    assert near.go(60) == []


def test_only_its_dashboard_is_off(near):
    near.set("10.20.0.2", 8443, "DNS-02")
    near.web = False
    assert near.go(900) == [] and "web" not in near.asked


def test_only_the_ping_is_blocked(near):
    near.set("10.20.0.2", 8443, "DNS-02")
    near.ping = False
    assert near.go(900) == [] and near.view()["by"] == "healthz"


def test_a_restart_while_it_is_off(near, cfg):
    near.set("10.20.0.2", 8443, "DNS-02")
    near.store.open_event("neighbour:down", "network", "critical", "DNS-02",
                          {}, now=T0)
    assert [f.fingerprint for f in near.findings()] == ["neighbour:down"]
    near.ping = near.web = False
    assert near.go(60) == ["DNS-02"]        # after one failure it stands
    near.ping = True
    assert near.go(60) == []


@pytest.mark.parametrize("host, port, name", [
    ("203.0.113.5", 8443, "x"), ("dns-02", 8443, "x"), ("", 8443, "x"),
    ("127.0.0.1", 8443, "x"), ("10.20.0.2", 0, "x"), ("10.20.0.2", "a", "x"),
    ("10.20.0.2", 70000, "x"), ("10.20.0.2", 8443, ""),
    ("10.20.0.2", 8443, "a\u0000b"), ("10.20.0.9", 8443, "own")])
def test_what_is_no_neighbour(near, monkeypatch, host, port, name):
    monkeypatch.setattr(neighbour, "_own", lambda: {"10.20.0.9"})
    with pytest.raises(SettingsError):
        near.set(host, port, name)
    assert near.current() is None


def test_its_name_from_the_pairing(near, monkeypatch):
    monkeypatch.setattr(peerapi, "paired", lambda c: True)
    near.cfg.peer_host, near.cfg.peer_name = "10.20.0.2", "BRAVO"
    assert near.set("10.20.0.2", "8443", "")["name"] == "BRAVO"


def test_any_answer_of_a_dashboard_is_one():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(403)
            self.end_headers()

        def log_message(self, *_a):
            pass
    s = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        assert neighbour.answers("127.0.0.1", s.server_port, 2)
    finally:
        s.shutdown()
        s.server_close()
    assert not neighbour.answers("127.0.0.1", s.server_port, 2)


def test_what_the_other_one_says_is_not_trusted_blindly():
    got = neighbour.said({
        "down": "x", "last": [1, "2"], "told": True, "gap": [5.0, 6],
        "tells": 1, "exit": "<b>", "id": "x" * 500, "more": {}})
    assert got == {"down": None, "last": None, "told": None,
                   "gap": (5.0, 6.0), "tells": False, "exit": "",
                   "id": "x" * 100}


def test_the_same_exit_address_is_noted(pair):
    p = pair().go(1)
    assert p.a.near.view()["same_exit"] is True
    p.b.near.exit_address = lambda: "203.0.113.10"
    p.go(11)
    assert p.a.near.view()["same_exit"] is False


def test_an_older_dashboard_is_asked_once_an_hour(pair, monkeypatch):
    p = pair()
    calls = []

    def call(*a, **kw):
        calls.append(1)
        raise PeerError("192.0.2.9 has no peer API: it runs a version older "
                        "than 1.6.0, or it is not a dashboard")
    monkeypatch.setattr(neighbour.peerapi, "call", call)
    p.go(55)
    assert len(calls) == 2 and p.a.near.view()["older"]     # one of each


def test_what_was_over_meanwhile_is_told_by_each_for_itself(pair):
    """The tunnel of both is down, and a service of each comes and goes. One
    of the two tells of the outage for both, but it knows nothing of the
    other one's services."""
    p = pair().go(5)
    p.cut(p.a, p.b)
    p.go(3)
    p.a.down()
    p.b.down()
    p.go(5)
    p.a.up()
    p.b.up()
    p.go(5)
    p.back(p.a, p.b)
    p.go(30)
    for name in ("DNS-01", "DNS-02"):
        assert [t for t in p.texts if name in t.splitlines()[0]
                and "sniproxy" in t], (name, p.texts)


def test_a_start_in_the_middle_of_it_ends_nothing(pair):
    """Of this dashboard: it has to be sure again first, and until then the
    event goes on."""
    p = pair().go(5)
    p.cut(p.a)
    p.go(3)
    b = p.b

    def poll():
        alerts.reconcile(b.store, b.near.findings(), now=p.clock.now)
    poll()
    assert [e["fingerprint"] for e in b.store.open_events()] == [
        "neighbour:way"]
    b.near = neighbour.Neighbour(b.cfg, b.store, b.way, b.tg,
                                 lambda: "203.0.113.9")
    for _ in range(40):
        p.clock.now += 5
        if b.near.due():
            b.near.step()
        poll()
    assert len(b.store.recent_events(10)) == 1


def test_one_that_goes_silent_has_not_said_that_it_is_open(pair):
    p = pair().go(5)
    p.cut(p.a)
    p.go(3)
    assert len(p.texts) == 1
    p.linked = False
    p.go(20)
    assert not p.texts[0].startswith("✅")
