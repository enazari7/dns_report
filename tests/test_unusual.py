"""Unusual use (1.16.0): what the recorder says looks like abuse, what it
does not, and how it ends. It only says so."""

from __future__ import annotations

import json
import os
import time
from collections import Counter

import pytest

from smartdns_dash.activity import capture as cap
from smartdns_dash.activity import store, unusual
from smartdns_dash.activity.unusual import Limits, Watcher

T0 = 1_790_035_200
BAD, OTHER = "198.51.100.66", "198.51.100.7"
NX, TXT, ANY = 3, 16, 255


class Site:
    """Minutes of a server with 100 addresses that ask 20 a minute."""

    def __init__(self, base, **limits):
        self.base, self.lim = str(base), Limits(**limits)
        self.now = T0
        self.w = Watcher(self.base, self.lim, self.now)

    def minute(self, *more, times=1, only=False):
        """`more`: (address, {(name, type, rcode): how many})."""
        for _ in range(times):
            self.now += 60
            dns = {}
            for i in range(0 if only else 100):
                dns[T0 // 3600, f"192.0.2.{i}"] = Counter(
                    {(f"h{k}.example.com", 1, 1, 0): 2 for k in range(10)})
            for ip, asks in more:
                dns[T0 // 3600, ip] = Counter({
                    (name, 1, q, r): n for (name, q, r), n in asks.items()})
            self.w.minute(dns, self.now)
        return self.on()

    def on(self):
        got = unusual.Reader(self.base).read()
        return {(e["ip"], e["kind"]): e for e in got["on"]}

    def ended(self):
        return unusual.Reader(self.base).read()["ended"]


@pytest.fixture
def dns(tmp_path):
    return Site(tmp_path)


def flood(n):
    return BAD, {(f"n{i}.example.com", 1, 0): n // 20 for i in range(20)}


def test_a_flood_begins_ends_and_begins_again(dns):
    assert not dns.minute(flood(3000), times=4)
    on = dns.minute(flood(4000))
    e = on[BAD, "flood"]
    assert (e["since"], e["last"]) == (T0, T0 + 300)
    assert (e["now"]["rate"], e["most"]["rate"]) == (4000, 4000)
    assert e["now"]["limit"] == 600 and e["now"]["others"] == 20
    # Under the limit it began with, and over the one it ends with.
    on = dns.minute(flood(400), times=30)
    assert on[BAD, "flood"]["now"]["rate"] == 400
    assert on[BAD, "flood"]["most"]["rate"] == 4000
    # A pause of some minutes is no end.
    assert dns.minute(times=4) and dns.minute(flood(400))
    assert dns.minute(times=4)
    assert not dns.minute()
    (was,) = dns.ended()
    assert (was["ip"], was["kind"], was["most"]["rate"]) == (
        BAD, "flood", 4000)
    assert was["ended"] == T0 + 60 * 40
    # And again.
    assert not dns.minute(flood(1000), times=4)
    assert dns.minute(flood(1000))[BAD, "flood"]["since"] == T0 + 60 * 45
    assert len(dns.ended()) == 1


def test_a_flood_is_far_more_than_the_others(tmp_path):
    """On a server where everybody asks much, 700 is not unusual."""
    dns = Site(tmp_path)
    many = [(f"198.51.100.{i}", {("a.example.com", 1, 0): 100 + i})
            for i in range(50)]
    assert not dns.minute(*many, flood(700), times=9)
    assert (BAD, "flood") in dns.minute(*many, flood(2000), times=5)


def test_a_console_that_starts_a_game_is_not_unusual(dns):
    """What one does in its first minutes: some hundred names, a few of
    them long ones of a CDN, some that do not exist, a TXT or two; and then
    for an hour what a game asks."""
    start = {(f"cdn-{i}-{'x' * 30}-edge.game-{i % 9}.example.net", 1, 0): 2
             for i in range(40)}
    start |= {(f"api{i}.game.example.com", 1, 0): 3 for i in range(80)}
    start |= {(f"api{i}.game.example.com", 28, 0): 1 for i in range(80)}
    start |= {(f"host{i}.example.org", 1, NX): 2 for i in range(20)}
    start |= {("_cfg.game.example.com", TXT, 0): 2}
    assert sum(start.values()) > 400
    play = {(f"api{i}.game.example.com", 1, 0): 2 for i in range(30)}
    for _ in range(6):
        assert not dns.minute((OTHER, start), times=3)
        assert not dns.minute((OTHER, play), times=10)
    assert dns.ended() == []


def test_a_computer_that_adds_its_own_ending_is_not_unusual(dns):
    """Each name a second time with .home behind it, which does not exist."""
    asks = {}
    for i in range(35):
        asks[f"www{i}.example.com", 1, 0] = 1
        asks[f"www{i}.example.com.home", 1, NX] = 1
    assert not dns.minute((OTHER, asks), times=20)


def test_masses_of_names_that_do_not_exist(dns):
    def nx(names, good=0):
        return BAD, {**{(f"r{i}x.shop.example.co.uk", 1, NX): 1
                        for i in range(names)},
                     ("www.example.com", 1, 0): good or 1}
    e = dns.minute(nx(200), times=5)[BAD, "nx"]
    assert e["now"] == {"rate": 200, "limit": 50, "domain": "example.co.uk",
                        "share": 99.5, "asked": 200, "queries": 201}
    # The same names among many that exist are no more than a mistake.
    assert not dns.minute(nx(60, 190), times=5)
    assert not Site(dns.base + "/x" if os.makedirs(dns.base + "/x") is None
                    else "", ).minute(nx(100, 150), times=9)


def test_data_in_the_names_or_in_txt(dns):
    long_ = {(f"{i:04x}{'a7' * 25}.t.example.com", 1, 0): 1
             for i in range(80)}
    e = dns.minute((BAD, long_), (OTHER, {("t.example.com", TXT, 0): 60,
                                           ("t.example.com", 10, 0): 60}),
                    times=5)
    assert (e[BAD, "tunnel"]["now"]["domain"], e[BAD, "tunnel"]["now"]["rate"]
            ) == ("example.com", 80)
    assert e[OTHER, "tunnel"]["now"] == {
        "rate": 120, "limit": 100, "what": "txt", "queries": 120}
    assert set(e) == {(BAD, "tunnel"), (OTHER, "tunnel")}


def test_any_and_the_same_large_answer(dns):
    for _ in range(5):
        for _ in range(25):
            dns.w.note(BAD, "example.com", ANY, 300)
        for _ in range(70):
            dns.w.note(OTHER, "big.example.com", 1, 3000)
        for i in range(70):         # large ones, and each another
            dns.w.note("192.0.2.3", f"b{i}.example.com", 1, 3000)
        on = dns.minute((BAD, {("example.com", ANY, 0): 25}),
                         (OTHER, {("big.example.com", 1, 0): 70}))
    assert set(on) == {(BAD, "large"), (OTHER, "large")}
    assert on[BAD, "large"]["now"]["what"] == "any"
    assert on[OTHER, "large"]["now"] == {
        "rate": 70, "limit": 60, "what": "same", "domain": "big.example.com",
        "size": 3000, "queries": 70}


def test_a_restart_goes_on_and_a_long_pause_ends_it(dns):
    dns.minute(flood(3000), times=6)
    dns.w = Watcher(dns.base, dns.lim, dns.now + 100)
    dns.now += 100
    assert dns.minute(flood(3000))[BAD, "flood"]["since"] == T0
    # Nobody recorded for an hour: it ended when it was last seen.
    last = dns.now
    dns.now += 3600
    dns.w = Watcher(dns.base, dns.lim, dns.now)
    assert not dns.minute()
    assert dns.ended()[0]["ended"] == last


def test_what_is_written_in_between_is_one_minute(dns):
    """The recorder writes more often while it reads back."""
    for _ in range(5):
        for part in (20, 40, 60):
            dns.w.minute({(1, BAD): Counter({("a.example.com", 1, 1, 0):
                                              400})}, dns.now + part)
        dns.now += 60
    assert dns.on()[BAD, "flood"]["now"]["rate"] == 1200


def test_the_file_is_the_recorders_alone_and_a_damaged_one_is_nothing(dns):
    dns.minute(flood(3000), times=5)
    path = os.path.join(dns.base, unusual.FILE)
    assert os.stat(path).st_mode & 0o77 == 0
    r = unusual.Reader(dns.base)
    assert r.read()["at"] == pytest.approx(time.time(), abs=5)
    with open(path, "w") as fh:
        json.dump({"on": [{"ip": 5}], "ended": []}, fh)
    assert r.read() == {"at": None, "on": [], "ended": []}
    # The recorder begins anew with it.
    w = Watcher(dns.base, dns.lim, dns.now)
    w.minute({}, dns.now + 60)
    assert r.read()["on"] == []


def test_switched_off_it_looks_at_nothing(tmp_path):
    dns = Site(tmp_path, enabled=False)
    assert not dns.minute(flood(9000), times=9)
    dns.w.note(BAD, "x.example.com", ANY, 9)
    assert dns.w._odd.take() == {} and dns.w.from_bytes > 65535


@pytest.mark.parametrize("key, value, words", [
    ("minutes", 1, "minutes must be 2 to 60"),
    ("flood", 5, "flood must be 60 to"), ("nx_share", 0, "10 to 100")])
def test_a_limit_that_makes_no_sense_is_refused(key, value, words):
    assert words in unusual.problem(Limits(**{key: value}))
    assert unusual.problem(Limits()) == ""


def test_an_answer_says_how_large_it_is():
    """Also when the ring kept only its beginning."""
    import socket
    import struct
    q = b"\x01a\x07example\x03com\x00" + struct.pack(">HH", 255, 1)
    dns = struct.pack(">HBBHHHH", 1, 0x81, 0x80, 1, 9, 0, 0) + q
    whole = 2900
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + whole, 0, 0, 64, 17, 0,
                     socket.inet_aton("192.0.2.53"), socket.inet_aton(BAD))
    udp = struct.pack(">HHHH", 53, 4000, 8 + whole, 0)
    a = cap.parse_answer(ip + udp + dns + b"x" * 400, frozenset())
    assert (a.name, a.qtype, a.size) == ("a.example.com", ANY, whole)


# --------------------------------------------------------------------------
# the dashboard
# --------------------------------------------------------------------------

@pytest.fixture
def seen(as_role, site):
    """BAD floods and tunnels, OTHER asks for names that do not exist, and
    one has ended."""
    site.cfg.activity_enabled = True    # and no recorder of its own
    now = time.time()

    def e(ip, kind, **more):
        return {"ip": ip, "kind": kind, "since": now - 900, "last": now - 30,
                "most": {"rate": 4000, "limit": 600, "queries": 4000,
                         "domain": "hidden.example.com"},
                "now": {"rate": 900, "limit": 600, "queries": 900,
                        "domain": "hidden.example.com"}, **more}
    path = os.path.join(site.cfg.activity_dir, unusual.FILE)
    os.makedirs(site.cfg.activity_dir, exist_ok=True)

    def write(*on):
        with open(path, "w") as fh:
            json.dump({"v": 1, "on": list(on), "ended": [
                e("192.0.2.9", "large", ended=now - 7200)]}, fh)
    write(e(BAD, "flood"), e(BAD, "tunnel"), e(OTHER, "nx"))
    site.write_unusual, site.entry, site.unusual_path = write, e, path
    return site


def line(state):
    return [f for f in state.overview()["server"]["findings"]
            if f["id"] == "usage:unusual"]


def test_one_line_however_many_and_it_makes_nothing_unhealthy(as_role, seen):
    state = as_role("operator").dash
    before = state.overview()["server"]["level"]
    (f,) = line(state)
    assert "2 addresses" in f["detail"]["en"] and "۲ آدرس" in f["detail"]["fa"]
    assert BAD not in json.dumps(f)
    seen.write_unusual()
    assert line(state) == []
    assert state.overview()["server"]["level"] == before
    # What the recorder said before it stopped is not so now.
    seen.write_unusual(seen.entry(BAD, "flood"))
    os.utime(seen.unusual_path, (time.time() - 900,) * 2)
    assert line(state) == []
    assert as_role("operator").get("/api/unusual").json()["fresh"] is False


@pytest.mark.parametrize("which", ["usage:unusual", "health:games"])
def test_what_is_not_this_servers_makes_it_not_unhealthy(which):
    from smartdns_dash import alerts, health
    got = health.assess([alerts.Finding(which, "usage", "critical", "x")],
                        {"conns": 9}, "sniproxy")
    assert got["server"]["level"] == "ok"
    assert [f["id"] for f in got["server"]["findings"]] == [which]
    assert health.verdict(got)["problems"] == []


def test_it_is_told_to_nobody_outside(as_role, seen):
    from smartdns_dash import alerts, health
    state = as_role("operator").dash
    findings = state._findings(state.status_cache or {"services": []},
                               {"conns": 0})
    alerts.reconcile(state.store, findings)
    ids = {e["fingerprint"] for e in state.store.open_events()}
    assert "usage:unusual" in ids
    assert "usage:unusual" not in {
        e["fingerprint"] for e in alerts.outside(state.store.open_events())}

    class Told(alerts.Notifier):
        sends, name = True, "told"

        def __init__(self):
            super().__init__()
            self.got = []

        def enabled(self):
            return True

        def send(self, event, lang="en"):
            self.got.append(event["fingerprint"])
            return True
    n = Told()
    alerts.dispatch(state.store, [n], min_severity="info")
    assert "usage:unusual" not in n.got
    assert "usage:unusual" not in health.verdict(state.overview())["problems"]


def test_each_role_sees_the_list_and_a_viewer_no_domain(as_role, seen):
    for role in ("operator", "support", "viewer"):
        r = as_role(role).get("/api/unusual")
        got = r.json()
        assert [(e["client_ip"], e["kind"]) for e in got["on"]] == [
            (BAD, "flood"), (BAD, "tunnel"), (OTHER, "nx")]
        assert [e["client_ip"] for e in got["ended"]] == ["192.0.2.9"]
        assert ("hidden.example.com" in r.text) is (role != "viewer")
        assert got["fresh"] is True and got["limits"]["flood"] == 600
    assert as_role("logs").get("/api/unusual").status_code in (401, 403)


def test_an_admin_leaves_a_known_one_out_and_takes_it_back(as_role, seen):
    admin = as_role("operator")
    assert admin.ask("/api/unusual/known", client_ip=f" {BAD} ")["ok"]
    got = admin.get("/api/unusual").json()
    assert [e["client_ip"] for e in got["on"]] == [OTHER]
    (k,) = got["known"]
    assert (k["client_ip"], k["now"]) == (BAD, ["flood", "tunnel"])
    assert k["by"] and abs(k["at"] - time.time()) < 60
    (f,) = line(admin.dash)
    assert "1 address " in f["detail"]["en"]
    assert admin.ask("/api/unusual/not-known", client_ip=BAD)["ok"]
    assert len(admin.get("/api/unusual").json()["on"]) == 3
    for body in ({"client_ip": BAD}, {"client_ip": "x"}, {}):
        admin.ask("/api/unusual/not-known", 400, **body)
    for what in ("known", "not-known"):
        assert any(r["target"] == BAD and r["outcome"] == "applied" for r in
                   admin.dash.store.audit_log(9, action=f"unusual:{what}"))
    for role in ("support", "viewer"):
        as_role(role).ask("/api/unusual/known", 403, client_ip=BAD)


def test_addresses_that_no_user_is_known_for(as_role, site):
    h = (site.now // 3600 - 1) * 3600
    site.had(BAD, "ali", h - 9 * 86400)
    w = store.Writer(site.cfg.activity_dir)
    for _ in range(21):
        w.add_dns(h + 60, "198.51.100.9", "a.example.com", 1, 0, False)
        w.add_dns(h + 60, BAD, "a.example.com", 1, 0, False)
    w.flush()
    w.close()
    for role in ("operator", "support", "viewer"):
        got = as_role(role).ask("/api/unusual/unknown")
        assert [(r["client_ip"], r["n"]) for r in got["rows"]] == [
            ("198.51.100.9", 21)]
        assert (got["found"], got["n"], got["all"]) == (1, 21, 42)
    with site.names.file.changing() as d:
        d["names"]["viewers"] = False
    as_role("viewer").ask("/api/unusual/unknown", 409)
    as_role("support").ask("/api/unusual/unknown")


def test_who_knows_of_it_is_for_the_admins(as_role, seen):
    as_role("operator").ask("/api/unusual/known", client_ip=BAD)
    for role, by in (("operator", "admin"), ("support", ""), ("viewer", "")):
        (k,) = as_role(role).get("/api/unusual").json()["known"]
        assert (k["client_ip"], k["by"]) == (BAD, by)


def test_rows_that_could_not_be_written_are_told_once(tmp_path, monkeypatch):
    """A full disk: they wait in memory for the next minute. A device with
    one busy minute was a flood for as long as that went on."""
    w, told = store.Writer(str(tmp_path)), []
    w.heard = lambda dns: told.append(sum(c.total() for c in dns.values()))
    works = w._write_day

    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(w, "_write_day", full)
    for n in (700, 5, 0):
        for _ in range(n):
            w.add_dns(T0, BAD, "a.example", 1, 0, False)
        with pytest.raises(OSError):
            w.flush()
    monkeypatch.setattr(w, "_write_day", works)
    w.add_dns(T0, BAD, "a.example", 1, 0, False)
    w.flush()
    assert told == [700, 5, 0, 1]
    w.add_dns(T0, BAD, "a.example", 1, 0, False)
    w.flush()
    assert told[-1] == 1
    w.close()
