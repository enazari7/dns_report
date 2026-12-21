"""The ping monitor: what is measured, what is kept, and when it is a problem."""

from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import struct
import time
from array import array

import pytest

from smartdns_dash import checks, ping, pingset, resources
from smartdns_dash.__main__ import main
from smartdns_dash.config import ConfigError, load
from smartdns_dash.store import Store

LOST = ping.LOST
PLACE = {"slot": 1, "host": "198.51.100.40", "label": "Tunnel exit"}


def minutes(*rows, end: float = 60_000.0) -> tuple[list[ping.Minute], float]:
    """One minute per row of answers in ms (None: lost), the last one just
    over at `end`."""
    first = end - 60 * len(rows)
    return [ping.Minute(int(first + 60 * i), array("H", [
        LOST if ms is None else round(ms * ping.UNIT) for ms in row]))
        for i, row in enumerate(rows)], end


def add(cfg, slot: int = 1, **values) -> None:
    """A target in the config file."""
    with open(cfg.path, "a", encoding="utf-8") as fh:
        fh.write(f"\n[ping{slot}]\n" + "".join(
            f"{k} = {v}\n" for k, v in values.items()))


def text_of(cfg) -> str:
    with open(cfg.path, encoding="utf-8") as fh:
        return fh.read()


@pytest.fixture
def quiet(monkeypatch):
    """No packet leaves: every probe is answered after 42 ms."""
    async def probe(self, t):
        self._note(t, 0.042)

    async def resolve(self, t):
        self.address[t.key] = "198.51.100.40"
    monkeypatch.setattr(ping.Prober, "probe", probe)
    monkeypatch.setattr(ping.Prober, "_resolve", resolve)


# -- numbers -----------------------------------------------------------

def test_the_numbers_are_of_every_answer():
    n = ping.numbers(array("H", [100, 200, LOST, 300, 4000]))
    assert (n["sent"], n["lost"], n["loss"]) == (5, 1, 20.0)
    assert (n["min"], n["avg"], n["max"], n["p95"]) == (10.0, 115.0, 400.0,
                                                        400.0)
    assert n["jitter"] == 130.0             # 10, 10 and 370 ms apart
    assert ping.numbers([])["loss"] is None
    assert ping.numbers([LOST])["avg"] is None


def test_the_95th_percentile_of_a_day_is_not_of_its_minutes():
    """95 fast answers and 5 slow ones, spread over the minutes: a mean of
    the minutes' own percentiles would say 88 ms."""
    rows = []
    for i in range(20):
        some = [100] * 5
        if i < 5:
            some[2] = 3000
        rows.append((i * 60, array("H", some).tobytes()))
    got, = ping.buckets(rows, 0, 1200, 1200)
    assert (got["p95"], got["max"], got["sent"]) == (10.0, 300.0, 100)


# -- when it is a problem ----------------------------------------------

T = ping.Target(1, "198.51.100.40")
FINE = [50] * 6


@pytest.mark.parametrize("rows, level, why", [
    ([FINE] * 20, "ok", ""),
    # One lost packet is 17% of its minute, and no news.
    ([FINE] * 19 + [[50] * 5 + [None]], "ok", ""),
    # A burst of losses inside one or two minutes is over before it is news.
    ([FINE] * 18 + [[None] * 6] * 2, "ok", ""),
    ([FINE] * 17 + [[None] * 6] * 3, "bad", "down"),
    # It lasts three minutes, or it is no news.
    ([FINE] * 18 + [[100] * 6] * 2, "ok", ""),
    ([FINE] * 17 + [[100] * 6] * 3, "warn", "slow"),
    ([FINE] * 17 + [[200] * 6] * 3, "bad", "slow"),
    # Exactly at the limit is still normal.
    ([[80] * 6] * 20, "ok", ""),
    # And it ends the same way.
    ([[200] * 6] * 17 + [FINE] * 2, "bad", "slow"),
    ([[200] * 6] * 17 + [FINE] * 3, "ok", ""),
    # One slow answer in every minute is not a slow minute.
    ([[50] * 5 + [900]] * 20, "ok", ""),
    ([[50] * 5 + [None]] * 20, "bad", "loss"),
    ([FINE] * 15 + [[50] * 5 + [None]] * 5, "warn", "loss"),
    ([], "unknown", "waiting"),
])
def test_when_a_target_is_a_problem(rows, level, why):
    got = ping.judge(*[(m := minutes(*rows))[0], T, 10, m[1]])
    assert (got["level"], got["why"]) == (level, why)


def test_old_answers_say_nothing_about_now():
    rows, end = minutes(*[[200] * 6] * 10)
    assert ping.judge(rows, T, 10, end)["level"] == "bad"
    assert ping.judge(rows, T, 10, end + 900)["level"] == "unknown"


# -- probing -----------------------------------------------------------

def test_a_tcp_target_is_measured_and_a_closed_port_answers_too():
    async def go():
        async def hang_up(reader, writer):
            writer.close()
        server = await asyncio.start_server(hang_up, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        open_, p = ping.Target(1, "127.0.0.1", method="tcp", port=port), None
        p = ping.Prober([open_])
        p.address[open_.key] = "127.0.0.1"
        await p.probe(open_)
        server.close()
        await server.wait_closed()
        await p.probe(open_)
        return p, open_
    p, t = asyncio.run(go())
    rtts = [r for m in p.minutes[t.key] for r in m.rtts]
    assert len(rtts) == 2 and LOST not in rtts
    assert p.error[t.key].endswith("is closed there")


class FakeSocket:
    """Instead of the kernel's ping socket."""

    def __init__(self):
        self.r, self.w = os.pipe()
        self.sent, self.inbox = [], []

    def fileno(self):
        return self.r

    def sendto(self, data, addr):
        self.sent.append((data, addr))

    def recvmsg(self, *_):
        if not self.inbox:
            raise BlockingIOError
        return self.inbox.pop(0)

    def close(self):
        os.close(self.r)
        os.close(self.w)


def reply(sent: bytes, src: str, at: float | None, **change) -> tuple:
    data = bytearray(sent)
    data[0] = 0
    for i, v in change.items():
        data[int(i[1:])] = v
    anc = [] if at is None else [(socket.SOL_SOCKET, 35, struct.pack(
        "qq", int(at), int(at % 1 * 1e9)))]
    return bytes(data), anc, 0, (src, 0)


def test_only_the_answer_to_our_own_packet_counts(monkeypatch):
    fake = FakeSocket()
    monkeypatch.setattr(ping, "icmp_socket", lambda source: (fake, False))
    monkeypatch.setattr(ping, "TIMEOUT_S", 0.2)

    async def go():
        p = ping.Prober([T])
        p.address[T.key] = T.host
        await p.probe(T)
        data, (to, _) = fake.sent[0]
        assert to == T.host and len(data) == 24
        at = p._waiting[int.from_bytes(data[6:8], "big")][1]
        fake.inbox += [
            reply(data, "203.0.113.9", at + 0.01),              # of another
            reply(data, T.host, at + 0.01, _8=0),               # not our mark
            reply(data, T.host, at + 0.01, _0=8),               # no reply
            reply(data, T.host, at + 0.025),
            reply(data, T.host, at + 0.05)]                     # once more
        p._readable(fake, False)
        await p.probe(T)                                        # not answered
        await asyncio.sleep(0.3)
        await p.probe(T)
        data = fake.sent[2][0]
        fake.inbox.append(reply(data, T.host, 1.0))     # the clock was set
        p._readable(fake, False)
        await p.stop()
        return [r for m in p.minutes[T.key] for r in m.rtts]
    assert asyncio.run(go()) == [250, LOST]


def test_a_name_that_leads_back_here_is_asked_elsewhere(monkeypatch):
    """This server's own DNS answers its own address for the names it
    proxies: a ping of that would measure nothing."""
    from smartdns_dash import probe
    asked, elsewhere = [], ["198.51.100.40"]

    def resolve_via(name, resolver, timeout=3.0):
        asked.append((name, resolver))
        return {"addresses": list(elsewhere), "error": None}
    monkeypatch.setattr(probe, "resolve_via", resolve_via)
    t = ping.Target(1, "game.example.net")

    def resolved():
        async def go():
            p = ping.Prober([t], mine={"203.0.113.7"}, resolver="192.0.2.53")

            async def getaddrinfo(*a, **kw):
                return [(2, 2, 17, "", ("203.0.113.7", 0))]
            asyncio.get_running_loop().getaddrinfo = getaddrinfo
            await p._resolve(t)
            return p
        return asyncio.run(go())
    assert resolved().address[t.key] == "198.51.100.40"
    assert asked == [("game.example.net", "192.0.2.53")]
    elsewhere[:] = ["203.0.113.7"]
    p = resolved()
    assert p.address[t.key] is None and "itself" in p.error[t.key]


def test_every_minute_that_is_over_is_handed_over_once():
    async def go():
        got = []

        async def keep(rows):
            got.extend(m.ts for _, m in rows)
        p = ping.Prober([T], on_minute=keep)
        now = int(time.time() // 60 * 60)
        p._kept = now - 300
        for ts in (now - 240, now - 180, now - 60, now):
            p._note(T, 0.05, ts)
        await p.keep()
        await p.keep()
        new = ping.Prober([T], on_minute=keep)
        new.carry_on(p)
        await new.keep()
        assert len(new.minutes[T.key]) == 4
        return [ts - now for ts in got]
    assert asyncio.run(go()) == [-240, -180, -60]


# -- keeping it --------------------------------------------------------

def test_the_answers_are_kept_and_go_with_the_history(tmp_path):
    store = Store(str(tmp_path / "h.db"), 14)
    now = int(time.time() // 60 * 60)
    blob = array("H", [500, LOST]).tobytes()
    store.add_ping([(T.key, now - 20 * 86400, blob), (T.key, now, blob)])
    store.add_ping([(T.key, now, blob)])            # the same minute again
    store.prune()
    assert store.ping_minutes(T.key, 0) == [(now, blob)]
    assert store.ping_minutes("icmp:192.0.2.1@", 0) == []
    store.close()


# -- the settings ------------------------------------------------------

@pytest.mark.parametrize("change, says", [
    ({"host": "127.0.0.1"}, "not another machine"),
    ({"host": "224.0.0.1"}, "not another machine"),
    ({"host": "255.255.255.255"}, "not another machine"),
    ({"host": "0.0.0.0"}, "not another machine"),
    ({"host": "2001:db8::1"}, "Only IPv4"),
    ({"host": "203.0.113.7"}, "this server itself"),
    ({"host": "localhost"}, "this server itself"),
    ({"host": "300.1.1.1"}, "not an IPv4 address or a hostname"),
    ({"host": "a b"}, "not an IPv4 address or a hostname"),
    ({"host": "-f.example.net"}, "not an IPv4 address or a hostname"),
    ({"host": "x\nport = 1"}, "not an IPv4 address or a hostname"),
    ({"label": "x" * 41}, "up to 40"),
    ({"label": "x\n[web]"}, "up to 40"),
    ({"method": "udp"}, "icmp or tcp"),
    ({"port": 0}, "1 to 65535"),
    ({"port": "4.5"}, "not a number"),
    ({"source": "192.0.2.99"}, "not an address of this server"),
    ({"source": "eth0"}, "not an IPv4 address"),
    ({"ok_ms": 150}, "The limits must be"),
    ({"warn_ms": 1901}, "The limits must be"),
    ({"ok_ms": "nan"}, "not a number"),
    ({"loss_warn": 11}, "Loss must be"),
    ({"loss_bad": 101}, "Loss must be"),
    ({"slot": 4}, "three targets"),
])
def test_what_cannot_be_a_target(cfg, change, says):
    with pytest.raises(pingset.Refusal) as e:
        pingset.targets_from([{**PLACE, **change}], cfg)
    assert says in e.value.msg["en"]
    assert e.value.msg["fa"]


def test_the_same_place_twice_is_refused(cfg):
    with pytest.raises(pingset.Refusal):
        pingset.targets_from([PLACE, {**PLACE, "slot": 2}], cfg)
    assert len(pingset.targets_from(
        [PLACE, {**PLACE, "slot": 2, "method": "tcp"}], cfg)) == 2


def save(c, *targets, interval=10):
    return c.post("/api/settings/ping", headers=c.h, json={
        "interval": interval, "targets": list(targets)})


def test_saving_takes_effect_at_once(client, cfg, quiet, monkeypatch):
    state = client.app.state.dash
    monkeypatch.setattr(state.trial, "restart", lambda: pytest.fail(
        "a new ping target needs no restart"))
    assert state.pinger is None
    r = save(client, {**PLACE, "warn_ms": 160}, interval=15)
    assert r.status_code == 200, r.text
    t, = load(cfg.path).ping_targets
    assert (t.host, t.label, t.warn_ms) == ("198.51.100.40", "Tunnel exit",
                                            160.0)
    until = time.monotonic() + 5
    while state.pinger is None and time.monotonic() < until:
        time.sleep(0.02)
    assert (state.pinger.targets, state.pinger.interval) == ([t], 15)
    entry = client.get("/api/audit").json()["entries"][0]
    assert (entry["action"], entry["outcome"]) == ("settings:ping", "applied")
    assert "+[ping1] host = 198.51.100.40" in entry["diff"]
    assert entry["backup"]

    assert save(client, {**PLACE, "warn_ms": 160},
                interval=15).status_code == 400            # nothing to change
    first = state.pinger
    assert save(client).status_code == 200
    assert load(cfg.path).ping_targets == []
    while state.pinger is not None and time.monotonic() < until:
        time.sleep(0.02)
    assert state.pinger is None and all(t.done() for t in first._tasks)


@pytest.mark.parametrize("interval", [4, 61, "x", None])
def test_the_interval_has_limits(client, cfg, interval):
    before = text_of(cfg)
    assert save(client, PLACE, interval=interval).status_code == 400
    assert text_of(cfg) == before


def test_only_the_operator_changes_or_tests_targets(cfg, viewer_client,
                                                    anon_client):
    before = text_of(cfg)
    for path in ("/api/settings/ping", "/api/settings/ping/test"):
        body = {"interval": 10, "targets": [PLACE], **PLACE}
        assert viewer_client.post(path, json=body, headers=getattr(
            viewer_client, "h", {})).status_code == 403
        assert anon_client.post(path, json=body).status_code in (401, 403)
    assert text_of(cfg) == before


def test_test_now_changes_nothing_and_is_noted(client, cfg, quiet,
                                               monkeypatch):
    monkeypatch.setattr(ping.asyncio, "sleep", _no_wait)
    before = text_of(cfg)
    r = client.post("/api/settings/ping/test", json=PLACE, headers=client.h)
    got = r.json()
    assert (got["sent"], got["lost"], got["avg"]) == (4, 0, 42.0)
    assert (got["ok_ms"], got["warn_ms"]) == (70, 110)
    assert text_of(cfg) == before
    entry = client.get("/api/audit").json()["entries"][0]
    assert (entry["action"], entry["outcome"]) == ("settings:ping-test",
                                                   "ran")
    bad = client.post("/api/settings/ping/test", headers=client.h,
                      json={**PLACE, "host": "127.0.0.1"})
    assert bad.status_code == 400


async def _no_wait(_seconds):
    return None


def test_the_read_only_account_sees_no_address(cfg, viewer_client,
                                               monkeypatch):
    """Names and numbers, and not whom this server watches."""
    state = viewer_client.app.state.dash
    t = ping.Target(1, "198.51.100.40")             # without a label
    monkeypatch.setattr(state.cfg, "ping_targets", [t])
    now = int(time.time() // 60 * 60)
    state.store.add_ping([(t.key, now - 60 * i, array(
        "H", [2000] * 6).tobytes()) for i in range(1, 9)])
    look = checks.Look(state.cfg, None, None, resources.Sampler(state.store),
                       checks.ErrorCounter())
    found = checks.ping(look)
    assert found.problems and "198.51.100.40" not in repr(found)
    for path in ("/api/ping?hours=1", "/api/settings", "/api/status"):
        text = viewer_client.get(path).text
        assert "198.51.100.40" not in text, path
    assert "Target 1" in viewer_client.get("/api/ping").text
    assert "198.51.100.40" not in json.dumps(state._status_once())


@pytest.mark.parametrize("values, says", [
    ({"host": "127.0.0.1"}, "[ping1] 127.0.0.1 is not another machine"),
    ({"host": "198.51.100.40", "ok_ms": "200"}, "[ping1] The limits"),
])
def test_a_wrong_target_in_the_file_is_said(cfg, values, says):
    add(cfg, **values)
    with pytest.raises(ConfigError) as e:
        load(cfg.path)
    assert says in str(e.value)


def test_an_interval_below_the_limit_in_the_file_is_said(cfg):
    with open(cfg.path, "a", encoding="utf-8") as fh:
        fh.write("\n[ping]\ninterval = 1\n")
    with pytest.raises(ConfigError, match=re.escape("[ping] interval")):
        load(cfg.path)


# -- Health, alerts and status -----------------------------------------

def test_a_lasting_problem_is_looked_at_at_once_and_so_is_its_end(
        client, cfg, monkeypatch):
    """Not up to five minutes later, when the health checks are due."""
    state = client.app.state.dash
    monkeypatch.setattr(state.cfg, "ping_targets", [T])
    now = int(time.time() // 60 * 60)

    def pass_minutes(*ms):
        rows = [(T, ping.Minute(now - 60 * (len(ms) - i), array(
            "H", [LOST if v is None else round(v * 10)] * 6)))
            for i, v in enumerate(ms)]
        asyncio.run(state._keep_ping(rows))
        return next(r for r in state.health.current() if r["id"] == "ping")
    monkeypatch.setattr(state.broadcaster, "publish", _publish)
    assert pass_minutes(*[50] * 10)["level"] == "ok"
    bad = pass_minutes(*[50] * 7, None, None, None)
    assert bad["level"] == "bad"
    assert bad["problems"][0]["severity"] == "critical"
    assert "three minutes" in bad["problems"][0]["detail"]["en"]
    assert pass_minutes(*[50] * 10)["level"] == "ok"


async def _publish(*_):
    return None


def test_a_target_that_cannot_be_asked_is_said(cfg, tmp_path):
    cfg.ping_targets = [T]
    store = Store(str(tmp_path / "h.db"))
    look = checks.Look(cfg, None, None, resources.Sampler(store),
                       checks.ErrorCounter(),
                       ping_errors={T.key: "cannot resolve: no such name"})
    p, = checks.ping(look).problems
    assert (p.severity, "cannot resolve" in p.detail["en"]) == ("warning", True)
    store.close()


@pytest.mark.parametrize("fingerprint, level", [
    ("health:ping", "ok"), ("health:dns", "bad")])
def test_a_slow_target_does_not_make_the_server_unhealthy(fingerprint, level):
    from smartdns_dash import health
    from smartdns_dash.alerts import Finding
    got = health.assess([Finding(fingerprint, "health", "critical", "x")],
                        {"conns": 5, "problems": 0, "rate": 0.0}, "sniproxy")
    assert got["server"]["level"] == level
    assert len(got["server"]["findings"]) == 1      # and shown all the same


# -- the command -------------------------------------------------------

@pytest.fixture
def cli(cfg, capsys, monkeypatch):
    monkeypatch.setattr(pingset.identity, "service_active", lambda: False)

    def run(*args):
        code = main(["-c", cfg.path, "ping", *args])
        out = capsys.readouterr()
        return code, out.out + out.err
    return run


def test_the_command_does_what_the_panel_does(cli, cfg):
    code, out = cli("set", "--slot", "2", "--host", "Game.Example.net.",
                    "--method", "tcp", "--port", "443", "--label", "Game",
                    "--ok-ms", "120", "--warn-ms", "180")
    assert code == 0, out
    assert "backup:" in out
    t, = load(cfg.path).ping_targets
    assert (t.slot, t.host, t.method, t.ok_ms) == (2, "game.example.net",
                                                   "tcp", 120.0)
    # What is not said stays.
    assert cli("set", "--slot", "2", "--label", "Games")[0] == 0
    assert cli("set", "--interval", "30")[0] == 0
    assert cli("set", "--slot", "2", "--disable")[0] == 0
    c = load(cfg.path)
    t, = c.ping_targets
    assert (t.host, t.label, t.enabled, c.ping_interval) == (
        "game.example.net", "Games", False, 30)
    code, out = cli("show", "--json")
    assert json.loads(out)["targets"][0]["host"] == "game.example.net"
    before = text_of(cfg)
    code, out = cli("set", "--slot", "2", "--ok-ms", "500")
    assert code == 2 and "refused" in out
    assert text_of(cfg) == before
    assert cli("remove", "--slot", "2")[0] == 0
    assert load(cfg.path).ping_targets == []
    assert "no target" in cli("show")[1]


def test_the_command_tests_without_changing(cli, cfg, quiet):
    before = text_of(cfg)
    code, out = cli("test", "--host", "198.51.100.40")
    assert code == 0 and "4 of 4 answered" in out
    assert "--ok-ms 70 --warn-ms 110" in out
    assert text_of(cfg) == before


def test_status_says_how_the_targets_do(cfg, capsys):
    add(cfg, host="198.51.100.40", label="Tunnel exit")
    assert main(["-c", cfg.path, "status", "--json"]) == 0
    t, = json.loads(capsys.readouterr().out)["ping"]["targets"]
    assert (t["label"], t["host"], t["level"]) == (
        "Tunnel exit", "198.51.100.40", "unknown")
    assert main(["-c", cfg.path, "status"]) == 0
    assert "Tunnel exit (icmp 198.51.100.40)" in capsys.readouterr().out
