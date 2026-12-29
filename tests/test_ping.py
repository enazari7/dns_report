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
from types import SimpleNamespace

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
    got = ping.judge(*[(m := minutes(*rows))[0], T, m[1]])
    assert (got["level"], got["why"]) == (level, why)


def test_old_answers_say_nothing_about_now():
    rows, end = minutes(*[[200] * 6] * 10)
    assert ping.judge(rows, T, end)["level"] == "bad"
    assert ping.judge(rows, T, end + 900)["level"] == "unknown"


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
    assert p.error[t.key]["en"].endswith("is closed there")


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
    assert p.address[t.key] is None and "itself" in p.error[t.key]["en"]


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


def test_saving_takes_effect_at_once(client, cfg, quiet, monkeypatch,
                                     wait_for):
    state = client.app.state.dash
    monkeypatch.setattr(state.trial, "restart", lambda: pytest.fail(
        "a new ping target needs no restart"))
    assert state.pinger is None
    r = save(client, {**PLACE, "warn_ms": 160}, interval=15)
    assert r.status_code == 200, r.text
    t, = load(cfg.path).ping_targets
    assert (t.host, t.label, t.warn_ms) == ("198.51.100.40", "Tunnel exit",
                                            160.0)
    assert wait_for(lambda: state.pinger is not None)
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
    # With a time of its own: what the first wait took is not taken off it.
    assert wait_for(lambda: state.pinger is None)
    assert wait_for(lambda: all(t.done() for t in first._tasks))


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
    _waits_for_nothing(monkeypatch)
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


def _waits_for_nothing(monkeypatch):
    """In ping.py only, and it lets others go on: a poller of the running
    app that came round just then, and never gave way, would hang it."""
    async def no_wait(_seconds):
        await asyncio.sleep(0)
    monkeypatch.setattr(ping, "asyncio", SimpleNamespace(
        **{**vars(asyncio), "sleep": no_wait}))


def test_a_viewer_sees_whom_this_server_pings(cfg, viewer_client,
                                              monkeypatch):
    """Since 1.10.0. What is stored of a check still has no address."""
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
    for path in ("/api/ping?hours=1", "/api/settings"):
        assert "198.51.100.40" in viewer_client.get(path).text, path
    # No name in English either: the page says "Target 1" in its language.
    got, = viewer_client.get("/api/ping").json()["targets"]
    assert (got["slot"], got["label"]) == (1, "")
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
    assert "for at least 3 minutes" in bad["problems"][0]["detail"]["en"]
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


# -- 1.9.1: one rule for the state of a target --------------------------

class Live:
    """Instead of a running prober: its minutes, what it knows and the
    newest answer of each target."""

    def __init__(self, t, rows, latest=None, error=None, address=None):
        from collections import deque
        self.minutes = {t.key: deque(rows)}
        self.error = {t.key: error} if error else {}
        self.address = {t.key: address}
        self.latest = {t.key: latest} if latest else {}

    async def stop(self):
        return None


class Cfg:
    secret_key = "a-secret-of-this-server-that-is-long-enough"

    def __init__(self, *targets, interval=10):
        self.ping_targets, self.ping_interval = list(targets), interval


@pytest.mark.parametrize("interval", [5, 10, 60])
def test_one_slow_answer_is_the_same_news_everywhere(interval):
    """The owner's case: a single 353 ms answer among 40 ms ones. The badge,
    the number, the check in Health and the events say the same: normal,
    40 ms. The 353 ms is the newest answer, in the number's tooltip."""
    from smartdns_dash.store import NullStore
    n = 60 // interval
    now = 1_800_000_030.0
    rows, end = minutes(*[[40] * n] * 19 + [[40] * (n - 1) + [353]],
                        end=now // 60 * 60)
    live = Live(T, rows + [ping.Minute(int(end), array("H", [400]))],
                latest=(now - 4, 0.0400))
    cfg = Cfg(T, interval=interval)
    got = ping.view(cfg, NullStore(), live, 1, now=now)["targets"][0]
    assert (got["state"]["level"], got["state"]["value"]) == ("ok", 40.0)
    assert (got["now"], got["now_age"]) == (40.0, 4)
    (t, judged, _), = ping.levels(cfg, NullStore(), now, ping.live_of(live))
    assert judged == got["state"]
    # The line is the median of its minutes: the slow answer is no bend,
    # unless it is the only answer of its minute.
    assert {p["med"] for p in got["series"]} == (
        {40.0} if n > 1 else {40.0, 353.0})
    assert max(p["max"] for p in got["series"]) == 353.0


def test_the_loss_shown_is_the_loss_that_is_judged():
    """Not over the whole range of the chart: a burst of an hour ago is in
    the range, and over."""
    from smartdns_dash.store import NullStore
    now = 1_800_000_030.0
    rows, _ = minutes(*[FINE] * 30 + [[None] * 6] * 5 + [FINE] * 60,
                      end=now // 60 * 60)
    got = ping.view(Cfg(T), NullStore(), Live(T, rows), 6, now=now)
    x = got["targets"][0]
    assert x["stats"]["lost"] == 30
    assert (x["state"]["loss"], x["state"]["loss_level"]) == (0.0, "ok")
    rows, _ = minutes(*[FINE] * 80 + [[50] * 5 + [None]] * 15,
                      end=now // 60 * 60)
    x = ping.view(Cfg(T), NullStore(), Live(T, rows), 6, now=now)["targets"][0]
    assert x["state"]["loss"] == 16.7
    assert x["state"]["level"] == x["state"]["loss_level"] == "bad"


def lossy(interval: int, lost_ago: set, total: int = 40) -> list:
    """`total` minutes of answers at this interval, one lost in each minute
    that many minutes ago (1: the newest)."""
    n = 60 // interval
    return [[50] * (n - 1) + [None] if total - i in lost_ago else [50] * n
            for i in range(total)]


@pytest.mark.parametrize("interval, rows, level, why", [
    # "No answer": three minutes and six probes, all lost.
    (5, [[50] * 12] * 17 + [[None] * 12] * 3, "bad", "down"),
    (60, [[50]] * 17 + [[None]] * 3, "unknown", "silent"),
    (60, [[50]] * 14 + [[None]] * 5, "bad", "loss"),      # 5 of 15 lost
    (60, [[50]] * 14 + [[None]] * 6, "bad", "down"),
    # Loss over the last 15 minutes, whatever the interval: not 90 probes.
    (60, lossy(60, {1, 2, 3, 4}), "bad", "loss"),
    (60, lossy(60, {20, 21, 22, 23}), "ok", ""),
    (5, lossy(5, {20, 21, 22, 23}), "ok", ""),
    # Not before enough probes were sent: a restart at 60 s.
    (60, [[50], [None], [None], [50], [None], [None]], "ok", ""),
    # A few more lost than the warning share is chance with many probes:
    # 4 of 180 is 2.2%, over the 2% of a warning.
    (5, lossy(5, {1, 4, 7, 10}), "ok", ""),
    (5, lossy(5, set(range(1, 16))), "warn", "loss"),     # 15 of 180
    (10, lossy(10, {1, 4, 7, 10}), "warn", "loss"),       # 4 of 90
])
def test_the_rules_do_not_depend_on_the_interval(interval, rows, level, why):
    got = ping.judge(*[(m := minutes(*rows))[0], T, m[1]])
    assert (got["level"], got["why"]) == (level, why)


def test_a_target_that_cannot_be_asked_is_not_waiting():
    """A name that does not resolve: a warning with its reason, not
    "Waiting" for ever."""
    from smartdns_dash.store import NullStore
    t = ping.Target(1, "nowhere.example.net")
    live = Live(t, [], error="cannot resolve: no such name")
    x = ping.view(Cfg(t), NullStore(), live, 1)["targets"][0]
    assert (x["state"]["level"], x["state"]["why"]) == ("warn", "unreachable")
    assert "no such name" in x["error"]


def test_test_now_of_a_switched_off_target(client, cfg, quiet, monkeypatch):
    """Whether to switch it on is what the button is for."""
    _waits_for_nothing(monkeypatch)
    r = client.post("/api/settings/ping/test", headers=client.h,
                    json={**PLACE, "enabled": False})
    assert r.status_code == 200, r.text
    assert (r.json()["sent"], r.json()["avg"]) == (4, 42.0)


def test_without_a_history_health_judges_what_is_in_memory(cfg):
    from smartdns_dash.store import NullStore
    cfg.ping_targets = [T]
    now = time.time()
    rows, _ = minutes(*[FINE] * 7 + [[200] * 6] * 3, end=now // 60 * 60)
    look = checks.Look(cfg, None, None, resources.Sampler(NullStore()),
                       checks.ErrorCounter(), now=now,
                       ping_live={T.key: rows})
    p, = checks.ping(look).problems
    assert p.severity == "critical" and "200 ms" in p.detail["en"]


def test_without_a_history_a_lasting_problem_is_looked_at_too(
        client, cfg, monkeypatch):
    from smartdns_dash.store import NullStore
    state = client.app.state.dash
    monkeypatch.setattr(state.cfg, "ping_targets", [T])
    monkeypatch.setattr(state, "store", NullStore())
    monkeypatch.setattr(state.health, "store", NullStore(), raising=False)
    monkeypatch.setattr(state.health.sampler, "store", NullStore())
    monkeypatch.setattr(state.broadcaster, "publish", _publish)
    now = time.time()
    rows, _ = minutes(*[FINE] * 7 + [[None] * 6] * 3, end=now // 60 * 60)
    state.pinger = Live(T, rows)
    asyncio.run(state._keep_ping([(T, m) for m in rows[-1:]]))
    got = next(r for r in state.health.current() if r["id"] == "ping")
    assert got["level"] == "bad"


def test_now_is_not_an_answer_of_long_ago():
    from smartdns_dash.store import NullStore
    now = 1_800_000_030.0
    rows, _ = minutes(*[FINE] * 20, end=now // 60 * 60 - 2400)
    old = Live(T, rows, latest=(now - 2400, 0.0353))
    x = ping.view(Cfg(T), NullStore(), old, 1, now=now)["targets"][0]
    assert (x["now"], x["now_age"], x["state"]["level"]) == (
        None, None, "unknown")
    x = ping.view(Cfg(T), NullStore(), Live(T, rows, latest=(now - 9, None)),
                  1, now=now)["targets"][0]
    assert (x["now"], x["now_age"]) == (None, 9)           # lost, 9 s ago


def test_a_clock_set_back_does_not_send_answers_into_the_future(
        monkeypatch):
    clock = [int(time.time() // 60 * 60) + 30.0]
    monkeypatch.setattr(ping.time, "time", lambda: clock[0])
    got = []

    async def keep(rows):
        got.extend(m.ts for _, m in rows)

    async def go():
        p = ping.Prober([T], on_minute=keep)
        for _ in range(3):
            p._note(T, 0.03)
            clock[0] += 60
        await p.keep()
        before = list(got)
        clock[0] -= 3600                    # set back an hour
        for _ in range(6):
            p._note(T, 0.03)
        clock[0] += 60
        await p.keep()
        return p, before
    p, before = asyncio.run(go())
    back = int((clock[0] - 60) // 60 * 60)
    assert [m.ts for m in p.minutes[T.key]] == [back]
    assert len(p.minutes[T.key][-1].rtts) == 6
    assert got == before + [back]           # and it is kept
    rows = list(p.minutes[T.key])
    assert ping.judge(rows, T, clock[0])["level"] == "ok"


def test_a_resolver_that_does_not_answer_is_said(monkeypatch):
    from smartdns_dash import probe
    monkeypatch.setattr(probe, "resolve_via", lambda name, r, timeout=3.0: {
        "addresses": [], "error": "timed out"})
    t = ping.Target(1, "game.example.net")

    async def go():
        p = ping.Prober([t], mine={"203.0.113.7"}, resolver="192.0.2.53")

        async def getaddrinfo(*a, **kw):
            return [(2, 2, 17, "", ("203.0.113.7", 0))]
        asyncio.get_running_loop().getaddrinfo = getaddrinfo
        await p._resolve(t)
        return p
    p = asyncio.run(go())
    assert "did not answer" in p.error[t.key]["en"]
    assert "itself" not in p.error[t.key]["en"]


def test_a_new_interval_is_not_answered_from_the_old_one(client, cfg,
                                                        monkeypatch):
    state = client.app.state.dash
    monkeypatch.setattr(state.cfg, "ping_targets", [T])
    assert state.ping_view(1)["interval"] == 10
    monkeypatch.setattr(state.cfg, "ping_interval", 30)
    assert state.ping_view(1)["interval"] == 30


def test_the_prober_is_read_once_while_it_may_be_swapped(client):
    state = client.app.state.dash
    seen = iter([Live(T, [], error="x"), None, None, None])
    state.__class__ = type("Swapping", (type(state),), {
        "pinger": property(lambda self: next(seen))})
    assert state.health.ping_errors() == {T.key: "x"}


def test_nothing_measured_yet_is_said_in_words(cfg, tmp_path):
    cfg.ping_targets = [T]
    store = Store(str(tmp_path / "h.db"))
    found = checks.ping(checks.Look(cfg, None, None,
                                    resources.Sampler(store),
                                    checks.ErrorCounter()))
    assert "nothing measured yet" in found.summary["en"]
    assert "هنوز چیزی اندازه گرفته نشده" in found.summary["fa"]
    assert "–" not in found.summary["en"] + repr(found.details)
    assert "% lost" not in repr(found.details)
    store.close()


def test_an_unnamed_target_is_named_in_persian_too(cfg, tmp_path):
    cfg.ping_targets = [T]
    store = Store(str(tmp_path / "h.db"))
    now = int(time.time() // 60 * 60)
    store.add_ping([(T.key, now - 60 * i, array("H", [2000] * 6).tobytes())
                    for i in range(1, 6)])
    found = checks.ping(checks.Look(cfg, None, None, resources.Sampler(store),
                                    checks.ErrorCounter()))
    p, = found.problems
    assert p.detail["en"].startswith("Target 1 ")
    assert "Target" not in p.detail["fa"] + p.short["fa"]
    assert "مقصد ۱" in p.detail["fa"]
    store.close()


def test_a_minute_is_handed_over_once_it_is_kept_and_at_the_end():
    async def go():
        got, fail = [], [True]

        async def keep(rows):
            if fail[0]:
                raise asyncio.CancelledError    # a swap, half way
            got.extend(m.ts for _, m in rows)
        p = ping.Prober([T], on_minute=keep)
        now = int(time.time() // 60 * 60)
        p._kept = now - 300
        for ts in (now - 240, now - 120):
            p._note(T, 0.05, ts)
        with pytest.raises(asyncio.CancelledError):
            await p.keep()
        fail[0] = False
        p._note(T, 0.05, now - 60)
        await p.stop()                          # and what is over goes too
        return [ts - now for ts in got]
    assert asyncio.run(go()) == [-240, -120, -60]


def test_a_slow_place_does_not_make_the_level_of_status(cfg):
    """`status --json` health.level, like the strip: listed, not the level."""
    from smartdns_dash import health
    from smartdns_dash.alerts import Finding

    def verdict(*fingerprints):
        found = [Finding(f, "health", "critical", "x") for f in fingerprints]
        return health.verdict(health.assess(
            found, {"conns": 5, "problems": 0, "rate": 0.0}, "sniproxy"))
    got = verdict("health:ping")
    assert (got["level"], got["problems"]) == ("ok", ["health:ping"])
    assert verdict("health:ping", "health:dns")["level"] == "bad"


@pytest.mark.parametrize("interval, dead, says", [(10, 3, 3), (60, 6, 6),
                                                   (60, 9, 9)])
def test_no_answer_says_how_long_as_the_rule_counts(cfg, interval, dead,
                                                     says):
    """At 60 s "no answer" needs six minutes: the words say so."""
    from smartdns_dash.store import NullStore
    cfg.ping_targets, cfg.ping_interval = [T], interval
    n = 60 // interval
    now = time.time()
    rows, _ = minutes(*[[50] * n] * 10 + [[None] * n] * dead,
                      end=now // 60 * 60)
    p, = checks.ping(checks.Look(cfg, None, None,
                                 resources.Sampler(NullStore()),
                                 checks.ErrorCounter(), now=now,
                                 ping_live={T.key: rows})).problems
    assert f"for at least {says} minutes" in p.detail["en"]
    assert f"دست‌کم {'۰۱۲۳۴۵۶۷۸۹'[says]} دقیقه" in p.detail["fa"]
    assert "three" not in p.detail["en"] and "سه دقیقه" not in p.detail["fa"]


# -- every interval that can be set, from the probe to the tile (1.9.3) ------

# What each probe finds, by how many minutes ago it was sent (0: the minute
# that is not over yet) and which one of the n of its minute it is; then the
# verdict at 5, 10, 30 and 60 s: (level, why, the number of the badge).
OK = ("ok", "", 50.0)
DOWN = ("bad", "down", 100.0)
FEEDS = {
    "fine": (lambda ago, i, n: 50, [OK] * 4),
    "one slow answer": (lambda ago, i, n: 353 if (ago, i) == (1, 0) else 50,
                        [OK] * 4),
    "slow for two minutes": (lambda ago, i, n: 200 if ago <= 2 else 50,
                             # The number is of three minutes, two are slow.
                             [("ok", "", 200.0)] * 4),
    "slow for three": (lambda ago, i, n: 200 if ago <= 3 else 50,
                       [("bad", "slow", 200.0)] * 4),
    "a little slow for three": (lambda ago, i, n: 100 if ago <= 3 else 50,
                                [("warn", "slow", 100.0)] * 4),
    "slow until three ago": (lambda ago, i, n: 50 if ago <= 3 else 200, [OK] * 4),
    # Two minutes without an answer are no news at any interval, three are,
    # but at 60 s they are three packets: there it takes six. Until then the
    # badge has no number and says that it waits, not that all is normal.
    "dead for two": (lambda ago, i, n: None if ago <= 2 else 50, [OK] * 4),
    "dead for three": (lambda ago, i, n: None if ago <= 3 else 50,
                       [DOWN] * 3 + [("unknown", "silent", None)]),
    "dead for four": (lambda ago, i, n: None if ago <= 4 else 50,
                      [DOWN] * 3 + [("bad", "loss", 26.7)]),     # 4 of 15
    "dead for six": (lambda ago, i, n: None if ago <= 6 else 50, [DOWN] * 4),
    # One packet a minute, all the time: 1 of 12, 1 of 6, 1 of 2 - and at
    # 60 s, where that would be every one, in every second minute.
    "one lost a minute": (
        lambda ago, i, n: None if i == 1 or (i, ago % 2, n) == (0, 1, 1) else 50,
        [("warn", "loss", 8.3), ("bad", "loss", 16.7), ("bad", "loss", 50.0),
         ("bad", "loss", 53.3)]),
    # Four in a quarter of an hour: chance with 180 packets, a warning with
    # 90, critical with 30 and with 15. Three are never news.
    "four lost": (lambda ago, i, n: None if i == 0 and ago in (2, 5, 8, 11)
                  else 50, [OK, ("warn", "loss", 4.4), ("bad", "loss", 13.3),
                            ("bad", "loss", 26.7)]),
    "three lost": (lambda ago, i, n: None if i == 0 and ago in (2, 5, 8)
                   else 50, [OK] * 4),
    "four lost, long ago": (lambda ago, i, n: None if i == 0 and ago in (
        17, 20, 23, 26) else 50, [OK] * 4),
}


@pytest.mark.parametrize("interval", [5, 10, 30, 60])
@pytest.mark.parametrize("feed", FEEDS)
def test_the_newest_answer_the_badge_and_the_health_tile_agree(
        tmp_path, monkeypatch, feed, interval):
    """Forty minutes through the prober itself, at each interval: what the
    Overview draws, the check in Health and `status --json` are one verdict,
    also from the history alone, as after a restart."""
    find, verdicts = FEEDS[feed]
    want = verdicts[[5, 10, 30, 60].index(interval)]
    n = 60 // interval
    end = 1_800_000_000                         # when the last minute is over
    clock = [0.0]
    monkeypatch.setattr(ping.time, "time", lambda: clock[0])
    cfg = Cfg(T, interval=interval)
    store = Store(str(tmp_path / "h.db"), 14)
    clock[0] = end - 40 * 60

    async def keep(rows):
        store.add_ping([(t.key, m.ts, m.rtts.tobytes()) for t, m in rows])
    p = ping.Prober([T], interval, keep)
    for ago in range(40, -1, -1):
        for i in range(n if ago else 1):
            clock[0] = end - 60 * ago + i * interval + 0.5
            ms = found = find(ago, i, n)
            p._note(T, None if ms is None else ms / 1000)
    clock[0] = now = end + 3.5

    x, = ping.view(cfg, store, p, 1, now=now)["targets"]
    state = x["state"]
    assert (state["level"], state["why"], state["value"]) == want
    # The newest answer is the one that was just noted: where the target
    # answers, up or slow, it is the badge's own number, and where it is
    # down there is none.
    assert (x["now"], x["now_age"]) == (found, 3)
    if found is not None and state["why"] in ("", "slow"):
        assert x["now"] == state["value"]
    if state["why"] == "down":
        assert x["now"] is None

    def tile(store, live):
        r = checks.ping(checks.Look(
            cfg, None, None, resources.Sampler(store), checks.ErrorCounter(),
            now=now, ping_live=live))
        assert r.level == ""                    # it follows from the problems
        assert [q.severity for q in r.problems] == {
            "ok": [], "unknown": [], "warn": ["warning"],
            "bad": ["critical"]}[state["level"]]
        return r.problems
    for problem in tile(store, ping.live_of(p)):
        said = problem.short["en"]
        assert said == {
            "slow": f"Target 1: {state['value']:.0f} ms",
            "loss": f"Target 1: {state['value']:g}% lost",
            "down": "Target 1: no answer"}[state["why"]]
        # What the event keeps the worst of.
        assert problem.peak == (None if state["why"] == "down" else {
            "of": state["why"], "value": state["value"],
            "said": problem.short})
    b, = ping.brief(cfg, store, now, ping.live_of(p))["targets"]
    assert (b["level"], b["why"]) == (state["level"], state["why"])

    # After a restart: nothing in memory, the same from the history.
    asyncio.run(p.keep())
    again, = ping.view(cfg, store, None, 1, now=now)["targets"]
    assert again["state"] == state and again["now"] is None
    tile(store, {})
    store.close()


# -- silent, and too early for a verdict (1.9.4) -----------------------------

def _tile(cfg, rows, now):
    from smartdns_dash.store import NullStore
    return checks.ping(checks.Look(cfg, None, None,
                                   resources.Sampler(NullStore()),
                                   checks.ErrorCounter(), now=now,
                                   ping_live={T.key: rows}))


def test_a_silent_target_is_not_normal_before_there_is_a_verdict(cfg):
    """At 60 s three minutes are three packets, too few for "no answer". The
    badge and Health say that they wait; it is no problem yet, and one
    answer makes it normal again."""
    cfg.ping_targets, cfg.ping_interval = [T], 60
    now = time.time() // 60 * 60
    rows, _ = minutes(*[[50]] * 10 + [[None]] * 3, end=now)
    got = ping.judge(rows, T, now)
    assert (got["level"], got["why"], got["value"]) == (
        "unknown", "silent", None)
    tile = _tile(cfg, rows, now)
    assert tile.problems == []
    assert "waiting for an answer" in tile.summary["en"]
    assert "منتظر جواب" in tile.summary["fa"]
    rows, _ = minutes(*[[50]] * 10 + [[None]] * 3 + [[50]], end=now)
    assert ping.judge(rows, T, now)["level"] == "ok"
    # Nor is it normal right after a start, at any interval.
    for interval in (5, 10, 30, 60):
        rows, _ = minutes([None] * (60 // interval), end=now)
        assert ping.judge(rows, T, now)["why"] == "silent"


def test_silence_does_not_end_a_problem(cfg):
    """Slow, then nothing: still the same problem, and not "takes - ms"."""
    cfg.ping_targets, cfg.ping_interval = [T], 60
    now = time.time() // 60 * 60
    rows, _ = minutes(*[[200]] * 10 + [[None]] * 3, end=now)
    assert ping.judge(rows, T, now)["level"] == "bad"
    problem, = _tile(cfg, rows, now).problems
    assert problem.detail["en"].endswith("was slow, and has not answered since.")
    assert "–" not in problem.detail["en"] + problem.detail["fa"]
    slow, _ = minutes(*[[200]] * 10, end=now)
    before, = _tile(cfg, slow, now).problems
    assert before.key == problem.key            # one event, not a new one


def test_the_command_line_says_that_it_waits(cfg):
    from smartdns_dash import pingset
    from smartdns_dash.store import NullStore
    now = time.time() // 60 * 60
    for ms, said in ((50, "): waiting for an answer, 50 ms"),
                     (200, "): bad, waiting for an answer, 200 ms")):
        rows, _ = minutes(*[[ms]] * 10 + [[None]] * 3, end=now)
        t, = ping.brief(Cfg(T, interval=60), NullStore(), now,
                        {T.key: rows})["targets"]
        assert said in pingset.line(t)


# -- 1.9.5: when a problem is over, and what it is -----------------------------

def verdicts(rows, end=1_800_000_000, skip=()):
    """judge() after each of these minutes, as the service asks it: with the
    minutes kept so far. `skip`: minutes in which nothing was measured."""
    kept, out = [], []
    first = end - 60 * len(rows)
    for i, row in enumerate(rows):
        if i in skip:
            continue
        kept.append(ping.Minute(first + 60 * i, array("H", [
            LOST if ms is None else round(ms * ping.UNIT) for ms in row])))
        out.append(ping.judge(kept[-ping.KEEP_MINUTES:], T,
                              first + 60 * (i + 1) + 3.0))
    return out


def changes(got) -> list[tuple[str, str]]:
    out = []
    for j in got:
        if not out or out[-1] != (j["level"], j["why"]):
            out.append((j["level"], j["why"]))
    return out


@pytest.mark.parametrize("interval, share, most", [
    (5, .02, 40), (5, .05, 12), (5, .10, 8), (10, .03, 36),
    (10, .05, 26), (10, .10, 24), (30, .10, 45), (60, .10, 27)])
def test_a_steady_loss_is_not_told_all_day(interval, share, most):
    """Messages of one day: openings, worsenings and ends. Before there was
    a rule for the way out it was up to 130 of them."""
    import random
    rnd, n = random.Random(5), 60 // interval
    got = verdicts([[None if rnd.random() < share else 50 for _ in range(n)]
                    for _ in range(1440)])
    said, before = 0, 0
    for j in got:
        now = {"warn": 1, "bad": 2}.get(j["level"], 0)
        said += now > before or (before and not now)
        before = now
    assert 0 < said <= most


def test_a_loss_ends_under_half_of_its_limit():
    """4 of 90 is over the 2%. With two or one left in the quarter of an
    hour it is 2.2% and 1.1%: not over yet. With none it is."""
    one = [50] * 5 + [None]
    rows = [FINE] * 20 + [one] * 4 + [FINE] * 20
    got = verdicts(rows)
    assert changes(got) == [("ok", ""), ("warn", "loss"), ("ok", "")]
    first = next(i for i, j in enumerate(got) if j["level"] == "warn")
    last = max(i for i, j in enumerate(got) if j["level"] == "warn")
    assert first == 23                          # the way in is as it was
    assert (got[last]["loss"], got[last + 1]["loss"]) == (1.1, 0.0)
    assert last + 1 == 23 + 15


def test_a_critical_loss_steps_down_only_well_under_its_limit():
    """15 minutes at 16.7%, then one lost packet in every second minute,
    8.3%: critical as before, and not to and fro. At 3.3% it is a warning."""
    one = [50] * 5 + [None]
    rows = [FINE] * 20 + [one] * 15 + [one, FINE] * 20
    got = verdicts(rows)
    assert changes(got)[-1] == ("bad", "loss")
    got = verdicts(rows + [one, FINE, FINE, FINE, FINE] * 6)
    assert changes(got)[-2:] == [("bad", "loss"), ("warn", "loss")]


@pytest.mark.parametrize("interval", [5, 10, 30, 60])
@pytest.mark.parametrize("dead", [6, 45])
def test_a_real_outage_is_told_as_fast_and_ends(interval, dead):
    n = 60 // interval
    got = verdicts([[50] * n] * 30 + [[None] * n] * dead + [[50] * n] * 30)
    on = next(i for i, j in enumerate(got) if j["level"] == "bad") - 30 + 1
    assert on == (4 if interval == 60 else 3)
    levels = [j["level"] for j in got[30 + dead:]]
    assert levels == ["bad"] * 14 + ["ok"] * 16     # a quarter of an hour


def test_slow_silent_and_slow_again_is_one_problem():
    for interval in (5, 10, 30, 60):
        n = 60 // interval
        slow, none, fine = [200] * n, [None] * n, [50] * n
        got = verdicts([fine] * 20 + [slow] * 10 + [none] * 2 + [slow])
        assert (got[-1]["level"], got[-1]["why"]) == ("bad", "slow")
        got = verdicts([fine] * 20 + [slow] * 10 + [none] * 3 + [slow] * 30)
        assert all(j["level"] == "bad" for j in got[22:]), interval
        # One answered minute that is fine, or two, are not the end of it.
        for good, level in ((1, "bad"), (2, "bad"), (3, "ok")):
            got = verdicts([fine] * 20 + [slow] * 10 + [none] * 2
                           + [fine] * good)[-1]
            # At 5 and 10 s two silent minutes are a loss by themselves.
            assert got["level"] == level or got["why"] == "loss"


def test_minutes_on_both_sides_of_a_pause_are_not_in_a_row():
    none, slow = [None] * 6, [200] * 6
    # Two minutes without an answer, an hour off, one more.
    rows = [FINE] * 20 + [none] * 2 + [FINE] * 60 + [none]
    got = verdicts(rows, skip=range(22, 82))[-1]
    assert (got["level"], got["why"]) == ("unknown", "silent")
    rows = [FINE] * 20 + [slow] * 2 + [FINE] * 60 + [slow] * 2
    assert verdicts(rows, skip=range(22, 82))[-1]["level"] == "ok"
    assert verdicts(rows + [slow], skip=range(22, 82))[-1]["level"] == "bad"
    # One missing minute is no pause: a restart may cost one.
    rows = [FINE] * 20 + [none] * 2 + [FINE] + [none]
    assert verdicts(rows, skip=[22])[-1]["why"] == "down"


@pytest.mark.parametrize("before, after, over", [
    ([None] * 6, [None] * 6, None),             # still down
    ([200] * 6, [200] * 6, None),               # still slow
    ([200] * 6, FINE, 3),                       # three minutes in a row
    ([None] * 6, FINE, 10),                     # a loss needs ten measured
])
def test_a_pause_does_not_end_a_problem(before, after, over):
    """Twenty minutes off: what it was before stands until enough minutes
    say otherwise."""
    rows = [FINE] * 20 + [before] * 10 + [FINE] * 20 + [after] * 12
    got = [j["level"] for j in verdicts(rows, skip=range(30, 50))[30:]]
    assert got == (["bad"] * 12 if over is None else
                   ["bad"] * (over - 1) + ["ok"] * (13 - over))


def test_the_verdict_is_in_the_minutes_alone(tmp_path):
    """A restart in the middle changes nothing: the state of a problem is
    not kept, it follows from the minutes, also those another version
    wrote."""
    import random
    rnd = random.Random(9)
    rows = [[None if rnd.random() < .06 else rnd.choice((50, 60, 170))
             for _ in range(6)] for _ in range(200)]
    end = 1_800_000_000
    kept, _ = minutes(*rows, end=end)
    store = Store(str(tmp_path / "h.db"), 14)
    store.add_ping([(T.key, m.ts, m.rtts.tobytes()) for m in kept])
    for back in range(0, 60, 7):
        now = end - 60 * back + 3.0
        have = [m for m in kept if m.ts < end - 60 * back]
        want = ping.judge(have[-ping.KEEP_MINUTES:], T, now)
        (_, got, _), = ping.levels(Cfg(T), store, now)
        assert got == want
    store.close()


# -- the check in Health and its event --

class Alerts:
    """The state of a server minute after minute: the check, its event, and
    what is told."""

    def __init__(self, state, monkeypatch):
        from smartdns_dash import alerts, healthcenter

        class Tell(alerts.Notifier):
            name, got = "test", []

            def enabled(self):
                return True

            def send(self, event, lang="en"):
                self.got.append((event["severity"], event["detail_en"]))
                return True
        self.state, self.alerts, self.tell = state, alerts, Tell()
        self.tell.got = []
        state.cfg.ping_targets = [T]
        self.clock = [time.time() // 60 * 60 + 3.0]
        monkeypatch.setattr(time, "time", lambda: self.clock[0])
        monkeypatch.setattr(healthcenter, "Look", lambda *a, **kw: checks.Look(
            *a, **kw, now=self.clock[0]))
        monkeypatch.setattr(state.broadcaster, "publish", _publish)

    def minute(self, *ms, times=1):
        for _ in range(times):
            ts = int(self.clock[0] // 60) * 60
            self.clock[0] += 60
            asyncio.run(self.state._keep_ping([(T, ping.Minute(ts, array(
                "H", [LOST if v is None else round(v * 10) for v in ms])))]))
            self.look()

    def look(self):
        found = [f for f in self.state.health.findings()
                 if f.fingerprint == "health:ping"]
        self.alerts.reconcile(self.state.store, found, now=self.clock[0])
        self.alerts.dispatch(self.state.store, [self.tell])

    def told(self):
        got, self.tell.got = self.tell.got, []
        return got

    def tile(self):
        return next(r for r in self.state.health.current()
                    if r["id"] == "ping")


@pytest.fixture
def seen(cfg, monkeypatch):
    from smartdns_dash.state import AppState
    return Alerts(AppState(cfg), monkeypatch)


def test_health_and_the_event_follow_the_reason_at_once(seen):
    """Slow, then no answer: the level is the same, and it got worse."""
    seen.minute(*FINE, times=5)
    seen.minute(*[200] * 6, times=5)
    (severity, text), = seen.told()
    assert severity == "critical" and "200 ms" in text
    seen.minute(*[None] * 6, times=3)
    (severity, text), = seen.told()
    assert severity == "critical" and "has not answered" in text
    assert "has not answered" in seen.tile()["summary"]["en"]
    event, = seen.state.store.open_events()
    assert "has not answered" in event["detail_en"]
    # Better again, first a loss and then only slow: the texts follow, and
    # nothing is told.
    seen.minute(*[200] * 6, times=2)
    assert "were lost" in seen.tile()["summary"]["en"]
    seen.minute(*[200] * 6, times=20)
    assert "200 ms" in seen.tile()["summary"]["en"]
    assert seen.told() == []
    seen.minute(*FINE, times=3)
    assert [s for s, _ in seen.told()] == ["resolved"]


def test_going_to_and_fro_between_two_reasons_is_told_once(seen):
    """Three minutes dead, one answered, again and again."""
    seen.minute(*FINE, times=5)
    seen.minute(*[200] * 6, times=5)
    seen.told()
    for _ in range(12):
        seen.minute(*[None] * 6, times=3)
        seen.minute(*[200] * 6)
    assert len(seen.told()) == 1
    # Half an hour later it is dead again: that is news.
    seen.minute(*[200] * 6, times=30)
    seen.minute(*[None] * 6, times=3)
    assert len(seen.told()) == 1


@pytest.mark.parametrize("off", [4, 20, 300])
@pytest.mark.parametrize("before", [[None] * 6, [200] * 6])
def test_a_start_of_the_dashboard_does_not_end_an_event(seen, before, off):
    """Off for a while, and the problem is still there afterwards: neither
    "resolved" nor the same alert again. If it is over, it ends soon."""
    seen.minute(*FINE, times=5)
    seen.minute(*before, times=10)
    assert len(seen.told()) == 1
    event, = seen.state.store.open_events()
    seen.clock[0] += off * 60
    # As after a start: nothing is remembered of the minutes before.
    seen.state._ping_levels = {}
    seen.state.health.run([c for c in seen.state.health.checks()
                           if c.id == "ping"])
    seen.look()
    seen.minute(*before, times=5)
    assert seen.told() == []
    assert [e["id"] for e in seen.state.store.open_events()] == [event["id"]]
    seen.minute(*FINE, times=16)
    assert [s for s, _ in seen.told()] == ["resolved"]


def test_a_held_loss_says_when_it_ends(seen):
    one = [50] * 5 + [None]
    seen.minute(*FINE, times=20)
    seen.minute(*one, times=4)
    seen.minute(*FINE, times=14)
    # Its next regular round, within five minutes.
    seen.state.health.run([c for c in seen.state.health.checks()
                           if c.id == "ping"])
    text = seen.tile()["summary"]
    assert "over the limit of 2%, and this ends below 1%" in text["en"]
    assert "از حد ۲٪ بیشتر بود و با کمتر از ۱٪ تمام می‌شود" in text["fa"]


@pytest.mark.parametrize("off", [6, 20, 100])
@pytest.mark.parametrize("interval", [5, 10, 30, 60])
@pytest.mark.parametrize("before, why", [("lossy", "loss"), ("dead", "down")])
def test_after_a_pause_a_loss_says_that_too_little_is_measured(
        seen, interval, before, why, off):
    """Critical, then the dashboard is off, then all is fine: until ten
    minutes are measured nobody can say that it is over, and the text says
    that. Not "0%, and this ends below 5%"."""
    n = 60 // interval
    seen.state.cfg.ping_interval = interval
    seen.minute(*[50] * n, times=20)
    if before == "dead":
        seen.minute(*[None] * n, times=15)
    else:                       # a third, in every minute that has room
        for i in range(15):
            seen.minute(*[None if (i * n + k) % 3 == 0 else 50
                          for k in range(n)])
    assert seen.tile()["level"] == "bad" and seen.told()
    assert ping.levels(seen.state.cfg, seen.state.store,
                       seen.clock[0])[0][1]["why"] == why
    seen.clock[0] += off * 60
    left = took = 0
    while took < 15:
        took += 1
        seen.minute(*[50] * n)
        j, = [j for _, j, _ in ping.levels(seen.state.cfg, seen.state.store,
                                           seen.clock[0])]
        tile = seen.tile()
        text = tile["summary"]
        assert "% of the packets were lost" not in text["en"] or j["loss"] >= 5
        if j["level"] == "ok":
            break
        assert (tile["level"], j["why"]) == ("bad", "loss")
        event, = seen.state.store.open_events()
        assert event["detail_en"] == text["en"]
        if j["loss"] < 5:
            left += 1
            over = j["loss_next"] == "ok"
            assert text["en"].endswith("too little yet to say whether this "
                                       "is " + ("over." if over else
                                                "still critical."))
            assert "آن‌قدر اندازه گرفته نشده" in text["fa"]
            assert "ends below" not in text["en"]
            assert tile["problems"][0]["short"]["en"] == (
                "Target 1: was losing packets")
    assert left
    # The way in is two hours old before ten minutes are measured, if it was
    # off for that long: then three minutes in a row are enough.
    assert took == 10 if off == 20 else 3 <= took <= 14
    assert [s for s, _ in seen.told()] == ["resolved"]


def test_critical_before_a_pause_and_a_warning_after_it(seen):
    """3.3% after the pause is under half of the 10%, but no end either."""
    one = [50] * 5 + [None]
    seen.minute(*FINE, times=20)
    seen.minute(*one, times=15)
    seen.told()
    seen.clock[0] += 1200
    for _ in range(2):
        seen.minute(*one)
        seen.minute(*FINE, times=4)
        if _ == 0:
            assert seen.tile()["summary"]["en"].endswith(
                "to say whether this is still critical.")
            assert "هنوز بحرانی است" in seen.tile()["summary"]["fa"]
            assert seen.tile()["level"] == "bad"
    assert seen.tile()["level"] == "warn"           # ten are measured
    assert "3.3% of the packets were lost." in seen.tile()["summary"]["en"]
    assert seen.told() == []


def test_a_warning_before_a_pause_says_the_same(seen):
    seen.minute(*FINE, times=20)
    seen.minute(*[50] * 5, None, times=5)
    assert seen.tile()["level"] == "warn"
    seen.clock[0] += 1200
    seen.minute(*FINE, times=2)
    assert seen.tile()["level"] == "warn"
    assert seen.tile()["summary"]["en"].endswith("whether this is over.")


# -- the name of a problem --

def old_key(t) -> str:
    import zlib
    return f"{t.slot}-{zlib.crc32(t.key.encode()):08x}"


def test_the_name_of_a_problem_needs_the_servers_secret():
    key = checks.ping_key(Cfg.secret_key, T)
    assert key == checks.ping_key(Cfg.secret_key, T)
    assert key != checks.ping_key("another secret", T)
    assert key != checks.ping_key(Cfg.secret_key,
                                  ping.Target(1, "198.51.100.41"))
    assert old_key(T).split("-")[1] not in key
    assert checks.hidden_key(Cfg.secret_key, key) == key    # only once


def test_an_open_event_of_an_older_version_keeps_going(seen):
    """The names of 1.9.4 are changed where they are kept: the event goes
    on, is not told again, and no old name is left for anybody."""
    seen.minute(*FINE, times=5)
    seen.minute(*[200] * 6, times=5)
    seen.told()
    state, store = seen.state, seen.state.store
    new = checks.ping_key(state.cfg.secret_key, T)

    def older(key):
        return old_key(T)
    store.rename_parts("health:ping", older)
    for ev in store.open_events():
        store._exec("UPDATE events SET parts = ? WHERE id = ?", (json.dumps(
            [{k: v for k, v in p.items() if k != "grade"}
             for p in ev["parts"]]), ev["id"]))
    for p in state.health.results["ping"]["problems"]:
        p["key"] = older("")
        p.pop("grade")
    state.health.rename_ping_keys()
    ev, = store.open_events()
    assert [p["key"] for p in ev["parts"]] == [new]
    assert [p["key"] for p in state.health.results["ping"]["problems"]] == [new]
    seen.minute(*[200] * 6, times=3)
    assert seen.told() == []
    assert old_key(T) not in json.dumps(store.recent_events())


def test_the_charts_answer_says_when_the_dashboard_was_off(client):
    state = client.app.state.dash
    now = time.time()
    state.store._exec("DELETE FROM service_starts")
    state.store.note_start("@dashboard", f"{now - 9000:.3f}", now - 1800, False)
    state.store.note_start("@dashboard", f"{now - 1500:.3f}", now, True)
    want = [[int(now - 1800), int(now - 1500)]]
    for path in ("ping?hours=1", "resources?hours=3", "traffic?hours=6"):
        assert client.get(f"/api/{path}").json()["down"] == want, path


def test_a_viewer_gets_the_pauses_and_no_key_of_a_target(
        cfg, viewer_client, monkeypatch):
    state = viewer_client.app.state.dash
    monkeypatch.setattr(state.cfg, "ping_targets", [T])
    now = int(time.time() // 60 * 60)
    state.store.add_ping([(T.key, now - 60 * i, array(
        "H", [2000] * 6).tobytes()) for i in range(1, 9)])
    assert state.health.run([c for c in state.health.checks()
                             if c.id == "ping"])
    state._alerts_once(state._status_once())
    for path in ("overview", "events", "health", "ping?hours=1"):
        text = viewer_client.get(f"/api/{path}").text
        assert "Target 1" in text or path.startswith("ping"), path
        assert old_key(T) not in text, path
    state.store._exec("DELETE FROM service_starts")
    state.store.note_start("@dashboard", f"{now - 9000:.3f}", now - 1800, False)
    state.store.note_start("@dashboard", f"{now - 1500:.3f}", now, True)
    for path in ("ping?hours=6", "resources?hours=3", "traffic?hours=6"):
        assert viewer_client.get(f"/api/{path}").json()["down"] == [
            [now - 1800, now - 1500]], path


# -- 1.9.6 ---------------------------------------------------------------------

@pytest.fixture
def fresh(cfg):
    """[ping] in the config, and minutes that the service has kept."""
    # The windows are of whole minutes: one that begins in the middle of a
    # test would push the oldest out.
    if (left := 60 - time.time() % 60) < 8:
        time.sleep(left)
    add(cfg, host="198.51.100.40", label="Tunnel exit")
    t, = load(cfg.path).ping_targets
    now = int(time.time() // 60 * 60)

    def kept(*rows):
        store = Store(cfg.history_path)
        store.add_ping([(t.key, now - 60 * (len(rows) - i), array("H", [
            LOST if ms is None else round(ms * 10) for ms in row]).tobytes())
            for i, row in enumerate(rows)])
        store.close()
    return t, kept


@pytest.mark.parametrize("rows, said", [
    ([FINE] * 20, "): ok, 50 ms on average, 0% lost in the last hour"),
    ([FINE] * 17 + [[200] * 6] * 3, "): bad, very slow, 200 ms now, "),
    ([FINE] * 17 + [[100] * 6] * 3, "): warn, slow, 100 ms now, "),
    ([FINE] * 17 + [[None] * 6] * 3, "): bad, no answer, "),
    ([FINE] * 15 + [[50] * 5 + [None]] * 5,
     "): warn, losing packets, 5.6% in 15 minutes, "),
    ([], "): nothing measured yet"),
    ([FINE] * 5 + [[]] * 8, "): nothing measured in the last 5 minutes"),
])
def test_the_command_says_what_the_badge_says(cli, cfg, capsys, fresh, rows,
                                              said):
    t, kept = fresh
    kept(*rows)
    code, out = cli("show")
    assert code == 0 and said in out, out
    main(["-c", cfg.path, "status"])
    assert said in capsys.readouterr().out
    got, = json.loads(cli("show", "--json")[1])["targets"]
    store = Store(cfg.history_path)
    x, = ping.view(load(cfg.path), store, None, 1)["targets"]
    store.close()
    assert (got["level"], got["why"], got["value"]) == (
        x["state"]["level"], x["state"]["why"], x["state"]["value"])


def test_the_command_says_why_a_target_cannot_be_reached(cli, cfg, fresh):
    """Only the service knows. It leaves the reason with its check."""
    t, _ = fresh
    why = {"en": "cannot resolve: no such name", "fa": "x"}
    c = load(cfg.path)
    store = Store(cfg.history_path)

    def note(errors, ago=0.0):
        got = checks.ping(checks.Look(
            c, None, None, resources.Sampler(store), checks.ErrorCounter(),
            ping_errors=errors))
        store.save_check("ping", time.time() - ago,
                         json.dumps({"id": "ping", "data": got.data}))
    note({t.key: why})
    assert "): warn, unreachable: cannot resolve: no such name" in cli(
        "show")[1]
    got, = json.loads(cli("show", "--json")[1])["targets"]
    assert (got["level"], got["why"], got["error"]) == (
        "warn", "unreachable", "cannot resolve: no such name")
    # The read-only account reads the same row: no address, and no key.
    assert t.host not in json.dumps(store.saved_checks())
    note({t.key: why}, ago=3600)
    assert "nothing measured yet" in cli("show")[1]
    note({})
    assert "nothing measured yet" in cli("show")[1]
    # What a version before this one has left.
    store.save_check("ping", time.time(), '{"id": "ping", "data": {}}')
    assert "nothing measured yet" in cli("show")[1]
    store.close()


def test_the_command_says_that_the_history_is_off(cli, cfg, capsys, fresh):
    with open(cfg.path, encoding="utf-8") as fh:
        text = fh.read()
    assert "[history]" in text
    with open(cfg.path, "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"(?s)\[history\].*?(?=\n\[)",
                        "[history]\nenabled = false\n", text))
    assert not load(cfg.path).history_enabled
    code, out = cli("show")
    assert "the history is off" in out and "not known here" in out
    assert "nothing measured" not in out
    got = json.loads(cli("show", "--json")[1])
    assert (got["history"], got["targets"][0]["why"]) == (False, "no_history")
    main(["-c", cfg.path, "status"])
    assert "the history is off" in capsys.readouterr().out


def test_the_minute_that_goes_on_outlives_a_restart(cfg, monkeypatch):
    """What a clean stop has of it is kept, and the next run adds to it."""
    from smartdns_dash.state import AppState
    clock = [int(time.time() // 60 * 60) + 20.0]
    monkeypatch.setattr(ping.time, "time", lambda: clock[0])
    minute = int(clock[0] // 60 * 60)

    async def nothing(self, *a):
        return None
    monkeypatch.setattr(ping.Prober, "_loop", nothing)
    monkeypatch.setattr(ping.Prober, "_flusher", nothing)
    cfg.ping_targets = [T]

    def run(*ms, over=False):
        async def go():
            state = AppState(cfg)
            await state._start_ping()
            for v in ms:
                state.pinger._note(T, v and v / 1000)
            if over:
                clock[0] += 60
                await state.pinger.keep()
            await state.pinger.stop()
            got = state.store.ping_minutes(T.key, minute)
            state.store.close()
            state._pool.shutdown()
            return [(ts, list(array("H", b))) for ts, b in got]
        return asyncio.run(go())
    assert run(50, None) == [(minute, [500, LOST])]
    # A run that measures nothing takes nothing away and doubles nothing.
    assert run() == [(minute, [500, LOST])]
    clock[0] += 10
    assert run(70) == [(minute, [500, LOST, 700])]
    assert run(80, over=True) == [(minute, [500, LOST, 700, 800])]
    # The next minute is a new one.
    assert run(90)[-1] == (minute + 60, [900])


def test_a_change_of_the_settings_does_not_count_a_minute_twice(
        cfg, monkeypatch):
    from smartdns_dash.state import AppState
    clock = [int(time.time() // 60 * 60) + 20.0]
    monkeypatch.setattr(ping.time, "time", lambda: clock[0])
    minute = int(clock[0] // 60 * 60)

    async def nothing(self, *a):
        return None
    monkeypatch.setattr(ping.Prober, "_loop", nothing)
    monkeypatch.setattr(ping.Prober, "_flusher", nothing)

    async def go():
        cfg.ping_targets = [T]
        state = AppState(cfg)
        assert await state._start_ping()
        state.pinger._note(T, 0.05)
        cfg.ping_interval = 30
        assert await state._start_ping()
        assert not await state._start_ping()
        state.pinger._note(T, 0.06)
        clock[0] += 60
        await state.pinger.stop()
        (ts, blob), = state.store.ping_minutes(T.key, minute)
        state.store.close()
        return ts, list(array("H", blob))
    assert asyncio.run(go()) == (minute, [500, 600])


def test_a_known_address_is_pinged_while_its_name_is_looked_up(monkeypatch):
    """The resolver may take longer than several packets."""
    t = ping.Target(1, "game.example.net")
    fake = FakeSocket()
    monkeypatch.setattr(ping, "icmp_socket", lambda source: (fake, False))
    monkeypatch.setattr(ping, "TIMEOUT_S", 5)

    async def go():
        p = ping.Prober([t], interval=0.02)
        asked, answer = [], asyncio.Event()
        found = ["198.51.100.40"]

        async def ask(name):
            asked.append(name)
            if len(asked) > 1:
                await answer.wait()
            return list(found)
        p._ask = ask
        task = asyncio.create_task(p._loop(t, 0))
        while not fake.sent:
            await asyncio.sleep(0.01)
        p._resolved[t.key] = 0.0                # due again
        n = len(fake.sent)
        while len(asked) < 2 or len(fake.sent) < n + 4:
            await asyncio.sleep(0.01)
        assert asked == [t.host] * 2            # once, not at every packet
        last, _ = fake.sent[-1]
        found[:] = ["203.0.113.9"]              # it has moved
        answer.set()
        while p.address[t.key] != "203.0.113.9":
            await asyncio.sleep(0.01)
        # The answer from where it was is an answer to that packet.
        fake.inbox.append(reply(last, "198.51.100.40", time.time()))
        p._readable(fake, False)
        got = [r for m in p.minutes[t.key] for r in m.rtts]
        while fake.sent[-1][1][0] != "203.0.113.9":
            await asyncio.sleep(0.01)
        task.cancel()
        await p.stop()
        return got, p
    got, p = asyncio.run(asyncio.wait_for(go(), 10))
    assert len(got) == 1 and got[0] != LOST
    assert not p._lookups


def test_a_stop_does_not_wait_for_a_name(monkeypatch):
    t = ping.Target(1, "game.example.net")

    async def go():
        p = ping.Prober([t], interval=0.02)
        p.address[t.key] = "198.51.100.40"

        async def never(name):
            await asyncio.sleep(3600)
        p._ask = never

        async def probe(t):
            return None
        p.probe = probe
        await p.start()
        while not p._lookups:
            await asyncio.sleep(0.01)
        await p.stop()
    asyncio.run(asyncio.wait_for(go(), 10))


def test_a_name_that_is_not_found_again_keeps_its_address():
    t = ping.Target(1, "game.example.net")

    async def go():
        p = ping.Prober([t])
        p.address[t.key] = "198.51.100.40"

        async def ask(name):
            raise socket.gaierror(-3, "Temporary failure in name resolution")
        p._ask = ask
        await p._resolve(t)
        return p
    p = asyncio.run(go())
    assert p.address[t.key] == "198.51.100.40"
    why = p.error[t.key]
    assert why["en"] == "cannot resolve: Temporary failure in name resolution"
    assert why["fa"].startswith("آدرس این نام پیدا نشد: ")
    p._answered(t)
    assert p.error == {}


def test_an_old_send_error_is_not_the_reason_for_ever(monkeypatch):
    fake = FakeSocket()
    monkeypatch.setattr(ping, "icmp_socket", lambda source: (fake, False))
    sendto, down = fake.sendto, [True]

    def send(data, addr):
        if down[0]:
            raise OSError(101, "Network is unreachable")
        sendto(data, addr)
    fake.sendto = send

    async def go():
        p = ping.Prober([T])
        p.address[T.key] = T.host
        await p.probe(T)
        said = [p.error.get(T.key)]
        down[0] = False
        await p.probe(T)                # sent, and never answered
        said.append(p.error.get(T.key))
        await p.stop()
        return said
    assert asyncio.run(go()) == [
        {"en": "Network is unreachable", "fa": "Network is unreachable"}, None]


def test_a_tcp_target_that_is_silent_is_not_said_to_be_closed(monkeypatch):
    t = ping.Target(1, "198.51.100.40", method="tcp", port=443)
    outcome = [ConnectionRefusedError(111, "Connection refused"),
               OSError(113, "No route to host"), asyncio.TimeoutError()]

    async def go():
        p = ping.Prober([t])
        p.address[t.key] = t.host
        said = []

        async def connect(s, addr):
            raise outcome[len(said)]
        asyncio.get_running_loop().sock_connect = connect
        for _ in outcome:
            await p.probe(t)
            said.append((p.error.get(t.key) or {}).get("en"))
        return said
    assert asyncio.run(go()) == ["port 443 is closed there",
                                 "No route to host", None]


def test_test_now_says_that_the_port_is_closed(client, cfg, cli, monkeypatch):
    from smartdns_dash import i18n

    async def probe(self, t):
        self._note(t, 0.042)
        self._send_error[t.key] = i18n.M(f"port {t.port} is closed there",
                                         "بسته")

    async def resolve(self, t):
        self.address[t.key] = "198.51.100.40"
    monkeypatch.setattr(ping.Prober, "probe", probe)
    monkeypatch.setattr(ping.Prober, "_resolve", resolve)
    r = client.post("/api/settings/ping/test", headers=client.h, json={
        **PLACE, "method": "tcp", "port": 8443}).json()
    assert (r["avg"], r["error"]["en"]) == (42.0, "port 8443 is closed there")
    code, out = cli("test", "--host", "198.51.100.40", "--method", "tcp",
                    "--port", "8443")
    assert code == 0 and "port 8443 is closed there" in out


@pytest.mark.parametrize("hours", [1, 6, 24, 168])
def test_the_badge_is_not_older_than_the_health_tile(client, cfg, monkeypatch,
                                                     hours):
    """The lines of a week are kept a minute, the verdict never is."""
    state = client.app.state.dash
    monkeypatch.setattr(state.cfg, "ping_targets", [T])
    monkeypatch.setattr(state.broadcaster, "publish", _publish)
    # Kept a minute at every width, however slow this machine is.
    monkeypatch.setattr(ping, "STEPS", dict.fromkeys(ping.STEPS, 3600))
    asked = []
    real = ping.series
    monkeypatch.setattr(ping, "series",
                        lambda *a: asked.append(1) or real(*a))
    now = int(time.time() // 60 * 60)

    def kept(ms, ago):
        rows = [(T, ping.Minute(now - 60 * i, array("H", [
            LOST if ms is None else ms * 10] * 6))) for i in ago]
        asyncio.run(state._keep_ping(rows))
        tile = next(r for r in state.health.current() if r["id"] == "ping")
        return tile["level"], [state.ping_view(hours)["targets"][0][
            "state"]["level"] for _ in range(2)]
    assert kept(50, range(20, 3, -1)) == ("ok", ["ok", "ok"])
    assert kept(None, (3, 2, 1)) == ("bad", ["bad", "bad"])
    assert len(asked) == 1              # for both times, and both asking


def test_a_target_that_is_gone_has_no_problem_any_more(seen):
    """At once, not with the next round of the checks."""
    seen.minute(*FINE, times=5)
    seen.minute(*[None] * 6, times=4)
    assert [s for s, _ in seen.told()] == ["critical"]
    state = seen.state
    for change in (lambda: None, lambda: setattr(
            state.cfg, "ping_targets", [ping.replace(T, enabled=False)])):
        change()

        async def go():
            state._pinging = ([T], 10)
            state._tasks = []
            state._ping_changed()
            await asyncio.gather(*state._tasks)
        asyncio.run(go())
        seen.look()
    assert [s for s, _ in seen.told()] == ["resolved"]
    assert seen.tile()["problems"] == []
    assert not state.health.ping_gone()


def test_a_target_removed_by_the_command_is_noticed_at_the_start(seen):
    seen.minute(*FINE, times=5)
    seen.minute(*[None] * 6, times=4)
    health = seen.state.health
    assert not health.ping_gone()
    seen.state.cfg.ping_targets = [ping.Target(1, "198.51.100.41")]
    assert health.ping_gone()
    seen.state.cfg.ping_targets = []
    assert health.ping_gone()


def test_a_start_looks_at_once_when_a_target_is_gone(seen, cfg, monkeypatch):
    from smartdns_dash.state import AppState
    seen.minute(*FINE, times=5)
    seen.minute(*[None] * 6, times=4)

    async def nothing(self):
        return None
    for poller in ("logs", "grepq", "status", "peer", "peer_moved",
                   "resources", "health"):
        monkeypatch.setattr(AppState, f"_poll_{poller}", nothing)
    looked = []

    async def look(self):
        looked.append(self.health.ping_gone())
    monkeypatch.setattr(AppState, "_look_at_ping", look)

    async def start(targets):
        cfg.ping_targets = targets
        state = AppState(cfg)
        monkeypatch.setattr(state, "_start_ping", lambda: nothing(state))
        await state.start()
        await asyncio.sleep(0)
        await state.stop()
    asyncio.run(start([T]))
    assert looked == []
    asyncio.run(start([]))
    assert looked == [True]


def test_the_reasons_are_persian_on_the_persian_page(cfg, tmp_path):
    from smartdns_dash import i18n
    cfg.ping_targets = [T]
    store = Store(str(tmp_path / "h.db"))
    look = checks.Look(cfg, None, None, resources.Sampler(store),
                       checks.ErrorCounter(), ping_errors={T.key: i18n.M(
                           "the name leads to this server itself",
                           "این نام به خود همین سرور می‌رسد")})
    p, = checks.ping(look).problems
    assert "itself" in p.detail["en"] and "itself" not in p.detail["fa"]
    assert "همین سرور می‌رسد" in p.detail["fa"]
    store.close()
