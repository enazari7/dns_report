"""Is this server's way out open (wayout.py)? From the ping targets and the
connections that there are anyway."""

from __future__ import annotations

from array import array
from collections import deque
from types import SimpleNamespace

import pytest

from smartdns_dash import health, ping, wayout
from smartdns_dash.store import Store

T0 = 1_785_000_000.0 // 60 * 60


class World:
    """Targets that answer or do not, and connections that work or do not;
    a look every 15 seconds."""

    def __init__(self, cfg, targets=2, inside=0, interval=10):
        self.store = Store(cfg.history_path)
        self.now, self.rows, self.interval = T0, deque(maxlen=2000), interval
        self.targets = [ping.Target(i + 1, f"203.0.113.{i + 1}")
                        for i in range(targets)] + [
            ping.Target(3, "10.20.0.1") for _ in range(inside)]
        self.answers = {t.key: True for t in self.targets}
        self.conns, self.fail, self.alone = 0, 0.0, False
        self.restart()
        self.kw = {}

    def restart(self):
        self.pinger = SimpleNamespace(
            targets=self.targets, address={t.key: t.host
                                           for t in self.targets},
            minutes={t.key: deque(maxlen=120) for t in self.targets},
            interval=self.interval, latest={})
        self.way = wayout.WayOut(self.store, lambda: self.pinger,
                                 lambda: reversed(self.rows))
        return self

    def go(self, seconds):
        for _ in range(int(seconds)):
            self.now += 1
            if self.now % self.interval == 0:
                for t in self.targets:
                    rows = self.pinger.minutes[t.key]
                    if not rows or rows[-1].ts != self.now // 60 * 60:
                        rows.append(ping.Minute(int(self.now // 60 * 60),
                                                array("H")))
                    rows[-1].rtts.append(
                        500 if self.answers[t.key] else ping.LOST)
            if self.conns and self.now % 5 == 0:
                for i in range(self.conns):
                    n = len(self.rows) + i
                    self.rows.append({
                        "ts": self.now, "unused": False,
                        "client_ip": "one" if self.alone else f"c{n % 7}",
                        "sni": f"n{n % 11}.example.com",
                        "problem": (n % 10) < 10 * self.fail})
            if self.now % 15 == 0:
                self.way.look(self.now, **self.kw)
        return self

    def outside(self, ok):
        for t in self.targets:
            if not t.host.startswith("10."):
                self.answers[t.key] = ok
        return self


@pytest.fixture
def world(cfg):
    made = []

    def make(**kw):
        made.append(World(cfg, **kw))
        return made[-1]
    yield make
    for w in made:
        w.store.close()


def test_all_targets_silent_is_a_tunnel_that_is_down(world):
    w = world().go(300).outside(False)
    began = w.now
    w.go(60)
    assert w.way.down is None               # not at the first lost packets
    w.go(45)
    assert abs(w.way.down - began) <= 10
    f, = w.way.findings()
    assert (f.fingerprint, f.severity) == ("net:tunnel", "critical")
    assert health._is_proxy(f, "sniproxy")
    w.go(900).outside(True)
    ended = w.now
    w.go(50)
    assert w.way.down is None and not w.way.findings()
    a, b = w.way.last
    assert abs(a - began) <= 10 and abs(b - ended) <= 11
    assert w.way.between(ended - 100, w.now) == (a, b)
    assert w.way.between(ended + 4000, w.now) is None


def test_one_packet_that_came_through_is_no_way_out(world):
    w = world(interval=60).go(300).outside(False).go(400)
    assert w.way.down is not None
    for _ in range(3):
        w.outside(True).go(60)
        assert w.way.down is not None
        w.outside(False).go(60)
        assert w.way.down is not None
    w.outside(True).go(180)
    assert w.way.down is None


def test_one_target_alone_may_be_gone_itself(world):
    w = world(targets=1).go(300).outside(False).go(600)
    assert w.way.down is None
    w.conns, w.fail = 1, 0.8
    w.go(120)
    assert w.way.down is not None


def test_or_telegram_is_silent_too(world):
    w = world(targets=1).go(300).outside(False)
    w.kw = {"silent": True}
    w.go(120)
    assert w.way.down is not None


def test_one_of_two_is_not_the_tunnel(world):
    w = world().go(300)
    w.answers[w.targets[0].key] = False
    assert w.go(900).way.down is None


def test_connections_that_work_say_otherwise(world):
    w = world()
    w.conns, w.fail = 2, 0.1
    w.go(300).outside(False).go(900)
    assert w.way.down is None               # both targets may refuse a ping


def test_a_target_inside_says_nothing(world):
    w = world(targets=1, inside=1)
    w.conns, w.fail = 1, 1.0
    w.go(300).outside(False).go(200)
    assert w.way.down is not None


def test_a_target_that_never_answered_does_not_count(world):
    w = world(targets=2).outside(False).go(900)
    assert w.way.down is None


@pytest.mark.parametrize("conns, fail, alone, down", [
    (2, 1.0, False, True), (2, 0.8, False, False), (2, 1.0, True, False)])
def test_without_targets_the_connections_tell(world, conns, fail, alone,
                                              down):
    w = world(targets=0)
    w.conns, w.fail, w.alone = conns, fail, alone
    w.go(300)
    assert (w.way.down is not None) is down
    if down:
        w.fail = 0.0
        w.go(300)
        assert w.way.down is None


def test_one_packet_that_comes_through_is_no_way_out(world):
    w = world().go(300).outside(False).go(200)
    w.outside(True).go(10).outside(False).go(120)
    assert w.way.down is not None


def test_a_restart_in_the_middle(world):
    w = world().go(300).outside(False).go(200)
    down = w.way.down
    w.restart().go(300)
    assert w.way.down == down
    w.outside(True).go(60)
    assert w.way.down is None and w.way.last[0] == down


def test_a_start_while_it_is_down(world):
    """What the history knows of the targets is enough to tell."""
    w = world().go(300)
    for t in w.targets:
        w.store.add_ping([(t.key, m.ts, m.rtts.tobytes())
                          for m in w.pinger.minutes[t.key]])
    w.outside(False).restart().go(150)
    assert w.way.down is not None


def test_nobody_can_tell_any_more(world):
    w = world(targets=0)
    w.conns, w.fail = 2, 1.0
    w.go(300)
    w.conns = 0
    w.go(600)
    assert w.way.down is not None           # still what was known last
    w.go(1500)
    assert w.way.down is None


def test_slow_probes(world):
    w = world(interval=60).go(900).outside(False)
    w.go(240)
    assert w.way.down is None               # six of them take six minutes
    w.go(240)
    assert w.way.down is not None


def test_many_looks_cost_nothing_to_speak_of(world):
    """Two targets with two hours in memory and 2,000 connections."""
    import time
    w = world()
    w.conns, w.fail = 1, 0.1
    w.go(7200)
    t = time.process_time()
    for _ in range(100):
        w.way.look(w.now)
    assert (time.process_time() - t) / 100 < 0.005


# --------------------------------------------------------------------------
# 1.20.1
# --------------------------------------------------------------------------

def test_it_is_open_when_connections_work_though_no_ping_comes_back(world):
    """The tunnel came back by a way that drops pings."""
    w = world()
    w.conns, w.fail = 2, 1.0
    w.go(300).outside(False).go(200)
    assert w.way.down is not None
    w.fail = 0.0
    w.go(600)
    assert w.way.down is None


def _clock_back(w) -> None:
    w.now -= 12600                      # the prober drops what is ahead
    for t in w.targets:
        w.pinger.minutes[t.key].clear()


def test_a_clock_set_back_neither_keeps_it_down_nor_hides_it(world):
    w = world().go(300).outside(False).go(200)
    assert w.way.down is not None
    _clock_back(w)
    w.outside(True).go(1800)
    assert w.way.down is None
    _clock_back(w)
    w.go(300).outside(False).go(1800)
    assert w.way.down is not None


def test_it_is_known_from_the_start_that_it_was_down(world):
    """Before the first look the neighbour may ask already."""
    w = world().go(300).outside(False).go(200)
    again = wayout.WayOut(w.way.store, lambda: None, lambda: [])
    assert again.down == w.way.down is not None
