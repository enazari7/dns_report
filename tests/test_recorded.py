"""What the activity log has, and what it says of what it does not have: a
network card that goes down or is made again, VLANs, a limit, a full disk, and
the time before the recording began (1.9.7).

No packet socket is opened: the kernel here is a table of cards. The real one
is asked in tests/capture_sandbox.sh."""

from __future__ import annotations

import csv
import errno
import io
import json
import os
import pathlib
import re
import select
import time
from types import SimpleNamespace

import pytest

from smartdns_dash import settings
from smartdns_dash.activity import capture as cap
from smartdns_dash.activity import collector as coll
from smartdns_dash.activity import interfaces as itf
from smartdns_dash.activity import overview, reads, search, store, views

DAY = 86400
CLIENT = "198.51.100.23"
NOBODY = "192.0.2.99"


@pytest.fixture
def cfg(deployment, tmp_path):
    p = pathlib.Path(deployment.config)
    text = p.read_text()
    for s, k, v in (("activity", "dir", str(tmp_path / "activity")),
                    ("activity", "enabled", "true")):
        text = settings.set_ini(text, s, k, v)
    p.write_text(text)
    pathlib.Path(deployment.https_log).write_text("")
    from smartdns_dash.config import load
    got = load(str(p))
    store.ensure_dirs(got.activity_dir)
    return got


# --------------------------------------------------------------------------
# network cards
# --------------------------------------------------------------------------

class Kernel:
    """The cards of a machine, by name: their numbers. A socket hears what
    leaves by the card it was bound to, not by one of the same name."""

    def __init__(self):
        self.cards, self.last, self.sockets = {}, 1, []
        self.slept = []

    def make(self, *names):
        for n in names:
            self.last += 1
            self.cards[n] = self.last

    def index(self, name):
        if name not in self.cards:
            raise OSError("no interface with this name")
        return self.cards[name]

    def open(self):
        return {s.name: s for s in self.sockets if not s.closed}

    def install(self, monkeypatch):
        kernel = self

        class Socket:
            def __init__(self, *_a):
                self.closed, self.error, self.programs = False, 0, 0
                kernel.sockets.append(self)
                self.fd = 100 + len(kernel.sockets)

            def setsockopt(self, _level, what, _value):
                self.programs += what == cap.SO_ATTACH_FILTER

            def getsockopt(self, _level, what, _size=0):
                if what == cap.socket.SO_ERROR:
                    got, self.error = self.error, 0
                    return got
                return cap.struct.pack("III", 1, 0, 0)

            def bind(self, addr):
                self.name = addr[0]
                if self.name not in kernel.cards:
                    raise OSError(errno.ENODEV, "No such device")

            def fileno(self):
                return self.fd

            def close(self):
                self.closed = True

        class Ring(bytearray):
            def close(self):
                pass

        class Poll:
            def __init__(self):
                self.of = []

            def register(self, s, _what):
                self.of.append(s)

            def unregister(self, s):
                self.of.remove(s)

            def poll(self, _ms):
                return [(s.fd, select.POLLERR) for s in self.of if s.error]
        monkeypatch.setattr(cap.socket, "socket", Socket)
        monkeypatch.setattr(cap.socket, "if_nametoindex", self.index)
        monkeypatch.setattr(cap.mmap, "mmap",
                            lambda fd, n: Ring(cap.BLOCK * cap.BLOCKS))
        monkeypatch.setattr(cap.select, "poll", Poll)
        # Only the capture's own: the tests' sleeps are real.
        monkeypatch.setattr(cap, "time", SimpleNamespace(
            sleep=self.slept.append), raising=False)
        return self


@pytest.fixture
def kernel(monkeypatch):
    k = Kernel().install(monkeypatch)
    k.make("lo", "eth0", "eth1")
    return k


def test_a_card_that_goes_down_does_not_keep_the_reader_busy(kernel):
    c = cap.Capture(frozenset(), ["eth0", "eth1"])
    down = kernel.open()["eth0"]
    down.error = errno.ENETDOWN
    assert c.read(lambda *a: None) == 0
    assert down.error == 0 and c._poll.poll(0) == []    # it waits again
    # Whatever the kernel does: never again and again without a pause.
    assert kernel.slept == [0.5]
    kernel.slept.clear()
    c.read(lambda *a: None)
    assert kernel.slept == []


class Clock:
    def __init__(self):
        self.t = time.time() - 7200

    def __call__(self):
        return self.t


class Recorder:
    """A recorder whose minutes come when the test says so."""

    def __init__(self, cfg, *names, source=itf.FROM_SOCKETS):
        self.clock = Clock()
        self.now = itf.Choice(list(names), source, ["192.0.2.1"])
        self.c = coll.Collector(cfg, clock=self.clock,
                                where=lambda _cfg: self.now)

    def minutes(self, n=1):
        for _ in range(n):
            self.clock.t += 60
            self.c._write_minute()
            found, self.c._found = self.c._found, None
            self.c._follow(found)


def test_a_card_made_again_is_recorded_again_and_the_others_go_on(
        cfg, kernel, capsys):
    r = Recorder(cfg, "eth0", "eth1")
    r.minutes(2)
    was = kernel.open()
    kernel.make("eth0")                     # deleted, and made again
    began = r.clock()
    r.minutes()
    now = kernel.open()
    assert now["eth1"] is was["eth1"]
    assert now["eth0"] is not was["eth0"] and was["eth0"].closed
    assert r.c.cap.interfaces == ["eth1", "eth0"]
    assert "records on eth0 again" in capsys.readouterr().out
    # Said, as it may be what a complaint is about.
    (a, b, what), = store.unrecorded(cfg.activity_dir)
    assert a <= began and b == r.clock() and what == "some"
    assert not (r.c.stopping or r.c.lost)
    # What the kernel counted for the closed one is not forgotten.
    assert r.c.cap.stats()["kernel_packets"] == 3
    assert r.c.cap.stats()["kernel_packets"] == 2
    r.minutes(3)
    assert kernel.open() == now


def test_a_card_that_flaps_never_ends_the_recorder(cfg, kernel):
    r = Recorder(cfg, "eth0", "eth1")
    steady = kernel.open()["eth1"]
    for n in range(12):
        if n % 3 == 1:
            del kernel.cards["eth0"]
        else:
            kernel.make("eth0")
        r.now.interfaces.reverse()              # nor does their order
        r.minutes()
        assert kernel.open()["eth1"] is steady
    assert not (r.c.stopping or r.c.lost)
    assert len(kernel.sockets) == 2 + 12        # one try each minute


def test_only_another_order_of_the_cards_changes_nothing(cfg, kernel):
    r = Recorder(cfg, "eth0", "eth1")
    was = kernel.open()
    for _ in range(4):
        r.now = itf.Choice(r.now.interfaces[::-1], itf.FROM_SOCKETS,
                           ["192.0.2.1"])
        r.minutes()
    assert kernel.open() == was and len(kernel.sockets) == 2
    assert store.unrecorded(cfg.activity_dir) == []


def test_an_address_that_moved_to_another_card_is_followed(cfg, kernel):
    r = Recorder(cfg, "eth0")
    r.minutes()
    moved = r.clock()
    r.now = itf.Choice(["eth1"], itf.FROM_SOCKETS, ["192.0.2.1"])
    r.minutes()                         # once: perhaps dnsdist just starts
    assert list(kernel.open()) == ["eth0"]
    r.minutes()
    assert list(kernel.open()) == ["eth1"]
    assert r.c.status()["interfaces"]["interfaces"] == ["eth1"]
    (a, b, what), = store.unrecorded(cfg.activity_dir)
    assert a <= moved and b == r.clock() and what == "dns"


@pytest.mark.parametrize("now", [
    itf.Choice(["eth1"], itf.FROM_ENV, ["192.0.2.1"]),       # not running
    itf.Choice(error="could not list the interfaces' addresses"),
    itf.Choice(["eth1"], itf.FROM_SOCKETS, ["192.0.2.1"],
               error="no interface of this server carries it")])
def test_what_is_not_known_for_a_moment_changes_nothing(cfg, kernel, now):
    r = Recorder(cfg, "eth0")
    was, r.now = kernel.open(), now
    r.minutes(5)
    assert kernel.open() == was and not r.c.lost
    assert store.unrecorded(cfg.activity_dir) == []


def test_a_search_for_the_cards_that_breaks_ends_nothing(cfg, kernel):
    r = Recorder(cfg, "eth0")

    def broken(_cfg):
        raise KeyError("x")
    r.c._find = broken
    r.minutes(3)
    assert list(kernel.open()) == ["eth0"] and not r.c.stopping


def test_with_no_card_left_it_ends_as_one_that_does_not_open(
        cfg, kernel, monkeypatch, log_line, deployment):
    """Not "recording" for ever: the state says why, the service tries again
    after 1, 5 and 15 minutes, and what the proxy logs meanwhile is there
    once."""
    clock = Clock()

    def where(_cfg):
        return itf.Choice(["eth0"], itf.FROM_CONFIG)
    made = []

    def collector(cfg):
        made.append(real(cfg, where=where, clock=clock))
        made[-1].cap.read = lambda sink, wait_ms: step()
        return made[-1]
    names, after = [], []

    def step():
        """Half a minute, with a connection in it."""
        time.sleep(0.01)                # the writer thread's turn
        clock.t += 30
        if len(made) == 1 and len(names) == 4:
            kernel.cards.pop("eth0", None)
        names.append(f"c{len(names)}.example.com")
        with open(deployment.https_log, "a") as fh:
            fh.write(log_line(0, names[-1], 10, 10, client=CLIENT))
        if len(made) == 2:
            after.append(names[-1])
            made[-1].stopping = len(after) > 20
        assert len(names) < 2000            # it ends by itself
        return 0
    real = coll.Collector
    monkeypatch.setattr(coll, "Collector", collector)
    monkeypatch.setattr(coll.signal, "signal", lambda *a: None)
    assert coll.main(cfg) == coll.EXIT_NO_CAPTURE
    st = coll.read_status(cfg)
    assert st["state"] == "failed"
    assert st["error"] == ("cannot open the network capture on eth0: "
                           "[Errno 19] No such device")
    assert st["written_until"]
    assert coll.main(cfg) == coll.EXIT_NO_CAPTURE       # still not there
    kernel.make("eth0")
    clock.t += 300
    assert coll.main(cfg) == 0
    got = [r["name"] for r in search.rows(cfg.activity_dir, store.Query(
        0, int(time.time()) + DAY)) if r["kind"] == "conn"]
    assert sorted(got) == sorted(names)
    assert {what for _, _, what in store.unrecorded(cfg.activity_dir)} == {
        "dns"}


def test_one_of_two_named_cards_is_gone(cfg, kernel):
    r = Recorder(cfg, "eth0", "eth1", source=itf.FROM_CONFIG)
    del kernel.cards["eth1"]
    r.minutes(4)
    assert list(kernel.open()) == ["eth0"] and not r.c.lost
    r.c.write_status()
    h = overview.header(cfg)
    said, = [p for p in h["problems"] if p["code"] == "no_card"]
    assert "eth1" in said["text"]["en"] and "eth1" in said["text"]["fa"]
    assert "no_card" in overview.summary(cfg, h=h)["problems"]
    kernel.make("eth1")
    r.minutes()
    r.c.write_status()
    assert sorted(kernel.open()) == ["eth0", "eth1"]
    assert not [p for p in overview.header(cfg)["problems"]
                if p["code"] == "no_card"]


def test_an_address_on_no_card_is_not_shown_as_recorded(cfg, kernel):
    r = Recorder(cfg, "eth0")
    r.now = itf.Choice(["eth0"], itf.FROM_SOCKETS,
                       ["192.0.2.1", "192.0.2.7"], ["192.0.2.7"])
    r.minutes()
    r.c.write_status()
    h = overview.header(cfg)
    assert h["addresses"] == ["192.0.2.1"] and h["unmatched"] == ["192.0.2.7"]
    assert "on no interface now: 192.0.2.7" in h["found_from"]
    said, = [p for p in h["problems"] if p["code"] == "unmatched"]
    assert "192.0.2.7" in said["text"]["en"] and said["level"] == "info"
    assert "unmatched" not in overview.summary(cfg, h=h)["problems"]
    r.now = itf.Choice(["eth0"], itf.FROM_SOCKETS, ["192.0.2.1", "192.0.2.7"])
    r.minutes()
    r.c.write_status()
    assert overview.header(cfg)["addresses"] == ["192.0.2.1", "192.0.2.7"]


# --------------------------------------------------------------------------
# VLANs
# --------------------------------------------------------------------------

VLAN_CONFIG = """\
VLAN Dev name\t | VLAN ID
Name-Type: VLAN_NAME_TYPE_RAW_PLUS_VID_NO_PAD
eth0.100       | 100  | eth0
eth0.200       | 200  | eth0
eth1.100       | 100  | eth1
"""


def answer():
    """The start of an IPv4 packet from UDP port 53."""
    return bytes([0x45, *[0] * 8, 17, *[0] * 10]) + b"\0\x35" + bytes(20)


@pytest.mark.parametrize("inline", [False, True])
def test_a_vlans_answers_are_left_to_its_own_capture(inline):
    out = cap.PACKET_OUTGOING
    prog = cap.bpf_program(1, (100, 300))

    def kept(tag, prog=prog):
        return cap.run_bpf(prog, answer(), out, 2, tag, inline) > 0
    assert not kept(100) and not kept(300)
    assert not kept(0x6000 | 100)               # with a priority
    assert kept(None) and kept(200) and kept(0)
    assert kept(100, cap.bpf_program(1))
    assert cap.run_bpf(prog, answer(), 0, 2) == 0       # what comes in


def test_only_what_is_found_by_itself_leaves_vlans_out(tmp_path, monkeypatch):
    path = tmp_path / "config"
    path.write_text(VLAN_CONFIG)
    monkeypatch.setattr(itf, "VLANS", str(path))
    monkeypatch.setattr(itf, "interface_addresses", lambda: {
        "eth0": ["192.0.2.1"], "eth0.100": ["192.0.2.65"],
        "eth0.200": ["192.0.2.129"], "eth1.100": ["192.0.2.193"]})
    monkeypatch.setattr(itf, "listening", lambda: [
        "192.0.2.1", "192.0.2.65", "192.0.2.193"])
    auto = SimpleNamespace(activity_interfaces=[], bind_ips=list)
    got = itf.find(auto)
    assert got.interfaces == ["eth0", "eth0.100", "eth1.100"]
    assert got.vlans == {"eth0": {"eth0.100": 100}}
    named = SimpleNamespace(activity_interfaces=["eth0", "eth0.100"],
                            bind_ips=list)
    assert itf.find(named).vlans == {}
    path.unlink()                               # a kernel without VLANs
    assert itf.find(auto).vlans == {}


def test_a_vlan_that_comes_and_goes_changes_what_its_parent_records(
        cfg, kernel):
    kernel.make("eth0.100")
    r = Recorder(cfg, "eth0")
    ring, = r.c.cap.rings
    assert ring.prog == cap.bpf_program(2)
    r.now = itf.Choice(["eth0", "eth0.100"], itf.FROM_SOCKETS, ["192.0.2.1"],
                       vlans={"eth0": {"eth0.100": 100}})
    r.minutes(2)
    assert r.c.cap.rings[0] is ring
    assert ring.prog == cap.bpf_program(2, (100,))
    # Deleted: until it is there again its answers, if any, are the parent's.
    del kernel.cards["eth0.100"]
    r.minutes()
    assert r.c.cap.rings == [ring] and ring.prog == cap.bpf_program(2)
    # And from the first moment, when both are there at the start.
    c = cap.Capture(frozenset(), ["eth0"], vlans={"eth0": {"eth0.9": 9}})
    assert c.rings[0].prog == cap.bpf_program(2)
    kernel.make("eth0.9")
    choice = itf.Choice(["eth0", "eth0.9"], vlans={"eth0": {"eth0.9": 9}})
    c, _ = coll.open_capture(cfg, where=lambda _c: choice)
    assert c.rings[0].prog == cap.bpf_program(2, (9,))


# --------------------------------------------------------------------------
# when nothing was recorded
# --------------------------------------------------------------------------

class NoPackets:
    def __init__(self, *_a):
        self.interfaces, self.packets = ["eth-test"], 0

    def read(self, sink, wait_ms=500):
        return 0

    def close(self):
        pass


def recorder(cfg, at):
    clock = at if callable(at) else lambda: at
    return coll.Collector(cfg, capture=NoPackets, clock=clock,
                          where=lambda _c: itf.Choice(["eth-test"]))


def ran(cfg, at, ip=CLIENT):
    """A recorder that ran at `at` and had something to record."""
    c = recorder(cfg, at)
    if ip:
        c.writer.add_dns(int(at), ip, "a.example.com", 1, 0, True)
    c.minute()
    c.write_status()
    c.writer.close()
    return c


def verdict(cfg, at, now, ip=NOBODY):
    gaps = overview.gaps_in(overview.log_gaps(cfg, now), at - 300, at + 301)
    got = views.complaint(cfg.activity_dir, ip, int(at), 300, gaps=gaps)
    return [(f["code"], f["text"]["en"]) for f in got["findings"]]


CAPPED = {"why": "limit", "percent": 50, "max_percent": 85, "warn": True,
          "near": "limit", "capped": True, "total_bytes": 1, "bytes": 1,
          "max_bytes": 1, "free_bytes": 1}


@pytest.mark.parametrize("end", ["stopped", "killed", "failed", "by 1.9.6"])
def test_stopped_at_a_limit_and_started_again_nothing_was_recorded(
        cfg, monkeypatch, end):
    now = [time.time() - 7200]
    ran(cfg, now[0] - DAY)
    c = recorder(cfg, lambda: now[0])
    c.minute()
    real = store.disk
    monkeypatch.setattr(store, "disk", lambda *a: CAPPED)
    c.minute()
    assert c.capped
    at = now[0] + 1800
    now[0] += 3600
    c.minute()
    c.write_status()                            # killed: its last word
    c.writer.close()
    if end in ("stopped", "by 1.9.6"):
        coll.write_stopped(cfg, c.status(), "", c.clock)
        if end == "by 1.9.6":
            os.unlink(os.path.join(cfg.activity_dir, store.UNRECORDED))
    if end == "failed":                         # and then no card
        coll.write_failed(cfg, "no such device", {}, lambda: now[0] + 30)
    monkeypatch.setattr(store, "disk", real)    # the limit was raised
    stopped, now[0] = now[0], now[0] + 900
    c = recorder(cfg, lambda: now[0])
    c.minute()
    c.write_status()
    c.writer.close()
    kinds = {what: (a, b) for a, b, what in store.unrecorded(
        cfg.activity_dir) if b > now[0] - DAY / 2}
    assert kinds["all"][0] < at < kinds["all"][1] <= stopped + 60
    assert kinds["dns"][1] == now[0]            # off: those are read back
    (code, text), = verdict(cfg, at, now[0] + 5)
    assert code == "gap" and "nothing was recorded" in text


def test_a_complaint_about_a_time_before_the_recording_began(cfg):
    now = time.time()
    coll.note_first_start(cfg, now - 1800)
    c = recorder(cfg, now - 1800)
    coll.note_beginning(cfg, c.started)
    c.minute()
    c.clock = lambda: now
    c.minute()
    c.write_status()
    c.writer.close()
    for at in (now - 7200, now - 3 * DAY, now - 1800):
        (code, text), = verdict(cfg, at, now)
        assert code == "gap" and "the recording began then" in text
    assert [x for x, _ in verdict(cfg, now - 900, now)] == ["silent"]
    # What a later start notes does not move it.
    coll.note_beginning(cfg, now)
    assert coll.read_notes(cfg)["began"]["ts"] == now - 1800


def test_a_server_that_never_recorded_says_so(cfg):
    now = time.time()
    (code, text), = verdict(cfg, now, now)
    assert code == "gap" and "Nothing was recorded on this server" in text


def hours_ago(day, hours):
    """A time on the log day `day` days ago."""
    return store._utc_midnight(store.day_of(time.time() - day * DAY)) \
        + hours * 3600


@pytest.mark.parametrize("first_start, says", [
    # Begun with 1.9.1 or later: its first recorder left a note.
    (hours_ago(5, 9.9), "the recording began then"),
    # From before 1.9.1: the first thing it has.
    (hours_ago(2, 1), "The log begins at"), (None, "The log begins at")])
@pytest.mark.parametrize("noted", [True, False])
def test_a_server_that_began_before_197(cfg, first_start, says, noted):
    now = time.time()
    ran(cfg, hours_ago(5, 10))
    for day in (4, 3, 2, 1):
        ran(cfg, hours_ago(day, 10))
    os.unlink(os.path.join(cfg.activity_dir, store.UNRECORDED))
    if first_start:
        coll.write_notes(cfg, {"first_start": {"version": "1.9.2",
                                               "ts": first_start}})
    if noted:                                   # 1.9.7 has started
        coll.note_beginning(cfg, now)
    (code, text), = verdict(cfg, hours_ago(5, 7), now)
    assert code == "gap" and says in text
    (code, text), = verdict(cfg, hours_ago(9, 7), now)
    assert code == "gap" and says in text
    assert [x for x, _ in verdict(cfg, hours_ago(5, 12), now)] == ["silent"]
    assert [x for x, _ in verdict(cfg, hours_ago(4, 1), now)] == ["silent"]
    # Its first days were deleted: the rest of what there was is whole.
    store.delete_day(cfg.activity_dir, store.day_of(hours_ago(5, 0)))
    if first_start == hours_ago(5, 9.9) or noted:
        assert [x for x, _ in verdict(cfg, hours_ago(4, 1), now)] == [
            "silent"]
    (code, text), = verdict(cfg, hours_ago(5, 12), now)
    assert code == "gap" and "deleted" in text


def test_a_day_that_is_not_there_is_not_a_silent_one(cfg):
    now = time.time()
    for day in (6, 3, 2, 1):
        ran(cfg, hours_ago(day, 10))
    os.unlink(os.path.join(cfg.activity_dir, store.UNRECORDED))
    (code, text), = verdict(cfg, hours_ago(4, 12), now)
    assert code == "gap" and "nothing at all" in text
    assert [x for x, _ in verdict(cfg, hours_ago(2, 12), now)] == ["silent"]
    # Known to be a time off: said once.
    store.note_unrecorded(cfg.activity_dir, hours_ago(6, 11),
                          hours_ago(3, 9), "all")
    (code, text), = verdict(cfg, hours_ago(4, 12), now)
    assert "the recorder was off" in text


def test_a_beginning_by_a_wrong_clock_hides_nothing(cfg):
    """The clock was a year ahead when it was first switched on."""
    now = time.time()
    coll.write_notes(cfg, {"began": {"ts": now + 365 * DAY, "sure": True}})
    for day in (3, 2, 1):
        ran(cfg, hours_ago(day, 10))
    os.unlink(os.path.join(cfg.activity_dir, store.UNRECORDED))
    assert [x for x, _ in verdict(cfg, hours_ago(2, 12), now)] == ["silent"]


def test_not_all_answers_is_not_none_of_them(cfg):
    base, t = cfg.activity_dir, time.time() - 5000
    note = store.note_unrecorded
    note(base, t, t + 100, "some")
    gap, = overview.gaps_in(overview.log_gaps(cfg), t, t + 50)
    assert "not all DNS answers" in gap.text["en"] and gap.dns_only
    note(base, t + 300, t + 400, "dns")
    assert [e[2] for e in store.unrecorded(base)] == ["some", "dns"]
    note(base, t - 10, t + 110, "dns")          # that says more
    assert [e[2] for e in store.unrecorded(base)] == ["dns", "dns"]
    for n in range(4):
        note(base, t + 1000 + n * 500, t + 1100 + n * 500, "some")
    many, = overview.gaps_in(overview.log_gaps(cfg), t, t + 5000)
    assert "At 6 times" in many.text["en"]
    assert "not all DNS answers" in many.text["en"]


# --------------------------------------------------------------------------
# a full disk
# --------------------------------------------------------------------------

@pytest.fixture
def full_disk(monkeypatch):
    """No file can be made or written; what is there can go."""
    real_open, real_os = open, os.open

    def no_space(path):
        raise OSError(errno.ENOSPC, "No space left on device", str(path))

    def opened(path, mode="r", *a, **kw):
        return no_space(path) if set(mode) & set("wax+") and "activity" in \
            str(path) else real_open(path, mode, *a, **kw)

    def os_open(path, flags, *a, **kw):
        return no_space(path) if flags & os.O_CREAT and not os.path.exists(
            path) else real_os(path, flags, *a, **kw)

    def fill():
        monkeypatch.setattr("builtins.open", opened)
        monkeypatch.setattr(os, "open", os_open)
    return fill


def test_a_full_disk_does_not_keep_old_days(cfg, full_disk):
    base, now = cfg.activity_dir, time.time()
    for ago in (40, 39, 5, 1):
        ran(cfg, now - ago * DAY)
    clock = store.Clock(base, lambda: 0.0)
    clock.now(now, store.days(base))
    for name in (".housekeeping.lock",):        # nothing made it yet
        with pytest.raises(FileNotFoundError):
            os.unlink(os.path.join(base, name))
    full_disk()
    pol = store.Policy(30, 30)
    done = store.housekeeping(base, now, pol, 1 << 40, clock=clock)
    assert [e["action"] for e in done] == ["deleted", "deleted"]
    assert len(store.days(base)) == 2


def test_the_time_is_known_while_it_cannot_be_noted(cfg, full_disk):
    base, t = cfg.activity_dir, [0.0]
    start = time.time()
    clock = store.Clock(base, lambda: t[0])
    clock.now(start)
    full_disk()
    # Hours of it are no jump; a real one still is.
    for _ in range(100):
        t[0] += 3600
        assert clock.now(start + t[0]) == start + t[0]
    t[0] += 3600
    assert clock.now(start + t[0] + 90 * DAY) < start + t[0] + DAY
    assert not os.path.exists(clock.path + ".tmp")


def test_no_capture_on_a_full_disk_still_deletes(cfg, full_disk, monkeypatch):
    now = time.time()
    for ago in (400, 1):
        ran(cfg, now - ago * DAY)
    store.Clock(cfg.activity_dir).now(now)

    def refuse(*_a, **_k):
        raise coll.CaptureError("no such device")
    monkeypatch.setattr(coll, "open_capture", refuse)
    os.close(coll.take_lock(cfg))
    full_disk()
    monkeypatch.setattr(os, "write", lambda *a: (_ for _ in ()).throw(
        OSError(errno.ENOSPC, "No space left on device")))
    assert coll.main(cfg) == coll.EXIT_NO_CAPTURE
    assert list(store.days(cfg.activity_dir)) == [store.day_of(now - DAY)]


# --------------------------------------------------------------------------
# the reads as functions
# --------------------------------------------------------------------------

@pytest.fixture
def panel(cfg):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    now = time.time()
    for day in (5, 2, 1):
        ran(cfg, hours_ago(day, 10))
    coll.write_file(cfg, {
        "state": "recording", "updated": now, "pid": os.getpid(),
        "started": now - 900, "written_until": now - 40})
    cfg.activity_enabled = False            # no recorder beside this one
    c = TestClient(create_app(cfg))
    c.post("/login", data={"username": "admin",
                           "password": "correct horse battery staple"})
    token = re.search(r'data-csrf="([^"]+)"', c.get("/").text).group(1)
    c.headers["X-CSRF-Token"] = token
    return c


ASKED = [
    {"view": "ip", "ip": CLIENT, "range": "7d"},
    {"view": "domain", "domain": "a.example.com", "range": "7d"},
    {"view": "rows", "ip": CLIENT, "range": "30d"},
    {"view": "slice", "range": "1h"},
    {"view": "complaint", "ip": CLIENT, "at": "2026-12-05 14:20",
     "site": "a.example.com"}]


@pytest.mark.parametrize("body", ASKED, ids=lambda b: b["view"])
def test_a_search_is_the_same_from_the_route_and_the_function(panel, cfg,
                                                              body):
    job = panel.post("/api/activity/search", json=body).json()
    while not job["done"]:
        job = panel.get(f"/api/activity/jobs/{job['id']}").json()
    assert not job["error"]
    p = reads.plan(cfg, body)
    got = json.loads(json.dumps(p.work(lambda: False, lambda d, t: None)))
    for res in (got, job["result"]):
        res.pop("t1", None)                     # "until now", asked twice
    assert got == job["result"]
    # Each says what the log does not have of its range.
    said = ([f["text"]["en"] for f in got["findings"] if f["code"] == "gap"]
            if body["view"] == "complaint" else
            [n["en"] for n in got["notes"]])
    assert said


@pytest.mark.parametrize("body", [
    {}, {"view": "ip"}, {"view": "domain"}, {"view": "complaint", "ip": "x"},
    {"view": "rows", "ip": CLIENT, "range": "custom", "from": "soon"},
    {"view": "slice", "range": "7d"}, {"view": "rows", "range": "ever"}])
def test_what_is_asked_wrongly_is_a_value_error_in_both_languages(
        panel, cfg, body):
    with pytest.raises(ValueError) as e:
        reads.plan(cfg, body)
    got = panel.post("/api/activity/search", json=body)
    assert got.status_code == 400
    assert e.value.msg["en"] and e.value.msg["fa"]
    assert got.json()["detail"] in (e.value.msg, e.value.msg["en"],
                                    e.value.msg["fa"])


def test_the_top_and_the_settings_are_the_functions(panel, cfg):
    def still(d):
        return {k: v for k, v in json.loads(json.dumps(d)).items()
                if k not in ("now", "local_now", "heartbeat", "disk", "plan",
                             "today")}
    got = panel.get("/api/activity/header").json()
    assert got.pop("role") == "operator"
    mine = reads.header(cfg, [])
    assert still(got) == still(mine) and {"gap", "losses"} <= mine.keys()
    assert "gap" not in reads.header(cfg)
    assert still(panel.get("/api/activity/settings").json()) == still(
        reads.settings_now(cfg))


@pytest.mark.parametrize("body", [ASKED[0], ASKED[4]],
                         ids=["ip", "complaint"])
def test_a_csv_says_at_its_top_what_the_log_does_not_have(panel, cfg, body):
    got = panel.post("/api/activity/export", json={
        k: v for k, v in body.items() if k != "site"}).text
    exp = reads.export(cfg, search.Jobs(cfg.activity_dir), "me",
                       reads.plan_export(cfg, body))
    assert "".join(iter(exp.next, None)) == got
    head = [x for x in got.split("\n") if x.startswith("#")]
    gaps = [g.text["en"] for g in reads._gaps(
        cfg, reads.plan_export(cfg, body).query)]
    assert gaps and head[3:] == [f"# {g}" for g in gaps]
    rows = list(csv.DictReader(io.StringIO("".join(
        x + "\n" for x in got.split("\n") if x and not x.startswith("#")))))
    assert len(rows) == (3 if body["view"] == "ip" else 0)


def test_a_csv_cut_short_ends_with_the_reason(cfg, monkeypatch):
    ran(cfg, time.time() - 60)
    jobs = search.Jobs(cfg.activity_dir)
    p = reads.plan_export(cfg, {"ip": CLIENT, "range": "7d"})
    monkeypatch.setattr(search, "_line", lambda r: 1 / 0)
    exp = reads.export(cfg, jobs, "me", p)
    lines = "".join(iter(exp.next, None)).strip().split("\n")
    assert lines[-1].startswith("# stopped: the log could not be read")
    assert exp.next() is None
    monkeypatch.undo()
    exp = reads.export(cfg, jobs, "me", p)
    exp.job.cancel.set()
    assert list(iter(exp.next, None))[-1].startswith("# stopped before")
