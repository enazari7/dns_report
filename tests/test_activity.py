"""The per-address activity log (1.7.0): capture, files, search, access.

Nothing here opens a packet socket: the kernel's filter is run by a small
interpreter of the same program, and the packets are built by hand.
"""

from __future__ import annotations

import calendar
import csv
import gzip
import io
import json
import os
import pathlib
import random
import re
import socket
import sqlite3
import struct
import sys
import threading
import time
import zlib
from collections import Counter
from types import SimpleNamespace

import pytest

from smartdns_dash import auth, i18n, settings
from smartdns_dash.activity import capture as cap
from smartdns_dash.activity import collector as coll
from smartdns_dash.activity import search, store, views

CLIENT = "198.51.100.23"
OTHER = "198.51.100.40"
OURS = "203.0.113.7"
LOGS_PASSWORD = "logs account password 1"
LOGS_HASH = auth.hash_password(LOGS_PASSWORD)
DAY = "2026-12-05"
T0 = calendar.timegm(time.strptime(DAY + " 14:20", "%Y-%m-%d %H:%M"))


# --------------------------------------------------------------------------
# packets
# --------------------------------------------------------------------------

def dns(name="game.example.com", qtype=1, rcode=0, answer=OURS, qr=True):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) \
        + b"\0" + struct.pack(">HH", qtype, 1)
    hdr = struct.pack(">HBBHHHH", 0x1234, 0x81 if qr else 0x01,
                      0x80 | rcode, 1, 1 if answer else 0, 0, 0)
    ans = b""
    if answer:
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) \
            + socket.inet_aton(answer)
    return hdr + q + ans


def udp4(payload, client=CLIENT, sport=53, ihl=5, frag=0, proto=17):
    udp = struct.pack(">HHHH", sport, 40000, 8 + len(payload), 0) + payload
    opts = b"\0" * ((ihl - 5) * 4)
    ip = struct.pack(">BBHHHBBH4s4s", 0x40 | ihl, 0, ihl * 4 + len(udp), 0,
                     frag, 64, proto, 0, socket.inet_aton("192.0.2.53"),
                     socket.inet_aton(client))
    return ip + opts + udp


def udp6(payload, client="2001:db8::23", sport=53):
    udp = struct.pack(">HHHH", sport, 40000, 8 + len(payload), 0) + payload
    return struct.pack(">IHBB", 0x60000000, len(udp), 17, 64) \
        + socket.inet_pton(socket.AF_INET6, "2001:db8::53") \
        + socket.inet_pton(socket.AF_INET6, client) + udp


OUT, IN = cap.PACKET_OUTGOING, 0


@pytest.mark.parametrize("packet, pkttype, ifindex, kept", [
    (udp4(dns()), OUT, 2, True),
    (udp6(dns()), OUT, 2, True),
    (udp4(dns(), ihl=6), OUT, 2, True),          # IP options move the port
    (udp4(dns()), IN, 2, False),                 # a query coming in
    (udp4(dns()), OUT, 1, False),                # loopback: dnsdist <-> unbound
    (udp4(dns(), sport=5353), OUT, 2, False),
    (udp6(dns(), sport=5353), OUT, 2, False),
    (udp4(dns(), proto=6), OUT, 2, False),       # TCP
    (udp4(dns(), frag=0x0010), OUT, 2, False),   # a later fragment
    (b"\x45", OUT, 2, False),
])
def test_the_kernel_keeps_only_our_answers(packet, pkttype, ifindex, kept):
    got = cap.run_bpf(cap.bpf_program(1), packet, pkttype, ifindex)
    assert got == (cap.SNAP if kept else 0)


def test_every_jump_of_the_filter_lands_inside_it():
    prog = cap.bpf_program(1)
    for i, (code, jt, jf, _k) in enumerate(prog):
        if code in (cap.JEQ_K, cap.JSET_K):
            assert i + 1 + jt < len(prog) and i + 1 + jf < len(prog)
    assert prog[-1] == (cap.RET_K, 0, 0, 0)


def test_an_answer_says_who_asked_what_and_whether_it_came_to_us():
    ours = cap.our_addresses([OURS])
    a = cap.parse_answer(udp4(dns("Game.Example.COM")), ours)
    assert (a.client, a.name, a.qtype, a.rcode, a.ours) == (
        CLIENT, "game.example.com", 1, 0, True)
    a = cap.parse_answer(udp4(dns(answer="198.51.100.80")), ours)
    assert a.ours is False
    a = cap.parse_answer(udp6(dns(qtype=28, rcode=3, answer=None)), ours)
    assert (a.client, a.qtype, a.rcode, a.ours) == ("2001:db8::23", 28, 3,
                                                    False)


@pytest.mark.parametrize("packet", [
    udp4(dns(qr=False)),                                      # a query
    udp4(dns())[:40],                                         # cut short
    udp4(dns()[:12] + b"\xc0\x0c" + b"\0\1\0\1"),             # a pointer
    udp4(dns()[:12] + b"\x3f" + b"a" * 10),                   # label past end
    udp4(dns(".".join(["a" * 63] * 4) + ".bb")),              # > 255 bytes
    udp4(struct.pack(">HBBHHHH", 1, 0x81, 0x80, 2, 0, 0, 0) + b"\0\0\1\0\1"),
    b"\x50" + b"\0" * 60,                                     # IP version 5
])
def test_a_crafted_packet_is_not_read(packet):
    assert cap.parse_answer(packet, cap.our_addresses([OURS])) is None


def _raw_dns(labels: list[bytes]) -> bytes:
    q = b"".join(bytes([len(x)]) + x for x in labels) + b"\0\0\1\0\1"
    return struct.pack(">HBBHHHH", 1, 0x81, 0x80, 1, 0, 0, 0) + q


@pytest.mark.parametrize("labels, name", [
    ([b"a\tb", b"example", b"com"], "a\\009b.example.com"),
    ([b"x\ny", b"example", b"com"], "x\\010y.example.com"),
    ([b"=cmd|x", b"example"], "\\061cmd\\124x.example"),
    ([b"a.b", b"example"], "a\\046b.example"),           # a dot in a label
    ([b"a\\046b", b"example"], "a\\092046b.example"),   # stays different
    ([b"caf\xc3\xa9", b"example"], "caf\\195\\169.example"),
    ([b"A,B", b"Example"], "a\\044b.example"),
])
def test_a_name_a_client_sent_cannot_break_a_line_or_a_cell(labels, name):
    a = cap.parse_answer(udp4(_raw_dns(labels)), frozenset())
    assert a.name == name
    assert not set(a.name) & set("\t\n\r,=\"'; ")
    assert cap.safe_name("bad\tsni,=x.example.com") == \
        "bad\\009sni\\044\\061x.example.com"


def test_an_export_cell_is_never_a_formula():
    assert search.cell("=1+1") == "'=1+1"
    assert search.cell("-x.example.com") == "'-x.example.com"
    assert search.cell("@x") == "'@x"
    assert search.cell("game.example.com") == "game.example.com"
    assert search.cell("") == ""


def test_random_bytes_never_break_the_parser():
    rnd = random.Random(1170)
    ours = cap.our_addresses([OURS])
    good = udp4(dns())
    for _ in range(20000):
        b = bytearray(good)
        for _ in range(rnd.randint(1, 8)):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        cut = bytes(b[:rnd.randint(0, len(b))])
        a = cap.parse_answer(cut, ours)
        assert a is None or (len(a.name) <= 4 * 255
                             and a.name.isascii() and a.name.isprintable()
                             and not set(a.name) & set("\t\n,= "))


def test_packets_are_read_from_a_ring_block():
    pkts = [udp4(dns("a.example.com")), udp6(dns("b.example.com"))]
    block = bytearray(4096)
    first, at = 48, 48
    struct.pack_into("II", block, 12, len(pkts), first)
    for i, p in enumerate(pkts):
        net = 32
        nxt = 0 if i == len(pkts) - 1 else ((net + len(p) + 15) // 16) * 16
        struct.pack_into("IIIIIIHH", block, at, nxt, T0 + i, 0, len(p),
                         len(p), 0, net, net)
        block[at + net:at + net + len(p)] = p
        at += nxt
    got = [(sec, cap.parse_answer(bytes(p), frozenset()).name)
           for sec, p in cap.walk_block(bytes(block), 0)]
    assert got == [(T0, "a.example.com"), (T0 + 1, "b.example.com")]


# --------------------------------------------------------------------------
# the files
# --------------------------------------------------------------------------

def _q(**kw) -> store.Query:
    return store.Query(kw.pop("t0", T0 - 3600), kw.pop("t1", T0 + 7200),
                       **kw)


def test_repeats_in_a_minute_are_one_row_with_a_count(tmp_path):
    w = store.Writer(str(tmp_path))
    for s in range(5):
        w.add_dns(T0 + s, CLIENT, "game.example.com", 1, 0, True)
    w.add_dns(T0 + 61, CLIENT, "game.example.com", 1, 0, True)
    w.add_dns(T0 + 2, CLIENT, "game.example.com", 28, 0, True)
    w.add_dns(T0 + 3, OTHER, "news.example.org", 1, 0, False)
    w.add_conn(T0 + 4.5, CLIENT, "game.example.com", 5000, 700, 1.25, 0)
    assert w.flush() == 5
    w.close()
    hd = store.HotDay(store.hot_path(str(tmp_path), DAY), DAY)
    rows = sorted(hd.rows(_q(ip=CLIENT)), key=lambda r: (r["t"], r["kind"],
                                                         r.get("type", "")))
    assert [(r["t"], r["kind"], r.get("type"), r.get("count"))
            for r in rows] == [
        (T0, "dns", "A", 5), (T0, "dns", "AAAA", 1),
        (T0 + 4, "conn", None, None), (T0 + 60, "dns", "A", 1)]
    # The connection keeps its second.
    conn = rows[2]
    assert conn["down"] == 5000 and conn["up"] == 700
    assert conn["seconds"] == 1.2 and conn["result"] == "ok"
    assert [r["ip"] for r in hd.rows(_q(domain="example.org"))] == [OTHER]
    hd.close()


def test_merging_an_hour_keeps_every_count(tmp_path):
    w = store.Writer(str(tmp_path))
    for minute in range(3):
        for _ in range(minute + 1):
            w.add_dns(T0 + minute * 60, CLIENT, "a.example.com", 1, 0, False)
        w.add_conn(T0 + minute * 60, CLIENT, "a.example.com", 1, 2, 0.1, 0)
        w.flush()                       # one part a minute
    db = w.day(DAY).db
    assert db.execute("SELECT COUNT(*) FROM dns").fetchone()[0] == 3
    hd = store.HotDay(store.hot_path(str(tmp_path), DAY), DAY)
    before = sorted((r["t"], r["kind"], r.get("count")) for r in
                    hd.rows(_q()))
    hd.close()
    assert w.compact(T0 // 3600 + 1) == 1
    assert db.execute("SELECT COUNT(*), MAX(part) FROM dns").fetchone() == (
        1, 0)
    hd = store.HotDay(store.hot_path(str(tmp_path), DAY), DAY)
    assert sorted((r["t"], r["kind"], r.get("count"))
                  for r in hd.rows(_q())) == before
    seen = db.execute("SELECT hours, n FROM seen").fetchone()
    # The hour, and since 1.8.0 how the name was answered: upstream here.
    assert seen == ((1 << 14) | store.SEEN_UPSTREAM, 6 + 3)
    hd.close()
    w.close()


def test_memory_is_bounded_and_what_is_not_kept_is_counted(tmp_path):
    w = store.Writer(str(tmp_path), max_pending=10)
    for i in range(25):
        w.add_dns(T0, CLIENT, f"n{i}.example.com", 1, 0, False)
    w.add_dns(T0, CLIENT, "n1.example.com", 1, 0, False)   # a repeat: kept
    assert w.pending == 10 and w.dropped == 15
    w.close()


def test_a_domain_matches_itself_and_what_is_under_it_only(tmp_path):
    w = store.Writer(str(tmp_path))
    for n in ("example.com", "a.example.com", "badexample.com",
              "example.com.evil.net", "x_y.example.org"):
        w.add_dns(T0, CLIENT, n, 1, 0, False)
    w.flush()
    w.close()
    hd = store.HotDay(store.hot_path(str(tmp_path), DAY), DAY)
    assert sorted(r["name"] for r in hd.rows(_q(domain="example.com"))) == [
        "a.example.com", "example.com"]
    # LIKE's wildcards in a name are matched as themselves.
    assert hd.name_ids("_.example.org") == {}
    hd.close()


def _fill(base, day_ts, n_ips=30):
    """One second after the other from `day_ts`, all on its UTC day."""
    last = day_ts - day_ts % 86400 + 86399
    w = store.Writer(base)
    for i in range(n_ips):
        ip, t = f"198.51.100.{i + 1}", min(day_ts + i, last)
        w.add_dns(t, ip, f"s{i % 5}.example.com", 1, 0, i % 2 == 0)
        w.add_conn(t, ip, f"s{i % 5}.example.com", 10, 20, 0.5, 0)
    w.flush()
    w.close()


def test_an_archived_day_is_plain_text_and_an_address_reads_one_member(
        tmp_path, monkeypatch):
    base = str(tmp_path)
    _fill(base, T0)
    monkeypatch.setattr(store, "MEMBER_BYTES", 300)   # several members
    hot = store.HotDay(store.hot_path(base, DAY), DAY)
    before = sorted(map(json.dumps, hot.rows(_q())))
    hot.close()
    got = store.archive_day(base, DAY)
    assert not os.path.exists(store.hot_path(base, DAY))
    assert oct(os.stat(store.archive_path(base, DAY)).st_mode)[-3:] == "600"
    idx = json.loads(pathlib.Path(store.index_path(base, DAY)).read_text())
    assert idx["columns"] == store.COLUMNS and len(idx["members"]) > 3
    assert "not a person" in idx["notice"]
    # zcat reads it: one gzip stream after another.
    text = gzip.decompress(
        pathlib.Path(store.archive_path(base, DAY)).read_bytes())
    lines = text.decode().splitlines()
    assert len(lines) == 60 and lines[0].split("\t")[1] == "198.51.100.1"
    assert sorted(map(json.dumps, store.archived_rows(base, DAY, _q()))) \
        == before
    read = []
    real = gzip.decompress
    monkeypatch.setattr(store.gzip, "decompress",
                        lambda b: read.append(1) or real(b))
    rows = list(store.archived_rows(base, DAY, _q(ip="198.51.100.17")))
    assert {r["ip"] for r in rows} == {"198.51.100.17"} and len(rows) == 2
    assert len(read) == 1
    assert got["archive_bytes"] > 0


def test_old_days_are_archived_then_deleted(tmp_path):
    base = str(tmp_path)
    now = T0 + 86400 * 200
    _fill(base, T0)                          # 200 days old: gone
    _fill(base, now - 86400 * 40)            # 40 days old: archived
    _fill(base, now - 86400 * 2)             # 2 days old: stays hot
    done = store.housekeeping(base, now, store.Policy(30, 183), 0)
    assert sorted(d["action"] for d in done) == ["archived", "deleted"]
    kinds = {d: e["kind"] for d, e in store.days(base).items()}
    assert kinds == {store.day_of(now - 86400 * 40): "archive",
                     store.day_of(now - 86400 * 2): "hot"}


def test_the_disk_cap_stops_recording_and_warns_before(tmp_path, monkeypatch):
    class St:
        f_frsize, f_blocks = 4096, 1000
        f_bavail = 100                       # 90% used
    monkeypatch.setattr(store.os, "statvfs", lambda p: St)
    assert store.disk(str(tmp_path), 85)["capped"] is True
    assert store.disk(str(tmp_path), 85)["why"] == "disk"
    d = store.disk(str(tmp_path), 95)
    assert d["capped"] is False and d["warn"] is True
    St.f_bavail = 500                        # 50% used
    assert store.disk(str(tmp_path), 85)["warn"] is False
    (tmp_path / "x").write_bytes(b"x" * 2000)
    d = store.disk(str(tmp_path), 99, store.Policy(1, 1, 1e-6, 0))
    assert d["capped"] is True and d["why"] == "limit"


# --------------------------------------------------------------------------
# the collector
# --------------------------------------------------------------------------

class FakeCapture:
    def __init__(self, ours, interfaces=("eth-test",)):
        self.ours = ours
        self.interfaces = list(interfaces)
        self.queue = []
        self.packets = 0
        self.closed = False

    def read(self, sink, wait_ms=500):
        for sec, pkt in self.queue:
            self.packets += 1
            a = cap.parse_answer(pkt, self.ours)
            if a:
                sink(sec, a)
        n = len(self.queue)
        self.queue = []
        return n

    def stats(self):
        return {"kernel_packets": self.packets, "kernel_drops": 0}

    def close(self):
        self.closed = True


def HERE(cfg):
    """Where a test's collector captures: decided, not looked up."""
    from smartdns_dash.activity import interfaces
    return interfaces.Choice(["eth-test"], interfaces.FROM_SOCKETS,
                             ["192.0.2.10"])


@pytest.fixture
def act_cfg(deployment, tmp_path):
    p = pathlib.Path(deployment.config)
    text = p.read_text()
    for s, k, v in (("activity", "dir", str(tmp_path / "activity")),
                    ("auth", "logs_username", "logs"),
                    ("auth", "logs_password_hash", LOGS_HASH)):
        text = settings.set_ini(text, s, k, v)
    p.write_text(text)
    from smartdns_dash.config import load
    return load(str(p))


def test_the_collector_records_answers_and_connections(act_cfg, deployment,
                                                       log_line):
    c = coll.Collector(act_cfg, capture=FakeCapture, where=HERE)
    now = int(time.time())
    c.cap.queue = [
        (now, udp4(dns("sg.msdkfaas.com", answer=OURS))),          # ours
        (now, udp4(dns("x.sg.msdkfaas.com", qtype=28, answer=None))),
        (now, udp4(dns("news.example.org", answer="198.51.100.80"))),
        (now, udp4(dns("q.example.org", qr=False))),               # unread
    ]
    c.cap.read(c.on_answer)
    with open(deployment.https_log, "a") as fh:
        fh.write(log_line(0, "sg.msdkfaas.com", 4000, 300, client=CLIENT))
    assert c.read_log() == 1
    c.minute()
    c.write_status()
    res = search.search(act_cfg.activity_dir, store.Query(
        now - 3600, now + 60, ip=CLIENT))
    got = {(r["kind"], r["name"], r.get("proxied")) for r in res["rows"]}
    assert got == {("dns", "sg.msdkfaas.com", True),
                   ("dns", "x.sg.msdkfaas.com", True),    # listed, AAAA
                   ("dns", "news.example.org", False),
                   ("conn", "sg.msdkfaas.com", None)}
    names = {e["name"]: e for e in res["summary"]}
    assert names["sg.msdkfaas.com"]["dns"] == 1
    assert names["sg.msdkfaas.com"]["conn"] == 1
    st = coll.read_status(act_cfg)
    assert st["state"] == "recording" and st["written"]["dns"] == 3


def test_when_capped_nothing_is_kept_and_an_event_says_so(act_cfg,
                                                          monkeypatch):
    from smartdns_dash.state import AppState
    c = coll.Collector(act_cfg, capture=FakeCapture, where=HERE)
    monkeypatch.setattr(store, "disk", lambda *a: {
        "percent": 91.0, "max_percent": 85, "capped": True, "warn": True,
        "bytes": 1, "max_bytes": 0, "free_bytes": 1})
    c.check_disk()
    c.cap.queue = [(int(time.time()), udp4(dns()))]
    c.cap.read(c.on_answer)
    assert c.not_kept == 1 and c.writer.pending == 0
    c.write_status()
    act_cfg.activity_enabled = True
    found = AppState(act_cfg)._activity_findings()
    assert [(f.fingerprint, f.severity) for f in found] == [
        ("activity:capped", "critical")]
    assert "Nothing was deleted" in found[0].detail["en"]


def test_a_collector_that_just_started_has_five_minutes_to_report(act_cfg):
    from smartdns_dash.state import AppState
    act_cfg.activity_enabled = True
    st = AppState(act_cfg)
    st.collector_since = time.time()
    assert st._activity_findings() == []           # no status file yet
    # One left from before the start, even a failure, is not news.
    coll.write_failed(act_cfg, ENODEV, {}, clock=lambda: time.time() - 9000)
    assert st._activity_findings() == []
    st.collector_since = time.time() - 301
    assert [f.fingerprint for f in st._activity_findings()] == [
        "activity:collector"]


def test_a_silent_collector_is_an_event(act_cfg):
    from smartdns_dash.state import AppState
    act_cfg.activity_enabled = True
    found = AppState(act_cfg)._activity_findings()
    assert [f.fingerprint for f in found] == ["activity:collector"]
    act_cfg.activity_enabled = False
    assert AppState(act_cfg)._activity_findings() == []


# --------------------------------------------------------------------------
# who may see it
# --------------------------------------------------------------------------

def _app(cfg):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    return TestClient(create_app(cfg))


def _login(c, user, password):
    c.post("/login", data={"username": user, "password": password})
    m = re.search(r'data-csrf="([^"]+)"', c.get("/").text)
    c.h = {"X-CSRF-Token": m.group(1) if m else ""}
    return c


def _audit(c):
    return c.app.state.dash.store.audit_log(limit=500)


@pytest.fixture
def seeded(act_cfg):
    # The last two minutes, but none of them on the day before: right after
    # midnight UTC the rows would fall into two log days, and right after the
    # server's own midnight they would not be today's.
    now = int(time.time())
    here = time.localtime(now)
    began = max(now - now % 86400, int(time.mktime(
        (here.tm_year, here.tm_mon, here.tm_mday, 0, 0, 0, 0, 0, -1))))

    def ago(s):
        return max(now - s, began)
    w = store.Writer(act_cfg.activity_dir)
    w.add_dns(ago(120), CLIENT, "game.example.com", 1, 0, True)
    w.add_dns(ago(60), OTHER, "game.example.com", 1, 0, True)
    w.add_conn(ago(50), CLIENT, "game.example.com", 9000, 800, 3.0, 0)
    w.flush()
    w.close()
    return act_cfg


ADMIN = ("admin", "correct horse battery staple")
VIEWER = ("viewer", "read only account password")
LOGS = ("logs", LOGS_PASSWORD)


def _wait(c, j):
    for _ in range(200):
        if j["done"]:
            return j
        time.sleep(0.05)
        j = c.get(f"/api/activity/jobs/{j['id']}").json()
    raise AssertionError("the search did not end")


def _search(c, **body):
    r = c.post("/api/activity/search", headers=c.h, json=body)
    assert r.status_code == 200, r.text
    return _wait(c, r.json())


# Every route of the place, and who may use it: (method, path, body).
EVERY_ROUTE = [
    ("get", "/api/activity/header", None),
    ("get", "/api/activity/now", None),
    ("post", "/api/activity/search", {"view": "ip", "ip": CLIENT}),
    ("get", "/api/activity/jobs/x", None),
    ("post", "/api/activity/jobs/x/cancel", {}),
    ("post", "/api/activity/export", {"ip": CLIENT}),
    ("get", "/api/activity/settings", None),
    ("post", "/api/activity/settings/preview", {}),
    ("post", "/api/activity/settings", {}),
    ("post", "/api/activity/switch", {"on": False}),
    ("get", f"/api/activity/archive/{DAY}", None),
]
OPERATOR_ONLY = {"/api/activity/settings", "/api/activity/settings/preview",
                 "/api/activity/switch", f"/api/activity/archive/{DAY}"}


def _call(c, method, path, body):
    if method == "get":
        return c.get(path)
    return c.post(path, headers=c.h, json=body)


def test_the_logs_account_sees_the_log_and_nothing_else(seeded):
    with _app(seeded) as c:
        _login(c, *LOGS)
        page = c.get("/").text
        assert "logs.js" in page and 'id="tab-allow"' not in page
        assert "app.js" not in page
        for path in ("/api/status", "/api/overview", "/api/domains",
                     "/api/feed", "/api/audit", "/api/settings",
                     "/api/backups", "/api/events", "/api/health"):
            assert c.get(path).status_code == 403, path
        r = c.post("/api/domains/preview", headers=c.h,
                   json={"action": "add", "domain": "x.example.com"})
        assert r.status_code == 403
        assert c.get("/api/activity/header").json()["role"] == "logs"
        assert _search(c, view="ip", ip=CLIENT)["result"]["totals"]["dns"] \
            == 1
        # Searching is its job; how the log is kept is not.
        for method, path, body in EVERY_ROUTE:
            if path in OPERATOR_ONLY:
                assert _call(c, method, path, body).status_code == 403, path
        refused = [e for e in _audit(c) if e["action"] == "logs"]
        assert len(refused) == sum(p in OPERATOR_ONLY
                                   for _, p, _ in EVERY_ROUTE)
        assert all(e["outcome"] == "refused" and e["actor"] == "logs"
                   for e in refused)
        # A session of this account is short.
        token = next(v for k, v in c.cookies.items())
        exp = auth.read_token(seeded.secret_key, token)["exp"]
        assert exp - time.time() < 2 * 3600 + 5


def test_planned_work_is_on_the_logs_accounts_page_too(seeded):
    with _app(seeded) as c:
        _login(c, *LOGS)
        assert 'id="plannedBanner"' in c.get("/").text
        assert c.get("/api/activity/header").json()["planned"] is None
        c.app.state.dash.planned.begin(30, "a new kernel", "ann")
        got = c.get("/api/activity/header").json()["planned"]
        assert got.pop("until") > time.time() and got == {
            "reason": "a new kernel"}
        for path in ("/api/planned", "/api/planned/end",
                     "/api/events/note"):
            assert c.post(path, headers=c.h, json={}).status_code == 403


def test_the_operator_has_the_whole_place(seeded):
    with _app(seeded) as c:
        _login(c, *ADMIN)
        page = c.get("/").text
        assert 'data-tab="logs"' in page and "logs.js" in page
        assert 'id="tab-logs"' in page
        h = c.get("/api/activity/header").json()
        assert h["role"] == "operator" and h["today"]["answers"] == 2
        assert c.get("/api/activity/settings").status_code == 200
        j = _search(c, view="domain", domain="example.com")
        assert {e["ip"] for e in j["result"]["ips"]} == {CLIENT, OTHER}
        assert not [e for e in _audit(c) if e["outcome"] == "refused"]


def test_the_viewer_never_sees_the_log(seeded):
    with _app(seeded) as c:
        _login(c, *VIEWER)
        page = c.get("/").text
        assert 'data-tab="logs"' not in page and "logs.js" not in page
        assert 'id="tab-logs"' not in page and 'id="dbgLogs"' not in page
        for method, path, body in EVERY_ROUTE:
            assert _call(c, method, path, body).status_code == 403, path
        refused = [e for e in _audit(c) if e["action"] == "logs"]
        assert len(refused) == len(EVERY_ROUTE)
        assert all(e["outcome"] == "refused" and e["actor"] == "viewer"
                   for e in refused)
        assert "read-only account" in refused[0]["detail"]
        # Whether it records, and not one thing more.
        st = c.get("/api/status").json()
        assert set(st["activity"]) == {"enabled", "recording", "state"}


def test_the_status_says_what_is_kept_but_not_to_the_viewer(seeded):
    from smartdns_dash.app import create_app
    app = create_app(seeded)
    dash = app.state.dash
    full = dash._status_once()["activity"]
    assert {"bytes", "limit", "days_kept", "keeps_days", "stops_in_days",
            "interface", "problems"} <= set(full)
    assert full["days_kept"] == 1 and full["bytes"] > 0
    from smartdns_dash.activity import overview
    assert overview.viewer_summary(full) == {
        "enabled": full["enabled"], "recording": full["recording"],
        "state": full["state"]}


def test_the_viewers_live_status_and_health_tile_carry_no_log_data(seeded):
    """The live stream sends the same redacted status as /api/status, and
    the Health tile is one line."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    seeded.activity_enabled = True
    coll.write_file(seeded, {"state": "recording", "updated": time.time(),
                             "interfaces": {"interfaces": ["eth-test"],
                                            "source": "sockets"}})
    app = create_app(seeded)
    with TestClient(app) as c:
        _login(c, *VIEWER)
        dash = app.state.dash
        dash.status_cache = dash._status_once()
        assert "bytes" in dash.status_cache["activity"]
        assert set(c.get("/api/status").json()["activity"]) == {
            "enabled", "recording", "state"}
        from smartdns_dash import app as appmod
        from smartdns_dash import viewer
        got = json.loads(appmod.status_frame(
            dash.status_cache, viewer.Filter(seeded))
            .split("data: ", 1)[1].split("\n", 1)[0])
        assert set(got["activity"]) == {"enabled", "recording", "state"}
        full = json.loads(appmod.status_frame(dash.status_cache, None)
                          .split("data: ", 1)[1].split("\n", 1)[0])
        assert "bytes" in full["activity"]
        # No status event leaves the stream but through status_frame: the
        # first one of a stream, and the read-only accounts' copy of each
        # one after, a viewer's and support's by the same function (the
        # others are the frames publish() made).
        src = pathlib.Path(appmod.__file__).read_text()
        assert '_sse("status"' in src and src.count('_sse("status"') == 1
        assert src.count("yield status_frame(") == 1
        assert src.count("status_frame(state.status_cache,") == 1
        assert src.count("status_frame(data, f)") == 1
        assert src.count("frame_for(seen)") == 1
        assert src.count("frame_for(seen_named)") == 1
        tile = {"id": "activity", "level": "ok", "summary": {"en": "x"},
                "details": [{"en": "Heartbeat 3 s ago; 14 fast days"}],
                "problems": [{"severity": "warning", "detail": {"en": "y"},
                              "short": {"en": "z"}}],
                "fixes": ["smartdns-dashboard activity status"],
                "stopped": []}
        other = {"id": "disk", "level": "ok", "summary": {"en": "fine"},
                 "details": [{"en": "kept"}], "problems": [], "fixes": [],
                 "stopped": []}
        dash.health.view = lambda: {"checks": [tile, other]}
        got = c.get("/api/health").json()["checks"]
        assert got[0]["summary"]["en"] == "Recording."
        assert got[0]["details"] == got[0]["problems"] == got[0]["fixes"] \
            == []
        assert got[1] == other
    with TestClient(app) as c:
        _login(c, *ADMIN)
        assert c.get("/api/health").json()["checks"][0] == tile


def test_every_search_export_and_download_is_in_the_audit_log(seeded):
    with _app(seeded) as c:
        _login(c, *LOGS)
        j = _search(c, view="rows", ip=CLIENT)
        assert j["result"]["total"] == 2
        assert {r["kind"] for r in j["result"]["rows"]} == {"dns", "conn"}
        j = _search(c, view="domain", domain="example.com")
        assert {e["ip"] for e in j["result"]["ips"]} == {CLIENT, OTHER}
        r = c.post("/api/activity/export", headers=c.h, json={"ip": CLIENT})
        assert r.status_code == 200
        text = r.text
        assert text.startswith("# An address is not a person")
        rows = [x for x in csv.reader(io.StringIO(text))
                if x and not x[0].startswith("#")]
        assert rows[0][:3] == ["when", "time", "ip"] and len(rows) == 3
        log = _audit(c)
        searches = [e for e in log if e["action"] == "logs:search"]
        assert len(searches) == 2 and all(e["actor"] == "logs"
                                          for e in searches)
        assert any(f"ip={CLIENT}" in e["target"] for e in searches)
        assert any("domain=example.com" in e["target"] for e in searches)
        export = next(e for e in log if e["action"] == "logs:export")
        assert "2 rows" in export["detail"]
    store.archive_day(seeded.activity_dir, store.day_of(time.time()))
    with _app(seeded) as c:
        _login(c, *ADMIN)
        day = store.day_of(time.time())
        r = c.get(f"/api/activity/archive/{day}")
        assert r.status_code == 200 and gzip.decompress(r.content)
        assert c.get("/api/activity/archive/2001-01-01").status_code == 404
        assert c.get("/api/activity/archive/..%2Fx").status_code in (400, 404)
        got = [(e["action"], e["outcome"], e["target"]) for e in _audit(c)
               if e["action"] == "logs:download"]
        assert ("logs:download", "applied", day) in got
        assert ("logs:download", "refused", "2001-01-01") in got


def test_a_search_needs_csrf_and_a_sane_query(seeded):
    with _app(seeded) as c:
        _login(c, "logs", LOGS_PASSWORD)
        assert c.post("/api/activity/search",
                      json={"view": "ip", "ip": CLIENT}).status_code == 403
        custom = {"view": "rows", "range": "custom"}
        for body in ({"view": "ip", "ip": "not an address"},
                     {"view": "domain", "domain": "a b"},
                     {"view": "nonsense", "ip": CLIENT},
                     {"view": "ip"}, {"view": "domain"},
                     {**custom, "from": "2026-12-05 10:00",
                      "to": "2026-12-05 17:00"},           # no ip, no name
                     {**custom, "ip": CLIENT, "from": "yesterday"},
                     {**custom, "ip": CLIENT, "from": "2026-12-05 10:00",
                      "to": "2026-12-05 09:00"},
                     {"view": "complaint", "at": "2026-12-05 10:00"},
                     {"view": "complaint", "ip": CLIENT, "at": "noon"}):
            r = c.post("/api/activity/search", headers=c.h, json=body)
            assert r.status_code == 400, body
        r = c.post("/api/activity/search", headers=c.h,
                   json={"view": "slice", "range": "custom",
                         "from": "2026-12-05 10:00",
                         "to": "2026-12-05 10:30"})
        assert r.status_code == 200          # a time alone is a slice


def test_one_account_cannot_follow_another_ones_search(seeded):
    with _app(seeded) as a, _app(seeded) as b:
        _login(a, "logs", LOGS_PASSWORD)
        _login(b, "logs", LOGS_PASSWORD)
        j = a.post("/api/activity/search", headers=a.h,
                   json={"view": "ip", "ip": CLIENT}).json()
        assert a.get(f"/api/activity/jobs/{j['id']}").status_code == 200
        assert b.get(f"/api/activity/jobs/{j['id']}").status_code == 404
        r = b.post(f"/api/activity/jobs/{j['id']}/cancel", headers=b.h)
        assert r.json() == {"ok": False}


# --------------------------------------------------------------------------
# the command line and the config
# --------------------------------------------------------------------------

def test_the_logs_account_is_made_from_the_command_line(deployment, tmp_path,
                                                        monkeypatch):
    from smartdns_dash import identity
    from smartdns_dash.__main__ import main
    monkeypatch.setattr(identity, "service_active", lambda: False)
    monkeypatch.setattr(coll, "open_capture",
                        lambda cfg: (FakeCapture(frozenset()), HERE(cfg)))
    pw = tmp_path / "pw"
    pw.write_text("short\n")
    assert main(["-c", deployment.config, "logs-account", "set",
                 "--password-file", str(pw)]) == 2
    pw.write_text(LOGS_PASSWORD + "\n")
    assert main(["-c", deployment.config, "logs-account", "set",
                 "--username", "admin", "--password-file", str(pw)]) == 2
    assert main(["-c", deployment.config, "logs-account", "set",
                 "--password-file", str(pw)]) == 0
    from smartdns_dash.config import load
    c = load(deployment.config)
    assert c.logs_username == "logs"
    assert auth.verify_password(LOGS_PASSWORD, c.logs_password_hash)
    assert main(["-c", deployment.config, "activity", "on"]) == 0
    assert load(deployment.config).activity_enabled is True
    assert main(["-c", deployment.config, "activity", "off"]) == 0
    assert load(deployment.config).activity_enabled is False
    from smartdns_dash.store import Store
    s = Store(str(deployment.history), 14)
    log = s.audit_log(limit=50)
    s.close()
    actions = [e["action"] for e in log]
    assert {"logs-account:set", "activity:on", "activity:off"} <= set(
        actions)
    assert c.logs_password_hash not in json.dumps(log)
    assert main(["-c", deployment.config, "logs-account", "remove"]) == 0
    assert load(deployment.config).logs_username == ""


@pytest.mark.parametrize("changes, words", [
    ([("auth", "logs_username", "logs")], "logs_password_hash is empty"),
    ([("auth", "logs_username", "admin"),
      ("auth", "logs_password_hash", "x")], "must differ"),
    ([("activity", "hot_days", "40"), ("activity", "keep_days", "30")],
     "hot_days <= keep_days"),
    ([("activity", "max_disk_percent", "100")], "max_disk_percent"),
])
def test_a_bad_activity_config_is_refused(deployment, changes, words):
    from smartdns_dash.config import ConfigError, load
    path = pathlib.Path(deployment.config)
    text = path.read_text()
    for s, k, v in changes:
        text = settings.set_ini(text, s, k, v)
    path.write_text(text)
    with pytest.raises(ConfigError, match=re.escape(words)):
        load(deployment.config)


# --------------------------------------------------------------------------
# where the capture opens (1.7.1)
# --------------------------------------------------------------------------

class FakeSocket:
    """An AF_PACKET socket as CPython makes it: bind() looks the name up
    first (SIOCGIFINDEX), so a name the machine does not have, the empty
    one included, is ENODEV."""
    HAVE = {"lo", "ens192", "ens224"}
    made: list = []

    def __init__(self, family, kind, proto):
        self.proto = proto
        self.calls = []
        self.closed = False
        FakeSocket.made.append(self)

    def setsockopt(self, *a):
        self.calls.append(("setsockopt", a[1]))

    def bind(self, addr):
        self.calls.append(("bind", addr))
        if addr[0] not in self.HAVE:
            raise OSError(19, "No such device")

    def fileno(self):
        return -1

    def close(self):
        self.closed = True


class FakeRing(bytearray):
    def close(self):
        pass


class FakePoll:
    def register(self, *a):
        pass

    def poll(self, ms):
        return []


@pytest.fixture
def fake_packet_socket(monkeypatch):
    FakeSocket.made = []
    monkeypatch.setattr(cap.socket, "socket", FakeSocket)
    monkeypatch.setattr(cap.socket, "if_nametoindex", lambda n: 1)
    monkeypatch.setattr(cap.mmap, "mmap",
                        lambda fd, n: FakeRing(cap.BLOCK * cap.BLOCKS))
    monkeypatch.setattr(cap.select, "poll", FakePoll)
    return FakeSocket


def test_the_capture_binds_to_each_interface_by_name(fake_packet_socket):
    c = cap.Capture(frozenset(), ["ens192", "ens224"])
    binds = [x for s in FakeSocket.made for x in s.calls if x[0] == "bind"]
    assert binds == [("bind", ("ens192", cap.ETH_P_ALL)),
                     ("bind", ("ens224", cap.ETH_P_ALL))]
    for s in FakeSocket.made:
        # Nothing arrives before the bind, and the filter comes first.
        assert s.proto == 0
        assert [x[1] for x in s.calls[:3]] == [
            cap.SO_ATTACH_FILTER, cap.PACKET_VERSION, cap.PACKET_RX_RING]
    assert c.read(lambda *a: None, wait_ms=0) == 0     # no traffic: returns
    c.close()
    assert all(s.closed for s in FakeSocket.made)


def test_a_capture_that_cannot_open_says_where_and_why_and_leaves_nothing_open(
        fake_packet_socket):
    with pytest.raises(cap.CaptureError) as e:
        cap.Capture(frozenset(), ["ens192", "ens9"])
    assert str(e.value) == ("cannot open the network capture on ens9: "
                            "[Errno 19] No such device")
    assert len(FakeSocket.made) == 2 and all(s.closed for s in FakeSocket.made)
    with pytest.raises(cap.CaptureError, match="no interface"):
        cap.Capture(frozenset(), [])


# /proc/net/udp and udp6 as an x86 machine writes them.
UDP4 = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  101: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   102        0 1 2 0000000000000000 0
  102: 0A0200C0:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2 2 0000000000000000 0
  103: 0B0200C0:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3 2 0000000000000000 0
  104: 0A0200C0:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 4 2 0000000000000000 0
"""
UDP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  201: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 5 2 0000000000000000 0
  202: B80D0120000000000000000005000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 6 2 0000000000000000 0
"""
IP_ADDR = """\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
1: lo    inet 192.0.2.254/32 brd 192.0.2.254 scope global lo\\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host noprefixroute \\       valid_lft forever preferred_lft forever
2: ens192    inet 192.0.2.10/29 brd 192.0.2.15 scope global ens192\\       valid_lft forever preferred_lft forever
2: ens192    inet 192.0.2.11/29 brd 192.0.2.15 scope global secondary ens192\\       valid_lft forever preferred_lft forever
2: ens192    inet6 fe80::250:56ff:fe00:1/64 scope link \\       valid_lft forever preferred_lft forever
3: ens224    inet6 2001:db8::5/64 scope global \\       valid_lft forever preferred_lft forever
4: veth1@if3    inet 198.51.100.1/30 scope global veth1\\       valid_lft forever preferred_lft forever
"""


def test_the_addresses_dnsdist_answers_on_are_read_from_proc():
    from smartdns_dash.activity import interfaces as itf
    assert itf.parse_udp_table(UDP4) == ["127.0.0.1", "192.0.2.10",
                                         "192.0.2.11"]
    assert itf.parse_udp_table(UDP6) == ["::1", "2001:db8::5"]
    assert itf.parse_udp_table("garbage\n x y z\n") == []
    assert itf.parse_ip_addr(IP_ADDR) == {
        "lo": ["127.0.0.1", "192.0.2.254", "::1"],
        "ens192": ["192.0.2.10", "192.0.2.11", "fe80::250:56ff:fe00:1"],
        "ens224": ["2001:db8::5"], "veth1": ["198.51.100.1"]}


@pytest.mark.parametrize("listening, bind_ips, want, source", [
    # Two addresses on one interface, as on a server with a secondary one.
    (["127.0.0.1", "192.0.2.10", "192.0.2.11"], [], ["ens192"], "sockets"),
    (["192.0.2.10", "2001:db8::5"], [], ["ens192", "ens224"], "sockets"),
    # A local resolver's address on lo is not one to record.
    (["192.0.2.10", "192.0.2.254"], [], ["ens192"], "sockets"),
    # Everywhere: every interface with an address, loopback aside.
    (["0.0.0.0", "127.0.0.1"], [], ["ens192", "veth1"], "sockets"),
    (["::"], [], ["ens192", "ens224", "veth1"], "sockets"),
    # dnsdist stopped: what smartdns.env says it listens on.
    (["127.0.0.1"], ["198.51.100.1"], ["veth1"], "env"),
])
def test_the_interfaces_are_the_ones_carrying_those_addresses(
        listening, bind_ips, want, source):
    from smartdns_dash.activity import interfaces as itf
    got = itf.choose([], listening, bind_ips, itf.parse_ip_addr(IP_ADDR))
    assert (got.interfaces, got.source, got.error) == (want, source, "")


def test_no_interface_to_find_is_said_and_the_config_can_name_it():
    from smartdns_dash.activity import interfaces as itf
    ifs = itf.parse_ip_addr(IP_ADDR)
    got = itf.choose([], ["127.0.0.1", "::1"], [], ifs)
    assert got.interfaces == [] and "nothing but loopback" in got.error
    got = itf.choose([], ["192.0.2.254"], [], ifs)
    assert got.interfaces == [] and "nothing but loopback" in got.error
    got = itf.choose([], ["203.0.113.9"], [], ifs)
    assert got.unmatched == ["203.0.113.9"]
    assert "no interface of this server carries" in got.error
    assert "[activity] interfaces" in got.error
    got = itf.choose(["ens224"], ["192.0.2.10"], [], ifs)
    assert (got.interfaces, got.source, got.error) == (["ens224"], "config",
                                                       "")
    assert got.why() == "set in [activity] interfaces"


# --------------------------------------------------------------------------
# a capture that cannot open: said once, tried again less and less often
# --------------------------------------------------------------------------

ENODEV = "cannot open the network capture on ens9: [Errno 19] No such device"


def _refuse(cfg, ours=frozenset(), capture=None, where=None, some=False):
    from smartdns_dash.activity import interfaces as itf
    e = cap.CaptureError(ENODEV)
    e.where = itf.Choice(["ens9"], itf.FROM_CONFIG)
    raise e


def test_open_capture_says_why_with_where_it_looked(act_cfg):
    from smartdns_dash.activity import interfaces as itf
    with pytest.raises(cap.CaptureError) as e:
        coll.open_capture(act_cfg, where=lambda c: itf.Choice(
            error="nothing but loopback answers DNS"))
    assert "nothing but loopback" in str(e.value) and e.value.where

    def refuse(ours, names):
        raise cap.CaptureError(ENODEV)
    with pytest.raises(cap.CaptureError) as e:
        coll.open_capture(act_cfg, capture=refuse, where=HERE)
    assert e.value.where.interfaces == ["eth-test"]


def test_the_collector_ends_with_the_reason_instead_of_a_traceback(
        act_cfg, monkeypatch, capsys):
    act_cfg.activity_enabled = True
    monkeypatch.setattr(coll, "open_capture", _refuse)
    assert coll.main(act_cfg) == coll.EXIT_NO_CAPTURE
    st = coll.read_status(act_cfg)
    assert (st["state"], st["error"]) == ("failed", ENODEV)
    assert st["interfaces"]["interfaces"] == ["ens9"]
    assert "Traceback" not in capsys.readouterr().out
    first = st["failed_since"]
    time.sleep(0.01)
    assert coll.main(act_cfg) == coll.EXIT_NO_CAPTURE
    st = coll.read_status(act_cfg)
    assert st["failed_since"] == first and st["updated"] > first


def test_a_capture_that_cannot_open_is_one_event_with_the_reason(act_cfg):
    from smartdns_dash.state import AppState
    act_cfg.activity_enabled = True
    coll.write_failed(act_cfg, ENODEV, {"interfaces": ["ens9"]},
                      clock=lambda: time.time() - 7200)   # hours ago
    found = AppState(act_cfg)._activity_findings()
    assert [(f.fingerprint, f.severity) for f in found] == [
        ("activity:capture", "critical")]
    assert ENODEV in found[0].detail["en"] and ENODEV in found[0].detail["fa"]
    assert "1, 5 and 15 minutes" in found[0].detail["en"]
    # With no card at all it is not a matter of trying again.
    coll.write_failed(act_cfg, ENODEV, {"interfaces": ["ens9"]}, away=True)
    [f] = AppState(act_cfg)._activity_findings()
    assert "looked for every minute" in f.detail["en"]
    assert "15 minutes" not in f.detail["en"] and "۱۵" not in f.detail["fa"]


def test_the_service_tries_again_after_1_5_15_then_60_minutes(
        act_cfg, monkeypatch, capsys):
    import asyncio

    from smartdns_dash.state import AppState

    class Proc:
        returncode = None

        async def wait(self):
            coll.write_failed(act_cfg, ENODEV, {})
            self.returncode = coll.EXIT_NO_CAPTURE
            return self.returncode

    async def spawn(*a, **k):
        return Proc()
    waits = []

    async def sleep(s):
        waits.append(s)
        if len(waits) == 6:
            raise asyncio.CancelledError
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spawn)
    monkeypatch.setattr(asyncio, "sleep", sleep)
    st = AppState(act_cfg)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(st._run_collector())
    assert waits == [60, 300, 900, 3600, 3600, 3600]
    assert st.collector_starts == 6
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"activity collector: {ENODEV}; trying again in 1 min"
    assert all("still the same" in x for x in lines[1:]), lines


def test_an_idle_collector_still_reports_every_minute(act_cfg):
    from smartdns_dash.state import AppState
    t = [time.time()]

    class Idle(FakeCapture):
        def read(self, sink, wait_ms=500):
            t[0] += 7                      # waited, and nothing came
            return super().read(sink, wait_ms)
    c = coll.Collector(act_cfg, capture=Idle, clock=lambda: t[0], where=HERE)
    seen = []
    write = c.write_status

    def recording():
        write()
        seen.append(coll.read_status(act_cfg))
    c.write_status = recording
    start = t[0]
    c.run(until=lambda: t[0] - start > 330)              # no packet at all
    assert len(seen) >= 6
    assert all(s["state"] == "recording" for s in seen)
    gaps = [b["updated"] - a["updated"] for a, b in zip(seen[:-1], seen[1:], strict=True)]
    assert max(gaps) <= coll.FLUSH_S + 7
    assert seen[-1]["last_answer"] is None and seen[-1]["packets"] == 0
    assert seen[-1]["interfaces"]["interfaces"] == ["eth-test"]
    act_cfg.activity_enabled = True
    coll.write_file(act_cfg, {**seen[-1], "updated": time.time()})
    assert AppState(act_cfg)._activity_findings() == []  # idle is fine


def test_activity_on_tests_the_capture_first_and_refuses_with_the_reason(
        deployment, monkeypatch, capsys):
    from smartdns_dash import identity
    from smartdns_dash.__main__ import main
    from smartdns_dash.config import load
    from smartdns_dash.store import Store
    monkeypatch.setattr(identity, "service_active", lambda: False)
    monkeypatch.setattr(coll, "open_capture", _refuse)
    assert main(["-c", deployment.config, "activity", "on"]) == 2
    err = capsys.readouterr().err
    assert f"refused, nothing was changed: {ENODEV}" in err
    assert load(deployment.config).activity_enabled is False
    s = Store(str(deployment.history), 14)
    log = s.audit_log(limit=10)
    s.close()
    assert (log[0]["action"], log[0]["outcome"]) == ("activity:on", "failed")
    assert ENODEV in log[0]["detail"]
    monkeypatch.setattr(coll, "open_capture",
                        lambda cfg: (FakeCapture(frozenset()), HERE(cfg)))
    assert main(["-c", deployment.config, "activity", "on"]) == 0
    assert ("self-test: the network capture opens on eth-test (found from "
            "the addresses dnsdist listens on: 192.0.2.10)"
            in capsys.readouterr().out)
    assert load(deployment.config).activity_enabled is True


def test_activity_status_says_why_nothing_is_recorded(act_cfg, monkeypatch,
                                                      capsys):
    from smartdns_dash.__main__ import main
    path = pathlib.Path(act_cfg.path)
    text = settings.set_ini(path.read_text(), "activity", "enabled", "true")
    path.write_text(settings.set_ini(text, "activity", "interfaces", "ens9"))
    coll.write_failed(act_cfg, ENODEV, {"interfaces": ["ens9"]})
    assert main(["-c", str(path), "activity", "status"]) == 0
    out = capsys.readouterr().out
    assert "capture on   ens9 (set in [activity] interfaces)" in out
    assert re.search(r"collector    NOT RECORDING since [-0-9 :]+: "
                     + re.escape(ENODEV), out)
    assert "1, 5 and 15 minutes, then every hour" in out


@pytest.mark.parametrize("value, got", [
    ("", []), ("ens192", ["ens192"]), ("ens192, ens224", ["ens192", "ens224"]),
    ("ens192 ens224", ["ens192", "ens224"]),
])
def test_the_interfaces_can_be_named_in_the_config(deployment, value, got):
    from smartdns_dash.config import load
    path = pathlib.Path(deployment.config)
    path.write_text(settings.set_ini(path.read_text(), "activity",
                                     "interfaces", value))
    assert load(deployment.config).activity_interfaces == got


@pytest.mark.parametrize("value", ["lo", "a/b", "x" * 16, ".."])
def test_a_bad_interface_name_is_refused(deployment, value):
    from smartdns_dash.config import ConfigError, load
    path = pathlib.Path(deployment.config)
    path.write_text(settings.set_ini(path.read_text(), "activity",
                                     "interfaces", value))
    with pytest.raises(ConfigError, match="activity] interfaces"):
        load(deployment.config)


# --------------------------------------------------------------------------
# the Logs place's controls (1.8.0): one implementation for panel and CLI
# --------------------------------------------------------------------------

def _operator(cfg, restarts):
    c = _login(_app(cfg).__enter__(), *ADMIN)
    c.app.state.dash.trial.restart = lambda: restarts.append(1)
    return c


def _policy_body(cfg, **kw):
    p = store.Policy.of(cfg)
    return {"hot_days": p.hot_days, "keep_days": p.keep_days,
            "max_gb": p.max_gb, "max_share": p.max_share,
            "at_limit": p.at_limit, **kw}


def _entries(c, action):
    return [e for e in _audit(c) if e["action"] == action]


def test_switching_on_runs_the_self_test_and_refuses_with_its_reason(
        seeded, monkeypatch):
    from smartdns_dash.config import load
    monkeypatch.setattr(coll, "open_capture", _refuse)
    restarts = []
    c = _operator(seeded, restarts)
    try:
        r = c.post("/api/activity/switch", headers=c.h, json={"on": True})
        assert r.status_code == 400 and ENODEV in r.json()["detail"]["en"]
        assert load(seeded.path).activity_enabled is False and not restarts
        e = _entries(c, "activity:on")[0]
        assert e["outcome"] == "refused" and ENODEV in e["detail"]
        monkeypatch.setattr(coll, "open_capture",
                            lambda cfg: (FakeCapture(frozenset()), HERE(cfg)))
        assert c.post("/api/activity/switch",
                      json={"on": True}).status_code == 403   # no CSRF
        r = c.post("/api/activity/switch", headers=c.h, json={"on": True})
        assert r.status_code == 200 and r.json()["restarting"]
        assert load(seeded.path).activity_enabled is True and restarts == [1]
        e = _entries(c, "activity:on")[0]
        assert e["outcome"] == "applied" and e["actor"] == "admin"
        assert "self-test: the network capture opens on eth-test" \
            in e["detail"]
        assert "enabled" in e["diff"] and e["backup"]
    finally:
        c.__exit__(None, None, None)


def test_switching_off_takes_the_servers_name_typed(seeded):
    from smartdns_dash.config import load
    settings.write(seeded.path, [("activity", "enabled", "true")])
    cfg = load(seeded.path)
    restarts = []
    c = _operator(cfg, restarts)
    try:
        for typed in (None, "", "wrong", cfg.display_name + "x"):
            body = {"on": False} if typed is None else {"on": False,
                                                        "confirm": typed}
            r = c.post("/api/activity/switch", headers=c.h, json=body)
            assert r.status_code == 400, typed
            assert cfg.display_name in r.json()["detail"]["en"]
        assert load(cfg.path).activity_enabled is True and not restarts
        assert len(_entries(c, "activity:off")) == 4
        r = c.post("/api/activity/switch", headers=c.h,
                   json={"on": False, "confirm": cfg.display_name})
        assert r.status_code == 200
        assert load(cfg.path).activity_enabled is False and restarts == [1]
        e = _entries(c, "activity:off")[0]
        assert e["outcome"] == "applied" and "nothing new is recorded" \
            in e["detail"]
        # Switching on what is on is refused, and said.
        r = c.post("/api/activity/switch", headers=c.h, json={"on": True})
        assert r.status_code == 400 and "already" in r.json()["detail"]["en"]
        assert c.post("/api/activity/switch", headers=c.h,
                      json={"on": "yes"}).status_code == 400
    finally:
        c.__exit__(None, None, None)


@pytest.mark.parametrize("bad, words", [
    ({"keep_days": 10, "hot_days": 20}, "fewer than the fast-search"),
    ({"max_share": 95}, "max_share must be 0 to 90"),
    ({"hot_days": "abc"}, "hot_days is not a number"),
    ({"hot_days": 2.5}, "whole number"),
    ({"hot_days": 0}, "hot_days must be 1 to 3660"),
    ({"max_gb": -1}, "max_gb must be 0"),
    ({"at_limit": "shrug"}, "delete-oldest or stop"),
    ({"interfaces": "lo"}, "not an interface name"),
    ({"interfaces": "a/b"}, "not an interface name"),
    ({}, "Nothing to change"),
])
def test_a_bad_setting_is_refused_and_nothing_changes(seeded, bad, words):
    restarts = []
    before = pathlib.Path(seeded.path).read_text()
    c = _operator(seeded, restarts)
    try:
        r = c.post("/api/activity/settings", headers=c.h,
                   json=_policy_body(seeded, **bad))
        assert r.status_code == 400 and words in r.json()["detail"]["en"]
        if "interfaces" not in bad and "Nothing" not in words:
            r = c.post("/api/activity/settings/preview", headers=c.h,
                       json=_policy_body(seeded, **bad))
            assert r.status_code == 400
        e = _entries(c, "activity:settings")[0]
        assert e["outcome"] == "refused" and words in e["detail"]
    finally:
        c.__exit__(None, None, None)
    assert pathlib.Path(seeded.path).read_text() == before and not restarts


def test_settings_that_delete_days_take_the_name_and_say_which(seeded):
    from smartdns_dash.config import load
    base = seeded.activity_dir
    now = time.time()
    old = [store.day_of(now - 86400 * n) for n in (12, 11)]
    for n in (12, 11):
        _fill(base, int(now) - 86400 * n, n_ips=3)
    restarts = []
    c = _operator(seeded, restarts)
    try:
        body = _policy_body(seeded, hot_days=5, keep_days=10)
        pv = c.post("/api/activity/settings/preview", headers=c.h,
                    json=body).json()
        assert pv["delete_now"] == old and pv["needs_confirm"]
        assert pv["delete_bytes"] == sum(store.days(base)[d]["bytes"]
                                         for d in old)
        r = c.post("/api/activity/settings", headers=c.h, json=body)
        assert r.status_code == 400 and not restarts
        r = c.post("/api/activity/settings", headers=c.h,
                   json={**body, "confirm": "nope"})
        assert r.status_code == 400 and not restarts
        assert set(store.days(base)) >= set(old)      # the preview deletes
        r = c.post("/api/activity/settings", headers=c.h,
                   json={**body, "confirm": seeded.display_name})
        assert r.status_code == 200 and restarts == [1]
        new = load(seeded.path)
        assert (new.activity_hot_days, new.activity_keep_days) == (5, 10)
        e = _entries(c, "activity:settings")[0]
        assert e["outcome"] == "applied"
        assert "deletes 2 days at once" in e["detail"] and old[0] in \
            e["detail"]
        assert "hot_days" in e["diff"] and "keep_days" in e["diff"]
        refused = [x for x in _entries(c, "activity:settings")
                   if x["outcome"] == "refused"]
        assert len(refused) == 2
        # The recorder deletes them when it starts again with the new
        # settings; after that, a change that deletes nothing needs no name.
        store.housekeeping(base, now, store.Policy.of(new), 0)
        assert not set(store.days(base)) & set(old)
        r = c.post("/api/activity/settings", headers=c.h,
                   json={**_policy_body(new, max_gb=7.5),
                         "interfaces": "eth1, eth2"})
        assert r.status_code == 200
        new = load(seeded.path)
        assert new.activity_max_gb == 7.5
        assert new.activity_interfaces == ["eth1", "eth2"]
    finally:
        c.__exit__(None, None, None)


def test_the_command_line_and_the_panel_share_one_implementation(
        seeded, monkeypatch, capsys):
    from smartdns_dash import identity
    from smartdns_dash.__main__ import main
    from smartdns_dash.activity import control
    from smartdns_dash.config import load
    monkeypatch.setattr(identity, "service_active", lambda: False)
    calls = []
    for name in ("policy_from", "changes", "preview", "switch"):
        real = getattr(control, name)
        monkeypatch.setattr(control, name, lambda *a, _r=real, _n=name, **k:
                            calls.append(_n) or _r(*a, **k))
    now = int(time.time())
    _fill(seeded.activity_dir, now - 86400 * 12, n_ips=3)
    argv = ["-c", seeded.path, "activity", "set", "--hot-days", "5",
            "--keep-days", "10"]
    assert main(argv) == 2
    assert "add --confirm" in capsys.readouterr().err
    assert load(seeded.path).activity_keep_days == 183
    assert main([*argv, "--confirm", seeded.display_name]) == 0
    assert (load(seeded.path).activity_hot_days,
            load(seeded.path).activity_keep_days) == (5, 10)
    assert main(["-c", seeded.path, "activity", "set", "--max-share",
                 "95"]) == 2
    assert "max_share must be 0 to 90" in capsys.readouterr().err
    assert {"policy_from", "changes", "preview"} <= set(calls)
    from smartdns_dash.store import Store
    s = Store(seeded.history_path, 14)
    log = [e for e in s.audit_log(limit=20)
           if e["action"] == "activity:settings"]
    s.close()
    assert [e["outcome"] for e in log][:3] == ["failed", "applied",
                                               "refused"]
    calls.clear()
    store.housekeeping(seeded.activity_dir, now,
                       store.Policy.of(load(seeded.path)), 0)
    with _app(load(seeded.path)) as c:
        _login(c, *ADMIN)
        c.app.state.dash.trial.restart = lambda: None
        c.post("/api/activity/settings", headers=c.h,
               json=_policy_body(load(seeded.path), max_gb=3))
    assert {"policy_from", "changes", "preview"} <= set(calls)
    assert load(seeded.path).activity_max_gb == 3


# --------------------------------------------------------------------------
# at the size limit
# --------------------------------------------------------------------------

GB = 1 << 30


def _kept(base, now, archived=(40, 39, 38), hot=(3, 2, 1, 0)):
    for n in (*archived, *hot):
        _fill(base, int(now) - 86400 * n, n_ips=20)
    for n in archived:
        store.archive_day(base, store.day_of(now - 86400 * n))
    return store.days(base)


def _limit_without(have, gone):
    """A limit in GB that holds everything but the days `gone`."""
    return (sum(e["bytes"] for e in have.values())
            - sum(have[d]["bytes"] for d in gone)) / GB


def test_delete_oldest_deletes_the_oldest_archived_days_and_no_fast_day(
        tmp_path):
    base, now = str(tmp_path), time.time()
    have = _kept(base, now)
    arch = sorted(d for d, e in have.items() if e["kind"] == "archive")
    hot = sorted(d for d, e in have.items() if e["kind"] == "hot")
    room = have[arch[2]]["bytes"] // 2 / GB     # not enough for a 3rd
    pol = store.Policy(30, 183, _limit_without(have, arch[:2]) + room, 0,
                       "delete-oldest")
    from smartdns_dash.activity import overview
    predicted = overview.plan(have, store.day_of(now), pol, 0)
    done = store.housekeeping(base, now, pol, 0)
    assert [(d["day"], d["action"], d["why"]) for d in done] == [
        (arch[0], "deleted", "over the size limit"),
        (arch[1], "deleted", "over the size limit")]
    assert predicted["over_limit"] == arch[:2]
    left = store.days(base)
    assert sorted(left) == sorted(arch[2:] + hot)
    assert all(left[d]["kind"] == "hot" for d in hot)
    for d in arch[:2]:
        assert not any(os.path.exists(p) for p in store.day_files(base, d))
    assert not store.disk(base, 99, pol)["capped"]


def test_the_stop_policy_deletes_nothing_and_archives_early(tmp_path):
    base, now = str(tmp_path), time.time()
    have = _kept(base, now)
    arch = sorted(d for d, e in have.items() if e["kind"] == "archive")
    hot = sorted(d for d, e in have.items() if e["kind"] == "hot")
    today = store.day_of(now)
    pol = store.Policy(30, 183, _limit_without(have, arch[:2]), 0, "stop")
    done = store.housekeeping(base, now, pol, 0)
    assert done and {d["action"] for d in done} == {"archived"}
    assert all(d["why"] == "early, over the size limit" for d in done)
    early = [d["day"] for d in done]
    assert early == sorted(early) and early[0] == hot[0]
    assert today not in early
    left = store.days(base)
    assert sorted(left) == sorted(have)                  # nothing deleted
    assert left[today]["kind"] == "hot"


def test_fast_days_are_never_deleted_to_make_room(tmp_path):
    """Only fast days, and a limit nothing fits under: every one but today
    is archived early, none is deleted, and recording stops."""
    base, now = str(tmp_path), time.time()
    have = _kept(base, now, archived=())
    today = store.day_of(now)
    for at_limit in ("delete-oldest", "stop"):
        pol = store.Policy(30, 183, 1 / GB, 0, at_limit)      # one byte
        store.housekeeping(base, now, pol, 0)
        left = store.days(base)
        assert sorted(left) == sorted(have)
        assert {d for d, e in left.items() if e["kind"] == "hot"} == {today}
        d = store.disk(base, 99, pol)
        assert d["capped"] and d["why"] == "limit"


def test_a_day_still_open_for_writing_is_not_archived_early(tmp_path):
    base, now = str(tmp_path), time.time()
    _kept(base, now, archived=())
    yesterday = store.day_of(now - 86400)
    pol = store.Policy(30, 183, 1 / GB, 0, "stop")
    store.housekeeping(base, now, pol, 0, open_days=[yesterday])
    assert store.days(base)[yesterday]["kind"] == "hot"


def test_the_share_of_the_disk_is_a_limit_and_the_smaller_one_wins():
    assert store.Policy(30, 183, 0, 0).limit(100 * GB) == 0
    assert store.Policy(30, 183, 20, 0).limit(100 * GB) == 20 * GB
    assert store.Policy(30, 183, 0, 15).limit(100 * GB) == 15 * GB
    assert store.Policy(30, 183, 20, 15).limit(100 * GB) == 15 * GB
    assert store.Policy(30, 183, 20, 15).limit(1000 * GB) == 20 * GB


def test_a_capped_recorder_says_which_limit_stopped_it(act_cfg):
    from smartdns_dash.state import AppState
    act_cfg.activity_enabled = True
    store.ensure_dirs(act_cfg.activity_dir)
    coll.write_file(act_cfg, {
        "state": "capped", "updated": time.time(),
        "disk": {"percent": 40.0, "max_percent": 85, "capped": True,
                 "why": "limit", "max_bytes": 2 * GB, "bytes": 2 * GB}})
    f = AppState(act_cfg)._activity_findings()
    assert [(x.fingerprint, x.severity) for x in f] == [
        ("activity:capped", "critical")]
    assert "size limit (2.0 GB)" in f[0].detail["en"]
    assert "never deleted" in f[0].detail["en"]
    from smartdns_dash.activity import overview
    assert [p["code"] for p in overview.header(act_cfg)["problems"]
            if p["level"] == "bad"] == ["capped"]


# --------------------------------------------------------------------------
# archiving in bounded memory, and the name index
# --------------------------------------------------------------------------

def test_archiving_reads_a_batch_of_addresses_at_a_time(tmp_path,
                                                        monkeypatch):
    def text_of(base):
        store.archive_day(base, DAY)
        return gzip.decompress(pathlib.Path(
            store.archive_path(base, DAY)).read_bytes())
    _fill(str(tmp_path / "a"), T0)
    whole = text_of(str(tmp_path / "a"))
    asked = []
    real = store.HotDay.rows

    def rows(self, q, ipids=None, **kw):
        asked.append(ipids)
        return real(self, q, ipids, **kw)
    monkeypatch.setattr(store.HotDay, "rows", rows)
    monkeypatch.setattr(store, "ARCHIVE_BATCH", 4)
    _fill(str(tmp_path / "b"), T0)
    assert text_of(str(tmp_path / "b")) == whole     # the same file
    assert all(a is not None and 1 <= len(a) <= 4 for a in asked)
    assert len(asked) == 8                           # 30 addresses
    assert sorted(i for a in asked for i in a) == list(range(1, 31))


def test_a_name_on_an_archived_day_reads_only_the_members_that_hold_it(
        tmp_path, monkeypatch):
    base = str(tmp_path)
    _fill(base, T0)
    monkeypatch.setattr(store, "MEMBER_BYTES", 300)
    q = _q(domain="s3.example.com")
    hot = store.HotDay(store.hot_path(base, DAY), DAY)
    before = sorted(map(json.dumps, hot.rows(q)))
    hot.close()
    store.archive_day(base, DAY)
    members = json.loads(pathlib.Path(
        store.index_path(base, DAY)).read_text())["members"]
    with gzip.open(store.names_path(base, DAY), "rt") as fh:
        names = json.load(fh)
    assert set(names) == {f"s{i}.example.com" for i in range(5)}
    read = []
    real = gzip.decompress
    monkeypatch.setattr(store.gzip, "decompress",
                        lambda b: read.append(1) or real(b))
    got = sorted(map(json.dumps, store.archived_rows(base, DAY, q)))
    assert got == before and before
    assert len(read) == len(names["s3.example.com"]) < len(members)
    # The parent domain finds the names under it.
    read.clear()
    assert len(list(store.archived_rows(base, DAY, _q(
        domain="example.com")))) == 60
    # A day archived by 1.7 has no index: every member is read, as then.
    os.unlink(store.names_path(base, DAY))
    read.clear()
    assert sorted(map(json.dumps, store.archived_rows(base, DAY, q))) \
        == before
    assert len(read) == len(members)


def test_the_name_index_is_counted_and_deleted_with_its_day(tmp_path):
    base = str(tmp_path)
    _fill(base, T0)
    store.archive_day(base, DAY)
    files = [store.archive_path(base, DAY), store.index_path(base, DAY),
             store.names_path(base, DAY)]
    assert store.days(base)[DAY]["bytes"] == sum(
        os.path.getsize(p) for p in files)
    assert oct(os.stat(files[2]).st_mode)[-3:] == "600"
    store.delete_day(base, DAY)
    assert not any(os.path.exists(p) for p in files)
    assert store.days(base) == {}


# --------------------------------------------------------------------------
# checking a complaint
# --------------------------------------------------------------------------

def _complaint_day(base, at):
    w = store.Writer(base)
    w.add_dns(at - 300, CLIENT, "play.example.com", 1, 0, True)
    w.add_dns(at - 240, CLIENT, "cdn.example.com", 1, 0, False)  # upstream
    w.add_conn(at - 200, CLIENT, "play.example.com", 0, 300, 0.2, 1)
    w.add_conn(at - 100, CLIENT, "", 0, 200, 0.1, 2)              # no SNI
    w.add_dns(at - 60, CLIENT, "telemetry.example.net", 1, 2, False)
    w.add_dns(at - 900, CLIENT, "early.example.org", 1, 0, False)  # outside
    w.add_dns(at + 3600, CLIENT, "later.example.org", 1, 0, False)
    w.flush()
    w.close()


def test_the_complaint_window_is_minutes_on_each_side():
    from smartdns_dash.activity import views
    at = T0
    for window in (300, 600, 1800):
        q = views.complaint_window(at, window)
        assert (q.t0, q.t1) == (at - window, at + window + 1)
    q = views.complaint_window(at, 999)                     # not offered
    assert (q.t0, q.t1) == (at - 600, at + 601)


def test_a_complaint_names_what_went_wrong_and_links_to_the_fix(tmp_path):
    from smartdns_dash.activity import views
    base, at = str(tmp_path), T0
    _complaint_day(base, at)
    r = views.complaint(base, CLIENT, at, 600,
                        listed=lambda n: n.endswith("play.example.com"))
    codes = [f["code"] for f in r["findings"]]
    assert codes == ["conn_failed", "dns_failed", "upstream", "no_sni"]
    by = {f["code"]: f for f in r["findings"]}
    assert by["upstream"]["names"] == [{"name": "cdn.example.com", "n": 1,
                                        "listed": False}]
    assert by["conn_failed"]["names"][0]["name"] == "play.example.com"
    assert by["dns_failed"]["names"][0]["name"] == "telemetry.example.net"
    assert r["rows_total"] == 5                    # not the one at -15 min
    assert r["totals"] == {"dns": 3, "ours": 1, "conn": 2, "failed": 3,
                           "conn_failed": 2, "unused": 0}
    assert [d[0] for d in r["dots"]] == [-300, -240, -200, -100, -60]
    # A site it never asked for in the window.
    r = views.complaint(base, CLIENT, at, 600, site="www.example.org")
    assert "site_not_asked" in [f["code"] for f in r["findings"]]
    # Nothing then: silent, with when it was seen before and after.
    r = views.complaint(base, CLIENT, at + 1800, 300)
    assert [f["code"] for f in r["findings"]] == ["silent"]
    assert r["around"]["before"] and r["around"]["after"]
    r = views.complaint(base, OTHER, at, 600)
    assert r["around"] == {"before": "", "after": ""}


def test_a_connection_that_was_never_used_is_no_finding(tmp_path):
    """825 of a night's 864 failures were of that kind: the profile, the
    complaint, the hour and the header count them apart, and the row says
    what it was."""
    from smartdns_dash.activity import overview, views
    base, at = str(tmp_path), T0
    rec = slog_rec("0/0 bytes tx 0/0 bytes rx 7931.204 seconds")
    sent = slog_rec("0/0 bytes tx 0/517 bytes rx 0.001 seconds")
    assert (coll._result(rec), coll._result(sent)) == (3, 1)
    w = store.Writer(base)
    w.add_dns(at - 30, CLIENT, "play.example.com", 1, 0, True)
    w.add_conn(at - 20, CLIENT, "play.example.com", 9000, 300, 4.0, 0)
    for i in range(3):
        w.add_conn(at + i, CLIENT, "", 0, 0, 5.0, coll._result(rec))
    w.flush()
    w.close()
    r = views.complaint(base, CLIENT, at, 600)
    assert [f["code"] for f in r["findings"]] == ["clean"]
    assert (r["totals"]["conn"], r["totals"]["unused"],
            r["totals"]["failed"]) == (1, 3, 0)
    assert [x["result"] for x in r["rows"] if x["kind"] == "conn"] == [
        "ok", "unused", "unused", "unused"]
    assert not any(d[3] for d in r["dots"])
    q = store.Query(at - 600, at + 600, CLIENT)
    p = views.ip_profile(base, q)
    assert (p["totals"]["conn"], p["totals"]["unused"],
            p["totals"]["failed"], p["names_total"]) == (1, 3, 0, 1)
    s = views.time_slice(base, store.Query(at - 600, at + 600))
    assert (s["totals"]["conn"], s["totals"]["failed"], s["total"]) == (
        1, 0, 5)
    assert not views.failed({"kind": "conn", "result": "unused"})
    # All rows, for how far the logs are read; the header says it apart.
    path = store.hot_path(base, store.day_of(at))
    counts = store.day_counts(path)
    assert (counts["conns"], counts["unused"], counts["no_sni"]) == (4, 3, 0)
    td = overview.today_counts(base, {store.day_of(at): {"kind": "hot"}},
                               at + 60)
    assert (td["conns"], td["unused"], td["conn_failed"]) == (1, 3, 0)


def slog_rec(end):
    from smartdns_dash.sources import sniproxy_log
    return sniproxy_log.parse_line(
        f"2026-08-02 15:17:14 {CLIENT}:1 -> 192.0.2.46:80 -> NONE [] {end}")


def test_a_complaint_whose_site_worked_says_so(tmp_path):
    from smartdns_dash.activity import views
    base, at = str(tmp_path), T0
    w = store.Writer(base)
    w.add_dns(at - 30, CLIENT, "play.example.com", 1, 0, True)
    w.add_conn(at - 20, CLIENT, "play.example.com", 9000, 300, 4.0, 0)
    w.flush()
    w.close()
    r = views.complaint(base, CLIENT, at, 600, site="play.example.com")
    assert [f["code"] for f in r["findings"]] == ["site_ok"]
    r = views.complaint(base, CLIENT, at, 600)
    assert [f["code"] for f in r["findings"]] == ["clean"]


def test_a_complaint_from_the_panel_is_audited_with_its_window(seeded):
    with _app(seeded) as c:
        _login(c, *ADMIN)
        at = time.strftime("%Y-%m-%dT%H:%M")
        j = _search(c, view="complaint", ip=CLIENT, at=at, window=300)
        assert j["result"]["view"] == "complaint"
        assert j["result"]["rows_total"] == 2      # its question, its conn
        e = _entries(c, "logs:search")[0]
        assert e["target"].startswith(f"complaint ip={CLIENT} at=")
        assert "+-5 min" in e["target"]


# --------------------------------------------------------------------------
# searches run aside, and can be stopped
# --------------------------------------------------------------------------

def test_a_search_can_be_cancelled_and_stops_at_once(tmp_path, wait_for):
    """At its very next look: the work takes one step at a time here, each
    when the test says so."""
    jobs = search.Jobs(str(tmp_path))
    seen, step = [], threading.Semaphore(0)

    def work(cancelled, progress):
        while not cancelled():
            seen.append("step")
            progress(len(seen), 9)
            step.acquire()
        seen.append("stopped")
        return {"rows": []}
    job = jobs.run("me", _q(ip=CLIENT), work)
    assert wait_for(lambda: seen == ["step"])
    step.release()
    assert wait_for(lambda: seen == ["step"] * 2)
    assert not job.done and job.public()["progress"] == [2, 9]
    job.cancel.set()
    step.release()
    assert wait_for(lambda: job.done) and seen == ["step"] * 2 + ["stopped"]
    assert job.public()["cancelled"] is True
    assert jobs.get("someone else", job.id) is None


def test_the_cancel_route_stops_a_search(seeded, monkeypatch):
    from smartdns_dash.activity import views
    gate = []

    def slow(base, q, f, cancelled, progress):
        while not cancelled():
            time.sleep(0.01)
        gate.append(1)
        return {"view": "ip", "cancelled": True}
    monkeypatch.setattr(views, "ip_profile", slow)
    with _app(seeded) as c:
        _login(c, *ADMIN)
        j = c.post("/api/activity/search", headers=c.h,
                   json={"view": "ip", "ip": CLIENT}).json()
        assert not j["done"]
        assert c.post(f"/api/activity/jobs/{j['id']}/cancel",
                      headers=c.h).json() == {"ok": True}
        j = _wait(c, j)
        assert j["cancelled"] and gate == [1]


# --------------------------------------------------------------------------
# Health
# --------------------------------------------------------------------------

def test_the_health_tile_is_quiet_when_the_log_is_off(act_cfg):
    from smartdns_dash import checks
    act_cfg.activity_enabled = False
    r = checks.activity(SimpleNamespace(cfg=act_cfg, now=time.time()))
    assert r.level == "idle" and not r.problems


def test_the_health_tile_says_how_much_is_kept_and_what_is_wrong(act_cfg):
    from smartdns_dash import checks
    act_cfg.activity_enabled = True
    _fill(act_cfg.activity_dir, int(time.time()), n_ips=3)
    coll.write_file(act_cfg, {"state": "recording", "updated": time.time(),
                              "interfaces": {"interfaces": ["eth-test"],
                                             "source": "sockets"}})
    r = checks.activity(SimpleNamespace(cfg=act_cfg, now=time.time()))
    assert "Recording on eth-test" in r.summary["en"]
    assert not [p for p in r.problems if p.severity == "critical"]
    coll.write_file(act_cfg, {
        "state": "capped", "updated": time.time(),
        "disk": {"percent": 40.0, "capped": True, "why": "limit"}})
    r = checks.activity(SimpleNamespace(cfg=act_cfg, now=time.time()))
    assert [(p.key, p.severity) for p in r.problems] == [
        ("capped", "critical")]
    assert r.problems[0].fix == "smartdns-dashboard activity status"


def test_what_is_kept_follows_the_settings_while_nothing_records(
        act_cfg, monkeypatch):
    """Recording off, or a capture that cannot open: days past keep_days
    still go, and the size limit still holds."""
    import asyncio
    import fcntl

    from smartdns_dash.state import AppState
    now = time.time()
    base = act_cfg.activity_dir
    for n in (200, 40, 1):
        _fill(base, int(now) - 86400 * n, n_ips=3)
    store.Clock(base).now(now)      # its clock is right: it ran until now
    act_cfg.activity_enabled = False
    st = AppState(act_cfg)
    st.ACTIVITY_TIDY_S = 3600

    want = {store.day_of(now - 86400 * 40): "archive",
            store.day_of(now - 86400): "hot"}

    def kinds():
        return {d: e["kind"] for d, e in store.days(base).items()}

    async def once():
        task = asyncio.create_task(st._tidy_activity())
        end = time.monotonic() + 60         # a busy machine
        while kinds() != want and time.monotonic() < end:
            await asyncio.sleep(0.05)
        task.cancel()
    asyncio.run(once())
    assert kinds() == want
    # Its thread may still be on the way out, and whoever comes while it has
    # the lock leaves the tidying to it.
    with open(os.path.join(base, ".housekeeping.lock")) as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
    # The recorder that cannot open its capture tidies before it ends.
    _fill(base, int(now) - 86400 * 300, n_ips=3)
    act_cfg.activity_enabled = True

    def fail(*a, **k):
        raise cap.CaptureError("no capture here")
    monkeypatch.setattr(coll, "Collector", fail)
    assert coll.main(act_cfg) == coll.EXIT_NO_CAPTURE
    assert store.day_of(now - 86400 * 300) not in store.days(base)


def test_two_housekeepings_never_run_at_once(tmp_path):
    import fcntl
    base = str(tmp_path)
    _fill(base, T0, n_ips=3)
    fd = os.open(os.path.join(base, ".housekeeping.lock"),
                 os.O_RDWR | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        assert store.housekeeping(base, T0 + 86400 * 400,
                                  store.Policy(1, 2), 0) == []
        assert DAY in store.days(base)
    finally:
        os.close(fd)
    done = store.housekeeping(base, T0 + 86400 * 400, store.Policy(1, 2), 0)
    assert [d["action"] for d in done] == ["deleted"]


# --------------------------------------------------------------------------
# 1.9.0: a restart, the header's numbers, before a search
# --------------------------------------------------------------------------

def _rows(base, day=DAY):
    d = store.HotDay(store.hot_path(base, day), day)
    try:
        return list(d.rows(store.Query(T0 - 86400, T0 + 86400)))
    finally:
        d.close()


def test_a_restart_within_the_hour_writes_over_nothing(tmp_path):
    """The recorder numbered its parts from 1 again and replaced what the
    same address had done earlier in the hour."""
    base = str(tmp_path)
    for i in range(4):                          # a start each
        w = store.Writer(base)
        w.add_dns(T0 + 60 * i, CLIENT, f"n{i}.example.com", 1, 0, True)
        w.add_conn(T0 + 60 * i, CLIENT, f"n{i}.example.com", 10, 5, 1.0, 0)
        w.flush()
        w.close()
    got = _rows(base)
    assert sorted(r["name"] for r in got if r["kind"] == "dns") == [
        f"n{i}.example.com" for i in range(4)]
    assert sum(r["kind"] == "conn" for r in got) == 4
    counts = store.day_counts(store.hot_path(base, DAY))
    assert (counts["answers"], counts["conns"]) == (4, 4)


def _begun_by_17(base):
    """A day with rows and without counts, as 1.7 wrote it."""
    w = store.Writer(base)
    for i in range(3):
        w.add_dns(T0 + 60 * i, CLIENT, "a.example.com", 1, 2 * (i == 2),
                  i == 0)
    w.add_conn(T0, CLIENT, "a.example.com", 1000, 50, 1.0, 0)
    w.add_conn(T0 + 1, OTHER, "", 0, 0, 1.0, 2)
    w.flush()
    d = w.day(DAY)
    d.db.execute("DELETE FROM meta WHERE k IN ('counts', 'counted')")
    w.close()


def test_every_number_of_the_header_is_of_the_same_day(tmp_path):
    """They came from three windows: answers and connections since an
    update, addresses and names since midnight UTC."""
    base = str(tmp_path)
    _begun_by_17(base)
    path = store.hot_path(base, DAY)
    assert store.day_counts(path)["whole"] is False
    w = store.Writer(base)
    w.add_dns(T0 + 600, OTHER, "b.example.com", 1, 0, True)
    w.flush()
    for r in list(w._recounts.values()):
        r.join(10)
    w.flush()                                   # takes the result over
    w.close()
    got = store.day_counts(path)
    assert got.pop("whole") is True
    rows = _rows(base)
    dns = [r for r in rows if r["kind"] == "dns"]
    conn = [r for r in rows if r["kind"] == "conn"]
    assert got == {
        "answers": sum(r["count"] for r in dns), "ours": 2, "upstream": 2,
        "dns_failed": 1, "conns": len(conn), "conn_failed": 0, "no_sni": 1,
        "unused": 0, "down": 1000, "up": 50, "ips": len({r["ip"] for r in rows}),
        "names": len({r["name"] for r in rows if r["name"]})}
    # Counted once, not at every start.
    w = store.Writer(base)
    w.day(DAY)
    assert not w._recounts
    w.close()
    assert store.day_counts(path)["answers"] == 4


def test_the_last_answer_is_known_after_a_restart(act_cfg):
    w = store.Writer(act_cfg.activity_dir)
    w.add_dns(T0 + 65, CLIENT, "a.example.com", 1, 0, True)
    w.add_dns(T0 - 7200, CLIENT, "a.example.com", 1, 0, True)
    w.flush()
    w.close()
    assert store.last_answer(act_cfg.activity_dir) == T0 + 60
    c = coll.Collector(act_cfg, capture=FakeCapture, where=HERE)
    assert c.status()["last_answer"] == T0 + 60


def test_the_header_says_whose_day_it_is(act_cfg, monkeypatch):
    """1.9.1: "today" is the server's day, counted by the log's half hours
    from its midnight; at a quarter hour (+05:45) from the half hour in
    which midnight falls, as it says. A day begun by 1.9.0 cannot be split,
    and is counted from the log's day start, as it says."""
    from smartdns_dash.activity import overview
    monkeypatch.setattr(overview, "LOCAL_DAY", overview.LocalDay())
    monkeypatch.setenv("TZ", "Asia/Kathmandu")          # +05:45
    time.tzset()
    try:
        # 20:05 there: the day began at 18:15 UTC, in the half hour from
        # 18:00, which is 23:45 the evening before.
        today = overview.header(act_cfg, now=T0)["today"]
        assert (today["basis"], today["since"], today["zone"],
                today["early"]) == ("local", "23:45", "+0545", True)
        assert today["midnight_ts"] - today["since_ts"] == 15 * 60
        w = store.Writer(act_cfg.activity_dir)
        w.add_dns(T0, CLIENT, "a.example.com", 1, 0, True)
        w.flush()
        w.day(DAY).db.execute("DELETE FROM meta WHERE k = 'slot_counts'")
        w.close()
        today = overview.header(act_cfg, now=T0)["today"]
        assert (today["basis"], today["since"], today["zone"],
                today["early"]) == ("log", "05:45", "+0545", False)
        assert today["answers"] == 1
    finally:
        monkeypatch.undo()
        time.tzset()


def test_before_a_search_the_place_shows_today(seeded):
    now = int(time.time())
    w = store.Writer(seeded.activity_dir)
    for i in range(30):
        w.add_dns(now, CLIENT, "busy.example.com", 1, 0, True)
        w.add_conn(now, OTHER, f"n{i}.example.com", 10, 5, 1.0, 0)
    w.flush()
    w.close()
    with _app(seeded) as c:
        _login(c, *ADMIN)
        got = c.get("/api/activity/now").json()
        assert c.get("/api/activity/now").status_code == 200
        assert [e["ip"] for e in got["ips"]][:2] in (
            [CLIENT, OTHER], [OTHER, CLIENT])
        assert got["names"][0]["name"] == "busy.example.com"
        assert got["names"][0]["n"] >= 30
        assert len(got["rows"]) == 20
        ts = [r["t"] for r in got["rows"]]
        assert ts == sorted(ts, reverse=True) and got["rows"][0]["when"]
        # Who looked is noted, and not again at every refresh.
        assert len([e for e in _audit(c) if e["action"] == "logs:now"]) == 1


def test_nothing_recorded_today_is_an_empty_view(act_cfg):
    from smartdns_dash.activity import overview
    got = overview.Now(act_cfg).view()
    assert (got["ips"], got["names"], got["rows"]) == ([], [], [])


@pytest.mark.parametrize("zone", ["Asia/Kathmandu", "UTC",
                                  "America/St_Johns"])
@pytest.mark.parametrize("clock", ["00:05", "03:00", "12:00", "23:55"])
def test_thirty_days_never_reach_an_archived_day(tmp_path, monkeypatch, zone,
                                                 clock):
    """With 30 fast days, "30 days" east of UTC began in a 31st one."""
    from smartdns_dash.activity.reads import time_range
    base = str(tmp_path)
    store.ensure_dirs(base)
    monkeypatch.setenv("TZ", zone)
    time.tzset()
    try:
        now = time.mktime(time.strptime(f"2026-12-05 {clock}",
                                        "%Y-%m-%d %H:%M"))
        for back in range(34):
            db = store.open_day(store.hot_path(base, store.day_of(
                now - back * 86400)), write=True)
            db.close()
        store.housekeeping(base, now, store.Policy(30, 183), 0)
        t0, t1 = time_range({"range": "30d"}, now)
        kinds = {kind for _, kind in search.days_of(
            base, store.Query(t0, t1))}
        assert kinds <= {"hot"}
        archived = [d for d, e in store.days(base).items()
                    if e["kind"] == "archive"]
        assert len(archived) == 3               # and not more than one later
    finally:
        monkeypatch.undo()
        time.tzset()


# --------------------------------------------------------------------------
# 1.9.1: the recorder never stops reading, the log's limits, the searches
# --------------------------------------------------------------------------

def test_the_reader_keeps_reading_while_housekeeping_is_slow(act_cfg,
                                                             monkeypatch):
    """Archiving a busy day takes a minute or more; the kernel's ring holds
    a few seconds. The capture goes on, and so does the status file."""
    t = [time.time()]
    busy = threading.Event()
    done = threading.Event()
    seen = {"packets": [], "status": 0, "nice": None}

    def slow(*a, **kw):
        seen["nice"] = os.getpriority(os.PRIO_PROCESS,
                                      threading.get_native_id())
        busy.set()
        done.wait(5)
        busy.clear()
        return []
    monkeypatch.setattr(store, "housekeeping", slow)

    class Steady(FakeCapture):
        def read(self, sink, wait_ms=500):
            t[0] += 1
            self.queue = [(int(t[0]), udp4(dns()))]
            time.sleep(0.002)
            return super().read(sink, wait_ms)
    c = coll.Collector(act_cfg, capture=Steady, clock=lambda: t[0],
                       where=HERE)
    write = c.write_status

    def counted():
        if busy.is_set():
            seen["status"] += 1
        write()
    c.write_status = counted
    start = {}
    first = t[0]

    def until():
        if t[0] - first > 4000:            # it never got to read meanwhile
            done.set()
            return True
        if busy.is_set():
            start.setdefault("t", t[0])
            seen["packets"].append(c.cap.packets)
            if t[0] - start["t"] > 200:
                done.set()
                return True
        return t[0] - (start.get("t") or t[0]) > 200 or done.is_set()
    c.run(until=until)
    grew = seen["packets"]
    assert grew and grew[-1] - grew[0] >= 150          # read all along
    assert seen["status"] >= 3                         # every minute
    main = os.getpriority(os.PRIO_PROCESS, 0)
    assert seen["nice"] is not None and seen["nice"] > main
    assert coll.read_status(act_cfg)["state"] == "stopped"


def test_kernel_drops_are_added_up_since_the_start(act_cfg):
    class Lossy(FakeCapture):
        def stats(self):                 # since the last call, as the kernel
            return {"kernel_packets": 100, "kernel_drops": 3}
    c = coll.Collector(act_cfg, capture=Lossy, where=HERE)
    c.write_status()
    c.write_status()
    st = coll.read_status(act_cfg)
    assert st["kernel_drops"] == 3
    assert (st["kernel_drops_total"], st["kernel_packets_total"]) == (6, 200)


def test_a_second_recorder_ends_at_once(act_cfg, capsys):
    act_cfg.activity_enabled = True
    fd = coll.take_lock(act_cfg)
    assert fd is not None
    try:
        assert coll.take_lock(act_cfg) is None
        # It ends before it opens anything: no capture, no status written.
        assert coll.main(act_cfg) == coll.EXIT_BUSY
        assert "another recorder is running already" in \
            capsys.readouterr().out
        assert coll.read_status(act_cfg) is None
    finally:
        os.close(fd)
    fd = coll.take_lock(act_cfg)
    assert fd is not None
    os.close(fd)


def test_a_day_file_says_which_version_began_it(tmp_path):
    from smartdns_dash import __version__
    w = store.Writer(str(tmp_path))
    w.add_dns(T0, CLIENT, "a.example.com", 1, 0, True)
    w.flush()
    w.close()
    assert store.meta(store.hot_path(str(tmp_path), DAY), "writer") == \
        __version__


def _big_day(base, minutes, names=20):
    """One address, `names` names every minute: rows grow with the minutes,
    and the addresses and names stay the same."""
    w = store.Writer(base)
    day0 = store._utc_midnight(DAY)
    for m in range(minutes):
        for n in range(names):
            w.add_dns(day0 + m * 60, CLIENT, f"n{n}.example.com", 1, 0, True)
        if m % 60 == 59:
            w.flush()
    w.flush()
    w.close()
    return store.Query(day0, day0 + 86400, CLIENT)


def test_an_export_holds_its_limit_not_the_day(tmp_path):
    import tracemalloc
    peaks = []
    for minutes in (60, 600):
        base = str(tmp_path / str(minutes))
        q = _big_day(base, minutes)
        tracemalloc.start()
        lines, count = search.csv_lines(base, q, limit=50)
        text = "".join(lines)
        peaks.append(tracemalloc.get_traced_memory()[1])
        tracemalloc.stop()
        rows = [r for r in csv.reader(io.StringIO(text))
                if r and not r[0].startswith("#")][1:]
        assert len(rows) == 50 and count == {"rows": 50, "capped": True}
        assert [int(r[1]) for r in rows] == sorted(int(r[1]) for r in rows)
        assert rows[0][4] == "n0.example.com"           # the first minute
    small, big = peaks
    assert big < small * 1.5 + 100_000, peaks


def test_an_export_is_a_job_that_stops_when_its_reader_goes_away(
        tmp_path, monkeypatch):
    # In small pieces, so that an export which nobody reads waits: 4000 rows
    # in large ones are handed over ahead, and it ends by itself.
    monkeypatch.setattr(search, "EXPORT_CHUNK", 100)
    base = str(tmp_path)
    q = _big_day(base, 240)
    jobs = search.Jobs(base)
    exp = search.Export(jobs, "me", base, q, limit=10)
    text = []
    while (chunk := exp.next()) is not None:
        text.append(chunk)
    assert exp.count == {"rows": 10, "capped": True}
    assert "# stopped at 10 rows" in "".join(text)
    # Gone after the first chunk, while the job waits to hand over the next
    # one: it is cancelled and ends.
    exp = search.Export(jobs, "me", base, q, limit=4000)
    assert exp.next().startswith("# An address is not a person")
    for _ in range(200):
        if exp.box.full():
            break
        time.sleep(0.05)
    assert exp.box.full() and not exp.job.done
    exp.stop()
    for _ in range(100):
        if exp.job.done:
            break
        time.sleep(0.05)
    assert exp.job.done and exp.job.cancel.is_set()
    assert exp.count["rows"] < 4000
    # It is a job of the session's: a third export cancels it, the oldest.
    # Searches do not (R30): they cancel the oldest search.
    exp = search.Export(jobs, "me", base, q, limit=4000)
    go_on = threading.Event()
    a, b, _ = (jobs.run("me", q, lambda c, p: (go_on.wait(20), {})[1])
               for _ in range(3))
    assert a.cancel.is_set() and not b.cancel.is_set()
    assert not exp.job.cancel.is_set()
    others = [search.Export(jobs, "me", base, q, limit=4000)
              for _ in range(2)]
    assert exp.job.cancel.is_set() and not b.cancel.is_set()
    assert not any(e.job.cancel.is_set() for e in others)
    go_on.set()
    for e in others:
        e.stop()


def test_an_export_is_audited_when_it_starts(seeded, monkeypatch):
    started = []
    real = search.Export.__init__

    def spy(self, *a, **kw):
        started.append([(e["action"], e["outcome"]) for e in log()])
        real(self, *a, **kw)
    monkeypatch.setattr(search.Export, "__init__", spy)
    with _app(seeded) as c:
        _login(c, *LOGS)

        def log():
            return _audit(c)
        r = c.post("/api/activity/export", headers=c.h, json={"ip": CLIENT})
        assert r.status_code == 200
        # Before a row was read, the audit log had it.
        assert ("logs:export", "started") in started[0]
        got = [(e["outcome"], e["detail"]) for e in _audit(c)
               if e["action"] == "logs:export"]
        assert [o for o, _ in got] == ["applied", "started"]
        assert "2 rows" in got[0][1]


def _watch_blobs(monkeypatch, each):
    """Calls `each` before every blob that is read from the disk."""
    import zlib as real

    class Watched:
        error = real.error

        @staticmethod
        def decompress(b):
            each()
            return real.decompress(b)

        compress = staticmethod(real.compress)
    monkeypatch.setattr(store, "zlib", Watched)


def _many_ips(base, n=300):
    w = store.Writer(base)
    for i in range(n):
        ip = f"198.51.{100 + i // 250}.{i % 250 + 1}"
        w.add_dns(T0 + i % 60, ip, "game.example.com", 1, 0, True)
    w.flush()
    w.close()


def test_a_search_of_a_fast_day_stops_when_cancelled(tmp_path, monkeypatch):
    from smartdns_dash.activity import views
    base = str(tmp_path)
    _many_ips(base)
    read = []
    _watch_blobs(monkeypatch, lambda: read.append(1))
    q = search.make_query("", "", T0 - 1800, T0 + 1800)
    assert views.time_slice(base, q)["total"] == len(read) == 300
    read.clear()
    # Cancelled while the 25th is read: it looks every few blobs.
    got = views.time_slice(base, q, cancelled=lambda: len(read) >= 25)
    assert 25 <= len(read) <= 25 + store.HotDay.CANCEL_EVERY < 100
    assert got["cancelled"] and got["total"] == len(read)


def test_a_third_search_cancels_the_oldest(tmp_path, monkeypatch, wait_for):
    from smartdns_dash.activity import views
    base = str(tmp_path)
    _many_ips(base)
    # None gets past its first blob before all three were asked for, and
    # the first two are at theirs: one cancelled before it ends at once.
    disk, at_disk = threading.Event(), []
    _watch_blobs(monkeypatch, lambda: (at_disk.append(1), disk.wait(20)))
    q = search.make_query("", "", T0 - 1800, T0 + 1800)
    jobs = search.Jobs(base)

    def work(c, p):
        return views.time_slice(base, q, views.Filters(), c, p)
    a, b = (jobs.run("me", q, work) for _ in range(2))
    assert wait_for(lambda: len(at_disk) == 2, 20)
    c = jobs.run("me", q, work)
    assert not (a.done or b.done or c.done)
    disk.set()
    assert wait_for(lambda: a.done and b.done and c.done, 30)
    assert a.result["cancelled"] is True and a.result["total"] < 300
    assert b.result["cancelled"] is False and c.result["cancelled"] is False
    assert b.result["total"] == c.result["total"] == 300
    assert jobs.run("other", q, lambda c_, p: {}).cancel.is_set() is False
    assert not hasattr(search.Jobs, "start") and \
        not hasattr(search, "available")


def test_at_the_limit_the_oldest_archived_day_goes_at_once(act_cfg):
    """With delete-oldest, crossing the limit frees room in the minute,
    not at the next hour; it stops only when no archived day is left."""
    base, now = act_cfg.activity_dir, time.time()
    have = _kept(base, now, archived=(40, 39, 38), hot=(0,))
    arch = sorted(d for d, e in have.items() if e["kind"] == "archive")
    c = coll.Collector(act_cfg, capture=FakeCapture, where=HERE)
    act_cfg.activity_at_limit = "delete-oldest"
    act_cfg.activity_max_gb = (store.dir_bytes(base)
                               - have[arch[0]]["bytes"] // 2) / GB
    c.minute()
    assert not c.capped
    assert arch[0] not in store.days(base) and arch[1] in store.days(base)
    assert [(e["day"], e["why"]) for e in c.last_housekeeping] == [
        (arch[0], "over the size limit")]
    act_cfg.activity_max_gb = 1 / GB                    # nothing fits
    c.minute()
    assert c.capped and c.disk["why"] == "limit"
    assert not [d for d, e in store.days(base).items()
                if e["kind"] == "archive"]
    c.writer.close()


def test_a_late_row_for_an_archived_day_is_refused(tmp_path):
    """It made a new hot file that hid the archive; the next housekeeping
    then archived it over the old archive (the day's rows were lost)."""
    base = str(tmp_path)
    day0 = store._utc_midnight(DAY)
    w = store.Writer(base)
    for i in range(100):
        w.add_dns(day0 + 3600 + i, CLIENT, f"n{i}.example.com", 1, 0, True)
    w.flush()
    w.close()
    hot = store.hot_path(base, DAY)
    legacy = pathlib.Path(hot).read_bytes()             # as 1.9.0 could leave it
    store.archive_day(base, DAY)
    q = search.make_query(CLIENT, "", day0, day0 + 86400)
    assert search.search(base, q)["total"] == 100
    w = store.Writer(base)                      # a late row: a clock step
    w.add_conn(day0 + 86399, CLIENT, "late.example.com", 1, 1, 1.0, 0,
               ended=True)
    w.add_dns(day0 + 86399, CLIENT, "late.example.com", 1, 0, True)
    w.add_dns(day0 + 86399, CLIENT, "late.example.com", 1, 0, True)
    w.flush()
    assert w.late == 3 and w.open_days() == []
    w.close()
    assert store.days(base)[DAY]["kind"] == "archive"
    assert not os.path.exists(store.hot_path(base, DAY))
    store.housekeeping(base, day0 + 3 * 86400 + 7200, store.Policy(1, 30), 0)
    assert search.search(base, q)["total"] == 100
    # And an archive is never written over by a hot file of its day.
    with open(hot, "wb") as fh:
        fh.write(legacy)
    before = pathlib.Path(store.archive_path(base, DAY)).read_bytes()
    with pytest.raises(store.ArchiveExists):
        store.archive_day(base, DAY)
    done = store.housekeeping(base, day0 + 3 * 86400 + 7200,
                              store.Policy(1, 30), 0)
    assert [(d["day"], d["action"]) for d in done] == [(DAY, "kept")]
    assert pathlib.Path(store.archive_path(base, DAY)).read_bytes() == before


def test_an_archive_cut_short_after_it_was_put_in_place_is_finished(
        tmp_path, monkeypatch):
    base = str(tmp_path)
    _fill(base, T0, n_ips=5)
    real = store._drop_hot
    monkeypatch.setattr(store, "_drop_hot", lambda src: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        store.archive_day(base, DAY)             # cut before the hot goes
    monkeypatch.setattr(store, "_drop_hot", real)
    before = pathlib.Path(store.archive_path(base, DAY)).read_bytes()
    store.archive_day(base, DAY)                 # finishes: the hot goes
    assert not os.path.exists(store.hot_path(base, DAY))
    assert pathlib.Path(store.archive_path(base, DAY)).read_bytes() == before


def test_the_archive_is_on_the_disk_before_the_hot_day_goes(tmp_path,
                                                           monkeypatch):
    base = str(tmp_path)
    _fill(base, T0, n_ips=5)
    order = []
    fsync, unlink = os.fsync, os.unlink

    def synced(fd):
        order.append(("fsync", os.readlink(f"/proc/self/fd/{fd}")))
        fsync(fd)

    def gone(p, *a, **kw):
        order.append(("unlink", os.path.realpath(p)))
        unlink(p, *a, **kw)
    monkeypatch.setattr(store.os, "fsync", synced)
    monkeypatch.setattr(store.os, "unlink", gone)
    store.archive_day(base, DAY)
    monkeypatch.undo()
    hot = ("unlink", os.path.realpath(store.hot_path(base, DAY)))
    at = order.index(hot)
    synced_before = {p for what, p in order[:at] if what == "fsync"}
    arch = os.path.realpath(os.path.join(base, "archive"))
    for p in (store.archive_path(base, DAY), store.index_path(base, DAY),
              store.names_path(base, DAY)):
        assert os.path.realpath(p) + ".tmp" in synced_before, order
    assert arch in synced_before


def test_housekeeping_removes_what_an_archiving_cut_short_left(tmp_path):
    base = str(tmp_path)
    _fill(base, T0, n_ips=3)
    junk = store.archive_path(base, "2026-12-01") + ".tmp"
    with open(junk, "wb") as fh:
        fh.write(b"x" * 50_000)
    before = store.dir_bytes(base)
    assert before < 50_000 + sum(e["bytes"] for e in
                                 store.days(base).values())
    store.housekeeping(base, T0, store.Policy(30, 183), 0)
    assert not os.path.exists(junk)


def test_newest_holds_the_rows_it_shows_not_the_hour(tmp_path):
    import tracemalloc
    # It counts every thread: the app of the test before may still be at its
    # last look, in one of its own.
    until = time.monotonic() + 10
    for other in threading.enumerate():
        if other is not threading.current_thread():
            other.join(max(0, until - time.monotonic()))
    peaks = []
    for minutes in (6, 60):
        base = str(tmp_path / str(minutes))
        w = store.Writer(base)
        day0 = store._utc_midnight(DAY)
        for m in range(minutes):
            for n in range(40):
                w.add_dns(day0 + m * 60, f"198.51.100.{n % 9 + 1}",
                          f"n{n}.example.com", 1, 0, True)
        w.flush()
        w.compact(day0 // 3600 + 24)             # one merged hour
        w.close()
        hd = store.HotDay(store.hot_path(base, DAY), DAY)
        tracemalloc.start()
        got = hd.newest(20)
        peaks.append(tracemalloc.get_traced_memory()[1])
        tracemalloc.stop()
        hd.close()
        assert len(got) == 20
        assert all(r["t"] == day0 + (minutes - 1) * 60 for r in got)
    small, big = peaks
    assert big < small * 1.5 + 50_000, peaks


def test_before_a_search_is_read_again_within_a_minute(act_cfg, monkeypatch):
    from smartdns_dash.activity import overview
    clock = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    now = overview.Now(act_cfg)
    reads = []

    def slow():
        reads.append(clock[0])
        clock[0] += 5                       # it took 5 s
        return {"ips": [], "names": [], "rows": []}
    monkeypatch.setattr(now, "_read", slow)
    now.view()
    clock[0] += 50
    now.view()
    assert len(reads) == 1
    clock[0] += 11                          # 61 s after it was read
    now.view()
    assert len(reads) == 2


# -- the server's own day ----------------------------------------------------

def _at(text):
    return calendar.timegm(time.strptime(text, "%Y-%m-%d %H:%M"))


@pytest.mark.parametrize("zone, now, rows, want", [
    # East, half an hour: the day began 20:30 UTC, and is counted from then.
    ("IRT-3:30", "2026-12-05 10:00",
     [("2026-12-04 19:10", "198.51.100.1", "n1"),          # before
      ("2026-12-04 20:10", "198.51.100.5", "n5"),          # 23:40 there
      ("2026-12-04 20:40", "198.51.100.2", "n2"),          # 00:10 there
      ("2026-12-04 23:00", "198.51.100.3", "n3"),
      ("2026-12-05 09:59", "198.51.100.2", "n2")],
     ("00:00", False, 3, 2, 2)),
    # West, half an hour: the day began 03:30 UTC.
    ("NST+3:30", "2026-12-06 01:00",
     [("2026-12-05 03:20", "198.51.100.1", "n1"),          # 23:50 there
      ("2026-12-05 03:30", "198.51.100.2", "n2"),          # 00:00 there
      ("2026-12-05 23:30", "198.51.100.3", "n3"),
      ("2026-12-06 00:59", "198.51.100.4", "n2")],
     ("00:00", False, 3, 3, 2)),
    # West: the day began 05:00 UTC; now is in the next UTC day.
    ("EST+5", "2026-12-06 02:00",
     [("2026-12-05 04:30", "198.51.100.1", "n1"),          # before
      ("2026-12-05 05:10", "198.51.100.2", "n2"),
      ("2026-12-05 23:30", "198.51.100.3", "n3"),
      ("2026-12-06 01:30", "198.51.100.4", "n2")],
     ("00:00", False, 3, 3, 2)),
])
def test_today_is_the_servers_day_summed_over_two_log_days(
        act_cfg, monkeypatch, zone, now, rows, want):
    from smartdns_dash.activity import overview
    monkeypatch.setattr(overview, "LOCAL_DAY", overview.LocalDay())
    w = store.Writer(act_cfg.activity_dir)
    for when, ip, name in rows:
        w.add_dns(_at(when), ip, f"{name}.example.com", 1, 0, True)
        w.add_conn(_at(when), ip, f"{name}.example.com", 100, 10, 1.0, 0)
    w.flush()
    w.close()
    monkeypatch.setenv("TZ", zone)
    time.tzset()
    try:
        today = overview.header(act_cfg, now=_at(now))["today"]
    finally:
        monkeypatch.undo()
        time.tzset()
    since, early, answers, ips, names = want
    assert (today["basis"], today["since"], today["early"]) == (
        "local", since, early)
    assert (today["answers"], today["conns"], today["down"]) == (
        answers, answers, 100 * answers)
    assert (today["ips"], today["names"]) == (ips, names)


def test_the_days_addresses_are_counted_once_in_a_while(act_cfg,
                                                       monkeypatch):
    """Counting them reads two days' files; the header asks every 15 s."""
    from smartdns_dash.activity import overview
    monkeypatch.setattr(overview, "LOCAL_DAY", overview.LocalDay())
    w = store.Writer(act_cfg.activity_dir)
    w.add_dns(T0, CLIENT, "a.example.com", 1, 0, True)
    w.flush()
    w.close()
    clock = [5000.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    scans = []
    real = store.active_in

    def slow(path, mask):
        scans.append(path)
        clock[0] += 10                         # a busy day: 10 s
        return real(path, mask)
    monkeypatch.setattr(store, "active_in", slow)
    assert overview.header(act_cfg, now=T0)["today"]["ips"] == 1
    n = len(scans)
    clock[0] += 290
    overview.header(act_cfg, now=T0)
    assert len(scans) == n                     # kept, not 100 x 10 s
    clock[0] += 20                             # past MAX_S
    overview.header(act_cfg, now=T0)
    assert len(scans) == 2 * n


# -- the notice about days recorded before 1.9.0 -----------------------------

def _old_day(base, day_ts):
    """A day as 1.9.0 wrote it: no writer, no hourly counts."""
    _fill(base, day_ts, n_ips=2)
    db = store.open_day(store.hot_path(base, store.day_of(day_ts)), True)
    db.execute("DELETE FROM meta WHERE k IN ('writer', 'slot_counts', "
               "'slot_minutes')")
    db.close()


def test_the_operator_is_told_once_of_days_that_may_miss_rows(seeded):
    base = seeded.activity_dir
    upgraded = time.time() - 5 * 86400
    _old_day(base, upgraded - 3 * 86400)
    with _app(seeded) as c:
        _login(c, *ADMIN)
        c.app.state.dash.store.audit("admin", "update", "applied", "1.9.0",
                                     now=upgraded)
        c.app.state.dash.store.audit("admin", "update", "applied", "1.8.0",
                                     now=upgraded - 30 * 86400)
        gap = c.get("/api/activity/header").json()["gap"]
        assert gap["date"] == time.strftime("%Y-%m-%d",
                                            time.localtime(upgraded))
        assert gap["days"] == 1
        # Without the token: refused, and the refusal is in the audit log.
        assert c.post("/api/activity/notice/gap").status_code == 403
        assert c.get("/api/activity/header").json()["gap"]
        r = c.post("/api/activity/notice/gap", headers=c.h)
        assert r.status_code == 200
        assert c.get("/api/activity/header").json()["gap"] is None
        assert c.post("/api/activity/notice/gap",
                      headers=c.h).status_code == 400
        got = [(e["action"], e["outcome"]) for e in _audit(c)
               if "gap" in e["action"]]
        assert got == [("activity:gap-notice", "refused"),
                       ("activity:gap-notice", "applied"),
                       ("activity/notice/gap", "refused")]
    # For this server, for good: a new start does not bring it back.
    with _app(seeded) as c:
        _login(c, *ADMIN)
        assert c.get("/api/activity/header").json()["gap"] is None


def test_the_gap_notice_is_not_shown_without_old_days_nor_to_others(seeded):
    base = seeded.activity_dir
    with _app(seeded) as c:
        _login(c, *ADMIN)
        # No update in the audit log: from when 1.9.1 first ran here. The
        # only day there was begun by it.
        assert c.get("/api/activity/header").json()["gap"] is None
        notes = coll.read_notes(seeded)
        assert notes["first_start"]["ts"] <= time.time()
    _old_day(base, time.time() - 9 * 86400)
    with _app(seeded) as c:
        _login(c, *ADMIN)
        assert c.get("/api/activity/header").json()["gap"]["days"] == 1
    with _app(seeded) as c:
        _login(c, *LOGS)
        assert "gap" not in c.get("/api/activity/header").json()
        assert c.post("/api/activity/notice/gap",
                      headers=c.h).status_code == 403
        assert coll.read_notes(seeded).get("gap_dismissed") is None


def test_the_addresses_of_a_name_are_not_added_up_over_days(tmp_path):
    """An address that asked on two days is one: it is at least the most of
    a day, and is marked so. Of one day it is exact."""
    from smartdns_dash.activity import views
    base = str(tmp_path)
    w = store.Writer(base)
    for t in (DAY0 + 3600, DAY1 + 3600):
        for ip in (CLIENT, OTHER):
            w.add_dns(t, ip, NAME, 1, 0, True)
    w.add_dns(DAY1 + 3600, CLIENT, f"one.{NAME}", 1, 0, True)
    w.flush()
    w.close()
    raw = views.DomainRaw()

    def names(t1, raw=None):
        got = views.domain_profile(base, store.Query(DAY0, t1, domain=NAME),
                                   archive=True, **({"raw": raw} if raw else {}))
        return {n["name"]: (n["ips"], n["least"]) for n in got["names"]}
    assert names(DAY1) == {NAME: (2, False)}
    assert names(DAY1 + 86400, raw) == {NAME: (2, True),
                                        f"one.{NAME}": (1, False)}
    # Of two servers: the same days once more.
    both = views.DomainRaw()
    both.load(raw.dump())
    both.load(raw.dump())
    assert {n["name"]: (n["n"], n["ips"], n["least"]) for n in
            both.result(views.Filters(), False)["names"]} == {
        NAME: (8, 2, True), f"one.{NAME}": (2, 1, True)}


def test_a_domain_profile_says_the_range_its_timeline_covers(seeded):
    """The page draws the whole range asked for, not only its busy hours."""
    with _app(seeded) as c:
        _login(c, *ADMIN)
        j = _search(c, view="domain", domain="example.com", range="7d")
        res = j["result"]
        assert res["t1"] - res["t0"] >= 6 * 86400, res


# -- 1.9.2: the limit in the steady state, what was lost, connection times ---

def _status_of(cfg, disk):
    coll.write_file(cfg, {"state": "recording", "updated": time.time(),
                          "disk": disk})


def test_delete_oldest_at_its_limit_is_how_it_works_not_a_warning(act_cfg):
    """With delete-oldest the log sits just under its limit for good; that
    warns only once no archived day is left to delete, or with stop."""
    from smartdns_dash.activity import overview
    from smartdns_dash.state import AppState
    base, now = act_cfg.activity_dir, time.time()
    have = _kept(base, now, archived=(40, 39), hot=(1, 0))
    limit = sum(e["bytes"] for e in have.values()) / 0.995 / GB
    text = pathlib.Path(act_cfg.path).read_text()
    for k, v in (("enabled", "true"), ("max_gb", f"{limit:.12f}")):
        text = settings.set_ini(text, "activity", k, v)
    pathlib.Path(act_cfg.path).write_text(text)
    from smartdns_dash.config import load
    cfg = load(act_cfg.path)
    pol = store.Policy.of(cfg)
    d = store.disk(base, 99, pol)
    assert not d["capped"] and d["bytes"] >= 0.99 * d["max_bytes"]
    assert (d["warn"], d["near"]) == (False, "")
    _status_of(cfg, d)
    assert AppState(cfg)._activity_findings() == []
    assert "near" not in [p["code"] for p in overview.header(cfg)["problems"]]
    # The stop policy: it will stop at the limit, so near it is news.
    stop = store.Policy(pol.hot_days, pol.keep_days, pol.max_gb, 0, "stop")
    assert store.disk(base, 99, stop)["near"] == "limit"
    # No archived day left: delete-oldest cannot make room either.
    for day, e in have.items():
        if e["kind"] == "archive":
            store.delete_day(base, day)
    left = store.dir_bytes(base) / 0.95 / GB
    d = store.disk(base, 99, store.Policy(pol.hot_days, pol.keep_days, left,
                                          0))
    assert (d["capped"], d["warn"], d["near"]) == (False, True, "limit")


def test_the_near_limit_warning_names_the_limit_not_the_disk(act_cfg):
    from smartdns_dash.state import AppState
    act_cfg.activity_enabled = True
    store.ensure_dirs(act_cfg.activity_dir)
    _status_of(act_cfg, {"percent": 40.0, "max_percent": 85, "warn": True,
                         "near": "limit", "capped": False, "why": "",
                         "bytes": int(1.9 * GB), "max_bytes": 2 * GB})
    f = AppState(act_cfg)._activity_findings()
    assert [x.fingerprint for x in f] == ["activity:disk"]
    assert "95% of its size limit (2.0 GB)" in f[0].detail["en"]
    assert "disk is" not in f[0].detail["en"]
    _status_of(act_cfg, {"percent": 80.0, "max_percent": 85, "warn": True,
                         "near": "disk", "capped": False, "why": "",
                         "bytes": 1, "max_bytes": 0})
    f = AppState(act_cfg)._activity_findings()
    assert "The disk is 80.0% full" in f[0].detail["en"]


class _Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def test_what_the_recorder_lost_lately_is_counted_and_shown(act_cfg):
    from smartdns_dash.activity import overview
    lost = {"packets": 0, "drops": 0}

    class Lossy(FakeCapture):
        def stats(self):
            got = {"kernel_packets": lost["packets"],
                   "kernel_drops": lost["drops"]}
            lost.update(packets=0, drops=0)
            return got
    clock = _Clock(time.time())
    c = coll.Collector(act_cfg, capture=Lossy, where=HERE, clock=clock)
    c.write_status()
    for _ in range(20):                    # 20 minutes, 1000 answers each
        clock.t += 60
        lost.update(packets=1000, drops=20)
        c.write_status()
    st = coll.read_status(act_cfg)
    assert st["kernel_drops_total"] == 400
    r = st["recent"]
    assert 900 <= r["s"] <= 960 and r["kernel_drops"] in (300, 320)
    act_cfg.activity_enabled = True
    h = overview.header(act_cfg, now=clock.t)
    assert h["losses"]["kernel_drops"] == 400 and h["losses"]["warn"]
    p = [p for p in h["problems"] if p["code"] == "drops"]
    assert p and p[0]["level"] == "warn"
    assert "lost in the last 15 minutes (2% of" in p[0]["text"]["en"]
    # Quiet again for a quarter of an hour: no warning, the totals stay.
    for _ in range(16):
        clock.t += 60
        lost.update(packets=1000, drops=0)
        c.write_status()
    h = overview.header(act_cfg, now=clock.t)
    assert not h["losses"]["warn"] and h["losses"]["kernel_drops"] == 400
    assert "drops" not in [p["code"] for p in h["problems"]]


@pytest.mark.parametrize("packets, drops, warn", [
    (100_000, 999, False),        # under 1%
    (100_000, 1000, True),
    (200, 99, False),             # a quiet server: under 100 lost
    (0, 0, False),
])
def test_losses_warn_when_recent_and_significant(packets, drops, warn):
    from smartdns_dash.activity import overview
    st = {"recent": {"s": 900, "kernel_packets": packets,
                     "kernel_drops": drops, "dropped": 0}}
    assert overview.losses(st)["warn"] is warn


def test_the_operator_sees_the_losses_the_logs_account_does_not(seeded,
                                                                monkeypatch):
    from smartdns_dash.state import AppState

    async def nothing(self):
        return None
    monkeypatch.setattr(AppState, "_run_collector", nothing)
    coll.write_file(seeded, {
        "state": "recording", "updated": time.time(),
        "kernel_drops_total": 5000, "kernel_packets_total": 90000,
        "dropped": 2, "late": 1, "recent": {
            "s": 900, "kernel_packets": 20000, "kernel_drops": 5000,
            "dropped": 0}})
    seeded.activity_enabled = True
    with _app(seeded) as c:
        _login(c, *ADMIN)
        h = c.get("/api/activity/header").json()
        assert h["losses"]["kernel_drops"] == 5000
        assert "drops" in [p["code"] for p in h["problems"]]
    with _app(seeded) as c:
        _login(c, *LOGS)
        h = c.get("/api/activity/header").json()
        assert "losses" not in h
        assert "drops" not in [p["code"] for p in h["problems"]]


def test_activity_status_says_what_was_lost(act_cfg, capsys):
    from smartdns_dash.__main__ import main
    store.ensure_dirs(act_cfg.activity_dir)
    coll.write_file(act_cfg, {
        "state": "recording", "updated": time.time(),
        "kernel_drops_total": 37, "kernel_packets_total": 9000,
        "dropped": 4, "late": 2, "not_kept": 0, "recent": {
            "s": 900, "kernel_packets": 3000, "kernel_drops": 30,
            "dropped": 0}})
    assert main(["-c", act_cfg.path, "activity", "status"]) == 0
    out = capsys.readouterr().out
    assert ("lost         37 answers dropped by the kernel of 9000 since the "
            "start; 4 rows over the memory bound, 2 for a day already "
            "archived, 0 while stopped") in out
    assert "last 15 min: 30 lost of 3000" in out


def test_activity_on_when_on_changes_nothing(act_cfg, monkeypatch, capsys):
    from smartdns_dash import identity
    from smartdns_dash.__main__ import main
    from smartdns_dash.store import Store
    path = pathlib.Path(act_cfg.path)
    path.write_text(settings.set_ini(path.read_text(), "activity", "enabled",
                                     "true"))
    before = path.read_text()

    def never(*a, **k):
        raise AssertionError("must not run")
    from smartdns_dash.activity import control
    tested = []
    monkeypatch.setattr(control, "self_test", lambda cfg: tested.append(1)
                        or (True, "the network capture opens on eth-test"))
    monkeypatch.setattr(settings, "write", never)
    monkeypatch.setattr(identity, "restart_service", never)
    assert main(["-c", str(path), "activity", "on"]) == 0
    out = capsys.readouterr().out
    assert "the activity log is on already; nothing was changed" in out
    assert "self-test: the network capture opens on eth-test" in out
    assert tested == [1]
    assert path.read_text() == before
    # A capture that does not open is said, and still nothing changes.
    monkeypatch.setattr(control, "self_test", lambda cfg: (
        False, "cannot open the network capture on nosuch0"))
    assert main(["-c", str(path), "activity", "on"]) == 2
    assert ("refused, nothing was changed: cannot open the network capture "
            "on nosuch0") in capsys.readouterr().err
    assert path.read_text() == before
    s = Store(str(act_cfg.history_path), 14)
    assert [e for e in s.audit_log(limit=10)
            if e["action"].startswith("activity:")] == []
    s.close()


# -- a connection's time: its start, on every day -----------------------------

DAY0 = calendar.timegm(time.strptime(DAY, "%Y-%m-%d"))
DAY1 = DAY0 + 86400                          # the next UTC midnight
NAME = "play.example.com"


def _as(base, day, conn_time):
    """A day file as an older version began it: 1.9.1 said nothing of a
    connection's time (its end), 1.9.2 to 1.9.4 said "start"."""
    store.ensure_dirs(base)
    db = store.open_day(store.hot_path(base, day), True)
    if conn_time:
        db.execute("INSERT OR REPLACE INTO meta VALUES ('conn_time', ?)",
                   (conn_time,))
    else:
        db.execute("DELETE FROM meta WHERE k = 'conn_time'")
    db.close()


def _logged(base, by, conns):
    """Connections of CLIENT to NAME, (when it ended, seconds, result), in
    day files as version `by` wrote them."""
    if by != "1.9.4":
        w = store.Writer(base)
        for end, seconds, result in conns:
            w.add_conn(end, CLIENT, NAME, 9, 9, seconds, result, ended=True)
        w.flush()
        w.close()
        if by == "1.9.1":
            for day in store.days(base):
                _as(base, day, None)
        return
    for i, (end, seconds, result) in enumerate(conns):
        t = int(end - seconds)               # the hour and day of the start
        _as(base, store.day_of(t), "start")
        db = store.open_day(store.hot_path(base, store.day_of(t)), True)
        db.execute("INSERT OR IGNORE INTO ip VALUES (1, ?)", (CLIENT,))
        db.execute("INSERT OR IGNORE INTO name VALUES (1, ?)", (NAME,))
        db.execute("INSERT OR IGNORE INTO seen VALUES (1, 1, ?, 1)",
                   (1 << t // 3600 % 24,))
        db.execute("INSERT INTO conn VALUES (1, ?, ?, ?)", (
            t // 3600, i + 1, zlib.compress(store.CONN_ROW.pack(
                t % 3600, 1, 9, 9, int(seconds * 10), result))))
        db.close()


def _csv_rows(text):
    """The rows of an export, without its comments and its header."""
    return [r for r in csv.reader(io.StringIO(text))
            if r and not r[0].startswith("#")][1:]


@pytest.mark.parametrize("archived", [False, True], ids=["fast", "archived"])
@pytest.mark.parametrize("by", ["1.9.1", "1.9.4", "now"])
@pytest.mark.parametrize("at", [T0, DAY1, DAY1 + 300, DAY1 - 700],
                         ids=["noon", "midnight", "after", "before"])
def test_a_complaint_finds_what_was_on_at_any_moment(tmp_path, at, by,
                                                     archived):
    from smartdns_dash.activity import views
    base = str(tmp_path)
    t0, t1 = at - 600, at + 600                  # both in the window
    on = {(t1 + 300, 2100.0): "through it, and failed after it",
          (at, 7200.0): "began hours before, ended in it",
          (t0, 9.0): "ended in its first second",
          (t1 + 10800, 10800.0): "began in its last second",
          (at + 9 * 3600, 18 * 3600.0): "hours on both sides",
          (at, 1.0): "all inside"}
    # (1.9.4 kept the end to a second or so.)
    off = {(t0 - (2 if by == "1.9.4" else 1), 3600.0): "ended before",
           (t1 + 10, 9.0): "began a second after"}
    _logged(base, by, [(e, s, 1) for e, s in [*on, *off]])
    if archived:
        for day in list(store.days(base)):
            store.archive_day(base, day)
    r = views.complaint(base, CLIENT, at, 600)
    got = [(x["t"], x["seconds"]) for x in r["rows"]]
    assert sorted(got) == sorted((int(e - s), s) for e, s in on)
    assert "conn_failed" in [f["code"] for f in r["findings"]]
    assert r["conn_before"] == sum(1 for t, _ in got if t < t0) == 4
    assert all(-600 <= d[0] <= 600 for d in r["dots"])
    # The CSV: the same rows, in the same order.
    lines = _csv_rows("".join(search.csv_lines(
        base, views.complaint_window(at, 600, CLIENT))[0]))
    assert [(int(x[1]), float(x[11])) for x in lines] == got


def test_a_day_of_194_loses_no_connection_to_its_rounding(tmp_path):
    from smartdns_dash.activity import views
    base = str(tmp_path)
    ends = [(T0 - 600, s) for s in (0.05, 0.96, 85.25, 11691.058, 24.06)]
    _logged(base, "1.9.4", [(e, s, 0) for e, s in ends])
    assert views.complaint(base, CLIENT, T0, 600)["totals"]["conn"] == 5


def test_a_complaint_looks_a_day_past_its_window_and_no_further(tmp_path):
    from smartdns_dash.activity import views
    base = str(tmp_path)
    end = T0 + 600 + store.LONG_S
    _logged(base, "now", [(end, 90000.0, 0), (end + 60, 90060.0, 0)])
    r = views.complaint(base, CLIENT, T0, 600)
    assert [x["seconds"] for x in r["rows"]] == [90000.0]
    assert r["long_s"] == store.LONG_S == 86400


@pytest.mark.parametrize("archived", [False, True], ids=["fast", "archived"])
@pytest.mark.parametrize("by", ["1.9.1", "1.9.4", "now"])
def test_a_connection_is_in_the_range_it_began_in_and_in_no_other(
        tmp_path, by, archived):
    base = str(tmp_path)
    _logged(base, by, [(DAY1 + 60, 600.0, 0), (DAY1 + 90, 30.0, 0),
                       (DAY1 - 5, 5.5, 0)])
    if archived:
        for day in list(store.days(base)):
            store.archive_day(base, day)
    q = store.Query
    want = [DAY1 - 540, DAY1 - 11, DAY1 + 60]
    for one, some in ((q(DAY0, DAY1, CLIENT), want[:2]),
                      (q(DAY1, DAY1 + 86400, CLIENT), want[2:]),
                      (q(DAY0, DAY1 + 86400, CLIENT), want),
                      (q(DAY1 - 60, DAY1, domain=NAME), want[1:2]),
                      (q(DAY1 - 3600, DAY1 + 3600), want)):
        page = search.search(base, one)["rows"]
        assert [r["t"] for r in page] == some
        assert not any("ended" in r for r in page)
        lines = _csv_rows("".join(search.csv_lines(base, one)[0]))
        assert [int(r[1]) for r in lines] == some
        assert {r[-1] for r in lines} <= {"start"}


def test_a_long_export_keeps_every_row_and_its_limit(tmp_path):
    """Three days, connections over every midnight, one longer than a day."""
    base = str(tmp_path)
    ends = [(DAY0 + d * 86400 + 1800, 3600.0, 0) for d in range(4)]
    _logged(base, "now", [*ends, (DAY0 + 2 * 86400 + 60, 86400.0 * 2, 0),
                          (DAY1 + 40000, 5.0, 0)])
    q = store.Query(DAY0 - 86400, DAY0 + 5 * 86400, CLIENT)
    page = [r["t"] for r in search.search(base, q)["rows"]]
    lines, count = search.csv_lines(base, q)
    got = [int(r[1]) for r in _csv_rows("".join(lines))]
    assert sorted(got) == page and len(got) == 6 == count["rows"]
    for limit in range(1, 8):
        lines, count = search.csv_lines(base, q, limit)
        text = "".join(lines)
        assert [int(r[1]) for r in _csv_rows(text)] == got[:limit]
        assert count == {"rows": min(limit, 6), "capped": limit < 6}
        assert (f"# stopped at {limit} rows" in text) == (limit < 6)


@pytest.mark.parametrize("seconds", [7200.0, 3 * 86400.0, 40 * 86400.0])
@pytest.mark.parametrize("before", ["archived", "never recorded"])
def test_a_long_connection_is_kept_where_it_ended(tmp_path, before, seconds):
    """Not dropped because the day it began on is archived, and no file for
    a day that was not recorded."""
    from smartdns_dash.activity import views
    base = str(tmp_path)
    w = store.Writer(base)
    if before == "archived":
        w.add_dns(DAY0 + 80000, CLIENT, NAME, 1, 0, True)
        w.flush()
        w.close()
        store.archive_day(base, DAY)
        w = store.Writer(base)
    kinds = {d: e["kind"] for d, e in store.days(base).items()}
    w.add_conn(DAY1 + 1200, CLIENT, NAME, 9, 9, seconds, 1, ended=True)
    w.flush()
    w.close()
    assert w.late == 0
    assert {d: e["kind"] for d, e in store.days(base).items()} == {
        **kinds, store.day_of(DAY1): "hot"}
    r = views.complaint(base, CLIENT, DAY1 + 1200, 300)
    assert [(x["t"], x["seconds"]) for x in r["rows"]] == [
        (int(DAY1 + 1200 - seconds), seconds)]


def test_a_minute_merges_no_hour_that_was_merged(tmp_path, monkeypatch):
    """Connections end every minute that began hours ago: what is over is
    not written again, on a day of 1.9.4 either."""
    merged = []
    real = store._merge_hour
    monkeypatch.setattr(store, "_merge_hour", lambda db, hour: (
        merged.append(hour), real(db, hour)))
    for starts in (False, True):
        base = str(tmp_path / str(starts))
        if starts:
            _as(base, DAY, "start")
        w = store.Writer(base)
        for h in range(6):
            w.add_dns(DAY0 + h * 3600, CLIENT, NAME, 1, 0, True)
            w.add_conn(DAY0 + h * 3600 + 9, CLIENT, NAME, 1, 1, 1.0, 0)
        w.flush()
        first = DAY0 // 3600
        assert w.compact(first + 6) == 6
        assert merged == list(range(first, first + 6))
        for m in range(3):
            now = DAY0 + 6 * 3600 + 60 * m
            for h in range(6):
                w.add_conn(now, CLIENT, NAME, 1, 1, now - DAY0 - h * 3600 -
                           30.0, 0, ended=True)
            w.flush()
            assert w.compact(first + 6) == 0
        w.close()
        merged.clear()
        got = [r["t"] for r in search.rows(base, store.Query(
            DAY0, DAY1, CLIENT)) if r["kind"] == "conn"]
        assert sorted(got) == sorted(
            [DAY0 + h * 3600 + 9 for h in range(6)]
            + [DAY0 + h * 3600 + 30 for h in range(6)] * 3)


def test_the_day_of_the_update_goes_on_as_it_was_begun(tmp_path):
    """A file 1.9.4 began this morning keeps starts until it ends, so that
    1.9.4 reads it as well; nothing is written into the day before."""
    base = str(tmp_path)
    _as(base, DAY, "start")
    w = store.Writer(base)
    w.add_conn(DAY0 + 7300, CLIENT, NAME, 1, 2, 3700.0, 0, ended=True)
    w.add_conn(DAY0 + 7300, CLIENT, NAME, 3, 4, 100.0, 0, ended=True)
    # From before that midnight: what is left of it.
    w.add_conn(DAY0 + 600, CLIENT, NAME, 5, 6, 86400.0, 1, ended=True)
    w.add_conn(DAY1 + 60, CLIENT, NAME, 7, 8, 120.0, 0, ended=True)
    w.flush()
    w.close()
    assert sorted(store.days(base)) == [DAY, store.day_of(DAY1)]
    assert store.meta(store.hot_path(base, DAY), "conn_time") == "start"
    assert store.meta(store.hot_path(base, store.day_of(DAY1)),
                      "conn_time") == "end"
    db = store.open_day(store.hot_path(base, DAY), False)
    kept = sorted((hour * 3600 + r[0], r[4]) for hour, blob in db.execute(
        "SELECT hour, rows FROM conn") for r in store.CONN_ROW.iter_unpack(
        zlib.decompress(blob)))
    db.close()
    assert kept == [(DAY0, 6000), (DAY0 + 3600, 37000), (DAY0 + 7200, 1000)]
    rows = search.search(base, store.Query(DAY0, DAY1 + 90, CLIENT))["rows"]
    assert [(r["t"], r["seconds"]) for r in rows] == [
        (DAY0, 600.0), (DAY0 + 3600, 3700.0), (DAY0 + 7200, 100.0),
        (DAY1 - 60, 120.0)]


def test_the_collector_keeps_a_connection_at_its_end(act_cfg, deployment,
                                                     log_line):
    c = coll.Collector(act_cfg, capture=FakeCapture, where=HERE)
    line = log_line(0, "sg.msdkfaas.com", 4000, 300, client=CLIENT).replace(
        "0.751 seconds", "1800.0 seconds")
    with open(deployment.https_log, "a") as fh:
        fh.write(line)
    end = int(time.time())
    assert c.read_log() == 1
    c.minute()
    assert list(store.days(act_cfg.activity_dir)) == [store.day_of(end)]
    got = [r for r in search.rows(act_cfg.activity_dir, store.Query(
        end - 7200, end + 60, CLIENT)) if r["kind"] == "conn"]
    assert len(got) == 1 and abs(got[0]["t"] - (end - 1800)) <= 2


@pytest.mark.parametrize("by", ["1.9.1", "1.9.4", "now"])
def test_newest_rows_are_the_newest_by_the_time_they_show(tmp_path, by):
    """A quiet server: the parts written last hold only long connections;
    the newest DNS rows are in the parts before them."""
    base = str(tmp_path)
    if by != "now":
        _as(base, DAY, "start" if by == "1.9.4" else None)
    w = store.Writer(base)
    want = []
    for m in range(90):                     # over an hour, a part a minute
        now = T0 + m * 60
        if m % 3 == 0:
            w.add_dns(now, CLIENT, f"n{m}.example.com", 1, 0, True)
            want.append(now // 60 * 60)
        else:
            w.add_conn(now, CLIENT, NAME, 1, 1, 10000.0 + m, 0, ended=True)
            want.append(now - 10000 - m)
        if m == 40:
            w.add_conn(now, CLIENT, NAME, 1, 1, 2.0, 0, ended=True)
            want.append(now - 2)
        w.flush()
        w.compact(now // 3600)
    w.close()
    hd = store.HotDay(store.hot_path(base, DAY), DAY)
    for n in (1, 5, 20, 31, 200):
        got = [r["t"] for r in hd.newest(n)]
        assert got == sorted(want, reverse=True)[:n]
    hd.close()


def test_the_page_says_that_an_open_connection_is_not_there_yet(tmp_path):
    from smartdns_dash.activity import views
    base = str(tmp_path)

    def says(code, **kw):
        r = views.complaint(base, CLIENT, T0, 600, **kw)
        text, = [f["text"] for f in r["findings"] if f["code"] == code]
        return ("still open is not in the log yet" in text["en"],
                "هنوز باز است در لاگ نیست" in text["fa"])
    assert says("silent") == (True, True)
    w = store.Writer(base)
    w.add_dns(T0, CLIENT, NAME, 1, 0, True)
    w.flush()
    assert says("clean") == (False, False)
    # Asked for, answered with our address, and no connection to it.
    assert says("clean", site="example.com") == (True, True)
    assert says("site_not_asked", site="example.org") == (True, True)
    w.add_conn(T0, CLIENT, NAME, 1, 1, 1.0, 0)
    w.flush()
    w.close()
    assert says("site_ok", site="example.com") == (False, False)


def test_a_complaint_from_the_panel_exports_what_it_shows(seeded):
    now = int(time.time())
    w = store.Writer(seeded.activity_dir)
    w.add_conn(now, CLIENT, NAME, 7, 7, 7200.0, 1, ended=True)
    w.flush()
    w.close()
    c = _login(_app(seeded), *ADMIN)
    body = {"view": "complaint", "ip": CLIENT, "window": 300,
            "at": time.strftime("%Y-%m-%dT%H:%M", time.localtime(now))}
    res = _search(c, **body)["result"]
    got = c.post("/api/activity/export", headers=c.h,
                 json={**body, "filters": {"kind": "dns"}})
    assert [(int(x[1]), x[3], x[4]) for x in _csv_rows(got.text)] == [
        (r["t"], r["kind"], r["name"]) for r in res["rows"]]
    assert NAME in {r["name"] for r in res["rows"]}


# -- retention to ten years, filters, archived seconds, paging, SQLite -------

def _lines_run(call) -> int:
    """How many lines of Python `call()` runs: how much work it is, on any
    machine."""
    n = 0

    def tracer(frame, event, arg):
        nonlocal n
        n += event == "line"
        return tracer
    was = sys.gettrace()
    sys.settrace(tracer)
    try:
        call()
    finally:
        sys.settrace(was)
    return n


def test_ten_years_kept_with_no_limit_are_ten_years(act_cfg):
    from smartdns_dash.activity import overview
    pol = store.Policy(30, 3660, 0, 0, "delete-oldest")
    rate = {"hot": 100 << 20, "archive": 50 << 20}
    # The work grows with the days kept, not with their square.
    quarter, whole = (_lines_run(lambda n=n: overview.plan(
        {}, DAY, store.Policy(30, n, 0, 0, "delete-oldest"), 0, rate))
        for n in (3660 // 4, 3660))
    assert quarter > 1000 and whole < 6 * quarter, (quarter, whole)
    p = overview.plan({}, DAY, pol, 0, rate)
    assert (p["steady_days"], p["stops_in"]) == (3660, None)
    assert p["steady_bytes"] == 31 * (100 << 20) + 3629 * (50 << 20)
    # A limit reached after the first 400 days is still found.
    stop = store.Policy(30, 3660, 100, 0, "stop")
    p = overview.plan({}, DAY, stop, 0, rate)
    # Today fast, every other day archived early (50 MB): over 100 GB on
    # the day 100 + 50 * (n - 1) MB passes 102400 MB.
    assert p["stops_in"] == 2048
    dele = store.Policy(30, 3660, 100, 0, "delete-oldest")
    p = overview.plan({}, DAY, dele, 0, rate)
    assert p["stops_in"] is None and 1900 < p["steady_days"] < 2100
    h = {"enabled": True, "state": "recording", "heartbeat": 0, "now": 0,
         "disk": {"limit": 0, "used": 0}, "kept": {"archived": 0},
         "policy": {"at_limit": "delete-oldest", "keep_days": 3660,
                    "hot_days": 30},
         "plan": overview.plan({}, DAY, pol, 0, rate)}
    assert [p["code"] for p in overview.problems(h, act_cfg)] == []


def _kinds_day(base, day_ts):
    w = store.Writer(base)
    w.add_dns(day_ts + 10, CLIENT, "only-dns.example.com", 1, 0, True)
    w.add_conn(day_ts + 20, OTHER, "only-conn.example.com", 5, 5, 1.0, 0)
    w.flush()
    w.close()


@pytest.mark.parametrize("kind, ips", [("dns", [CLIENT]), ("conn", [OTHER]),
                                       ("all", [CLIENT, OTHER])])
def test_the_dns_or_connection_filter_holds_on_every_day(tmp_path, kind,
                                                         ips):
    """The same rows answer the same, fast or archived, one day or many."""
    from smartdns_dash.activity import views
    f = views.Filters(kind=kind)
    got = {}
    for archived in (False, True):
        base = str(tmp_path / f"{kind}{archived}")
        _kinds_day(base, T0)
        if archived:
            store.archive_day(base, DAY)
        q = store.Query(T0 - 86400 * 3, T0 + 3600, domain="example.com")
        prof = views.domain_profile(base, q, f, archive=True)
        many = search.search(base, q, keep=None if kind == "all"
                             else f.keep)
        got[archived] = (sorted(e["ip"] for e in prof["ips"]),
                         sorted(e["ip"] for e in many["summary"]))
    assert got[False] == got[True] == (sorted(ips), sorted(ips))


def test_an_archived_day_holds_no_connection_from_before_the_start(
        tmp_path):
    base = str(tmp_path)
    w = store.Writer(base)
    w.add_conn(T0 + 10, CLIENT, "a.example.com", 1, 1, 1.0, 0)
    w.add_dns(T0 + 10, CLIENT, "a.example.com", 1, 0, True)
    w.flush()
    w.close()
    q = store.Query(T0 + 30, T0 + 600, CLIENT)
    hot = sorted(r["kind"] for r in search.rows(base, q))
    store.archive_day(base, DAY)
    archived = sorted(r["kind"] for r in search.rows(base, q))
    assert hot == archived == ["dns"]         # its minute; not the second


def _rows_day(base, n):
    """`n` rows, many with the same second, some exactly alike."""
    w = store.Writer(base)
    for i in range(n):
        w.add_conn(T0 + i // 7, CLIENT, f"n{i % 3}.example.com", i % 2, 0,
                   1.0, 0)
    w.flush()
    w.close()


def test_pages_follow_one_another_by_cursor_not_by_counting(tmp_path,
                                                            monkeypatch):
    base, n = str(tmp_path), 1234
    _rows_day(base, n)
    q = store.Query(T0 - 60, T0 + 3600, CLIENT)
    everything = sorted(search.order(r) for r in search.rows(base, q))
    held = []
    real = search.heapq.nsmallest
    monkeypatch.setattr(search.heapq, "nsmallest",
                        lambda k, it, key=None: (held.append(k),
                                                 real(k, it, key=key))[1])
    seen, pages, req = [], [], {}
    while True:
        res = search.search(base, q, search.Paging.of(req))
        seen += [search.order(r) for r in res["rows"]]
        pages.append(res)
        if not res["next"]:
            break
        assert res["next"]["offset"] == len(seen)
        req = res["next"]
    assert seen == everything and len(pages) == 3
    assert max(held) <= search.PAGE + 1 + 7      # a page, not the depth
    # Back again, page by page, to the first.
    res = pages[-1]
    back = [res]
    while res["prev"]:
        res = search.search(base, q, search.Paging.of(res["prev"]))
        back.append(res)
    assert [r["offset"] for r in back] == [1000, 500, 0]
    assert back[-1]["rows"] == pages[0]["rows"]
    assert back[1]["rows"] == pages[1]["rows"]
    with pytest.raises(search.BadQuery):
        search.Paging.of({"after": "bm90IGEgY3Vyc29y"})


def test_paging_from_the_page_goes_by_the_servers_links(seeded):
    with _app(seeded) as c:
        _login(c, *LOGS)
        j = _search(c, view="rows", ip=CLIENT, range="today")
        assert j["result"]["next"] is None and j["result"]["prev"] is None
        r = c.post("/api/activity/search", headers=c.h, json={
            "view": "rows", "ip": CLIENT, "after": "%%%"})
        assert r.status_code == 400


def test_searches_kept_are_bounded_in_number_and_age(tmp_path, monkeypatch):
    jobs = search.Jobs(str(tmp_path))
    q = _q(ip=CLIENT)
    done = [jobs.run("me", q, lambda c, p: {"rows": []}) for _ in range(20)]
    for j in done:
        while not j.done:
            time.sleep(0.01)
    jobs.run("me", q, lambda c, p: {"rows": []})
    mine = [j for j in jobs._jobs.values() if j.owner == "me"]
    assert len(mine) <= search.Jobs.MAX_KEPT + 1
    assert done[-1].id in jobs._jobs and done[0].id not in jobs._jobs
    for i in range(80):
        jobs.run(f"s{i}", q, lambda c, p: {"rows": []})
    assert len(jobs._jobs) <= search.Jobs.MAX_JOBS + 1
    while not all(j.done for j in list(jobs._jobs.values())):
        time.sleep(0.01)
    # Finished long ago: gone. Running for too long: told to stop.
    hang = jobs.run("slow", q, lambda c, p: (
        [time.sleep(0.01) for _ in iter(lambda: c(), True)], {})[1])
    later = time.time() + search.Jobs.MAX_RUN_S + 1
    monkeypatch.setattr(search.time, "time", lambda: later)
    jobs.run("x", q, lambda c, p: {})
    assert hang.cancel.is_set()
    assert all(j.owner in ("x", "slow") for j in jobs._jobs.values())


def test_long_lists_of_values_fit_an_old_sqlite(tmp_path, monkeypatch):
    """SQLite before 3.32 takes 999 values in a statement at most."""
    base = str(tmp_path)
    w = store.Writer(base)
    for i in range(1200):
        ip = f"198.51.{100 + i // 250}.{i % 250 + 1}"
        w.add_dns(T0 + i % 60, ip, f"h{i}.example.com", 1, 0, True)
        w.add_dns(T0 + i % 60, ip, "popular.example.net", 1, 0, True)
    w.flush()
    w.close()
    real = store.open_day

    class OldSqlite:
        """A day file as an old SQLite reads it: more than 999 values in one
        statement fail. (Connection.setlimit is there from Python 3.11 on
        only; CI runs 3.10 too.)"""

        def __init__(self, db):
            self._db = db

        def __getattr__(self, name):
            return getattr(self._db, name)

        def execute(self, sql, params=()):
            if len(params) > 999:
                raise store.sqlite3.OperationalError("too many SQL variables")
            return self._db.execute(sql, params)

    monkeypatch.setattr(store, "open_day",
                        lambda path, write: OldSqlite(real(path, write)))
    from smartdns_dash.activity import views
    q = store.Query(T0 - 600, T0 + 3600, domain="example.com")
    prof = views.domain_profile(base, q)
    assert prof["totals"]["ips"] == 1200 and prof["totals"]["names"] == 1200
    many = search.search(base, store.Query(T0 - 86400 * 2, T0 + 3600,
                                           domain="example.com"))
    assert many["summary_total"] == 1200
    rows = search.search(base, store.Query(T0 - 600, T0 + 3600,
                                           domain="popular.example.net"))
    assert rows["total"] == 1200


def test_the_fast_days_warning_counts_the_days_its_size_is_for(act_cfg):
    """A log day is a UTC day, so one more than `hot_days` is kept fast, and
    the size named is that of all of them."""
    from smartdns_dash.activity import overview
    h = overview.header(act_cfg, T0)
    h.update(enabled=True)
    h["policy"].update(hot_days=30, keep_days=183)
    h["plan"].update(fast_fits=False, fast_bytes=31 << 30)
    text = next(p["text"] for p in overview.problems(h, act_cfg)
                if p["code"] == "fast_too_big")
    assert text["en"].startswith("31 fast-search days take about 31.0 GB")
    assert text["fa"].startswith("۳۱ روز جست‌وجوی سریع")
    h["policy"].update(keep_days=30)            # never more than are kept
    text = next(p["text"] for p in overview.problems(h, act_cfg)
                if p["code"] == "fast_too_big")
    assert text["en"].startswith("30 fast-search days")


# -- errors with one file, archiving, and a recorder that ended (1.9.5) ------

def _damage(path):
    """Every third page of a day file, from the fourth on, is zeroes."""
    raw = bytearray(pathlib.Path(path).read_bytes())
    for at in range(4096 * 3, len(raw) - 4096, 4096 * 3):
        raw[at:at + 4096] = bytes(4096)
    pathlib.Path(path).write_bytes(raw)


def _old_days(base, now, ages):
    """Fast days so many days old, each with a few hundred names."""
    w = store.Writer(base)
    for age in ages:
        for i in range(600):
            w.add_dns(now - age * 86400, f"198.51.100.{i % 200 + 1}",
                      f"n{i}.example.com", 1, 0, True)
    w.flush()
    w.close()
    store.Clock(base).now(now)      # its clock is right: it ran until now
    return [store.day_of(now - age * 86400) for age in ages]


class _Answers(FakeCapture):
    """One answer at each read; `t` is the time, a second later each."""
    t = 0.0

    def read(self, sink, wait_ms=500):
        type(self).t += 1
        self.queue = [(int(self.t), udp4(dns()))]
        return super().read(sink, wait_ms)


def _recorder(cfg, now):
    cap_ = type("Answers", (_Answers,), {"t": now})
    return coll.Collector(cfg, capture=cap_, clock=lambda: cap_.t, where=HERE)


def _problems(cfg, now=None):
    """The problems of the head of the Logs place, the summary of the
    Health tile, and the head."""
    from smartdns_dash import checks
    from smartdns_dash.activity import overview
    cfg.activity_enabled = True
    now = time.time() if now is None else now
    h = overview.header(cfg, now)
    tile = checks.activity(SimpleNamespace(cfg=cfg, now=now, standing=[]))
    assert [p.key for p in tile.problems] == [
        p["code"] for p in h["problems"] if p["level"] in ("bad", "warn")]
    return {p["code"]: p for p in h["problems"]}, tile.summary, h


def _answers(base, day):
    return store.day_counts(store.hot_path(base, day)).get("answers", 0)


def test_a_damaged_old_day_ends_nothing(act_cfg, capsys):
    base, now = act_cfg.activity_dir, T0
    bad, good = _old_days(base, now, (41, 40))
    _damage(store.hot_path(base, bad))
    before = pathlib.Path(store.hot_path(base, bad)).read_bytes()
    c = _recorder(act_cfg, now)
    c.hour()
    # The day is as it was, the next one is archived, no .tmp is left.
    assert pathlib.Path(store.hot_path(base, bad)).read_bytes() == before
    assert {d: e["kind"] for d, e in store.days(base).items()} == {
        bad: "hot", good: "archive"}
    assert not [n for n in os.listdir(os.path.join(base, "archive"))
                if n.endswith(".tmp")]
    # The recorder goes on, and what is said names the day.
    c.cap.read(c.on_answer)
    c.minute()
    c.write_status()
    assert _answers(base, store.day_of(now)) == 1
    st = coll.read_status(act_cfg)
    assert st["state"] == "recording" and list(st["bad_days"]) == [bad]
    assert st["bad_days"][bad]["damaged"] is True
    found, tile, _ = _problems(act_cfg, now)
    assert found["day_damaged"]["level"] == "warn"
    for lang in ("en", "fa"):
        assert bad in found["day_damaged"]["text"][lang]
        assert store.hot_path(base, bad) in found["day_damaged"]["fix"][lang]
        assert bad in tile[lang]
    # Not read again every hour; after a day it is.
    tried = []
    real = store.archive_day
    store.archive_day = lambda b, day, *a: (tried.append(day),
                                            real(b, day, *a))[1]
    try:
        for later, asked in ((3600, []), (coll.DAMAGED_RETRY_S + 1, [bad])):
            type(c.cap).t = now + later
            c.hour()
            assert tried == asked
    finally:
        store.archive_day = real
    # Said once in the journal while it stays the same. Moved away: gone.
    assert capsys.readouterr().out.count(bad) == 1
    os.unlink(store.hot_path(base, bad))
    c.hour()
    assert c.status()["bad_days"] == {}


def test_no_space_for_one_archive_is_said_and_tried_again(act_cfg,
                                                          monkeypatch):
    base, now = act_cfg.activity_dir, T0
    first, second = _old_days(base, now, (41, 40))
    c = _recorder(act_cfg, now)
    real = store._fsync_dir

    def full(path):
        monkeypatch.setattr(store, "_fsync_dir", real)
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(store, "_fsync_dir", full)
    replace = os.replace

    def no_room(a, b):
        if b == store.names_path(base, first) and store._fsync_dir is full:
            monkeypatch.setattr(store, "_fsync_dir", real)
            raise OSError(28, "No space left on device")
        replace(a, b)
    monkeypatch.setattr(store.os, "replace", no_room)
    c.hour()
    assert {d: e["kind"] for d, e in store.days(base).items()} == {
        first: "hot", second: "archive"}
    c.write_status()
    found, _, _ = _problems(act_cfg, now)
    assert "No space left" in found["day_left"]["text"]["en"]
    c.hour()                                    # the next hour, not a day
    assert store.days(base)[first]["kind"] == "archive"
    c.write_status()
    assert "day_left" not in _problems(act_cfg, now)[0]


def test_a_damaged_file_of_today_is_set_aside_and_recording_goes_on(act_cfg):
    base, now = act_cfg.activity_dir, T0
    today = store.day_of(now)
    w = store.Writer(base)
    w.add_dns(now, OTHER, "before.example.com", 1, 0, True)
    w.flush()
    w.close()
    path = store.hot_path(base, today)
    pathlib.Path(path).write_bytes(b"not a database, not any more" * 400)
    broken = pathlib.Path(path).read_bytes()
    c = _recorder(act_cfg, now)
    c.cap.read(c.on_answer)
    c.cap.read(c.on_answer)
    c.minute()
    c.write_status()
    assert _answers(base, today) == 2 and c.writer.unwritten == 0
    (day, kept), = store.aside(base)
    assert day == today and pathlib.Path(kept).read_bytes() == broken
    assert store.days(base).keys() == {today}
    found, _, h = _problems(act_cfg, now)
    assert h["state"] == "recording" and list(found) == ["day_aside"]
    for lang in ("en", "fa"):
        assert kept in found["day_aside"]["fix"][lang]
    # Known from the file itself, so also after a restart; and it goes with
    # the day it is of.
    w = store.Writer(base)
    w.close()
    assert "day_aside" in _problems(act_cfg, now)[0]
    store.housekeeping(base, now + 200 * 86400, store.Policy(30, 183), 0)
    assert store.aside(base) == [] and store.days(base) == {}


def test_an_hour_that_cannot_be_merged_stops_nothing(act_cfg, monkeypatch):
    base = act_cfg.activity_dir
    c = _recorder(act_cfg, DAY0 + 4 * 3600)
    for h in range(4):
        c.writer.add_dns(DAY0 + h * 3600, CLIENT, NAME, 1, 0, True)
    real, tried = store._merge_hour, []

    def merge(db, hour):
        tried.append(hour)
        if hour % 24 == 1:
            raise zlib.error("Error -3 while decompressing data")
        real(db, hour)
    monkeypatch.setattr(store, "_merge_hour", merge)
    for _ in range(3):
        type(c.cap).t += 60
        c.cap.read(c.on_answer)
        c.minute()
    first = DAY0 // 3600
    assert tried == [first, first + 1, first + 2, first + 3]
    c.write_status()
    assert _answers(base, DAY) == 7 and c.trouble == {}
    now = c.cap.t
    found, _, _ = _problems(act_cfg, now)
    assert DAY in found["day_damaged"]["text"]["en"]
    assert "When the day is over, move" in found["day_damaged"]["fix"]["en"]


def test_a_task_that_fails_is_said_and_the_rest_goes_on(act_cfg,
                                                       monkeypatch):
    c = _recorder(act_cfg, T0)
    monkeypatch.setattr(store, "housekeeping", lambda *a, **kw: (
        _ for _ in ()).throw(PermissionError(13, "Permission denied")))
    c.cap.read(c.on_answer)
    c.hour()
    c.write_status()
    found, _, h = _problems(act_cfg, c.cap.t)
    assert h["state"] == "recording" and list(found) == ["files"]
    assert "Permission denied" in found["files"]["text"]["fa"]
    monkeypatch.undo()
    c.hour()
    c.write_status()
    assert _problems(act_cfg, c.cap.t)[0] == {}


def test_a_disk_that_breaks_every_file_does_not_fill_it(tmp_path):
    base = str(tmp_path)
    w = store.Writer(base)

    def broken(*a):
        raise sqlite3.DatabaseError("database disk image is malformed")
    w._write = broken
    for i in range(6):
        w.add_dns(T0 + 60 * i, CLIENT, NAME, 1, 0, True)
        with pytest.raises(sqlite3.DatabaseError):
            w.flush()
    kept = [p for _, p in store.aside(base) if p[-4:] not in ("-wal",
                                                              "-shm")]
    assert len(kept) == store.Writer.MAX_ASIDE and w.pending == 6
    del w._write
    assert w.flush() == 6                   # nothing was lost meanwhile
    w.close()


def test_a_write_that_fails_keeps_the_rows_and_says_so(act_cfg, capsys):
    base, now = act_cfg.activity_dir, T0
    today = store.day_of(now)
    c = _recorder(act_cfg, now)
    c.cap.read(c.on_answer)
    c.minute()
    real = c.writer._write

    def fails(*a):
        real(*a)                            # part of it was written
        raise sqlite3.OperationalError("disk I/O error")
    c.writer._write = fails
    for _ in range(3):
        c.cap.read(c.on_answer)
        c.writer.add_conn(int(c.cap.t), CLIENT, NAME, 1, 1, 5.0, 0,
                          ended=True)
        c.minute()
    c.write_status()
    assert _answers(base, today) == 1
    found, tile, h = _problems(act_cfg, now)
    assert found["write"]["level"] == "bad"
    assert "disk I/O error" in found["write"]["text"]["en"]
    assert "disk I/O error" in tile["fa"]
    assert capsys.readouterr().out.count("disk I/O error") == 1
    # It works again: every row, once, and nothing is said any more.
    c.writer._write = real
    c.minute()
    c.write_status()
    assert _answers(base, today) == 4
    assert store.day_counts(store.hot_path(base, today))["conns"] == 3
    assert sum(r.get("count", 1) for r in search.rows(base, store.Query(
        now - 60, now + 60))) == 7
    assert _problems(act_cfg, now)[0] == {}
    assert c.writer.written == {"dns": c.writer.written["dns"], "conn": 3}


def test_rows_lost_to_a_failed_write_are_counted(act_cfg, capsys):
    from smartdns_dash.__main__ import main
    now = T0
    c = _recorder(act_cfg, now)
    c.writer.max_pending = 5
    c.writer._write = lambda *a: (_ for _ in ()).throw(
        sqlite3.OperationalError("database or disk is full"))
    for i in range(5):
        c.writer.add_dns(now, CLIENT, f"n{i}.example.com", 1, 0, True)
    # Two more come while the five are being written: they stay, and three
    # of the five fit beside them.
    real = c.writer._keep

    def meanwhile(items):
        c.writer.add_dns(now, OTHER, "a.example.com", 1, 0, True)
        c.writer.add_conn(now, OTHER, "a.example.com", 1, 1, 1.0, 0)
        real(items)
    c.writer._keep = meanwhile
    c.minute()
    assert (c.writer.pending, c.writer.unwritten) == (5, 2)
    c.writer._keep = real
    # At the end what is left in memory is lost too, and counted.
    c.run(until=lambda: True)
    st = coll.read_status(act_cfg)
    assert st["state"] == "stopped" and st["unwritten"] == 7
    from smartdns_dash.activity import overview
    lost = overview.losses(st)
    assert lost["unwritten"] == 7 and lost["any"]
    capsys.readouterr()
    main(["-c", act_cfg.path, "activity", "status"])
    assert "7 that could not be written" in capsys.readouterr().out


def test_a_status_file_that_cannot_be_written_ends_nothing(act_cfg,
                                                           monkeypatch):
    c = _recorder(act_cfg, T0)

    def full(cfg, st):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(coll, "write_file", full)
    first = c.cap.t
    c.run(until=lambda: c.cap.t > first + 200)
    monkeypatch.undo()
    assert _answers(act_cfg.activity_dir, store.day_of(first)) >= 200


def _archiving(monkeypatch, step, batch=10):
    """`step(day, n)` before the n-th batch of a day is read."""
    real = store.HotDay.rows
    n = {}

    def rows(self, q, ipids=None, **kw):
        if kw.get("stored"):
            day = store.day_of(self.base_hour * 3600)
            n[day] = n.get(day, 0) + 1
            step(day, n[day])
        return real(self, q, ipids, **kw)
    monkeypatch.setattr(store.HotDay, "rows", rows)
    monkeypatch.setattr(store, "ARCHIVE_BATCH", batch)     # of 200


def test_the_minute_is_written_while_days_are_archived(act_cfg, monkeypatch,
                                                       wait_for):
    base, now = act_cfg.activity_dir, T0
    days = _old_days(base, now, (42, 41, 40))
    c = _recorder(act_cfg, now)
    seen = []

    def step(day, n):
        # An archiving that takes minutes: the clock runs on, and each
        # batch waits until the capture has asked for the next minute.
        asked = c.cap.t
        wait_for(lambda: c.cap.t > asked + 2 * coll.FLUSH_S, 5)
        seen.append(c.writer.written["dns"])
    _archiving(monkeypatch, step, 50)
    c.run(until=lambda: len(seen) >= 12 and store.days(base).get(
        days[2], {}).get("kind") == "archive")
    assert {store.days(base)[d]["kind"] for d in days} == {"archive"}
    # In the middle of a day as well as between two.
    assert all(b > a for a, b in zip(seen[2:], seen[3:], strict=False)), seen


def test_a_stop_gives_the_archiving_up_and_loses_nothing(act_cfg,
                                                         monkeypatch):
    base, now = act_cfg.activity_dir, T0
    day, = _old_days(base, now, (40,))
    c = _recorder(act_cfg, now)
    batches = []
    reading = threading.Event()

    def step(_day, n):
        batches.append(n)
        reading.set()
        if n > 1:                       # never on: the stop came before
            time.sleep(0.2)
    _archiving(monkeypatch, step)
    seen, told = [0], []

    def until():
        seen[0] = c.cap.packets
        if reading.is_set() and c.cap.packets > 50:
            told.append(time.monotonic())       # the stop
        return bool(told)
    c.run(until=until)
    assert time.monotonic() - told[0] < 5 and len(batches) < 20
    assert store.days(base)[day]["kind"] == "hot"
    assert os.listdir(os.path.join(base, "archive")) == []
    assert seen[0] == sum(_answers(base, d) for d in store.days(base)
                          if d != day)
    assert coll.read_status(act_cfg)["state"] == "stopped"
    monkeypatch.undo()
    store.housekeeping(base, now, store.Policy.of(act_cfg), 0)
    assert store.days(base)[day]["kind"] == "archive"


def test_a_row_for_the_day_being_archived_is_late_not_in_a_new_file(
        tmp_path):
    base = str(tmp_path)
    _fill(base, T0, n_ips=5)
    w = store.Writer(base)

    def between(day):
        w.frozen = day
        w.add_dns(T0, CLIENT, "late.example.com", 1, 0, True)
        w.flush()
    store.archive_day(base, DAY, between=between)
    assert w.late == 1 and w.open_days() == []
    assert not os.path.exists(store.hot_path(base, DAY))
    w.close()


def test_a_recorder_that_ended_by_an_error_says_which_and_since_when(
        act_cfg, capsys):
    from smartdns_dash.__main__ import main
    path = pathlib.Path(act_cfg.path)
    path.write_text(settings.set_ini(path.read_text(), "activity", "enabled",
                                     "true"))
    now = T0
    c = _recorder(act_cfg, now)
    c.listed = lambda name: 1 / 0
    c.cap.queue = []
    type(c.cap).read = lambda self, sink, wait_ms=500: sink(
        now, cap.Answer(CLIENT, "a.example.com", 1, 0, False))
    with pytest.raises(ZeroDivisionError):
        c.run()
    st = coll.read_status(act_cfg)
    assert st["state"] == "stopped"
    assert st["error"] == "ZeroDivisionError: division by zero"
    # Half an hour later, still waiting for the next start.
    found, tile, h = _problems(act_cfg, now + 1800)
    since = time.strftime("%Y-%m-%d %H:%M", time.localtime(now))
    assert h["state"] == "stopped" and found["stopped"]["level"] == "bad"
    for lang in ("en", "fa"):
        for text in (found["stopped"]["text"][lang], tile[lang]):
            assert "ZeroDivisionError: division by zero" in text
            assert since in text and "Traceback" not in text
    assert "Recording" not in tile["en"]
    main(["-c", act_cfg.path, "activity", "status"])
    out = capsys.readouterr().out
    assert f"Not recording since {since}" in out
    assert "ZeroDivisionError: division by zero" in out


def test_a_recorder_that_fails_at_each_start_says_since_the_first(
        act_cfg, monkeypatch):
    def broken(cfg):
        raise RuntimeError("no such thing")
    monkeypatch.setattr(coll, "Collector", broken)
    clock = [1_800_000_000.0]
    monkeypatch.setattr(coll.time, "time", lambda: clock[0])
    real = coll.write_stopped
    monkeypatch.setattr(coll, "write_stopped", lambda *a: real(
        *a, clock=lambda: clock[0]))
    for _ in range(3):
        with pytest.raises(RuntimeError):
            coll._record(act_cfg)
        clock[0] += 900
    st = coll.read_status(act_cfg)
    assert (st["error"], st["stopped_since"], st["updated"]) == (
        "RuntimeError: no such thing", 1_800_000_000.0, 1_800_001_800.0)


def test_a_killed_recorder_is_not_recording(act_cfg):
    import subprocess
    now = time.time()
    p = subprocess.Popen([sys.executable, "-c", ""])
    p.wait()
    st = {"state": "recording", "updated": now - 20, "pid": p.pid,
          "interfaces": {"interfaces": ["eth-test"], "source": "sockets"}}
    store.ensure_dirs(act_cfg.activity_dir)
    coll.write_file(act_cfg, st)
    found, tile, h = _problems(act_cfg, now)
    assert h["state"] == "stopped" and h["since"] == now - 20
    assert "without saying why" in found["stopped"]["text"]["en"]
    assert "Recording" not in tile["en"]
    coll.write_file(act_cfg, {**st, "pid": os.getpid()})
    found, tile, h = _problems(act_cfg, now)
    assert h["state"] == "recording" and "Recording on" in tile["en"]


def test_a_recorder_that_starts_says_it_starts(act_cfg):
    now = time.time()
    found, tile, h = _problems(act_cfg, now)            # no status yet
    assert h["state"] == "starting" and found == {}
    assert "starting" in tile["en"] and "Recording" not in tile["en"]
    # The dashboard restarts: the last one ended in order, just now.
    c = _recorder(act_cfg, now)
    c.run(until=lambda: True)
    found, tile, h = _problems(act_cfg, now + 10)
    assert h["state"] == "starting" and found == {}
    assert time.strftime("%H:%M", time.localtime(now)) in tile["en"]
    # It did not come back.
    found, tile, h = _problems(act_cfg, now + 600)
    assert h["state"] == "stopped" and list(found) == ["stopped"]
    assert "has not started again" in tile["en"]


def test_the_ring_holds_several_seconds():
    """Blocks are handed over full or after RETIRE_MS: with few answers a
    second the ring holds that many times its blocks, no more."""
    assert 4000 <= cap.BLOCKS * cap.RETIRE_MS <= 8000
    assert cap.BLOCKS * cap.BLOCK == 4 << 20
    # The reader's own wait is not shorter: a block wakes it.
    import inspect
    wait = inspect.signature(cap.Capture.read).parameters["wait_ms"].default
    assert wait >= cap.RETIRE_MS


def test_an_export_that_fails_part_way_says_so(seeded, monkeypatch):
    monkeypatch.setattr(search, "EXPORT_CHUNK", 1)
    real = search.day_rows
    q = {"range": "today", "ip": CLIENT}
    c = _login(_app(seeded), *ADMIN)
    whole = c.post("/api/activity/export", headers=c.h, json=q).text
    assert "# stopped" not in whole and len(_csv_rows(whole)) == 2
    _old_days(seeded.activity_dir, int(time.time()), (2,))

    def rows(base, day, *a):
        if day >= store.day_of(time.time() - 86400):
            raise sqlite3.DatabaseError("database disk image is malformed")
        yield from real(base, day, *a)
    monkeypatch.setattr(search, "day_rows", rows)
    old = "198.51.100.7"
    got = c.post("/api/activity/export", headers=c.h, json={
        "range": "7d", "ip": old})
    assert got.status_code == 200
    last = got.text.strip().split("\n")[-1]
    assert last.startswith("# stopped: ") and "DatabaseError" in last
    n = len(_csv_rows(got.text))
    end = _audit(c)[0]
    assert (end["action"], end["outcome"]) == ("logs:export", "failed")
    assert f": {n} rows" in end["detail"] and "DatabaseError" in end["detail"]


@pytest.mark.parametrize("f, ips", [
    ({"failed": True}, {CLIENT}), ({"side": "ours"}, {CLIENT, OTHER}),
    ({"side": "upstream"}, {CLIENT, "198.51.100.77"}),
    ({"side": "ours", "failed": True}, {CLIENT})])
def test_a_filtered_domain_profile_is_one_kind_of_number(tmp_path, f, ips):
    """Fast or archived, or both: the filter picks the addresses, the
    numbers are of all they did, and the page is told so."""
    from smartdns_dash.activity import views

    def fill(base, t):
        w = store.Writer(base)
        for i in range(11):
            w.add_dns(t + i * 60, CLIENT, NAME, 1, 0, True)
        w.add_dns(t, CLIENT, NAME, 1, 2, False)               # SERVFAIL
        w.add_dns(t, "198.51.100.77", NAME, 1, 0, False)
        w.add_conn(t, OTHER, NAME, 1, 1, 1.0, 0)              # no DNS row
        w.flush()
        w.close()
    got = {}
    for how in ("fast", "archived"):
        base = str(tmp_path / how)
        fill(base, T0)
        if how == "archived":
            store.archive_day(base, DAY)
        got[how] = views.domain_profile(
            base, store.Query(DAY0, DAY1, domain="example.com"),
            views.Filters.of(f), archive=True)
    for r in got.values():
        assert {e["ip"] for e in r["ips"]} == ips
        assert r["counts_all"] is True
    keys = ("totals", "timeline")
    assert [got["fast"][k] for k in keys] == [got["archived"][k]
                                              for k in keys]
    n = {e["ip"]: e["n"] for e in got["fast"]["ips"]}
    assert n == {e["ip"]: e["n"] for e in got["archived"]["ips"]}
    assert n.get(CLIENT, 12) == 12
    # The filters that a fast day answers from its rows: filtered, unsaid.
    for f2 in ({}, {"kind": "dns"}, {"kind": "conn", "failed": True}):
        assert views.domain_profile(base, store.Query(
            DAY0, DAY1, domain="example.com"), views.Filters.of(f2),
            archive=True)["counts_all"] is False


# -- a day that cannot be read, midnight, and the clock (1.9.5) --------------

def _ruin(base, day, kind="hot"):
    """A day's file that no query can read any more."""
    path = store.hot_path(base, day)
    if kind == "archive":
        store.archive_day(base, day)
        path = store.archive_path(base, day)
    else:
        db = sqlite3.connect(path)
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        db.close()
    raw = bytearray(pathlib.Path(path).read_bytes())
    at = 4096 if kind == "hot" else 12
    raw[at:] = b"Z" * (len(raw) - at)
    pathlib.Path(path).write_bytes(raw)


def _evening(base):
    """The evening before a UTC midnight: DNS answers of CLIENT, and a
    connection that began at 23:50, failed, and ended after midnight. The
    noon after it, something else."""
    w = store.Writer(base)
    w.add_dns(DAY1 - 600, CLIENT, NAME, 1, 0, True)
    w.add_conn(DAY1 + 300, CLIENT, NAME, 1000, 10, 900.0, 1, ended=True)
    w.add_dns(DAY1 + 43200, CLIENT, "noon.example.com", 1, 0, True)
    w.flush()
    w.close()
    return store.day_of(DAY1)


@pytest.mark.parametrize("kind", ["hot", "archive"])
def test_a_day_beside_the_range_that_cannot_be_read_is_said(tmp_path, kind):
    from smartdns_dash.activity import views
    base = str(tmp_path)
    after = _evening(base)
    at = DAY1 - 900

    def views_of(q):
        q2 = store.Query(q.t0, q.t1, domain="example.com")
        yield search.search(base, store.Query(q.t0, q.t1, CLIENT))
        yield search.search(base, store.Query(q.t0 - 86400, q.t1,
                                              domain="example.com"))
        yield views.ip_profile(base, store.Query(q.t0, q.t1, CLIENT))
        yield views.time_slice(base, store.Query(q.t0, q.t1))
        for f in ({}, {"kind": "conn"}, {"failed": True}):
            yield views.domain_profile(base, store.Query(
                q2.t0, q2.t1, domain="example.com"), views.Filters.of(f),
                archive=True)
    q = store.Query(DAY1 - 3600, DAY1, CLIENT)
    for r in views_of(q):
        assert r["warnings"] == []
    r = views.complaint(base, CLIENT, at, 600)
    assert "conn_failed" in [f["code"] for f in r["findings"]]
    _ruin(base, after, kind)
    for r in views_of(q):
        (text,) = r["warnings"]
        assert after in text["en"] and after in text["fa"]
    # The complaint: no "nothing failed", with a row or without any.
    # (The index of an archived day knows that OTHER is not in it.)
    for ip, site in ((CLIENT, ""), (CLIENT, "example.com"),
                     (CLIENT, "example.org"), (OTHER, ""))[
                         :4 if kind == "hot" else 3]:
        r = views.complaint(base, ip, at, 600, site=site)
        assert [f["code"] for f in r["findings"]] == ["unread"]
        assert after in r["findings"][0]["text"]["en"]
        assert r["totals"]["dns"] == (ip == CLIENT)
    # The CSV: every row it has, and a line that says so.
    text = "".join(search.csv_lines(base, q)[0])
    assert len(_csv_rows(text)) == 1
    assert text.splitlines()[-1].startswith(f"# The log file of {after} could"
                                            " not be read")


def test_last_seen_beside_a_day_that_cannot_be_read(tmp_path):
    """The window is whole, but not the hours around it: said there, and
    the complaint does not fail."""
    from smartdns_dash.activity import views
    base = str(tmp_path)
    w = store.Writer(base)
    w.add_dns(DAY0 + 1200, OTHER, NAME, 1, 0, True)
    w.add_dns(DAY0 + 2 * 86400 + 600, OTHER, NAME, 1, 0, True)
    w.flush()
    w.close()
    at = DAY0 + 72000                    # the day after is read, not two on
    r = views.complaint(base, CLIENT, at, 600)
    assert [f["code"] for f in r["findings"]] == ["silent"]
    assert "warnings" not in r["around"]
    _ruin(base, store.day_of(DAY0 + 2 * 86400))
    r = views.complaint(base, CLIENT, at, 600)
    assert [f["code"] for f in r["findings"]] == ["silent"]
    assert "2026-12-07" in r["around"]["warnings"][0]["en"]


@pytest.mark.parametrize("by, code", [("1.9.4", "unread"), ("now", "silent")])
def test_a_damaged_day_before_matters_only_where_it_can_hold_something(
        tmp_path, by, code):
    """A day that keeps ends holds nothing of a window after it, and says so
    as long as its first page is there; one of 1.9.4 may."""
    from smartdns_dash.activity import views
    base = str(tmp_path)
    if by == "1.9.4":
        _as(base, DAY, "start")
    w = store.Writer(base)
    for i in range(300):
        w.add_conn(DAY0 + 3600 + i, f"198.51.100.{i % 250 + 1}",
                   f"n{i}.example.com", 1, 1, 1.0, 0, ended=True)
    w.flush()
    w.close()
    path = store.hot_path(base, DAY)
    db = sqlite3.connect(path)
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    page, = db.execute("SELECT rootpage FROM sqlite_master WHERE name = "
                       "'ip'").fetchone()
    size, = db.execute("PRAGMA page_size").fetchone()
    db.close()
    raw = bytearray(pathlib.Path(path).read_bytes())
    raw[(page - 1) * size:page * size] = b"Z" * size
    pathlib.Path(path).write_bytes(raw)
    r = views.complaint(base, "198.51.100.9", DAY1 + 3600, 600)
    assert [f["code"] for f in r["findings"]] == [code]


def test_an_archive_without_its_index_says_its_times_are_unsure(tmp_path):
    base = str(tmp_path)
    _logged(base, "1.9.4", [(T0, 600.0, 0)])
    store.archive_day(base, DAY)
    q = store.Query(DAY0, DAY1, CLIENT)
    assert search.search(base, q)["warnings"] == []
    pathlib.Path(store.index_path(base, DAY)).write_text("{")
    r = search.search(base, q)
    assert len(r["rows"]) == 1
    assert "index of the archived day" in r["warnings"][0]["en"]


def test_an_export_gives_out_the_day_before_a_damaged_one(tmp_path):
    base = str(tmp_path)
    w = store.Writer(base)
    for d in range(4):
        for i in range(40):
            w.add_dns(DAY0 + d * 86400 + 36000 + i * 60, CLIENT,
                      f"n{i}.example.com", 1, 0, True)
    w.flush()
    w.close()
    _ruin(base, store.day_of(DAY0 + 2 * 86400))
    out = []
    lines, count = search.csv_lines(base, store.Query(
        DAY0, DAY0 + 4 * 86400, CLIENT))
    with pytest.raises(sqlite3.DatabaseError):
        out.extend(lines)
    got = Counter(store.day_of(int(r[1])) for r in _csv_rows("".join(out)))
    assert got == {DAY: 40, store.day_of(DAY1): 40}
    assert count["rows"] == 80


def test_an_export_beside_a_damaged_day_is_noted_in_the_audit_log(
        seeded, monkeypatch):
    c = _login(_app(seeded), *ADMIN)
    beside = store.day_of(time.time() + 86400)
    w = store.Writer(seeded.activity_dir)
    w.add_dns(int(time.time()) + 86400, CLIENT, NAME, 1, 0, True)
    w.flush()
    w.close()
    _ruin(seeded.activity_dir, beside)
    got = c.post("/api/activity/export", headers=c.h, json={
        "range": "today", "ip": CLIENT})
    assert f"# The log file of {beside}" in got.text
    end = _audit(c)[0]
    assert end["outcome"] == "applied" and beside in end["detail"]


def test_a_damaged_today_is_not_an_empty_one(act_cfg):
    from smartdns_dash.activity import overview
    act_cfg.activity_enabled = True
    assert overview.Now(act_cfg).view()["warnings"] == []
    now = int(time.time())
    today = store.day_of(now)
    w = store.Writer(act_cfg.activity_dir)
    w.add_dns(now, CLIENT, NAME, 1, 0, True)
    w.flush()
    w.close()
    assert overview.Now(act_cfg).view()["warnings"] == []
    assert overview.header(act_cfg, now)["today"]["unread"] == ""
    _ruin(act_cfg.activity_dir, today)
    (text,) = overview.Now(act_cfg).view()["warnings"]
    assert today in text["en"] and today in text["fa"]
    got = overview.header(act_cfg, now)["today"]
    assert got["unread"] == today and got["basis"] == "local"


def _used(base, domain, t0, t1, archive=True, **f):
    from smartdns_dash.activity import views
    r = views.domain_profile(base, store.Query(t0, t1, domain=domain),
                             views.Filters.of(f), archive=archive)
    return ({e["ip"]: (e["n"], e["hours"], store.day_of(e["first"]))
             for e in r["ips"]},
            {(ts - DAY1) // 3600: c for ts, c in r["timeline"]}, r)


@pytest.mark.parametrize("archived", [False, True], ids=["fast", "archived"])
def test_a_connection_over_midnight_is_in_the_profile_of_its_start(
        tmp_path, archived):
    """In the day and the hour in which it began, as in the rows, and an
    address in two files for one hour is one address."""
    base = str(tmp_path)
    w = store.Writer(base)
    w.add_conn(DAY1 + 300, CLIENT, NAME, 1, 1, 900.0, 1, ended=True)
    w.add_conn(DAY1 - 60, CLIENT, NAME, 1, 1, 60.0, 0, ended=True)
    w.add_conn(DAY1 + 60, OTHER, NAME, 1, 1, 3 * 3600.0, 0, ended=True)
    w.add_dns(DAY1 + 7200, OTHER, NAME, 1, 0, True)
    # Longer than a day: two days before the one it ended on.
    w.add_conn(DAY1 + 90000, "198.51.100.9", NAME, 1, 1, 100000.0, 0,
               ended=True)
    w.flush()
    w.close()
    if archived:
        for day in sorted(store.days(base)):
            store.archive_day(base, day)
    for f in ({}, {"kind": "conn"}):
        ips, hours, _ = _used(base, "example.com", DAY0, DAY1, **f)
        assert ips == {CLIENT: (2, 1, DAY), OTHER: (1, 1, DAY)}
        assert hours == {-1: 1, -3: 1}
        both = _used(base, "example.com", DAY0, DAY1 + 2 * 86400, **f)
        assert both[0]["198.51.100.9"] == (1, 1, DAY)
        assert both[0][CLIENT] == (2, 1, DAY)
    ips, hours, _ = _used(base, "example.com", DAY1, DAY1 + 86400)
    assert ips == {OTHER: (1, 1, store.day_of(DAY1))} and hours == {2: 1}
    # The many-day list of the search says the same.
    got = search.search(base, store.Query(DAY0 - 86400, DAY1,
                                          domain="example.com"))["summary"]
    assert {e["ip"]: e["n"] for e in got} == {CLIENT: 2, OTHER: 1}
    # Failures only: the one that broke after midnight began before it.
    ips, _, _ = _used(base, "example.com", DAY0, DAY1, failed=True)
    assert set(ips) == {CLIENT}


def test_profiles_agree_with_the_rows_on_every_kind_of_day(tmp_path):
    """Three days of made-up connections, all of them, fast and archived:
    who, in which hours, against the rows of the same search."""
    rng = random.Random(195)
    base = str(tmp_path)
    w = store.Writer(base)
    for i in range(400):
        end = DAY0 + rng.randrange(3 * 86400)
        w.add_conn(end, f"198.51.100.{rng.randrange(6) + 1}",
                   f"{rng.choice('ab')}.example.com", 1, 1,
                   rng.choice((1, 600, 7200, 50000, 110000)) * rng.random(),
                   0, ended=True)
        if i % 100 == 0:
            w.flush()
    w.flush()
    w.close()
    ranges = [(DAY0 + a * 1800, DAY0 + b * 1800) for a, b in (
        (0, 48), (48, 96), (0, 144), (7, 55), (41, 89), (50, 52), (94, 142))]

    def check():
        for t0, t1 in ranges:
            t0, t1 = t0 // 3600 * 3600, (t1 + 1800) // 3600 * 3600
            for domain in ("example.com", "a.example.com"):
                q = store.Query(t0, t1, domain=domain)
                ends = Counter()
                hours = {}
                for r in search.rows(base, q):
                    ends[r["ip"]] += 1
                    hours.setdefault(r["t"] // 3600, set()).add(r["ip"])
                for f in ({}, {"kind": "conn"}):
                    ips, line, _ = _used(base, domain, t0, t1, **f)
                    # A fast day also knows of one that went on for more
                    # than a day after the range, and counts whole days.
                    assert set(ends) <= set(ips)
                    if f:
                        assert set(ends) == set(ips)
                        assert {k: v[0] for k, v in ips.items()} == ends
                        assert line == {h - DAY1 // 3600: len(s) for h, s in
                                        hours.items()}
                    if (t0, t1) == (DAY0, DAY0 + 3 * 86400):
                        assert {k: v[0] for k, v in ips.items()} == ends
                        assert {k: v[1] for k, v in ips.items()} == Counter(
                            ip for s in hours.values() for ip in s)
    check()
    store.archive_day(base, DAY)
    check()
    store.archive_day(base, store.day_of(DAY1))
    check()


def test_counts_of_whole_log_days_are_said_to_be_so(tmp_path, monkeypatch):
    base = str(tmp_path)
    w = store.Writer(base)
    w.add_dns(DAY0 + 7200, CLIENT, NAME, 1, 2, True)
    w.add_dns(DAY0 + 72000, CLIENT, NAME, 1, 0, True)
    w.flush()
    w.close()

    def notes(t0, t1, **f):
        return _used(base, NAME, t0, t1, **f)[2]["notes"]
    try:
        monkeypatch.setenv("TZ", "Asia/Tehran")
        time.tzset()
        (text,) = notes(DAY0 + 72000, DAY0 + 75600)
        assert "03:30" in text["en"] and "03:30" in text["fa"]
        assert notes(DAY0, DAY1) == []
        assert len(notes(DAY0 - 12600, DAY1 - 12600)) == 1   # a day there
        # Its rows are read: they are of the range.
        assert notes(DAY0 + 72000, DAY0 + 75600, kind="dns") == []
        # What is still to come is no part that is left out.
        monkeypatch.setattr(search.time, "time", lambda: DAY0 + 75000.0)
        assert notes(DAY0, DAY0 + 75060) == []
        store.archive_day(base, DAY)
        assert notes(DAY0 + 72000, DAY0 + 75600) == []
    finally:
        monkeypatch.undo()
        time.tzset()


def test_a_clock_set_back_stops_no_timer(act_cfg, deployment, log_line):
    """NTP after a start: an hour back. What comes is written and reported
    every minute by a clock that is never set."""
    wall, ticks = [T0 + 0.0], [100.0]

    class Steady(FakeCapture):
        def read(self, sink, wait_ms=500):
            ticks[0] += 1
            wall[0] += 1
            if ticks[0] == 200:
                wall[0] -= 3600
            self.queue = [(int(wall[0]), udp4(dns()))]
            return super().read(sink, wait_ms)
    c = coll.Collector(act_cfg, capture=Steady, clock=lambda: wall[0],
                       timer=lambda: ticks[0], where=HERE)
    said, logs = [], []
    write = c.write_status
    c.write_status = lambda: (said.append((ticks[0], wall[0])), write())
    c.read_log = lambda: logs.append(ticks[0])
    c.run(until=lambda: ticks[0] > 520)
    minutes = [100, 160, 220, 280, 340, 400, 460, 520]
    # Each minute, and once more as soon as the minute is in the files: with
    # a quick writer that is at the same tick.
    assert sorted({t for t, _ in said if t in minutes}) == minutes
    assert len(said) <= 2 * len(minutes) + 1
    assert len(logs) >= 400
    st = coll.read_status(act_cfg)
    assert st["written"]["dns"] > 0 and st["recent"]["s"] == 421
    assert _answers(act_cfg.activity_dir, DAY) == 421
    # By default the timer is not the wall clock.
    assert coll.Collector(act_cfg, capture=FakeCapture,
                          where=HERE).timer is time.monotonic


def test_a_heartbeat_in_the_future_is_late(act_cfg):
    from smartdns_dash.state import AppState
    now = time.time()
    store.ensure_dirs(act_cfg.activity_dir)
    for ahead, late in ((0, False), (50, False), (600, True)):
        coll.write_file(act_cfg, {"state": "recording", "pid": os.getpid(),
                                  "updated": now + ahead})
        found, tile, _ = _problems(act_cfg, now)
        assert ("late" in found) == late
        assert "seconds ago" not in tile["en"] and "-" not in tile["en"][:9]
        got = AppState(act_cfg)._activity_findings()
        assert [f.fingerprint for f in got] == (
            ["activity:collector"] if late else [])
    assert "10 minutes ahead" in found["late"]["text"]["en"]
    # The service was started before the clock was set back: a report of now
    # is not from before that.
    coll.write_file(act_cfg, {"state": "recording", "pid": os.getpid(),
                              "updated": now})
    st = AppState(act_cfg)
    st.collector_since = now + 3600
    assert st._activity_findings() == []


def test_a_recorder_that_never_reports_is_not_starting_for_good(
        act_cfg, monkeypatch, capsys):
    up = time.monotonic()
    monkeypatch.setattr(coll, "SERVICE", {
        "since": T0, "mono": up - 200, "ended": "could not use its folder"})
    found, tile, h = _problems(act_cfg)
    assert h["state"] == "starting" and found == {}
    coll.SERVICE["mono"] = up - 301
    found, tile, h = _problems(act_cfg)
    assert h["state"] == "stopped" and found["stopped"]["level"] == "bad"
    for lang in ("en", "fa"):
        assert "could not use its folder" in tile[lang]
        assert act_cfg.activity_dir in tile[lang]
        assert time.strftime("%Y-%m-%d %H:%M", time.localtime(T0)) \
            in tile[lang]
    assert "does not exist" in tile["en"]
    # Its folder cannot be made: a line, not a traceback, and a code of its
    # own for the service.
    pathlib.Path(act_cfg.activity_dir).write_text("a file is in the way")
    assert coll.main(act_cfg) == coll.EXIT_NO_FOLDER
    assert "cannot use" in capsys.readouterr().out


def test_a_file_that_goes_while_it_is_counted_is_nothing(act_cfg,
                                                         monkeypatch):
    """The other thread closes a day (its -wal goes), archives or deletes
    one between the look and the count."""
    from smartdns_dash.activity import control, overview
    base = act_cfg.activity_dir
    real = os.path.getsize
    gone = []

    def going(path, ends):
        if str(path).endswith(ends):
            gone.append(path)
            os.unlink(path)
        return real(path)
    pol = store.Policy(30, 183, max_gb=1.0)
    looks = (lambda: store.days(base), lambda: store.dir_bytes(base),
             lambda: store.disk(base, 85, pol),
             lambda: overview.header(act_cfg, T0),
             lambda: control.preview(act_cfg, pol, T0),
             lambda: store.housekeeping(base, T0, pol, 1 << 40),
             lambda: store._drop_hot(store.hot_path(base, DAY)))
    for ends in ("-wal", ".db"):
        for look in looks:
            w = store.Writer(base)
            w.add_dns(T0, CLIENT, NAME, 1, 0, True)
            w.flush()                       # the writer is open: a -wal
            gone.clear()
            monkeypatch.setattr(store.os.path, "getsize",
                                lambda p, ends=ends: going(p, ends))
            look()
            monkeypatch.undo()
            assert gone
            w.close()
            store.delete_day(base, DAY)


def test_a_day_archived_or_deleted_after_it_was_listed(tmp_path,
                                                       monkeypatch):
    from smartdns_dash.activity import views
    base = str(tmp_path)
    w = store.Writer(base)
    w.add_dns(T0, CLIENT, NAME, 1, 0, True)
    w.flush()
    w.close()
    listed = store.days(base)
    monkeypatch.setattr(store, "days", lambda b: listed)
    q = {"ip": CLIENT}, {"domain": NAME}

    def look():
        a = search.search(base, store.Query(DAY0, DAY1, **q[0]))
        b = search.search(base, store.Query(DAY0 - 86400, DAY1, **q[1]))
        c = views.domain_profile(base, store.Query(DAY0, DAY1, **q[1]))
        return [(len(a["rows"]), a["warnings"]),
                (len(b["summary"]), b["warnings"]),
                (len(c["ips"]), c["warnings"])]
    assert look() == [(1, [])] * 3
    store.archive_day(base, DAY)
    assert look() == [(1, [])] * 3
    store.delete_day(base, DAY)
    for n, said in look():
        assert n == 0 and DAY in said[0]["en"]


# --------------------------------------------------------------------------
# 1.9.6: when old days are archived, and by which clock
# --------------------------------------------------------------------------

def _busy_days(base, now, ages, quiet):
    """Fast days with rows in every hour of the server's clock, fewest in
    the hour `quiet`."""
    w = store.Writer(base)
    for age in ages:
        first = store._utc_midnight(store.day_of(now - age * 86400))
        for h in range(24):
            ts = first + h * 3600
            n = 1 if time.localtime(ts).tm_hour == quiet else 5
            for i in range(n):
                w.add_dns(ts, CLIENT, f"n{i}.example.com", 1, 0, True)
    w.flush()
    w.close()
    store.Clock(base).now(now)


def _kinds_of(base):
    return [e["kind"] for _, e in sorted(store.days(base).items())]


def _local_hour(day_ts, hour):
    """A moment of that day (UTC) at which the server's clock says `hour`."""
    first = store._utc_midnight(store.day_of(day_ts))
    return next(first + h * 3600 + 600 for h in range(24)
                if time.localtime(first + h * 3600 + 600).tm_hour == hour)


def test_an_old_day_is_archived_at_the_quietest_hour(tmp_path):
    base = str(tmp_path)
    pol = store.Policy(3, 100)
    _busy_days(base, T0, range(1, 5), quiet=14)
    for hour in (4, 13, 15, 14):
        now = _local_hour(T0, hour)
        pace = store.Pace()
        done = store.housekeeping(base, now, pol, 0, pace=pace,
                                  clock=store.Clock(base))
        assert [d["action"] for d in done] == ["archived"] * (hour == 14)
        assert not pace.more
    assert _kinds_of(base) == ["archive", "hot", "hot", "hot"]


def test_until_a_whole_day_is_known_the_quiet_hour_is_four(tmp_path):
    base = str(tmp_path)
    today = store.day_of(T0)
    assert store.quiet_hour(base, store.days(base), today) == 4
    # The day recording began has no rows before that: they say nothing.
    _busy_days(base, T0, (1,), quiet=9)
    assert store.quiet_hour(base, store.days(base), today) == 4
    _busy_days(base, T0, (2,), quiet=9)
    assert store.quiet_hour(base, store.days(base), today) == 9


def test_no_day_stays_fast_for_ever(tmp_path):
    """The server is never on at its quiet hour: two days late, it goes."""
    base = str(tmp_path)
    _busy_days(base, T0, range(1, 5), quiet=4)
    pol, clock = store.Policy(3, 100), store.Clock(base)
    at = _local_hour(T0, 12)
    for later, want in ((0, "hot"), (1, "hot"), (2, "archive")):
        clock.timer = lambda later=later: later * 86400.0
        store.housekeeping(base, at + later * 86400, pol, 0,
                           pace=store.Pace(), clock=clock)
        assert _kinds_of(base)[0] == want


def test_many_waiting_days_go_one_after_the_other_with_pauses(act_cfg,
                                                              monkeypatch):
    """Fewer fast days were asked for: not all at once, and not one a day."""
    base, now = act_cfg.activity_dir, _local_hour(T0, 12)
    act_cfg.activity_hot_days = 2
    _busy_days(base, now, range(1, 12), quiet=4)
    c = _recorder(act_cfg, now)
    # Its clock stands still from the asking for a day to be archived until
    # that is done, however long this machine takes to do it.
    read, ask, hour, idle = c.cap.read, c.ask, c.hour, threading.Event()

    def asked(what):
        if what == "hour":
            idle.clear()
        ask(what)

    def worked():
        try:
            hour()
        finally:
            idle.set()

    def ticked(*a, **kw):
        assert idle.wait(60)
        return read(*a, **kw)
    c.ask, c.hour, c.cap.read = asked, worked, ticked
    at = []
    real = store.archive_day
    monkeypatch.setattr(store, "archive_day", lambda b, day, *a: (
        at.append((day, c.timer())), real(b, day, *a))[1])
    c.run(until=lambda: c.cap.t > now + 3500)
    days = [d for d, _ in at]
    # Those three days late or more go at once; the others wait their hour.
    assert days == sorted(days) and len(days) == 7
    times = [t for _, t in at]
    assert all(b - a >= store.Pace.STEADY_S - 5 for a, b in zip(
        times, times[1:], strict=False))
    assert times[-1] - times[0] < 3600


def test_a_full_disk_or_the_limit_does_not_wait_for_the_hour(tmp_path):
    now, today = _local_hour(T0, 12), store.day_of(T0)

    def done(name, limit=False, **pace):
        base = str(tmp_path / name)
        _busy_days(base, T0, range(1, 6), quiet=4)
        first, *_ = sorted(store.days(base))
        store.archive_day(base, first)
        assert store.quiet_hour(base, store.days(base), today) == 4
        gb = (store.dir_bytes(base) - 100) / store.GB if limit else 0
        return [(d["action"], d["why"]) for d in store.housekeeping(
            base, now, store.Policy(3, 100, max_gb=gb), 0,
            pace=store.Pace(**pace), clock=store.Clock(base))]
    old = [("archived", "older than the fast days")]
    assert done("1") == []
    assert done("2", need=True) == old
    # It is enough: no archived day is deleted for one that only waits.
    assert done("3", limit=True) == old


def test_a_clock_set_far_ahead_deletes_nothing(act_cfg):
    base, now = act_cfg.activity_dir, T0
    _old_days(base, now, (50, 40, 1))
    act_cfg.activity_keep_days, act_cfg.activity_hot_days = 60, 45
    ahead = [0.0]
    c = _recorder(act_cfg, now)
    clock = c.clock
    c.clock = lambda: clock() + ahead[0]
    c.timer = clock                             # never set
    c.hour()
    had = {d: e["kind"] for d, e in store.days(base).items()}
    ahead[0] = 400 * 86400
    for _ in range(3):
        type(c.cap).t += 3600
        c.hour()
        assert {d: e["kind"] for d, e in store.days(base).items()} == had
    c.write_status()
    found, tile, _ = _problems(act_cfg, c.clock())
    assert found["clock"]["level"] == "warn"
    assert "400 days" in found["clock"]["text"]["en"] and "clock" in tile["en"]
    # Tomorrow it is believed: new settings still ask for the server's name.
    from smartdns_dash.activity import control
    pol = store.Policy.of(act_cfg)
    assert control.preview(act_cfg, pol, c.clock())["needs_confirm"]
    # Put right: nothing happened, and nothing is said.
    ahead[0] = 0
    type(c.cap).t += 3600
    c.hour()
    c.write_status()
    assert {d: e["kind"] for d, e in store.days(base).items()} == had
    assert "clock" not in _problems(act_cfg, c.clock())[0]


def test_time_goes_on_while_the_clock_is_not_believed(tmp_path):
    """Days still get too old at the pace of the real time meanwhile."""
    t = [0.0]
    clock = store.Clock(str(tmp_path), lambda: t[0])
    ahead, hour = [0], 3600

    def after(hours):
        t[0] += hours * hour
        wall = T0 + t[0] + ahead[0]
        got = clock.now(wall)
        assert clock.look(wall) == got
        return got - T0 - t[0]              # against the time that passed
    assert clock.now(T0) == T0
    assert after(1) == 0
    ahead[0] = 90 * 86400
    assert [after(h) for h in (1, 12, 11)] == [0, 0, 0]
    # Another jump begins the day of waiting again, also half an hour's.
    ahead[0] += 1800
    assert [after(h) for h in (1, 12, 11)] == [0, 0, 0]
    assert after(1) == ahead[0]             # as the history: believed
    # Set back it is right at once; a few minutes are no jump.
    ahead[0] = 0
    assert after(1) == 0
    ahead[0] = 300
    assert after(1) == 300


@pytest.mark.parametrize("known", [True, False])
def test_a_server_that_was_off_for_months_deletes_again_after_days(tmp_path,
                                                                  known):
    """`known`: 1.9.6 ran before; else only the days' names tell."""
    base = str(tmp_path)
    _old_days(base, T0, (150, 20, 0))
    if not known:
        os.unlink(os.path.join(base, store.Clock.FILE))
    pol = store.Policy(30, 183)
    back = T0 + 90 * 86400
    # At once it would be both: too old by its own clock.
    assert len([d for d in store.days(base)
                if store._utc_midnight(d) < back - 183 * 86400]) == 1
    hours = 0
    while len(store.days(base)) == 3:
        # A new process every ten hours, and the clock goes on.
        if hours % 10 == 0:
            t = [0.0]
            clock = store.Clock(base, lambda t=t: t[0])
        store.housekeeping(base, back + hours * 3600, pol, 0,
                           pace=store.Pace(), clock=clock)
        t[0] += 3600
        hours += 1
        assert hours < 100
    assert 24 <= hours <= 30


# --------------------------------------------------------------------------
# 1.9.6: small findings
# --------------------------------------------------------------------------

def test_no_site_name_lists_the_rows_without_one(seeded):
    base, now = seeded.activity_dir, int(time.time())
    w = store.Writer(base)
    w.add_conn(now - 60, CLIENT, "", 1, 1, 0.1, 2)
    w.add_conn(now - 60, CLIENT, "named.example.com", 1, 1, 0.1, 0)
    w.flush()
    w.close()
    with _app(seeded) as c:
        _login(c, *LOGS)
        body = {"ip": CLIENT, "range": "today"}
        prof = _search(c, view="ip", **body)["result"]
        none, = [n for n in prof["names"] if n["name"] == "(no SNI)"]
        res = _search(c, view="rows", domain="", filters={"no_name": True},
                      **body)["result"]
        assert [r["name"] for r in res["rows"]] == [""] * none["conn"]
        assert res["total"] == none["conn"] + none["dns"] >= 1
        out = c.post("/api/activity/export", headers=c.h, json={
            "view": "rows", "filters": {"no_name": True}, **body}).text
        assert "named.example.com" not in out
        assert len([x for x in out.splitlines() if ",conn," in x]) == \
            none["conn"]
    with _app(seeded) as c:
        _login(c, *ADMIN)
        assert any("without a name" in e["detail"] for e in _audit(c))


@pytest.mark.parametrize("ip", [CLIENT, ""])
def test_no_row_is_on_two_pages_when_an_hour_is_merged_between(tmp_path,
                                                               monkeypatch,
                                                               ip):
    """A minute written in two parts is one row, before the hour is merged
    and after; and one whose count grows is not a new one."""
    base = str(tmp_path)
    monkeypatch.setattr(search, "PAGE", 3)
    monkeypatch.setattr(search.Paging.page, "__defaults__", (3,))
    w = store.Writer(base)

    def add(part):
        for i in range(8):
            for _ in range(part + i % 2):
                w.add_dns(T0 + i, CLIENT, f"n{i}.example.com", 1, 0, True)
        w.flush()
    add(2)
    add(1)
    q = store.Query(T0 - 60, T0 + 60, ip)

    def names(res):
        return [(r["name"], r["count"]) for r in res["rows"]]
    want = [(f"n{i}.example.com", 3 + 2 * (i % 2)) for i in range(8)]
    one = search.search(base, q)
    assert names(one) == want[:3] and one["total"] == 8
    w.compact(T0 // 3600 + 1)
    two = search.search(base, q, search.Paging.of(one["next"]))
    assert names(two) == want[3:6]
    add(1)
    three = search.search(base, q, search.Paging.of(two["next"]))
    assert [n for n, _ in names(three)] == ["n6.example.com",
                                            "n7.example.com"]
    w.close()


def test_a_day_read_in_parts_is_not_sorted_first(tmp_path):
    """The parts of an hour come together from the index: no second copy of
    a day's rows is made to put them in order."""
    base = str(tmp_path)
    _fill(base, T0, n_ips=3)
    plans = []
    hd = store.HotDay(store.hot_path(base, DAY), DAY)
    db = hd.db

    class Db:
        def execute(self, sql, args=()):
            if sql.startswith("SELECT ip, hour, rows"):
                plans.extend(r[3] for r in db.execute(
                    "EXPLAIN QUERY PLAN " + sql, args))
            return db.execute(sql, args)
    hd.db = Db()
    for ip in ("", CLIENT):
        list(hd.rows(store.Query(T0 - 3600, T0 + 3600, ip)))
    assert plans and not any("TEMP" in p for p in plans)
    db.close()


def test_today_says_that_yesterday_was_archived_early(tmp_path, monkeypatch):
    from smartdns_dash.activity import overview
    monkeypatch.setenv("TZ", "Asia/Tehran")
    time.tzset()
    try:
        base = str(tmp_path)
        now = store._utc_midnight(DAY) + 6 * 3600
        w = store.Writer(base)
        for t in (now - 7 * 3600, now):
            w.add_dns(t, CLIENT, "a.example.com", 1, 0, True)
        w.flush()
        w.close()
        got = overview.today_counts(base, store.days(base), now)
        assert (got["basis"], got["answers"]) == ("local", 2)
        store.archive_day(base, store.day_of(now - 86400))
        got = overview.today_counts(base, store.days(base), now)
        assert (got["basis"], got["why"], got["answers"]) == (
            "log", "archived", 1)
    finally:
        monkeypatch.undo()
        time.tzset()


def test_the_health_tile_without_a_limit_or_a_whole_day(act_cfg):
    base, now = act_cfg.activity_dir, time.time()
    act_cfg.activity_max_gb = act_cfg.activity_max_share = 0
    _fill(base, int(now), n_ips=3)
    c = coll.Collector(act_cfg, capture=FakeCapture, where=HERE)
    c.write_status()
    for days in (0, 1):
        if days:
            _fill(base, int(now) - 86400, n_ips=3)
        _, tile, _ = _problems(act_cfg, now)
        for lang, none in (("en", "None"), ("fa", "None")):
            assert none not in tile[lang]
        assert " of " not in tile["en"] and "0 B" not in tile["en"]
        assert ("about 183 days kept" in tile["en"]) is bool(days), tile
        assert ("after the first whole day" in tile["en"]) is not bool(days)


def test_nothing_waits_while_the_logs_accounts_password_is_typed(
        deployment, monkeypatch):
    """An update, or a change in the panel, could not start until somebody
    had typed it."""
    from smartdns_dash import identity, oplock, user_cli
    from smartdns_dash.__main__ import main
    monkeypatch.setattr(identity, "service_active", lambda: False)
    held = []
    real = oplock.held

    def noted(*a, **k):
        held.append(1)
        return real(*a, **k)
    monkeypatch.setattr(oplock, "held", noted)
    monkeypatch.setattr(user_cli, "read_password", lambda *a: (
        held.append("typed"), LOGS_PASSWORD)[1])
    assert main(["-c", deployment.config, "logs-account", "set"]) == 0
    assert held == ["typed", 1]


def _page_pattern(name: str) -> re.Pattern:
    """A pattern of static/app.js, `new RegExp(` of one or more strings."""
    js = (pathlib.Path(store.__file__).parents[1] / "static" / "app.js"
          ).read_text(encoding="utf-8")
    at = re.search(r"const AT = '(.*)';", js)[1]
    made = re.search(rf"const {name} = new RegExp\((.*?)\);\n", js, re.S)[1]
    parts = [a or b for a, b in re.findall(r"`([^`]*)`|'([^']*)'", made)]
    return re.compile("".join(parts).replace("${AT}", at).replace(
        "\\\\", "\\"))


def test_the_page_reads_every_search_and_export_the_server_writes_down(seeded):
    """Changes says them as sentences: a word more here, unknown there, and
    the row falls back to the machine text."""
    query, complaint = _page_pattern("LOG_QUERY"), _page_pattern(
        "LOG_COMPLAINT")
    asked = [
        {"view": "ip", "ip": CLIENT}, {"view": "domain", "domain": NAME},
        {"view": "domain", "domain": NAME, "archive": True},
        {"view": "slice", "range": "1h"},
        {"view": "slice", "range": "1h", "domain": NAME},
        {"view": "rows", "ip": CLIENT, "domain": NAME},
        {"view": "rows", "ip": CLIENT, "offset": 1}]
    kinds = [{}, *({k: v} for k, v in (
        ("kind", "dns"), ("kind", "conn"), ("side", "ours"),
        ("side", "upstream"), ("failed", True), ("no_name", True))),
        {"kind": "conn", "side": "ours", "failed": True, "no_name": True}]
    now = time.strftime("%Y-%m-%dT%H:%M")
    with _app(seeded) as c:
        _login(c, *ADMIN)
        for body in asked:
            for f in kinds:
                _search(c, **body, filters=f)
        for w in views.COMPLAINT_WINDOWS:
            for site in ({}, {"site": NAME}):
                _search(c, view="complaint", ip=CLIENT, at=now, window=w,
                        **site)
        for f in kinds:
            c.post("/api/activity/export", headers=c.h,
                   json={"ip": CLIENT, "filters": f})
        rows = c.get("/api/audit?limit=1000").json()["entries"]
    seen = [r for r in rows if r["action"] in ("logs:search", "logs:export")]
    assert len(seen) >= len(asked) * len(kinds) + 6 + 2 * len(kinds)
    for r in seen:
        assert query.match(r["target"]) or complaint.match(r["target"]), r
        if r["action"] == "logs:search":
            assert r["detail"] == "search " + r["target"]
    # Every filter views.Filters knows was among them.
    words = " ".join(r["target"] for r in seen)
    for word in ("failed-only", "without a name", "with archive",
                 "rows from", "site="):
        assert word in words


def test_a_refusal_in_fixed_words_comes_in_both_languages(seeded):
    with _app(seeded) as c:
        _login(c, *ADMIN)
        c.post("/api/domains/apply", headers=c.h,
               json={"token": "gone", "confirm": "x"})
        row = c.get("/api/audit").json()["entries"][0]
        assert row["detail"] == i18n.PLAN_EXPIRED["en"]
        assert row["detail_fa"] == i18n.PLAN_EXPIRED["fa"]
        login = next(r for r in c.get("/api/audit").json()["entries"]
                     if r["action"] == "login")
        assert "detail_fa" not in login
    two = i18n.PLAN_EXPIRED["en"] + " | " + i18n.PLAN_OTHER_ROUTE["en"]
    assert i18n.other_words(two).count(" | ") == 1
    assert i18n.other_words(two + " | dns-02 did not answer") == ""


@pytest.mark.parametrize("ago", [(40, 41), (3, 4)])
def test_an_old_gap_in_the_log_is_no_jump_of_the_clock(act_cfg, ago):
    """The first start of 1.9.6 on a log with days missing, long ago or
    lately: nothing waits, and nothing is said."""
    base, now = act_cfg.activity_dir, time.time()
    for n in range(0, 46):
        if n not in ago:
            _fill(base, int(now) - 86400 * n, n_ips=1)
    c = coll.Collector(act_cfg, capture=FakeCapture, where=HERE)
    c.hour()
    c.write_status()
    assert "clock" not in _problems(act_cfg, now)[0]
    assert store.Clock(base).look(now) == now
    # Nor of a day that a clock long put right has left behind.
    os.unlink(os.path.join(base, store.Clock.FILE))
    _fill(base, int(now) + 86400 * 400, n_ips=1)
    assert store.Clock(base).now(now, store.days(base)) == now


def test_a_first_look_after_a_long_time_off_is_no_news(act_cfg):
    """It waits its day all the same; a jump after that is news."""
    base, now = act_cfg.activity_dir, time.time()
    for n in (60, 50, 40):
        _fill(base, int(now) - 86400 * n, n_ips=1)
    act_cfg.activity_keep_days = 30
    act_cfg.activity_hot_days = 10
    clock = store.Clock(base, lambda: t[0])
    t = [0.0]
    store.housekeeping(base, now, store.Policy.of(act_cfg), 0,
                       pace=store.Pace(), clock=clock)
    assert store.Clock(base).look(now) < now - 30 * 86400
    assert "clock" not in _problems(act_cfg, now)[0]
    t[0] = 60
    assert clock.now(now + 60 + 90 * 86400) < now
    assert "clock" in _problems(act_cfg, now + 60 + 90 * 86400)[0]


@pytest.fixture
def in_utc(monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_the_rows_view_says_until_when_the_log_is_written(in_utc, seeded):
    # In UTC: the log begins with a UTC day. East of it "today" is a part of
    # that day for the first hours after midnight, and rightly has no note.
    now = time.time()
    st = {"state": "recording", "updated": now, "pid": os.getpid(),
          "started": now - 900, "written_until": now - 40}
    seeded.activity_enabled = True
    coll.write_file(seeded, st)
    with _app(seeded) as c:
        _login(c, *LOGS)
        for body in ({"view": "rows", "ip": CLIENT, "range": "today"},
                     {"view": "slice", "range": "1h"}):
            notes = _search(c, **body)["result"]["notes"]
            # And that this log is two minutes old.
            assert ["not in the log yet" in n["en"] for n in notes] == [
                False, True]
            assert "The log begins at" in notes[0]["en"]
        res = _search(c, view="rows", ip=CLIENT, range="yesterday")["result"]
        assert not any("not in the log yet" in n["en"] for n in res["notes"])
        at = time.strftime("%Y-%m-%dT%H:%M", time.localtime(now))
        res = _search(c, view="complaint", ip="192.0.2.99", at=at)["result"]
        assert {f["code"] for f in res["findings"]} == {"gap"}
