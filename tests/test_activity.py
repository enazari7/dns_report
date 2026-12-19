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
import struct
import time

import pytest

from smartdns_dash import auth, settings
from smartdns_dash.activity import capture as cap
from smartdns_dash.activity import collector as coll
from smartdns_dash.activity import search, store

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
    assert seen == (1 << 14, 6 + 3)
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
    w = store.Writer(base)
    for i in range(n_ips):
        ip = f"198.51.100.{i + 1}"
        w.add_dns(day_ts + i, ip, f"s{i % 5}.example.com", 1, 0, i % 2 == 0)
        w.add_conn(day_ts + i, ip, f"s{i % 5}.example.com", 10, 20, 0.5, 0)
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
    done = store.housekeeping(base, now, hot_days=30, keep_days=183)
    assert sorted(d["action"] for d in done) == ["archived", "deleted"]
    kinds = {d: e["kind"] for d, e in store.days(base).items()}
    assert kinds == {store.day_of(now - 86400 * 40): "archive",
                     store.day_of(now - 86400 * 2): "hot"}


def test_the_disk_cap_stops_recording_and_warns_before(tmp_path, monkeypatch):
    class St:
        f_frsize, f_blocks = 4096, 1000
        f_bavail = 100                       # 90% used
    monkeypatch.setattr(store.os, "statvfs", lambda p: St)
    assert store.disk(str(tmp_path), 85, 0)["capped"] is True
    d = store.disk(str(tmp_path), 95, 0)
    assert d["capped"] is False and d["warn"] is True
    St.f_bavail = 500                        # 50% used
    assert store.disk(str(tmp_path), 85, 0)["warn"] is False
    (tmp_path / "x").write_bytes(b"x" * 2000)
    assert store.disk(str(tmp_path), 99, 1e-6)["capped"] is True


# --------------------------------------------------------------------------
# the collector
# --------------------------------------------------------------------------

class FakeCapture:
    def __init__(self, ours):
        self.ours = ours
        self.queue = []
        self.packets = 0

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
        pass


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
    c = coll.Collector(act_cfg, capture=FakeCapture)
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
    c = coll.Collector(act_cfg, capture=FakeCapture)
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
    now = int(time.time())
    w = store.Writer(act_cfg.activity_dir)
    w.add_dns(now - 120, CLIENT, "game.example.com", 1, 0, True)
    w.add_dns(now - 60, OTHER, "game.example.com", 1, 0, True)
    w.add_conn(now - 50, CLIENT, "game.example.com", 9000, 800, 3.0, 0)
    w.flush()
    w.close()
    return act_cfg


def test_the_logs_account_sees_the_activity_log_and_nothing_else(seeded):
    with _app(seeded) as c:
        _login(c, "logs", LOGS_PASSWORD)
        page = c.get("/").text
        assert "activity.js" in page and 'id="tab-allow"' not in page
        assert "app.js" not in page
        for path in ("/api/status", "/api/overview", "/api/domains",
                     "/api/feed", "/api/audit", "/api/settings",
                     "/api/backups", "/api/events"):
            assert c.get(path).status_code == 403, path
        r = c.post("/api/domains/preview", headers=c.h,
                   json={"action": "add", "domain": "x.example.com"})
        assert r.status_code == 403
        assert c.get("/api/activity/status").status_code == 200
        # A session of this account is short.
        token = next(v for k, v in c.cookies.items())
        exp = auth.read_token(seeded.secret_key, token)["exp"]
        assert exp - time.time() < 2 * 3600 + 5


@pytest.mark.parametrize("user, password", [
    ("admin", "correct horse battery staple"),
    ("viewer", "read only account password")])
def test_the_operator_and_the_viewer_cannot_see_it(seeded, user, password):
    with _app(seeded) as c:
        _login(c, user, password)
        assert c.get("/api/activity/status").status_code == 403
        r = c.post("/api/activity/search", headers=c.h, json={"ip": CLIENT})
        assert r.status_code == 403
        r = c.post("/api/activity/export", headers=c.h, json={"ip": CLIENT})
        assert r.status_code == 403
        refused = [e for e in _audit(c) if e["action"] == "activity"]
        assert refused and all(e["outcome"] == "refused" for e in refused)
        assert "activity.js" not in c.get("/").text


def test_every_search_and_export_is_in_the_audit_log(seeded):
    with _app(seeded) as c:
        _login(c, "logs", LOGS_PASSWORD)
        j = c.post("/api/activity/search", headers=c.h,
                   json={"ip": CLIENT}).json()
        for _ in range(100):
            if j["done"]:
                break
            time.sleep(0.05)
            j = c.get(f"/api/activity/jobs/{j['id']}").json()
        assert j["done"] and j["result"]["total"] == 2
        assert {r["kind"] for r in j["result"]["rows"]} == {"dns", "conn"}
        j = c.post("/api/activity/search", headers=c.h,
                   json={"domain": "example.com"}).json()
        while not j["done"]:
            time.sleep(0.05)
            j = c.get(f"/api/activity/jobs/{j['id']}").json()
        assert {e["ip"] for e in j["result"]["summary"]} == {CLIENT, OTHER}
        r = c.post("/api/activity/export", headers=c.h, json={"ip": CLIENT})
        assert r.status_code == 200
        text = r.text
        assert text.startswith("# An address is not a person")
        rows = [x for x in csv.reader(io.StringIO(text))
                if x and not x[0].startswith("#")]
        assert rows[0][:3] == ["when", "time", "ip"] and len(rows) == 3
        log = _audit(c)
        searches = [e for e in log if e["action"] == "activity:search"]
        assert len(searches) == 2 and all(e["actor"] == "logs"
                                          for e in searches)
        assert any(f"ip={CLIENT}" in e["target"] for e in searches)
        assert any("domain=example.com" in e["target"] for e in searches)
        export = next(e for e in log if e["action"] == "activity:export")
        assert "2 rows" in export["detail"]


def test_a_search_needs_csrf_and_a_sane_query(seeded):
    with _app(seeded) as c:
        _login(c, "logs", LOGS_PASSWORD)
        assert c.post("/api/activity/search",
                      json={"ip": CLIENT}).status_code == 403
        for body in ({"ip": "not an address"}, {"domain": "a b"},
                     {"from": "2026-12-05 10:00", "to": "2026-12-05 17:00"},
                     {"ip": CLIENT, "from": "yesterday"},
                     {"ip": CLIENT, "from": "2026-12-05 10:00",
                      "to": "2026-12-05 09:00"}):
            r = c.post("/api/activity/search", headers=c.h, json=body)
            assert r.status_code == 400, body


def test_one_account_cannot_follow_another_ones_search(seeded):
    with _app(seeded) as a, _app(seeded) as b:
        _login(a, "logs", LOGS_PASSWORD)
        _login(b, "logs", LOGS_PASSWORD)
        j = a.post("/api/activity/search", headers=a.h,
                   json={"ip": CLIENT}).json()
        assert b.get(f"/api/activity/jobs/{j['id']}").status_code == 404


# --------------------------------------------------------------------------
# the command line and the config
# --------------------------------------------------------------------------

def test_the_logs_account_is_made_from_the_command_line(deployment, tmp_path,
                                                        monkeypatch):
    from smartdns_dash import identity
    from smartdns_dash.__main__ import main
    monkeypatch.setattr(identity, "service_active", lambda: False)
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
