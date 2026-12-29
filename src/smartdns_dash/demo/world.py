"""The simulated traffic behind the demo.

One `World` plays both sides of the box. A client looks a name up (a row in the
dnsdist ring) and, if the name is on the allow-list, connects through sniproxy
(a line in the access log). A name that is not listed only ever produces the
lookup, with an upstream server in the row, which is what makes it show up as
unproxied.

Like the real services, the world reads its allow-list from the *generated*
file and only when restarted. Editing domains.txt alone changes nothing.
"""

from __future__ import annotations

import json
import math
import os
import random
import socket
import sqlite3
import threading
import time
from array import array
from collections import deque

from ..sources import domains as dom

SPOOF_IP = "203.0.113.7"
LOCAL_IP = "192.0.2.10"
UPSTREAMS = ("192.0.2.53", "192.0.2.54")
# What each site says this server's address is
EXIT_IPS = {"api.ipify.org": "198.51.100.40", "icanhazip.com": "198.51.100.40",
            "ifconfig.me": "198.51.100.41"}

# (hostname, weight, typical bytes from the origin)
HOSTS: list[tuple[str, int, int]] = [
    ("lobby-service-prod.ol.epicgames.com", 9, 24_000),
    ("fngw-mcp-gc-livefn.ol.epicgames.com", 8, 60_000),
    ("epicgames-download1.akamaized.net", 5, 4_000_000),
    ("west-tdm.codmwest.com", 9, 12_000),
    ("sg.msdkfaas.com", 6, 4_400),
    ("cdn.codmwest.com", 4, 600_000),
    ("api.steampowered.com", 6, 15_000),
    ("cache1-demo.steamcontent.com", 5, 6_000_000),
    ("auth.api.sonyentertainmentnetwork.com", 5, 9_000),
    ("gs2.ww.prod.dl.playstation.net", 4, 8_000_000),
    ("title.mgt.xboxlive.com", 5, 11_000),
    ("gs.clashofclans.com", 6, 7_000),
    ("api.clashofclans.com", 3, 400_000),
    ("eu.battle.net", 3, 14_000),
]

# Looked up by the same clients but not on the starting allow-list.
UNLISTED: list[tuple[str, int, int]] = [
    ("store.steampowered.com", 5, 400_000),
    ("client-update.fastly.steamstatic.com", 4, 2_500_000),
    ("game.brawlstars.com", 5, 8_000),
    ("clientsettingscdn.roblox.com", 4, 20_000),
    ("auth.riotgames.com", 3, 12_000),
    ("www.gstatic.com", 6, 30_000),
    ("connectivitycheck.gstatic.com", 4, 500),
    ("telemetry-in.battle.net", 2, 900),
]

DOMAINS_TXT = """\
# Smart DNS allow-list (demo). One domain suffix per line.

# @group fortnite
ol.epicgames.com
epicgames-download1.akamaized.net
# @endgroup

# @group codm
west-tdm.codmwest.com   # tdm matchmaking
cdn.codmwest.com
sg.msdkfaas.com
# DISABLED via dashboard 2026-01-12 21:04:10 - UDP voice breaks | west-gvoice.codmwest.com
# @endgroup

# @group steam
api.steampowered.com
steamcontent.com
# @endgroup

# @group playstation
auth.api.sonyentertainmentnetwork.com
gs2.ww.prod.dl.playstation.net
# @endgroup

# @group clash
gs.clashofclans.com
api.clashofclans.com   # api
# @endgroup

# @group roblox
setup.rbxcdn.com
# DISABLED via dashboard 2026-01-20 09:31:55 - reachable directly | clientsettingscdn.roblox.com
# DISABLED via dashboard 2026-01-20 09:31:55 - reachable directly | assetdelivery.roblox.com
# @endgroup

title.mgt.xboxlive.com
eu.battle.net
"""

RING_ROWS = 10_000           # what dnsdist keeps by default
RING_FILE_BYTES = 4_000_000
LOG_ROTATE_BYTES = 20_000_000
NORMAL_FAILURES = 0.05
TROUBLE_FAILURES = 0.45
# Beside them, connections that a browser opened and never used.
NEVER_USED = 0.04


# The addresses of the servers in the pretend network are nobody's client:
# the read-only account would see such a client as "•••". The other server
# (stubs.PEER_HOST) is above them.
CLIENTS = [ip for ip in (f"192.0.2.{n}" for n in range(2, 253))
           if ip not in (LOCAL_IP, *UPSTREAMS, "192.0.2.80")]


def client_ip(i: int) -> str:
    """Documentation addresses (RFC 5737): a screenshot shows nothing
    real."""
    if i < len(CLIENTS):
        return CLIENTS[i]
    return f"198.51.100.{i % 250 + 2}"


def origin_ip(host: str) -> str:
    """A stable made-up address for a hostname."""
    return f"198.51.100.{sum(host.encode()) % 250 + 2}"


def read_generated(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            return [line.strip() for line in fh if line.strip()]
    except OSError:
        return []


class World(threading.Thread):
    """Writes traffic until stopped. `rate` is access-log lines per second."""

    def __init__(self, paths: dict[str, str], clients: int = 12,
                 rate: float = 8.0, trouble: bool = False,
                 seed: int | None = None):
        super().__init__(name="demo-world", daemon=True)
        self.paths = paths
        self.clients = max(1, min(int(clients), 60_000))
        self.rate = max(0.0, float(rate))
        self.failures = TROUBLE_FAILURES if trouble else NORMAL_FAILURES
        self.rng = random.Random(seed)
        self.allowed: list[str] = []
        self.ring: deque[str] = deque(maxlen=RING_ROWS)
        self._unflushed = 0
        self._halt = threading.Event()
        self.reload()

    def reload(self) -> None:
        """What a service restart does."""
        self.allowed = read_generated(self.paths["generated"])

    def listed(self, host: str) -> bool:
        return any(dom.matches(host, s) for s in self.allowed)

    # -- one connection ------------------------------------------------
    def access_line(self, ts: float, client: str, host: str, size: int,
                    port: int = 443) -> str:
        rng = self.rng
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
        head = (f"{stamp} {client}:{rng.randint(20000, 60999)} -> "
                f"{LOCAL_IP}:{port} -> ")
        roll = rng.random()
        if roll < self.failures / 2:
            # No SNI: sniproxy has nothing to route on.
            return (f"{head}NONE [] 0/0 bytes tx 0/517 bytes rx "
                    f"0.00{rng.randint(1, 9)} seconds")
        if roll < self.failures:
            return (f"{head}NONE [{host}] 0/0 bytes tx 517/517 bytes rx "
                    f"{rng.uniform(0.5, 5):.3f} seconds")
        if roll > 1 - NEVER_USED:
            # Until the kernel notices that nobody is there any more.
            return (f"{head}NONE [] 0/0 bytes tx 0/0 bytes rx "
                    f"{rng.uniform(7_880, 8_000):.3f} seconds")
        tx = max(200, int(rng.lognormvariate(math.log(size), 0.7)))
        rx = max(300, int(tx * 0.01) + rng.randint(200, 2500))
        dur = min(600.0, 0.1 + tx / 2_500_000 + rng.expovariate(1.2))
        return (f"{head}{origin_ip(host)}:{port} [{host}] {tx}/{tx} bytes tx "
                f"{rx}/{rx} bytes rx {dur:.3f} seconds")

    def error_lines(self, access: str) -> list[str]:
        """What the proxy's error log says about the same connection."""
        stamp, client = access[:19], access[20:].split(" ", 1)[0]
        if " NONE [] " in access:
            return [f"{stamp} Request from {client} did not include a "
                    "hostname"]
        if " NONE [" in access:
            return [f"{stamp} {client} recv(server): Connection timed out, "
                    "closing connection"]
        if self.rng.random() < 0.1:
            return [f"{stamp} {client} recv(client): Connection reset by "
                    "peer, closing connection"]
        return []

    def _remember(self, row: dict) -> None:
        self.ring.append(json.dumps(row))
        self._unflushed += 1

    def lookup(self, ts: float, client: str, host: str, listed: bool) -> None:
        """Rows for one name lookup: the questions and, when dnsdist had to
        ask someone else, the response with the upstream filled in."""
        rng = self.rng
        for qtype in ("A", "AAAA", "HTTPS")[:rng.choice((1, 2, 3))]:
            row = {"ts": ts, "client": f"{client}:{rng.randint(20000, 60999)}",
                   "id": rng.randint(1, 65535), "name": host, "qtype": qtype}
            self._remember(row)
            if not listed:
                self._remember({**row, "ms": round(rng.uniform(8, 70), 1),
                                "upstream": rng.choice(UPSTREAMS) + ":53"})

    def visit(self, ts: float) -> tuple[str, str] | None:
        """One client doing one thing. Returns (log name, line), or None when
        the name is not proxied and so never reaches sniproxy."""
        rng = self.rng
        # Half the activity comes from a few heavy players.
        if rng.random() < 0.5:
            who = min(int(rng.paretovariate(0.9)) - 1, self.clients - 1)
        else:
            who = rng.randrange(self.clients)
        client = client_ip(who)
        pool = HOSTS + UNLISTED
        host, _, size = rng.choices(pool, [w for _, w, _ in pool])[0]
        listed = self.listed(host)
        if not listed or rng.random() < 0.4:      # else: cached by the client
            self.lookup(ts, client, host, listed)
        if not listed:
            return None
        if rng.random() < 0.04:
            return "http", self.access_line(ts, client, host, 900, port=80)
        return "https", self.access_line(ts, client, host, size)

    def burst(self, lines: int, start: float, end: float) -> None:
        """Write `lines` access-log lines spread over a period."""
        out: dict[str, list[str]] = {"https": [], "http": [], "error": []}
        done = 0
        # Bounded, because an empty allow-list proxies nothing at all.
        for _ in range(lines * 20):
            if done >= lines:
                break
            got = self.visit(start + (end - start) * done / lines)
            if got:
                out[got[0]].append(got[1])
                out["error"] += self.error_lines(got[1])
                done += 1
        for which, rows in out.items():
            if rows and which in self.paths:
                self._append(self.paths[which], rows)
        self._flush_ring()

    @staticmethod
    def _append(path: str, rows: list[str]) -> None:
        try:
            if os.path.getsize(path) > LOG_ROTATE_BYTES:
                os.replace(path, path + ".1")     # what logrotate does
        except OSError:
            pass
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n")

    def _flush_ring(self) -> None:
        new, self._unflushed = self._unflushed, 0
        if not new:
            return
        path = self.paths["ring"]
        try:
            rewrite = os.path.getsize(path) > RING_FILE_BYTES
        except OSError:
            rewrite = True
        if rewrite or new >= len(self.ring):
            with open(path + ".tmp", "w", encoding="utf-8") as fh:
                fh.writelines(r + "\n" for r in self.ring)
            os.replace(path + ".tmp", path)
        else:
            with open(path, "a", encoding="utf-8") as fh:
                fh.writelines(r + "\n" for r in list(self.ring)[-new:])

    # -- the loop ------------------------------------------------------
    def run(self) -> None:
        last, owed = time.time(), 0.0
        while not self._halt.wait(0.25):
            now = time.time()
            # Cap the backlog, so a laptop waking from sleep does not write
            # hours of traffic at once.
            owed += self.rate * max(0.0, min(now - last, 2.0))
            n = int(owed)
            if n:
                owed -= n
                self.burst(n, last, now)
            last = now

    def stop(self) -> None:
        self._halt.set()
        if self.is_alive():
            self.join(timeout=5)


class Resolver(threading.Thread):
    """The server's DNS, for the health checks, on any free loopback port."""

    def __init__(self, world: World, trouble: bool):
        super().__init__(name="demo-dns", daemon=True)
        self.world, self.trouble = world, trouble
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def run(self) -> None:
        asked = 0
        while True:
            try:
                query, client = self.sock.recvfrom(512)
                labels, i = [], 12
                while query[i]:
                    labels.append(query[i + 1:i + 1 + query[i]])
                    i += 1 + query[i]
            except OSError:
                return                              # closed: the demo ends
            except IndexError:
                continue
            name = b".".join(labels).decode("ascii", "replace")
            asked += 1
            rcode, address = 0, origin_ip(name)
            if self.world.listed(name):
                address = SPOOF_IP
            elif name.endswith(".example.com"):
                rcode = 2 if self.trouble and asked % 2 else 3
            answer = b"" if rcode else (
                b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(address))
            head = query[:2] + bytes([0x81, 0x80 | rcode, 0, 1,
                                      0, 0 if rcode else 1, 0, 0, 0, 0])
            self.sock.sendto(head + query[12:i + 5] + answer, client)

    def stop(self) -> None:
        try:
            # A close alone does not wake a thread that waits for a query.
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass                        # it still wakes it on Linux
        self.sock.close()


def _daily_curve(ts: float) -> float:
    """Relative load by hour: quiet in the morning, busiest in the evening."""
    hour = time.localtime(ts).tm_hour
    return 1.3 + math.sin((hour - 14) / 24 * 2 * math.pi)


# The dashboard itself was off once, so many minutes ago: from, to.
PAUSE = (152, 147)


def paused(ts: float, now: float) -> bool:
    return PAUSE[1] * 60 <= now - ts < PAUSE[0] * 60


def _seed_runs(store, now: float, days: int) -> None:
    """The runs before this one, with the pause between them. The last one
    is noted as long over, and what it measured since is not: so the seconds
    in which the demo starts are no second pause."""
    from ..store import RUNS
    for began, last in ((now - days * 86400, now - PAUSE[0] * 60),
                        (now - PAUSE[1] * 60, now - 600)):
        store.note_start(RUNS, f"{began:.3f}", last, True)


def seed_history(path: str, allowed: list[str], clients: int, rate: float,
                 days: int = 14, trouble: bool = False,
                 seed: int = 7) -> None:
    """Fill the history database as if the dashboard had been running.

    Charts, traffic, events and `report` would otherwise start empty. Events,
    audit and the registry go through the app's own store. Traffic buckets are
    inserted directly: folding millions of made-up connections through the
    store would take minutes.
    """
    from .. import alerts
    from ..store import BUCKET_SECONDS, Store

    rng = random.Random(seed)
    now = time.time()
    current = int(now // BUCKET_SECONDS * BUCKET_SECONDS)
    hosts = [h for h in HOSTS if any(dom.matches(h[0], s) for s in allowed)]
    weights = sum(w for _, w, _ in hosts) or 1
    talkers = [(client_ip(i), 1 / (i + 1))
               for i in range(max(1, min(clients, 15)))]
    shares = sum(s for _, s in talkers)
    # Level with the live traffic at this hour, so the chart has no step in it.
    per_bucket = max(0.2, rate) * BUCKET_SECONDS / _daily_curve(now)
    incident = (now - 3.4 * 86400, now - 3.4 * 86400 + 2400)

    by_client, by_sni = [], []
    for bucket in range(current - days * 86400, current, BUCKET_SECONDS):
        if paused(bucket + BUCKET_SECONDS / 2, now):
            continue
        load = per_bucket * _daily_curve(bucket) * rng.uniform(0.85, 1.15)
        fail = NORMAL_FAILURES
        if (incident[0] <= bucket <= incident[1]
                or (trouble and bucket > now - 1500)):
            fail = TROUBLE_FAILURES
        all_conns = all_bytes = 0
        for host, weight, size in hosts:
            conns = round(load * weight / weights * rng.uniform(0.5, 1.6))
            if not conns:
                continue
            volume = int(conns * size * rng.uniform(0.9, 1.6))
            by_sni.append((bucket, host, conns,
                           min(conns, int(conns * fail / 2 + rng.random())),
                           volume, volume // 60))
            all_conns += conns
            all_bytes += volume
        blank = int(all_conns * fail / 2 + rng.random())
        if blank:
            by_sni.append((bucket, "(none)", blank, blank, 0, 0))
        for ip, part in talkers:
            conns = int(all_conns * part / shares + rng.random())
            if conns:
                got = int(all_bytes * part / shares)
                by_client.append((bucket, ip, conns,
                                  min(conns, int(conns * fail + rng.random())),
                                  got, got // 60,
                                  int(conns * NEVER_USED + rng.random())))

    store = Store(path, retention_days=days)       # creates the schema
    db = sqlite3.connect(path, timeout=30)
    with db:
        db.executemany(
            "INSERT INTO sni_traffic(bucket, sni, conns, problems, "
            "from_origin, to_origin) VALUES (?, ?, ?, ?, ?, ?)", by_sni)
        db.executemany(
            "INSERT INTO traffic(bucket, client_ip, conns, problems, "
            "from_origin, to_origin, unused) VALUES (?, ?, ?, ?, ?, ?, ?)",
            by_client)
    db.close()

    for names, upstream in ((hosts, False), (UNLISTED, True)):
        store.note_domains(
            [{"name": h, "upstream": upstream, "client": talkers[0][0]}
             for h, _, _ in names], now=now - (days - 1) * 86400)
    # Past incidents, worded by the app's own rules.
    down = alerts.rule_services_down({"services": [
        {"unit": "dnsdist", "active_state": "failed", "sub_state": "failed"}]})
    rate = alerts.rule_problem_rate({
        "conns": 412, "rate": TROUBLE_FAILURES, "clients": 9, "names": 6,
        "worst": [{"sni": h, "problems": n} for (h, _, _), n in zip(
            hosts, (41, 23, 12), strict=False)]})
    outage = (now - 9.2 * 86400, now - 9.2 * 86400 + 340)
    for findings, (start, end) in ((down, outage), (rate, incident)):
        for f in findings:
            store.open_event(f.fingerprint, f.kind, f.severity, f.subject,
                             f.detail, now=start)
            store.close_event(f.fingerprint, now=end)
    _seed_before(store, incident[0])
    _seed_audit(store, now)
    _seed_samples(store, now, min(days, 7), rng)
    _seed_runs(store, now, days)
    if trouble:
        # An exit address that has changed since.
        store.save_check("exit", now - 7200, json.dumps({
            "id": "exit", "ran_at": now - 7200, "took_ms": 900, "level": "ok",
            "summary": {"en": "Public 198.51.100.77, Google 198.51.100.41.",
                        "fa": "عمومی 198.51.100.77، گوگل 198.51.100.41."},
            "details": [], "problems": [],
            "data": {"public": "198.51.100.77", "google": "198.51.100.41",
                     "answered": ["public", "google"], "changed": {}}}))
    store.close()


def _seed_before(store, incident: float) -> None:
    """What stands under the past incidents: a note, and an hour before."""
    for ev in store.recent_events():
        if ev["kind"] == "service":
            store.add_note(ev, "admin", "It did not start after the upgrade: "
                           "a typing error in its configuration.\n"
                           "dnsdist --check-config shows the line.",
                           now=ev["started_at"] + 900)
        else:
            store.add_note(ev, "admin", "The provider of the tunnel had "
                           "packet loss. It went away by itself.",
                           now=ev["started_at"] + 3600)
    store.audit("admin", "add", "applied", "cdn.newgame.example",
                actor_ip="127.0.0.1", now=incident - 2400)
    store.note_start("sniproxy", "demo-1", incident - 86400, True)
    store.note_start("sniproxy", "demo-2", incident - 2395, True)


def _seed_audit(store, now: float) -> None:
    """What History > Changes says of the last days: a row of most kinds, in
    the words the app itself writes them."""
    from .stubs import PEER_HOST

    def at(hours: float) -> float:
        return now - hours * 3600

    def said(ts: float) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    ip = client_ip(COMPLAINT_IP)
    day = f"from={said(at(50))} to={said(at(26))}"
    rows = [
        (74, "admin", "add", "applied", "steamcontent.com", ""),
        (73.9, "admin", "peer-test", "ok", PEER_HOST, "version 1.9.5"),
        (51, "?", "login", "failed", "", "unknown user name"),
        (50.9, "viewer", "login", "ok", "", "viewer"),
        (50.8, "viewer", "add", "refused", "", "read-only account"),
        (26, "logs", "login", "ok", "", "logs"),
        (25.9, "logs", "logs:now", "applied", "today", "today's busiest "
         "addresses and names, and the newest rows"),
        (25.8, "logs", "logs:search", "applied",
         q := f"complaint ip={ip} at={said(at(26.4))} +-10 min",
         "search " + q),
        (25.7, "logs", "logs:search", "applied",
         q := f"ip ip={ip} domain=* {day} kind=dns side=upstream "
              "failed-only", "search " + q),
        (25.6, "logs", "logs:export", "applied",
         q := f"ip={ip} domain=* {day} kind=all side=all",
         f"CSV export {q}: 1284 rows"),
        (3, "admin", "settings:ping", "applied", "ping1, ping2",
         "every 10 s: Tunnel exit, Upstream DNS"),
        (2.9, "admin", "settings:access", "reverted", "port",
         "not confirmed in time"),
    ]
    for hours, who, action, outcome, target, detail in rows:
        store.audit(who, action, outcome, target, actor_ip="127.0.0.1",
                    detail=detail, now=at(hours))


# Bytes a second, received and sent, at the usual load.
NET_RX, NET_TX = 2.4e6, 2.6e6


class NetworkCards:
    """Stands in for resources.network: counters that go on where the seeded
    week ends."""

    def __init__(self):
        self._at, self._sum = time.time(), [0.0, 0.0]
        self._rng = random.Random()

    def read(self) -> tuple[int, int]:
        now = time.time()
        secs, self._at = max(0.0, now - self._at), now
        for i, usual in enumerate((NET_RX, NET_TX)):
            self._sum[i] += (secs * usual * _daily_curve(now)
                             * self._rng.uniform(0.7, 1.4))
        return int(self._sum[0]), int(self._sum[1])


def _seed_samples(store, now: float, days: int, rng: random.Random) -> None:
    """A week of made-up load that ends at what this machine shows."""
    from .. import resources

    mem, root = resources.memory(), resources.disk("/") or {}
    end = int(now) - 60
    old = range(end - days * 86400, end - 86400, 300)
    rows = []
    for ts in (*old, *range(end - 86400, end, 60)):
        if paused(ts, now):
            continue
        load, left = _daily_curve(ts), (end - ts) / 86400
        rows.append({
            **dict.fromkeys(resources.FIELDS), "ts": ts,
            "cpu": round(9 * load * rng.uniform(0.8, 1.3), 1),
            "load1": round(0.5 * load * rng.uniform(0.7, 1.4), 2),
            "mem": round((mem["percent"] or 40) * rng.uniform(0.97, 1.03), 1),
            "mem_used": mem["used"], "swap": mem["swap_percent"],
            "disk_root": round(max(1, (root.get("percent") or 30)
                                   - 0.4 * left), 1),
            "conntrack": round(14 * load * rng.uniform(0.9, 1.1), 1),
            "conntrack_n": int(36_000 * load),
            "net_rx": int(NET_RX * load * rng.uniform(0.7, 1.4)),
            "net_tx": int(NET_TX * load * rng.uniform(0.7, 1.4)),
            "self_cpu": round(1.4 * load * rng.uniform(0.7, 1.6), 1),
            "self_mem_bytes": int(8.8e7 * rng.uniform(0.97, 1.05)),
            "db_bytes": int(max(4e6, 3.4e7 - 2.2e6 * left)),
        })
    store.add_samples(rows)


# Three places to ping: the config, the usual answer in ms, how much it varies.
PING = (
    ({"host": "198.51.100.40", "label": "Tunnel exit", "source": LOCAL_IP,
      "ok_ms": 80, "warn_ms": 150}, 58, 2.5),
    ({"host": "203.0.113.53", "label": "Upstream DNS",
      "ok_ms": 40, "warn_ms": 80}, 21, 1.0),
    ({"host": "game.example.net", "label": "Game server", "method": "tcp",
      "tcp_port": 443, "ok_ms": 120, "warn_ms": 180}, 96, 3.5),
)


PING_SHIFT = [0]            # with trouble: the bad quarter is now


def ping_answer(slot: int, ts: float, now: float,
                rng: random.Random) -> float | None:
    """One made-up answer in ms, or None. The evening is slower through the
    tunnel, and the game server had a bad quarter of an hour."""
    base, vary = PING[slot][1:]
    hour, ago = ts % 86400 / 3600 + 3.5, (now - ts) / 60
    rtt = base + abs(rng.gauss(0, vary)) + (
        rng.uniform(5, 30) if rng.random() < 0.01 else 0)
    loss = 0.0015
    if slot == 0:
        rtt += 13 * max(0, 1 - abs(hour - 21) / 2.2)
        if 95 < ago < 125:                      # one congested half hour
            rtt += 75 * (1 - abs(ago - 110) / 15) + rng.uniform(0, 22)
            loss = 0.05
    if slot == 1 and 200 < ago < 206:
        loss = 0.4
    if slot == 2:
        ago += PING_SHIFT[0]
        if 34 < ago < 48:
            rtt, loss = rtt + 62 + rng.uniform(0, 50), 0.22
        if 30 < ago <= 34:
            loss = 1.0
    return None if rng.random() < loss else rtt


def seed_ping(path: str, days: int = 7, seed: int = 11) -> None:
    from .. import ping
    from ..store import Store
    rng, now = random.Random(seed), time.time()
    first = int(now // 60) * 60 - days * 86400
    rows = []
    for i, (conf, _, _) in enumerate(PING):
        key = ping.Target(i + 1, conf["host"], method=conf.get("method", "icmp"),
                          source=conf.get("source", "")).key
        for ts in range(first, int(now // 60) * 60, 60):
            if paused(ts, now):
                continue
            got = [ping_answer(i, ts + 10 * n, now, rng) for n in range(6)]
            rows.append((key, ts, array("H", [
                ping.LOST if a is None else round(a * ping.UNIT)
                for a in got]).tobytes()))
    store = Store(path)
    store.add_ping(rows)
    store.close()


# Names a client also looks up that are not proxied: answered upstream.
DIRECT = ["www.example.org", "news.example.net", "mail.example.com",
          "cdn.example.net", "api.example.org"]


def seed_activity(base: str, allowed: list[str], clients: int,
                  days: int = 40, hot_days: int = 14, seed: int = 11) -> int:
    """Made-up rows for the activity log of the last `days` days, the older
    ones archived, so that the Logs place has something to show: busy and
    quiet addresses, names answered with our address and upstream (some of
    the same site), failed connections, connections without a name, and a
    SERVFAIL now and then. Returns how many rows were written."""
    from ..activity import store

    rng = random.Random(seed)
    hosts = [h for h, _, _ in HOSTS if any(dom.matches(h, s) for s in allowed)]
    # Siblings of proxied names that are not on the list: answered upstream.
    siblings = sorted({"api." + h.split(".", 1)[1] for h in hosts if
                       h.count(".") >= 2})
    now = int(time.time())
    w = store.Writer(base)
    n = 0
    people = max(clients, 40)
    for i in range(people):
        ip = client_ip(i)
        busy = 1 / (i + 1) ** 0.6
        habit = rng.sample(range(24), 9)
        for hour in range(now - days * 86400, now, 3600):
            if time.localtime(hour).tm_hour not in habit or \
                    rng.random() > 0.25 + busy:
                continue
            for _ in range(rng.randint(1, 8)):
                t = hour + rng.randrange(3600)
                if t >= now:
                    continue
                r = rng.random()
                if hosts and r < 0.55:
                    name = rng.choice(hosts)
                    w.add_dns(t, ip, name, 1, 0, True)
                    bad = rng.random() < 0.03
                    w.add_conn(t + rng.random() * 2, ip, name,
                               0 if bad else rng.randint(2_000, 4_000_000),
                               rng.randint(300, 40_000),
                               rng.uniform(0.2, 90), 1 if bad else 0)
                    n += 2
                elif siblings and r < 0.62:
                    w.add_dns(t, ip, rng.choice(siblings), 1, 0, False)
                    n += 1
                elif r < 0.63:
                    w.add_conn(t, ip, "", 0, 517, 0.1, 2)
                    n += 1
                elif r < 0.65:
                    w.add_conn(t, ip, "", 0, 0, 7_900 + rng.random() * 90, 3)
                    n += 1
                else:
                    w.add_dns(t, ip, rng.choice(DIRECT),
                              rng.choice((1, 1, 28)),
                              2 if rng.random() < 0.01 else 0, False)
                    n += 1
        w.flush()
    n += _complaint(w, hosts, now - 1800, rng)
    from .use import seed_queries
    n += seed_queries(w, hosts or DIRECT, people, now)
    w.flush()
    w.close()
    store.housekeeping(base, now, store.Policy(hot_days, 183), 0)
    return n


# The address of the demo's complaint: "the game did not work half an hour
# ago". Its rows say why.
COMPLAINT_IP = 8


def _complaint(w, hosts: list[str], at: int, rng: random.Random) -> int:
    """Twenty busy minutes of one address around `at`: a game's names
    through us, one of its names answered upstream (not on the list), some
    connections that failed, one without a name, one SERVFAIL."""
    ip = client_ip(COMPLAINT_IP)
    game = [h for h in hosts if "epicgames" in h] or hosts[:2]
    # The game's site, not its listed suffix: a sibling that is not on the
    # list is answered upstream.
    site = ".".join(game[0].split(".")[-2:]) if game else "example.com"
    n = 0
    for t in range(at - 600, at + 420, 20):
        name = rng.choice(game)
        w.add_dns(t, ip, name, 1, 0, True)
        failed = at - 120 <= t <= at + 120 and rng.random() < 0.6
        w.add_conn(t + 1, ip, name, 0 if failed else rng.randint(4_000,
                                                                 900_000),
                   rng.randint(300, 9_000), 30.0 if failed else
                   rng.uniform(1, 60), 1 if failed else 0)
        n += 2
        if rng.random() < 0.3:
            w.add_dns(t + 3, ip, rng.choice(DIRECT), 1, 0, False)
            n += 1
    for t in (at - 90, at - 30, at + 40):
        w.add_dns(t, ip, "party-service." + site, 1, 0, False)
        n += 1
    w.add_conn(at - 50, ip, "", 0, 517, 0.1, 2)
    w.add_dns(at + 10, ip, "telemetry." + site, 1, 2, False)
    return n + 2
