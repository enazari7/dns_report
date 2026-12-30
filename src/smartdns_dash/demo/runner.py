"""Build a throwaway deployment, start the world, run the normal app."""

from __future__ import annotations

import json
import os
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from .. import __version__, auth, updater
from ..config import load
from ..sources import domains as dom
from . import use
from .stubs import PEER_HOST, PROGRAMS
from .world import (
    DOMAINS_TXT,
    LOCAL_IP,
    PING,
    PING_SHIFT,
    SPOOF_IP,
    UPSTREAMS,
    Resolver,
    World,
    read_generated,
    seed_activity,
    seed_history,
    seed_ping,
)

USER, PASSWORD = "admin", "demo-password"
VIEWER, VIEWER_PASSWORD = "viewer", "demo-viewer"
LOGS, LOGS_PASSWORD = "logs", "demo-logs-password"
SUPPORT, SUPPORT_PASSWORD = "support", "demo-support-password"
REFERENCE = "https://203.0.113.80:9443"

# Stands in for update-smartdns.sh: regenerate from domains.txt, then have the
# proxy restarted. The loop at the end mirrors `systemctl restart`, which
# returns only once the service is back.
UPDATE_SH = """\
#!/bin/sh
set -eu
root=@ROOT@
sed -e 's/#.*//' -e 's/[[:space:]]//g' -e '/^$/d' "$root/etc/domains.txt" \\
  | tr 'A-Z' 'a-z' | sort -u > "$root/etc/domains.proxy.tmp"
mv "$root/etc/domains.proxy.tmp" "$root/etc/domains.proxy"
n=$(wc -l < "$root/etc/domains.proxy")
echo "$(date '+%F %T') demo: generated $n entries" | tee -a "$root/log/update.log"
# /proc start times are only good to about a second; stay clear of that.
sleep 1.1
touch "$root/run/restart"
i=0
while [ -e "$root/run/restart" ]; do
  i=$((i + 1))
  if [ "$i" -gt 100 ]; then echo "demo: restart timed out" >&2; exit 1; fi
  sleep 0.1
done
echo "demo: sniproxy restarted"
"""

DNSDIST_CONF = f"""\
-- demo stub, never executed
setLocal("{LOCAL_IP}:53")
newServer({{address="{UPSTREAMS[0]}:53", name="resolver-1"}})
newServer({{address="{UPSTREAMS[1]}:53", name="resolver-2"}})
addAction(SuffixMatchNodeRule(proxyNames), SpoofAction("{SPOOF_IP}"))
"""

CHANGELOG = """\
# Changelog

## [{new}]

- A release that exists in the demo only. An update to it ends with the
  version before, because the demo never installs anything.

## [{old}]

- What is installed.
"""

CONFIG_INI = """\
; Written by `smartdns-dashboard demo`. Deleted when the demo stops.
[server]
name = DEMO-DNS-01
public_ip = auto
local_ip = {local_ip}
bind = 127.0.0.1
port = {port}
language = fa

[auth]
username = {user}
password_hash = {password_hash}
viewer_username = {viewer}
viewer_password_hash = {viewer_hash}
logs_username = {logs}
logs_password_hash = {logs_hash}
secret_key = {secret}

[paths]
domains = {root}/etc/domains.txt
generated_proxy = {root}/etc/domains.proxy
dnsdist_conf = {root}/etc/dnsdist.conf
sniproxy_conf = {root}/etc/sniproxy.conf
sniproxy_extra_conf = {root}/etc/sniproxy-extra.conf
unbound_dir = {root}/etc/unbound.conf.d
relay_list = {root}/etc/udp-relay.txt
direct_list = {root}/etc/dns-direct.txt
env_file = {root}/etc/smartdns.env
update_script = {root}/bin/update-smartdns.sh
backup_dir = {root}/backups
https_log = {root}/log/https_access.log
http_log = {root}/log/http_access.log
error_log = {root}/log/error.log
update_log = {root}/log/update.log

[dnsdist]
api_url =
dns_check = 127.0.0.1

[services]
; The fake update script restarts the fake proxy itself.
restart = none
staleness_unit = sniproxy

[peer]
enabled = false
name = DEMO-DNS-02
host = {peer}

[poll]
status_ms = 5000

[history]
enabled = true
path = {root}/history.db

[activity]
; The demo cannot see packets: a stand-in recorder (demo_recorder below)
; writes made-up rows instead. A small limit, so the gauge has something
; to show.
enabled = true
dir = {root}/activity
hot_days = 14
max_gb = 0.02

[ping]
interval = 10
{ping}
[alerts]
enabled = true
log = false

[health]
lock = {root}/run/health.lock
spoof_name = eu.battle.net
forwarders = {forwarders}
"""

UNBOUND_CONF = """\
server:
{option}forward-zone:
    name: "."
{forwarders}
"""


class Demo:
    """Everything the demo owns. Usable on its own, without the web server."""

    def __init__(self, port: int, clients: int = 12, rate: float = 8.0,
                 trouble: bool = False, days: int = 14):
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="smartdns-demo-"))
        self.config = self.path("config.ini")
        self.bin = self.path("bin")
        self.clients, self.rate = clients, rate
        self.trouble, self.days = trouble, days
        self.panel = None               # people.Panel, once it is asked
        self.messages = 100             # that Telegram has got
        self._proxy: subprocess.Popen | None = None
        self._halt = threading.Event()
        self._supervisor = threading.Thread(
            target=self._supervise, name="demo-supervisor", daemon=True)
        try:
            self._write_files(port)
            self.world = World(
                {"https": self.path("log/https_access.log"),
                 "http": self.path("log/http_access.log"),
                 "error": self.path("log/error.log"),
                 "ring": self.path("run/ring.jsonl"),
                 "generated": self.path("etc/domains.proxy")},
                clients=clients, rate=rate, trouble=trouble)
            self.dns = Resolver(self.world, trouble)
        except BaseException:
            shutil.rmtree(self.root, ignore_errors=True)
            raise

    def path(self, rel: str) -> str:
        return os.path.join(self.root, rel)

    def _put(self, rel: str, text: str, mode: int = 0o600) -> None:
        with open(self.path(rel), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.chmod(self.path(rel), mode)

    def _write_files(self, port: int) -> None:
        for d in ("etc", "log", "run", "bin", "backups"):
            os.mkdir(self.path(d), 0o700)
        self._put("etc/domains.txt", DOMAINS_TXT)
        self._put("etc/domains.proxy", "\n".join(
            dom.parse(self.path("etc/domains.txt")).normalized()) + "\n")
        self._put("etc/dnsdist.conf", DNSDIST_CONF)
        self._put("etc/smartdns.env",
                  f"export SMARTDNS_DNSDIST_KEY={secrets.token_hex(16)}\n"
                  f"export SMARTDNS_PUBLIC_IP={SPOOF_IP}\n")
        self._put("etc/sniproxy.conf", "error_log {\n    filename "
                  f"{self.path('log/error.log')}\n}}\n")
        os.mkdir(self.path("etc/unbound.conf.d"), 0o700)
        # With trouble: an option and a file are missing, a forwarder is wrong.
        forwarders = [*UPSTREAMS[:1], "8.8.8.8"] if self.trouble else UPSTREAMS
        self._put("etc/unbound.conf.d/10-smartdns.conf", UNBOUND_CONF.format(
            option="" if self.trouble
            else "    serve-expired-client-timeout: 500\n",
            forwarders="\n".join(f"    forward-addr: {ip}"
                                 for ip in forwarders)))
        if not self.trouble:
            self._put("etc/unbound.conf.d/30-quad9-sony-akamai.conf", "")
        self._put("etc/udp-relay.txt", "")
        self._put("etc/dns-direct.txt", "")
        if self.trouble:            # ...which began with a restart of dnsdist
            self._put("run/trouble", str(time.time() - 120))
        for name in ("https_access", "http_access", "error", "update"):
            self._put(f"log/{name}.log", "")
        self._put("bin/update-smartdns.sh",
                  UPDATE_SH.replace("@ROOT@", shlex.quote(self.root)), 0o700)

        # The other server, as the pretend ssh sees it
        for d in ("etc", "bin", "backups"):
            os.makedirs(self.path(f"peer/{d}"), 0o700)
        self._put("peer/etc/domains.txt", DOMAINS_TXT)
        self._put("peer/bin/update-smartdns.sh",
                  "#!/bin/sh\necho 'demo: generated'\n", 0o700)

        # A newer release
        major, minor, _ = __version__.split(".")
        new = f"{major}.{int(minor) + 1}.0"
        os.makedirs(self.path(f"releases/v{new}"), 0o700)
        self._put("releases/latest", new + "\n")
        self._put(f"releases/v{new}/CHANGELOG.md",
                  CHANGELOG.format(new=new, old=__version__))

        # .../smartdns_dash/demo/runner.py -> the directory to import it from
        importable = os.path.abspath(__file__)
        for _ in range(3):
            importable = os.path.dirname(importable)
        for name in PROGRAMS:
            self._put(f"bin/{name}",
                      "#!/bin/sh\n"
                      f"PYTHONPATH={shlex.quote(importable)} "
                      f"exec {shlex.quote(sys.executable)} "
                      f"-m smartdns_dash.demo.stubs {shlex.quote(self.root)} "
                      f'{name} "$@"\n', 0o700)

        # Not the addresses of the machine that the demo runs on.
        self._put("bin/ip", "#!/bin/sh\n"
                  f"echo '2: eth0    inet {LOCAL_IP}/24 scope global eth0'\n",
                  0o700)

        self._put("config.ini", CONFIG_INI.format(
            root=self.root, port=port, local_ip=LOCAL_IP, peer=PEER_HOST,
            forwarders=", ".join(UPSTREAMS),
            ping="".join(f"[ping{n}]\n" + "".join(
                f"{k} = {v}\n" for k, v in conf.items())
                for n, (conf, _, _) in enumerate(PING, 1)),
            user=USER, password_hash=auth.hash_password(PASSWORD),
            viewer=VIEWER, viewer_hash=auth.hash_password(VIEWER_PASSWORD),
            logs=LOGS, logs_hash=auth.hash_password(LOGS_PASSWORD),
            secret=auth.new_secret_key()))

        # The files predate the running proxy, so its config is not stale.
        old = time.time() - 7200
        for rel in ("etc/domains.txt", "etc/domains.proxy"):
            os.utime(self.path(rel), (old, old))

    def environ(self) -> dict:
        """Where the app finds the stand-ins. For this process and its
        children only."""
        return {"PATH": self.bin + os.pathsep + os.environ.get("PATH", ""),
                updater.SOURCE_VAR: self.path("releases")}

    # -- users and other systems ---------------------------------------
    def ask(self, method: str, url: str, *_, **_more):
        """Stands in for outbound.ask: the systems that this server asks are
        in the demo's own network, and that is not there."""
        from .. import outbound
        from .people import PANEL, Panel
        if url.startswith(PANEL + "/"):
            self.panel = self.panel or Panel()
            return outbound.Answer(*self.panel.answer(url))
        if url.startswith(REFERENCE):
            text = DOMAINS_TXT.replace("   # api\n", "\n").replace(
                "eu.battle.net\n", "eu.battle.net\nus.battle.net\n"
                "cdn.demo-game.example.com\n").replace(
                "sg.msdkfaas.com\n", "")
            return outbound.Answer(200, {}, json.dumps(
                {"text": text}).encode())
        if self.trouble:
            raise outbound.Failed(
                "central.example.com does not answer (demo).",
                "central.example.com جواب نمی‌دهد (دمو).")
        return outbound.Answer(204, {}, b"")

    def telegram(self, _line, _token: str, _method: str, body: dict,
                 sent=lambda: None) -> tuple[int, dict]:
        """Stands in for telegram.Line.call: every message arrives, and
        nobody is there to read it."""
        sent()
        self.messages += 1
        return 200, {"ok": True, "result": {
            "message_id": body.get("message_id") or self.messages}}

    def _seed_systems(self) -> None:
        """Somebody of every role, a token of two systems, a webhook, a
        Telegram group, a neighbour, a reference server and a system that
        knows the users. What is made up here opens nothing: the demo listens
        on loopback, and those addresses are not there."""
        from .. import (
            neighbour,
            outbound,
            references,
            systems,
            telegram,
            users,
            webhooks,
        )
        from ..ipnames.source import Names
        from ..store import Store
        from .people import PANEL
        cfg = load(self.config)
        people = users.Users(cfg)
        for name, role in (("sara", "viewer"), ("night-shift", "viewer"),
                           ("noc", "logs")):
            people.add(name, secrets.token_urlsafe(12), role)
        people.add(SUPPORT, SUPPORT_PASSWORD, "support")
        people.set_disabled("night-shift", True)
        real, outbound.ask = outbound.ask, self.ask
        store = Store(cfg.history_path)
        try:
            tokens = systems.Tokens(cfg)
            for name, scopes, sources, days in (
                    ("central", ["monitor", "alerts"], "192.0.2.50", 365),
                    ("portal", ["traffic"], "198.51.100.0/28", 10)):
                row = tokens.add(name, scopes, sources, days=days,
                                 by=USER)[1]
                tokens.note_use(row, sources.split("/")[0])
            tokens.write_used(store)
            webhooks.Webhook(cfg, store).set(
                "https://central.example.com/hook", "", USER)
            telegram.Telegram(cfg, store).set(
                USER, token=f"{secrets.randbelow(10 ** 9) + 10 ** 9}:"
                + secrets.token_urlsafe(27), chat="-1001234567890", topic=2,
                critical=3, kinds={"games": {"topic": 4},
                                   "network": {"topic": 5}})
            neighbour.Neighbour(cfg).set("10.20.0.2", 9443,
                                         "DEMO-DNS-B")
            references.References(cfg, store).add(
                "DEMO-DNS-A", REFERENCE,
                "sd1_" + secrets.token_hex(4) + "_"
                + secrets.token_urlsafe(32), by=USER)
            names = Names(cfg)
            names.set(names.wanted(PANEL, secrets.token_urlsafe(32)), USER)
            names.step()        # so that the first page has them
            use.seed_choices(cfg, store, USER, self.trouble)
            use.seed_missing(cfg, names)
        finally:
            store.close()
            outbound.ask = real

    # -- the pretend sniproxy ------------------------------------------
    def _start_proxy(self) -> None:
        """A real process, because the app reads its start time from /proc.

        `cat` on a pipe we hold open exits by itself when the demo goes away,
        however the demo goes away. It inherits a listening socket, on any
        free loopback port, because that is what a live proxy is known by.
        """
        with socket.create_server(("127.0.0.1", 0)) as s:
            self._proxy = subprocess.Popen(["cat"], stdin=subprocess.PIPE,
                                           stdout=subprocess.DEVNULL,
                                           pass_fds=[s.fileno()])
        self._put("run/sniproxy.pid", f"{self._proxy.pid}\n")

    def _stop_proxy(self) -> None:
        if self._proxy is not None:
            self._proxy.stdin.close()
            self._proxy.wait(timeout=5)
            self._proxy = None
            if not self._halt.is_set():
                self._put("run/sniproxy.stopped",
                          f"{int(time.monotonic() * 1e6)}\n")

    def _supervise(self) -> None:
        flag = self.path("run/restart")
        while not self._halt.wait(0.05):
            if os.path.exists(flag):
                self._stop_proxy()
                self._start_proxy()
                self.world.reload()
                os.unlink(flag)

    # ------------------------------------------------------------------
    def start(self) -> None:
        seed_history(self.path("history.db"),
                     read_generated(self.path("etc/domains.proxy")),
                     self.clients, self.rate, days=self.days,
                     trouble=self.trouble)
        PING_SHIFT[0] = 34 if self.trouble else 0
        seed_ping(self.path("history.db"))
        seed_activity(self.path("activity"),
                      read_generated(self.path("etc/domains.proxy")),
                      self.clients)
        self._seed_systems()
        now = time.time()
        self.world.burst(200, now - 600, now)     # the feed opens populated
        self._start_proxy()
        self._supervisor.start()
        self.world.start()
        self.dns.start()

    def stop(self) -> None:
        self._halt.set()
        if self._supervisor.is_alive():
            self._supervisor.join(timeout=10)
        self.world.stop()
        self.dns.stop()
        self._stop_proxy()
        shutil.rmtree(self.root, ignore_errors=True)


async def demo_probe(self, t) -> None:
    """Stands in for ping.Prober.probe: nothing leaves this machine."""
    import random

    from .world import ping_answer
    now = time.time()
    got = ping_answer(t.slot - 1, now, now, random.Random())
    self.address[t.key] = "192.0.2.80" if t.method == "tcp" else t.host
    self._note(t, None if got is None else got / 1000)


async def demo_resolve(self, t) -> None:
    self.address[t.key] = "192.0.2.80" if t.method == "tcp" else t.host


async def demo_recorder(self) -> None:
    """Stands in for `smartdns-dashboard collect`, which needs to see
    packets: made-up answers and connections every few seconds, and the
    status file the real one writes."""
    import asyncio
    import concurrent.futures
    import random
    import traceback

    from ..activity import store

    self.collector_since = time.time()
    rng = random.Random()
    # SQLite wants one thread for a connection: the writer gets its own.
    one = concurrent.futures.ThreadPoolExecutor(1, "demo-recorder")
    w = await asyncio.get_running_loop().run_in_executor(
        one, store.Writer, self.cfg.activity_dir)
    started, last = time.time(), None
    tidied = 0.0
    loop = asyncio.get_running_loop()

    def tidy() -> None:
        # What the real recorder's hour() does: housekeeping under the
        # settings, with the day it writes left alone.
        w.flush()
        base = self.cfg.activity_dir
        store.housekeeping(base, time.time(), store.Policy.of(self.cfg),
                           store.disk(base, 99)["total_bytes"],
                           w.open_days())
    try:
        while True:
            try:
                if time.time() - tidied > 3600:
                    tidied = time.time()
                    await loop.run_in_executor(one, tidy)
                last = await _record_once(self.cfg, w, rng, started, last,
                                          one)
            except Exception:  # noqa: BLE001 - say why, and go on
                traceback.print_exc()
            await asyncio.sleep(5)
    finally:
        one.submit(w.close)
        one.shutdown(wait=False)


async def _record_once(cfg, w, rng, started: float, last: int | None,
                       one) -> int | None:
    import asyncio

    from ..activity import collector as coll
    from ..activity import store
    from .use import write_unusual
    from .world import DIRECT, HOSTS, client_ip

    now = time.time()
    events = []
    # About as busy as the made-up days before it.
    for _ in range(rng.choice((0,) * 8 + (1,))):
        ip = client_ip(int(rng.expovariate(0.15)) % 40)
        t = int(now - rng.random() * 5)
        if rng.random() < 0.6:
            name = rng.choice(HOSTS)[0]
            events.append(("dns", (t, ip, name, 1, 0, True)))
            events.append(("conn", (t + 1, ip, name,
                                    rng.randint(2_000, 900_000),
                                    rng.randint(300, 9_000),
                                    rng.uniform(.2, 30), 0)))
        else:
            events.append(("dns", (t, ip, rng.choice(DIRECT), 1, 0, False)))
        last = t

    def write() -> None:
        for kind, args in events:
            (w.add_dns if kind == "dns" else w.add_conn)(*args)
        w.flush()
        write_unusual(cfg.activity_dir, started)
    await asyncio.get_running_loop().run_in_executor(one, write)
    coll.write_file(cfg, {
        "pid": os.getpid(), "started": started, "updated": now,
        "state": "recording", "written": dict(w.written),
        "dropped": 0, "not_kept": 0, "written_until": now,
        "disk": store.disk(cfg.activity_dir, 85, store.Policy.of(cfg)),
        "interfaces": {"interfaces": ["eth0"], "source": "sockets",
                       "addresses": ["192.0.2.53"], "unmatched": []},
        "last_answer": last})
    return last


def run(port: int | None = None, clients: int = 12, rate: float = 8.0,
        trouble: bool = False) -> int:
    from .. import (
        gametests,
        neighbour,
        outbound,
        ping,
        preflight,
        resources,
        telegram,
        update,
    )
    from ..__main__ import main
    from ..sources import dnsdist
    from .world import NetworkCards

    if not os.path.isdir("/proc/self"):
        print("the demo needs Linux (on Windows, run it inside WSL)",
              file=sys.stderr)
        return 1
    if port is None:
        port = preflight.pick_free_port("127.0.0.1")
        if port is None:
            print("no free port found - pass --port", file=sys.stderr)
            return 3
    verdict = preflight.check_port(port, "127.0.0.1")
    if verdict["fatal"]:
        print(f"cannot start the demo: {verdict['fatal']}", file=sys.stderr)
        return 3

    # SIGTERM must reach the cleanup below, not end the process outright.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    demo = Demo(port, clients, rate, trouble)
    try:
        demo.start()
        os.environ.update(demo.environ())
        from ..state import AppState
        AppState._run_collector = demo_recorder
        ping.Prober.probe, ping.Prober._resolve = demo_probe, demo_resolve
        gametests.Runner.once = use.demo_test
        outbound.ask = demo.ask
        telegram.Line.call = lambda *a, **kw: demo.telegram(*a, **kw)
        neighbour.echoes = neighbour.answers = lambda *_a: True
        # The pretend systemd-run updates any copy, because it updates none.
        update.unavailable = lambda: None
        # Nor its name: a screenshot of the demo shows nothing real.
        socket.gethostname = lambda: "demo-dns-01"
        # The seeded week goes on, instead of this machine's own traffic.
        resources.network = NetworkCards().read
        # Port 53 belongs to a real server, if there is one here.
        dnsdist.DNS_PORT = demo.dns.port
        print(f"""
  Smart DNS dashboard - DEMO. Simulated data; nothing real is touched.

    open        http://127.0.0.1:{port}/
    admin       {USER} / {PASSWORD}
    viewer      {VIEWER} / {VIEWER_PASSWORD}
    support     {SUPPORT} / {SUPPORT_PASSWORD}
    logs        {LOGS} / {LOGS_PASSWORD}  (made-up rows)

    traffic     {rate:g} connections/s from {clients} clients
    files       {demo.root}  (deleted on exit)
    report      smartdns-dashboard -c {demo.config} report
    stop        Ctrl+C
""", flush=True)
        return main(["--config", demo.config, "run"])
    except KeyboardInterrupt:
        return 0
    finally:
        demo.stop()
