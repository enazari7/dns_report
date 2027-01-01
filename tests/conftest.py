"""Shared fixtures: a throwaway deployment on disk, and a logged-in client.

Every test that needs the app gets its own temporary tree - config, allow-list,
logs, a stub dnsdist.conf, a fake update script - so nothing here ever touches
a real /etc or restarts a real service.

Two rules enforced for every test, so the suite behaves the same on a laptop,
on a CI runner and on a server:

* **No network.** Any socket connection or DNS lookup to a non-loopback
  address raises. A test that needs an answer from the outside world gets a
  stub instead. This also keeps CI fast - nothing waits on a timeout.
* **No helpers imported from this file.** CI runs plain `pytest`, which does
  not put the repository root on sys.path, so `from tests.conftest import ...`
  fails at collection. (It did, on every CI run up to 1.2.1.) Helpers are
  exposed as fixtures below instead. (pair.py stands beside the tests, which
  is where pytest looks.)
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import pathlib
import re
import socket
import textwrap
import threading
import time

import pytest

from smartdns_dash import auth

pytest.register_assert_rewrite("pair")
from pair import lan, two, ufw  # noqa: E402, F401 - two dashboards
from twins import (  # noqa: E402, F401 - and a third that saw all
    busy,
    quiet_names,
    steady_clock,
    three,
)

PASSWORD = "correct horse battery staple"
VIEWER_PASSWORD = "read only account password"

# scrypt is deliberately slow. Hash once per session, not once per test.
PASSWORD_HASH = auth.hash_password(PASSWORD)
VIEWER_PASSWORD_HASH = auth.hash_password(VIEWER_PASSWORD)

REFERENCE_LINE = (
    "2026-08-02 15:17:14 198.51.100.20:39460 -> 192.0.2.46:443 -> "
    "203.0.113.156:443 [sg.msdkfaas.com] 4363/4363 bytes tx 1628/1628 "
    "bytes rx 0.751 seconds"
)
NO_SNI_LINE = (
    "2026-08-02 15:17:20 198.51.100.20:39461 -> 192.0.2.46:443 -> NONE "
    "[] 0/0 bytes tx 0/517 bytes rx 0.002 seconds"
)

DOMAINS = textwrap.dedent("""\
    # allow-list
    sg.msdkfaas.com
    west-tdm.codmwest.com   # tdm matchmaking
    codmwest.com
    example.com

    # @group clash
    gs.clashofclans.com
    api.clashofclans.com   # api
    # @endgroup
    """)

# A stub of what update-smartdns.sh generates. The spoof address in here is the
# authoritative source for `public_ip = auto`.
DNSDIST_CONF = textwrap.dedent("""\
    -- generated, do not edit
    setLocal("0.0.0.0:53")
    newServer({address="1.1.1.1:53", pool="upstream"})
    newServer({address="8.8.8.8:53", pool="upstream"})
    proxyNames = newSuffixMatchNode()
    proxyNames:add(newDNSName("sg.msdkfaas.com"))
    addAction(SuffixMatchNodeRule(proxyNames), SpoofAction("203.0.113.7"))
    webserver("127.0.0.1:8083")
    controlSocket("127.0.0.1:5199")
    """)


@pytest.fixture
def deployment(tmp_path):
    """A complete fake deployment. Returns an object with paths + config path."""
    etc = tmp_path / "etc"
    logs = tmp_path / "log"
    bk = tmp_path / "backups"
    for d in (etc, logs, bk):
        d.mkdir(parents=True, exist_ok=True)

    (etc / "domains.txt").write_text(DOMAINS)
    (etc / "dnsdist.conf").write_text(DNSDIST_CONF)
    (etc / "smartdns.env").write_text(
        'export SMARTDNS_DNSDIST_KEY="abc123+key/with=chars"\n')
    (logs / "https_access.log").write_text(
        REFERENCE_LINE + "\n" + NO_SNI_LINE + "\n")
    (logs / "http_access.log").write_text("")

    upd = tmp_path / "update.sh"
    upd.write_text("#!/bin/sh\necho regenerated\nexit 0\n")
    upd.chmod(0o755)

    cfg_path = tmp_path / "config.ini"
    cfg_path.write_text(textwrap.dedent(f"""\
        [server]
        name = auto
        public_ip = auto
        local_ip = auto
        bind = 127.0.0.1
        port = 19443
        exposed = false
        behind_proxy = false
        forwarded_allow_ips = 127.0.0.1
        allow_ips =
        tls_cert =
        tls_key =
        root_path =
        language = en

        [auth]
        username = admin
        password_hash = {PASSWORD_HASH}
        viewer_username = viewer
        viewer_password_hash = {VIEWER_PASSWORD_HASH}
        secret_key = {auth.new_secret_key()}
        session_hours = 12
        max_login_attempts = 3

        [paths]
        domains = {etc / 'domains.txt'}
        generated_proxy = {etc / 'domains.proxy'}
        dnsdist_conf = {etc / 'dnsdist.conf'}
        sniproxy_conf = {etc / 'sniproxy.conf'}
        env_file = {etc / 'smartdns.env'}
        update_script = {upd}
        backup_dir = {bk}
        https_log = {logs / 'https_access.log'}
        http_log = {logs / 'http_access.log'}
        error_log = {logs / 'error.log'}
        update_log = {logs / 'update.log'}

        [dnsdist]
        console = 127.0.0.1:5199
        key_var = SMARTDNS_DNSDIST_KEY
        grepq_limit = 100
        api_url =

        [services]
        restart = none
        staleness_unit = sniproxy

        [peer]
        enabled = false
        name = PEER-01
        host =

        [poll]
        log_ms = 200
        grepq_ms = 60000
        status_ms = 60000
        feed_ring = 500

        [portwatch]
        enabled = false

        [history]
        enabled = true
        path = {tmp_path / 'history.db'}
        retention_days = 14

        [alerts]
        enabled = true
        log = false

        [probe]
        enabled = true

        [metrics]
        enabled = true
        token = test-metrics-token

        [triage]
        enabled = true

        [health]
        lock = {tmp_path / 'run' / 'health.lock'}
        """))

    class D:
        pass

    d = D()
    d.root = tmp_path
    d.config = str(cfg_path)
    d.domains = etc / "domains.txt"
    d.dnsdist_conf = etc / "dnsdist.conf"
    d.https_log = logs / "https_access.log"
    d.backups = bk
    d.update_script = upd
    d.password = PASSWORD
    d.viewer_password = VIEWER_PASSWORD
    d.history = tmp_path / "history.db"
    d.logs = logs
    return d


def made_up_list() -> str:
    """A long list as a grown server has it, of names that nobody has: 55
    groups from 1 to 340 names, in blocks and marked on the line, one of them
    in three places; names in no group; names switched off by the dashboard
    and by hand; and notes that look a little like names."""
    first = ("amber", "brass", "cobalt", "dusty", "ember", "frozen", "golden",
             "hollow", "iron", "jade", "silent")
    second = ("arena", "harbor", "legion", "raiders", "valley")
    groups = [f"{a}-{b}" for b in second for a in first]
    out = ["# The list of a made-up server. One name per line.", ""]
    for i, group in enumerate(groups):
        size = 340 if group == "golden-harbor" else 1 + i * 7 % 27
        rows = [f"{'cdn' if n % 3 else 'api'}{n}.{group}.example"
                for n in range(1, size + 1)]
        rows[0] += "   # sign-in"
        if i % 11 == 4:                     # marked line by line
            out += [f"{r}{'' if '#' in r else '  #'} @group {group}"
                    for r in rows]
        elif group == "silent-legion":      # in three places
            for n in range(3):
                out += [f"# @group {group}", *rows[n::3], "# @endgroup", ""]
        else:
            out += [f"# @group {group}", *rows, "# @endgroup"]
        if i % 9 == 0:
            out[-1:-1] = ["# DISABLED via dashboard 2026-01-12 21:04:10 - "
                          f"voice breaks | voice.{group}.example"]
        out.append("")
    out += ["# not now: old.golden-harbor.example", "# ask about this one",
            "#spare.example"]
    return "\n".join(out + [f"loose{n}.example" for n in range(1, 13)]) + "\n"


@pytest.fixture
def long_list(deployment):
    deployment.domains.write_text(made_up_list())
    return deployment.domains


@pytest.fixture
def cfg(deployment):
    from smartdns_dash.config import load
    return load(deployment.config)


@pytest.fixture
def no_alerts(monkeypatch):
    """Nothing is opened or closed behind the test's back. For a test with a
    `client`, ask for this first: its dashboard looks as soon as it starts."""
    from smartdns_dash.state import AppState
    for look in ("_alerts_once", "_close_only"):
        monkeypatch.setattr(AppState, look, lambda _self, _status: None)


@pytest.fixture
def client(cfg):
    """A TestClient wrapping the real app, already logged in.

    `csrf` is attached so state-changing tests do not each have to scrape it
    out of the page.
    """
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    with TestClient(create_app(cfg)) as c:
        c.post("/login", data={"username": "admin", "password": PASSWORD})
        page = c.get("/")
        m = re.search(r'data-csrf="([^"]+)"', page.text)
        c.csrf = m.group(1) if m else ""
        c.h = {"X-CSRF-Token": c.csrf}
        yield c


@pytest.fixture
def anon_client(cfg):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    with TestClient(create_app(cfg)) as c:
        yield c


@pytest.fixture
def viewer_client(cfg):
    """Logged in as the read-only account."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    with TestClient(create_app(cfg)) as c:
        c.post("/login", data={"username": "viewer",
                               "password": VIEWER_PASSWORD})
        page = c.get("/")
        m = re.search(r'data-csrf="([^"]+)"', page.text)
        c.csrf = m.group(1) if m else ""
        c.h = {"X-CSRF-Token": c.csrf}
        yield c


# --------------------------------------------------------------------------
# isolation, applied to every test
# --------------------------------------------------------------------------

def _is_loopback(host) -> bool:
    if not isinstance(host, str):
        return True                       # AF_UNIX paths arrive as bytes
    if host.startswith("/") or host in ("", "localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def own_lock(tmp_path_factory, monkeypatch):
    """The lock that an update, install.py and `reconfigure` share, in a
    place of the test's own instead of /run. Returns its path."""
    from smartdns_dash import oplock, updater
    path = str(tmp_path_factory.mktemp("lock") / "smartdns-dashboard.lock")
    monkeypatch.setattr(oplock, "PATH", path)
    monkeypatch.setattr(updater, "LOCK", path)
    monkeypatch.setattr(updater, "_lock_fd", None)
    monkeypatch.delenv(updater.LOCK_FD_VAR, raising=False)
    return path


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    """A proxy of the machine that runs the tests would answer in place of
    the network, which no test may reach."""
    for name in list(os.environ):
        if name.lower().endswith("_proxy"):
            monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Refuse any connection or lookup that would leave this machine."""
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_sendto = socket.socket.sendto
    real_getaddrinfo = socket.getaddrinfo

    def target(address):
        return address[0] if isinstance(address, tuple) else address

    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) \
                and not _is_loopback(target(address)):
            raise OSError(f"test tried to reach the network: {address!r}")
        return real_connect(self, address)

    def connect_ex(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) \
                and not _is_loopback(target(address)):
            raise OSError(f"test tried to reach the network: {address!r}")
        return real_connect_ex(self, address)

    def sendto(self, data, *args):
        address = args[-1]
        if self.family in (socket.AF_INET, socket.AF_INET6) \
                and not _is_loopback(target(address)):
            raise OSError(f"test tried to reach the network: {address!r}")
        return real_sendto(self, data, *args)

    def getaddrinfo(host, *args, **kwargs):
        if host is not None and not _is_loopback(host):
            try:
                ipaddress.ip_address(host)    # a literal needs no lookup
            except ValueError:
                raise socket.gaierror(
                    f"test tried a DNS lookup for {host!r}") from None
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", sendto)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.fixture(autouse=True)
def stub_dig(monkeypatch):
    """`dig` is an external program, so the socket guard cannot see it.

    Without this, the Lookup tests depend on whatever resolver the host
    happens to run and can wait on timeouts. Tests that care about the answer
    set `stub_dig.answers`.
    """
    from smartdns_dash.sources import dnsdist as dd

    class Stub:
        answers: dict = {}

        def __call__(self, name, server, qtype="A", timeout=4.0):
            return {"error": None, "server": server, "qtype": qtype,
                    "answers": list(self.answers.get((name, qtype), []))}

    stub = Stub()
    stub.answers = {}
    monkeypatch.setattr(dd, "dig", stub)
    return stub


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    """A change of both servers waits for minutes between the two, and looks
    whether DNS answers (turns.py). There is no DNS server here; the tests of
    that have one, and set the times themselves."""
    from smartdns_dash import turns
    monkeypatch.setattr(turns, "WAIT_S", 0)
    # Not oftener: the other server takes 120 requests a minute.
    monkeypatch.setattr(turns, "LOOK_S", 0.05)
    monkeypatch.setattr(turns, "ANSWER_S", 60)
    monkeypatch.setattr(turns.Turns, "dns", lambda self: (True, None))
    monkeypatch.setattr(turns.Turns, "stopped", lambda self: "")
    monkeypatch.setattr(turns, "answers_here", lambda host: True)


@pytest.fixture(autouse=True)
def no_firewall(monkeypatch):
    """ufw and its like change this machine's firewall. A test that wants
    them gives the module a pretend `run` of its own."""
    from smartdns_dash import firewall
    real = firewall.shutil.which
    monkeypatch.setattr(firewall.shutil, "which", lambda name, *a, **k: (
        None if name in ("ufw", "iptables", "nft", "firewall-cmd")
        else real(name, *a, **k)))


@pytest.fixture(autouse=True)
def no_login_delay(monkeypatch):
    """The app sleeps after a failed login to blunt guessing. Correct in
    production, dead time in a test."""
    from smartdns_dash import app as appmod
    monkeypatch.setattr(appmod, "FAILED_LOGIN_DELAY", 0)


# --------------------------------------------------------------------------
# helpers, as fixtures
# --------------------------------------------------------------------------

@pytest.fixture
def stack_ports():
    """The ports the dashboard must never take: SSH, DNS, sniproxy (80, 443),
    dnsdist's console and web API, node_exporter. Written out here and not
    read from the program: a port that is dropped there must fail a test."""
    return (22, 53, 80, 443, 5199, 8083, 9100)


def _wait_for(predicate, timeout: float = 8.0, interval: float = 0.05):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        got = predicate()
        if got:
            return got
        time.sleep(interval)
    return None


@pytest.fixture
def wait_for():
    """Poll until `predicate()` returns something truthy, then return it.

    The background pollers are asynchronous, so a fixed sleep is a race that
    passes alone and fails under load. Returns None on timeout so the caller's
    own assertion produces the useful message.
    """
    return _wait_for


def _log_line(seconds_ago: float, sni: str, from_origin: int, to_origin: int,
              client: str = "198.51.100.20") -> str:
    ts = (datetime.datetime.now()
          - datetime.timedelta(seconds=seconds_ago)).strftime(
              "%Y-%m-%d %H:%M:%S")
    origin = "NONE" if not sni else "203.0.113.156:443"
    return (f"{ts} {client}:39460 -> 192.0.2.46:443 -> {origin} "
            f"[{sni}] {from_origin}/{from_origin} bytes tx "
            f"{to_origin}/{to_origin} bytes rx 0.751 seconds\n")


@pytest.fixture
def log_line():
    """An access-log line stamped relative to now.

    Fixed timestamps fall outside the rollup query windows.
    """
    return _log_line


class FromAddress:
    """ASGI wrapper that makes every request appear to come from `addr`.

    The installed Starlette TestClient has no option for the client address,
    and the IP allow-list cannot be tested meaningfully without one.
    """

    def __init__(self, app, addr: str):
        self.app = app
        self.addr = addr

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope = dict(scope, client=(self.addr, 50000))
        await self.app(scope, receive, send)


@pytest.fixture
def from_address():
    """`from_address(app, "203.0.113.45")`: the same app, asked from there."""
    return FromAddress


@pytest.fixture
def client_from():
    """`with client_from(cfg, "203.0.113.45") as c:` - a TestClient whose
    requests arrive from that address."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    def make(cfg, addr):
        return TestClient(FromAddress(create_app(cfg), addr))
    return make


# --------------------------------------------------------------------------
# users instead of addresses
# --------------------------------------------------------------------------

@pytest.fixture
def site(deployment, tmp_path, monkeypatch):
    """`site.had(address, user, from, to, called)`: written as the fetching
    would. The switch is on; `since` is when the notes begin."""
    from smartdns_dash import settings
    from smartdns_dash.activity import store as log
    from smartdns_dash.config import load
    from smartdns_dash.ipnames import adapter, source
    from smartdns_dash.state import AppState
    p = pathlib.Path(deployment.config)
    p.write_text(settings.set_ini(p.read_text(), "activity", "dir",
                                  str(tmp_path / "activity")))
    cfg = load(str(p))

    async def quiet(_self):
        return None
    monkeypatch.setattr(AppState, "_poll_names", quiet)

    class Site:
        now = int(time.time())
        names = source.Names(cfg)

        def had(self, ip, user, start, end=None, shown=""):
            with self.names.table.writing() as w:
                w.put([adapter.Row(ip, user, start, end, shown=shown)])
                w.note({"id": "one", "ok": self.now, "since": w.first()})

        def log(self, *rows):
            """(time, address, name[, bytes]): a connection; with "dns" in
            place of the bytes an answer."""
            w = log.Writer(cfg.activity_dir)
            for t, ip, name, *n in rows:
                if n == ["dns"]:
                    w.add_dns(t, ip, name, 1, 0, True)
                else:
                    w.add_conn(t, ip, name, 10, *(n or [10]), 0.1, 0)
            w.flush()
            w.close()
    s = Site()
    s.cfg = cfg
    with s.names.file.changing() as d:
        d["names"] = {
            "id": "one", "url": "https://panel.example.com", "pin": "",
            "token": "made-up-token-0123456789", "kind": adapter.KIND,
            "on": True, "viewers": True, "first": True, "by": "admin",
            "created": s.now}
    return s


@pytest.fixture
def as_role(site):
    """as_role("viewer"): that one, signed in. `c.ask(path, **body)`, or
    c.ask(path, 403, **body) where it is refused."""
    from fastapi.testclient import TestClient

    from smartdns_dash import users
    from smartdns_dash.app import create_app
    people = users.Users(site.cfg)
    for role in ("viewer", "logs", "support"):
        people.add(f"one-{role}", VIEWER_PASSWORD, role)
    with TestClient(create_app(site.cfg)) as c:
        def sign_in(role):
            c.cookies.clear()
            c.post("/login", data={
                "username": "admin" if role == "operator" else f"one-{role}",
                "password": PASSWORD if role == "operator"
                else VIEWER_PASSWORD})
            c.h = {"X-CSRF-Token": re.search(r'data-csrf="([^"]+)"',
                                             c.get("/").text)[1]}
            return c

        def ask(path, code=200, **body):
            r = c.post(path, headers=c.h, json=body)
            assert r.status_code == code, r.text
            return r.json()

        def look(**body):
            j = ask("/api/activity/search", **body)
            while not j["done"]:
                time.sleep(0.05)
                j = c.get(f"/api/activity/jobs/{j['id']}").json()
            assert not j["error"], j
            return j["result"]
        c.ask, c.look, c.dash = ask, look, c.app.state.dash
        c.store = c.dash.store
        yield sign_in


# --------------------------------------------------------------------------
# a made-up Telegram
# --------------------------------------------------------------------------

BOT = "123456789:" + "made-up_token_" * 3


class MadeUpTelegram:
    """As much of the Bot API as the dashboard uses, on this machine. `next`
    has what goes wrong with the next calls, one after the other."""

    GROUP = "-1001111111111"

    def __init__(self):
        import http.server
        self.token, self.next, self.asked = BOT, [], []
        self.up, self.a_minute, self.clock = True, 0, time.time
        self.groups = {self.GROUP: {"topics": {2, 3, 4, 5, 6, 7, 8, 9}}}
        self.sent: list[dict] = []
        self._lately: list[float] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = json.loads(self.rfile.read(
                    int(self.headers["Content-Length"])))
                with outer._lock:
                    if not outer.up:
                        return self.cut()
                    how = outer.next.pop(0) if outer.next else ""
                    if how == "cut before":
                        return self.cut()
                    status, answer = outer.does(self.path, body, how)
                if how == "cut":
                    return self.cut()
                if how == "late":
                    time.sleep(1)
                raw = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def cut(self):
                self.close_connection = True
                self.connection.shutdown(2)

            def handle(self):
                try:
                    super().handle()
                except OSError:
                    pass

            def log_message(self, *_a):
                pass
        self.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever,
                         kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    @staticmethod
    def no(status, text, **parameters):
        return status, {"ok": False, "error_code": status, "description":
                        text, "parameters": parameters}

    def does(self, path, body, how):
        _, bot, method = path.split("/")
        self.asked.append((method, body))
        if isinstance(how, int):
            return self.no(how, "Internal Server Error")
        if isinstance(how, tuple):
            return self.no(*how[:2], **(how[2] if len(how) > 2 else {}))
        if bot != f"bot{self.token}":
            return self.no(401, "Unauthorized")
        if method == "getMe":
            return 200, {"ok": True, "result": {"id": 1, "is_bot": True}}
        group = self.groups.get(str(body["chat_id"]))
        if group is None:
            return self.no(400, "Bad Request: chat not found")
        if group.get("kicked"):
            return self.no(403, "Forbidden: bot was kicked from the "
                           "supergroup chat")
        if group.get("moved"):
            return self.no(400, "Bad Request: group chat was upgraded to a "
                           "supergroup chat", migrate_to_chat_id=int(
                               group["moved"]))
        if group.get("mute"):
            return self.no(400, "Bad Request: not enough rights to send "
                           "text messages to the chat")
        if method == "createForumTopic":
            if group.get("plain"):
                return self.no(400, "Bad Request: the chat is not a forum")
            if not group.get("may_make", True):
                return self.no(400, "Bad Request: not enough rights to "
                               "create a topic")
            time.sleep(group.get("slow", 0))
            topic = max(group["topics"], default=1) + 10
            group["topics"].add(topic)
            group.setdefault("made", []).append(body["name"])
            return 200, {"ok": True, "result": {
                "message_thread_id": topic, "name": body["name"]}}
        now = self.clock()
        self._lately = [t for t in self._lately if t > now - 60]
        if self.a_minute and len(self._lately) >= self.a_minute:
            return self.no(429, "Too Many Requests: retry after 5",
                           retry_after=5)
        self._lately.append(now)
        if method == "sendMessage":
            topic = body.get("message_thread_id")
            if topic is not None and topic not in group["topics"]:
                return self.no(400, "Bad Request: message thread not found")
            m = {"id": len(self.sent) + 1, "chat": str(body["chat_id"]),
                 "topic": topic, "text": body["text"], "at": now,
                 "edits": 0,
                 "silent": body.get("disable_notification", False),
                 "reply": body.get("reply_parameters", {}).get("message_id")}
            self.sent.append(m)
            return 200, {"ok": True, "result": {"message_id": m["id"]}}
        assert method == "editMessageText", method
        m = next((m for m in self.sent if m["id"] == body["message_id"]
                  and not m.get("deleted")), None)
        if m is None:
            return self.no(400, "Bad Request: message to edit not found")
        if m["text"] == body["text"]:
            return self.no(400, "Bad Request: message is not modified")
        m.update(text=body["text"], edits=m["edits"] + 1)
        return 200, {"ok": True, "result": {"message_id": m["id"]}}

    @property
    def texts(self):
        return [m["text"].replace("\u200f", "") for m in self.sent]


@pytest.fixture
def telegram_api(monkeypatch):
    """The dashboard's line to Telegram ends at a made-up one."""
    from smartdns_dash import telegram
    api = MadeUpTelegram()

    def connect(_self):
        if not api.up:
            raise telegram.NotSent(telegram.NOBODY)
        return socket.create_connection(api.server.server_address, 5)
    monkeypatch.setattr(telegram.Line, "connect", connect)
    monkeypatch.setattr(telegram.Line, "wrap", lambda _self, sock: sock)
    yield api
    api.close()
