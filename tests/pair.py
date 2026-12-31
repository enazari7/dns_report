"""Two whole dashboards, for the tests of what a pair does together.

They run in one process, each with its own files. What one sends to the other
goes through `peerapi.transport`, which `lan` points at the other's app
instead of the network: nothing leaves this machine. The fixtures reach every
test through conftest.py.
"""

from __future__ import annotations

import contextvars
import functools
import pathlib
import re
import shutil
import subprocess
import urllib.parse
from types import SimpleNamespace

import pytest

from smartdns_dash import auth, firewall, identity, peerapi, settings
from smartdns_dash.config import load
from smartdns_dash.sources import peer as peermod

A_ADDR, B_ADDR = "192.0.2.1", "192.0.2.2"
A_PORT, B_PORT = 19443, 19444
OPERATOR = "198.51.100.7"


class Ufw:
    """ufw as far as the dashboard uses it; shared by the two dashboards,
    which use different ports."""

    def __init__(self):
        self.rules: list[tuple[str, str, str]] = []

    def text(self) -> str:
        out = ["Status: active", "",
               "     To                         Action      From",
               "     --                         ------      ----"]
        for n, (to, src, comment) in enumerate(self.rules, 1):
            line = f"[{n:2}] {to:<26} ALLOW IN    {src}"
            out.append(f"{line:<70} # {comment}" if comment else line)
        return "\n".join(out) + "\n"

    def __call__(self, args, **kw):
        ok = subprocess.CompletedProcess(args, 0, "", "")
        if args[0] in ("iptables", "nft", "firewall-cmd"):
            return subprocess.CompletedProcess(args, 0, "", "")
        assert args[0] == "ufw", args
        if args[1:] == ["status", "numbered"]:
            return subprocess.CompletedProcess(args, 0, self.text(), "")
        if args[1] == "allow":
            m = re.fullmatch(r"allow from (\S+) to any port (\d+) proto tcp "
                             r"comment (\S+)", " ".join(args[1:]))
            assert m, args
            self.rules.append((f"{m[2]}/tcp", m[1], m[3]))
            return ok
        if args[1:3] == ["--force", "delete"]:
            del self.rules[int(args[3]) - 1]
            return ok
        raise AssertionError(f"the dashboard must not run {args}")

    def ours(self) -> set[str]:
        return {src for to, src, c in self.rules if c == firewall.COMMENT}


# Which of the dashboards is at work; for those tests in which their clocks
# are not the same.
AT = contextvars.ContextVar("at", default="")


def from_header(app, name: str = ""):
    """The app, with the address a request comes from set by the test."""
    async def wrapped(scope, receive, send):
        AT.set(name)
        if scope["type"] == "http":
            for k, v in scope["headers"]:
                if k == b"x-test-from":
                    scope = dict(scope, client=(v.decode(), 50000))
        await app(scope, receive, send)
    return wrapped


class Net:
    """The LAN between the two: (address, port) -> the dashboard there."""

    def __init__(self):
        self.at: dict[tuple[str, int], SimpleNamespace] = {}
        self.sent: list[tuple[str, str]] = []

    def __call__(self, method, url, headers, body, timeout):
        u = urllib.parse.urlsplit(url)
        there = self.at.get((u.hostname, u.port))
        if there is None:
            raise peermod.PeerError(f"cannot reach {u.hostname}:{u.port}")
        if u.scheme == "https" and not there.https:
            raise peerapi.NotTls("wrong version number")
        self.sent.append((method, u.path))
        r = there.client.request(method, u.path, content=body or None,
                                 headers={**headers,
                                          "x-test-from": there.caller})
        return r.status_code, {k.lower(): v for k, v in r.headers.items()}, \
            r.content


def second_tree(deployment, root: pathlib.Path) -> pathlib.Path:
    """The same deployment again, in `root`."""
    shutil.copytree(deployment.root, root, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("history.db*", "lock*"))
    path = root / "config.ini"
    path.write_text(path.read_text().replace(str(deployment.root),
                                             str(root)))
    return path


def change(path: pathlib.Path, *changes) -> None:
    text = path.read_text()
    for section, key, value in changes:
        text = settings.set_ini(text, section, key, value)
    path.write_text(text)


def login(c, who: str = OPERATOR, password: str = "") -> dict:
    c.headers["x-test-from"] = who
    c.post("/login", data={"username": "admin", "password": password})
    return {"X-CSRF-Token": c.get("/").text.split('data-csrf="')[1]
            .split('"')[0]}


@pytest.fixture
def lan(monkeypatch):
    from smartdns_dash import peer_cli
    net = Net()
    monkeypatch.setattr(peerapi, "transport", net)
    monkeypatch.setattr(peer_cli, "_answers",
                        lambda addr, port: (addr, port) in net.at)
    return net


@pytest.fixture
def ufw(monkeypatch):
    """A pretend ufw on each of the two machines, by the dashboard's port."""
    fakes = {A_PORT: Ufw(), B_PORT: Ufw()}
    real = firewall.sync
    monkeypatch.setattr(firewall, "sync",
                        lambda cfg, run=None, was=None: real(
                            cfg, fakes[cfg.port], was))
    monkeypatch.setattr(firewall, "_runner", fakes[A_PORT])
    monkeypatch.setattr(firewall.shutil, "which",
                        lambda name, *a, **k: f"/usr/sbin/{name}")
    return fakes


# scrypt is slow on purpose. The same password is checked against the same hash
# for real once per session, not for each of the dashboards of every test.
checked_once = functools.lru_cache(maxsize=None)(auth.verify_password)


@pytest.fixture
def two(deployment, tmp_path_factory, lan, ufw, monkeypatch):
    """Two dashboards, ALPHA at A_ADDR and BRAVO at B_ADDR, not paired.
    Each is logged in as its operator."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    monkeypatch.setattr(identity, "_systemctl", lambda *a: False)
    monkeypatch.setattr(auth, "verify_password", checked_once)
    paths = {"a": pathlib.Path(deployment.config),
             "b": second_tree(deployment, tmp_path_factory.mktemp("bravo"))}
    for which, name, addr, port, allow in (
            ("a", "ALPHA", A_ADDR, A_PORT, OPERATOR),
            ("b", "BRAVO", B_ADDR, B_PORT, OPERATOR)):
        change(paths[which], ("server", "name", name),
             ("server", "bind", addr), ("server", "port", str(port)),
             ("server", "exposed", "true"),
             ("server", "allow_ips", allow),
             ("activity", "dir", str(paths[which].parent / "activity")))
    out = SimpleNamespace(net=lan, ufw=ufw, paths=paths)
    apps = [from_header(create_app(load(str(paths[x]))), x) for x in "ab"]
    with TestClient(apps[0]) as ca, TestClient(apps[1]) as cb:
        for which, c, addr, port, caller in (("a", ca, A_ADDR, A_PORT, B_ADDR),
                                             ("b", cb, B_ADDR, B_PORT, A_ADDR)):
            app = c.app
            while not hasattr(app, "state"):     # through from_header
                app = next(c.cell_contents for c in app.__closure__
                           if callable(c.cell_contents))
            side = SimpleNamespace(
                client=c, app=app, state=app.state.dash, cfg=app.state.cfg,
                path=paths[which], addr=addr, port=port,
                h=login(c, password=deployment.password),
                domains=pathlib.Path(app.state.cfg.domains))
            setattr(out, which, side)
            lan.at[(addr, port)] = SimpleNamespace(
                client=c, https=False, caller=caller)
        yield out


def pair(two) -> str:
    """Pair them through the panel: offer on ALPHA, pair on BRAVO. Returns
    the secret."""
    r = two.a.client.post("/api/settings/peer/offer", headers=two.a.h)
    assert r.status_code == 200, r.text
    offer = r.json()
    assert offer["addresses"] == [A_ADDR] and offer["port"] == A_PORT
    r = two.b.client.post("/api/settings/peer/pair", headers=two.b.h, json={
        "host": A_ADDR, "port": A_PORT, "secret": offer["secret"]})
    assert r.status_code == 200, r.text
    return offer["secret"]


def audit(side) -> list[dict]:
    return side.state.store.audit_log(limit=500)
