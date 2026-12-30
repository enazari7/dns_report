"""The signed API between two dashboards (peerapi, peer_routes).

Two whole dashboards run here, in one process, each with its own files. What
one sends to the other goes through `peerapi.transport`, which a test points
at the other's app instead of the network: nothing leaves this machine.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import threading
import time
import urllib.parse
from types import SimpleNamespace

import pytest

from smartdns_dash import (
    firewall,
    i18n,
    identity,
    neighbour,
    peerapi,
    settings,
)
from smartdns_dash.config import load
from smartdns_dash.sources import domains
from smartdns_dash.sources import peer as peermod

A_ADDR, B_ADDR = "192.0.2.1", "192.0.2.2"
A_PORT, B_PORT = 19443, 19444
OPERATOR = "198.51.100.7"
NEW = "dl.newgame.net"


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


def _from_header(app):
    """The app, with the address a request comes from set by the test."""
    async def wrapped(scope, receive, send):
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


def _second_tree(deployment, root: pathlib.Path) -> pathlib.Path:
    """The same deployment again, in `root`."""
    shutil.copytree(deployment.root, root, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("history.db*", "lock*"))
    path = root / "config.ini"
    path.write_text(path.read_text().replace(str(deployment.root),
                                             str(root)))
    return path


def _set(path: pathlib.Path, *changes) -> None:
    text = path.read_text()
    for section, key, value in changes:
        text = settings.set_ini(text, section, key, value)
    path.write_text(text)


def _login(c, who: str = OPERATOR, password: str = "") -> dict:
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


@pytest.fixture
def two(deployment, tmp_path_factory, lan, ufw, monkeypatch):
    """Two dashboards, ALPHA at A_ADDR and BRAVO at B_ADDR, not paired.
    Each is logged in as its operator."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    monkeypatch.setattr(identity, "_systemctl", lambda *a: False)
    paths = {"a": pathlib.Path(deployment.config),
             "b": _second_tree(deployment, tmp_path_factory.mktemp("bravo"))}
    for which, name, addr, port, allow in (
            ("a", "ALPHA", A_ADDR, A_PORT, OPERATOR),
            ("b", "BRAVO", B_ADDR, B_PORT, OPERATOR)):
        _set(paths[which], ("server", "name", name),
             ("server", "bind", addr), ("server", "port", str(port)),
             ("server", "exposed", "true"),
             ("server", "allow_ips", allow))
    out = SimpleNamespace(net=lan, ufw=ufw, paths=paths)
    with TestClient(_from_header(create_app(load(str(paths["a"]))))) as ca, \
            TestClient(_from_header(create_app(load(str(paths["b"]))))) as cb:
        for which, c, addr, port, caller in (("a", ca, A_ADDR, A_PORT, B_ADDR),
                                             ("b", cb, B_ADDR, B_PORT, A_ADDR)):
            app = c.app
            while not hasattr(app, "state"):     # through _from_header
                app = app.__closure__[0].cell_contents
            side = SimpleNamespace(
                client=c, app=app, state=app.state.dash, cfg=app.state.cfg,
                path=paths[which], addr=addr, port=port,
                h=_login(c, password=deployment.password),
                domains=pathlib.Path(app.state.cfg.domains))
            setattr(out, which, side)
            lan.at[(addr, port)] = SimpleNamespace(
                client=c, https=False, caller=caller)
        yield out


def _pair(two) -> str:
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


def _audit(side) -> list[dict]:
    return side.state.store.audit_log(limit=500)


def _signed(secret: str, method: str, path: str, body: bytes = b"",
            **kw) -> dict:
    return {**peerapi.sign(secret, method, path, body, **kw),
            "x-test-from": B_ADDR}


# --------------------------------------------------------------------------
# pairing
# --------------------------------------------------------------------------

def test_two_dashboards_pair_and_then_talk_only_through_the_api(two):
    secret = _pair(two)
    a, b = two.a.cfg, two.b.cfg
    # Both keep the pairing: the other's address, port, name and identity.
    assert (a.peer_host, a.peer_port, a.peer_name) == (B_ADDR, B_PORT,
                                                       "BRAVO")
    assert (b.peer_host, b.peer_port, b.peer_name) == (A_ADDR, A_PORT,
                                                       "ALPHA")
    assert a.peer_api_secret == b.peer_api_secret == secret
    assert a.peer_remote_hostname and b.peer_remote_hostname
    assert peerapi.method(a) == peerapi.method(b) == "api"
    # In the file, which is root's alone, and taken up without a restart.
    for side in (two.a, two.b):
        assert load(str(side.path)).peer_api_secret == secret
        assert os.stat(side.path).st_mode & 0o777 == 0o600
        assert not settings.staged(side.cfg)
    # The offer is used up.
    assert peerapi.read_offer(str(two.paths["a"])) is None
    # Each side asks the other, and the answer is the other's.
    got = two.b.client.post("/api/settings/peer/test", headers=two.b.h).json()
    assert got["ok"] is True and got["method"] == "api", got
    assert got["identity"]["name"] == "ALPHA"
    got = two.a.client.post("/api/settings/peer/test", headers=two.a.h).json()
    assert got["ok"] is True and got["identity"]["name"] == "BRAVO", got
    diff = two.b.client.get("/api/peer/diff").json()
    assert diff["in_sync"] is True


def test_the_secret_is_shown_once_and_never_again(two, capfd):
    secret = _pair(two)
    for side in (two.a, two.b):
        page = side.client.get("/api/settings").text
        assert secret not in page
        assert json.loads(page)["peer"]["method"] == "api"
        rows = json.dumps(_audit(side))
        assert secret not in rows
        assert "api_secret" in rows       # that it was stored, not what
        db = side.cfg.history_path
        side.state.store.close()
        for f in pathlib.Path(db).parent.glob(pathlib.Path(db).name + "*"):
            assert secret.encode() not in f.read_bytes()
    out, err = capfd.readouterr()
    assert secret not in out + err


def test_pairing_puts_each_on_the_others_allow_list_and_firewall(two):
    assert two.ufw[A_PORT].ours() == two.ufw[B_PORT].ours() == set()
    _pair(two)
    assert two.a.cfg.allow_ips == [OPERATOR, B_ADDR]
    assert two.b.cfg.allow_ips == [OPERATOR, A_ADDR]
    # For the dashboard's port only, with the dashboard's own tag.
    assert two.ufw[A_PORT].ours() == {OPERATOR, B_ADDR}
    assert two.ufw[B_PORT].ours() == {OPERATOR, A_ADDR}
    assert {to for to, _, _ in two.ufw[A_PORT].rules} == {f"{A_PORT}/tcp"}
    assert {to for to, _, _ in two.ufw[B_PORT].rules} == {f"{B_PORT}/tcp"}
    for side, other in ((two.a, B_ADDR), (two.b, A_ADDR)):
        assert side.cfg.peer_added_allow == other
        entry = next(e for e in _audit(side)
                     if e["action"] == "firewall"
                     and other in (e["target"] or ""))
        assert entry["outcome"] == "applied"

    # Unpairing takes away what pairing added, and only that.
    r = two.a.client.post("/api/settings/peer/unpair", headers=two.a.h)
    assert r.status_code == 200, r.text
    assert two.a.cfg.allow_ips == [OPERATOR]
    assert two.ufw[A_PORT].ours() == {OPERATOR}
    assert two.a.cfg.peer_api_secret == "" and peerapi.method(
        two.a.cfg) == "ssh"
    assert load(str(two.a.path)).peer_api_secret == ""
    # The other one is told nothing, and is refused from now on.
    got = two.b.client.post("/api/settings/peer/test", headers=two.b.h).json()
    assert got["ok"] is False and "allow-list" in got["reason"]["en"], got
    two.b.client.post("/api/settings/peer/unpair", headers=two.b.h)
    assert two.b.cfg.allow_ips == [OPERATOR]
    assert two.ufw[B_PORT].ours() == {OPERATOR}


def test_a_pairing_never_leaves_an_empty_allow_list(cfg):
    """An empty one lets everybody in. The page never leaves the other server
    alone on it; a hand may."""
    c = dataclasses.replace(cfg, allow_ips=["192.0.2.2"], peer_enabled=True,
                            peer_added_allow="192.0.2.2")
    plain, _ = peerapi.unpair_changes(c)
    assert ("server", "allow_ips", "127.0.0.1") in plain
    # Paired anew, from another address.
    plain, _ = peerapi.pair_changes(c, "192.0.2.3", 9443, "B", "s", "http",
                                    "b", "")
    assert ("server", "allow_ips", "192.0.2.3") in plain
    assert ("peer", "added_allow", "192.0.2.3") in plain


def test_an_address_that_was_allowed_before_stays_after_unpairing(two):
    _set(two.a.path, ("server", "allow_ips", f"{OPERATOR}, 192.0.2.0/24"))
    two.a.cfg.allow_ips = [OPERATOR, "192.0.2.0/24"]
    _pair(two)
    assert two.a.cfg.allow_ips == [OPERATOR, "192.0.2.0/24"]
    assert two.a.cfg.peer_added_allow == ""
    two.a.client.post("/api/settings/peer/unpair", headers=two.a.h)
    assert two.a.cfg.allow_ips == [OPERATOR, "192.0.2.0/24"]


def test_an_empty_allow_list_stays_empty(two):
    """Empty means everybody; with only the peer on it nobody else could
    open the dashboard."""
    two.a.cfg.allow_ips = []
    _set(two.a.path, ("server", "allow_ips", ""))
    _pair(two)
    assert two.a.cfg.allow_ips == []
    assert two.a.cfg.peer_added_allow == ""


def test_an_offer_is_used_once_and_expires(two):
    r = two.a.client.post("/api/settings/peer/offer", headers=two.a.h).json()
    me = peerapi.me(two.b.cfg)
    peerapi.hello(A_ADDR, A_PORT, r["secret"], me)
    with pytest.raises(peerapi.Refused) as e:
        peerapi.hello(A_ADDR, A_PORT, r["secret"], me)
    assert e.value.status == 403
    # An old offer.
    secret = peerapi.make_offer(str(two.paths["a"]), "x",
                                now=time.time() - peerapi.OFFER_S - 5)
    with pytest.raises(peerapi.Refused):
        peerapi.hello(A_ADDR, A_PORT, secret["secret"], me)


def test_without_an_offer_the_allow_list_still_keeps_strangers_out(two):
    """The hello may come from an address not yet on the list, but only
    while an offer is open."""
    secret = peerapi.new_secret()
    body = json.dumps(peerapi.me(two.b.cfg)).encode()
    path = peerapi.PREFIX + "hello"
    r = two.a.client.post(path, content=body,
                          headers=_signed(secret, "POST", path, body))
    assert r.status_code == 403 and "allow-list" in r.text
    two.a.client.post("/api/settings/peer/offer", headers=two.a.h)
    r = two.a.client.post(path, content=body,
                          headers=_signed(secret, "POST", path, body))
    assert r.status_code == 403 and r.json()["code"] == "unknown"
    # Nothing but the hello.
    path = peerapi.PREFIX + "version"
    r = two.a.client.get(path, headers=_signed(secret, "GET", path))
    assert r.status_code == 403 and "allow-list" in r.text


def test_a_viewer_cannot_pair_or_unpair(two, deployment):
    c = two.a.client
    c.post("/logout", headers=two.a.h)
    c.post("/login", data={"username": "viewer",
                           "password": deployment.viewer_password})
    for what in ("offer", "pair", "unpair"):
        r = c.post(f"/api/settings/peer/{what}", headers=two.a.h, json={})
        assert r.status_code == 403, (what, r.text)
    assert peerapi.read_offer(str(two.paths["a"])) is None


def test_pairing_from_the_command_line(two, capsys, tmp_path):
    from smartdns_dash.__main__ import main
    assert main(["-c", str(two.paths["a"]), "peer", "pair", "--show"]) == 0
    out = capsys.readouterr().out
    secret = re.search(r"secret\s+([0-9a-f]{64})", out)[1]
    assert f"port     {A_PORT}" in out and A_ADDR in out
    f = tmp_path / "secret"
    f.write_text(secret + "\n")
    f.chmod(0o600)
    assert main(["-c", str(two.paths["b"]), "peer", "pair", "--host", A_ADDR,
                 "--port", str(A_PORT), "--secret-file", str(f)]) == 0
    out, err = capsys.readouterr()
    assert secret not in out + err
    b = load(str(two.paths["b"]))
    assert b.peer_api_secret == secret and b.peer_name == "ALPHA"
    assert two.a.cfg.peer_host == B_ADDR            # the running one, live
    assert main(["-c", str(two.paths["b"]), "peer", "test"]) == 0
    assert "signed API" in capsys.readouterr().out
    assert main(["-c", str(two.paths["b"]), "peer", "unpair"]) == 0
    assert load(str(two.paths["b"])).peer_api_secret == ""
    assert main(["-c", str(two.paths["b"]), "peer", "test"]) != 0
    actions = [e["action"] for e in two.b.state.store.audit_log()]
    assert {"settings:peer-pair", "settings:peer-unpair",
            "peer-test"} <= set(actions)


def test_a_copied_pairing_is_not_kept_by_a_new_identity(two, monkeypatch,
                                                        capsys):
    from smartdns_dash.__main__ import main
    secret = _pair(two)
    two.b.state.store.close()
    monkeypatch.setattr(identity, "service_active", lambda: False)
    monkeypatch.setattr("smartdns_dash.__main__.not_an_address_here",
                        lambda addr: False)
    rc = main(["-c", str(two.paths["b"]), "reconfigure", "--new-identity",
               "--password", "a new long password here"])
    assert rc == 0, capsys.readouterr()
    assert secret not in capsys.readouterr().out
    assert load(str(two.paths["b"])).peer_api_secret == ""


def test_a_broken_secret_in_the_file_is_named_but_not_shown(two):
    from smartdns_dash.config import ConfigError
    _set(two.a.path, ("peer", "api_secret", "not-hex-but-secret-ish"))
    with pytest.raises(ConfigError) as e:
        load(str(two.a.path))
    assert "[peer] api_secret" in str(e.value)
    assert "secret-ish" not in str(e.value)


# --------------------------------------------------------------------------
# the signature
# --------------------------------------------------------------------------

@pytest.fixture
def paired(two):
    two.secret = _pair(two)
    return two


def test_a_signed_request_is_answered_and_the_answer_is_signed(paired):
    path = peerapi.PREFIX + "version"
    h = _signed(paired.secret, "GET", path)
    r = paired.a.client.get(path, headers=h)
    assert r.status_code == 200 and r.json()["name"] == "ALPHA"
    assert r.headers[peerapi.H_SIG] == peerapi.answer_signature(
        paired.secret, h[peerapi.H_NONCE], 200, r.content)


def test_a_wrong_secret_is_refused(paired):
    path = peerapi.PREFIX + "domains"
    other = peerapi.new_secret()
    r = paired.a.client.get(path, headers=_signed(other, "GET", path))
    assert r.status_code == 403 and r.json()["code"] == "unknown"
    assert "content" not in r.json()
    # The right key named, the signature made with another secret.
    h = _signed(other, "GET", path)
    h[peerapi.H_KEY] = peerapi.key_id(paired.secret)
    r = paired.a.client.get(path, headers=h)
    assert r.status_code == 401 and r.json()["code"] == "signature"
    refused = [e for e in _audit(paired.a) if e["outcome"] == "refused"
               and e["action"] == "peer-api:domains"]
    assert len(refused) == 2 and refused[0]["actor_ip"] == B_ADDR


def test_an_old_timestamp_is_refused_and_says_the_clocks_differ(paired):
    path = peerapi.PREFIX + "version"
    r = paired.a.client.get(path, headers=_signed(
        paired.secret, "GET", path, now=time.time() - 300))
    assert r.status_code == 401 and r.json()["code"] == "clock"
    assert "clocks of the two servers differ by 300" in \
        r.json()["detail"]["en"]
    ok = paired.a.client.get(path, headers=_signed(
        paired.secret, "GET", path, now=time.time() - 30))
    assert ok.status_code == 200
    # And through the client, which the other server's clock is ahead of.
    sign = peerapi.sign
    with pytest.MonkeyPatch.context() as m:
        m.setattr(peerapi, "sign", lambda *a, **k: sign(
            *a, **k, now=time.time() + 120))
        got = peerapi.test(peerapi.link_of(paired.b.cfg))
    assert got["ok"] is False and "clocks" in got["reason"]["en"], got


def test_a_replayed_request_is_not_run_twice(paired):
    path = peerapi.PREFIX + "version"
    h = _signed(paired.secret, "GET", path)
    assert paired.a.client.get(path, headers=h).status_code == 200
    r = paired.a.client.get(path, headers=h)
    assert r.status_code == 401 and r.json()["code"] == "replay"


def test_a_body_changed_after_signing_is_refused(paired):
    path = peerapi.PREFIX + "apply"
    before = paired.a.domains.read_bytes()
    body = json.dumps({"content": "", "sha256": "", "expected_sha256": "",
                       "action": "add", "target": "x"}).encode()
    h = _signed(paired.secret, "POST", path, body)
    r = paired.a.client.post(path, content=body.replace(b'"x"', b'"y"'),
                             headers=h)
    assert r.status_code == 401 and r.json()["code"] == "signature"
    assert paired.a.domains.read_bytes() == before


def test_a_signature_from_another_address_is_refused(paired):
    path = peerapi.PREFIX + "version"
    h = {**_signed(paired.secret, "GET", path), "x-test-from": OPERATOR}
    r = paired.a.client.get(path, headers=h)
    assert r.status_code == 403 and r.json()["code"] == "address"


def test_a_browser_session_cannot_use_the_peer_api(paired):
    c, h = paired.a.client, paired.a.h
    before = paired.a.domains.read_bytes()
    assert c.get("/api/status").status_code == 200        # logged in
    for method, name in (("GET", "version"), ("GET", "domains"),
                         ("POST", "apply"), ("POST", "hello")):
        r = c.request(method, peerapi.PREFIX + name, headers=h, json={})
        assert r.status_code == 401, (name, r.text)
        assert r.json()["code"] == "unsigned"
    assert paired.a.domains.read_bytes() == before


def test_a_signature_opens_nothing_but_the_peer_api(paired):
    c = paired.a.client
    for method, path in (("GET", "/api/status"), ("GET", "/api/settings"),
                         ("POST", "/api/domains/preview"),
                         ("POST", "/api/settings/peer/unpair")):
        h = _signed(paired.secret, method, path, b"{}")
        r = c.request(method, path, content=b"{}", headers=h)
        assert r.status_code == 403, (path, r.text)
        assert "peer API" in r.text or "/api/peer/v1/" in r.text
    # Not even together with an operator's session.
    path = "/api/settings/peer/unpair"
    r = c.post(path, content=b"{}", headers={
        **paired.a.h, **_signed(paired.secret, "POST", path, b"{}")})
    assert r.status_code == 403 and peerapi.paired(paired.a.cfg)
    assert any(e["action"] == "peer-api:other" for e in _audit(paired.a))


def test_too_many_requests_are_refused(two, monkeypatch, deployment):
    monkeypatch.setattr(peerapi, "RATE", 3)
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    cfg = two.a.cfg
    two.a.client.post("/api/settings/peer/offer", headers=two.a.h)
    with TestClient(_from_header(create_app(cfg))) as c:
        path = peerapi.PREFIX + "version"
        codes = [c.get(path, headers={"x-test-from": OPERATOR}).status_code
                 for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]


# --------------------------------------------------------------------------
# "apply to both" through the API
# --------------------------------------------------------------------------

def _apply_both(two) -> dict:
    c, h = two.b.client, two.b.h
    p = c.post("/api/domains/preview", headers=h,
               json={"action": "add", "domain": NEW}).json()
    assert p["both"] is True, p
    return c.post("/api/domains/apply-both", headers=h, json={
        "token": p["token"], "confirm": p["target"]}).json()


def test_apply_to_both_writes_the_other_server_first_through_the_api(
        paired, monkeypatch):
    def no_ssh(*a, **k):
        raise AssertionError("SSH used although the two are paired")
    for name in ("fetch_via_ssh", "apply_remote", "test", "check_ssh"):
        monkeypatch.setattr(peermod, name, no_ssh)
    r = _apply_both(paired)
    assert r["ok"] is True, r
    assert r["peer"]["method"] == "api" and r["peer"]["state"] == "changed"
    assert paired.a.domains.read_bytes() == paired.b.domains.read_bytes()
    assert NEW in paired.a.domains.read_text()
    sent = [p for _, p in paired.net.sent]
    assert sent.index(peerapi.PREFIX + "apply") == len(sent) - 1
    a_entry = next(e for e in _audit(paired.a) if e["action"] == "mirror:add")
    assert a_entry["actor"] == "peer:BRAVO" and a_entry["outcome"] == "applied"
    assert NEW in a_entry["diff"] and a_entry["backup"].endswith(".peer")
    b_entry = next(e for e in _audit(paired.b) if e["action"] == "mirror:add")
    assert b_entry["actor"] == "admin" and b_entry["outcome"] == "applied"


def _regenerated(two, log: pathlib.Path):
    """Whose update script runs from now on, in order."""
    for which in "ab":
        script = pathlib.Path(getattr(two, which).cfg.update_script)
        script.write_text(f"#!/bin/sh\necho {which} >> {log}\n")
    return lambda: log.read_text().split() if log.exists() else []


def test_sorting_on_both_servers_restarts_neither(paired, tmp_path):
    ran = _regenerated(paired, tmp_path / "ran.log")
    c, h = paired.b.client, paired.b.h
    p = c.post("/api/domains/preview", headers=h, json={
        "action": "move", "names": ["codmwest.com"], "group": "west"}).json()
    assert p["ok"] and p["both"] and p["names_same"] is True, p
    r = c.post("/api/domains/apply-both", headers=h, json={
        "token": p["token"], "confirm": "west"}).json()
    assert r["ok"] is True, r
    assert r["local"]["names_same"] is r["peer"]["names_same"] is True
    assert paired.a.domains.read_bytes() == paired.b.domains.read_bytes()
    assert ran() == []
    for side in (paired.a, paired.b):
        [row] = [e for e in _audit(side) if e["action"] == "mirror:move"]
        assert i18n.NAMES_SAME["en"] in row["detail"] and row["backup"]
    # Other names: both, as ever.
    assert _apply_both(paired)["ok"] is True
    assert ran() == ["a", "b"]


@pytest.mark.parametrize("direction,writes", [("push", "a"), ("pull", "b")])
def test_a_sync_restarts_only_for_other_names(paired, tmp_path,
                                              direction, writes):
    ran = _regenerated(paired, tmp_path / "ran.log")
    source = paired.b if writes == "a" else paired.a
    _differ_in_comments_and_disabled_lines(source)
    p, r = _sync(paired.b, direction)
    assert p["names_same"] is True and p["restarts_always"] is False
    assert r.json()["ok"] is r.json()["names_same"] is True, r.text
    assert paired.a.domains.read_bytes() == paired.b.domains.read_bytes()
    assert ran() == []
    source.domains.write_text(source.domains.read_text() + "z.example.org\n")
    p, r = _sync(paired.b, direction)
    assert p["names_same"] is False and r.json()["names_same"] is False
    assert r.json()["ok"] is True and ran() == [writes]


@pytest.mark.parametrize("test,always", [
    ({"method": "api", "version": "1.10.4"}, True),
    ({"method": "api", "version": "1.11.0"}, False),
    ({"method": "api", "version": "2.0.0"}, False),
    ({"method": "api", "version": None}, True),
    ({"method": "ssh", "version": "1.3.3"}, False),
])
def test_an_older_server_is_known_to_restart_with_every_write(test, always):
    assert peerapi.restarts_always(test) is always


def test_the_page_hears_that_the_other_server_is_an_older_one(
        paired, monkeypatch):
    c = paired.b.client
    assert c.get("/api/peer/ready").json()["restarts_always"] is False
    monkeypatch.setattr(peerapi, "test", lambda link: {
        "ok": True, "ssh": False, "method": "api", "version": "1.10.4",
        "reason": None, "identity": None})
    paired.b.state.peer_test = None
    _differ_in_comments_and_disabled_lines(paired.b)
    assert c.get("/api/peer/ready").json()["restarts_always"] is True
    p, _ = _sync(paired.b, "push", confirm="?")
    assert (p["restarts_always"], p["their_version"]) == (True, "1.10.4")


def test_covered_entries_are_taken_out_on_both_servers(paired):
    """Reviewed on one, and the same lines switched off on the other."""
    names = ["west-tdm.codmwest.com"]
    c, h = paired.b.client, paired.b.h
    p = c.post("/api/domains/preview", headers=h, json={
        "action": "redundant", "names": names}).json()
    assert p["ok"] is True and p["both"] is True, p
    r = c.post("/api/domains/apply-both", headers=h, json={
        "token": p["token"], "confirm": p["target"]}).json()
    assert r["ok"] is True, r
    assert paired.a.domains.read_bytes() == paired.b.domains.read_bytes()
    for side, actor in ((paired.a, "peer:BRAVO"), (paired.b, "admin")):
        got = domains.parse(str(side.domains))
        assert names[0] not in got.active and "codmwest.com" in got.active
        [row] = [e for e in _audit(side) if e["action"] == "mirror:redundant"]
        assert (row["actor"], row["outcome"], row["target"]) == (
            actor, "applied", p["target"])
        assert "-" + names[0] in row["diff"] and row["backup"]


def test_the_other_server_refuses_a_list_that_changed_since_it_was_read(
        paired):
    link = peerapi.link_of(paired.b.cfg)
    before = paired.a.domains.read_bytes()
    stale = hashlib.sha256(before + b"#\n").hexdigest()
    got = peerapi.apply(link, before.decode() + NEW + "\n", stale, "add",
                        NEW, "admin", timeout=30)
    assert got["ok"] is False and got["differs"] is True
    assert got["state"] == "unchanged"
    assert paired.a.domains.read_bytes() == before
    entry = next(e for e in _audit(paired.a) if e["action"] == "mirror:add")
    assert entry["outcome"] == "refused"


def test_two_files_with_the_same_names_but_other_lines_are_not_written(
        paired):
    paired.a.domains.write_text(paired.a.domains.read_text()
                                + "# a comment only there\n")
    before = (paired.a.domains.read_bytes(), paired.b.domains.read_bytes())
    r = _apply_both(paired)
    assert r["ok"] is False and "comments, groups" in r["error"]["en"]
    assert (paired.a.domains.read_bytes(),
            paired.b.domains.read_bytes()) == before
    assert peerapi.PREFIX + "apply" not in [p for _, p in paired.net.sent]


def test_a_failed_restart_over_there_puts_its_old_list_back(paired,
                                                           tmp_path,
                                                           monkeypatch):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    log = tmp_path / "systemctl.log"
    (bin_ / "systemctl").write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> {log}\n'
        f'[ "$*" = "restart dnsdist" ] && [ ! -e {tmp_path}/failed ] '
        f"&& touch {tmp_path}/failed && echo 'unit failed' >&2 && exit 1\n"
        "exit 0\n")
    (bin_ / "systemctl").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    paired.a.cfg.restart = ["sniproxy", "dnsdist"]
    before = (paired.a.domains.read_bytes(), paired.b.domains.read_bytes())
    r = _apply_both(paired)
    assert r["ok"] is False and r["local"] is None, r
    assert r["peer"]["state"] == "unchanged" and r["peer"]["rolled_back"]
    assert "put its old list back" in r["error"]["en"]
    assert (paired.a.domains.read_bytes(),
            paired.b.domains.read_bytes()) == before
    assert log.read_text().split("\n")[:4] == [
        "restart sniproxy", "restart dnsdist",
        "restart sniproxy", "restart dnsdist"]
    names = [s["name"] for s in r["peer"]["steps"]]
    assert names[-4:] == ["restore-backup", "rollback update-script",
                          "rollback restart sniproxy",
                          "rollback restart dnsdist"]
    # Both still have the old list: no alert that they differ.
    assert not (paired.b.state.last_peer_diff or {}).get("split")


def test_the_other_server_refuses_while_it_is_writing(paired):
    paired.a.state.write_lock.acquire()
    try:
        r = _apply_both(paired)
    finally:
        paired.a.state.write_lock.release()
    assert r["ok"] is False and r["local"] is None
    assert "already running" in r["peer"]["error"]["en"]
    assert NEW not in paired.b.domains.read_text()


def test_apply_to_both_needs_the_signed_api_on_1_6_0(paired, monkeypatch):
    monkeypatch.setattr(peerapi, "__version__", "1.5.3")
    r = paired.b.client.get("/api/peer/ready").json()
    assert r["ok"] is False and "1.6.0" in r["reason"]["en"], r
    out = _apply_both(paired)
    assert "1.6.0" in json.dumps(out)
    assert NEW not in paired.a.domains.read_text()


def test_apply_to_both_is_refused_without_a_working_connection(paired):
    del paired.net.at[(A_ADDR, A_PORT)]
    r = paired.b.client.get("/api/peer/ready").json()
    assert r["ok"] is False and "cannot reach" in r["reason"]["en"]


def test_unpaired_servers_still_use_ssh(two, monkeypatch):
    """Until both run 1.6.0 and are paired."""
    cfg = two.b.cfg
    cfg.peer_enabled, cfg.peer_host = True, A_ADDR
    sent = []
    monkeypatch.setattr(peermod, "fetch_via_ssh",
                        lambda *a, **k: two.b.domains.read_text())
    monkeypatch.setattr(peermod, "test", lambda *a: {
        "ok": True, "ssh": True, "version": "1.3.3", "reason": None})
    monkeypatch.setattr(peermod, "apply_remote", lambda *a: sent.append(a) or {
        "ok": True, "state": "changed", "differs": False, "steps": []})
    r = _apply_both(two)
    assert r["ok"] is True and r["peer"]["method"] == "ssh", r
    assert len(sent) == 1 and two.net.sent == []
    s = two.b.client.get("/api/settings").json()["peer"]
    assert s["method"] == "ssh" and s["pairing"] is None


def test_the_paired_address_is_not_changed_by_hand(paired):
    r = paired.b.client.post("/api/settings/peer", headers=paired.b.h, json={
        "enabled": True, "host": "192.0.2.99", "name": "ALPHA"})
    assert r.status_code == 409 and "Unpair first" in r.text
    assert paired.b.cfg.peer_host == A_ADDR
    r = paired.b.client.post("/api/settings/peer", headers=paired.b.h, json={
        "enabled": True, "host": A_ADDR, "name": "ALPHA-renamed"})
    assert r.status_code == 200 and peerapi.paired(paired.b.cfg)


def test_an_answer_that_the_other_server_did_not_sign_is_not_believed(
        paired, monkeypatch):
    """Somebody between the two must not be able to say "applied" or hand
    over a list of their own."""
    link = peerapi.link_of(paired.b.cfg)
    real = paired.net
    forged = json.dumps({"ok": True, "state": "changed", "steps": [],
                         "differs": False}).encode()
    monkeypatch.setattr(peerapi, "transport",
                        lambda *a: (200, {}, forged))
    got = peerapi.apply(link, "x.example\n", "0" * 64, "add", "x", "admin",
                        timeout=5)
    assert got["ok"] is False and got["state"] == "unknown"
    assert "not signed" in got["error"]
    with pytest.raises(peermod.PeerError, match="not signed"):
        peerapi.fetch(link)
    # A real answer, but to another request.
    old = {}

    def replayed(method, url, headers, body, timeout):
        status, h, data = real(method, url, headers, body, timeout)
        old.setdefault("answer", (status, h, data))
        return old["answer"]
    monkeypatch.setattr(peerapi, "transport", replayed)
    peerapi.call(link, "GET", "version")
    with pytest.raises(peermod.PeerError, match="not signed"):
        peerapi.call(link, "GET", "version")


def test_https_is_used_when_the_other_server_serves_it(two):
    two.net.at[(A_ADDR, A_PORT)].https = True
    _pair(two)
    assert two.b.cfg.peer_scheme == "https"
    assert two.a.cfg.peer_scheme == "http"          # BRAVO serves HTTP
    assert peerapi.link_of(two.b.cfg).url("/x").startswith("https://")


def _open_split(side) -> dict | None:
    return (side.state.last_peer_diff or {}).get("split")


def test_a_change_that_failed_here_after_the_other_server_took_it_is_flagged(
        paired):
    upd = pathlib.Path(paired.b.cfg.update_script)
    upd.write_text("#!/bin/sh\necho broken >&2\nexit 1\n")
    r = _apply_both(paired)
    assert r["ok"] is False and r["peer"]["state"] == "changed", r
    assert "now DIFFER" in r["error"]["en"]
    assert NEW in paired.a.domains.read_text()
    assert NEW not in paired.b.domains.read_text()
    split = _open_split(paired.b)
    assert split and split["peer"] == "changed"


def test_a_connection_lost_during_apply_is_flagged_as_unknown(paired,
                                                             monkeypatch):
    real = paired.net

    def lost(method, url, headers, body, timeout):
        if url.endswith("/apply"):
            real(method, url, headers, body, timeout)
            raise peermod.PeerError("the connection broke")
        return real(method, url, headers, body, timeout)
    monkeypatch.setattr(peerapi, "transport", lost)
    r = _apply_both(paired)
    assert r["ok"] is False and r["peer"]["state"] == "unknown", r
    assert "not known which list" in r["error"]["en"]
    assert NEW not in paired.b.domains.read_text()
    assert _open_split(paired.b)["peer"] == "unknown"


def test_selftest_compares_through_the_api_when_paired(paired, capsys,
                                                       monkeypatch):
    from smartdns_dash.__main__ import main
    monkeypatch.setattr(peermod, "selftest", lambda *a: pytest.fail("SSH"))
    assert main(["-c", str(paired.paths["b"]), "selftest", "peer"]) == 0
    out = capsys.readouterr().out
    assert "signed peer API http://192.0.2.1:19443" in out
    assert "in sync: True" in out


# --------------------------------------------------------------------------
# making one server's file identical to the other's (1.7.0)
# --------------------------------------------------------------------------

def _sync(side, direction: str, confirm: str | None = None,
          shrink: str = "") -> tuple[dict, object]:
    """Preview, then apply with the typed name (the preview's target unless
    `confirm` says otherwise). (preview, apply response)."""
    c, h = side.client, side.h
    p = c.post("/api/peer/sync/preview", headers=h,
               json={"direction": direction})
    assert p.status_code == 200, p.text
    p = p.json()
    if not p["ok"]:
        return p, None
    r = c.post("/api/peer/sync/apply", headers=h, json={
        "token": p["token"], "shrink": shrink,
        "confirm": p["target"] if confirm is None else confirm})
    return p, r


def _differ_in_comments_and_disabled_lines(side) -> None:
    side.domains.write_text(
        side.domains.read_text().replace("# allow-list", "# allow-list v2")
        + "#- old.example.net   # disabled\n# @group extra\n# @end\n")


def test_push_makes_the_other_file_identical_lines_and_all(paired):
    b, a = paired.b, paired.a
    _differ_in_comments_and_disabled_lines(b)
    b.domains.write_text(b.domains.read_text().replace(
        "\nexample.com\n", "\n") + "start.example.org\n")
    p, r = _sync(b, "push")
    # It restarted what is over there, and nothing here.
    assert b.state.health.applied_at() == 0 < a.state.health.applied_at()
    assert p["target"] == "ALPHA" and p["direction"] == "push"
    assert p["start"] == ["start.example.org"]
    assert p["stop"] == ["example.com"]
    kinds = {x["kind"] for x in p["lines"] if x["sign"] in "+-"}
    assert kinds == {"start", "stop", "text"}, p["lines"]
    assert next(x for x in p["lines"]
                if x["kind"] == "start")["text"] == "start.example.org"
    assert p["other"] >= 3
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    assert a.domains.read_bytes() == b.domains.read_bytes()
    there = next(e for e in _audit(a) if e["action"] == "mirror:sync")
    assert there["actor"] == "peer:BRAVO" and there["outcome"] == "applied"
    assert there["backup"].endswith(".sync")
    assert "start.example.org" in there["diff"]
    here = next(e for e in _audit(b) if e["action"] == "sync:push")
    assert here["actor"] == "admin" and here["outcome"] == "applied"
    assert "old.example.net" in here["diff"]
    # The files are the same now: "apply to both" works again.
    assert _apply_both(paired)["ok"] is True


def test_a_preview_of_the_whole_file_that_is_cut_says_so(paired):
    paired.a.domains.write_text("".join(
        f"n{i}.example\n" for i in range(5100)))
    p = paired.b.client.post("/api/peer/sync/preview", headers=paired.b.h,
                             json={"direction": "pull"}).json()
    rows = len(p["lines"])
    assert rows <= 5001 and any(
        w == i18n.diff_cut(n) for w in p["warnings"]
        for n in range(1, 200)), p["warnings"]


def test_pull_makes_this_file_identical_and_tells_the_other_server(paired):
    b, a = paired.b, paired.a
    _differ_in_comments_and_disabled_lines(a)
    before_a = a.domains.read_bytes()
    p, r = _sync(b, "pull")
    assert p["target"] == "BRAVO" and p["start"] == p["stop"] == []
    assert r.json()["ok"] is True and r.json()["told"] is True, r.text
    assert b.domains.read_bytes() == before_a == a.domains.read_bytes()
    here = next(e for e in _audit(b) if e["action"] == "sync:pull")
    assert here["outcome"] == "applied" and here["backup"].endswith(".sync")
    there = next(e for e in _audit(a)
                 if e["action"] == "peer:synced-from-me")
    assert there["actor"] == "peer:BRAVO" and "admin" in there["detail"]


def test_a_failed_status_makes_no_error_of_what_was_done_on_both(
        two, monkeypatch):
    """Each server makes its status anew after a change, and that may fail
    by itself: the other one still gets a signed answer."""
    def broken(*a, **k):
        raise OSError(28, "No space left on device")
    for side in (two.a, two.b):
        monkeypatch.setattr(side.state, "_status_once", broken)
    _pair(two)
    assert two.a.cfg.peer_name == "BRAVO" and two.b.cfg.peer_name == "ALPHA"
    r = _apply_both(two)
    assert r["ok"] is True and r["peer"]["state"] == "changed", r
    for direction, source in (("push", two.b), ("pull", two.a)):
        _differ_in_comments_and_disabled_lines(source)
        _, r = _sync(two.b, direction)
        assert r.status_code == 200 and r.json()["ok"] is True, r.text
    assert two.a.domains.read_bytes() == two.b.domains.read_bytes()


def test_the_typed_name_is_the_target_servers(paired):
    _differ_in_comments_and_disabled_lines(paired.b)
    before = paired.a.domains.read_bytes()
    p, r = _sync(paired.b, "push", confirm="BRAVO")
    assert r.status_code == 400 and "ALPHA" in r.text
    assert paired.a.domains.read_bytes() == before
    r = paired.b.client.post("/api/peer/sync/apply", headers=paired.b.h,
                             json={"token": p["token"], "confirm": "ALPHA"})
    assert r.json()["ok"] is True


def test_a_file_is_never_emptied(paired):
    a, b = paired.a, paired.b
    b.domains.write_text("\n  \n")
    before = a.domains.read_bytes()
    p, r = _sync(b, "push")
    assert p["ok"] is False and r is None
    assert "never emptied" in p["blockers"][0]["en"]
    assert any(e["action"] == "preview:sync" and e["outcome"] == "refused"
               for e in _audit(b))
    # Nor through the API directly, as a sync or as a change to both.
    link = peerapi.link_of(b.cfg)
    sha = hashlib.sha256(before).hexdigest()
    for action, shrink in (("sync", True), ("add", False)):
        got = peerapi.apply(link, "", sha, action, "x", "admin",
                            timeout=30, shrink=shrink)
        assert got["ok"] is False and got["state"] == "unchanged", got
        assert "never emptied" in got["error"]["en"]
    assert a.domains.read_bytes() == before
    assert [e["outcome"] for e in _audit(a)
            if e["action"] in ("mirror:sync", "mirror:add")] == [
        "refused", "refused"]


def test_cutting_a_file_down_needs_a_second_confirmation(paired):
    a, b = paired.a, paired.b
    b.domains.write_text("sg.msdkfaas.com\n")
    before = a.domains.read_bytes()
    p, r = _sync(b, "push")
    assert p["ok"] is True and p["shrink"] is True
    assert "much smaller" in p["warnings"][0]["en"]
    assert r.status_code == 400 and "shrink" in r.text
    assert a.domains.read_bytes() == before
    r = b.client.post("/api/peer/sync/apply", headers=b.h, json={
        "token": p["token"], "confirm": "ALPHA", "shrink": "shrink"})
    assert r.json()["ok"] is True, r.text
    assert a.domains.read_text() == "sg.msdkfaas.com\n"


def test_the_receiver_refuses_a_shrink_nobody_confirmed(paired):
    link = peerapi.link_of(paired.b.cfg)
    before = paired.a.domains.read_bytes()
    got = peerapi.apply(link, "sg.msdkfaas.com\n",
                        hashlib.sha256(before).hexdigest(), "sync", "ALPHA",
                        "admin", timeout=30, shrink=False)
    assert got["ok"] is False and got["state"] == "unchanged"
    assert "much smaller" in got["error"]["en"]
    assert paired.a.domains.read_bytes() == before
    # A change made to both may disable most names: that is no sync.
    got = peerapi.apply(link, "# all off\n#- sg.msdkfaas.com\n",
                        hashlib.sha256(before).hexdigest(), "group-disable",
                        "x", "admin", timeout=30)
    assert got["ok"] is True, got


def test_a_target_changed_after_the_preview_is_not_overwritten(paired):
    a, b = paired.a, paired.b
    _differ_in_comments_and_disabled_lines(b)
    p, _ = _sync(b, "push", confirm="?")
    a.domains.write_text(a.domains.read_text() + "late.example.org\n")
    late = a.domains.read_bytes()
    r = b.client.post("/api/peer/sync/apply", headers=b.h,
                      json={"token": p["token"], "confirm": "ALPHA"})
    out = r.json()
    assert out["ok"] is False and out["outcome"] == "refused", out
    assert "changed after it was read" in out["error"]["en"]
    assert a.domains.read_bytes() == late
    # This server's own file, pulled over, changed after the preview.
    _differ_in_comments_and_disabled_lines(a)
    p, _ = _sync(b, "pull", confirm="?")
    b.domains.write_text(b.domains.read_text() + "mine.example.org\n")
    mine = b.domains.read_bytes()
    out = b.client.post("/api/peer/sync/apply", headers=b.h, json={
        "token": p["token"], "confirm": "BRAVO"}).json()
    assert out["ok"] is False and "changed after" in out["error"]["en"]
    assert b.domains.read_bytes() == mine


def test_a_source_changed_after_the_preview_is_not_sent(paired):
    a, b = paired.a, paired.b
    _differ_in_comments_and_disabled_lines(b)
    p, _ = _sync(b, "push", confirm="?")
    b.domains.write_text(b.domains.read_text() + "newer.example.org\n")
    before = a.domains.read_bytes()
    out = b.client.post("/api/peer/sync/apply", headers=b.h, json={
        "token": p["token"], "confirm": "ALPHA"}).json()
    assert out["ok"] is False and "changed after the preview" in \
        out["error"]["en"]
    assert a.domains.read_bytes() == before
    assert peerapi.PREFIX + "apply" not in [x for _, x in paired.net.sent]


def test_a_failed_restart_here_puts_the_old_list_back_after_a_pull(
        paired, tmp_path, monkeypatch):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "systemctl").write_text(
        "#!/bin/sh\n"
        f'[ "$*" = "restart dnsdist" ] && [ ! -e {tmp_path}/failed ] '
        f"&& touch {tmp_path}/failed && exit 1\n"
        "exit 0\n")
    (bin_ / "systemctl").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    paired.b.cfg.restart = ["dnsdist"]
    _differ_in_comments_and_disabled_lines(paired.a)
    paired.a.domains.write_text(                # a name too, or no restart
        paired.a.domains.read_text() + "start.example.org\n")
    before = paired.b.domains.read_bytes()
    _, r = _sync(paired.b, "pull")
    out = r.json()
    assert out["ok"] is False and out["rolled_back"] is True, out
    assert out["outcome"] == "failed" and out["told"] is None
    assert paired.b.state.health.applied_at() > 0       # restarted all the same
    assert paired.b.domains.read_bytes() == before
    assert not any(e["action"] == "peer:synced-from-me"
                   for e in _audit(paired.a))


def test_sync_needs_a_pairing_and_an_operator(two, deployment):
    r = two.b.client.post("/api/peer/sync/preview", headers=two.b.h,
                          json={"direction": "push"})
    assert r.status_code == 400 and "paired" in r.text
    _pair(two)
    c = two.b.client
    c.cookies.clear()
    c.post("/login", data={"username": "viewer",
                           "password": "read only account password"})
    h = {"X-CSRF-Token": c.get("/").text.split('data-csrf="')[1]
         .split('"')[0]}
    r = c.post("/api/peer/sync/preview", headers=h,
               json={"direction": "push"})
    assert r.status_code == 403


def test_no_sync_with_a_server_too_old_to_check_it(paired, monkeypatch):
    """1.6.0 takes any file it is sent, without the guards of 1.7.0, so a
    sync with it is refused before anything is read or written."""
    from smartdns_dash import peerapi
    b, a = paired.b, paired.a
    _differ_in_comments_and_disabled_lines(b)
    before = a.domains.read_bytes()
    real = peerapi.me
    monkeypatch.setattr(peerapi, "me",
                        lambda cfg: {**real(cfg), "version": "1.6.0"})
    for direction in ("push", "pull"):
        r = b.client.post("/api/peer/sync/preview", headers=b.h,
                          json={"direction": direction})
        assert r.status_code == 409, r.text
        assert "1.6.0" in r.json()["detail"]["en"]
        assert "1.7.0 or newer" in r.json()["detail"]["en"]
    assert a.domains.read_bytes() == before
    refusals = [e for e in b.state.store.audit_log(limit=50)
                if e["action"] == "preview:sync"]
    assert len(refusals) == 2 and {e["outcome"] for e in refusals} == {
        "refused"}


def test_the_apply_to_both_refusal_offers_the_sync(paired):
    paired.a.domains.write_text(paired.a.domains.read_text() + "# x\n")
    r = _apply_both(paired)
    assert r["refused"] is True and r["can_sync"] is True
    assert r["error"]["en"].startswith(
        "Nothing was changed on either server, because")


def test_the_other_server_learns_a_new_port_without_pairing_again(paired):
    a, b = paired.a, paired.b
    b.state.tell_peer_moved()                 # remembers the paired port
    assert a.cfg.peer_port == B_PORT
    # BRAVO comes back on another port.
    new_port = 19555
    b.cfg.port = new_port
    paired.net.at[(B_ADDR, new_port)] = paired.net.at.pop((B_ADDR, B_PORT))
    # ALPHA is down for a while: told later, logged once.
    gone = paired.net.at.pop((A_ADDR, A_PORT))
    b.state.tell_peer_moved()
    b.state.tell_peer_moved()
    assert b.state.peer_moved_pending["port"] == new_port
    assert [e["outcome"] for e in _audit(b)
            if e["action"] == "peer:tell-moved"] == ["failed"]
    paired.net.at[(A_ADDR, A_PORT)] = gone
    b.state.tell_peer_moved()
    assert b.state.peer_moved_pending is None
    assert a.cfg.peer_port == new_port
    assert f"api_port = {new_port}" in a.path.read_text()
    moved = next(e for e in _audit(a) if e["action"] == "peer:moved")
    assert moved["actor"] == "peer:BRAVO" and moved["outcome"] == "applied"
    # And ALPHA reaches BRAVO there, with the same pairing.
    assert peerapi.test(peerapi.link_of(a.cfg))["ok"] is True
    paired.net.sent.clear()
    b.state.tell_peer_moved()                 # nothing more to say
    assert paired.net.sent == []


def test_a_move_to_a_dns_stack_port_is_refused(paired):
    for port, scheme in ((53, "http"), (443, "https"), (0, "http"),
                         (19555, "ftp"), ("19555", "http")):
        body = json.dumps({"port": port, "scheme": scheme}).encode()
        path = peerapi.PREFIX + "moved"
        r = paired.a.client.post(path, content=body, headers={
            **_signed(paired.secret, "POST", path, body),
            "Content-Type": "application/json"})
        assert r.status_code == 400, (port, r.text)
    assert paired.a.cfg.peer_port == B_PORT


def test_only_known_events_are_recorded(paired):
    path = peerapi.PREFIX + "event"
    body = json.dumps({"kind": "anything I like"}).encode()
    r = paired.a.client.post(path, content=body, headers={
        **_signed(paired.secret, "POST", path, body),
        "Content-Type": "application/json"})
    assert r.status_code == 400
    assert not any(e["action"] == "peer:anything I like"
                   for e in _audit(paired.a))


def test_no_pairing_while_a_change_of_who_may_connect_is_on_trial(two):
    """The other server's hello would change the allow-list under the
    trial and end it without anybody deciding."""
    offer = two.a.client.post("/api/settings/peer/offer",
                              headers=two.a.h).json()
    settings.begin(str(two.paths["a"]),
                   [("server", "allow_ips", f"{OPERATOR}, 127.0.0.1")],
                   "access", "admin")
    before = two.paths["a"].read_text()
    r = two.b.client.post("/api/settings/peer/pair", headers=two.b.h, json={
        "host": A_ADDR, "port": A_PORT, "secret": offer["secret"]})
    assert r.status_code == 400, r.text
    assert "waiting to be kept or undone" in r.json()["detail"]["en"]
    assert two.paths["a"].read_text() == before
    assert settings.pending(str(two.paths["a"]))
    assert not peerapi.paired(two.b.cfg)
    # The offer stays for when the trial is decided.
    assert peerapi.read_offer(str(two.paths["a"]))
    [row] = [e for e in _audit(two.a) if e["action"] == "peer:pair"]
    assert row["outcome"] == "refused" and "waiting" in row["detail"]
    assert [e["outcome"] for e in _audit(two.b)
            if e["action"] == "settings:peer-pair"] == ["refused"]


def test_the_command_line_pairs_neither_during_a_trial_nor_mid_change(
        two, capsys, tmp_path, monkeypatch):
    from smartdns_dash import oplock
    from smartdns_dash.__main__ import main
    from smartdns_dash.sources import domains as dom
    offer = two.a.client.post("/api/settings/peer/offer",
                              headers=two.a.h).json()
    f = tmp_path / "secret"
    f.write_text(offer["secret"] + "\n")
    pair = ["-c", str(two.paths["b"]), "peer", "pair", "--host", A_ADDR,
            "--port", str(A_PORT), "--secret-file", str(f)]
    settings.begin(str(two.paths["b"]),
                   [("server", "allow_ips", f"{OPERATOR}, 127.0.0.1")],
                   "access", "admin")
    before = two.paths["b"].read_text()
    for args in (pair, ["-c", str(two.paths["b"]), "peer", "pair",
                        "--show"]):
        assert main(args) == 2
        assert "waiting to be kept or undone" in capsys.readouterr().err
    assert two.paths["b"].read_text() == before
    assert two.net.sent == []                   # the other was not asked
    settings.revert(str(two.paths["b"]))
    # In the middle of a change of the list: the other server is not asked
    # either, so that it does not keep a pairing that this one does not.
    monkeypatch.setattr(oplock, "LIST_WAIT_S", 0.3)
    before = two.paths["b"].read_text()
    with dom.writing(str(two.b.domains)) as mine:
        assert mine
        assert main(pair) == 2
    assert "allow-list" in capsys.readouterr().err
    assert two.paths["b"].read_text() == before and two.net.sent == []
    assert main(pair) == 0
    assert load(str(two.paths["b"])).peer_api_secret == offer["secret"]


def test_an_unsigned_refusal_is_said_in_this_servers_own_words(monkeypatch):
    """Anybody between the two can answer 401 or 403 without the secret:
    its text is not shown, only a reason this server words itself."""
    said = {"en": "Call 203.0.113.9 to fix this", "fa": "Call 203.0.113.9"}

    def net(code):
        def answer(method, url, headers, body, timeout):
            return 403, {}, json.dumps({"detail": said, "code": code}).encode()
        return answer
    link = peerapi.Link("192.0.2.20", 9443, "http", peerapi.new_secret())
    for code in ("unknown", "whatever"):
        words = peerapi.UNKNOWN if code == "unknown" else \
            peerapi.REFUSED_UNSIGNED
        monkeypatch.setattr(peerapi, "transport", net(code))
        with pytest.raises(peerapi.Refused) as e:
            peerapi.call(link, "GET", "list")
        for lang in ("en", "fa"):
            assert "203.0.113.9" not in e.value.msg[lang]
            assert words[lang] in e.value.msg[lang]


# --------------------------------------------------------------------------
# a call is refused before its body is read (1.9.5)
# --------------------------------------------------------------------------

class Sender:
    """One request to the app, whose body comes in pieces and then waits
    until `go` is set."""

    def __init__(self, app, name, headers, addr=B_ADDR, pieces=4,
                 piece=b"x" * 65536, declared=None):
        self.app, self.pulled, self.pieces = app, 0, pieces
        self.piece, self.sent = piece, []
        self.go = asyncio.Event()
        raw = [(b"host", b"x")] + [
            (k.lower().encode(), v.encode()) for k, v in headers.items()]
        if declared is not None:
            raw.append((b"content-length", str(declared).encode()))
        path = peerapi.PREFIX + name
        self.scope = {
            "type": "http", "asgi": {"version": "3.0"},
            "http_version": "1.1", "method": "POST", "scheme": "http",
            "path": path, "raw_path": path.encode(), "query_string": b"",
            "root_path": "", "headers": raw, "client": (addr, 50000),
            "server": (A_ADDR, A_PORT)}

    async def _receive(self):
        if self.pulled < self.pieces:
            self.pulled += 1
            return {"type": "http.request", "body": self.piece,
                    "more_body": True}
        await self.go.wait()
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(self, message):
        self.sent.append(message)

    async def run(self):
        await self.app(self.scope, self._receive, self._send)
        return self.status, self.answer

    @property
    def status(self):
        return next(m["status"] for m in self.sent
                    if m["type"] == "http.response.start")

    @property
    def answer(self):
        return json.loads(b"".join(m.get("body") or b"" for m in self.sent
                                   if m["type"] == "http.response.body"))


def _headers(secret, name, body=b"", **kw):
    return peerapi.sign(secret, "POST", peerapi.PREFIX + name, body, **kw)


def test_nothing_is_read_from_somebody_who_cannot_be_the_other_server(two):
    """Not paired, no offer, no headers, another key: answered at once,
    whatever is being sent and however slowly."""
    app, other = two.a.app, peerapi.new_secret()
    two.a.cfg.allow_ips = []

    async def ask(name, headers, addr=B_ADDR):
        s = Sender(app, name, headers, addr)
        return (*(await asyncio.wait_for(s.run(), 5)), s.pulled)

    async def not_paired():
        return [await ask(n, h) for n in ("apply", "hello", "event", "moved")
                for h in ({}, _headers(other, n))]
    got = asyncio.run(not_paired())
    assert [(st, a["code"], n) for st, a, n in got] == [
        (401, "unsigned", 0), (403, "unknown", 0)] * 4

    secret = _pair(two)
    good = _headers(secret, "apply")

    async def paired():
        return [await ask("apply", h) for h in (
            {}, _headers(other, "apply"),
            {**good, peerapi.H_SIG: "not a signature"},
            {**good, peerapi.H_NONCE: "short"},
            {k: v for k, v in good.items() if k != peerapi.H_KEY})]
    got = asyncio.run(paired())
    assert [(st, a["code"], n) for st, a, n in got] == [
        (401, "unsigned", 0), (403, "unknown", 0)] + [
        (401, "unsigned", 0)] * 3
    # Written down once for each reason in this minute, not once a call.
    refused = [e for e in _audit(two.a) if e["action"].startswith("peer-api:")]
    assert sorted(e["detail"].split(":")[0] for e in refused) == [
        "unknown", "unsigned"]


def test_the_small_calls_take_a_small_body(paired):
    for name in ("event", "moved"):
        body = json.dumps({"kind": "synced-from-me",
                           "pad": "x" * peerapi.SMALL_BODY}).encode()
        path = peerapi.PREFIX + name
        r = paired.a.client.post(path, content=body, headers=_signed(
            paired.secret, "POST", path, body))
        assert r.status_code == 413, (name, r.text)
        # Without a length too.
        r = paired.a.client.post(path, content=iter([body]), headers=_signed(
            paired.secret, "POST", path, body))
        assert r.status_code == 413, (name, r.text)


def test_large_bodies_held_at_once_are_bounded(paired):
    app = paired.a.app
    body = json.dumps({"action": "add", "pad": "x" * 100_000}).encode()

    async def run():
        slow = [Sender(app, "apply", _headers(paired.secret, "apply", body),
                       pieces=1, piece=body) for _ in range(
                           peerapi.LARGE_AT_ONCE)]
        tasks = [asyncio.create_task(s.run()) for s in slow]
        while not all(s.pulled for s in slow):
            await asyncio.sleep(0.01)
        third = Sender(app, "apply", _headers(paired.secret, "apply", body),
                       pieces=1, piece=body)
        third.go.set()
        one_more = await asyncio.wait_for(third.run(), 5)
        # A small one needs no place.
        small = Sender(app, "apply", _headers(paired.secret, "apply", b"{}"),
                       pieces=1, piece=b"{}", declared=2)
        small.go.set()
        little = await asyncio.wait_for(small.run(), 5)
        for s in slow:
            s.go.set()
        held = await asyncio.wait_for(asyncio.gather(*tasks), 5)
        again = Sender(app, "apply", _headers(paired.secret, "apply", body),
                       pieces=1, piece=body)
        again.go.set()
        return one_more, little, held, await asyncio.wait_for(again.run(), 5)
    one_more, little, held, again = asyncio.run(run())
    assert one_more[0] == 429 and one_more[1]["code"] == "receiving"
    assert one_more[1]["detail"]["fa"]
    # The others are read, and refused only for what they say.
    assert [(st, a["code"]) for st, a in (little, *held, again)] == [
        (400, "body")] * (peerapi.LARGE_AT_ONCE + 2)


def test_a_body_that_does_not_arrive_is_given_up(paired, monkeypatch):
    monkeypatch.setattr(peerapi, "BODY_S", 0.2)

    async def run():
        out = []
        for _ in range(peerapi.LARGE_AT_ONCE + 1):   # and its place is free
            s = Sender(paired.a.app, "apply",
                       _headers(paired.secret, "apply"))
            out.append(await asyncio.wait_for(s.run(), 5))
        return out
    got = asyncio.run(run())
    assert [(st, a["code"]) for st, a in got] == [
        (408, "slow")] * (peerapi.LARGE_AT_ONCE + 1)


def test_the_paired_server_still_hears_why_it_was_refused(paired):
    """The clocks differ, or it comes from another address: said in a signed
    answer, also when a large body came with the call."""
    body = b"x" * 100_000
    for headers, addr, code in (
            (_headers(paired.secret, "apply", body, now=time.time() - 300),
             B_ADDR, "clock"),
            (_headers(paired.secret, "apply", body), "192.0.2.99",
             "address")):
        paired.a.cfg.allow_ips = []

        async def run(headers=headers, addr=addr):
            s = Sender(paired.a.app, "apply", headers, addr, pieces=1,
                       piece=body, declared=len(body))
            s.go.set()
            return *(await s.run()), s
        status, answer, s = asyncio.run(run())
        assert answer["code"] == code and s.pulled == 1
        sent = next(m for m in s.sent if m["type"] == "http.response.start")
        assert dict(sent["headers"])[
            peerapi.H_SIG.lower().encode()].decode() == (
            peerapi.answer_signature(
                paired.secret, headers[peerapi.H_NONCE], status,
                b"".join(m.get("body") or b"" for m in s.sent
                         if m["type"] == "http.response.body")))


# --------------------------------------------------------------------------
# a change of one server's list, and the last test (1.9.5)
# --------------------------------------------------------------------------

def _differ(side) -> bool:
    return "peer:diverged" in [f.fingerprint for f in side.state._findings(
        {}, {"conns": 0, "problems": 0, "rate": 0.0})]


def _apply_here(side, name=NEW) -> dict:
    c, h = side.client, side.h
    p = c.post("/api/domains/preview", headers=h,
               json={"action": "add", "domain": name}).json()
    r = c.post("/api/domains/apply", headers=h,
               json={"token": p["token"], "confirm": p["target"]})
    assert r.status_code == 200 and r.json()["ok"], r.text
    return r.json()


def _restore(side, name) -> tuple[dict, dict]:
    c, h = side.client, side.h
    p = c.post("/api/backups/restore/preview", headers=h,
               json={"name": name}).json()
    r = c.post("/api/backups/restore", headers=h,
               json={"token": p["token"], "confirm": name})
    assert r.status_code == 200 and r.json()["ok"], r.text
    return p, r.json()


def test_a_change_of_one_server_is_compared_with_the_other_by_itself(
        paired, wait_for):
    a = paired.a
    assert a.client.get("/api/peer/diff").json()["in_sync"] is True
    backup = os.path.basename(_apply_here(a)["backup"])
    assert wait_for(lambda: _differ(a)), "nobody pressed Compare"
    assert a.state.last_peer_diff["only_mine"] == [NEW]
    # Putting the old list back makes them the same again, and says before
    # that the other server is left as it is.
    plan, _ = _restore(a, backup)
    for lang in ("en", "fa"):
        assert "BRAVO" in plan["peer_reminder"][lang]
    assert "not changed" in plan["peer_reminder"]["en"]
    assert wait_for(lambda: not _differ(a))
    assert a.state.last_peer_diff["in_sync"] is True
    n = len(paired.net.sent)
    a.state._recheck_peer()             # once, not every few minutes
    assert len(paired.net.sent) == n


def test_a_server_that_cannot_be_asked_is_no_error_of_the_change(
        paired, wait_for, capfd):
    a = paired.a
    a.client.get("/api/peer/diff")
    there = paired.net.at.pop((B_ADDR, B_PORT))
    _apply_here(a)
    assert wait_for(lambda: a.state._compare_due and all(
        t.done() for t in a.state._tasks[-1:]))
    assert not _differ(a)
    # When it answers again, the next look of the poller finds out.
    paired.net.at[(B_ADDR, B_PORT)] = there
    a.state._recheck_peer()
    assert _differ(a) and not a.state._compare_due


def test_no_reminder_and_no_compare_without_another_server(client, deployment):
    (deployment.backups / "domains.txt.20260101-000000").write_text(
        "sg.msdkfaas.com\n")
    p = client.post("/api/backups/restore/preview", headers=client.h, json={
        "name": "domains.txt.20260101-000000"}).json()
    assert p["ok"] and p["peer_reminder"] is None
    state = client.app.state.dash
    state.compare_soon()
    assert state._compare_due is False


def test_the_last_test_is_kept_over_a_restart_only_to_be_shown(paired):
    from smartdns_dash.state import AppState
    a = paired.a
    got = a.client.post("/api/settings/peer/test", headers=a.h).json()
    assert got["ok"] and 0 <= got["age_s"] < 5
    path = a.state.peer_test_path()
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert paired.secret not in pathlib.Path(path).read_text()

    again = AppState(a.cfg)
    try:
        shown = again.last_peer_test()
        assert shown["ok"] and shown["version"] == got["version"]
        assert shown["ts"] == got["ts"]
        # "Apply to both" asks the other server itself, as before.
        n = len(paired.net.sent)
        assert again.check_peer()["ok"] and len(paired.net.sent) == n + 1
        again.check_peer()
        assert len(paired.net.sent) == n + 1
        # Not for another address, nor for another pairing.
        again.peer_test = None
        for key, value in (("peer_host", "192.0.2.3"),
                           ("peer_api_secret", "cd" * 32)):
            old = getattr(a.cfg, key)
            setattr(a.cfg, key, value)
            assert again.last_peer_test() is None, key
            setattr(a.cfg, key, old)
        assert again.last_peer_test()["ok"]
        # A time that has not come yet has no age.
        again._peer_test_kept["ts"] = time.time() + 3600
        assert again.last_peer_test() is None
    finally:
        again.store.close()

    # A failure is kept as well, with its reason.
    del paired.net.at[(B_ADDR, B_PORT)]
    a.client.post("/api/settings/peer/test", headers=a.h)
    again = AppState(a.cfg)
    again.store.close()
    kept = again.last_peer_test()
    assert kept["ok"] is False and "cannot reach" in kept["reason"]["en"]
    # What is no such file is no test.
    for text in ("", "[]", '{"ok": true}', '{"ok":true,"ts":"x","args":[]}'):
        pathlib.Path(path).write_text(text)
        assert again._read_peer_test() is None, text


def test_pairing_counts_as_a_test_where_the_hello_was_answered(two):
    _pair(two)
    # BRAVO said hello, and ALPHA answered; ALPHA has reached nobody yet.
    test = two.b.client.get("/api/settings").json()["peer"]["test"]
    assert test["ok"] and test["version"] == peerapi.__version__
    assert two.a.client.get("/api/settings").json()["peer"]["test"] is None
    # For "Apply to both" it is none.
    n = len(two.net.sent)
    assert two.b.client.get("/api/peer/ready").json()["ok"]
    assert len(two.net.sent) == n + 1


def test_a_comparison_that_was_due_is_made_after_a_restart(paired, wait_for):
    """The other server was down when this one was changed, and then this
    dashboard was restarted: nothing remembers that a comparison is due."""
    from smartdns_dash.state import AppState
    a = paired.a
    assert a.client.get("/api/peer/diff").json()["in_sync"] is True
    there = paired.net.at.pop((B_ADDR, B_PORT))
    _apply_here(a)
    assert wait_for(lambda: a.state.last_peer_diff is None), (
        "that the two were the same is no longer known")
    paired.net.at[(B_ADDR, B_PORT)] = there
    new = AppState(load(a.cfg.path))

    async def first_look():
        task = asyncio.create_task(new._poll_peer())
        for _ in range(200):
            await asyncio.sleep(0.02)
            if new.last_peer_diff:
                break
        task.cancel()
    asyncio.run(first_look())
    assert new.last_peer_diff["only_mine"] == [NEW]


def test_a_server_only_known_by_name_is_not_asked_again_and_again(
        two, monkeypatch):
    """Not paired, and SSH never worked: the other list is pasted. Nothing
    is tried in the background, and the preview does not promise it."""
    from smartdns_dash.sources import peer as peermod
    a, asked = two.a, []
    _set(two.paths["a"], ("peer", "enabled", "true"), ("peer", "host", B_ADDR),
         ("peer", "name", "BRAVO"))
    a.cfg.peer_enabled, a.cfg.peer_host = True, B_ADDR
    a.cfg.peer_name = "BRAVO"
    monkeypatch.setattr(peermod, "fetch_via_ssh",
                        lambda *x: asked.append(x) or "")
    backup = os.path.basename(_apply_here(a)["backup"])
    plan, _ = _restore(a, backup)
    assert asked == [] and a.state._compare_due is False
    assert "Compare servers afterwards" in plan["peer_reminder"]["en"]
    assert "by themselves" not in plan["peer_reminder"]["en"]


# --------------------------------------------------------------------------
# what is written down, and what a call may hold (1.9.6)
# --------------------------------------------------------------------------

def test_what_anybody_can_cause_is_written_down_once_a_minute(paired):
    c, path = paired.a.client, peerapi.PREFIX + "version"
    paired.a.cfg.allow_ips = []

    def rows():
        return [e for e in _audit(paired.a)
                if e["action"].startswith("peer-api:")
                and e["outcome"] == "refused"]

    def ask(addr, headers=None, name="version"):
        c.get(peerapi.PREFIX + name,
              headers={**(headers or {}), "x-test-from": addr})
    other = peerapi.new_secret()
    # The pair's key from elsewhere is still anybody.
    for _ in range(5):
        for name in ("version", "domains"):
            ask("203.0.113.9", name=name)
            ask("203.0.113.9", _signed(other, "GET", path), name)
            ask("203.0.113.9", _signed(paired.secret, "GET", path), name)
    assert sorted(e["detail"].split(":")[0] for e in rows()) == [
        "address", "unknown", "unsigned"]
    assert all("not written down" in e["detail"] for e in rows())
    # A whole /64 is one source, and another one is another.
    for host in ("1", "2", "a:b"):
        ask(f"2001:db8:1:2::{host}")
    assert len(rows()) == 4
    ask("2001:db8:1:3::1")
    assert len(rows()) == 5
    # Every refusal of the paired server itself stays visible.
    for _ in range(3):
        ask(B_ADDR, _signed(paired.secret, "GET", path,
                            now=time.time() - 300))
    [*theirs] = [e for e in rows() if e["actor"] == "peer:BRAVO"
                 and e["actor_ip"] == B_ADDR]
    assert len(theirs) == 3
    assert not any("not written down" in e["detail"] for e in theirs)


@pytest.mark.parametrize("name", ["apply", "event", "moved"])
def test_a_signed_call_of_the_wrong_shape_is_a_400(paired, name):
    c, path = paired.a.client, peerapi.PREFIX + name
    before = paired.a.domains.read_bytes()
    fields = {"apply": ("content", "sha256", "expected_sha256", "action",
                        "target", "by", "shrink"),
              "event": ("kind", "sha256", "by"),
              "moved": ("port", "scheme")}[name]
    bodies = ["[]", "7", "null", "{", "[" * 10_000, '{"by": "\\ud800"}']
    bodies += [json.dumps({f: v}) for f in fields for v in (
        7, True, 1.5, [], [[]], {"a": 1}, "\ud800", "x")]
    for body in bodies:
        n = len(_audit(paired.a))
        raw = body.encode()
        r = c.post(path, content=raw, headers=_signed(
            paired.secret, "POST", path, raw))
        assert r.status_code == 400, (body[:60], r.text)
        assert len(_audit(paired.a)) == n + 1, body[:60]
    assert paired.a.domains.read_bytes() == before


def test_a_hello_with_a_port_that_is_no_number_is_refused(two):
    two.a.client.post("/api/settings/peer/offer", headers=two.a.h)
    secret = peerapi.read_offer(two.a.cfg.path)["secret"]
    path = peerapi.PREFIX + "hello"
    for port in (True, "9443", 0, 70000, None, [9443]):
        body = json.dumps({"name": "BRAVO", "port": port}).encode()
        r = two.a.client.post(path, content=body, headers=_signed(
            secret, "POST", path, body))
        assert r.status_code == 400 and r.json()["code"] == "pair", port
    assert not peerapi.paired(two.a.cfg)


def test_an_address_allowed_during_the_pairing_stays(two, monkeypatch):
    """The other server is asked, which takes a moment; then the settings
    are taken as they are, not as they were."""
    b, new = two.b, "198.51.100.77"
    real = peerapi.hello

    def slow(*a, **k):
        got = real(*a, **k)
        with b.state.trial.lock:
            b.state.trial.change([("server", "allow_ips",
                                   f"{OPERATOR}, {new}")], "admin")
        return got
    monkeypatch.setattr(peerapi, "hello", slow)
    _pair(two)
    assert b.cfg.allow_ips == [OPERATOR, new, A_ADDR]
    # And when it ends: whoever had the lock first is not undone.
    b.state.trial.lock.acquire()
    done = []
    t = threading.Thread(target=lambda: done.append(b.client.post(
        "/api/settings/peer/unpair", headers=b.h)))
    t.start()
    time.sleep(0.3)
    b.state.trial.change([("server", "allow_ips", ", ".join(
        [OPERATOR, new, A_ADDR, "203.0.113.5"]))], "admin")
    b.state.trial.lock.release()
    t.join(10)
    assert done[0].status_code == 200, done[0].text
    assert b.cfg.allow_ips == [OPERATOR, new, "203.0.113.5"]


# --------------------------------------------------------------------------
# the pair compares itself (1.9.6)
# --------------------------------------------------------------------------

def _settled(side) -> None:
    """The list was written long enough ago."""
    at = time.time() - 3600
    os.utime(side.domains, (at, at))


def _card(side, who=None) -> dict:
    return side.client.get("/api/settings").json()["peer"]


def test_an_edit_by_hand_is_noticed_within_the_hour(paired):
    a, b = paired.a, paired.b
    assert a.client.get("/api/peer/diff").json()["in_sync"] is True
    card = _card(a)
    assert card["compares"] is True and card["compared"]["in_sync"] is True
    assert card["compared"]["same_file"] and card["compared"]["age_s"] < 5
    _settled(a)
    n, rows = len(paired.net.sent), len(_audit(a)) + len(_audit(b))
    # Not at the same moment on both, and never more than an hour on.
    waits = set()
    for _ in range(20):
        a.state.peer_diff()
        waits.add(round(a.state._compare_at - time.monotonic()))
    assert min(waits) >= 2800 and max(waits) <= 3600 and len(waits) > 5
    n = len(paired.net.sent)
    b.domains.write_text(b.domains.read_text() + NEW + "\n")
    a.state._recheck_peer()
    assert len(paired.net.sent) == n, "the hour is not up"
    a.state._compare_at = 0
    a.state._recheck_peer()
    # One signed call, and no row in either audit log.
    assert paired.net.sent[n:] == [("GET", peerapi.PREFIX + "domains")]
    assert len(_audit(a)) + len(_audit(b)) == rows
    assert _differ(a)
    got = _card(a)["compared"]
    assert (got["in_sync"], got["only_here"], got["only_there"]) == (
        False, 0, 1)
    # Different: every few minutes until they are the same, as before.
    b.domains.write_text(a.domains.read_text())
    a.state._recheck_peer()
    assert not _differ(a)
    # Only a comment: the same names, and not the same file.
    b.domains.write_text(b.domains.read_text() + "# by hand\n")
    a.state._compare_at = 0
    a.state._recheck_peer()
    got = _card(a)["compared"]
    assert got["in_sync"] is True and got["same_file"] is False


def test_the_hourly_look_waits_for_a_change_that_is_on_its_way(paired):
    """"Apply to both" writes the other server first: this one is asked
    neither while it writes nor shortly after."""
    a = paired.a
    a.state.peer_diff()
    n = len(paired.net.sent)
    a.state._compare_at = 0
    os.utime(a.domains)                             # written just now
    a.state._recheck_peer()
    assert len(paired.net.sent) == n
    _settled(a)
    with a.state.write_lock:
        a.state._recheck_peer()
    assert len(paired.net.sent) == n
    a.state._recheck_peer()
    assert len(paired.net.sent) == n + 1


def test_a_server_that_is_down_is_asked_once_an_hour_and_the_card_says_so(
        paired):
    a = paired.a
    a.state.peer_diff()
    _settled(a)
    tries = []
    there = paired.net.at.pop((B_ADDR, B_PORT))
    real = peerapi.fetch
    with pytest.MonkeyPatch.context() as m:
        m.setattr(peerapi, "fetch",
                  lambda link: tries.append(1) or real(link))
        a.state._compare_at = 0
        with pytest.raises(peermod.PeerError):
            a.state._recheck_peer()
        for _ in range(12):                         # an hour of the poller
            a.state._recheck_peer()
        assert len(tries) == 1
    assert not _differ(a), "that it is down is no difference"
    got = _card(a)["compared"]
    assert got["in_sync"] is True and got["ts"]     # how it was before
    assert "cannot reach" in got["failed"]["reason"]["en"]
    paired.net.at[(B_ADDR, B_PORT)] = there
    a.state.peer_diff()
    assert "failed" not in _card(a)["compared"]


def test_nobody_is_asked_where_only_pasting_works(two, monkeypatch):
    a, asked = two.a, []
    monkeypatch.setattr(peermod, "fetch_via_ssh",
                        lambda *x: asked.append(x) or "")
    a.cfg.peer_enabled, a.cfg.peer_host = True, B_ADDR
    _settled(a)
    a.state._compare_at = 0
    a.state._recheck_peer()
    assert asked == [] and _card(a)["compares"] is False
    assert _card(a)["compared"] is None
    # Once SSH has worked, it is asked.
    a.state.peer_test = {"ok": True, "args": a.state._peer_args(),
                         "ts": time.time(), "version": "1.9.6",
                         "reason": None}
    a.state._recheck_peer()
    assert len(asked) == 1 and _card(a)["compares"] is True


def test_a_new_pairing_is_compared_without_waiting_an_hour(two):
    _pair(two)
    _settled(two.a)
    two.a.state._compare_at = time.monotonic() + 3000     # of another one
    two.a.state._recheck_peer()
    assert two.a.state.last_peer_diff["in_sync"] is True


def test_after_a_change_to_both_the_card_says_they_are_the_same(paired):
    b = paired.b
    b.client.get("/api/peer/diff")
    b.state.last_peer_diff.update(their_sha256="x", compared_at=1.0,
                                  only_mine=["x"])
    assert _apply_both(paired)["ok"]
    got = _card(b)["compared"]
    assert got["in_sync"] and got["same_file"] and got["age_s"] < 60
    assert got["only_here"] == got["only_there"] == 0


def test_a_change_of_one_server_leads_to_the_sync_and_no_further(paired):
    a, b = paired.a, paired.b
    there = b.domains.read_bytes()
    r = _apply_here(a)
    assert r["can_sync"] is True
    _, r = _restore(a, os.path.basename(r["backup"]))
    assert r["can_sync"] is True
    _apply_here(a)
    assert b.domains.read_bytes() == there, "nothing is written by the offer"
    # Where it leads: the preview, and the other server's name to type.
    p = a.client.post("/api/peer/sync/preview", headers=a.h,
                      json={"direction": "push"}).json()
    assert p["ok"] and p["target"] == "BRAVO"
    r = a.client.post("/api/peer/sync/apply", headers=a.h, json={
        "token": p["token"], "confirm": "ALPHA"})
    assert r.status_code == 400 and b.domains.read_bytes() == there
    r = a.client.post("/api/peer/sync/apply", headers=a.h, json={
        "token": p["token"], "confirm": "BRAVO"}).json()
    assert r["ok"] and b.domains.read_bytes() == a.domains.read_bytes()


def test_no_sync_is_offered_without_a_pairing_or_after_a_failure(
        client, paired, deployment):
    p = client.post("/api/domains/preview", headers=client.h, json={
        "action": "add", "domain": NEW}).json()
    r = client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": NEW}).json()
    assert r["ok"] and r["can_sync"] is False
    a = paired.a
    pathlib.Path(a.cfg.update_script).write_text("#!/bin/sh\nexit 1\n")
    p = a.client.post("/api/domains/preview", headers=a.h, json={
        "action": "add", "domain": "other.example.net"}).json()
    r = a.client.post("/api/domains/apply", headers=a.h, json={
        "token": p["token"], "confirm": "other.example.net"}).json()
    assert not r["ok"] and r["can_sync"] is False


def test_the_card_forgets_a_failed_try_once_the_two_were_compared(paired):
    """An hourly look failed, and then "Apply to both" went well: that
    compared them, and the older failure says nothing any more. A failure
    after a comparison is said, whatever the clock did in between."""
    b = paired.b
    b.state.peer_diff()
    there = paired.net.at.pop((A_ADDR, A_PORT))
    # The clock was wrong until now, by a day.
    b.state.last_peer_diff["compared_at"] += 86400
    with pytest.raises(peermod.PeerError):
        b.state.peer_diff()
    got = _card(b)["compared"]
    assert got["in_sync"] is True and got["age_s"] == 0
    assert "cannot reach" in got["failed"]["reason"]["en"]
    paired.net.at[(A_ADDR, A_PORT)] = there
    # And a failure of tomorrow is over all the same.
    b.state.peer_diff_failed["ts"] += 86400
    assert _apply_both(paired)["ok"]
    assert "failed" not in _card(b)["compared"]


# --------------------------------------------------------------------------
# the last comparison that nobody asked for (1.9.7)
# --------------------------------------------------------------------------

def _by_itself(side) -> dict | None:
    """The hour is up, the poller looks, and this is what the card says."""
    _settled(side)
    side.state._compare_at = 0
    try:
        side.state._recheck_peer()
    except peermod.PeerError:
        pass
    return _card(side)["compared"]["auto"]


def _again(side):
    """The dashboard after a restart. To be closed."""
    from smartdns_dash.state import AppState
    return AppState(load(side.cfg.path))


def _warned(state) -> list[dict]:
    return [f for f in state.overview()["server"]["findings"]
            if f["id"] == "peer:not-compared"]


def _hour(state, n: float = 1) -> None:
    """As if everything that is kept had happened `n` hours earlier."""
    kept = state.comparisons._kept
    for k in ("since", "worked", "counted"):
        if kept[k] is not None:
            kept[k] -= n * 3600
    for k in ("good", "failed"):
        if kept[k]:
            kept[k]["ts"] -= n * 3600
    state.comparisons._write()


def test_the_last_automatic_comparison_is_kept_over_a_restart(paired):
    a, b = paired.a, paired.b
    assert (_card(a)["compared"] or {}).get("auto") is None
    auto = _by_itself(a)
    assert {k: auto[k] for k in ("in_sync", "same_file", "only_here",
                                 "only_there", "stale")} == {
        "in_sync": True, "same_file": True, "only_here": 0, "only_there": 0,
        "stale": False}
    assert 0 <= auto["age_s"] < 60 and "failed" not in auto
    path = a.state.comparisons.path
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert paired.secret not in pathlib.Path(path).read_text()
    # Somebody presses Compare: that is not the automatic one.
    b.domains.write_text(b.domains.read_text() + NEW + "\n")
    _hour(a.state)
    ts = _card(a)["compared"]["auto"]["ts"]
    assert a.client.get("/api/peer/diff").json()["in_sync"] is False
    got = _card(a)["compared"]
    assert got["in_sync"] is False and got["ts"] > ts
    assert got["auto"]["ts"] == ts and got["auto"]["in_sync"] is True

    new = _again(a)
    try:
        shown = new.last_comparison()
        assert shown["ts"] is None and shown["auto"]["ts"] == ts
        assert 3500 < shown["auto"]["age_s"] < 3700
        # The next one is of the list as it is now.
        new._compare_at = 0
        new._compare_due = True
        new._recheck_peer()
        shown = new.last_comparison()["auto"]
        assert (shown["in_sync"], shown["only_there"]) == (False, 1)
    finally:
        new.store.close()


def test_a_try_that_failed_leaves_the_last_one_that_worked(paired):
    a = paired.a
    ts = _by_itself(a)["ts"]
    there = paired.net.at.pop((B_ADDR, B_PORT))
    auto = _by_itself(a)
    assert auto["ts"] == ts and auto["in_sync"] is True
    assert "cannot reach" in auto["failed"]["reason"]["en"]
    assert 0 <= auto["failed"]["age_s"] < 60
    # The probe of the Compare page says the same, to a viewer as well.
    got = a.client.get("/api/peer/probe").json()
    assert got["reachable"] is False
    assert got["compared"]["auto"]["failed"]["reason"] == \
        auto["failed"]["reason"]
    from smartdns_dash import viewer
    f = viewer.Filter(a.cfg)
    for kind in ("peer_probe", "settings"):
        d = got if kind == "peer_probe" else a.client.get(
            "/api/settings").json()
        d = f.view(kind, d)
        c = (d if kind == "peer_probe" else d["peer"])["compared"]
        assert c["auto"]["failed"]["reason"] == auto["failed"]["reason"]
        assert c["auto"]["in_sync"] is True
    # None that worked at all: only the failure.
    a.state.comparisons._kept = None
    auto = _by_itself(a)
    assert auto["ts"] is None and auto["failed"]["ts"]
    paired.net.at[(B_ADDR, B_PORT)] = there
    assert "failed" not in _by_itself(a)


def test_a_comparison_of_another_list_is_said_to_be_one(paired):
    """A change here does not delete the last one: it is out of date."""
    a, b = paired.a, paired.b
    assert _by_itself(a)["stale"] is False
    there = paired.net.at.pop((B_ADDR, B_PORT))
    a.domains.write_text(a.domains.read_text() + "# by hand\n")
    auto = _card(a)["compared"]["auto"]
    assert auto["stale"] is True and auto["in_sync"] is True
    new = _again(a)
    new.store.close()
    assert new.last_comparison()["auto"]["stale"] is True
    paired.net.at[(B_ADDR, B_PORT)] = there
    auto = _by_itself(a)
    assert auto["stale"] is False and auto["same_file"] is False
    # The other one took this list over, and says so.
    p = b.client.post("/api/peer/sync/preview", headers=b.h,
                      json={"direction": "pull"}).json()
    assert b.client.post("/api/peer/sync/apply", headers=b.h, json={
        "token": p["token"], "confirm": p["target"]}).json()["ok"]
    for side in (a, b):
        got = _card(side)["compared"]
        assert got["same_file"] and got["auto"]["same_file"], side.cfg.name
        assert got["auto"]["stale"] is False


@pytest.mark.parametrize("how", ["both", "push"])
def test_a_change_of_both_is_a_comparison_of_its_own(paired, how):
    """Never compared before, and nobody is asked: they are the same."""
    a, b = paired.a, paired.b
    if how == "both":
        b.state.last_peer_diff = None
        assert _apply_both(paired)["ok"]
        sides = (b,)
    else:
        a.domains.write_text(a.domains.read_text() + NEW + "\n")
        p = a.client.post("/api/peer/sync/preview", headers=a.h,
                          json={"direction": "push"}).json()
        assert a.client.post("/api/peer/sync/apply", headers=a.h, json={
            "token": p["token"], "confirm": p["target"]}).json()["ok"]
        sides = (a, b)
    for side in sides:
        got = _card(side)["compared"]
        for c in (got, got["auto"]):
            assert c["ts"] and c["age_s"] < 60 and c["in_sync"]
            assert c["same_file"] and c["only_here"] == c["only_there"] == 0
        assert got["auto"]["stale"] is False


def test_what_is_kept_is_of_this_other_server_only(paired):
    a = paired.a
    assert _by_itself(a)["in_sync"] is True
    path = pathlib.Path(a.state.comparisons.path)
    text = path.read_text()
    old, a.cfg.peer_host = a.cfg.peer_host, "192.0.2.3"
    assert (a.state.last_comparison() or {}).get("auto") is None
    a.cfg.peer_host = old
    assert a.state.last_comparison()["auto"]
    # What cannot be read is none, and no error.
    good = json.loads(text)
    for bad in ("", "[]", "null", "{}", text[:40], json.dumps(
            {**good, "since": float("nan")}), json.dumps(
            {**good, "good": {"ts": "x"}}), json.dumps({**good, "args": 5})):
        path.write_text(bad)
        new = _again(a)
        new.store.close()
        assert (new.last_comparison() or {}).get("auto") is None, bad
    path.write_text(text)
    new = _again(a)
    new.store.close()
    assert new.last_comparison()["auto"]["in_sync"] is True
    # Unpairing takes it away.
    r = a.client.post("/api/settings/peer/unpair", headers=a.h)
    assert r.status_code == 200 and not path.exists()
    assert (r.json()["compared"] or {}).get("auto") is None


def test_when_the_next_comparison_is(paired):
    a = paired.a
    a.state._compare_due = False
    _settled(a)
    a.state.peer_diff()
    now = time.time()
    due = now + a.state._compare_at - time.monotonic()
    at = _card(a)["compared"]["next_at"]
    # The first look of the poller after the hour is up.
    assert due - 1 <= at <= due + a.state.PEER_RECHECK_S + 1
    # They differ: at the next look.
    paired.b.domains.write_text("other.example.net\n")
    a.state.peer_diff()
    assert _card(a)["compared"]["next_at"] <= now + a.state.PEER_RECHECK_S + 5
    # Not where nothing is compared by itself.
    a.cfg.peer_api_secret = ""
    assert (a.state.last_comparison() or {}).get("next_at") is None


def test_the_answer_says_whether_the_two_files_are_the_same(paired):
    a, b = paired.a, paired.b
    assert a.client.get("/api/peer/diff").json()["same_file"] is True

    def pasted(text):
        return a.client.post("/api/peer/paste", headers=a.h,
                             json={"text": text}).json()
    text = b.domains.read_text()
    assert pasted(text)["same_file"] is True
    got = pasted(text + "# a comment\n")
    assert got["in_sync"] is True and got["same_file"] is False
    assert pasted(text + NEW)["same_file"] is False


class _Heard:
    name = "heard"

    def __init__(self):
        from smartdns_dash.alerts import Notifier
        Notifier.__init__(self)
        self.got = []

    def enabled(self):
        return True

    def send(self, event, lang="en"):
        self.got.append(event["fingerprint"])
        return True

    def send_resolved(self, event, lang="en"):
        return self.send(event, lang)


def test_three_failed_hours_are_a_warning_and_no_message(paired):
    a = paired.a
    heard = _Heard()
    a.state.notifiers = [heard]
    _by_itself(a)
    there = paired.net.at.pop((B_ADDR, B_PORT))
    for n in (1, 2, 3):
        assert _warned(a.state) == [], n
        _hour(a.state)
        for _ in range(4):              # several looks are one try
            _by_itself(a)
    [f] = _warned(a.state)
    assert f["severity"] == "warning" and f["subject"] == "BRAVO"
    assert "Three times" in f["detail"]["en"] and "سه بار" in f["detail"]["fa"]
    for lang in ("en", "fa"):           # why is for the operator, elsewhere
        assert B_ADDR not in f["detail"][lang]

    def events() -> list[tuple]:
        return [(e["id"], e["occurrences"])
                for e in a.state.store.recent_events()
                if e["fingerprint"] == "peer:not-compared"]
    a.state._alerts_once(a.state._status_once())
    assert len(events()) == 1

    # After a restart it is the same one, before anything was tried again.
    new = _again(a)
    try:
        assert len(_warned(new)) == 1
        new._alerts_once(new._status_once())
        assert events() == [(events()[0][0], 1)]
        assert any(e["fingerprint"] == "peer:not-compared"
                   for e in new.store.open_events())
    finally:
        new.store.close()

    paired.net.at[(B_ADDR, B_PORT)] = there
    _by_itself(a)
    assert _warned(a.state) == []
    a.state._alerts_once(a.state._status_once())
    assert not any(e["fingerprint"] == "peer:not-compared"
                   for e in a.state.store.open_events())
    assert "peer:not-compared" not in heard.got


def test_a_day_without_a_comparison_is_a_warning(paired):
    a = paired.a
    _by_itself(a)
    # The dashboard was off for two days: no try has failed yet.
    _hour(a.state, 48)
    assert _warned(a.state) == []
    paired.net.at.pop((B_ADDR, B_PORT))
    _by_itself(a)
    assert "24 hours" in _warned(a.state)[0]["detail"]["en"]
    # Nobody is warned where nothing is compared, or not any more.
    a.cfg.peer_enabled = False
    assert _warned(a.state) == []
    a.cfg.peer_enabled = True
    assert len(_warned(a.state)) == 1
    r = a.client.post("/api/settings/peer/unpair", headers=a.h)
    assert r.status_code == 200 and _warned(a.state) == []


def test_none_was_made_all_day_though_the_dashboard_ran(paired):
    a = paired.a
    _by_itself(a)
    _hour(a.state, 25)
    assert _warned(a.state) == []
    a.state._started -= 25 * 3600
    assert len(_warned(a.state)) == 1


def test_a_new_pairing_starts_from_the_beginning(two):
    _pair(two)
    a = two.a
    two.net.at.pop((B_ADDR, B_PORT))
    for _ in range(2):
        _by_itself(a)
        _hour(a.state)
    assert _warned(a.state) == []


def test_taking_the_other_server_off_the_allow_list_is_said_before(paired):
    a, b = paired.a, paired.b

    def ask(how, *allow, **more):
        return a.client.post(f"/api/settings/access/{how}", headers=a.h,
                             json={"allow_ips": list(allow), **more}).json()
    assert ask("preview", OPERATOR, "192.0.2.0/24")["peer_note"] is None
    assert ask("preview", OPERATOR, B_ADDR, "203.0.113.5")[
        "peer_note"] is None
    assert ask("preview")["peer_note"] is None       # empty lets all in
    got = ask("preview", OPERATOR)
    assert got["locks_out"] is None
    for lang in ("en", "fa"):
        assert "BRAVO" in got["peer_note"][lang], lang
        assert B_ADDR in got["peer_note"][lang], lang
    # Nothing is refused for it, and what it says is so.
    assert ask("apply", OPERATOR)["peer_note"] == got["peer_note"]
    a.state.peer_diff()
    with pytest.raises(peermod.PeerError):
        b.state.peer_diff()

# --------------------------------------------------------------------------
# pairing from a shell, behind a firewall or with nothing running
# --------------------------------------------------------------------------

def test_no_secret_is_shown_where_nothing_listens(two, capsys):
    from smartdns_dash.__main__ import main
    del two.net.at[(A_ADDR, A_PORT)]
    assert main(["-c", str(two.paths["a"]), "peer", "pair", "--show"]) == 2
    out, err = capsys.readouterr()
    assert "secret " not in out and not re.search("[0-9a-f]{64}", out + err)
    assert f"does not answer on {A_ADDR}:{A_PORT}" in err
    assert "systemctl restart smartdns-dashboard" in err
    assert peerapi.read_offer(str(two.paths["a"])) is None
    assert [(e["action"], e["outcome"]) for e in _audit(two.a)][0] == (
        "settings:peer-offer", "refused")


def test_the_command_line_says_what_the_firewall_needs(two, capsys, tmp_path,
                                                       monkeypatch):
    from smartdns_dash import peer_cli
    from smartdns_dash.__main__ import main
    show = ["-c", str(two.paths["a"]), "peer", "pair", "--show"]
    assert main(show) == 0
    out = capsys.readouterr().out
    allow = (f"ufw allow from {{}} to any port {A_PORT} proto tcp comment "
             + firewall.PEER_COMMENT)
    assert allow.format("OTHER_ADDRESS") in out
    # Open for everybody already: nothing to do.
    two.ufw[A_PORT].rules = [(f"{A_PORT}/tcp", "Anywhere", "")]
    assert main(show) == 0
    out = capsys.readouterr().out
    assert "ufw" not in out
    # The second server cannot get through: what to do, and where.
    f = tmp_path / "secret"
    f.write_text(re.search("[0-9a-f]{64}", out)[0] + "\n")
    del two.net.at[(A_ADDR, A_PORT)]
    monkeypatch.setattr(peer_cli, "_source_towards", lambda host: B_ADDR)
    assert main(["-c", str(two.paths["b"]), "peer", "pair", "--host", A_ADDR,
                 "--port", str(A_PORT), "--secret-file", str(f)]) == 2
    err = capsys.readouterr().err
    assert "could not be reached" in err and allow.format(B_ADDR) in err


def test_pairing_opens_ufw_for_the_other_server_on_both(two):
    """Also with an empty allow-list, which names nobody."""
    for side in (two.a, two.b):
        r = side.client.post("/api/settings/access/apply", headers=side.h,
                             json={"allow_ips": []})
        assert r.status_code == 200, r.text
        k = side.client.post("/api/settings/access/keep", headers=side.h,
                             json={"id": r.json()["trial"]["id"]})
        assert k.status_code == 200, k.text
    _pair(two)
    for side, other in ((two.a, B_ADDR), (two.b, A_ADDR)):
        assert [(src, c) for _, src, c in two.ufw[side.port].rules
                if c == firewall.PEER_COMMENT] == [
            (other, firewall.PEER_COMMENT)]
        r = side.client.post("/api/settings/peer/unpair", headers=side.h)
        assert r.status_code == 200, r.text
        assert not [r for r in two.ufw[side.port].rules
                    if r[2] == firewall.PEER_COMMENT]


# --------------------------------------------------------------------------
# how the way out of each is (1.18.0)
# --------------------------------------------------------------------------

def test_each_says_how_its_way_out_is(paired):
    """Through the real routes: what ALPHA says is with BRAVO, signed, and
    BRAVO's own state comes back in the answer."""
    a, b = paired.a.state, paired.b.state
    for side in (paired.a, paired.b):
        r = side.client.post("/api/settings/neighbour/set", headers=side.h,
                             json={"host": "10.20.0.2", "port": 9443,
                                   "name": "NEAR"})
        assert r.status_code == 200, r.text
        assert side.state.neighbour.talks()
    began = time.time() - 40
    b.way.last = (began - 5000, began - 4000)
    a.way.down = began
    assert a.neighbour.talk(), a.neighbour.talk_error
    assert (("POST", peerapi.PREFIX + "way")) in paired.net.sent
    assert b.neighbour.other["down"] == pytest.approx(began)
    assert a.neighbour.other["last"] == pytest.approx(b.way.last)
    b.way.last = None
    b.neighbour._down_at -= neighbour.SURE_S
    assert [f.fingerprint for f in b.neighbour.findings()
            if f.fingerprint == "neighbour:way"]
    # The same again is not news; open again is.
    assert a.neighbour.talk()
    a.way.down = None
    assert a.neighbour.talk()
    said = [r["detail"] for r in _audit(paired.b) if r["action"] == "peer:way"]
    assert [d.rpartition(" is ")[2] for d in said] == ["open again", "down"]
    assert not [f for f in b.neighbour.findings()
                if f.fingerprint == "neighbour:way"]


def test_the_way_is_heard_from_the_pair_only(paired):
    path = peerapi.PREFIX + "way"
    body = json.dumps({"down": time.time()}).encode()
    r = paired.a.client.post(path, content=body, headers=_signed(
        "0" * 64, "POST", path, body))
    assert r.status_code in (401, 403)
    r = paired.a.client.post(path, content=body, headers=paired.a.h)
    assert r.status_code in (401, 403)
    assert paired.a.state.neighbour.other is None
    # Anything else than what is expected of it is nothing.
    odd = b'{"down": "x", "last": [1], "exit": "<b>", "tells": 1}'
    r = paired.a.client.post(path, content=odd, headers=_signed(
        paired.secret, "POST", path, odd))
    assert r.status_code == 200
    other = paired.a.state.neighbour.other
    assert (other["down"], other["last"], other["exit"], other["tells"]) == (
        None, None, "", False)
