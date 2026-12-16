"""`--expose`: reaching the dashboard from outside without a proxy.

The app runs as root, so each refusal here matters more than the happy path.
Every refused case must also leave the config exactly as it was.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import stat

import pytest

from smartdns_dash import expose, preflight
from smartdns_dash.__main__ import main
from smartdns_dash.config import load

ADMINS = "203.0.113.0/24,198.51.100.7"

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None,
                                   reason="openssl is not installed")


@pytest.fixture
def free_port() -> int:
    with socket.socket() as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


@pytest.fixture
def reconfigure(deployment):
    """Run `reconfigure` on the test config. Returns (exit code, config)."""
    def call(*args):
        code = main(["-c", deployment.config, "reconfigure", *map(str, args)])
        return code, load(deployment.config)
    return call


@pytest.fixture
def refused(deployment, reconfigure, capsys):
    """Run `reconfigure`, expect a refusal and an untouched directory."""
    def call(*args):
        with open(deployment.config) as fh:
            before = fh.read()
        files = sorted(os.listdir(deployment.root))
        code, _ = reconfigure(*args)
        assert code == 2
        with open(deployment.config) as fh:
            assert fh.read() == before
        assert sorted(os.listdir(deployment.root)) == files
        return capsys.readouterr().err
    return call


# --------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------

def test_refuses_without_allow_ips(refused, free_port):
    assert "--allow-ips" in refused("--expose", free_port)


@pytest.mark.parametrize("allow", ["", " ", ","])
def test_refuses_an_empty_allow_list(refused, free_port, allow):
    assert "--allow-ips" in refused("--expose", free_port, "--allow-ips", allow)


@pytest.mark.parametrize("allow", [
    "0.0.0.0/0", "0.0.0.0/1,128.0.0.0/1", "198.51.100.7,0.0.0.0/0"])
def test_refuses_an_allow_list_that_lets_everyone_in(refused, free_port, allow):
    assert "no restriction" in refused("--expose", free_port,
                                       "--allow-ips", allow)


@pytest.mark.parametrize("allow", ["my-laptop", "198.51.100.7,198.51.100.999"])
def test_refuses_a_typo_instead_of_dropping_it(refused, free_port, allow):
    assert "is not an IP address" in refused("--expose", free_port,
                                             "--allow-ips", allow)


@pytest.mark.parametrize("port", sorted(preflight.RESERVED))
def test_refuses_every_dns_stack_port(refused, port):
    assert str(port) in refused("--expose", port, "--allow-ips", ADMINS)


def test_refuses_a_port_another_program_holds(refused):
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        port = other.getsockname()[1]
        assert "in use" in refused("--expose", port, "--allow-ips", ADMINS)


def test_refuses_when_a_proxy_is_configured(deployment, refused, free_port):
    assert main(["-c", deployment.config, "reconfigure",
                 "--behind-proxy", "true"]) == 0
    assert "proxy" in refused("--expose", free_port, "--allow-ips", ADMINS)
    assert "proxy" in refused("--expose", "off")


@pytest.mark.parametrize("extra", [
    ("--bind", "127.0.0.1"), ("--port", "9443"), ("--behind-proxy", "true"),
    ("--exposed", "false")])
def test_refuses_options_that_contradict_it(refused, free_port, extra):
    assert extra[0] in refused("--expose", free_port, "--allow-ips", ADMINS,
                               *extra)


def test_refuses_a_certificate_the_server_could_not_load(
        deployment, refused, free_port):
    for name in ("cert.pem", "key.pem"):
        with open(os.path.join(deployment.root, name), "w") as fh:
            fh.write("not a certificate\n")
    assert "cannot be used" in refused("--expose", free_port,
                                       "--allow-ips", ADMINS)


# --------------------------------------------------------------------------
# on
# --------------------------------------------------------------------------

@needs_openssl
def test_turning_it_on_sets_up_port_https_and_allow_list_together(
        deployment, reconfigure, free_port, capsys):
    code, cfg = reconfigure("--expose", free_port, "--allow-ips", ADMINS)
    assert code == 0
    assert (cfg.bind, cfg.port, cfg.exposed) == (["0.0.0.0"], free_port, True)
    assert cfg.serving_https
    assert cfg.allow_ips == ["203.0.113.0/24", "198.51.100.7", "127.0.0.1"]
    assert stat.S_IMODE(os.stat(cfg.tls_key).st_mode) == 0o600
    out = capsys.readouterr().out
    assert "MikroTik" in out and "dst-nat" in out
    assert f"dst-port={free_port}" in out


@needs_openssl
def test_the_exposed_app_serves_only_listed_addresses(
        reconfigure, free_port, client_from):
    _, cfg = reconfigure("--expose", free_port, "--allow-ips", ADMINS)
    for addr, status in (("203.0.113.9", 200), ("198.51.100.7", 200),
                         ("127.0.0.1", 200), ("198.51.100.8", 403)):
        with client_from(cfg, addr) as c:
            assert c.get("/login").status_code == status, addr


@needs_openssl
def test_the_exposed_login_keeps_its_throttle_and_secure_cookie(
        deployment, reconfigure, free_port, client_from):
    _, cfg = reconfigure("--expose", free_port, "--allow-ips", ADMINS)

    def login(c, password):
        return c.post("/login", follow_redirects=False,
                      data={"username": "admin", "password": password})

    with client_from(cfg, "198.51.100.7") as c:
        cookie = login(c, deployment.password).headers["set-cookie"].lower()
        assert "; secure" in cookie and "; httponly" in cookie
        for _ in range(cfg.max_login_attempts):
            login(c, "wrong")
        locked = login(c, deployment.password)
        assert "Too+many" in locked.headers["location"]
        assert "set-cookie" not in locked.headers


@needs_openssl
def test_a_configured_certificate_is_kept(deployment, cfg, reconfigure,
                                          free_port):
    cert = os.path.join(deployment.root, "mine.crt")
    key = os.path.join(deployment.root, "mine.key")
    expose.make_cert(cfg, cert, key)
    reconfigure("--tls-cert", cert, "--tls-key", key)
    _, on = reconfigure("--expose", free_port, "--allow-ips", ADMINS)
    assert (on.tls_cert, on.tls_key) == (cert, key)
    _, off = reconfigure("--expose", "off")
    assert (off.tls_cert, off.tls_key) == (cert, key)


@needs_openssl
def test_the_running_service_may_keep_its_own_port(reconfigure, monkeypatch):
    """Only the service's own listener is excused, and only by its pid."""
    with socket.socket() as ours:
        ours.bind(("127.0.0.1", 0))
        ours.listen()
        port = ours.getsockname()[1]
        mine = {"addr": "127.0.0.1", "port": port, "process": "python",
                "pid": 4242}
        monkeypatch.setattr(expose, "own_pid", lambda: 4242)
        monkeypatch.setattr(preflight, "listeners", lambda: [mine])
        assert reconfigure("--expose", port, "--allow-ips", ADMINS)[0] == 0

        theirs = {**mine, "addr": "10.0.0.5", "process": "nginx", "pid": 99}
        monkeypatch.setattr(preflight, "listeners", lambda: [mine, theirs])
        assert reconfigure("--expose", port, "--allow-ips", ADMINS)[0] == 2


# --------------------------------------------------------------------------
# off, and not by accident
# --------------------------------------------------------------------------

@needs_openssl
def test_turning_it_off_returns_to_loopback(reconfigure, free_port, client_from):
    reconfigure("--expose", free_port, "--allow-ips", ADMINS)
    code, cfg = reconfigure("--expose", "off")
    assert code == 0
    assert (cfg.bind, cfg.exposed) == (["127.0.0.1"], False)
    assert not cfg.serving_https
    assert cfg.port == free_port
    with client_from(cfg, "127.0.0.1") as c:
        assert c.get("/login").status_code == 200, "the SSH tunnel must work"


@needs_openssl
def test_the_allow_list_cannot_be_cleared_while_exposed(
        reconfigure, refused, free_port):
    reconfigure("--expose", free_port, "--allow-ips", ADMINS)
    assert "--expose off" in refused("--allow-ips", "")


def test_the_allow_list_can_still_be_cleared_on_loopback(reconfigure):
    reconfigure("--allow-ips", "198.51.100.7")
    code, cfg = reconfigure("--allow-ips", "")
    assert code == 0 and cfg.allow_ips == []


def test_the_reminder_names_no_address_it_does_not_know(cfg, deployment):
    deployment.dnsdist_conf.write_text("")
    assert "<public-ip>" in expose.reminder(cfg)
    assert not re.search(r"address=\s", expose.reminder(cfg))
