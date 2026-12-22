"""Where the dashboard listens and who may connect, from the command line.

Plain HTTP for everybody is allowed and said out loud. What is refused is what
cannot work or would hurt the server, and every refused case must leave the
config exactly as it was.
"""

from __future__ import annotations

import os
import shutil
import socket

import pytest

from smartdns_dash import expose, preflight, settings
from smartdns_dash.__main__ import main
from smartdns_dash.config import load
from smartdns_dash.store import Store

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
    """Run `reconfigure`, expect a refusal and an untouched directory: only
    the audit log has one entry more, the refusal."""
    def call(*args):
        with open(deployment.config) as fh:
            before = fh.read()

        def files():
            return sorted(f for f in os.listdir(deployment.root)
                          if not f.startswith("history.db"))
        was = files()
        code, cfg = reconfigure(*args)
        assert code == 2
        with open(deployment.config) as fh:
            assert fh.read() == before
        assert files() == was
        log = Store(cfg.history_path).audit_log()
        assert [(e["actor"], e["action"], e["outcome"]) for e in log][:1] == [
            ("cli/root", "reconfigure", "refused")]
        return capsys.readouterr().err
    return call


# --------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------

@pytest.mark.parametrize("allow", [
    "0.0.0.0/0", "0.0.0.0/1,128.0.0.0/1", "198.51.100.7,0.0.0.0/0"])
def test_refuses_an_allow_list_that_lets_everyone_in(refused, allow):
    assert "no restriction" in refused("--allow-ips", allow)


@pytest.mark.parametrize("allow", ["my-laptop", "198.51.100.7,198.51.100.999"])
def test_refuses_a_typo_instead_of_dropping_it(refused, allow):
    assert "is not an IP address" in refused("--allow-ips", allow)


@pytest.mark.parametrize("port", sorted(preflight.RESERVED))
def test_refuses_every_dns_stack_port(refused, port):
    assert str(port) in refused("--listen", "0.0.0.0", "--port", port)
    assert str(port) in refused("--expose", port)


def test_refuses_the_ports_of_the_dns_stack_for_what_they_are(
        refused, stack_ports):
    for port in stack_ports:
        assert f"port {port} belongs to" in refused("--port", port)
        assert f"port {port} belongs to" in refused("--expose", port)


def test_refuses_a_port_another_program_holds(refused):
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        port = other.getsockname()[1]
        assert "in use" in refused("--listen", "0.0.0.0", "--port", port)


@pytest.mark.parametrize("addr, says", [
    ("203.0.113.99", "has no address 203.0.113.99. It has 192.0.2.10"),
    ("wg0", "is not an IP address"), ("127.0.0.1,192.0.2.10", "One address")])
def test_refuses_an_address_this_machine_does_not_have(
        refused, monkeypatch, addr, says):
    monkeypatch.setattr(expose, "local_addresses", lambda: ["192.0.2.10"])
    assert says in refused("--listen", addr)


@pytest.mark.parametrize("proxy", ["*", "192.0.2.0/24", "nginx.example.com"])
def test_refuses_to_trust_more_than_one_address_as_the_proxy(refused, proxy):
    """Whoever is trusted can claim to be any client."""
    assert "is not an IP address" in refused("--trusted-proxy", proxy)


@pytest.mark.parametrize("extra", [
    ("--listen", "127.0.0.1"), ("--bind", "127.0.0.1"), ("--port", "9443")])
def test_refuses_options_that_contradict_expose(refused, free_port, extra):
    assert "--expose sets" in refused("--expose", free_port, *extra)


def test_refuses_a_certificate_the_server_could_not_load(deployment, refused):
    pair = []
    for name in ("cert.pem", "key.pem"):
        pair.append(os.path.join(deployment.root, name))
        with open(pair[-1], "w") as fh:
            fh.write("not a certificate\n")
    assert "cannot be used" in refused("--tls", ",".join(pair))
    assert "CERT,KEY" in refused("--tls", pair[0])


# --------------------------------------------------------------------------
# on
# --------------------------------------------------------------------------

@pytest.mark.parametrize("how", ["--listen", "--expose"])
def test_listening_everywhere_takes_no_certificate_and_no_list(
        reconfigure, free_port, client_from, capsys, how):
    code, cfg = reconfigure(*(("--expose", free_port) if how == "--expose" else
                              ("--listen", "0.0.0.0", "--port", free_port)))
    assert code == 0
    assert (cfg.bind, cfg.port) == (["0.0.0.0"], free_port)
    assert not cfg.serving_https and cfg.allow_ips == []
    assert capsys.readouterr().out.count("crosses the network") == 1
    with client_from(cfg, "198.51.100.8") as c:
        assert "unencrypted" in c.get("/login?lang=en").text or (
            "بدون رمزنگاری" in c.get("/login").text)


def test_one_of_the_addresses_of_this_machine(reconfigure, monkeypatch):
    monkeypatch.setattr(expose, "local_addresses", lambda: ["127.0.0.2"])
    code, cfg = reconfigure("--listen", "127.0.0.2")
    assert code == 0 and cfg.bind == ["127.0.0.2"]


def test_only_the_listed_addresses_get_an_answer(
        reconfigure, free_port, client_from):
    _, cfg = reconfigure("--expose", free_port, "--allow-ips", ADMINS)
    assert cfg.allow_ips == ["203.0.113.0/24", "198.51.100.7", "127.0.0.1"]
    for addr, status in (("203.0.113.9", 200), ("198.51.100.7", 200),
                         ("127.0.0.1", 200), ("198.51.100.8", 403)):
        with client_from(cfg, addr) as c:
            assert c.get("/login").status_code == status, addr


def test_the_login_keeps_its_throttle_over_plain_http(
        deployment, reconfigure, free_port, client_from):
    _, cfg = reconfigure("--expose", free_port)

    def login(c, password):
        return c.post("/login", follow_redirects=False,
                      data={"username": "admin", "password": password})

    with client_from(cfg, "198.51.100.7") as c:
        cookie = login(c, deployment.password).headers["set-cookie"].lower()
        assert "; httponly" in cookie
        assert "; secure" not in cookie, "a browser would drop it"
        for _ in range(cfg.max_login_attempts):
            login(c, "wrong")
        locked = login(c, deployment.password)
        assert "/login?error=locked&" in locked.headers["location"]
        assert "set-cookie" not in locked.headers


def test_a_trusted_proxy_tells_who_the_client_is(reconfigure, client_from):
    _, cfg = reconfigure("--listen", "0.0.0.0", "--trusted-proxy",
                         "192.0.2.20", "--allow-ips", "198.51.100.7,2001:db8::7")
    assert cfg.behind_proxy and cfg.forwarded_allow_ips == "192.0.2.20"

    def status(peer, *said):
        with client_from(cfg, peer) as c:
            return c.get("/login", headers={
                "X-Forwarded-For": ", ".join(said)}).status_code
    assert status("192.0.2.20", "198.51.100.7") == 200
    assert status("192.0.2.20", "2001:db8::7") == 200
    assert status("192.0.2.20", "198.51.100.8") == 403
    # The proxy adds what it saw; the rest is what the client made up.
    assert status("192.0.2.20", "198.51.100.7", "198.51.100.8") == 403
    assert status("198.51.100.8", "198.51.100.7") == 403

    _, off = reconfigure("--trusted-proxy", "off")
    assert not off.behind_proxy and off.bind == ["0.0.0.0"]


def test_a_login_works_through_the_proxy_and_straight_to_the_port(
        deployment, reconfigure, client_from):
    """Over HTTPS the cookie is marked Secure. Straight to the port the
    browser would drop such a cookie, and nobody could log in."""
    _, cfg = reconfigure("--listen", "0.0.0.0", "--trusted-proxy", "192.0.2.20")

    def cookie(peer, **headers):
        with client_from(cfg, peer) as c:
            return c.post("/login", follow_redirects=False, headers=headers,
                          data={"username": "admin",
                                "password": deployment.password}
                          ).headers["set-cookie"]
    seen = {"X-Forwarded-For": "198.51.100.7"}
    assert "; Secure" in cookie("192.0.2.20", **seen)
    # From the proxy's own address, but not through the proxy.
    assert "; Secure" not in cookie("192.0.2.20")
    assert "; Secure" in cookie("192.0.2.20", **seen,
                                **{"X-Forwarded-Proto": "https"})
    assert "; Secure" not in cookie("192.0.2.20", **seen,
                                    **{"X-Forwarded-Proto": "http"})
    assert "; Secure" not in cookie("198.51.100.7")


def test_a_login_over_https_is_not_in_the_way_of_one_over_http(
        deployment, reconfigure, client_from):
    """A browser neither sends a Secure cookie over HTTP nor lets one from
    there replace it, so the two must not have the same name."""
    _, cfg = reconfigure("--listen", "0.0.0.0", "--trusted-proxy", "192.0.2.20")
    https = {"X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"}
    form = {"username": "admin", "password": deployment.password}

    def names(answer):
        return {c.split("=")[0] for c in
                answer.headers.get_list("set-cookie")}
    with client_from(cfg, "192.0.2.20") as c:
        secure = c.post("/login", data=form, headers=https,
                        follow_redirects=False)
        c.cookies.clear()
        plain = c.post("/login", data=form, follow_redirects=False)
        assert not names(secure) & names(plain)
        page = c.get("/", follow_redirects=False)
        assert page.status_code == 200
        token = page.text.split('name="csrf" value="')[1].split('"')[0]
        assert names(c.post("/logout", data={"csrf": token},
                            follow_redirects=False)
                     ) == names(secure) | names(plain)
        # Up to 1.5.0 the one name was also used over HTTP.
        c.cookies.clear()
        old = secure.headers["set-cookie"].split(";")[0]
        assert c.get("/", headers={"Cookie": old},
                     follow_redirects=False).status_code == 200


def test_neither_lines_nor_ports_in_the_header_hide_a_client(
        reconfigure, client_from):
    _, cfg = reconfigure("--listen", "0.0.0.0", "--trusted-proxy",
                         "192.0.2.20,192.0.2.21", "--allow-ips", "198.51.100.7")

    def status(*lines):
        with client_from(cfg, "192.0.2.20") as c:
            return c.get("/login", headers=[
                ("X-Forwarded-For", x) for x in lines]).status_code
    assert status("198.51.100.7", "203.0.113.66", "192.0.2.21") == 403
    assert status("203.0.113.66", "198.51.100.7", "192.0.2.21") == 200
    assert status("198.51.100.7:50123") == 200


@needs_openssl
def test_a_certificate_is_optional_and_stays_until_told(
        deployment, cfg, reconfigure, free_port, client_from):
    cert = os.path.join(deployment.root, "mine.crt")
    key = os.path.join(deployment.root, "mine.key")
    expose.make_cert(cfg, cert, key)
    _, on = reconfigure("--expose", free_port, "--tls", f"{cert},{key}")
    assert on.serving_https and (on.tls_cert, on.tls_key) == (cert, key)
    with client_from(on, "198.51.100.7") as c:
        assert "max-age" in c.get("/login").headers["strict-transport-security"]
    _, off = reconfigure("--expose", "off")
    assert off.serving_https
    _, plain = reconfigure("--tls", "off")
    assert not plain.serving_https and os.path.exists(cert)


def test_the_running_service_may_keep_its_own_port(reconfigure, monkeypatch):
    """Only the service's own listener is excused, and only by its pid."""
    with socket.socket() as ours:
        ours.bind(("127.0.0.1", 0))
        ours.listen()
        port = ours.getsockname()[1]
        mine = {"addr": "127.0.0.1", "port": port, "process": "python",
                "pid": 4242}
        theirs = {**mine, "addr": "10.0.0.5", "process": "nginx", "pid": 99}
        monkeypatch.setattr(expose, "own_pid", lambda: 4242)
        monkeypatch.setattr(preflight, "listeners", lambda: [mine, theirs])
        assert reconfigure("--expose", port)[0] == 2

        monkeypatch.setattr(preflight, "listeners", lambda: [mine])
        assert reconfigure("--expose", port)[0] == 0


# --------------------------------------------------------------------------
# off, and what was there before
# --------------------------------------------------------------------------

def test_turning_it_off_returns_to_loopback(reconfigure, free_port, client_from):
    reconfigure("--expose", free_port, "--allow-ips", ADMINS)
    code, cfg = reconfigure("--expose", "off")
    assert code == 0
    assert (cfg.bind, cfg.exposed) == (["127.0.0.1"], False)
    assert cfg.port == free_port
    with client_from(cfg, "127.0.0.1") as c:
        assert c.get("/login").status_code == 200, "the SSH tunnel must work"


@pytest.mark.parametrize("listen", ["127.0.0.1", "0.0.0.0"])
def test_the_allow_list_can_be_cleared(reconfigure, listen):
    reconfigure("--listen", listen, "--allow-ips", "198.51.100.7")
    code, cfg = reconfigure("--allow-ips", "")
    assert code == 0 and cfg.allow_ips == []


@needs_openssl
def test_a_config_from_before_this_version_keeps_working(
        deployment, cfg, reconfigure, client_from):
    """What `--expose` used to write: a certificate, a list, every address."""
    cert, key = (os.path.join(deployment.root, n) for n in ("c.pem", "k.pem"))
    expose.make_cert(cfg, cert, key)
    with open(deployment.config) as fh:
        text = fh.read()
    for k, v in (("bind", "0.0.0.0"), ("exposed", "true"), ("tls_cert", cert),
                 ("tls_key", key), ("allow_ips", "198.51.100.7, 127.0.0.1")):
        text = settings.set_ini(text, "server", k, v)
    with open(deployment.config, "w") as fh:
        fh.write(text)
    old = load(deployment.config)
    for addr, status in (("198.51.100.7", 200), ("198.51.100.8", 403)):
        with client_from(old, addr) as c:
            assert c.get("/login").status_code == status
    assert expose.plan(old, "0.0.0.0", old.port)[0] == []
    _, new = reconfigure("--name", "dns-07")
    assert new.serving_https and new.allow_ips == old.allow_ips
    assert new.bind == ["0.0.0.0"]


def test_the_older_options_still_do_what_they_did(reconfigure):
    code, cfg = reconfigure("--bind", "0.0.0.0", "--behind-proxy", "true",
                            "--forwarded-allow-ips", "192.0.2.20")
    assert code == 0 and cfg.behind_proxy
    assert cfg.forwarded_allow_ips == "192.0.2.20"
    code, cfg = reconfigure("--bind", "0.0.0.0", "--exposed", "true",
                            "--behind-proxy", "false")
    assert code == 0 and cfg.exposed and cfg.bind == ["0.0.0.0"]
    for value in ("localhost", "::1", "127.0.0.1,10.0.0.5"):
        code, cfg = reconfigure("--bind", value)
        assert code == 0 and ",".join(cfg.bind) == value
    code, cfg = reconfigure(
        "--bind", "127.0.0.1", "--behind-proxy", "true",
        "--forwarded-allow-ips", "127.0.0.1", "--allow-ips", "2001:db8::7")
    assert code == 0 and "2001:db8::7" in cfg.allow_ips


def test_a_port_is_checked_again_on_a_new_address(refused, reconfigure):
    """Free on loopback says nothing about the other addresses."""
    with socket.socket() as other:
        other.bind(("127.0.0.2", 0))
        other.listen()
        port = other.getsockname()[1]
        assert reconfigure("--port", port)[0] == 0
        assert "in use" in refused("--listen", "127.0.0.2")
