"""Config loading, port safety, proxy handling, and the IP allow-list.

The port tests are the important ones here. This dashboard is a guest on a box
whose job is DNS; taking a port the resolver needs would break the very thing
it exists to observe.
"""

from __future__ import annotations

import dataclasses
import re

import pytest

from smartdns_dash import __version__, preflight
from smartdns_dash import config as cfgmod
from smartdns_dash.__main__ import main
from smartdns_dash.addresses import scan_dnsdist
from smartdns_dash.config import ConfigError, load
from smartdns_dash.i18n import pick_all


def _rewrite(path, **kv):
    """Rewrite `key = value` lines in a test config."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    for k, v in kv.items():
        text = re.sub(rf"^{k} *=.*$", f"{k} = {v}", text, flags=re.M)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


# --------------------------------------------------------------------------
# port safety
# --------------------------------------------------------------------------

@pytest.mark.parametrize("port", sorted(preflight.RESERVED))
def test_dns_stack_ports_are_refused_outright(deployment, port):
    _rewrite(deployment.config, port=port)
    with pytest.raises(ConfigError) as e:
        load(deployment.config)
    assert str(port) in str(e.value)


def test_the_specific_ports_that_would_break_the_service(stack_ports):
    """For what they are, not because they happen to be taken or need root
    on the machine that runs this."""
    for port in stack_ports:
        assert "belongs to" in (preflight.check_port(port)["fatal"] or ""), port
    assert not set(preflight.PREFERRED) & set(stack_ports)


def test_a_config_with_a_port_of_the_dns_stack_does_not_load(
        deployment, stack_ports):
    for port in stack_ports:
        _rewrite(deployment.config, port=port)
        with pytest.raises(ConfigError) as e:
            load(deployment.config)
        assert f"port = {port} belongs to" in str(e.value)


def test_the_service_does_not_start_on_a_port_of_the_dns_stack(
        cfg, monkeypatch, capsys, stack_ports):
    """Asked again right before it listens, whatever the config's own check
    said."""
    import uvicorn

    from smartdns_dash import __main__ as cli

    def listen(*a, **kw):
        raise AssertionError("it went on to listen")
    monkeypatch.setattr(uvicorn, "Config", listen)
    for port in stack_ports:
        cfg.port = port
        assert cli._serve(cfg) == 3
        assert (f"refusing to start: port {port} belongs to"
                in capsys.readouterr().err)


def test_the_demo_does_not_start_on_a_port_of_the_dns_stack(
        monkeypatch, capsys, stack_ports):
    from smartdns_dash.demo import runner

    def start(*a, **kw):
        raise AssertionError("it went on to start")
    monkeypatch.setattr(runner, "Demo", start)
    for port in stack_ports:
        assert runner.run(port, 1, 1.0, False) != 0
        assert f"port {port} belongs to" in capsys.readouterr().err


def test_no_other_dashboard_is_followed_to_a_port_of_the_dns_stack(
        stack_ports):
    from smartdns_dash import peerapi
    for port in stack_ports:
        assert not peerapi.usable_move(port, "http"), port
    assert peerapi.usable_move(19443, "http")


def test_a_high_port_is_accepted(deployment):
    _rewrite(deployment.config, port=19443)
    assert load(deployment.config).port == 19443


def test_game_range_is_discouraged_but_not_fatal(monkeypatch):
    # Pretend nothing listens, so the result depends on the rule, not the host.
    monkeypatch.setattr(preflight, "port_in_use", lambda *a, **k: None)
    v = preflight.check_port(8085)
    assert any("8000-8100" in w for w in v["warnings"])


def test_privileged_range_is_flagged():
    v = preflight.check_port(1024 - 1)
    assert v["fatal"] or v["warnings"]


def test_occupied_port_is_detected():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    port = s.getsockname()[1]
    try:
        v = preflight.check_port(port, "127.0.0.1")
        assert v["fatal"] and "in use" in v["fatal"]
    finally:
        s.close()


def test_pick_free_port_avoids_reserved():
    p = preflight.pick_free_port("127.0.0.1")
    assert p is not None
    assert p not in preflight.RESERVED


def test_preferred_ports_are_all_clear_of_reserved():
    assert not set(preflight.PREFERRED) & set(preflight.RESERVED)


def test_doctor_runs_and_reports_structure(cfg):
    d = preflight.run(cfg)
    assert set(d) >= {"port", "dns_stack", "listeners", "paths", "tools",
                      "console_key", "spoof_ip"}
    labels = {p["label"] for p in d["paths"]}
    assert "domains.txt" in labels and "dnsdist.conf" in labels
    assert d["console_key"] is True


def test_doctor_does_not_mind_the_port_the_dashboard_itself_holds(
        cfg, monkeypatch, capsys):
    from smartdns_dash import expose
    holder = {"addr": "127.0.0.1", "port": cfg.port, "process": "python",
              "pid": 4242}
    monkeypatch.setattr(preflight, "listeners", lambda: [holder])
    monkeypatch.setattr(expose, "own_pid", lambda: 4242)
    assert preflight.run(cfg)["port"]["fatal"] is None
    preflight.report(cfg)
    assert "held by the running dashboard" in capsys.readouterr().out
    monkeypatch.setattr(expose, "own_pid", lambda: 17)
    assert "already in use by python" in preflight.run(cfg)["port"]["fatal"]


def test_doctor_flags_an_unreadable_required_path(cfg, deployment):
    deployment.domains.unlink()
    rows = {p["label"]: p for p in preflight.path_checks(cfg)}
    assert rows["domains.txt"]["ok"] is False
    assert rows["domains.txt"]["fatal"] is True


# --------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------

def test_public_bind_needs_an_acknowledgement(deployment):
    _rewrite(deployment.config, bind="0.0.0.0")
    with pytest.raises(ConfigError) as e:
        load(deployment.config)
    assert "reconfigure --listen 0.0.0.0" in str(e.value)


def test_public_bind_with_behind_proxy_is_fine(deployment):
    _rewrite(deployment.config, bind="0.0.0.0", behind_proxy="true")
    assert load(deployment.config).behind_proxy is True


def test_public_bind_with_exposed_is_fine(deployment):
    _rewrite(deployment.config, bind="0.0.0.0", exposed="true")
    assert load(deployment.config).exposed is True


def test_short_secret_is_refused(deployment):
    _rewrite(deployment.config, secret_key="tooshort")
    with pytest.raises(ConfigError):
        load(deployment.config)


def test_missing_password_hash_is_refused(deployment):
    _rewrite(deployment.config, password_hash="")
    with pytest.raises(ConfigError):
        load(deployment.config)


def test_half_configured_tls_is_refused(deployment):
    _rewrite(deployment.config, tls_cert="/tmp/cert.pem")
    with pytest.raises(ConfigError) as e:
        load(deployment.config)
    assert "tls_key" in str(e.value)


def test_warning_for_plain_http_on_a_public_bind(deployment):
    here = cfgmod.warnings(load(deployment.config))
    _rewrite(deployment.config, bind="0.0.0.0", exposed="true")
    warns = cfgmod.warnings(load(deployment.config))
    assert [w for w in warns if w not in here] == [cfgmod.PLAIN_HTTP]
    assert "unencrypted" in cfgmod.PLAIN_HTTP["en"]


def test_plain_http_is_said_by_check_and_doctor_but_not_on_every_page(
        deployment, capsys):
    """Plain HTTP is often the operator's choice: Settings > Access, `check`
    and `doctor` say it, and the page-wide banner does not."""
    _rewrite(deployment.config, bind="0.0.0.0", exposed="true")
    c = load(deployment.config)
    assert cfgmod.PLAIN_HTTP in cfgmod.warnings(c)          # check, the log
    assert cfgmod.PLAIN_HTTP not in cfgmod.page_warnings(c)
    assert [w for w in cfgmod.warnings(c) if w is not cfgmod.PLAIN_HTTP] \
        == cfgmod.page_warnings(c)                          # nothing else
    preflight.report(c)
    assert "crosses the network unencrypted" in capsys.readouterr().out


def test_the_page_banner_has_no_plain_http(client, cfg, monkeypatch):
    monkeypatch.setattr(type(cfg), "is_public_bind", property(lambda s: True))
    assert cfgmod.PLAIN_HTTP in cfgmod.warnings(cfg)      # it is the case
    client.app.state.dash.status_cache = {}       # computed again, now
    warns = client.get("/api/status").json()["config_warnings"]
    assert cfgmod.PLAIN_HTTP not in warns
    assert not any("unencrypted" in str(w) for w in warns)


@pytest.mark.parametrize("trusted", ["*", "192.0.2.20, *"])
def test_warning_for_wildcard_forwarded_allow_ips(deployment, trusted):
    _rewrite(deployment.config, bind="0.0.0.0", behind_proxy="true",
             forwarded_allow_ips=trusted)
    warns = " ".join(pick_all(cfgmod.warnings(load(deployment.config))))
    assert "spoof" in warns


# --------------------------------------------------------------------------
# env file parsing
# --------------------------------------------------------------------------

def test_env_parsing_handles_quotes_export_and_comments(tmp_path):
    f = tmp_path / "smartdns.env"
    f.write_text(
        "# comment\n"
        'export SMARTDNS_DNSDIST_KEY="abc+def/ghi="\n'
        "PLAIN=value with spaces # trailing comment\n"
        "SINGLE='quoted value'\n"
        "not_a_line\n")
    env = cfgmod.read_env_file(str(f))
    assert env["SMARTDNS_DNSDIST_KEY"] == "abc+def/ghi="
    assert env["PLAIN"] == "value with spaces"
    assert env["SINGLE"] == "quoted value"


def test_missing_env_file_is_not_fatal(tmp_path):
    assert cfgmod.read_env_file(str(tmp_path / "nope")) == {}


# --------------------------------------------------------------------------
# identity resolution
# --------------------------------------------------------------------------

def test_spoof_detection_prefers_the_spoof_directive(tmp_path):
    f = tmp_path / "dnsdist.conf"
    f.write_text('newServer({address="8.8.8.8:53"})\n'
                 'addAction(x, SpoofAction("203.0.113.7"))\n')
    scan = scan_dnsdist(str(f))
    assert scan.ip == "203.0.113.7"
    assert scan.how == "spoof"


def test_spoof_detection_ignores_upstream_resolvers(tmp_path):
    f = tmp_path / "dnsdist.conf"
    f.write_text('newServer({address="1.1.1.1:53"})\n'
                 'newServer({address="8.8.4.4:53"})\n')
    assert scan_dnsdist(str(f)).ip == ""


def test_spoof_detection_ignores_private_addresses(tmp_path):
    f = tmp_path / "dnsdist.conf"
    f.write_text('setLocal("0.0.0.0:53")\nlocal x = "192.0.2.46"\n')
    assert scan_dnsdist(str(f)).ip == ""


def test_explicit_public_ip_wins_over_detection(deployment):
    _rewrite(deployment.config, public_ip="1.2.3.4")
    c = load(deployment.config)
    assert c.spoof_ip == "1.2.3.4"
    assert c.spoof_source == "config"


def test_self_ips_includes_the_spoof_target(cfg):
    assert "203.0.113.7" in cfg.self_ips()


# --------------------------------------------------------------------------
# IP allow-list
# --------------------------------------------------------------------------

@pytest.mark.parametrize("allow,addr,expected", [
    ("", "9.9.9.9", True),                       # empty = unrestricted
    ("203.0.113.45", "203.0.113.45", True),
    ("203.0.113.45", "203.0.113.46", False),
    ("10.8.0.0/24", "10.8.0.7", True),
    ("10.8.0.0/24", "10.9.0.7", False),
    ("203.0.113.45, 10.8.0.0/24", "10.8.0.1", True),
    ("203.0.113.45", "not-an-ip", False),
    ("garbage", "203.0.113.45", False),
])
def test_allowed_client(deployment, allow, addr, expected):
    # `load` refuses an entry that is no address (K2); one set some other way
    # still never matches.
    _rewrite(deployment.config, allow_ips="")
    c = dataclasses.replace(load(deployment.config),
                            allow_ips=cfgmod._split_list(allow))
    assert cfgmod.allowed_client(c, addr) is expected


def test_allowlist_middleware_blocks_before_auth(deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    _rewrite(deployment.config, allow_ips="203.0.113.45")
    with TestClient(create_app(load(deployment.config))) as c:
        # TestClient's peer is "testclient", which is not in the list.
        assert c.get("/login").status_code == 403
        assert c.get("/healthz").status_code == 403


def test_allowlist_permits_a_listed_source(deployment, client_from):
    _rewrite(deployment.config, allow_ips="203.0.113.45")
    c = load(deployment.config)
    with client_from(c, "203.0.113.45") as tc:
        assert tc.get("/healthz").status_code == 200
        assert tc.get("/login").status_code == 200
    with client_from(c, "203.0.113.46") as tc:
        assert tc.get("/healthz").status_code == 403


def test_allowlist_accepts_a_cidr(deployment, client_from):
    _rewrite(deployment.config, allow_ips="198.51.100.0/24")
    c = load(deployment.config)
    with client_from(c, "198.51.100.77") as tc:
        assert tc.get("/healthz").status_code == 200


# --------------------------------------------------------------------------
# reverse proxy
# --------------------------------------------------------------------------

def test_forwarded_for_is_trusted_only_from_an_allowed_proxy(deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    _rewrite(deployment.config, bind="0.0.0.0", behind_proxy="true",
             forwarded_allow_ips="testclient", max_login_attempts="2")
    with TestClient(create_app(load(deployment.config))) as c:
        for _ in range(3):
            c.post("/login", data={"username": "admin", "password": "x"},
                   headers={"X-Forwarded-For": "203.0.113.9"},
                   follow_redirects=False)
        locked = c.post("/login", data={"username": "admin", "password": "x"},
                        headers={"X-Forwarded-For": "203.0.113.9"},
                        follow_redirects=False)
        other = c.post("/login", data={"username": "admin", "password": "x"},
                       headers={"X-Forwarded-For": "198.51.100.4"},
                       follow_redirects=False)
    assert "error=locked&" in locked.headers["location"]
    assert other.headers["location"].endswith("error=bad"), \
        "one client's lockout must not affect another"


def test_forged_forwarded_for_is_ignored_from_an_untrusted_peer(deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    _rewrite(deployment.config, bind="0.0.0.0", behind_proxy="true",
             forwarded_allow_ips="10.0.0.1", max_login_attempts="2")
    with TestClient(create_app(load(deployment.config))) as c:
        for i in range(3):
            c.post("/login", data={"username": "admin", "password": "x"},
                   headers={"X-Forwarded-For": f"8.8.8.{i}"},
                   follow_redirects=False)
        r = c.post("/login", data={"username": "admin", "password": "x"},
                   headers={"X-Forwarded-For": "9.9.9.9"},
                   follow_redirects=False)
    assert "error=locked&" in r.headers["location"], \
        "a client must not mint a fresh rate-limit bucket per guess"


def test_secure_cookie_behind_a_tls_proxy(deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    _rewrite(deployment.config, bind="0.0.0.0", behind_proxy="true")
    with TestClient(create_app(load(deployment.config))) as c:
        r = c.post("/login",
                   data={"username": "admin", "password": deployment.password},
                   headers={"X-Forwarded-For": "198.51.100.7"},
                   follow_redirects=False)
    assert "Secure" in r.headers.get("set-cookie", "")


def test_root_path_prefixes_assets_and_redirects(deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    _rewrite(deployment.config, root_path="/dns")
    with TestClient(create_app(load(deployment.config))) as c:
        login = c.get("/login")
        assert "/dns/static/style.css" in login.text
        assert 'action="/dns/login"' in login.text
        r = c.post("/login",
                   data={"username": "admin", "password": deployment.password},
                   follow_redirects=False)
        assert r.headers["location"] == "/dns/"
        assert "Path=/dns/" in r.headers["set-cookie"]
        cookie = re.match(r"smartdns_dash_\w+=[^;]+", r.headers["set-cookie"])
        page = c.get("/", headers={"Cookie": cookie.group()})
        assert 'data-base="/dns"' in page.text
        assert "/dns/static/app.js" in page.text


def test_no_root_path_leaves_urls_clean(client):
    page = client.get("/").text
    assert f'src="/static/app.js?v={__version__}"' in page
    assert 'data-base=""' in page


# --------------------------------------------------------------------------
# a config file that cannot be read
# --------------------------------------------------------------------------

def test_a_percent_sign_is_an_ordinary_character(deployment):
    url = "https://hooks.example.com/a%2Fb"
    _rewrite(deployment.config, name="DNS 50%", log=f"false\nwebhook_url = {url}")
    c = load(deployment.config)
    assert (c.name, c.alerts_webhook_url) == ("DNS 50%", url)


@pytest.mark.parametrize("damage, complaint", [
    (b"[server]\nname = a\nname = b\n", "line 3: [server] name is there twice"),
    (b"[server]\n[auth]\n[server]\n", "line 3: [server] is there twice"),
    (b"password_hash = s3cret\n", "line 1: there is no [section]"),
    (b"[auth]\ns3cret\n", "line 2: not a"),
    (b"[server]\nname = \xff\xfe\n", "not UTF-8"),
])
def test_a_damaged_config_is_a_config_error_that_shows_no_values(
        tmp_path, capsys, damage, complaint):
    path = tmp_path / "config.ini"
    path.write_bytes(damage)
    assert main(["-c", str(path), "check"]) == 2
    err = capsys.readouterr().err
    assert complaint in err
    assert "s3cret" not in err


def test_reconfigure_puts_the_config_back_if_the_result_cannot_be_read(
        deployment, capsys):
    with open(deployment.config) as fh:
        before = fh.read()
    assert main(["-c", deployment.config, "reconfigure",
                 "--name", "dns-01\nnot a setting"]) == 2
    assert "restoring the backup" in capsys.readouterr().err
    with open(deployment.config) as fh:
        assert fh.read() == before


def test_metrics_without_a_token_are_pointed_out_behind_a_proxy_too(deployment):
    _rewrite(deployment.config, token="", behind_proxy="true")
    assert any("/metrics" in str(w) for w in cfgmod.warnings(load(deployment.config)))


# --------------------------------------------------------------------------
# a value is the whole of its line (K2)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("section,key,value,what", [
    ("server", "port", "9450 ; the second one", "a whole number"),
    ("health", "enabled", "true ; on", "true or false"),
    ("health", "cpu_percent", "80 # warn earlier", "a number"),
    ("server", "allow_ips", "203.0.113.45, 10.8.0.0/24 ; vpn",
     "addresses or networks"),
])
def test_a_comment_after_a_value_stops_the_start_and_names_the_line(
        deployment, section, key, value, what):
    """Never a default instead without a word: the line is named, and the
    value is not repeated (it may be a secret)."""
    with open(deployment.config, encoding="utf-8") as fh:
        lines = fh.read().split("\n")
    at = lines.index(f"[{section}]") + 1
    lines.insert(at, f"{key} = {value}")
    # The key may be there already further down: take that one out.
    lines = [line for n, line in enumerate(lines)
             if n == at or not (line.split("=")[0].strip() == key
                                and _section_of(lines, n) == section)]
    with open(deployment.config, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    with pytest.raises(ConfigError) as err:
        load(deployment.config)
    said = str(err.value)
    assert f"line {at + 1}: [{section}] {key} must be {what}" in said
    assert "comment" in said and value not in said


def _section_of(lines, n):
    for line in reversed(lines[:n]):
        if line.startswith("["):
            return line.strip("[]")
    return ""


def test_values_without_comments_still_load(deployment):
    _rewrite(deployment.config, allow_ips="203.0.113.45, 10.8.0.0/24")
    assert load(deployment.config).allow_ips == ["203.0.113.45",
                                                 "10.8.0.0/24"]


def test_an_allow_list_behind_an_untrusted_local_proxy_is_warned_about(
        deployment):
    _rewrite(deployment.config, allow_ips="203.0.113.45, 127.0.0.1")
    c = load(deployment.config)
    assert not c.is_public_bind and not c.behind_proxy
    assert any("keeps nobody out" in str(w) for w in cfgmod.warnings(c))
    _rewrite(deployment.config, allow_ips="")
    assert not any("keeps nobody out" in str(w)
                   for w in cfgmod.warnings(load(deployment.config)))


def _where(key):
    """(section, key); `section.key` where the name is in two of them."""
    section, _, key = key.rpartition(".")
    return section or {
        "port": "server", "problem_threshold": "alerts", "feed_ring": "poll",
        "session_hours": "auth", "max_login_attempts": "auth",
        "max_gb": "activity", "cpu_percent": "health"}[key], key


@pytest.mark.parametrize("key, value, says", [
    ("port", "0", "[server] port must be 1 to 65535"),
    ("port", "70000", "[server] port must be 1 to 65535"),
    ("port", "-5", "[server] port must be 1 to 65535"),
    ("problem_threshold", "0", "[alerts] problem_threshold must be"),
    ("problem_threshold", "1.5", "[alerts] problem_threshold must be"),
    ("problem_threshold", "-0.1", "[alerts] problem_threshold must be"),
    ("feed_ring", "0", "[poll] feed_ring must be 100 to 50000"),
    ("feed_ring", "-1", "[poll] feed_ring must be 100 to 50000"),
    ("feed_ring", "10000000", "[poll] feed_ring must be 100 to 50000"),
    ("session_hours", "0", "[auth] session_hours must be 1 or more"),
    ("session_hours", "-3", "[auth] session_hours must be 1 or more"),
    ("max_login_attempts", "0", "[auth] max_login_attempts must be 1"),
    ("max_login_attempts", "-1", "[auth] max_login_attempts must be 1"),
    ("activity.session_hours", "0", "[activity] session_hours must be 1 to"),
    ("max_gb", "nan", "[activity] max_gb must be a number"),
    ("max_gb", "inf", "[activity] max_gb must be a number"),
    ("problem_threshold", "nan", "[alerts] problem_threshold must be a"),
    ("cpu_percent", "NaN", "[health] cpu_percent must be a number"),
])
def test_numbers_out_of_range_are_refused_when_the_config_loads(
        deployment, key, value, says, capsys):
    from smartdns_dash import settings
    from smartdns_dash.__main__ import main
    section, key = _where(key)
    with open(deployment.config, encoding="utf-8") as fh:
        text = settings.set_ini(fh.read(), section, key, value)
    with open(deployment.config, "w", encoding="utf-8") as fh:
        fh.write(text)
    with pytest.raises(ConfigError) as e:
        load(deployment.config)
    assert says in str(e.value)
    assert main(["-c", deployment.config, "check"]) == 2
    assert says in capsys.readouterr().err


@pytest.mark.parametrize("key, value", [
    ("port", "1"), ("port", "65535"), ("problem_threshold", "1"),
    ("problem_threshold", "0.01"), ("feed_ring", "100"),
    ("feed_ring", "50000"), ("session_hours", "1"),
    ("max_login_attempts", "1")])
def test_numbers_at_the_ends_of_their_range_load(deployment, key, value):
    from smartdns_dash import settings
    section, key = _where(key)
    with open(deployment.config, encoding="utf-8") as fh:
        text = settings.set_ini(fh.read(), section, key, value)
    with open(deployment.config, "w", encoding="utf-8") as fh:
        fh.write(text)
    load(deployment.config)


# --------------------------------------------------------------------------
# doctor: who answers DNS here, and does this server have to
# --------------------------------------------------------------------------

def _on_53(addr, process):
    return {"addr": addr, "port": 53, "process": process, "pid": 9}


@pytest.mark.parametrize("live, listening, others", [
    ([_on_53("127.0.0.53%lo", "systemd-resolve")], False, []),
    ([_on_53("127.0.0.1", "unbound"), _on_53("[::1]".strip("[]"), "unbound")],
     False, []),
    ([_on_53("0.0.0.0", "systemd-resolve")], False, ["systemd-resolve"]),
    ([_on_53("192.0.2.1", "dnsdist"),
      _on_53("127.0.0.53%lo", "systemd-resolve")], True, []),
    ([_on_53("0.0.0.0", "")], True, []),         # nobody says whose it is
    ([], False, [])])
def test_port_53_is_only_fine_when_dnsdist_answers_clients_on_it(
        monkeypatch, cfg, capsys, live, listening, others):
    monkeypatch.setattr(preflight, "listeners", lambda: list(live))
    [row] = preflight.dns_stack_intact()
    assert (row["listening"], row["others"]) == (listening, others)
    preflight.report(cfg)
    [line] = [x for x in capsys.readouterr().out.splitlines()
              if ":53 " in x and ("held by" in x or "listening on" in x)]
    assert line.split()[0] == ("ok" if listening else "warning")


def test_listeners_without_ss_say_whether_it_is_loopback(monkeypatch):
    """/proc/net/tcp has the addresses too: the resolved stub is loopback."""
    import builtins
    import io
    real = builtins.open
    head = "  sl  local_address rem_address   st\n"
    files = {"/proc/net/tcp": head + "   0: 3500007F:0035 00000000:0000 0A\n",
             "/proc/net/tcp6": head}
    monkeypatch.setattr(preflight.shutil, "which", lambda *a, **k: None)
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: (
        io.StringIO(files[p]) if p in files else real(p, *a, **k)))
    assert [(l["addr"], l["port"]) for l in preflight.listeners()] == [
        ("127.0.0.53", 53)]
    assert preflight.dns_stack_intact()[0]["listening"] is False


def test_doctor_asks_a_proxy_only_server_for_no_dns(cfg, monkeypatch, capsys):
    cfg = dataclasses.replace(cfg, health_role="heavy-only",
                              dnsdist_conf="/nowhere/dnsdist.conf")
    real = preflight.shutil.which
    monkeypatch.setattr(preflight.shutil, "which", lambda name, *a, **k: (
        None if name == "dnsdist" else f"/usr/bin/{name}"
        if name != "ss" else real(name)))
    monkeypatch.setattr(preflight, "listeners", list)
    monkeypatch.setattr(type(cfg), "dnsdist_key", lambda self: "")
    d = preflight.run(cfg)
    assert not [t for t in d["tools"] if t["tool"] == "dnsdist"
                and t["required"]]
    preflight.report(cfg)
    out = capsys.readouterr().out
    assert "FATAL" not in out, out
    assert "is dnsdist running" not in out
    assert "console key not readable" not in out.lower()
    # Every other role needs it.
    full = preflight.run(dataclasses.replace(cfg, health_role="dns"))
    assert [t for t in full["tools"] if t["tool"] == "dnsdist"
            and t["required"] and not t["found"]]
