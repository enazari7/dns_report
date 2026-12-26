"""Which server is this? Its public address, clones, and the fleet line.

The fleet is made of cloned VMs. A clone's dnsdist.conf can still carry the
first machine's address, so most of these tests are about two files that
disagree, and about never acting on that without being asked.
"""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import re
import socket

import pytest

from smartdns_dash import __version__, alerts, identity, settings
from smartdns_dash import addresses as adr
from smartdns_dash.__main__ import main
from smartdns_dash.config import copied_values, load, warnings
from smartdns_dash.i18n import pick, pick_all
from smartdns_dash.state import AppState
from smartdns_dash.store import Store

MINE, OLD, ROUTER = "203.0.113.50", "198.51.100.10", "203.0.113.7"
SECRET = "s3cret/never+show=me"


@pytest.fixture
def ifaces(monkeypatch):
    """Set what the network interfaces carry."""
    def use(*addrs):
        for mod in ("addresses", "config"):
            monkeypatch.setattr(f"smartdns_dash.{mod}.local_addresses",
                                lambda: list(addrs))
    use("10.0.0.5")
    return use


@pytest.fixture
def server(deployment, ifaces):
    """Write the two files and the config; returns the loaded config."""
    env_file = deployment.root / "etc" / "smartdns.env"

    def make(env=None, conf=None, **server_opts):
        if env is not None:
            env_file.write_text(f'export SMARTDNS_DNSDIST_KEY="{SECRET}"\n{env}\n')
        if conf is not None:
            deployment.dnsdist_conf.write_text(conf)
        with open(deployment.config) as fh:
            text = fh.read()
        for k, v in server_opts.items():
            text = re.sub(rf"^{k} = .*\n", "", text, flags=re.M)
            text = text.replace("[server]\n", f"[server]\n{k} = {v}\n")
        with open(deployment.config, "w") as fh:
            fh.write(text)
        return load(deployment.config)
    make.env_file = env_file
    return make


def spoof(ip):
    return f'addAction(x, SpoofAction("{ip}"))\n'


def notes(cfg):
    return " ".join(pick_all(cfg.public.notes))


# --------------------------------------------------------------------------
# the order
# --------------------------------------------------------------------------

def test_a_pinned_address_wins_over_everything(server):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}", spoof(MINE), public_ip=OLD)
    assert (c.spoof_ip, c.spoof_source) == (OLD, "config")


def test_the_env_file_wins_over_a_stale_dnsdist_config(server):
    """The clone from the bug report: the right address in smartdns.env, the
    first machine's in dnsdist.conf, and a config written before 1.3.1."""
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}", spoof(OLD))
    with open(c.path) as fh:
        assert "public_ip_var" not in fh.read()
    assert c.spoof_ip == MINE
    assert c.spoof_source == "smartdns.env (SMARTDNS_PUBLIC_IP)"


@pytest.mark.parametrize("env, says", [
    ("", "is not set in"),
    ("SMARTDNS_PUBLIC_IP=", "is not a usable IPv4 address"),
    ("SMARTDNS_PUBLIC_IP=dns-01.example", "is not a usable IPv4 address"),
    ("SMARTDNS_PUBLIC_IP=203.0.113.500", "is not a usable IPv4 address"),
    ("SMARTDNS_PUBLIC_IP=127.0.0.1", "is not a usable IPv4 address"),
    ("SMARTDNS_PUBLIC_IP=0.0.0.0", "is not a usable IPv4 address"),
    ("SMARTDNS_PUBLIC_IP='unclosed", "is not a usable IPv4 address"),
])
def test_a_missing_or_invalid_variable_falls_through_with_a_warning(
        server, env, says):
    c = server(env, spoof(ROUTER))
    assert c.spoof_ip == ROUTER
    assert c.spoof_source.endswith("dnsdist.conf (spoof)")
    assert says in notes(c)
    assert notes(c) in " ".join(pick_all(warnings(c)))


def test_an_unreadable_env_file_falls_through_with_a_warning(server):
    c = server("", spoof(ROUTER))
    server.env_file.unlink()
    assert c.spoof_ip == ROUTER
    assert "cannot be read" in notes(c)


def test_without_either_file_a_public_interface_address_is_used(
        server, ifaces):
    ifaces("10.0.0.5", MINE)
    c = server("", "-- nothing here\n")
    assert (c.spoof_ip, c.spoof_source) == (MINE, "interface")


def test_a_private_interface_address_is_never_the_public_one(server, ifaces):
    ifaces("10.0.0.5", "192.168.1.5", "172.16.0.5", "100.64.0.5")
    c = server("", "")
    assert (c.spoof_ip, c.spoof_source) == ("", "unknown")
    assert len(c.public.candidates) == 4


def test_the_variable_name_can_be_changed_or_switched_off(server):
    env = f"SMARTDNS_PUBLIC_IP={MINE}\nEDGE_IP={ROUTER}"
    assert server(env, "", public_ip_var="EDGE_IP").spoof_ip == ROUTER
    off = server(env, spoof(OLD), public_ip_var="")
    assert off.spoof_ip == OLD
    assert off.public.notes == []


def test_an_edited_env_file_is_noticed_without_a_restart(server):
    c = server(f"SMARTDNS_PUBLIC_IP={OLD}", "")
    assert c.spoof_ip == OLD
    server.env_file.write_text(f"SMARTDNS_PUBLIC_IP={MINE}\n# edited\n")
    assert c.spoof_ip == MINE


def test_every_candidate_is_listed_with_its_source(server):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}", spoof(OLD))
    assert [(x["ip"], x["source"].split("/")[-1], x["used"])
            for x in c.public.candidates] == [
        (MINE, "smartdns.env (SMARTDNS_PUBLIC_IP)", True),
        (OLD, "dnsdist.conf (spoof)", False),
        ("10.0.0.5", "interface", False)]


# --------------------------------------------------------------------------
# reading dnsdist.conf
# --------------------------------------------------------------------------

@pytest.mark.parametrize("conf, ip, how", [
    ("-- " + spoof(OLD) + spoof(MINE), MINE, "spoof"),
    ("--[[ " + spoof(OLD) + "]]\n" + spoof(MINE), MINE, "spoof"),
    ('x = "--" ' + spoof(MINE), MINE, "spoof"),
    (f'local ip = "{MINE}"\naddAction(x, SpoofAction(ip))\n', MINE, "spoof"),
    (f'addAction(x, SpoofAction({{"{MINE}"}}, {{ttl=60}}))\n', MINE, "spoof"),
    ('addAction(x, SpoofAction("0.0.0.0"))\n', "", ""),
    ('addAction(x, SpoofAction("10.0.0.5"))\n', "", ""),
])
def test_the_live_spoof_target_is_read(tmp_path, conf, ip, how):
    f = tmp_path / "dnsdist.conf"
    f.write_text(conf)
    scan = adr.scan_dnsdist(str(f), own={"10.0.0.5"})
    assert (scan.ip, scan.how) == (ip, how)


# --------------------------------------------------------------------------
# dnsdist.conf disagrees
# --------------------------------------------------------------------------

def test_a_disagreeing_dnsdist_config_is_reported_everywhere(
        server, client, capsys):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}", spoof(OLD))
    text = pick(c.public.mismatch)
    assert MINE in text and OLD in text

    main(["-c", c.path, "doctor"])
    doctor = capsys.readouterr().out
    assert "warning        " + text in doctor
    main(["-c", c.path, "check"])
    assert text in capsys.readouterr().out.replace("\n           ", " ")

    status = AppState(c)._status_once()
    found = alerts.evaluate(status, {})
    assert [f.detail["en"] for f in found
            if f.fingerprint == "identity:public_ip"] == [text]
    assert client.get("/api/doctor").json()["public_ip_mismatch"]["en"] == text


@pytest.mark.parametrize("conf", [
    spoof(MINE),
    f'addAction(x, SpoofAction({{"{OLD}", "{MINE}"}}))\n',
    "-- was " + OLD + "\n" + spoof(MINE),
    'addAction(x, SpoofAction(os.getenv("SMARTDNS_PUBLIC_IP")))\n',
    'local ip = os.getenv("SMARTDNS_PUBLIC_IP")\naddAction(x, SpoofAction(ip))\n'
    'newServer("9.9.9.10")\n',
    "",
])
def test_no_disagreement_is_claimed_where_there_is_none(server, conf):
    assert server(f"SMARTDNS_PUBLIC_IP={MINE}", conf).public.mismatch is None


def test_a_guessed_address_is_worded_as_a_guess(server):
    """1.2.3.4 stands in for a routable address: a guess skips the
    documentation ranges."""
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}", 'setKey("1.2.3.4")\n')
    assert "If that is the address" in pick(c.public.mismatch)
    c = server(None, 'dofile("/etc/x.lua")\nsetKey("1.2.3.4")\n')
    assert c.public.mismatch is None


def test_a_pinned_address_that_contradicts_the_env_file_is_reported(server):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}", "", public_ip=OLD)
    assert "pinned" in notes(c) and OLD in notes(c)


def test_no_message_or_page_shows_another_value_from_the_env_file(
        server, deployment, capsys):
    c = server("SMARTDNS_PUBLIC_IP=" + SECRET, spoof(OLD))
    main(["-c", c.path, "doctor"])
    main(["-c", c.path, "check"])
    main(["-c", c.path, "status", "--json"])
    main(["-c", c.path, "reconfigure", "--show"])
    out = capsys.readouterr()
    assert "SMARTDNS_PUBLIC_IP" in out.out
    for text in (out.out, out.err, json.dumps(AppState(c)._status_once())):
        assert SECRET not in text


# --------------------------------------------------------------------------
# SMARTDNS_BIND_IPS
# --------------------------------------------------------------------------

@pytest.mark.parametrize("raw, want", [
    ("10.0.0.2", ["10.0.0.2"]),
    ("10.0.0.2,10.0.0.3", ["10.0.0.2", "10.0.0.3"]),
    ("10.0.0.2 10.0.0.3", ["10.0.0.2", "10.0.0.3"]),
    (" 10.0.0.2 ;, 10.0.0.3:53 ,", ["10.0.0.2", "10.0.0.3"]),
    ("('10.0.0.2' '10.0.0.2')", ["10.0.0.2"]),
    ("127.0.0.1 0.0.0.0 ::1 junk 10.0.0.300", []),
    ("", []),
    (None, []),
])
def test_bind_addresses_are_parsed_defensively(raw, want):
    assert adr.parse_bind_ips(raw) == want


def test_bind_addresses_are_this_servers_own(server, client, monkeypatch):
    c = server('SMARTDNS_BIND_IPS="10.0.0.8 10.0.0.9"', "")
    assert c.resolved_local_ip == "10.0.0.8"
    assert {"10.0.0.5", "10.0.0.8", "10.0.0.9"} <= c.self_ips()
    asked = []
    monkeypatch.setattr(
        "smartdns_dash.sources.dnsdist.dig", lambda name, srv, qtype: (
            asked.append(srv) or {"answers": [], "error": None}))
    client.get("/api/lookup?name=sg.msdkfaas.com")
    assert set(asked) == {"10.0.0.8"}


def test_without_bind_addresses_the_interface_is_used(server):
    assert server("", "").resolved_local_ip == "10.0.0.5"


def test_a_configured_local_address_wins_over_bind_addresses(server):
    c = server("SMARTDNS_BIND_IPS=10.0.0.8", "", local_ip="10.0.0.7")
    assert c.resolved_local_ip == "10.0.0.7"


# --------------------------------------------------------------------------
# noticing a clone
# --------------------------------------------------------------------------

@pytest.fixture
def original(server):
    """A server that has run once. Returns its config."""
    c = server(f"SMARTDNS_PUBLIC_IP={OLD}", spoof(OLD))
    identity.record_first_run(c)
    return c


def test_the_same_server_is_not_a_clone(original):
    assert identity.clone_warning(original) is None


def test_a_server_that_never_ran_is_not_a_clone(cfg):
    assert identity.clone_warning(cfg) is None


def test_a_new_public_ip_looks_like_a_clone(original, server):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}")
    text = pick(identity.clone_warning(c))
    assert OLD in text and MINE in text and "--new-identity" in text


def test_a_new_hostname_looks_like_a_clone(original, monkeypatch):
    was = socket.gethostname()
    monkeypatch.setattr(socket, "gethostname", lambda: "new-dns-09")
    text = pick(identity.clone_warning(original))
    assert was in text and "new-dns-09" in text


def test_an_address_that_cannot_be_determined_is_not_a_difference(
        original, server):
    assert server("", "").spoof_ip == ""
    assert identity.clone_warning(load(original.path)) is None


def test_starting_the_service_never_overwrites_a_difference(original, server):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}")
    identity.record_first_run(c)
    assert identity.recorded(c)["public_ip"] == OLD
    assert identity.clone_warning(c)


def test_starting_the_app_records_the_identity(client, cfg):
    assert identity.recorded(cfg) == {"hostname": socket.gethostname(),
                                      "public_ip": ROUTER}
    assert os.stat(identity.record_path(cfg)).st_mode & 0o777 == 0o600


def test_a_damaged_record_is_replaced_not_fatal(original):
    with open(identity.record_path(original), "w") as fh:
        fh.write("[1, 2")
    assert identity.clone_warning(original) is None
    identity.record_first_run(original)
    assert identity.recorded(original)["public_ip"] == OLD


def test_a_clone_is_reported_in_doctor_and_on_the_first_screen(
        original, server, capsys):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}")
    main(["-c", c.path, "doctor"])
    assert "--new-identity" in capsys.readouterr().out
    ids = [f["id"] for f in AppState(c).overview()["server"]["findings"]]
    assert "identity:clone" in ids


# --------------------------------------------------------------------------
# a new identity
# --------------------------------------------------------------------------

@pytest.fixture
def systemctl(monkeypatch):
    """Record the calls; the service counts as running."""
    calls = []
    monkeypatch.setattr(identity, "_systemctl",
                        lambda *a: calls.append(a[0]) or True)
    return calls


@pytest.fixture
def password_file(tmp_path):
    f = tmp_path / "new.pw"
    f.write_text("a new long password\n")
    return str(f)


def _config_lines(path):
    with open(path) as fh:
        return dict(re.findall(r"^(\w+) = (.*)$", fh.read(), flags=re.M))


def test_new_identity_replaces_secret_password_and_history_only(
        original, server, password_file, systemctl):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}")
    s = Store(c.history_path)
    s.audit("admin", "login", "ok")
    s.close()
    before = _config_lines(c.path)

    assert main(["-c", c.path, "reconfigure", "--new-identity",
                 "--password-file", password_file]) == 0
    after = _config_lines(c.path)
    assert {k for k in after if after[k] != before[k]} == {
        "secret_key", "password_hash"}
    # The original's history is gone; the new one starts with this change,
    # and no secret in it.
    log = Store(c.history_path).audit_log()
    assert [(e["actor"], e["action"], e["outcome"]) for e in log] == [
        ("cli/root", "reconfigure", "applied")]
    assert log[0]["detail"] == ("new identity; [auth] secret_key renewed; "
                                "[auth] password_hash renewed")
    assert after["secret_key"] not in str(log)
    # So are the copies of its config.ini, with its secrets.
    assert not [f for f in os.listdir(os.path.dirname(c.path))
                if f.endswith(".bak")]
    assert identity.clone_warning(load(c.path)) is None
    # Stopped before anything changes, started when everything has.
    assert systemctl == ["is-active", "stop", "start"]


def test_a_new_identity_ends_the_originals_tokens(
        original, password_file, systemctl, capsys):
    """They were given for the server this one was cloned from."""
    from smartdns_dash import systems
    systems.Tokens(original).add("billing", ["monitor"], "192.0.2.50")
    assert main(["-c", original.path, "reconfigure", "--new-identity",
                 "--password-file", password_file]) == 0
    assert systems.Tokens(load(original.path)).live() == []
    assert not os.path.exists(systems.path_of(original.path))
    assert "API tokens" in capsys.readouterr().out


def test_new_identity_copes_with_files_that_go_away_with_the_service(
        original, password_file, monkeypatch):
    """SQLite removes its -wal file when the stopping service closes it."""
    Store(original.history_path).close()
    wal = original.history_path + "-wal"
    with open(wal, "w"):
        pass
    monkeypatch.setattr(
        identity, "_systemctl",
        lambda *a: a[0] != "stop" or os.unlink(wal) is None)
    assert main(["-c", original.path, "reconfigure", "--new-identity",
                 "--password-file", password_file]) == 0
    # Only what the new identity began with is in it.
    assert [e["action"] for e in Store(original.history_path).audit_log()] \
        == ["reconfigure"]


def test_the_service_comes_back_if_the_history_cannot_be_deleted(
        original, password_file, systemctl, monkeypatch, capsys):
    def denied(cfg):
        raise PermissionError(1, "Operation not permitted")
    monkeypatch.setattr(identity, "forget", denied)
    assert main(["-c", original.path, "reconfigure", "--new-identity",
                 "--password-file", password_file]) == 1
    assert "could not be deleted" in capsys.readouterr().err
    assert systemctl[-1] == "start"


def test_new_identity_logs_out_every_session_and_the_old_password(
        original, server, password_file, systemctl):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    with TestClient(create_app(original)) as c:
        c.post("/login", data={"username": "admin",
                               "password": "correct horse battery staple"})
        cookies = dict(c.cookies)
        logged_in = c.get("/api/status").status_code
    main(["-c", original.path, "reconfigure", "--new-identity",
          "--password-file", password_file])
    with TestClient(create_app(load(original.path)), cookies=cookies) as c:
        assert (logged_in, c.get("/api/status").status_code) == (200, 401)
        c.cookies.clear()
        c.post("/login", data={"username": "admin",
                               "password": "a new long password"})
        assert c.get("/api/status").status_code == 200


@pytest.mark.parametrize("password, complaint", [
    (None, "needs a new password"),
    ("", "at least 8"),
    ("short", "at least 8"),
])
def test_new_identity_without_a_usable_password_changes_nothing(
        original, tmp_path, capsys, systemctl, password, complaint):
    Store(original.history_path).close()
    with open(original.path) as fh:
        before = fh.read()
    args = []
    if password is not None:
        (tmp_path / "pw").write_text(password + "\n")
        args = ["--password-file", str(tmp_path / "pw")]
    assert main(["-c", original.path, "reconfigure", "--new-identity",
                 *args]) == 2
    assert complaint in capsys.readouterr().err
    with open(original.path) as fh:
        assert fh.read() == before
    assert os.path.exists(original.history_path)
    assert systemctl == []


def test_new_identity_does_not_delete_a_file_that_is_not_a_history(
        original, password_file, systemctl, capsys):
    with open(original.history_path, "w") as fh:
        fh.write("somebody's important notes")
    assert main(["-c", original.path, "reconfigure", "--new-identity",
                 "--password-file", password_file]) == 2
    assert "not deleting it" in capsys.readouterr().err
    assert os.path.exists(original.history_path)


def test_accept_identity_ends_the_warning_and_keeps_everything(
        original, server):
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}")
    Store(c.history_path).close()
    with open(c.path) as fh:
        before = fh.read()
    assert identity.clone_warning(c)
    assert main(["-c", c.path, "reconfigure", "--accept-identity"]) == 0
    assert identity.clone_warning(c) is None
    with open(c.path) as fh:
        assert fh.read() == before
    assert os.path.exists(c.history_path)


# --------------------------------------------------------------------------
# one line per server
# --------------------------------------------------------------------------

def _status(cfg, capsys):
    capsys.readouterr()
    assert main(["-c", cfg.path, "status", "--json"]) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    return json.loads(out)


def test_status_prints_one_line_with_everything_a_fleet_check_needs(
        original, capsys):
    s = _status(original, capsys)
    assert s["version"] == __version__
    assert s["hostname"] == socket.gethostname()
    assert s["public_ip"] == OLD
    assert s["public_ip_source"] == "smartdns.env (SMARTDNS_PUBLIC_IP)"
    assert (s["exposed"], s["port"]) == (False, 19443)
    assert (s["listen"], s["scheme"], s["proxy_trusted"]) == (
        "127.0.0.1", "http", False)
    assert s["clone_warning"] is None


def test_status_carries_the_clone_warning(original, server, capsys):
    s = _status(server(f"SMARTDNS_PUBLIC_IP={MINE}"), capsys)
    assert "--new-identity" in s["clone_warning"]
    assert "identity:clone" in s["health"]["problems"]


def test_status_gives_the_same_verdict_as_the_strip(client, cfg, capsys):
    strip = client.get("/api/overview").json()
    health = _status(cfg, capsys)["health"]
    assert health["server"] == strip["server"]["level"]
    assert health["proxy"] == strip["proxy"]["level"]
    shown = [f["id"] for part in ("server", "proxy")
             for f in strip[part]["findings"] if f["severity"] != "info"]
    assert health["problems"] == shown


def test_status_includes_a_peer_difference_only_the_service_can_see(
        cfg, capsys):
    s = Store(cfg.history_path)
    s.open_event("peer:diverged", "peer", "warning", "PEER", {"en": "x"})
    s.close()
    assert "peer:diverged" in _status(cfg, capsys)["health"]["problems"]


def test_status_writes_nothing(cfg, deployment, capsys):
    before = sorted(os.listdir(deployment.root))
    _status(cfg, capsys)
    assert sorted(os.listdir(deployment.root)) == before


def test_status_is_one_line_even_with_a_broken_config(deployment, capsys):
    with open(deployment.config, "w") as fh:
        fh.write("[server]\nport = 53\n")
    assert main(["-c", deployment.config, "status", "--json"]) == 2
    row = json.loads(capsys.readouterr().out)
    assert row["error"] == "config error" and row["version"] == __version__


# --------------------------------------------------------------------------
# values written out in a config that came along from another server
# --------------------------------------------------------------------------

FIX = ("smartdns-dashboard reconfigure --name auto --public-ip auto "
       "--local-ip auto")


@pytest.fixture
def copied(server):
    """A clone with the original's values, and itself as its own peer."""
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}", spoof(MINE), name="DNS-01",
               public_ip=OLD, local_ip="10.9.9.9")
    with open(c.path) as fh:
        text = fh.read()
    with open(c.path, "w") as fh:
        fh.write(text.replace("host =\n", f"host = {MINE}\n"))
    return load(c.path)


def test_each_value_from_another_server_is_named(copied):
    found = {v["option"]: pick(v["detail"]) for v in copied_values(copied)}
    assert list(found) == ["name", "public_ip", "local_ip", "peer.host"]
    assert "DNS-01" in found["name"]
    assert socket.gethostname() in found["name"]
    assert OLD in found["public_ip"] and MINE in found["public_ip"]
    assert "10.9.9.9" in found["local_ip"] and "10.0.0.5" in found["local_ip"]
    assert MINE in found["peer.host"]


def test_auto_and_matching_values_are_not_reported(server):
    env = f"SMARTDNS_PUBLIC_IP={MINE}"
    assert copied_values(server(env, spoof(MINE))) == []
    assert copied_values(server(
        env, name=socket.gethostname().upper(), public_ip=MINE,
        local_ip="10.0.0.5")) == []


def test_the_original_as_peer_is_not_this_server(server):
    """Its address is in our stale local_ip, and still is not ours."""
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}", local_ip="10.0.0.9")
    c.peer_host = "10.0.0.9"
    assert [v["option"] for v in copied_values(c)] == ["local_ip"]


def test_doctor_and_check_print_the_exact_fix(copied, capsys):
    for command in ("doctor", "check"):
        main(["-c", copied.path, command])
        out = capsys.readouterr().out
        assert FIX in out
        assert out.count("public_ip is pinned") == 1
        assert "this machine is called" in out
        assert "--peer-host" in out


def test_the_exact_fix_fixes_it(copied, capsys):
    assert main(["-c", copied.path, *FIX.split()[1:]]) == 0
    left = copied_values(load(copied.path))
    assert [v["option"] for v in left] == ["peer.host"]


def test_status_lists_the_copied_values(copied, capsys):
    s = _status(load(copied.path), capsys)
    assert [v["option"] for v in s["copied_values"]] == [
        "name", "public_ip", "local_ip", "peer.host"]
    assert all(v["fix"] and isinstance(v["detail"], str)
               for v in s["copied_values"])


def test_new_identity_deletes_the_originals_activity_log_and_logs_account(
        original, tmp_path, password_file, systemctl, capsys):
    """Who used the original server, and the account that reads it, are
    the original's: a new identity deletes the one and removes the other,
    says so, and the audit log has it."""
    from smartdns_dash import auth, settings
    from smartdns_dash.activity import store as act
    base = tmp_path / "activity"
    with open(original.path) as fh:
        text = fh.read()
    for s, k, v in (("activity", "dir", str(base)),
                    ("auth", "logs_username", "logs"),
                    ("auth", "logs_password_hash",
                     auth.hash_password("logs account password 1"))):
        text = settings.set_ini(text, s, k, v)
    with open(original.path, "w") as fh:
        fh.write(text)
    w = act.Writer(str(base))
    for day in (1765000000, 1765090000):
        w.add_dns(day, "198.51.100.23", "a.example.com", 1, 0, True)
    w.flush()
    w.close()
    (base / "status.json").write_text("{}")
    (base / "mine.txt").write_text("not the log's")
    Store(original.history_path).close()
    assert main(["-c", original.path, "reconfigure", "--new-identity",
                 "--password-file", password_file]) == 0
    out = capsys.readouterr().out
    assert "logs account 'logs' = (removed" in out
    assert f"deleted the original server's activity log: 2 day(s) in {base}" \
        in out
    assert f"note: {base / 'mine.txt'} is not part of the activity log" in out
    assert sorted(os.listdir(base)) == ["mine.txt"]
    new = load(original.path)
    assert (new.logs_username, new.logs_password_hash) == ("", "")
    log = Store(new.history_path).audit_log()
    assert [(e["action"], e["outcome"]) for e in log] == [
        ("reconfigure", "applied")]
    assert ("the original server's logs account 'logs' removed; the "
            "original server's activity log deleted (2 days)"
            in log[0]["detail"])


# --------------------------------------------------------------------------
# a new identity that does not get to its end (1.9.5)
# --------------------------------------------------------------------------

@pytest.fixture
def clone(original, server, tmp_path):
    """A clone of a server that recorded who used it. `left()`: what of the
    original's is still there."""
    from types import SimpleNamespace

    from smartdns_dash import settings
    base = tmp_path / "activity"
    (base / "hot").mkdir(parents=True)
    (base / "archive").mkdir()
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}")
    with open(c.path) as fh:
        text = settings.set_ini(fh.read(), "activity", "dir", str(base))
    with open(c.path, "w") as fh:
        fh.write(text)
    log = Store(c.history_path)
    log.audit("admin", "login", "ok", detail="of the original")
    log.close()
    (base / "hot" / "2026-12-20.db").write_text("who used the original")
    (base / "archive" / "2026-12-01.tsv.gz").write_text("and before")
    with open(c.path + ".20260101-000000.bak", "w") as fh:
        fh.write("the original's secrets")
    c = load(c.path)
    key = c.secret_key

    def left() -> set:
        now = load(c.path)
        s = Store(c.history_path)
        old = [e for e in s.audit_log() if e["detail"] == "of the original"]
        s.close()
        days = [f for sub in ("hot", "archive")
                if (base / sub).is_dir() for f in (base / sub).iterdir()]
        return {what for what, there in (
            ("secret", now.secret_key == key), ("history", old),
            ("activity", days), ("backups", settings.backups(c.path))) if there}
    return SimpleNamespace(cfg=c, base=base, left=left, warned=lambda: bool(
        identity.clone_warning(load(c.path))))


@pytest.fixture
def signals():
    """As in a terminal, whatever started the tests: a job in the background
    of a script ignores Ctrl-C, and what is ignored stays so."""
    import signal
    was = {s: signal.signal(s, h) for s, h in (
        (signal.SIGINT, signal.default_int_handler),
        (signal.SIGHUP, signal.SIG_DFL), (signal.SIGTERM, signal.SIG_DFL))}
    yield
    for s, h in was.items():
        signal.signal(s, h)


def _new_identity(c, password_file) -> int:
    return main(["-c", c.path, "reconfigure", "--new-identity",
                 "--password-file", password_file])


STEPS = ("identity.stop_service", "settings.write", "identity.forget",
         "identity.forget_activity", "settings.drop_backups",
         "identity.record")


@pytest.mark.parametrize("how", ["ctrl-c", "hangup", "error"])
@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("step", STEPS)
def test_an_interrupted_new_identity_can_be_run_again(
        clone, password_file, systemctl, signals, monkeypatch, capfd, step,
        when, how):
    """Wherever it ends: the dashboard runs again, the clone warning stays
    while anything of the original is there, and the same command does what
    is left."""
    import signal

    from smartdns_dash import settings
    module, name = step.split(".")
    module = {"identity": identity, "settings": settings}[module]
    real = getattr(module, name)
    handlers = [signal.getsignal(s) for s in (signal.SIGINT, signal.SIGHUP,
                                              signal.SIGTERM)]

    def end():
        if how == "error":
            raise OSError(5, "Input/output error")
        os.kill(os.getpid(),
                signal.SIGINT if how == "ctrl-c" else signal.SIGHUP)

    def cut(*a, **k):
        if when == "before":
            end()
        out = real(*a, **k)
        end()
        return out
    monkeypatch.setattr(module, name, cut)
    assert _new_identity(clone.cfg, password_file) in (1, 2)
    assert systemctl[-1] == "start" and systemctl.count("start") == 1
    done = (step, when) == ("identity.record", "after")
    if clone.left():
        assert clone.warned(), clone.left()
        assert "again" in capfd.readouterr().err or step == STEPS[0]
    assert clone.warned() is not done
    assert [signal.getsignal(s) for s in (
        signal.SIGINT, signal.SIGHUP, signal.SIGTERM)] == handlers

    monkeypatch.setattr(module, name, real)
    assert _new_identity(clone.cfg, password_file) == 0
    assert clone.left() == set() and not clone.warned()
    assert systemctl[-1] == "start"


def test_a_backup_that_cannot_be_deleted_keeps_the_warning(
        clone, password_file, systemctl, monkeypatch, capsys):
    from smartdns_dash import settings
    monkeypatch.setattr(settings, "drop_backups", lambda path: 0)
    assert _new_identity(clone.cfg, password_file) == 1
    err = capsys.readouterr().err
    assert ".20260101-000000.bak" in err and "clone warning stays" in err
    assert clone.warned() and systemctl[-1] == "start"
    row = Store(clone.cfg.history_path).audit_log()[0]
    assert (row["action"], row["outcome"]) == ("reconfigure", "failed")


def test_an_activity_log_behind_a_link_is_said_before_anything_changes(
        clone, password_file, systemctl, tmp_path, capsys):
    clone.base.rename(tmp_path / "bigger-disk")
    clone.base.symlink_to(tmp_path / "bigger-disk")
    with open(clone.cfg.path) as fh:
        before = fh.read()
    assert _new_identity(clone.cfg, password_file) == 2
    assert "is a link" in capsys.readouterr().err
    with open(clone.cfg.path) as fh:
        assert fh.read() == before
    assert clone.warned() and systemctl == []


def test_a_second_signal_does_not_stop_the_start(systemctl, signals,
                                                 monkeypatch):
    import signal
    began = []

    def start():
        os.kill(os.getpid(), signal.SIGINT)
        os.kill(os.getpid(), signal.SIGHUP)
        began.append(1)
        return True
    monkeypatch.setattr(identity, "start_service", start)
    with pytest.raises(KeyboardInterrupt), identity.stopped():
        os.kill(os.getpid(), signal.SIGTERM)
    assert began == [1]


def test_a_dashboard_that_did_not_run_is_not_started(monkeypatch):
    calls = []
    monkeypatch.setattr(identity, "_systemctl",
                        lambda *a: bool(calls.append(a[0])))
    monkeypatch.setattr(identity, "_comes_up", lambda: False)
    with pytest.raises(KeyboardInterrupt), identity.stopped():
        raise KeyboardInterrupt
    # Stopped all the same: it may have been started a moment ago.
    assert calls == ["is-active", "stop"]


def test_the_password_is_asked_for_before_anything_is_locked(
        clone, systemctl, own_lock, monkeypatch, capsys):
    """While somebody types, an apply of the allow-list and an update go on;
    and if one of them runs already, it is said before the question."""
    from smartdns_dash import __main__ as cli
    from smartdns_dash import oplock
    from smartdns_dash.sources import domains as dom
    asked = []

    def ask(prompt):
        asked.append(prompt)
        with oplock.held("install"), dom.writing(clone.cfg.domains) as mine:
            assert mine, "the list is locked while the password is typed"
        return "a new long password"
    monkeypatch.setattr(cli.getpass, "getpass", ask)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    args = ["-c", clone.cfg.path, "reconfigure", "--new-identity"]
    with oplock.held("install"):
        assert main(args) == 2
    assert asked == [] and "install.py is running" in capsys.readouterr().err
    assert main(args) == 0
    assert len(asked) == 2 and clone.left() == set()

    def ctrl_c(prompt):
        raise KeyboardInterrupt
    monkeypatch.setattr(cli.getpass, "getpass", ctrl_c)
    n = len(systemctl)
    assert main(args) == 1
    assert "nothing was changed" in capsys.readouterr().err
    assert len(systemctl) == n


def test_what_is_ignored_stays_ignored(systemctl, signals):
    """Started with nohup, it goes on when the terminal ends."""
    import signal
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    with identity.stopped():
        os.kill(os.getpid(), signal.SIGHUP)
    assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    assert systemctl == ["is-active", "stop", "start"]


def test_nothing_of_the_original_stays_beside_its_history(tmp_path):
    """Also what 1.9.5 keeps: a day's file set aside because it was damaged,
    under the very name the recorder gives it, and the last test of the
    other server."""
    from types import SimpleNamespace

    from smartdns_dash import identity
    from smartdns_dash.activity import store
    from smartdns_dash.store import Store
    hot = tmp_path / "activity" / "hot"
    hot.mkdir(parents=True)
    names = ["2026-12-21.db", "2026-12-20.db.damaged-1797900000",
             "2026-12-20.db.damaged-1797900000x-wal"]
    assert all(store.ASIDE_RE.match(n) for n in names[1:])
    for n in [*names, "mine.txt"]:
        (hot / n).write_text("192.0.2.9")
    Store(str(tmp_path / "history.db"), 14).close()
    (tmp_path / "update").mkdir()
    for n in ("peer-test.json", "peer-compared.json", "signed-out.json",
              "peer-told.json", "last-change.json", "update/state.json",
              "update/ended-7.json", "update/previous.service", "config-note.txt"):
        (tmp_path / n).write_text("x")
    cfg = SimpleNamespace(activity_dir=str(tmp_path / "activity"),
                          history_path=str(tmp_path / "history.db"))
    days, left = identity.forget_activity(cfg)
    assert days == 2 and [os.path.basename(p) for p in left] == ["mine.txt"]
    assert sorted(os.path.basename(p) for p in identity.forget(cfg)) == [
        "ended-7.json", "history.db", "last-change.json",
        "peer-compared.json", "peer-test.json", "peer-told.json",
        "signed-out.json", "state.json"]
    assert sorted(os.listdir(tmp_path)) == ["activity", "config-note.txt",
                                            "update"]
    # The way back to the version before is not about who this server is.
    assert os.listdir(tmp_path / "update") == ["previous.service"]


# -- 1.9.6: one rule for the length of a password ----------------------------

@pytest.mark.parametrize("password, fits", [
    ("", False), ("x", False), ("x" * 7, False), ("x" * 8, True),
    ("x" * 1024, True), ("x" * 1025, False)])
def test_every_way_to_set_a_password_has_a_least_and_a_greatest_length(
        original, tmp_path, capsys, systemctl, password, fits):
    """Longer than the maximum, and the sign-in refuses it unread. The account
    that reads the activity log needs a longer one, as before."""
    from smartdns_dash import identity
    assert (identity.password_problem(password) is None) is fits
    f = tmp_path / "pw"
    f.write_text(password + "\n")
    for args in (["reconfigure", "--password", password],
                 ["reconfigure", "--password-file", str(f)],
                 ["reconfigure", "--new-identity", "--password", password],
                 ["reconfigure", "--new-identity", "--password-file", str(f)],
                 ["logs-account", "set", "--password-file", str(f)],
                 *([["hash-password", "--password", password]]
                   if password else [])):      # empty: it asks for one
        before = pathlib.Path(original.path).read_bytes()
        code = main(["-c", original.path, *args])
        out = capsys.readouterr()
        logs = args[0] == "logs-account"
        fits_here = fits and (not logs or len(password) >= 12)
        assert code == (0 if fits_here else 2), (args, out)
        if not fits_here:
            assert ("12" if logs else "8") in out.err and "1024" in out.err, (args, out)
            assert pathlib.Path(original.path).read_bytes() == before


# -- 1.9.6: a systemctl that does not answer is no "it does not run" ---------

@pytest.fixture
def silent(monkeypatch, tmp_path):
    """systemctl on a busy machine: `silent.says` is what `is-active` ends
    with, one after the other, the last one for good. None: it times out."""
    import subprocess
    import types
    it = types.SimpleNamespace(says=[None], calls=[], restarts=0)

    def run(cmd, *args, **kw):
        if cmd[0] != "systemctl":
            return real(cmd, *args, **kw)
        it.calls.append(cmd[1])
        code = 0
        if cmd[1] == "is-active":
            code = it.says.pop(0) if len(it.says) > 1 else it.says[0]
        elif cmd[1] == "try-restart":
            code = it.restarts
        if code is None:
            raise subprocess.TimeoutExpired(cmd, 1)
        return subprocess.CompletedProcess(cmd, code, "", "")
    real = subprocess.run
    monkeypatch.setattr(identity.subprocess, "run", run)
    monkeypatch.setattr(identity, "SYSTEMD", str(tmp_path), raising=False)
    monkeypatch.setattr(identity.time, "sleep", lambda s: None)
    return it


@pytest.mark.parametrize("says, runs", [
    ([0], True), ([3], False), ([4], False), ([None], None), ([1], None),
    ([None, 1, 0], True), ([None, 3], False)])
def test_whether_the_dashboard_runs_has_three_answers(silent, says, runs):
    silent.says = says
    assert identity.service_active() is runs


def test_where_systemd_does_not_run_nothing_runs_under_it(
        silent, monkeypatch, tmp_path):
    monkeypatch.setattr(identity, "SYSTEMD", str(tmp_path / "none"))
    silent.says = [1]
    assert identity.service_active() is False


def test_a_new_identity_is_refused_when_the_dashboard_may_run(
        original, password_file, silent, capsys):
    Store(original.history_path).close()
    before = pathlib.Path(original.path).read_bytes()
    args = ["-c", original.path, "reconfigure", "--new-identity",
            "--password-file", password_file]
    assert main(args) == 2
    err = capsys.readouterr().err
    assert "refused" in err and "systemctl does not answer" in err
    assert pathlib.Path(original.path).read_bytes() == before
    assert os.path.exists(original.history_path)
    assert not {"stop", "start", "restart"} & set(silent.calls)
    # Said once, it goes on, and stops the dashboard first.
    silent.says, silent.calls = [None, 0], []
    assert main(args) == 0
    assert [c for c in silent.calls if c != "show"] == [
        "is-active", "is-active", "stop", "start"]


@pytest.mark.parametrize("command", [
    ["ping", "set", "--slot", "1", "--host", "198.51.100.40"],
    ["logs-account", "set", "--password-file", "PW"],
    ["activity", "off"], ["peer", "unpair"]])
@pytest.mark.parametrize("restarts, code, says", [
    (0, 0, "if it does, it was restarted"),
    (1, 1, "not known whether the dashboard runs")])
def test_a_command_restarts_a_dashboard_that_may_run(
        deployment, password_file, silent, capsys, command, restarts, code,
        says):
    """And only one that does: somebody may have stopped it."""
    from smartdns_dash import settings
    settings.write(deployment.config, [
        ("activity", "enabled", "true"), ("peer", "enabled", "true"),
        ("peer", "host", "192.0.2.7"), ("peer", "api_port", "9443"),
        ("peer", "api_secret", "b" * 64)])
    silent.restarts = restarts
    args = [password_file if a == "PW" else a for a in command]
    assert main(["-c", deployment.config, *args]) == code
    out = "".join(capsys.readouterr())
    assert says in out and "start the dashboard to use it" not in out
    assert silent.calls[-1] == "try-restart" and "restart" not in silent.calls


def test_a_trial_that_ran_out_is_left_to_a_dashboard_that_may_run(
        deployment, silent):
    from smartdns_dash import settings
    settings.begin(deployment.config, [("server", "name", "x")], "access",
                   "admin")
    path = pathlib.Path(deployment.config + ".pending")
    p = json.loads(path.read_text())
    path.write_text(json.dumps({**p, "deadline": 1.0}))
    assert identity.trial_waiting(deployment.config)
    silent.says = [3]
    assert identity.trial_waiting(deployment.config) is None


def test_the_port_of_the_dashboard_is_asked_for_again(monkeypatch):
    from smartdns_dash import expose
    from smartdns_dash.sources import sysinfo
    says = [{"pid": 0, "active_state": "unknown"},
            {"pid": 42, "active_state": "active"}]
    monkeypatch.setattr(sysinfo, "service_status", lambda u: says.pop(0))
    assert expose.own_pid() == 42
    says[:] = [{"pid": 0, "active_state": "inactive"}]
    assert expose.own_pid() == 0


# --------------------------------------------------------------------------
# what a clone brings along of the original: its own listen address, and its
# other server
# --------------------------------------------------------------------------

GONE = "192.0.2.77"                 # on no interface of a test machine


@pytest.fixture
def bound(original, server, monkeypatch):
    """A clone of a server that listened on its own private address only."""
    for mod in ("expose", "__main__"):
        monkeypatch.setattr(f"smartdns_dash.{mod}.local_addresses",
                            lambda: ["10.0.0.5"])
    c = server(f"SMARTDNS_PUBLIC_IP={MINE}")
    settings.write(c.path, [
        ("server", "bind", GONE), ("server", "exposed", "true"),
        ("server", "allow_ips", "198.51.100.7, 127.0.0.1")])
    return load(c.path)


def test_a_listen_address_of_another_machine_is_named(bound, capsys):
    c = bound
    found = {v["option"]: v for v in copied_values(c)}
    assert found["bind"]["fix"] == (
        "smartdns-dashboard reconfigure --listen 10.0.0.5")
    for lang in ("en", "fa"):
        assert GONE in found["bind"]["detail"][lang]
        assert "10.0.0.5" in found["bind"]["detail"][lang]
    main(["-c", c.path, "check"])
    out = capsys.readouterr().out
    assert f"[server] bind is {GONE}" in out
    assert "reconfigure --listen 10.0.0.5" in out
    # doctor: the cause, not only "cannot assign requested address".
    assert main(["-c", c.path, "doctor"]) == 1
    out = capsys.readouterr().out
    assert f"this machine has not got the address {GONE}" in out
    assert "reconfigure --listen 10.0.0.5" in out
    assert "suggestion     port" not in out         # another port is no help


@pytest.mark.parametrize("bind", ["127.0.0.1", "0.0.0.0", "10.0.0.5"])
def test_a_listen_address_that_is_here_is_not_reported(server, bind):
    c = dataclasses.replace(server(f"SMARTDNS_PUBLIC_IP={MINE}",
                                   spoof(MINE)), bind=[bind])
    assert "bind" not in [v["option"] for v in copied_values(c)]


@pytest.mark.parametrize("more", [[], ["--listen", GONE], ["--bind", GONE]])
def test_a_new_identity_wants_an_address_of_this_machine_first(
        bound, password_file, systemctl, capsys, more):
    c = bound
    with open(c.path) as fh:
        before = fh.read()
    assert main(["-c", c.path, "reconfigure", "--new-identity",
                 "--password-file", password_file, *more]) == 2
    err = capsys.readouterr().err
    assert "nothing was changed" in err and GONE in err
    assert "--listen 10.0.0.5" in err
    with open(c.path) as fh:
        assert fh.read() == before
    assert systemctl == []                          # not even stopped
    log = Store(c.history_path).audit_log()
    assert [(e["action"], e["outcome"]) for e in log] == [
        ("reconfigure", "refused")]


def test_a_new_identity_takes_the_address_it_is_given(
        bound, password_file, systemctl, monkeypatch):
    c = bound
    monkeypatch.setattr("smartdns_dash.preflight.can_bind",
                        lambda *a: (True, ""))
    assert main(["-c", c.path, "reconfigure", "--new-identity",
                 "--password-file", password_file,
                 "--listen", "10.0.0.5"]) == 0
    assert load(c.path).bind == ["10.0.0.5"]
    assert systemctl == ["is-active", "stop", "start"]


def test_a_new_identity_asks_for_the_address_before_the_password(
        bound, systemctl, monkeypatch, capsys):
    c = bound
    asked = []
    typed = iter([GONE, ""])        # a wrong one first, then what it offers

    def ask(prompt=""):
        asked.append(prompt)
        return next(typed)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", ask)
    monkeypatch.setattr("smartdns_dash.__main__.getpass.getpass",
                        lambda p="": asked.append("password")
                        or "a new long password")
    monkeypatch.setattr("smartdns_dash.preflight.can_bind",
                        lambda *a: (True, ""))
    assert main(["-c", c.path, "reconfigure", "--new-identity"]) == 0
    assert asked == ["Listen on [10.0.0.5]: "] * 2 + ["password"] * 2
    assert f"no address {GONE}" in capsys.readouterr().out
    assert load(c.path).bind == ["10.0.0.5"]


def _with_peer(c, *more):
    settings.write(c.path, [
        ("peer", "enabled", "true"), ("peer", "name", "DNS-02"),
        ("peer", "host", "192.0.2.2"), *more])
    return load(c.path)


def _renew(c, password_file, *more) -> int:
    return main(["-c", c.path, "reconfigure", "--new-identity",
                 "--password-file", password_file, *more])


def test_a_new_identity_turns_the_other_server_off_and_keeps_its_address(
        original, password_file, systemctl, capsys):
    c = _with_peer(original)
    assert _renew(c, password_file) == 0
    out = capsys.readouterr().out
    assert "[peer] enabled = false" in out and "192.0.2.2" in out
    new = load(c.path)
    assert (new.peer_enabled, new.peer_host, new.peer_name) == (
        False, "192.0.2.2", "DNS-02")
    log = Store(c.history_path).audit_log()
    assert "192.0.2.2 turned off" in log[0]["detail"]


def test_an_other_server_named_in_the_same_command_stays_on(
        original, password_file, systemctl):
    c = _with_peer(original)
    assert _renew(c, password_file, "--peer-host", "192.0.2.3") == 0
    new = load(c.path)
    assert (new.peer_enabled, new.peer_host) == (True, "192.0.2.3")
    c = _with_peer(new)
    assert _renew(c, password_file, "--peer-enabled", "true") == 0
    assert load(c.path).peer_enabled


def test_a_new_identity_cleans_up_a_pairing_as_unpairing_does(
        original, password_file, systemctl, capsys):
    from smartdns_dash import peerapi
    paired = [("server", "allow_ips", "198.51.100.7, 127.0.0.1, 192.0.2.2"),
              ("peer", "added_allow", "192.0.2.2"),
              ("peer", "api_port", "9443"), ("peer", "api_scheme", "https"),
              ("peer", "remote_hostname", "dns-02"),
              ("peer", "paired_at", "1700000000"),
              ("peer", "api_secret", "ab" * 32)]
    c = _with_peer(original, *paired)
    peerapi.make_offer(c.path, "admin")
    assert _renew(c, password_file) == 0
    assert "ab" * 32 not in capsys.readouterr().out
    new = load(c.path)
    assert (new.peer_port, new.peer_api_secret, new.peer_enabled) == (
        0, "", False)
    assert new.allow_ips == ["198.51.100.7", "127.0.0.1"]
    assert not os.path.exists(peerapi.offer_path(c.path))
    with open(c.path) as fh:
        assert not re.search(r"^port = 0$", fh.read().split("[peer]")[1],
                             flags=re.M)
    # The allow-list given in the command is the one that is kept.
    c = _with_peer(new, *paired)
    assert _renew(c, password_file, "--allow-ips", "198.51.100.9") == 0
    assert load(c.path).allow_ips == ["198.51.100.9", "127.0.0.1"]
    # The other server alone on the list: empty would let everybody in.
    c = _with_peer(load(c.path), *paired,
                   ("server", "allow_ips", "192.0.2.2"))
    assert _renew(c, password_file) == 0
    assert load(c.path).allow_ips == ["127.0.0.1"]


@pytest.mark.parametrize("state, again", [
    ("activating", True), ("active", True), ("inactive", False),
    ("failed", False)])
def test_a_dashboard_between_two_tries_to_start_is_stopped_too(
        monkeypatch, state, again):
    """`systemctl is-active` calls it not active, and systemd starts it a
    moment later, on the history that is being deleted."""
    import subprocess
    calls = []

    def run(cmd, **kw):
        calls.append(cmd[1])
        return subprocess.CompletedProcess(
            cmd, 3 if cmd[1] == "is-active" else 0,
            f"ActiveState={state}\n" if cmd[1] == "show" else "", "")
    monkeypatch.setattr(identity.subprocess, "run", run)
    with identity.stopped() as service:
        assert "stop" in calls and service.was_running is again
    assert ("start" in calls) is again


def test_a_new_identity_names_the_originals_ways_to_tell(
        original, password_file, systemctl, capsys):
    from smartdns_dash import settings
    settings.write(original.path, [
        ("metrics", "token", "the-original-token"),
        ("alerts", "webhook_url", "https://hook.example.net/original")])
    assert main(["-c", original.path, "reconfigure", "--new-identity",
                 "--password-file", password_file]) == 0
    out = capsys.readouterr().out
    assert "[metrics] token, [alerts] webhook_url in config.ini: kept" in out
    assert "telegram" not in out
    assert "the-original" not in out and "hook.example" not in out
