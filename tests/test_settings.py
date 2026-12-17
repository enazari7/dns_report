"""The Settings panel: who may change what, and getting it back."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

import pytest

from smartdns_dash import expose, identity, settings
from smartdns_dash.config import load
from smartdns_dash.sources import peer

OUTSIDE = "198.51.100.7"


@pytest.fixture
def signed_in(client_from):
    """`with signed_in(cfg, address) as c:` - the operator, from there."""
    class In:
        def __init__(self, cfg, addr="127.0.0.1", user="admin",
                     password="correct horse battery staple"):
            self.client = client_from(cfg, addr)
            self.login = {"username": user, "password": password}

        def __enter__(self):
            c = self.client.__enter__()
            c.post("/login", data=self.login)
            found = re.search(r'data-csrf="([^"]+)"', c.get("/").text)
            c.h = {"X-CSRF-Token": found.group(1) if found else ""}
            c.do = lambda path, **body: c.post("/api/settings/" + path,
                                                 json=body, headers=c.h)
            return c

        def __exit__(self, *exc):
            return self.client.__exit__(*exc)
    return In


@pytest.fixture
def audit(signed_in):
    return lambda c: [
        (e["action"], e["outcome"]) for e in c.get("/api/audit").json()["entries"]
        if e["action"] != "login"]


def _ini(path) -> str:
    return pathlib.Path(path).read_text(encoding="utf-8")


# ----------------------------------------------------------------------
# the file
# ----------------------------------------------------------------------

def test_writing_keeps_the_comments_and_every_other_value(deployment):
    text = "; a note\n" + _ini(deployment.config)
    pathlib.Path(deployment.config).write_text(text)
    new, backup = settings.write(deployment.config,
                                 [("server", "name", "dns-07")])
    assert new.name == "dns-07"
    assert _ini(backup) == text
    assert _ini(deployment.config) == text.replace("\nname = auto\n",
                                                   "\nname = dns-07\n", 1)


def test_two_changes_in_one_second_keep_both_old_files(deployment):
    first = _ini(deployment.config)
    _, a = settings.write(deployment.config, [("server", "name", "one")])
    _, b = settings.write(deployment.config, [("server", "name", "two")])
    assert _ini(a) == first and "name = one" in _ini(b)


@pytest.mark.parametrize("value", ["x\nexposed = true", "x\r[auth]",
                                   "a b", "a\x00b"])
def test_a_value_cannot_bring_a_line_of_its_own(deployment, value):
    before = _ini(deployment.config)
    with pytest.raises(settings.SettingsError):
        settings.write(deployment.config, [("peer", "name", value)])
    assert _ini(deployment.config) == before


def test_a_result_that_does_not_load_is_not_left_behind(deployment):
    before = _ini(deployment.config)
    with pytest.raises(settings.SettingsError):
        settings.begin(deployment.config, [("server", "port", "53")], "x", "y")
    assert _ini(deployment.config) == before
    assert settings.pending(deployment.config) is None


# ----------------------------------------------------------------------
# on trial
# ----------------------------------------------------------------------

ALLOW = [("server", "allow_ips", "203.0.113.4")]


def test_undoing_puts_the_file_back_byte_for_byte(deployment):
    before = _ini(deployment.config)
    settings.begin(deployment.config, ALLOW, "access", "admin")
    assert load(deployment.config).allow_ips == ["203.0.113.4"]
    settings.revert(deployment.config)
    assert _ini(deployment.config) == before
    assert settings.pending(deployment.config) is None


def test_undoing_keeps_what_somebody_else_changed_meanwhile(deployment):
    settings.begin(deployment.config, ALLOW, "access", "admin")
    settings.write(deployment.config, [("server", "name", "dns-07")])
    settings.revert(deployment.config)
    c = load(deployment.config)
    assert c.name == "dns-07" and c.allow_ips == []


def test_a_decision_made_meanwhile_on_the_command_line_stands(deployment):
    settings.begin(deployment.config, ALLOW, "access", "admin")
    settings.write(deployment.config, [("server", "allow_ips", "10.0.0.0/8")])
    assert settings.revert(deployment.config) is None
    assert load(deployment.config).allow_ips == ["10.0.0.0/8"]


def test_a_start_after_the_time_is_up_takes_the_old_config(deployment):
    _, p = settings.begin(deployment.config, ALLOW, "access", "admin",
                          window=-1)
    cfg, undone = settings.recover(deployment.config)
    assert cfg.allow_ips == [] and undone["id"] == p["id"]


def test_a_start_in_time_goes_on_with_the_trial(deployment):
    settings.begin(deployment.config, ALLOW, "access", "admin")
    cfg, undone = settings.recover(deployment.config)
    assert cfg.allow_ips == ["203.0.113.4"] and undone is None
    assert settings.pending(deployment.config)


def test_a_config_that_no_longer_loads_is_the_trials_fault(deployment):
    before = _ini(deployment.config)
    settings.begin(deployment.config, ALLOW, "access", "admin")
    pathlib.Path(deployment.config).write_text("[server\n")
    cfg, undone = settings.recover(deployment.config)
    assert undone and cfg.allow_ips == []
    assert _ini(deployment.config) == before


# ----------------------------------------------------------------------
# who may open it
# ----------------------------------------------------------------------

def test_a_new_allow_list_counts_at_once_and_keeps_loopback(
        cfg, signed_in, audit):
    with signed_in(cfg, OUTSIDE) as c:
        r = c.do("access/apply", what="allow", allow_ips=["198.51.100.0/24"])
        assert r.status_code == 200, r.text
        assert r.json()["allow_ips"] == ["198.51.100.0/24", "127.0.0.1"]
        assert 100 < r.json()["trial"]["seconds_left"] <= 120
        assert load(cfg.path).allow_ips == ["198.51.100.0/24", "127.0.0.1"]
        assert c.do("access/keep", id=r.json()["trial"]["id"]).json()["ok"]
        assert c.get("/api/settings").json()["access"]["trial"] is None
        assert audit(c) == [("settings:access", "kept"),
                            ("settings:access", "applied")]


@pytest.mark.parametrize("entry, says", [
    ("0.0.0.0/7", "no restriction"), ("203.0.113.4/33", "not an IP"),
    ("office", "not an IP"), ("2001:db8::1", "IPv6")])
def test_the_same_entries_are_refused_as_on_the_command_line(
        cfg, signed_in, audit, entry, says):
    before = _ini(cfg.path)
    with signed_in(cfg) as c:
        r = c.do("access/apply", what="allow", allow_ips=[entry])
        assert r.status_code == 400 and says in r.json()["detail"]["en"]
        assert "--allow-ips" not in r.json()["detail"]["en"]
        assert r.json()["detail"]["fa"]
        assert audit(c) == [("settings:access", "refused")]
    assert _ini(cfg.path) == before and cfg.allow_ips == []


def test_the_list_cannot_be_emptied_while_it_is_open_to_the_outside(
        cfg, signed_in):
    """`--expose` insists on addresses. So does the panel, also afterwards."""
    cfg.bind, cfg.allow_ips = ["0.0.0.0"], [OUTSIDE, "127.0.0.1"]
    before = _ini(cfg.path)
    with signed_in(cfg, OUTSIDE) as c:
        for step in ("preview", "apply"):
            r = c.do("access/" + step, what="allow", allow_ips=[],
                     confirm=OUTSIDE)
            assert r.status_code == 400
            assert "cannot be empty" in r.json()["detail"]["en"]
    assert _ini(cfg.path) == before and cfg.allow_ips[0] == OUTSIDE


def test_locking_yourself_out_takes_a_typed_confirmation(cfg, signed_in):
    with signed_in(cfg, OUTSIDE) as c:
        plan = {"what": "allow", "allow_ips": ["203.0.113.4"]}
        assert c.do("access/preview", **plan).json()["locks_out"] == OUTSIDE
        r = c.do("access/apply", **plan)
        assert r.status_code == 409 and OUTSIDE in r.json()["detail"]["en"]
        assert cfg.allow_ips == []
        assert c.do("access/apply", **plan, confirm=OUTSIDE).status_code == 200
        assert c.get("/healthz").status_code == 403


def test_nobody_confirms_and_the_operator_gets_back_in(
        cfg, signed_in, audit, monkeypatch, wait_for):
    monkeypatch.setattr(settings, "WINDOW_S", 0.5)
    before = _ini(cfg.path)
    with signed_in(cfg, OUTSIDE) as c:
        c.do("access/apply", what="allow", allow_ips=["203.0.113.4"],
               confirm=OUTSIDE)
        assert c.get("/healthz").status_code == 403
        assert wait_for(lambda: c.get("/healthz").status_code == 200)
        assert wait_for(lambda: audit(c)[0] == ("settings:access", "reverted"))
    assert _ini(cfg.path) == before


def test_a_restart_in_between_does_not_stop_the_clock(
        cfg, signed_in, monkeypatch, wait_for):
    monkeypatch.setattr(settings, "WINDOW_S", 1.5)
    with signed_in(cfg, OUTSIDE) as c:
        c.do("access/apply", what="allow", allow_ips=["203.0.113.4"],
               confirm=OUTSIDE)
    again, undone = settings.recover(cfg.path)
    assert again.allow_ips and undone is None
    with signed_in(again, OUTSIDE) as c:
        assert c.get("/healthz").status_code == 403
        assert wait_for(lambda: c.get("/healthz").status_code == 200)


def test_an_open_page_of_a_removed_address_gets_nothing_more(
        cfg, signed_in, monkeypatch):
    ended = []
    with signed_in(cfg, OUTSIDE) as c:
        bc = c.app.app.state.dash.broadcaster
        monkeypatch.setattr(bc, "end_all", lambda: ended.append(1))
        c.do("access/apply", what="allow", allow_ips=["203.0.113.4"],
               confirm=OUTSIDE)
        assert ended


def test_a_second_change_waits_for_the_first(cfg, signed_in):
    with signed_in(cfg) as c:
        c.do("access/apply", what="allow", allow_ips=["203.0.113.4"])
        r = c.do("access/apply", what="allow", allow_ips=["203.0.113.5"])
        assert r.status_code == 400 and "waiting" in r.json()["detail"]["en"]
        assert cfg.allow_ips == ["203.0.113.4", "127.0.0.1"]


def test_a_preview_changes_nothing(cfg, signed_in, audit, tmp_path):
    before = _ini(cfg.path)
    cfg.allow_ips = [OUTSIDE]
    with signed_in(cfg, OUTSIDE) as c:
        c.app.app.state.dash.trial.restart = lambda: None
        r = c.do("access/preview", what="open", port=19450)
        assert r.status_code == 200, r.text
        assert r.json()["https"] is True and "19450" in r.json()["reminder"]
        assert audit(c) == []
    assert _ini(cfg.path) == before
    assert not (tmp_path / "cert.pem").exists()


@pytest.mark.parametrize("port, allow, says", [
    (443, [OUTSIDE], "belongs to"), (19450, [], "List the addresses")])
def test_opening_has_the_refusals_of_the_command_line(
        cfg, signed_in, port, allow, says):
    cfg.allow_ips = allow
    with signed_in(cfg, OUTSIDE) as c:
        c.app.app.state.dash.trial.restart = lambda: None
        r = c.do("access/apply", what="open", port=port)
        assert r.status_code == 400 and says in r.json()["detail"]["en"]


def test_opening_is_not_offered_behind_a_proxy(cfg, signed_in):
    with signed_in(cfg, OUTSIDE) as c:
        cfg.behind_proxy = True
        c.app.app.state.dash.trial.restart = lambda: None
        for body in ({"what": "open", "port": 19450}, {"what": "close"}):
            assert c.do("access/apply", **body).status_code == 400


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="no openssl")
def test_opening_takes_effect_and_goes_away_again(deployment, wait_for):
    """The real server: a new port over HTTPS, and nobody confirms."""
    old, new = _free_port(), _free_port()
    settings.write(deployment.config, [("server", "port", str(old)),
                                       ("server", "allow_ips", "127.0.0.0/8")])
    before = _ini(deployment.config)
    code = ("import sys; from smartdns_dash import settings; "
            "settings.WINDOW_S = 5; from smartdns_dash.__main__ import main; "
            "sys.exit(main(['-c', sys.argv[1], 'run']))")
    insecure = ssl.create_default_context()
    insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE
    web = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=insecure),
        urllib.request.HTTPCookieProcessor(CookieJar()))

    def get(url: str, data: bytes | None = None, **headers) -> str:
        try:
            return web.open(urllib.request.Request(url, data, headers),
                            timeout=5).read().decode()
        except OSError as exc:
            return f"!{exc}"

    env = {**os.environ,
           "PYTHONPATH": str(pathlib.Path(expose.__file__).parents[1])}
    proc = subprocess.Popen([sys.executable, "-c", code, deployment.config],
                            env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    here, there = f"http://127.0.0.1:{old}", f"https://127.0.0.1:{new}"
    try:
        assert wait_for(lambda: get(here + "/healthz") == "ok", 20)
        get(here + "/login", urllib.parse.urlencode(
            {"username": "admin", "password": deployment.password}).encode())
        csrf = re.search(r'data-csrf="([^"]+)"', get(here + "/")).group(1)
        got = get(here + "/api/settings/access/apply",
                  b'{"what": "open", "port": %d}' % new,
                  **{"X-CSRF-Token": csrf})
        assert '"trial":{' in got, got
        assert wait_for(lambda: get(there + "/healthz") == "ok", 20)
        assert get(here + "/healthz").startswith("!")
        assert wait_for(lambda: get(here + "/healthz") == "ok", 30)
        assert proc.poll() is None, "it must be the same process"
    finally:
        proc.terminate()
        proc.wait(20)
    assert _ini(deployment.config) == before


# ----------------------------------------------------------------------
# who this server is
# ----------------------------------------------------------------------

def test_back_to_the_detected_identity(cfg, deployment, signed_in, audit):
    pathlib.Path(cfg.env_file).write_text(
        "SMARTDNS_PUBLIC_IP=203.0.113.50\nSMARTDNS_BIND_IPS=127.0.0.1\n")
    cfg.name = cfg.public_ip = cfg.local_ip = "198.51.100.10"
    with signed_in(cfg) as c:
        got = c.get("/api/settings").json()["identity"]
        assert got["now"]["public_ip"] == "198.51.100.10"
        assert not got["is_auto"]
        want = got["auto"]
        assert (want["name"], want["public_ip"]) == (
            socket.gethostname(), "203.0.113.50")
        assert c.do("identity/auto", expected=want).status_code == 200
        got = c.get("/api/settings").json()["identity"]
        assert got["now"] == want and got["is_auto"]
        assert load(cfg.path).name == "auto"
        assert audit(c) == [("settings:identity", "applied")]


def test_only_the_values_that_were_shown_are_applied(cfg, signed_in, audit):
    cfg.public_ip = "198.51.100.10"
    with signed_in(cfg) as c:
        want = c.get("/api/settings").json()["identity"]["auto"]
        r = c.do("identity/auto",
                   expected={**want, "public_ip": "192.0.2.99"})
        assert r.status_code == 409
        assert cfg.public_ip == "198.51.100.10"
        assert audit(c) == [("settings:identity", "refused")]


def test_a_known_address_is_not_replaced_with_nothing(cfg, signed_in):
    pathlib.Path(cfg.dnsdist_conf).write_text("-- nothing here\n")
    cfg.public_ip = "198.51.100.10"
    with signed_in(cfg) as c:
        want = c.get("/api/settings").json()["identity"]["auto"]
        if want["public_ip"]:
            pytest.skip("this machine has a public address of its own")
        assert c.do("identity/auto", expected=want).status_code == 409
        assert cfg.public_ip == "198.51.100.10"


def test_accepting_the_identity_only_while_there_is_a_warning(
        cfg, signed_in, monkeypatch):
    with signed_in(cfg) as c:
        assert c.do("identity/accept").status_code == 409
        monkeypatch.setattr(identity.socket, "gethostname", lambda: "other")
        assert c.get("/api/settings").json()["identity"]["clone"]
        assert c.do("identity/accept").status_code == 200
        assert c.get("/api/settings").json()["identity"]["clone"] is None


# ----------------------------------------------------------------------
# the other server
# ----------------------------------------------------------------------

@pytest.fixture
def ssh(monkeypatch):
    """Stands in for `ssh`. `says` is (exit code, stdout, stderr)."""
    class Ssh:
        says = (0, "1.4.0\n", "")
        calls: list = []

        def __call__(self, cmd, **kw):
            self.calls.append((cmd, kw))
            return subprocess.CompletedProcess(cmd, *self.says)
    s = Ssh()
    s.calls = []
    monkeypatch.setattr(peer.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(peer.subprocess, "run", s)
    return s


PEER = {"enabled": True, "host": "192.0.2.2", "name": "dns-02"}


def test_the_peer_is_saved_and_used_at_once(cfg, signed_in, audit):
    with signed_in(cfg) as c:
        assert c.do("peer", **PEER).status_code == 200
        assert (cfg.peer_enabled, cfg.peer_host, cfg.peer_name) == (
            True, "192.0.2.2", "dns-02")
        assert load(cfg.path).peer_host == "192.0.2.2"
        assert audit(c) == [("settings:peer", "applied")]


@pytest.mark.parametrize("change", [
    {"host": "-oProxyCommand=x"}, {"host": "root@192.0.2.2"},
    {"host": "192.0.2"}, {"host": "a b"}, {"host": ""}, {"host": "127.0.0.1"},
    {"host": socket.gethostname()}, {"name": ""}, {"name": "a\nhost = x"}])
def test_a_peer_that_cannot_be_one_is_refused(cfg, signed_in, audit, change):
    before = _ini(cfg.path)
    with signed_in(cfg) as c:
        assert c.do("peer", **{**PEER, **change}).status_code == 400
        assert audit(c) == [("settings:peer", "refused")]
    assert _ini(cfg.path) == before


@pytest.mark.parametrize("says, ok, text", [
    ((0, "1.3.3\n", ""), True, ""),
    ((0, "1.10.0\n", ""), True, ""),
    ((0, "1.3.2\n", ""), False, "1.3.2"),
    ((127, "", "sh: 1: smartdns-dashboard: not found"), False, "no `smart"),
    ((255, "", "Permission denied (publickey)."), False, "Permission denied")])
def test_the_ssh_test_says_what_is_in_the_way(cfg, signed_in, ssh, says, ok,
                                              text):
    ssh.says = says
    with signed_in(cfg) as c:
        c.do("peer", **PEER)
        r = c.do("peer/test").json()
        assert r["ok"] is ok and text in ((r["reason"] or {}).get("en") or "")
        cmd, kw = ssh.calls[-1]
        assert "BatchMode=yes" in cmd and cmd[-2:] == [
            "root@192.0.2.2", peer.REMOTE_VERSION]
        assert kw["timeout"] <= 15


def _apply_both(c):
    plan = c.post("/api/domains/preview", headers=c.h,
                  json={"action": "add", "domain": "dl.newgame.net"}).json()
    return c.post("/api/domains/apply-both", headers=c.h, json={
        "token": plan["token"], "confirm": "dl.newgame.net"})


def test_both_servers_only_after_a_passed_test(cfg, signed_in, ssh, audit,
                                               deployment):
    ssh.says = (0, "1.3.2\n", "")
    before = deployment.domains.read_text()
    with signed_in(cfg) as c:
        c.do("peer", **PEER)
        assert c.get("/api/peer/ready").json()["ok"] is False
        r = _apply_both(c)
        assert r.status_code == 409 and "1.3.2" in r.json()["detail"]["en"]
        assert audit(c)[0] == ("mirror:add", "refused")
    assert deployment.domains.read_text() == before
    assert all(cmd[-1] == peer.REMOTE_VERSION for cmd, _ in ssh.calls
               if cmd[0] == "ssh")


def test_a_passed_test_counts_for_ten_minutes_and_for_that_peer_only(
        cfg, signed_in, ssh):
    with signed_in(cfg) as c:
        state = c.app.app.state.dash
        c.do("peer", **PEER)

        def asked() -> int:
            n = len(ssh.calls)
            assert c.get("/api/peer/ready").json()["ok"]
            return len(ssh.calls) - n
        assert asked() == 1 and asked() == 0
        state.peer_test["ts"] -= 601
        assert asked() == 1
        c.do("peer", **{**PEER, "host": "192.0.2.3"})
        assert c.get("/api/settings").json()["peer"]["test"] is None
        assert asked() == 1


# ----------------------------------------------------------------------
# the read-only account
# ----------------------------------------------------------------------

WRITES = ["access/preview", "access/apply", "access/keep", "access/undo",
          "identity/auto", "identity/accept", "peer", "peer/test"]


def test_the_viewer_sees_the_settings_and_changes_none(cfg, signed_in):
    before = _ini(cfg.path)
    with signed_in(cfg, user="viewer", password="read only account password") as c:
        assert c.get("/api/settings").json()["access"]["allow_ips"] == []
        for path in WRITES:
            r = c.do(path, **PEER, what="allow", allow_ips=[])
            assert r.status_code == 403, path
        log = c.get("/api/audit").json()["entries"]
        assert {(e["actor"], e["action"], e["outcome"]) for e in log
                if e["action"] != "login"} == {
                    ("viewer", "settings/" + p, "refused") for p in WRITES}
    assert _ini(cfg.path) == before


def test_without_the_csrf_token_nothing_is_changed(cfg, signed_in):
    before = _ini(cfg.path)
    with signed_in(cfg) as c:
        c.h = {}
        for path in WRITES:
            assert c.do(path, **PEER, what="allow",
                          allow_ips=["203.0.113.4"]).status_code == 403
    assert _ini(cfg.path) == before


def test_the_settings_have_no_secrets(cfg, signed_in):
    with signed_in(cfg) as c:
        text = c.get("/api/settings").text
    for secret in (cfg.secret_key, cfg.password_hash, cfg.metrics_token,
                   cfg.viewer_password_hash, cfg.dnsdist_key()):
        assert secret and secret not in text
