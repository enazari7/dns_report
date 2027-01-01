"""The Settings panel: who may change what, and getting it back."""

from __future__ import annotations

import asyncio
import dataclasses
import os
import pathlib
import re
import socket
import subprocess
import sys
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

import pytest

from smartdns_dash import expose, identity, settings
from smartdns_dash.config import load
from smartdns_dash.sources import peer
from smartdns_dash.state import AppState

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


def start_again(cfg):
    """What a restart does: the running config is the one in the file."""
    new = load(cfg.path)
    for field in dataclasses.fields(cfg):
        setattr(cfg, field.name, getattr(new, field.name))


def configure(cfg, **server):
    settings.write(cfg.path, [("server", k, v) for k, v in server.items()])
    start_again(cfg)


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
        r = c.do("access/apply", allow_ips=["198.51.100.0/24"])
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
        r = c.do("access/apply", allow_ips=[entry])
        assert r.status_code == 400 and says in r.json()["detail"]["en"]
        assert "--allow-ips" not in r.json()["detail"]["en"]
        assert r.json()["detail"]["fa"]
        assert audit(c) == [("settings:access", "refused")]
    assert _ini(cfg.path) == before and cfg.allow_ips == []


def test_the_list_may_be_emptied_also_while_it_is_open_to_the_outside(
        cfg, signed_in):
    """Then everybody gets the login page, and nothing else."""
    configure(cfg, bind="0.0.0.0", exposed="true",
              allow_ips=f"{OUTSIDE}, 127.0.0.1")
    with signed_in(cfg, OUTSIDE) as c:
        c.app.app.state.dash.trial.restart = lambda: None
        r = c.do("access/apply", allow_ips=[])
        assert r.status_code == 200, r.text
        assert r.json()["locks_out"] is None and r.json()["trial"]
    assert load(cfg.path).allow_ips == []


def test_locking_yourself_out_takes_a_typed_confirmation(cfg, signed_in):
    with signed_in(cfg, OUTSIDE) as c:
        plan = {"allow_ips": ["203.0.113.4"]}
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
        c.do("access/apply", allow_ips=["203.0.113.4"],
               confirm=OUTSIDE)
        assert c.get("/healthz").status_code == 403
        assert wait_for(lambda: c.get("/healthz").status_code == 200)
        assert wait_for(lambda: audit(c)[0] == ("settings:access", "reverted"))
    assert _ini(cfg.path) == before


def test_a_restart_in_between_does_not_stop_the_clock(
        cfg, signed_in, monkeypatch, wait_for):
    monkeypatch.setattr(settings, "WINDOW_S", 1.5)
    with signed_in(cfg, OUTSIDE) as c:
        c.do("access/apply", allow_ips=["203.0.113.4"],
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
        c.do("access/apply", allow_ips=["203.0.113.4"],
               confirm=OUTSIDE)
        assert ended


def test_a_second_change_is_refused_while_the_first_is_on_trial(cfg, signed_in):
    with signed_in(cfg) as c:
        c.do("access/apply", allow_ips=["203.0.113.4"])
        r = c.do("access/apply", allow_ips=["203.0.113.5"])
        assert r.status_code == 400 and "waiting" in r.json()["detail"]["en"]
        assert cfg.allow_ips == ["203.0.113.4", "127.0.0.1"]


def test_a_preview_changes_nothing(cfg, signed_in, audit):
    before = _ini(cfg.path)
    with signed_in(cfg, OUTSIDE) as c:
        c.app.app.state.dash.trial.restart = lambda: None
        r = c.do("access/preview", listen="0.0.0.0", port=19450)
        assert r.status_code == 200, r.text
        assert (r.json()["listen"], r.json()["port"], r.json()["scheme"]) == (
            "0.0.0.0", 19450, "http")
        assert audit(c) == []
    assert _ini(cfg.path) == before


@pytest.mark.parametrize("body, says", [
    ({"port": 443}, "belongs to"), ({"port": 53}, "belongs to"),
    ({"port": "9443"}, "must be a number"), ({"port": True}, "must be a number"),
    ({"port": 0}, "not a valid"), ({"listen": "203.0.113.99"}, "no address"),
    ({"listen": "wg0"}, "not an IP"), ({"trusted_proxy": "*"}, "not an IP"),
    ({}, "set already"), ({"listen": "127.0.0.1"}, "set already")])
def test_the_form_has_the_refusals_of_the_command_line(
        cfg, signed_in, audit, body, says):
    before = _ini(cfg.path)
    with signed_in(cfg, OUTSIDE) as c:
        c.app.app.state.dash.trial.restart = lambda: None
        r = c.do("access/apply", **body, confirm=OUTSIDE)
        assert r.status_code == 400 and says in r.json()["detail"]["en"]
        assert audit(c) == [("settings:access", "refused")]
    assert _ini(cfg.path) == before


def test_the_form_never_takes_a_port_of_the_dns_stack(
        cfg, signed_in, audit, stack_ports):
    before = _ini(cfg.path)
    with signed_in(cfg) as c:
        restarts = []
        c.app.app.state.dash.trial.restart = lambda: restarts.append(1)
        for n, port in enumerate(stack_ports, 1):
            for how in ("preview", "apply"):
                r = c.do("access/" + how, port=port)
                assert r.status_code == 400, (port, r.text)
                assert (f"port {port} belongs to"
                        in r.json()["detail"]["en"]), port
            assert audit(c) == [("settings:access", "refused")] * 2 * n
        assert restarts == []
    assert _ini(cfg.path) == before


def test_only_what_can_cut_the_operator_off_is_on_trial(cfg, signed_in, audit):
    """The proxy's address decides who is whom. Without an allow-list that
    shuts nobody out; with one it may."""
    with signed_in(cfg) as c:
        restarts = []

        def restart():
            restarts.append(1)
            start_again(cfg)
        c.app.app.state.dash.trial.restart = restart
        r = c.do("access/apply", trusted_proxy="192.0.2.20")
        assert r.status_code == 200 and r.json()["trial"] is None
        new = load(cfg.path)
        assert new.behind_proxy and new.forwarded_allow_ips == "192.0.2.20"
        assert restarts == [1]
        assert audit(c) == [("settings:access", "applied")]
        for body in ({"listen": "0.0.0.0"}, {"port": 19450},
                     {"allow_ips": [OUTSIDE]}):
            trial = c.do("access/apply", **body).json()["trial"]
            assert trial, body
            assert c.do("access/undo", id=trial["id"]).status_code == 200
        configure(cfg, allow_ips=f"{OUTSIDE}, 127.0.0.1")
        assert c.do("access/apply", trusted_proxy="192.0.2.21").json()["trial"]
        r = c.do("access/apply", trusted_proxy="192.0.2.22")
        assert r.status_code == 400 and "waiting" in r.json()["detail"]["en"]


# Everything that can go on trial, and what the config had before it.
TRIALS = {
    "allow-list": ({}, {"allow_ips": [OUTSIDE]}),
    "port": ({}, {"port": 19450}),
    "address": ({}, {"listen": "0.0.0.0"}),
    "address-port-list": ({}, {"listen": "0.0.0.0", "port": 19450,
                               "allow_ips": [OUTSIDE]}),
    "proxy": ({"allow_ips": f"{OUTSIDE}, 127.0.0.1"},
              {"trusted_proxy": "192.0.2.21"}),
    "proxy-off": ({"allow_ips": f"{OUTSIDE}, 127.0.0.1",
                   "behind_proxy": "true",
                   "forwarded_allow_ips": "192.0.2.21"},
                  # The proxy's address is not on the list: that is asked.
                  {"trusted_proxy": "", "confirm": "127.0.0.1"}),
}


def _access(cfg) -> tuple:
    return (cfg.bind, cfg.port, cfg.allow_ips, cfg.behind_proxy,
            cfg.forwarded_allow_ips, cfg.exposed)


@pytest.mark.parametrize("how", ["keep", "undo", "nobody decides"])
@pytest.mark.parametrize("kind", TRIALS)
def test_whatever_goes_on_trial_is_kept_or_comes_back_whole(
        cfg, signed_in, audit, monkeypatch, wait_for, kind, how):
    start, body = TRIALS[kind]
    if start:
        configure(cfg, **start)
    before, was = _ini(cfg.path), _access(cfg)
    if how == "nobody decides":
        monkeypatch.setattr(settings, "WINDOW_S", 0.3)
    restarts = []

    def restart():
        restarts.append(1)
        start_again(cfg)
    with signed_in(cfg) as c:
        c.app.app.state.dash.trial.restart = restart
        r = c.do("access/apply", **body)
        assert r.status_code == 200, r.text
        trial = r.json()["trial"]
        assert trial and trial["by"] == "admin"
        # Only an allow-list alone counts without a restart.
        starts = 0 if kind == "allow-list" else 1
        assert len(restarts) == starts
        if how == "nobody decides":
            assert wait_for(lambda: audit(c)[0] == (
                "settings:access", "reverted"))
            outcome = "reverted"
        else:
            # What it is on trial with is what runs, and what the file says.
            now = _access(cfg)
            assert now != was and _access(load(cfg.path)) == now
            assert c.do("access/" + how, id=trial["id"]).status_code == 200
            outcome = {"keep": "kept", "undo": "undone"}[how]
        assert audit(c) == [("settings:access", outcome),
                            ("settings:access", "applied")]
        last = c.get("/api/settings").json()["last_trial"]
        assert (last["id"], last["outcome"]) == (trial["id"], outcome)
        assert c.get("/api/status").json()["trial"] is None
    assert settings.pending(cfg.path) is None
    if how == "keep":
        assert _access(cfg) == _access(load(cfg.path)) == now
        assert len(restarts) == starts
    else:
        assert _ini(cfg.path) == before and _access(cfg) == was
        assert len(restarts) == 2 * starts


def test_what_else_is_saved_during_a_trial_outlives_its_undoing(
        cfg, signed_in, audit):
    """The role, the other server and the ping targets shut nobody out: they
    are saved at once, trial or not, and undoing takes back only the port."""
    with signed_in(cfg) as c:
        c.app.app.state.dash.trial.restart = lambda: start_again(cfg)
        port = cfg.port
        trial = c.do("access/apply", port=19450).json()["trial"]
        for path, body in (("health", {"role": "heavy-only"}), ("peer", PEER),
                           ("ping", {"interval": 30, "targets": []})):
            r = c.do(path, **body)
            assert r.status_code == 200, (path, r.text)
            assert c.get("/api/settings").json()["access"]["trial"][
                "id"] == trial["id"], path
        r = c.do("access/undo", id=trial["id"])
        assert r.status_code == 200, r.text
        for now in (cfg, load(cfg.path)):
            assert (now.port, now.health_role, now.peer_host,
                    now.ping_interval) == (port, "heavy-only", PEER["host"], 30)


def test_no_change_of_any_kind_while_another_one_is_on_trial(cfg, signed_in):
    configure(cfg, allow_ips=f"{OUTSIDE}, 127.0.0.1")
    with signed_in(cfg) as c:
        c.app.app.state.dash.trial.restart = lambda: None
        assert c.do("access/apply", allow_ips=[]).json()["trial"]
        now = _ini(cfg.path)
        # This one would need no trial of its own.
        r = c.do("access/apply", trusted_proxy="192.0.2.20")
        assert r.status_code == 400 and "waiting" in r.json()["detail"]["en"]
        # Pairing changes the allow-list too: neither offered, nor taken up
        # (the other server is not asked), nor ended.
        for path, body in (
                ("peer/offer", {}),
                ("peer/pair", {"host": "192.0.2.77", "port": 9443,
                               "secret": "ab" * 32})):
            r = c.do(path, **body)
            assert r.status_code == 400, (path, r.text)
            assert "waiting" in r.json()["detail"]["en"]
        cfg.peer_api_secret = "cd" * 32         # as if paired
        r = c.do("peer/unpair")
        assert r.status_code == 400 and "waiting" in r.json()["detail"]["en"]
        log = [(e["action"], e["outcome"]) for e in
               c.get("/api/audit").json()["entries"]]
        assert log[:3] == [("settings:peer-unpair", "refused"),
                           ("settings:peer-pair", "refused"),
                           ("settings:peer-offer", "refused")]
        assert settings.pending(cfg.path)
    assert _ini(cfg.path) == now


def test_closing_it_from_outside_takes_a_typed_confirmation(cfg, signed_in):
    configure(cfg, bind="0.0.0.0", exposed="true")
    with signed_in(cfg, OUTSIDE) as c:
        c.app.app.state.dash.trial.restart = lambda: None
        r = c.do("access/apply", listen="127.0.0.1")
        assert r.status_code == 409 and OUTSIDE in r.json()["detail"]["en"]
        assert c.do("access/apply", listen="127.0.0.1",
                    confirm=OUTSIDE).status_code == 200


def test_saving_the_form_as_it_is_leaves_the_rest_of_the_config_alone(
        cfg, signed_in):
    """Values that were written by hand are not tidied up on the way."""
    configure(cfg, bind="127.0.0.1, 10.0.0.5",
              allow_ips="127.0.0.1, ::1, 10.0.0.0/8", behind_proxy="true",
              forwarded_allow_ips="192.0.2.20,192.0.2.21")
    with signed_in(cfg, "10.0.0.9") as c:
        c.app.app.state.dash.trial.restart = lambda: None
        a = c.get("/api/settings").json()["access"]
        form = {k: a[k] for k in ("listen", "port", "allow_ips",
                                  "trusted_proxy")}
        assert "already" in c.do(
            "access/preview", **form).json()["detail"]["en"]
        r = c.do("access/preview", **{**form, "port": 19450})
        assert [x for x in r.json()["diff"].splitlines()
                if x.startswith("+")] == ["+[server] port = 19450"]


def test_what_waits_in_the_file_does_not_slip_in_with_another_change(
        cfg, signed_in, audit):
    """Changed on the command line and not active yet: the form does not show
    it, and after the restart nobody would be asked to confirm it."""
    for waiting in ({"allow_ips": "203.0.113.4"}, {"port": "19451"},
                    {"bind": "0.0.0.0", "exposed": "true"}):
        with signed_in(cfg) as c:
            c.app.app.state.dash.trial.restart = lambda: start_again(cfg)
            before = _ini(cfg.path)
            settings.write(cfg.path, [("server", k, v)
                                      for k, v in waiting.items()])
            now = _ini(cfg.path)
            for how in ("preview", "apply"):
                r = c.do("access/" + how, trusted_proxy="192.0.2.20")
                assert r.status_code == 409, r.text
                assert next(iter(waiting)) in r.json()["detail"]["en"]
            assert _ini(cfg.path) == now
            pathlib.Path(cfg.path).write_text(before)
            assert c.do("access/apply",
                        trusted_proxy="192.0.2.20").status_code == 200
            c.do("access/apply", trusted_proxy="")


def test_undoing_never_leaves_a_config_that_does_not_load(cfg):
    """The command line removes the proxy while a new address is on trial. The
    old address was only allowed because of that proxy."""
    configure(cfg, bind="10.0.0.5", behind_proxy="true",
              forwarded_allow_ips="10.0.0.1")
    before = _ini(cfg.path)
    settings.begin(cfg.path, expose.plan(cfg, "0.0.0.0")[0], "access", "admin")
    trial = load(cfg.path)
    settings.write(cfg.path, expose.plan(trial, trusted_proxy="off")[0])
    assert settings.pending(cfg.path), "it was about something else"
    settings.revert(cfg.path)
    assert load(cfg.path).bind == ["10.0.0.5"]
    assert _ini(cfg.path) == before


def _free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def test_opening_takes_effect_and_goes_away_again(deployment, wait_for):
    """The real server: a new address and port, and nobody confirms."""
    old, new = _free_port(), _free_port()
    settings.write(deployment.config, [("server", "port", str(old)),
                                       ("server", "allow_ips", "127.0.0.0/8")])
    before = _ini(deployment.config)
    code = ("import sys; from smartdns_dash import settings; "
            "settings.WINDOW_S = 5; from smartdns_dash.__main__ import main; "
            "sys.exit(main(['-c', sys.argv[1], 'run']))")
    web = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(CookieJar()))

    def get(url: str, data: bytes | None = None, **headers) -> str:
        try:
            return web.open(urllib.request.Request(url, data, headers),
                            timeout=5).read().decode()
        except OSError as exc:
            return f"!{exc}"

    def up(base: str) -> bool:
        return '"status":"ok"' in get(base + "/healthz")

    env = {**os.environ,
           "PYTHONPATH": str(pathlib.Path(expose.__file__).parents[1])}
    proc = subprocess.Popen([sys.executable, "-c", code, deployment.config],
                            env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    here, there = f"http://127.0.0.1:{old}", f"http://127.0.0.1:{new}"
    try:
        assert wait_for(lambda: up(here), 20)
        get(here + "/login", urllib.parse.urlencode(
            {"username": "admin", "password": deployment.password}).encode())
        csrf = re.search(r'data-csrf="([^"]+)"', get(here + "/")).group(1)
        got = get(here + "/api/settings/access/apply",
                  b'{"listen": "0.0.0.0", "port": %d}' % new,
                  **{"X-CSRF-Token": csrf})
        assert '"trial":{' in got, got
        assert wait_for(lambda: up(there), 20)
        assert '"listen":"0.0.0.0"' in get(there + "/healthz")
        assert get(here + "/healthz").startswith("!")
        assert wait_for(lambda: up(here), 30)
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


def test_a_setting_that_was_saved_is_not_answered_with_an_error(
        cfg, signed_in, audit, monkeypatch):
    """The status is made anew after it, and that may fail by itself."""
    def broken(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(AppState, "_status_once", broken)
    with signed_in(cfg) as c:
        assert c.do("health", role="heavy-only").status_code == 200
        assert c.do("peer", **PEER).status_code == 200
        monkeypatch.setattr(identity.socket, "gethostname", lambda: "other")
        assert c.do("identity/accept").status_code == 200
        assert c.get("/api/settings").json()["identity"]["clone"] is None
        assert {o for _, o in audit(c)} == {"applied"}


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
            # Not what the page asks this machine meanwhile (`ip addr`).
            if os.path.basename(cmd[0]) == "ssh":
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
            r = c.do(path, **PEER, allow_ips=[])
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
            assert c.do(path, **PEER,
                          allow_ips=["203.0.113.4"]).status_code == 403
    assert _ini(cfg.path) == before


def test_a_missing_csrf_token_is_recorded_once(cfg, signed_in):
    """Under the action's own name, as every other refusal here."""
    with signed_in(cfg) as c:
        c.h = {}
        for path in WRITES:
            assert c.do(path, **PEER, allow_ips=[]).status_code == 403
        log = [(e["action"], e["outcome"]) for e in
               c.get("/api/audit").json()["entries"] if e["action"] != "login"]
    assert len(log) == len(WRITES)
    assert {o for _, o in log} == {"refused"}
    assert all(a.startswith(("settings:", "peer-test")) for a, _ in log), log


def test_the_settings_have_no_secrets(cfg, signed_in):
    with signed_in(cfg) as c:
        text = c.get("/api/settings").text
    for secret in (cfg.secret_key, cfg.password_hash, cfg.metrics_token,
                   cfg.viewer_password_hash, cfg.dnsdist_key()):
        assert secret and secret not in text


# ----------------------------------------------------------------------
# v1.5.2: what waits in the file, lock-outs, backups, the file lock
# ----------------------------------------------------------------------

@pytest.mark.parametrize("key,value", [("root_path", "/dash"),
                                       ("name", "dns-99")])
def test_no_restart_while_anything_waits_in_the_file(cfg, signed_in, key,
                                                     value):
    """Not only the keys of the form: a restart takes the whole file."""
    with signed_in(cfg) as c:
        c.app.app.state.dash.trial.restart = lambda: start_again(cfg)
        settings.write(cfg.path, [("server", key, value)])
        r = c.do("access/apply", listen="0.0.0.0")
        assert r.status_code == 409, r.text
        assert "not active yet" in r.json()["detail"]["en"]


def test_an_undo_that_restarts_is_refused_when_the_file_has_more_changes(
        cfg, signed_in):
    with signed_in(cfg) as c:
        c.app.app.state.dash.trial.restart = lambda: start_again(cfg)
        trial = c.do("access/apply", listen="0.0.0.0").json()["trial"]
        assert trial
        pathlib.Path(cfg.path).write_text(
            _ini(cfg.path).replace("[server]", "[server]\nroot_path = /x", 1))
        r = c.do("access/undo", id=trial["id"])
        assert r.status_code == 409 and "not active yet" in \
            r.json()["detail"]["en"]
        assert settings.pending(cfg.path)


def test_a_live_change_keeps_what_runs_and_the_file_together(cfg, signed_in):
    with signed_in(cfg) as c:
        assert c.do("access/apply", allow_ips=[OUTSIDE]).status_code == 200
        assert not settings.staged(cfg)


def test_removing_the_proxy_that_brings_you_takes_a_confirmation(
        cfg, client_from):
    """Without the proxy the server sees the proxy's address, which is not
    on the list."""
    configure(cfg, behind_proxy="true", forwarded_allow_ips="192.0.2.20",
              allow_ips=f"{OUTSIDE}, 127.0.0.1")
    with client_from(cfg, "192.0.2.20") as c:
        c.headers["X-Forwarded-For"] = OUTSIDE
        c.base_url = "https://testserver"     # the cookie is secure then
        c.post("/login", data={"username": "admin",
                               "password": "correct horse battery staple"})
        h = {"X-CSRF-Token": re.search(r'data-csrf="([^"]+)"',
                                       c.get("/").text).group(1)}
        c.app.app.state.dash.trial.restart = lambda: None
        assert c.get("/api/settings").json()["you"] == OUTSIDE
        r = c.post("/api/settings/access/apply", json={"trusted_proxy": ""},
                   headers=h)
        assert r.status_code == 409 and OUTSIDE in r.json()["detail"]["en"]


def test_listening_on_another_address_takes_a_confirmation(cfg, signed_in):
    from smartdns_dash.config import local_addresses
    mine = local_addresses()
    if not mine:
        pytest.skip("this machine has no address of its own")
    configure(cfg, bind="0.0.0.0", exposed="true")
    with signed_in(cfg, OUTSIDE) as c:
        c.app.app.state.dash.trial.restart = lambda: None
        # The page came in on another address of this machine than that.
        r = c.do("access/apply", listen=mine[0])
        assert r.status_code == 409, r.text
        assert OUTSIDE in r.json()["detail"]["en"]


def test_only_the_last_twenty_copies_are_kept(deployment):
    made = []
    for n in range(settings.BACKUPS_KEPT + 5):
        made.append(settings.write(deployment.config,
                                   [("server", "name", f"n{n}")])[1])
    left = settings.backups(deployment.config)
    assert left == made[-settings.BACKUPS_KEPT:]
    assert all(os.stat(f).st_mode & 0o077 == 0 for f in left)


def test_two_writers_never_share_a_temporary_file(deployment, monkeypatch):
    used = []
    real = os.replace
    monkeypatch.setattr(settings.os, "replace",
                        lambda a, b: used.append(a) or real(a, b))
    settings.write(deployment.config, [("server", "name", "one")])
    settings.write(deployment.config, [("server", "name", "two")])
    # Of each write the copy of the old file and the new one.
    assert len(used) == len(set(used)) == 4
    assert all(not os.path.exists(u) for u in used)


@pytest.mark.skipif(sys.platform == "win32", reason="needs Linux")
def test_a_write_waits_for_the_one_that_holds_the_lock(deployment):
    import threading
    done = []
    with settings.locked(deployment.config):
        t = threading.Thread(target=lambda: done.append(settings.write(
            deployment.config, [("server", "name", "later")])))
        t.start()
        t.join(0.5)
        assert not done
    t.join(5)
    assert done and load(deployment.config).name == "later"


def test_a_hand_written_key_in_capitals_is_changed_not_doubled():
    text = "[server]\nPort = 9443\nname = x\n"
    assert settings.set_ini(text, "server", "port", "9450") == \
        "[server]\nport = 9450\nname = x\n"


def test_keep_after_the_time_is_up_is_refused(deployment, monkeypatch):
    _, p = settings.begin(deployment.config, [("server", "name", "t")],
                          "access", "admin", window=60)
    monkeypatch.setattr(settings.time, "time",
                        lambda: p["deadline"] + settings.LATE_S + 1)
    with pytest.raises(settings.SettingsError, match="Too late"):
        settings.keep(deployment.config, p["id"])
    assert settings.pending(deployment.config)


def test_an_undo_that_fails_is_said_and_tried_again(cfg, monkeypatch):
    failed, ended = [], []
    trial = settings.Trial(cfg, lambda: None, ended.append,
                           on_fail=lambda p, e: failed.append(e))
    _, p = settings.begin(cfg.path, [("server", "name", "t")], "access",
                          "admin")
    real = settings.revert
    monkeypatch.setattr(settings, "revert",
                        lambda path: (_ for _ in ()).throw(OSError("disk")))
    assert trial._end(p["id"]) is False
    assert failed == ["disk"] and not ended and settings.pending(cfg.path)
    monkeypatch.setattr(settings, "revert", real)
    assert trial._end(p["id"]) is True
    assert ended and not settings.pending(cfg.path)


def test_a_revert_says_why(deployment, monkeypatch):
    _, p = settings.begin(deployment.config, [("server", "name", "t")],
                          "access", "admin", window=60)
    with open(deployment.config, "a") as fh:
        fh.write("this is no line of an ini file\n")
    _, undone = settings.recover(deployment.config)
    assert undone["reason"] == "the new settings did not load"
    settings.begin(deployment.config, [("server", "name", "u")], "access",
                   "admin", window=0)
    _, undone = settings.recover(deployment.config)
    assert undone["reason"] == "not confirmed in time"


def test_every_tab_hears_how_a_trial_ended(cfg, signed_in, monkeypatch):
    with signed_in(cfg) as c:
        dash = c.app.app.state.dash
        told = []

        async def publish(event, data):
            told.append((event, data["outcome"]))
        monkeypatch.setattr(dash.broadcaster, "publish", publish)
        trial = c.do("access/apply", allow_ips=[OUTSIDE]).json()["trial"]
        assert c.do("access/keep", id=trial["id"]).status_code == 200
        last = c.get("/api/settings").json()["last_trial"]
        assert (last["id"], last["outcome"], last["by"]) == (
            trial["id"], "kept", "admin")
        assert ("trial", "kept") in told


def test_a_change_undone_before_the_server_runs_starts_nothing(
        cfg, monkeypatch):
    """There is no event loop yet, or none any more. A task made then is never
    run: cleaned up in the middle of an import, it ended the start on Python
    3.10. After a loop it cannot even be made."""
    state = AppState(cfg)
    told = []

    async def publish(event, data):
        told.append(event)

    def called(event, data):
        told.append("made")
        return publish(event, data)
    monkeypatch.setattr(state.broadcaster, "publish", called)

    async def nothing():
        pass
    asyncio.run(nothing())
    for name in ("t", "u"):
        _, p = settings.begin(cfg.path, [("server", "name", name)], "access",
                              "admin", window=0)
        _, undone = settings.recover(cfg.path)
        state.trial_ended(undone)
        assert state.last_trial["id"] == p["id"] and not told
    log = [(e["action"], e["outcome"]) for e in state.store.audit_log()]
    assert log == [("settings:access", "reverted")] * 2
    state.store.close()


def test_settings_that_cannot_listen_are_undone_in_the_same_process(
        cfg, monkeypatch, capsys):
    import uvicorn

    from smartdns_dash import __main__ as cli
    from smartdns_dash.store import Store
    before = cfg.name
    new, _ = settings.begin(cfg.path, [("server", "name", "on-trial")],
                            "access", "admin")
    ran = []

    def run(self, sockets=None):
        async def serve():
            ran.append(self.config.app.state.dash.cfg.name)
        asyncio.run(serve())
        if len(ran) == 1:
            raise SystemExit(1)         # what uvicorn does
        self.started = True
    monkeypatch.setattr(uvicorn.Server, "run", run)
    assert cli._serve(new) == 0
    assert ran == ["on-trial", before]
    assert "the old config is back" in capsys.readouterr().out
    assert not settings.pending(cfg.path)
    assert [e["outcome"] for e in Store(cfg.history_path).audit_log()
            if e["action"] == "settings:access"] == ["reverted"]


def test_reconfigure_that_ends_a_trial_says_so(cfg, signed_in, deployment):
    from smartdns_dash.__main__ import main
    from smartdns_dash.store import Store
    with signed_in(cfg) as c:
        assert c.do("access/apply", allow_ips=[OUTSIDE]).json()["trial"]
    assert main(["-c", cfg.path, "reconfigure", "--allow-ips",
                 "203.0.113.4"]) == 0
    log = [(e["actor"], e["action"], e["outcome"])
           for e in Store(cfg.history_path).audit_log()]
    assert log[:2] == [("cli/root", "settings:access", "superseded"),
                       ("cli/root", "reconfigure", "applied")]


def test_the_status_says_whether_a_change_waits_to_be_kept(
        cfg, client, viewer_client):
    """So that the page does not load the whole Settings at every start to
    find out."""
    assert client.get("/api/status").json()["trial"] is None
    _, p = settings.begin(cfg.path, [("server", "allow_ips",
                                      f"{OUTSIDE}, 127.0.0.1")],
                          "access", "admin")
    for c in (client, viewer_client):
        trial = c.get("/api/status").json()["trial"]
        assert trial["id"] == p["id"] and trial["by"] == "admin"
        assert 0 < trial["seconds_left"] <= trial["window"]


# --------------------------------------------------------------------------
# a config.ini that somebody has written by hand (1.20.1)
# --------------------------------------------------------------------------

def test_a_value_over_more_lines_is_replaced_whole():
    """What was left of it would be a part of the new value."""
    text = ("[server]\nallow_ips = 192.0.2.1,\n    192.0.2.2\n  # mine\n"
            "name = X\n  port = 1\n  host = 2\n")
    assert settings.set_ini(text, "server", "allow_ips", "") == (
        "[server]\nallow_ips = \n  # mine\nname = X\n  port = 1\n"
        "  host = 2\n")
    # As far in as the key itself is the next key.
    assert settings.set_ini("[a]\n  x = 1\n  y = 2", "a", "x", "3") == (
        "[a]\n  x = 3\n  y = 2")


def test_a_config_that_is_a_link_stays_one(deployment, tmp_path):
    p, real = deployment.root / "config.ini", tmp_path / "real.ini"
    real.write_bytes(p.read_bytes())
    p.unlink()
    p.symlink_to(real)
    settings.write(str(p), [("server", "name", "XX")])
    assert p.is_symlink() and "XX" in real.read_text()
