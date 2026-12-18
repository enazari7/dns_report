"""ufw rules for the dashboard's own port (firewall.py).

ufw is never run here: a pretend one answers `ufw status numbered` the way
the real one prints it, and keeps its rules in a list.
"""

from __future__ import annotations

import dataclasses
import re
import subprocess

import pytest

from smartdns_dash import firewall, settings
from smartdns_dash.__main__ import main
from smartdns_dash.config import load
from smartdns_dash.store import Store

OURS = firewall.COMMENT


class Ufw:
    """ufw as far as the dashboard uses it. Anything else it is asked to do
    (enable, disable, default, reset, ...) fails the test."""

    def __init__(self, state="active", rules=None, iptables=""):
        self.state = state
        # (to, source, comment)
        self.rules: list[tuple[str, str, str]] = list(rules or [])
        self.iptables = iptables
        self.calls: list[list[str]] = []

    def text(self) -> str:
        out = [f"Status: {self.state}"]
        if self.state == "active":
            out += ["", "     To                         Action      From",
                    "     --                         ------      ----"]
            for n, (to, src, comment) in enumerate(self.rules, 1):
                line = f"[{n:2}] {to:<26} ALLOW IN    {src}"
                out.append(f"{line:<70} # {comment}" if comment else line)
        return "\n".join(out) + "\n"

    def __call__(self, args, **kw):
        self.calls.append(list(args))
        ok = subprocess.CompletedProcess(args, 0, "", "")
        if args[0] == "iptables":
            assert args[1:] == ["-S", "INPUT"], args
            return subprocess.CompletedProcess(args, 0, self.iptables, "")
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

    def ours(self) -> set[tuple[str, str]]:
        return {(to, src) for to, src, c in self.rules if c == OURS}

    def others(self) -> list[tuple[str, str, str]]:
        return [r for r in self.rules if r[2] != OURS]


@pytest.fixture
def ufw(monkeypatch):
    """A pretend ufw, installed. `ufw.state`, `ufw.rules` to set it up."""
    fake = Ufw()
    monkeypatch.setattr(firewall, "_runner", fake)
    monkeypatch.setattr(firewall.shutil, "which",
                        lambda name, *a, **k: f"/usr/sbin/{name}")
    return fake


def exposed(cfg, **kw):
    return dataclasses.replace(cfg, bind=["0.0.0.0"], port=9443,
                               behind_proxy=False, **kw)


MANUAL = [("22/tcp", "Anywhere", ""), ("9443/tcp", "198.51.100.9", "mine"),
          ("22/tcp (v6)", "Anywhere (v6)", "")]


# ----------------------------------------------------------------------
# reading
# ----------------------------------------------------------------------

def test_status_numbered_is_read_with_ours_told_apart():
    text = Ufw(rules=[*MANUAL, ("9443/tcp", "192.0.2.5", OURS),
                      ("9443/tcp", "2001:db8::5", OURS)]).text()
    state, rules = firewall.parse(text)
    assert state == "active"
    assert [(r.num, r.source, r.port, r.ours) for r in rules] == [
        (1, "Anywhere", 22, False), (2, "198.51.100.9", 9443, False),
        (3, "Anywhere", 22, False), (4, "192.0.2.5", 9443, True),
        (5, "2001:db8::5", 9443, True)]
    assert firewall.parse("Status: inactive\n") == ("inactive", [])


# ----------------------------------------------------------------------
# which rules
# ----------------------------------------------------------------------

def test_every_allowed_address_but_loopback_gets_a_rule(cfg, ufw):
    ufw.rules = list(MANUAL)
    c = exposed(cfg, allow_ips=["192.0.2.5", "198.51.100.0/24", "127.0.0.1",
                                "2001:db8::/64"])
    rep = firewall.sync(c)
    assert ufw.ours() == {("9443/tcp", "192.0.2.5"),
                          ("9443/tcp", "198.51.100.0/24"),
                          ("9443/tcp", "2001:db8::/64")}
    assert ["ufw", "allow", "from", "192.0.2.5", "to", "any", "port", "9443",
            "proto", "tcp", "comment", OURS] in ufw.calls
    assert sorted(rep.added) == ["from 192.0.2.5 port 9443",
                                 "from 198.51.100.0/24 port 9443",
                                 "from 2001:db8::/64 port 9443"]
    assert ufw.others() == MANUAL
    # A second time there is nothing to do.
    ufw.calls.clear()
    again = firewall.sync(c)
    assert not again.added and not again.removed
    assert all(call[1] == "status" for call in ufw.calls)


def test_behind_a_trusted_proxy_only_the_proxy_gets_in(cfg, ufw):
    c = exposed(cfg, allow_ips=["192.0.2.5"])
    c = dataclasses.replace(c, behind_proxy=True,
                            forwarded_allow_ips="203.0.113.80")
    firewall.sync(c)
    assert ufw.ours() == {("9443/tcp", "203.0.113.80")}


def test_nobody_named_opens_nothing_and_says_how(cfg, ufw):
    ufw.rules = list(MANUAL)
    rep = firewall.sync(exposed(cfg, allow_ips=[]))
    assert ufw.ours() == set() and ufw.others() == MANUAL
    assert not any(call[1] == "allow" for call in ufw.calls)
    said = rep.warnings[0]["en"]
    assert "ufw allow 9443/tcp" in said and "not opened" in said
    assert "\u2066ufw allow 9443/tcp\u2069" in rep.warnings[0]["fa"]


def test_listening_on_loopback_takes_our_rules_away_and_no_other(cfg, ufw):
    ufw.rules = [*MANUAL, ("9443/tcp", "192.0.2.5", OURS),
                 ("9443/tcp", "192.0.2.6", OURS)]
    rep = firewall.sync(dataclasses.replace(cfg, bind=["127.0.0.1"],
                                            allow_ips=["192.0.2.5"]))
    assert ufw.ours() == set()
    assert ufw.others() == MANUAL
    assert sorted(rep.removed) == ["from 192.0.2.5 port 9443",
                                   "from 192.0.2.6 port 9443"]


def test_an_old_address_or_port_goes_and_the_new_one_comes_first(cfg, ufw):
    ufw.rules = [*MANUAL, ("9443/tcp", "192.0.2.5", OURS),
                 ("9443/tcp", "192.0.2.6", OURS)]
    c = dataclasses.replace(exposed(cfg, allow_ips=["192.0.2.5"]), port=9450)
    rep = firewall.sync(c)
    assert ufw.ours() == {("9450/tcp", "192.0.2.5")}
    assert ufw.others() == MANUAL
    # Added before anything was removed: nobody is shut out in between.
    kinds = [call[1] if call[1] != "--force" else "delete"
             for call in ufw.calls if call[1] != "status"]
    assert kinds == ["allow", "delete", "delete"]
    assert rep.added == ["from 192.0.2.5 port 9450"]


@pytest.mark.parametrize("state,word", [("inactive", "off"),
                                        ("missing", "not installed")])
def test_without_ufw_nothing_is_changed_and_that_is_said(cfg, ufw,
                                                         monkeypatch, state,
                                                         word):
    if state == "missing":
        monkeypatch.setattr(firewall.shutil, "which", lambda name, *a, **k:
                            None if name == "ufw" else f"/usr/sbin/{name}")
    else:
        ufw.state = state
    ufw.iptables = "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"
    rep = firewall.sync(exposed(cfg, allow_ips=["192.0.2.5"]))
    assert rep.state == state
    assert not any(call[0] == "ufw" and call[1] != "status"
                   for call in ufw.calls)
    assert f"ufw is {word}" in rep.warnings[0]["en"]
    # iptables would drop it: said, with the command, and not done.
    assert "iptables -I INPUT -p tcp --dport 9443 -j ACCEPT" in \
        rep.warnings[1]["en"]
    assert all(call[1:] == ["-S", "INPUT"]
               for call in ufw.calls if call[0] == "iptables")


def test_iptables_that_lets_it_in_is_not_mentioned(cfg, ufw):
    ufw.state = "inactive"
    for policy in ("-P INPUT ACCEPT\n",
                   "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 9443 "
                   "-j ACCEPT\n"):
        ufw.iptables = policy
        rep = firewall.sync(exposed(cfg, allow_ips=["192.0.2.5"]))
        assert len(rep.warnings) == 1


def test_the_addresses_to_open_it_with(cfg):
    c = exposed(cfg, local_ip="192.0.2.10", public_ip="203.0.113.10")
    urls = firewall.urls(c)
    assert [(u["kind"], u["url"]) for u in urls] == [
        ("local", "http://192.0.2.10:9443"),
        ("public", "http://203.0.113.10:9443")]
    assert "DNAT" in urls[1]["note"]["en"] and "MikroTik" in \
        urls[1]["note"]["en"]
    assert [u["url"] for u in firewall.urls(
        dataclasses.replace(c, bind=["127.0.0.1"]))] == [
        "http://127.0.0.1:9443"]


# ----------------------------------------------------------------------
# from the Settings panel, the 2-minute revert and the command line
# ----------------------------------------------------------------------

@pytest.fixture
def operator(client_from):
    def make(cfg, addr="127.0.0.1"):
        client = client_from(cfg, addr)
        c = client.__enter__()
        c.post("/login", data={"username": "admin",
                               "password": "correct horse battery staple"})
        found = re.search(r'data-csrf="([^"]+)"', c.get("/").text)
        c.h = {"X-CSRF-Token": found.group(1)}
        c.do = lambda path, **body: c.post("/api/settings/" + path,
                                             json=body, headers=c.h)
        c.close_ = lambda: client.__exit__(None, None, None)
        return c
    return make


def firewall_audit(c):
    return [(e["actor"], e["outcome"], e["target"])
            for e in c.get("/api/audit").json()["entries"]
            if e["action"] == "firewall"]


def test_a_new_allow_list_opens_ufw_and_running_out_closes_it(
        deployment, ufw, operator):
    settings.write(deployment.config, [
        ("server", "bind", "0.0.0.0"), ("server", "exposed", "true"),
        ("server", "allow_ips", "192.0.2.5, 127.0.0.1")])
    cfg = load(deployment.config)
    port = cfg.port
    ufw.rules = [*MANUAL, (f"{port}/tcp", "192.0.2.5", OURS)]
    c = operator(cfg, "192.0.2.5")
    try:
        r = c.do("access/apply", allow_ips=["192.0.2.5", "198.51.100.0/24"])
        assert r.status_code == 200, r.text
        assert ufw.ours() == {(f"{port}/tcp", "192.0.2.5"),
                              (f"{port}/tcp", "198.51.100.0/24")}
        assert firewall_audit(c) == [
            ("admin", "applied", f"allow from 198.51.100.0/24 port {port}")]
        # Shown in Settings: the rules there are now, and where it opens.
        got = c.get("/api/settings").json()["firewall"]
        assert got["state"] == "active"
        assert {x["source"] for x in got["rules"]} == {"192.0.2.5",
                                                       "198.51.100.0/24"}
        assert got["urls"][0]["kind"] == "local"
        # Nobody confirms: the old list comes back, and with it the rules.
        trial = r.json()["trial"]
        dash = c.app.app.state.dash
        assert dash.trial._end(trial["id"])
        assert ufw.ours() == {(f"{port}/tcp", "192.0.2.5")}
        assert ufw.others() == MANUAL
        assert firewall_audit(c)[0] == (
            "dashboard (not confirmed in time)", "applied",
            f"remove from 198.51.100.0/24 port {port}")
    finally:
        c.close_()


def test_the_forbidden_page_says_which_address_was_seen(cfg, client_from):
    cfg.allow_ips = ["192.0.2.5"]
    with client_from(cfg, "198.51.100.77") as c:
        r = c.get("/")
        assert r.status_code == 403
        assert "198.51.100.77" in r.text


def test_reconfigure_sets_the_rules_and_says_so(deployment, ufw, capsys):
    ufw.rules = list(MANUAL)
    assert main(["-c", deployment.config, "reconfigure", "--listen",
                 "0.0.0.0", "--allow-ips", "192.0.2.5",
                 "--port", "9450"]) == 0
    assert ufw.ours() == {("9450/tcp", "192.0.2.5")}
    assert "ufw: allowed from 192.0.2.5 port 9450" in capsys.readouterr().out
    log = Store(load(deployment.config).history_path).audit_log()
    assert [(e["actor"], e["action"], e["outcome"], e["target"])
            for e in log][:1] == [
        ("cli/root", "firewall", "applied", "allow from 192.0.2.5 port 9450")]
