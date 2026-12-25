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
        self.firewalld = ""             # firewall-cmd --state
        self.nft = ""                   # nft list chains
        self.calls: list[list[str]] = []
        # The real one keeps one rule for an address and a port: the same with
        # another comment takes its place.
        self.in_place = False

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
        if args == ["firewall-cmd", "--state"]:
            return subprocess.CompletedProcess(args, 0, self.firewalld, "")
        if args == ["nft", "list", "chains"]:
            return subprocess.CompletedProcess(args, 0, self.nft, "")
        assert args[0] == "ufw", args
        if args[1:] == ["status", "numbered"]:
            return subprocess.CompletedProcess(args, 0, self.text(), "")
        if args[1] == "allow":
            m = re.fullmatch(r"allow from (\S+) to any port (\d+) proto tcp "
                             r"comment (\S+)", " ".join(args[1:]))
            assert m, args
            new = (f"{m[2]}/tcp", m[1], m[3])
            for i, r in enumerate(self.rules):
                if self.in_place and r[:2] == new[:2]:
                    self.rules[i] = new
                    return ok
            self.rules.append(new)
            return ok
        if args[1:3] == ["--force", "delete"]:
            del self.rules[int(args[3]) - 1]
            return ok
        raise AssertionError(f"the dashboard must not run {args}")

    def ours(self) -> set[tuple[str, str]]:
        return {(to, src) for to, src, c in self.rules if c == OURS}

    def others(self) -> list[tuple[str, str, str]]:
        return [r for r in self.rules if r[2] != OURS]


@pytest.fixture(params=["in place", "beside"])
def ufw(monkeypatch, request):
    """A pretend ufw, installed. `ufw.state`, `ufw.rules` to set it up."""
    fake = Ufw()
    fake.in_place = request.param == "in place"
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
    assert "iptables -I INPUT -s 192.0.2.5 -p tcp --dport 9443 -j ACCEPT" in \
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


# ----------------------------------------------------------------------
# the other server of a pair
# ----------------------------------------------------------------------

PEER, HERS = "192.0.2.2", firewall.PEER_COMMENT


def paired(cfg, host=PEER, **kw):
    return exposed(cfg, peer_enabled=True, peer_host=host, peer_port=9443,
                   peer_api_secret="ab" * 32, **kw)


def from_peers(ufw):
    return [src for _, src, c in ufw.rules if c == HERS]


@pytest.mark.parametrize("kw, others", [
    ({"allow_ips": []}, set()),
    ({"allow_ips": ["192.0.2.5"]}, {("9443/tcp", "192.0.2.5")}),
    ({"behind_proxy": True, "forwarded_allow_ips": "203.0.113.80"},
     {("9443/tcp", "203.0.113.80")})])
def test_the_paired_server_always_gets_in_and_goes_when_unpaired(
        cfg, ufw, kw, others):
    ufw.rules = list(MANUAL)
    c = dataclasses.replace(paired(cfg), **kw)
    rep = firewall.sync(c)
    assert f"from {PEER} port 9443" in rep.added
    assert ("9443/tcp", PEER, HERS) in ufw.rules and ufw.ours() == others
    assert firewall.missing(c, firewall.status()) == []
    again = firewall.sync(c)
    assert not again.added and not again.removed
    if not kw.get("allow_ips") and not kw.get("behind_proxy"):
        for lang in ("en", "fa"):
            assert PEER in rep.warnings[0][lang]
    # Unpaired: its rule goes, and no other.
    rep = firewall.sync(dataclasses.replace(
        c, peer_api_secret="", peer_port=0), was=PEER)
    assert rep.removed == [f"from {PEER} port 9443"]
    assert ufw.ours() == others and from_peers(ufw) == []
    assert [r for r in ufw.rules if r[2] not in (OURS, HERS)] == MANUAL


def test_the_paired_servers_rule_follows_its_address_and_our_port(cfg, ufw):
    firewall.sync(paired(cfg, allow_ips=[]))
    firewall.sync(paired(cfg, "192.0.2.3", allow_ips=[]))
    assert from_peers(ufw) == ["192.0.2.3"]
    firewall.sync(dataclasses.replace(paired(cfg, "192.0.2.3", allow_ips=[]),
                                      port=9450))
    assert ufw.rules == [("9450/tcp", "192.0.2.3", HERS)]
    # Nothing from outside gets here: no rule either.
    firewall.sync(dataclasses.replace(paired(cfg), bind=["127.0.0.1"]))
    assert ufw.rules == []


def test_a_rule_somebody_made_is_not_replaced_or_deleted(cfg, ufw):
    """ufw keeps one rule per address and port: adding ours would take the
    comment off theirs, and unpairing would then delete it."""
    theirs = [("9443/tcp", PEER, "by hand"), ("9443", "192.0.2.5", "")]
    ufw.rules = list(theirs)
    c = paired(cfg, allow_ips=["192.0.2.5"])
    rep = firewall.sync(c)
    assert not rep.added and ufw.rules == theirs
    assert firewall.missing(c, rep) == []
    firewall.sync(dataclasses.replace(c, peer_api_secret=""))
    assert ufw.rules == theirs


def test_the_rule_of_an_allowed_partner_stays_while_it_is_allowed(cfg, ufw):
    """Paired with an empty list, then put on one, then unpaired."""
    firewall.sync(paired(cfg, allow_ips=[]))
    both = paired(cfg, allow_ips=[PEER])
    firewall.sync(both)
    assert [r[1] for r in ufw.rules] == [PEER]
    firewall.sync(dataclasses.replace(both, peer_api_secret=""), was=PEER)
    assert ufw.rules == [("9443/tcp", PEER, OURS)]
    firewall.sync(exposed(cfg, allow_ips=["192.0.2.5"]))
    assert [r[1] for r in ufw.rules] == ["192.0.2.5"]


def tokens(monkeypatch, *addresses):
    """Tokens that are good from these addresses."""
    monkeypatch.setattr(firewall.Tokens, "sources",
                        lambda self: list(addresses))


FROM_TOKEN = firewall.TOKEN_COMMENT


@pytest.mark.parametrize("kw", [
    {"allow_ips": []}, {"allow_ips": ["192.0.2.5"]},
    {"allow_ips": [], "peer": True}])
def test_a_tokens_rule_goes_with_the_token(cfg, ufw, monkeypatch, kw):
    """Also without an allow-list, where the dashboard's other rules stay."""
    kw = dict(kw)
    c = (paired if kw.pop("peer", False) else exposed)(cfg, **kw)
    ufw.rules = [*MANUAL, ("9443/tcp", "192.0.2.5", OURS)]
    tokens(monkeypatch, "203.0.113.50", "203.0.113.64/28")
    firewall.sync(c)
    rest = [r for r in ufw.rules if r[2] != FROM_TOKEN]
    assert [r[1] for r in ufw.rules if r[2] == FROM_TOKEN] == [
        "203.0.113.50", "203.0.113.64/28"]
    again = firewall.sync(c)
    assert not again.added and not again.removed
    tokens(monkeypatch, "203.0.113.64/28")
    assert firewall.sync(c).removed == ["from 203.0.113.50 port 9443"]
    tokens(monkeypatch)
    assert firewall.sync(c).removed == ["from 203.0.113.64/28 port 9443"]
    assert ufw.rules == rest and ("9443/tcp", "192.0.2.5", OURS) in rest


def test_an_address_stays_open_while_anybody_needs_it(cfg, ufw, monkeypatch):
    """On the allow-list, the paired server and a token's, in turn."""
    def now():
        got = [c for to, src, c in ufw.rules if src == PEER]
        assert len(got) == 1, ufw.rules
        return got[0]
    alone, both = exposed(cfg, allow_ips=[]), paired(cfg, allow_ips=[])
    tokens(monkeypatch, PEER)
    firewall.sync(alone)
    assert now() == FROM_TOKEN
    firewall.sync(both)
    assert now() == HERS
    firewall.sync(alone, was=PEER)      # unpaired: the token still works
    assert now() == FROM_TOKEN
    listed = exposed(cfg, allow_ips=[PEER])
    firewall.sync(listed)
    assert now() == OURS
    tokens(monkeypatch)
    firewall.sync(listed)               # revoked: still on the list
    assert now() == OURS
    tokens(monkeypatch, PEER)
    firewall.sync(exposed(cfg, allow_ips=["192.0.2.5"]))
    assert now() == FROM_TOKEN          # off the list: only the token's
    tokens(monkeypatch)
    firewall.sync(exposed(cfg, allow_ips=["192.0.2.5"]))
    assert [r[1] for r in ufw.rules] == ["192.0.2.5"]


def test_a_rule_that_may_be_a_persons_is_not_made_a_tokens(cfg, ufw,
                                                           monkeypatch):
    """Without a list the earlier rules stay: with a token's comment this one
    would go with the token."""
    ufw.rules = [("9443/tcp", "192.0.2.5", OURS),
                 ("9443/tcp", "192.0.2.6", "by hand")]
    tokens(monkeypatch, "192.0.2.5", "192.0.2.6")
    c, before = exposed(cfg, allow_ips=[]), list(ufw.rules)
    firewall.sync(c)
    tokens(monkeypatch)
    firewall.sync(c)
    assert ufw.rules == before


def test_a_rule_made_for_a_pairing_to_come_is_not_made_a_tokens(
        cfg, ufw, monkeypatch):
    """docs/FLEET.md: the rule for the other server is made before pairing."""
    ufw.rules = [("9443/tcp", PEER, HERS)]
    c = exposed(cfg, allow_ips=[])
    tokens(monkeypatch, PEER)
    firewall.sync(c)
    tokens(monkeypatch)
    firewall.sync(c)
    assert ufw.rules == [("9443/tcp", PEER, HERS)]


def test_the_rule_of_an_earlier_version_is_taken_over(cfg, ufw):
    """1.9.6 made a plain one for a partner on the allow-list."""
    ufw.rules = [("9443/tcp", PEER, OURS)]
    firewall.sync(paired(cfg, allow_ips=[]))
    assert ufw.rules == [("9443/tcp", PEER, HERS)]


def test_what_no_rule_lets_in_is_known(cfg, ufw):
    c = paired(cfg, allow_ips=["192.0.2.5", "198.51.100.0/24"])
    ufw.rules = [("9443/tcp", "198.51.100.0/24", OURS)]
    assert firewall.missing(c, firewall.status()) == ["192.0.2.5", PEER]
    ufw.rules = [("9443/tcp", "192.0.2.0/24", ""), *ufw.rules]
    assert firewall.missing(c, firewall.status()) == []
    ufw.rules = [("9443/tcp", "Anywhere", "")]
    assert firewall.missing(c, firewall.status()) == []


# ----------------------------------------------------------------------
# iptables, firewalld and nftables: read, and said
# ----------------------------------------------------------------------

SSH = "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"
EST = "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT\n"


@pytest.mark.parametrize("rules, shut", [
    (EST + SSH + "-A INPUT -j REJECT --reject-with icmp-host-prohibited\n",
     True),
    (EST + SSH + "-A INPUT -j DROP\n", True),
    (SSH + "-A INPUT -p tcp -j DROP\n", True),
    (SSH + "-A INPUT -p tcp -m tcp --dport 9000:9999 -j DROP\n", True),
    # Something before it lets the port in, or may.
    ("-A INPUT -p tcp -m tcp --dport 9443 -j ACCEPT\n-A INPUT -j DROP\n",
     False),
    ("-A INPUT -p tcp -m multiport --dports 80,9443 -j ACCEPT\n"
     "-A INPUT -j DROP\n", False),
    ("-A INPUT -s 192.0.2.5/32 -p tcp -m tcp --dport 9443 -j ACCEPT\n"
     "-A INPUT -j DROP\n", False),
    ("-A INPUT -j MINE\n-A INPUT -j DROP\n", False),
    # Not for everybody, or not for this port.
    ("-A INPUT -s 192.0.2.66/32 -j DROP\n", False),
    ("-A INPUT -p udp -j DROP\n", False),
    (SSH + "-A INPUT -p tcp -m tcp --dport 23 -j DROP\n", False),
    (SSH, False)])
def test_a_last_rule_that_refuses_everything_counts_as_shut(cfg, ufw, rules,
                                                            shut):
    ufw.state = "inactive"
    ufw.iptables = "-P INPUT ACCEPT\n" + rules
    rep = firewall.sync(exposed(cfg, allow_ips=["192.0.2.5"]))
    assert any("iptables -I INPUT" in w["en"] for w in rep.warnings) is shut


@pytest.mark.parametrize("firewalld, nft, named", [
    ("running\n", "", "firewalld"),
    ("not running\n", "table inet mine {\n\tchain in {\n\t\ttype filter hook "
     "input priority filter; policy drop;\n\t}\n}\n", "nftables"),
    # iptables' own tables, and one that has nothing to do with it.
    ("", "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input "
     "priority filter; policy accept;\n\t}\n}\ntable ip nat {\n\tchain INPUT "
     "{\n\t\ttype nat hook input priority 100; policy accept;\n\t}\n}\n"
     "table inet x {\n\tchain out {\n\t\ttype filter hook output priority "
     "filter; policy accept;\n\t}\n}\n", None)])
def test_another_firewall_is_named_and_not_touched(cfg, ufw, firewalld, nft,
                                                   named):
    ufw.state, ufw.firewalld, ufw.nft = "inactive", firewalld, nft
    rep = firewall.sync(exposed(cfg, allow_ips=["192.0.2.5"]))
    assert len(rep.warnings) == (2 if named else 1)
    if named:
        for lang in ("en", "fa"):
            assert named in rep.warnings[1][lang]
            assert "9443" in rep.warnings[1][lang]


@pytest.mark.parametrize("config, sources", [
    ({"allow_ips": ["192.0.2.5", "127.0.0.1", "2001:db8::/32"]},
     ["192.0.2.5", "2001:db8::/32"]),
    ({"allow_ips": ["192.0.2.5"], "forwarded_allow_ips": "192.0.2.20"},
     ["192.0.2.20"]),                           # behind this proxy
    ({"allow_ips": []}, None),                  # everybody may
    ({"allow_ips": ["127.0.0.1"]}, [])])        # nobody from outside may
@pytest.mark.parametrize("pair", [False, True])
def test_the_iptables_command_opens_it_for_those_who_may(cfg, ufw, config,
                                                         sources, pair):
    ufw.state = "inactive"
    ufw.iptables = "-P INPUT DROP\n"
    c = dataclasses.replace(
        (paired if pair else exposed)(cfg), **config,
        behind_proxy="forwarded_allow_ips" in config)
    said = " ".join(w["en"] for w in firewall.sync(c).warnings)
    if sources is None:
        assert said.endswith(
            "To open it: iptables -I INPUT -p tcp --dport 9443 -j ACCEPT")
        return
    sources = sources + [PEER] * pair
    want = "; ".join(
        f"{'ip6tables' if ':' in s else 'iptables'} -I INPUT -s {s} -p tcp "
        "--dport 9443 -j ACCEPT" for s in sources)
    if want:
        assert said.endswith("To open it: " + want)
    else:
        assert "iptables" not in said


# ----------------------------------------------------------------------
# the first rule that fits decides
# ----------------------------------------------------------------------

def rules_of(text: str) -> str:
    return "Status: active\n\n" + "".join(
        f"[{n:2}] {line}\n" for n, line in enumerate(text.splitlines(), 1))


MINE = "9443/tcp                   ALLOW IN    192.0.2.5      # smartdns-dashboard\n"


@pytest.mark.parametrize("before, after, says, by", [
    ("", "", "in", 1),
    ("9443/tcp   DENY IN     Anywhere\n", "", "out", 1),
    ("9443/tcp   REJECT IN   192.0.2.0/24    (log)\n", "", "out", 1),
    ("Anywhere   DENY IN     192.0.2.5\n", "", "out", 1),
    ("", "9443/tcp   DENY IN     Anywhere\n", "in", 1),
    # About others: another address, port, protocol or direction, or IPv6.
    ("9443/tcp   DENY IN     198.51.100.7\n", "", "in", 2),
    ("9444:9999/tcp   DENY IN     Anywhere\n", "", "in", 2),
    ("9443/udp   DENY IN     Anywhere\n", "", "in", 2),
    ("9443/tcp   DENY OUT    Anywhere    (out)\n", "", "in", 2),
    ("9443/tcp (v6)   DENY IN     Anywhere (v6)\n", "", "in", 2),
    ("192.0.2.77 9443/tcp   DENY IN     Anywhere\n", "", "in", 2),
    ("OpenSSH   DENY IN     Anywhere\n", "", "in", 2),
    # It may be about this one.
    ("Some Program   DENY IN     Anywhere\n", "", "unsure", 1),
    ("9443/tcp on eth1   DENY IN     Anywhere\n", "", "unsure", 1),
    # The same answer, whether it fits or not.
    ("Some Program   ALLOW IN    Anywhere\n", "", "in", 2)])
def test_ufw_is_read_as_ufw_reads_it(cfg, before, after, says, by):
    c = dataclasses.replace(exposed(cfg), bind=["192.0.2.11"])
    state, rules = firewall.parse(rules_of(before + MINE + after))
    assert len(rules) == (before + MINE + after).count("\n")
    got, rule = firewall.verdict(c, rules, "192.0.2.5")
    assert (got, rule.num) == (says, by)


@pytest.mark.parametrize("to, source", [
    ("9443/tcp", "192.0.2.0/24"), ("Anywhere", "192.0.2.0/24"),
    ("9000:9999/tcp", "Anywhere"), ("80,443,9443/tcp", "192.0.2.5"),
    ("Anywhere/tcp", "192.0.2.5/tcp"), ("9443", "Anywhere")])
def test_a_wider_rule_lets_in_too(cfg, to, source):
    c = exposed(cfg, allow_ips=["192.0.2.5"])
    _, rules = firewall.parse(rules_of(f"{to}   ALLOW IN    {source}\n"))
    assert firewall.missing(c, firewall.Report("active", all=rules)) == []


def test_an_ipv6_rule_says_nothing_about_ipv4(cfg):
    c = exposed(cfg, allow_ips=["192.0.2.5", "2001:db8::5"])
    _, rules = firewall.parse(rules_of(
        "9443/tcp (v6)   ALLOW IN    Anywhere (v6)\n"))
    assert firewall.missing(c, firewall.Report("active", all=rules)) == [
        "192.0.2.5"]


def test_a_refusing_rule_above_ours_is_said_and_left(cfg, ufw, monkeypatch):
    text = rules_of("9443/tcp   DENY IN     Anywhere\n" + MINE)
    monkeypatch.setattr(ufw, "text", lambda: text)
    rep = firewall.sync(exposed(cfg, allow_ips=["192.0.2.5"]))
    assert not rep.added and not rep.removed
    (w,) = rep.warnings
    for lang in ("en", "fa"):
        assert "192.0.2.5" in w[lang] and "ufw delete 1" in w[lang]
    assert "9443/tcp DENY Anywhere" in w["en"]


# ----------------------------------------------------------------------
# a rule made by hand before the two are paired
# ----------------------------------------------------------------------

def test_a_rule_made_for_a_pairing_to_come_stays_and_is_said(cfg, ufw):
    ufw.rules = [("9443/tcp", PEER, HERS)]
    c = exposed(cfg, allow_ips=["192.0.2.5"])
    for _ in range(2):                          # every start does this
        rep = firewall.sync(c)
        assert from_peers(ufw) == [PEER] and not rep.removed
        said = [w for w in rep.warnings if "not paired" in w["en"]]
        assert len(said) == 1 and PEER in said[0]["fa"]
    # Another one was unpaired: this is not its rule.
    assert not firewall.sync(c, was="192.0.2.3").removed
    # Paired with it: said no more, and gone when unpaired.
    two = paired(cfg, allow_ips=["192.0.2.5"])
    assert firewall.sync(two).warnings == []
    assert firewall.sync(c, was=firewall.partner(two)).removed == [
        f"from {PEER} port 9443"]


def test_the_running_dashboard_knows_whom_it_let_in(cfg, ufw):
    from smartdns_dash.state import AppState
    state = AppState(paired(cfg, allow_ips=[]), read_only=False)
    try:
        state.firewall_sync(state.cfg, "dashboard")
        assert from_peers(ufw) == [PEER]
        state.firewall_sync(exposed(cfg, allow_ips=[]), "admin")
        assert from_peers(ufw) == []
    finally:
        state.store.close()


# ----------------------------------------------------------------------
# iptables: what can be judged, and what cannot
# ----------------------------------------------------------------------

DROPS = "-P INPUT DROP\n"
TO_9443 = "-p tcp -m tcp --dport 9443 -j ACCEPT\n"


@pytest.mark.parametrize("text, says", [
    ("-P INPUT ACCEPT\n", ""),
    ("-P INPUT ACCEPT\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n",
     ""),
    ("-P INPUT ACCEPT\n-A INPUT -j ufw-before-input\n", ""),
    (DROPS + "-A INPUT -s 192.0.2.5/32 " + TO_9443, "in"),
    (DROPS + "-A INPUT -s 192.0.2.0/24 -j ACCEPT\n", "in"),
    (DROPS + "-A INPUT -p tcp -m multiport --dports 22,9000:9999 -j ACCEPT\n",
     ""),
    (DROPS + EST + "-A INPUT -i lo -j ACCEPT\n-A INPUT -s 192.0.2.5/32 "
     '-m comment --comment "the office -j DROP" ' + TO_9443, "in"),
    (DROPS + "-A INPUT -p tcp -m state --state NEW --dport 9443 -s 192.0.2.5 "
     "-j ACCEPT\n", "in"),
    (DROPS + "-A INPUT ! -s 198.51.100.0/24 " + TO_9443, "in"),
    (DROPS, "out"), (DROPS + EST + SSH, "out"),
    (DROPS + "-A INPUT -s 198.51.100.7/32 " + TO_9443, "out"),
    # The refusing one comes first.
    (DROPS + "-A INPUT -s 192.0.2.0/24 -j DROP\n-A INPUT " + TO_9443, "out"),
    ("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 9443 -j DROP\n", "out"),
    # Not known here.
    (DROPS + "-A INPUT -j MINE\n", "unsure"),
    (DROPS + "-A INPUT -i eth0 " + TO_9443, "unsure"),
    (DROPS + "-A INPUT -s 192.0.2.5/32 -m limit --limit 5/min " + TO_9443,
     "unsure"),
    ("-P INPUT ACCEPT\n-A INPUT -m set --match-set bad src -j DROP\n",
     "unsure")])
def test_iptables_is_judged_where_it_can_be(cfg, ufw, text, says):
    ufw.iptables = text
    c = exposed(cfg, allow_ips=["192.0.2.5"])
    got, shut = firewall.iptables(c)
    assert got == says and shut == ["192.0.2.5"] * (says in ("out", "unsure"))


def test_only_who_is_shut_out_is_in_the_iptables_command(cfg, ufw):
    ufw.state = "inactive"
    ufw.iptables = DROPS + "-A INPUT -s 192.0.2.5/32 " + TO_9443
    c = exposed(cfg, allow_ips=["192.0.2.5", "192.0.2.6"])
    said = firewall.sync(c).warnings[1]["en"]
    assert "-s 192.0.2.6 " in said and "-s 192.0.2.5 " not in said


@pytest.mark.parametrize("bind, says", [
    (["192.0.2.11"], "in"), (["192.0.2.77"], "out"),
    (["192.0.2.11", "192.0.2.77"], "unsure"), (["0.0.0.0"], "unsure")])
def test_a_rule_about_one_of_the_listen_addresses(cfg, bind, says):
    c = dataclasses.replace(exposed(cfg), bind=bind)
    _, rules = firewall.parse(rules_of(
        "192.0.2.77 9443/tcp   DENY IN     Anywhere\n" + MINE))
    assert firewall.verdict(c, rules, "192.0.2.5")[0] == says
