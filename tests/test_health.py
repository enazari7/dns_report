"""The health checks: what each one concludes from what it reads, when a problem
becomes an event, and that nothing is ever changed.

No command is started and nothing is asked over the network: `machine` answers
for systemctl, journalctl, curl and the others, and `dns_says` for DNS.
"""

from __future__ import annotations

import json
import os
import re
import select
import signal
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from smartdns_dash import (
    alertkinds,
    alerts,
    checks,
    health,
    healthcenter,
    i18n,
    resources,
)
from smartdns_dash.config import ConfigError, load
from smartdns_dash.healthcenter import Busy, HealthCenter
from smartdns_dash.sources import dnsdist as dd
from smartdns_dash.sources.quiet import Quiet, Stopped
from smartdns_dash.state import AppState
from smartdns_dash.store import NullStore, Store

linux = pytest.mark.skipif(sys.platform == "win32", reason="needs Linux")

SPOOF = "203.0.113.7"                   # from the stub dnsdist.conf
OWN = "192.0.2.10"


class Machine:
    """Answers for the programs. `say` sets what one prints; the longest
    beginning of the command line that is known wins."""

    def __init__(self):
        self.calls: list[list[str]] = []
        self.outputs: dict[str, tuple[int, str, str]] = {}
        self.units = dict.fromkeys(checks.UNITS, "active/running")
        self.timers: dict[str, str] = {}

    def say(self, command: str, out: str = "", rc: int = 0, err: str = ""):
        self.outputs[command] = (rc, out, err)

    def run(self, cmd, capture_output=True, text=True, timeout=None, **_):
        assert timeout, f"no time limit: {cmd}"
        self.calls.append(cmd)
        line = " ".join([os.path.basename(cmd[0]), *cmd[1:]])
        known = [c for c in self.outputs if line.startswith(c)]
        if known:
            got = self.outputs[max(known, key=len)]
            if isinstance(got[1], Exception):
                raise got[1]
            return subprocess.CompletedProcess(cmd, *got)
        if line.startswith("systemctl show"):
            return subprocess.CompletedProcess(cmd, 0, self._show(cmd), "")
        if line.startswith("systemctl list-unit-files"):
            return subprocess.CompletedProcess(cmd, 0, "".join(
                f"{t}.timer {s} enabled\n" for t, s in self.timers.items()),
                "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def _show(self, cmd) -> str:
        blocks = []
        for unit in cmd[2:cmd.index("-p")]:
            name, dot, _ = unit.partition(".timer")
            if dot:
                state = self.timers.get(name, "")
                active = "active" if state == "enabled" else "inactive"
                blocks.append(f"UnitFileState={state}\nActiveState={active}\n")
                continue
            word = self.units.get(unit)
            active, sub = (word or "inactive/dead").split("/")
            blocks.append(f"MainPID={42 if sub == 'running' else 0}\n"
                          f"LoadState={'loaded' if word else 'not-found'}\n"
                          f"ActiveState={active}\nSubState={sub}\n")
        return "\n".join(blocks)

    def starts(self, unit: str, *ages: float) -> None:
        self.say("journalctl -q --no-pager -o json", "".join(
            json.dumps({"UNIT": f"{unit}.service", "__REALTIME_TIMESTAMP":
                        str(int((time.time() - age) * 1e6))}) + "\n"
            for age in ages))


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    """The checks wait a moment before they look at a stopped service again.
    That they do is a test of its own; none has to sit through it."""
    monkeypatch.setattr(checks, "RESTART_WAIT_S", 0)


@pytest.fixture
def machine(monkeypatch):
    m = Machine()
    monkeypatch.setattr(checks.shutil, "which", lambda name: name)
    return m


@pytest.fixture
def dns_says(monkeypatch):
    """Answers by name; a random name gets `None`'s answer."""
    answers = {None: (3, []), "accounts.ea.com": (0, [SPOOF]),
               "ps5.np.playstation.net": (0, ["198.51.100.80"])}

    def ask(name, servers, port=0, timeout=4.0):
        rcode, addresses = answers.get(name, answers[None])
        return {"rcode": rcode, "addresses": addresses}
    monkeypatch.setattr(dd, "ask", ask)
    return answers


@pytest.fixture
def hcfg(cfg, deployment, monkeypatch):
    """The config of a healthy server that has all the files."""
    with open(deployment.domains, "a", encoding="utf-8") as fh:
        fh.write("accounts.ea.com\n")
    cfg.dns_check = OWN
    unbound = deployment.root / "unbound.conf.d"
    unbound.mkdir()
    (unbound / "10-smartdns.conf").write_text(
        "server:\n    serve-expired-client-timeout: 500   # ms\n"
        "forward-zone:\n    name: \".\"\n"
        + "".join(f"    forward-addr: {ip}@853#dns.example\n"
                  for ip in cfg.health_forwarders))
    (unbound / "30-quad9-sony-akamai.conf").write_text(
        "forward-zone:\n  name: \"playstation.net.\"\n"
        "  forward-addr: 9.9.9.9\n")
    cfg.unbound_dir = str(unbound)
    for key, name in (("relay_list", "udp-relay.txt"),
                      ("direct_list", "dns-direct.txt")):
        path = deployment.root / name
        path.write_text("")
        setattr(cfg, key, str(path))
    return cfg


@pytest.fixture
def look(hcfg, machine):
    sampler = resources.Sampler(NullStore())
    return checks.Look(hcfg, machine.run, dd.DnsdistConsole("", lambda: None),
                       sampler, checks.ErrorCounter(), pause=lambda s: None)


def keys(result) -> dict[str, tuple[str, int]]:
    return {p.key: (p.severity, p.needs) for p in result.problems}


# --------------------------------------------------------------------------
# services
# --------------------------------------------------------------------------

def test_running_services_are_fine(look):
    got = checks.services(look)
    assert got.problems == [] and "4 services" in got.summary["en"]


def test_a_stopped_service_is_critical_at_once(look, machine):
    machine.units["unbound"] = "failed/failed"
    assert keys(checks.services(look)) == {"unbound": ("critical", 1)}


def test_a_service_that_does_not_exist_here_is_skipped(look, machine):
    machine.units["sniproxy-extra"] = None
    got = checks.services(look)
    assert got.problems == [] and "3 services" in got.summary["en"]


def test_a_service_caught_while_it_restarts_is_looked_at_again(
        look, machine, monkeypatch):
    machine.units["unbound"] = "activating/start"
    waited = []
    look.pause = lambda s: (waited.append(s), machine.units.update(
        unbound="active/running"))
    monkeypatch.setattr(checks, "RESTART_WAIT_S", 3)
    assert checks.services(look).problems == []
    assert waited == [3]


def test_a_service_that_runs_is_not_waited_for(look):
    look.pause = pytest.fail
    assert checks.services(look).level != "unknown"


def test_a_service_that_is_watched_anyway_is_shown_but_no_second_event(
        look, machine):
    look.watched = frozenset({"sniproxy"})
    machine.units["sniproxy"] = "inactive/dead"
    assert keys(checks.services(look)) == {"sniproxy": ("critical", 0)}


def test_a_dnsdist_restart_is_reported_at_once(look, machine):
    machine.starts("dnsdist", 60, 3000)
    got = checks.services(look)
    assert keys(got) == {"dnsdist_restart": ("warning", 1)}
    assert got.data["stopped"] == ["dnsdist"]
    assert "started 2 times in 24 hours" in got.details[0]["en"]
    # Not "no answer": dnsdist answers, before its runtime rules are in.
    said = got.problems[0].detail
    assert "no DNS answer" not in said["en"]
    assert "wrong answers" in said["en"] and "ExecStartPost" in said["en"]
    assert "جواب غلط" in said["fa"] and "ExecStartPost" in said["fa"]
    assert "جواب DNS نمی‌گیرند" not in said["fa"]


def test_a_dnsdist_restart_eleven_minutes_ago_is_over(look, machine):
    machine.starts("dnsdist", 660)
    assert checks.services(look).problems == []


def test_a_restart_by_a_change_from_the_dashboard_is_no_warning(look, machine):
    machine.starts("dnsdist", 60)
    look.applied_at = time.time() - 70
    assert keys(checks.services(look)) == {"dnsdist_restart": ("info", 1)}


def test_starts_are_taken_from_the_journal_by_number_not_by_words(
        look, machine):
    """`Started` is translated, and NRestarts leaves out a script's."""
    checks.services(look)
    call = next(c for c in machine.calls if c[0] == "journalctl")
    assert f"MESSAGE_ID={checks.STARTED}" in call


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

def test_new_names_that_are_answered_are_fine_even_if_they_do_not_exist(
        look, dns_says):
    got = checks.dns(look)
    assert got.problems == [] and len(got.details) == 6


def test_each_query_is_for_another_name(look, monkeypatch):
    asked = []
    monkeypatch.setattr(dd, "ask", lambda name, servers: asked.append(name)
                        or {"rcode": 3, "addresses": [SPOOF]})
    checks.dns(look)
    checks.dns(look)
    assert len({n for n in asked if n.startswith("h")}) == 10


@pytest.mark.parametrize("rcode", [2, 5, None])
def test_no_real_answer_is_critical_the_second_time(look, dns_says, rcode):
    dns_says[None] = (rcode, [])
    got = checks.dns(look)
    assert keys(got) == {"unanswered": ("critical", 2)}
    assert "unbound-control reload" in got.problems[0].fix


def test_a_listed_name_without_our_address_is_critical(look, dns_says):
    dns_says["accounts.ea.com"] = (0, ["198.51.100.1"])
    assert keys(checks.dns(look)) == {"spoof": ("critical", 2)}


def test_a_name_that_is_not_listed_cannot_prove_anything(look, dns_says):
    look.cfg.health_spoof_name = "other.example.net"
    got = checks.dns(look)
    assert keys(got) == {"spoof": ("warning", 2)}
    assert "not on this server's allow-list" in got.summary["en"]


def test_psn_must_not_come_through_a_psn_direct_server(look, dns_says):
    assert checks.psn(look).problems == []
    dns_says["ps5.np.playstation.net"] = (0, [SPOOF])
    assert keys(checks.psn(look)) == {"direct": ("warning", 2)}


def test_a_heavy_only_server_is_not_asked_for_names(look, monkeypatch):
    look.cfg.health_role = "heavy-only"
    monkeypatch.setattr(dd, "ask", lambda *a, **k: pytest.fail("asked"))
    assert checks.dns(look).level == "idle"


def test_a_heavy_only_server_needs_no_dnsdist(look, machine):
    look.cfg.health_role = "heavy-only"
    machine.units["dnsdist"] = "inactive/dead"
    machine.starts("dnsdist", 60)
    assert checks.services(look).problems == []


def test_an_answer_is_read_from_the_packet():
    def name(text):
        return b"".join(bytes([len(p)]) + p.encode() for p in text.split("."))
    query = name("a.example.com") + b"\0" + b"\0\1\0\1"
    record = b"\xc0\x0c" + b"\0\5\0\1" + b"\0\0\0\1" + b"\0\4" + b"\1b\xc0\x0e"
    address = b"\xc0\x0c" + b"\0\1\0\1" + b"\0\0\0\1" + b"\0\4" + bytes(
        [192, 0, 2, 5])
    head = b"\1\2\x81\x80\0\1\0\2\0\0\0\0"
    assert dd._a_records(head + query + record + address) == ["192.0.2.5"]
    assert dd._a_records(head + query + record + address[:-2]) == []


# --------------------------------------------------------------------------
# setup-udp-relay.sh --check
# --------------------------------------------------------------------------

CHECK = "setup-udp-relay.sh --check"


def test_the_relay_check_passes_with_ok_at_the_end(look, machine):
    machine.say(CHECK, "relay 5058 fine\nmikrotik = 203.0.113.9 5058 must be "
                       "DNATed\nOK\n")
    assert checks.relay(look).problems == []


def test_wrong_and_missing_rules_are_shown_and_the_reminder_is_not(
        look, machine):
    machine.say(CHECK, "WRONG one\nfine\nMISSING two\n"
                       "mikrotik = x must be DNATed, not MISSING\n", rc=1)
    got = checks.relay(look)
    assert keys(got) == {"wrong": ("warning", 2)}
    assert got.details == ["WRONG one", "MISSING two"]


@pytest.mark.parametrize("out,rc", [("OK\n", 1), ("all fine\n", 0),
                                    ("OK\nbut then\n", 0), ("", 0)])
def test_only_exit_code_0_and_a_last_line_ok_count(look, machine, out, rc):
    machine.say(CHECK, out, rc=rc)
    assert keys(checks.relay(look)) == {"wrong": ("warning", 2)}


def test_a_relay_check_that_hangs_is_a_failure(look, machine):
    machine.say(CHECK, subprocess.TimeoutExpired("x", 1))
    assert keys(checks.relay(look)) == {"wrong": ("warning", 2)}


@pytest.mark.parametrize("gone", ["relay_list", "direct_list"])
def test_without_its_lists_the_script_is_never_started(look, machine, gone):
    """It would create them, and that applies rules."""
    os.unlink(getattr(look.cfg, gone))
    got = checks.relay(look)
    assert machine.calls == []
    assert keys(got) == {"lists": ("warning", 1)}


def test_a_server_without_the_script_has_nothing_to_check(look, monkeypatch):
    monkeypatch.setattr(checks.shutil, "which", lambda name: None)
    assert checks.relay(look).level == "idle"


# --------------------------------------------------------------------------
# timers
# --------------------------------------------------------------------------

def test_only_the_allowed_timers_may_be_on(look, machine):
    machine.timers = {"udp-relay": "enabled", "stun-mode": "enabled",
                      "psn-refresh": "enabled", "dns-cache": "disabled",
                      "apt-daily": "enabled"}
    assert keys(checks.timers(look)) == {"psn-refresh": ("warning", 1)}


def test_provider_downloads_is_critical(look, machine):
    machine.timers = {"udp-relay": "enabled", "provider-downloads": "enabled"}
    got = checks.timers(look)
    assert keys(got) == {"provider-downloads": ("critical", 1)}
    assert got.problems[0].fix == (
        "systemctl disable --now provider-downloads.timer")


def test_provider_downloads_is_found_if_it_runs_without_being_enabled(
        look, machine):
    machine.say("systemctl show provider-downloads.timer",
                "UnitFileState=disabled\nActiveState=active\n")
    assert "provider-downloads" in keys(checks.timers(look))


# --------------------------------------------------------------------------
# unbound
# --------------------------------------------------------------------------

def put(look, name, text):
    with open(os.path.join(look.cfg.unbound_dir, name), "w",
              encoding="utf-8") as fh:
        fh.write(text)


def test_the_expected_unbound_config_is_fine(look):
    assert checks.unbound_config(look).problems == []


def test_another_forwarder_is_found_and_google_is_named(look):
    put(look, "10-smartdns.conf",
        "server:\n  serve-expired-client-timeout: 500\n"
        "forward-zone:\n  name: .\n  forward-addr: 8.8.8.8\n"
        + "".join(f"  forward-addr: {ip}\n"
                  for ip in look.cfg.health_forwarders))
    assert keys(checks.unbound_config(look)) == {
        "forwarders": ("warning", 1), "google": ("warning", 1)}


def test_a_forwarder_that_is_missing_is_found(look):
    put(look, "10-smartdns.conf",
        "server:\n serve-expired-client-timeout: 500\n"
        "forward-zone:\n name: \".\"\n forward-addr: 1.1.1.1\n"
        " # forward-addr: 1.0.0.1\n")
    assert keys(checks.unbound_config(look)) == {
        "forwarders": ("warning", 1)}


def test_a_zone_of_its_own_may_have_other_forwarders(look):
    """The zone for `.ir` goes to resolvers in Iran, on purpose."""
    put(look, "20-ir-forward-zone.conf",
        "forward-zone:\n  name: \"ir.\"\n  forward-addr: 192.0.2.99\n")
    assert checks.unbound_config(look).problems == []


def test_the_files_and_the_timeout_are_checked(look):
    os.unlink(os.path.join(look.cfg.unbound_dir, look.cfg.health_quad9_file))
    put(look, "35-provider-downloads.conf", "")
    put(look, "50-late.conf", "server:\n  serve-expired-client-timeout: 1800\n")
    assert set(keys(checks.unbound_config(look))) == {
        "quad9", "provider", "timeout"}


def test_a_name_or_date_that_begins_with_a_number_is_not_turned_around(
        look, machine):
    """In a Persian line a browser moves such a number behind the rest:
    `30-quad9.conf` becomes `quad9.conf-30`, a date runs backwards."""
    os.unlink(os.path.join(look.cfg.unbound_dir, look.cfg.health_quad9_file))
    put(look, "35-provider-downloads.conf", "")
    texts = [p.detail["fa"] for p in checks.unbound_config(look).problems]
    exits(machine)
    look.previous = {"public": "198.51.100.9", "google": "198.51.100.2"}
    texts += [p.detail["fa"] for p in checks.exit_ips(look).problems]
    found = [t for t in texts if re.search(r"\d-\w", t)]
    assert len(found) == 3
    for text in found:
        assert not re.search(r"\d-\w", re.sub("\u2066.*?\u2069", "", text))


def said(result) -> str:
    """All of it, in both languages."""
    return json.dumps([result.summary, [p.detail for p in result.problems],
                       result.details], ensure_ascii=False)


def test_the_zone_for_everything_is_called_by_a_name_not_by_a_dot(look):
    put(look, "10-smartdns.conf",
        "forward-zone:\n  name: .\n  forward-addr: 8.8.8.8\n")
    put(look, "40-more.conf",
        "forward-zone:\n  name: \"google.com.\"\n  forward-addr: 8.8.4.4\n")
    r = checks.unbound_config(look)
    google = next(p.detail for p in r.problems if p.key == "google")
    assert google["en"].endswith(
        "for: all names (the root zone), google.com.")
    assert "برای: همهٔ اسم‌ها (zone ریشه)، " in google["fa"]
    assert not re.search(r'[:,،] \.|"\. ', said(r))


def test_without_google_there_is_no_sentence_about_it(look):
    put(look, "10-smartdns.conf", "server:\n")
    r = checks.unbound_config(look)
    assert set(keys(r)) == {"forwarders", "timeout"}
    assert "Google" not in said(r) and "گوگل" not in said(r)
    # and nobody is told that unbound forwards to "nobody"
    assert "has no forwarders" in r.summary["en"]


def test_a_timeout_that_is_not_set_is_called_that(look):
    put(look, "10-smartdns.conf",
        "forward-zone:\n name: .\n"
        + "".join(f" forward-addr: {ip}\n"
                  for ip in look.cfg.health_forwarders))
    r = checks.unbound_config(look)
    assert set(keys(r)) == {"timeout"}
    assert "not set (unbound default)" in r.summary["en"]
    assert "تنظیم نشده است (پیش‌فرض unbound)" in r.summary["fa"]
    assert "هیچ" not in r.summary["fa"]


def main_conf(look, text):
    """unbound.conf, next to the folder of parts, as on a real server."""
    path = os.path.join(os.path.dirname(look.cfg.unbound_dir), "unbound.conf")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


FORWARDS = "".join(f"    forward-addr: {ip}\n" for ip in
                   ("1.1.1.1", "1.0.0.1"))


def no_timeout_in_parts(look):
    put(look, "10-smartdns.conf",
        "server:\n  verbosity: 1\nforward-zone:\n  name: \".\"\n"
        + "".join(f"  forward-addr: {ip}\n"
                  for ip in look.cfg.health_forwarders))


def test_a_value_in_unbound_conf_itself_counts(look):
    """What unbound reads first: the real server had it there, and the
    check said "not set"."""
    no_timeout_in_parts(look)
    main_conf(look, "server:\n  serve-expired-client-timeout: 500\n"
              'include: "unbound.conf.d/*.conf"\n')
    r = checks.unbound_config(look)
    assert r.problems == [], said(r)


def test_a_part_without_a_server_line_belongs_to_server(look):
    """`include:` puts a file where it stands: inside `server:`."""
    no_timeout_in_parts(look)
    put(look, "05-tuning.conf", "    serve-expired-client-timeout: 500\n")
    main_conf(look, "server:\n  verbosity: 1\n"
              f'  include: "{look.cfg.unbound_dir}/*.conf"\n')
    assert checks.unbound_config(look).problems == []
    # and with no unbound.conf, the folder's files are read the same way
    os.unlink(os.path.join(os.path.dirname(look.cfg.unbound_dir),
                           "unbound.conf"))
    assert checks.unbound_config(look).problems == []


def test_toplevel_includes_subfolders_quotes_and_one_line_headers(look):
    no_timeout_in_parts(look)
    sub = os.path.join(look.cfg.unbound_dir, "local")
    os.mkdir(sub)
    with open(os.path.join(sub, "90-x.conf"), "w", encoding="utf-8") as fh:
        fh.write("server: serve-expired-client-timeout: '500'\n")
    put(look, "80-more.conf", 'include-toplevel: "unbound.conf.d/local/*.conf"\n')
    main_conf(look, 'include-toplevel: "unbound.conf.d/*.conf"\n')
    r = checks.unbound_config(look)
    assert r.problems == [], said(r)
    assert any("90-x.conf" in str(d) for d in r.details)


def test_backups_and_other_files_are_never_read(look):
    put(look, "10-smartdns.conf.bak",
        "server:\n  serve-expired-client-timeout: 1800\n")
    put(look, "notes.txt", "server:\n  serve-expired-client-timeout: 1\n")
    main_conf(look, 'server:\ninclude: "unbound.conf.d/*"\n'
              'include: "unbound.conf.d/notes.txt"\n')
    r = checks.unbound_config(look)
    assert r.problems == [], said(r)
    assert ".bak" in said(r) and "not read" in said(r)


@linux
def test_a_dangling_link_does_not_silence_the_whole_check(look):
    os.symlink("/nonexistent/x.conf",
               os.path.join(look.cfg.unbound_dir, "70-gone.conf"))
    put(look, "50-late.conf", "server:\n  serve-expired-client-timeout: 1\n")
    r = checks.unbound_config(look)
    assert set(keys(r)) == {"timeout"} and r.level == ""
    assert "70-gone.conf" in said(r)


def test_a_zone_twice_counts_once_and_names_are_forwarders_too(look):
    put(look, "40-more.conf",
        "forward-zone:\n  name: \"ir.\"\n  forward-host: ns.example.net\n"
        "forward-zone:\n  name: \"ir.\"\n  forward-addr: 8.8.8.8\n")
    r = checks.unbound_config(look)
    assert r.problems == [], said(r)      # the second one does not count
    assert "ns.example.net" in said(r)


def test_unbound_is_asked_first_and_its_answer_wins(look, machine):
    """The files may say anything: what unbound uses is what counts."""
    put(look, "50-late.conf", "server:\n  serve-expired-client-timeout: 1\n")
    machine.say("unbound-control get_option serve-expired-client-timeout",
                "500\n")
    machine.say("unbound-control list_forwards",
                ". IN forward " + " ".join(look.cfg.health_forwarders) + "\n"
                "ir. IN forward +i 192.0.2.99\n")
    r = checks.unbound_config(look)
    assert r.problems == [], said(r)
    assert "Asked unbound itself" in said(r)
    asked = [c for c in machine.calls if c[0] == "unbound-control"]
    assert asked == [["unbound-control", "get_option",
                      "serve-expired-client-timeout"],
                     ["unbound-control", "list_forwards"]]


def test_what_unbound_says_is_checked(look, machine):
    machine.say("unbound-control get_option serve-expired-client-timeout",
                "0\n")
    machine.say("unbound-control list_forwards",
                ". IN forward 8.8.8.8 dns.example.net.\n")
    r = checks.unbound_config(look)
    assert set(keys(r)) == {"timeout", "forwarders", "google"}
    timeout = next(p for p in r.problems if p.key == "timeout")
    assert "uses serve-expired-client-timeout 0" in timeout.detail["en"]
    assert timeout.short == {"en": "client timeout", "fa": "client timeout"}


def test_without_remote_control_the_files_are_read(look, machine):
    machine.say("unbound-control get_option", "", rc=1,
                err="error: connect: Connection refused")
    put(look, "50-late.conf", "server:\n  serve-expired-client-timeout: 1\n")
    r = checks.unbound_config(look)
    assert set(keys(r)) == {"timeout"}
    assert "Read from the files" in said(r)


def test_the_short_words_say_what_is_wrong(look):
    os.unlink(os.path.join(look.cfg.unbound_dir, look.cfg.health_quad9_file))
    put(look, "35-provider-downloads.conf", "")
    put(look, "50-late.conf", "server:\n  serve-expired-client-timeout: 1\n")
    shorts = {p.key: p.short["en"] for p in checks.unbound_config(look).problems}
    assert shorts == {"quad9": "no Quad9 file", "provider": "provider file",
                      "timeout": "client timeout"}


STATS = ("thread0.num.queries=9\ntotal.num.queries={q}\n"
         "total.num.cachemiss=40\ntotal.requestlist.exceeded={n}\n"
         "total.requestlist.current.all={all}\n"
         "total.requestlist.current.user={user}\n"
         "total.recursion.time.avg=0.085000\ntime.up={up}.500000\n{more}")


@pytest.fixture
def unbound(look, machine):
    """An unbound that has counted `q` queries and `n` as exceeded when it is
    looked at, five minutes after the last look."""
    machine.say("unbound-control get_option num-queries-per-thread", "512\n")
    machine.say("unbound-control get_option num-threads", "2\n")
    up = [100_000]

    def at(q, n, after=300, user=3, started=None, more=""):
        look.now += after
        up[0] = up[0] + after if started is None else started
        machine.say("unbound-control stats_noreset", STATS.format(
            q=q, n=n, all=user + 4, user=user, up=up[0], more=more))
        got = checks.unbound_stats(look)
        look.previous = got.data
        return got
    return at


def test_unbound_counters_are_read_and_never_reset(unbound, machine):
    unbound(100_000, 20)
    unbound(150_000, 25)
    got = unbound(200_000, 40)
    assert {tuple(c) for c in machine.calls} == {
        ("unbound-control", "stats_noreset"),
        ("unbound-control", "get_option", "num-queries-per-thread"),
        ("unbound-control", "get_option", "num-threads")}
    assert got.problems == []
    # The share, the queue and its size, and the time for a new name.
    assert got.summary["en"] == (
        "0.02% of the answers late or dropped; 3 of 1024 places in the queue "
        "are taken; a new name takes 85 ms on average.")
    assert "۰٫۰۲٪" in got.summary["fa"] and "۱۰۲۴" in got.summary["fa"]


@pytest.mark.parametrize("queries, late, warns", [
    (20_000, 100, False),       # 0.5%: not above
    (19_999, 100, True),
    (10_000, 99, False),        # 0.99%, but too few
    (10_000, 100, True),
    (1_000_000, 4_999, False)])
def test_late_answers_need_a_share_and_a_number(unbound, queries, late, warns):
    unbound(0, 0)
    unbound(queries * 2 // 3, late // 2)
    got = unbound(queries, late)
    assert set(keys(got)) == ({"late"} if warns else set())
    if warns:
        problem, = got.problems
        assert problem.needs == 2
        assert "too many were waiting" not in problem.detail["en"]
        assert "discard-timeout" in problem.detail["en"]


def test_unbound_is_looked_at_every_five_minutes():
    """A queue that fills up is over before the hour is."""
    assert {c.id: c.every for c in checks.CHECKS}["unbound_stats"] == "fast"


def test_the_counters_are_compared_over_ten_minutes(unbound):
    """Not over the five since the last look: 60 of 5,000 there."""
    assert "10 minutes apart" in unbound(0, 0).summary["en"]
    assert "10 minutes apart" in unbound(5_000, 60).summary["en"]
    got = unbound(10_000, 120)
    assert keys(got) == {"late": ("warning", 2)}
    assert "120 late or dropped answers in the last 10 minutes, 1.2% of " \
        "10000 queries" in got.problems[0].detail["en"]
    # "Check now" a moment later judges the same ten minutes, not one.
    assert "in the last 11 minutes" in unbound(
        11_000, 130, after=60).problems[0].detail["en"]


def test_a_restart_of_unbound_judges_nothing(unbound):
    unbound(0, 0)
    unbound(10_000, 200)
    # Fewer than before: it started again.
    assert unbound(900, 150, started=200).problems == []
    assert "10 minutes apart" in unbound(5_000, 300).summary["en"]
    assert set(keys(unbound(9_000, 600))) == {"late"}
    # And one that has counted more already than the old one had.
    assert unbound(900_000, 90_000, started=250).problems == []


def test_counters_that_were_set_back_are_not_compared(unbound):
    """Without a restart: somebody else asked for `stats`. A share below
    zero would be shown."""
    unbound(1_000, 500)
    got = unbound(9_000, 20, after=600)
    assert "10 minutes apart" in got.summary["en"]


def test_a_break_of_the_dashboard_is_not_ten_minutes(unbound):
    unbound(0, 0)
    assert unbound(100_000, 9_000, after=8 * 3600).problems == []


def test_what_1_12_0_has_kept_is_no_first_look(look, unbound):
    look.previous = {"exceeded": 3}
    assert unbound(10_000, 5_000).problems == []
    assert unbound(20_000, 5_300).problems == []


@pytest.mark.parametrize("user, full", [(512, False), (513, True)])
def test_the_queue_is_filling_up(unbound, user, full):
    """At once, and only this one says so."""
    got = unbound(10, 0, user=user)
    assert keys(got) == ({"queue": ("warning", 1)} if full else {})
    if full:
        assert "513 of 1024" in got.problems[0].detail["en"]


def test_the_own_questions_of_unbound_take_no_place(unbound, look, machine):
    """requestlist.current.all has them, and they do not count for the
    limit."""
    machine.say("unbound-control stats_noreset", STATS.format(
        q=9, n=0, all=900, user=20, up=9, more=""))
    got = checks.unbound_stats(look)
    assert got.problems == [] and "900" in got.details[1]["en"]


@pytest.mark.parametrize("answer", [
    ("", 1), ("error unknown option num-threads", 0), ("", 0)])
def test_without_the_capacity_nothing_is_guessed(unbound, machine, answer):
    out, rc = answer
    machine.say("unbound-control get_option num-threads", out, rc=rc)
    got = unbound(10, 0, user=5000)
    assert got.problems == []
    assert any("capacity of the queue: not known" in d["en"]
               for d in got.details if isinstance(d, dict))


def test_the_counters_of_its_own_are_shown(unbound):
    """unbound 1.23 counts the late ones apart."""
    more = "total.num.queries_discard_timeout={}\n" \
        "total.num.queries_wait_limit=0\n"
    unbound(0, 0, more=more.format(10))
    unbound(5_000, 0, more=more.format(20))
    got = unbound(10_000, 200, more=more.format(52))
    assert "num.queries_discard_timeout: 42 more in 10 minutes" in [
        d["en"] for d in got.details if isinstance(d, dict)]
    assert "on their own here" in got.problems[0].detail["en"]


def test_unbound_that_does_not_answer_keeps_what_was_counted(
        look, machine, unbound):
    unbound(0, 0)
    before = look.previous
    machine.say("unbound-control stats_noreset", "", rc=1, err="refused")
    got = checks.unbound_stats(look)
    assert got.level == "unknown" and got.data == before
    machine.say("unbound-control stats_noreset", "nonsense")
    assert checks.unbound_stats(look).data == before


# --------------------------------------------------------------------------
# exit addresses
# --------------------------------------------------------------------------

def exits(machine, ipify="198.51.100.1", icanhazip="198.51.100.1",
          google="198.51.100.2"):
    curl = "curl -q -4 -s -m 8 --max-filesize 1000 https://"
    machine.say(curl + "api.ipify.org", ipify)
    machine.say(curl + "icanhazip.com", icanhazip + "\n")
    machine.say(curl + "ifconfig.me/ip", google)


def test_both_exit_addresses_are_remembered(look, machine):
    exits(machine)
    got = checks.exit_ips(look)
    assert got.problems == []
    assert (got.data["public"], got.data["google"]) == ("198.51.100.1",
                                                        "198.51.100.2")


def test_the_second_site_stands_in_for_the_first(look, machine):
    exits(machine, ipify="<html>busy</html>")
    assert checks.exit_ips(look).data["public"] == "198.51.100.1"


def test_no_answer_from_both_points_to_the_tunnel(look, machine):
    exits(machine, ipify="", icanhazip="")
    look.previous = {"public": "198.51.100.1", "google": "198.51.100.2"}
    got = checks.exit_ips(look)
    assert keys(got) == {"tunnel": ("critical", 1)}
    assert got.data["public"] == "198.51.100.1"       # to compare with later


def test_a_silent_google_site_alone_is_no_event(look, machine):
    exits(machine, google="")
    assert keys(checks.exit_ips(look)) == {"google": ("warning", 0)}


def exits_in_turn(look, machine, *google, step=3 * 3600):
    """One look after the other, each with what the one before knew."""
    for i, ip in enumerate(google):
        exits(machine, google=ip)
        look.now = NOW + i * step
        got = checks.exit_ips(look)
        look.previous = json.loads(json.dumps(got.data))
    return got


A, B, C = "198.51.100.2", "198.51.100.3", "198.51.100.4"
NOW = 1_790_000_000


def test_an_exit_address_that_is_back_is_no_problem_any_more(look, machine):
    got = exits_in_turn(look, machine, A, B)
    assert keys(got) == {f"google:{B}": ("warning", 1)}
    got = exits_in_turn(look, machine, A, B, A)
    assert got.problems == []
    a, z = (i18n.at(NOW + h * 3600, "%Y-%m-%d %H:%M") for h in (3, 6))
    for lang, t0, t1 in (("en", a["en"], z["en"]), ("fa", a["fa"], z["fa"])):
        said, = [d[lang] for d in got.details if t0 in d[lang]]
        assert t1 in said and said.index(B) < said.index(A)
    # A day later it is not said any more, and another change is one.
    got = exits_in_turn(look, machine, A, B, A, *[A] * 8)
    assert got.problems == [] and not got.data["back"]
    got = exits_in_turn(look, machine, A, B, A, B)
    assert keys(got) == {f"google:{B}": ("warning", 1)}


def test_a_new_exit_address_stays_a_change(look, machine):
    got = exits_in_turn(look, machine, A, B, C)
    assert keys(got) == {f"google:{C}": ("warning", 1)}
    assert keys(exits_in_turn(look, machine, A, B, C, B)) == {
        f"google:{B}": ("warning", 1)}          # not what it was at first
    assert exits_in_turn(look, machine, A, B, C, A).problems == []
    # What has been so for a day is what it is: to leave it is a change.
    got = exits_in_turn(look, machine, A, B, *[B] * 8, A)
    assert keys(got) == {f"google:{A}": ("warning", 1)}


# --------------------------------------------------------------------------
# sniproxy's error logs
# --------------------------------------------------------------------------

CONF = "user daemon\nerror_log {{\n    filename {path}\n    priority notice\n}}\n"
LINES = {
    "origin": "192.0.2.9:1 recv(server): Connection refused, closing",
    "late": "192.0.2.9:1 recv(server): Connection timed out, closing",
    "client": "192.0.2.9:1 recv(client): Connection reset by peer, closing",
    "no_name": "Request from 192.0.2.9:1 did not include a hostname",
    "harmless": "waitpid: No child processes",
    "other": "something nobody has seen before",
}


@pytest.fixture
def error_log(look, deployment):
    path = deployment.logs / "other-name.log"
    path.write_text("".join(f"2026-01-01 00:00:00 {LINES['origin']}\n"
                            for _ in range(500)))
    with open(look.cfg.sniproxy_conf, "w", encoding="utf-8") as fh:
        fh.write(CONF.format(path=path))

    def write(**counts):
        with open(path, "a", encoding="utf-8") as fh:
            for kind, n in counts.items():
                fh.write(f"2026-01-01 00:00:00 {LINES[kind]}\n" * n)
        look.now += 300
    return write


def test_the_error_log_is_found_through_the_config(deployment):
    conf = deployment.root / "sniproxy.conf"
    conf.write_text("# error_log { filename /wrong }\n"
                    "access_log { filename /var/log/a.log }\n"
                    "error_log {\n  filename /var/log/b.log # here\n}\n")
    assert checks.error_log_path(str(conf)) == "/var/log/b.log"
    conf.write_text("error_log { syslog daemon }\n")
    assert checks.error_log_path(str(conf)) == ""
    assert checks.error_log_path(str(conf) + ".gone") is None


def test_errors_are_counted_by_kind_and_old_lines_never(look, error_log):
    assert checks.sniproxy_errors(look).level == "idle"     # starts here
    error_log(origin=2, late=1, client=400, no_name=5, harmless=50, other=1)
    got = checks.sniproxy_errors(look)
    assert got.problems == []
    assert [d["en"].split(":")[1].strip() for d in got.details[:4]] == [
        "3 in 5 min", "400 in 5 min", "5 in 5 min", "1 in 5 min"]


def test_what_is_behind_something_else(look, error_log, deployment):
    """The most frequent ones, without an address or a name of a client."""
    checks.sniproxy_errors(look)
    path = deployment.logs / "other-name.log"
    with open(path, "a", encoding="utf-8") as fh:
        for i in range(9):
            fh.write(f"2026-01-01 00:00:0{i} 192.0.2.{i}:40{i} Unable to "
                     f"parse request \"GET /{i}\"\n")
        for i in range(4):
            fh.write("2026-01-01 00:00:00 Failed to resolve "
                     f"p{i}.player.example for [2001:db8::{i}]:443\n")
        fh.write("2026-01-01 00:00:00 accept failed for fe80::abcd\n" * 2
                 + "2026-01-01 00:00:00 once\n")
    look.now += 300
    got = checks.sniproxy_errors(look)
    assert "16 in 5 min" in got.details[0]["en"]
    assert got.details[1:] == [
        "sniproxy: 9x Unable to parse request *",
        "sniproxy: 4x Failed to resolve * for *",
        "sniproxy: 2x accept failed for *"]
    # They leave with the five minutes that they are of.
    look.now += 300
    checks.sniproxy_errors(look)
    look.now += 300
    assert checks.sniproxy_errors(look).details == []


def test_many_destination_errors_warn_the_second_time(look, error_log):
    checks.sniproxy_errors(look)
    error_log(origin=60, late=60)
    assert keys(checks.sniproxy_errors(look)) == {
        "origin:sniproxy": ("warning", 2)}


def test_a_run_a_minute_later_still_judges_five_minutes(look, error_log):
    checks.sniproxy_errors(look)
    error_log(client=1)
    checks.sniproxy_errors(look)
    error_log(origin=30)
    look.now -= 240                         # "check now", a minute later
    got = checks.sniproxy_errors(look)
    assert got.problems == []               # 30 in 6 minutes, not 150 in 5
    assert "in 6 min" in got.details[0]["en"]


# --------------------------------------------------------------------------
# resources, kernel, logs
# --------------------------------------------------------------------------

@pytest.mark.parametrize("percent,expected", [
    (89.9, {}), (90, {"memory": ("warning", 2)}),
    (97, {"memory": ("critical", 2)})])
def test_memory_limits(look, monkeypatch, percent, expected):
    monkeypatch.setattr(resources, "memory", lambda: {
        "percent": percent, "used": 1, "total": 2})
    monkeypatch.setattr(resources, "disks", lambda: [])
    monkeypatch.setattr(resources, "conntrack", lambda: None)
    assert keys(checks.server(look)) == expected


def test_a_full_disk_and_connection_table(look, monkeypatch):
    monkeypatch.setattr(resources, "memory", lambda: {
        "percent": None, "used": None, "total": None})
    monkeypatch.setattr(resources, "disks", lambda: [
        {"path": "/var/log", "percent": 98, "used": 98, "size": 100}])
    monkeypatch.setattr(resources, "conntrack", lambda: {
        "percent": 80, "count": 8, "max": 10})
    assert keys(checks.server(look)) == {
        "disk:/var/log": ("critical", 1), "conntrack": ("warning", 2)}


def test_the_kernel_log_is_searched_for_two_things(look, machine):
    machine.say("journalctl -q -k", rc=1)                   # nothing matched
    assert checks.kernel(look).problems == []
    machine.say("journalctl -q -k",
                "x kernel: Out of memory: Killed process 1 (a)\n"
                "x kernel: nf_conntrack: nf_conntrack: table full, dropping\n")
    assert set(keys(checks.kernel(look))) == {"oom", "conntrack"}


def test_a_filter_that_journalctl_does_not_know_is_not_all_clear(
        look, machine):
    machine.say("journalctl -q -k", rc=2, err="unrecognized option")
    assert checks.kernel(look).level == "unknown"


def test_a_journal_that_cannot_be_read_is_not_all_clear(look, machine):
    machine.say("journalctl -q -k", rc=1, err="Failed to open the journal")
    assert checks.kernel(look).level == "unknown"


def test_the_growth_of_the_logs_is_per_hour(look, machine):
    machine.say("du", f"{1000 * 1024}\t/var/log\n")
    look.previous = {"mb": 0.0, "at": look.now - 4 * 3600}
    assert checks.logs(look).problems == []                 # 250 an hour
    look.previous = {"mb": 0.0, "at": look.now - 3600}
    assert keys(checks.logs(look)) == {"growth": ("warning", 1)}


def test_a_look_a_minute_later_does_not_invent_growth(look, machine):
    machine.say("du", f"{1000 * 1024}\t/var/log\n")
    look.previous = {"mb": 990.0, "at": look.now - 60}
    got = checks.logs(look)
    assert got.problems == [] and got.data == look.previous


@pytest.fixture
def journal(look, machine):
    """What dnsdist and unbound have logged: (minutes ago, line)."""
    def say(*lines):
        machine.say("journalctl -q --no-pager -o short-unix", "".join(
            f"{look.now - 60 * ago:.6f} host unbound[7]: {line}\n"
            for ago, line in sorted(lines, reverse=True)))
        return checks.warnings(look)
    return say


def servfail(name, kind="A"):
    return (f"[7:0] error: SERVFAIL <{name}. {kind} IN>: all the configured "
            "stub or forward servers failed, at zone .")


def test_only_a_warning_that_keeps_coming_is_reported(journal):
    def down(times):
        return journal(*[(n, f"Marking downstream 192.0.2.{n} as 'down'")
                         for n in range(times)])
    assert down(19).problems == []
    assert keys(down(20)) == {"repeated": ("warning", 1)}


def test_a_warning_from_before_this_hour_does_not_count(journal):
    """The journal is read a little further back, for the SERVFAILs."""
    assert journal(*[(50 + n, "down") for n in range(20)]).problems == []


def test_ten_minutes_that_began_before_the_hour_are_read(
        journal, look, machine):
    """A failure over the turn of two hours is in one of the two readings."""
    journal()
    call, = machine.calls
    since = call[call.index("--since") + 1]
    assert since == f"@{int(look.now - 3600 - 600)}"


def test_scattered_servfails_for_type65_and_ptr_are_ignored(journal):
    got = journal(*[(n % 9, servfail(name, kind)) for n in range(50)
                    for name, kind in ((f"a{n}.example", "TYPE65"),
                                       (f"b{n}.example", "HTTPS"),
                                       (f"{n}.2.0.192.in-addr.arpa", "PTR"))])
    assert got.problems == [] and got.details == []
    assert "0 warnings" in got.summary["en"]


def test_one_dead_domain_is_information(journal):
    """One client that asks for thirty names of it, all the time."""
    got = journal(*[(n / 10, servfail(f"_ldap._tcp.dc{n}.corp.example"))
                    for n in range(30)] + [(3, servfail("wpad"))] * 4)
    assert got.problems == [] and got.details[0]["en"].startswith(
        "SERVFAIL (a name that could not be resolved): 34 times, of 2 ")
    assert got.details[1] == "30x corp.example"
    assert got.details[2]["en"] == "4x names of one word"


@pytest.mark.parametrize("domains, every, warns", [
    (10, 1.0, True),            # within nine minutes
    (9, 1.0, False),
    (10, 6.0, False)])          # over an hour
def test_many_domains_at_once_are_a_warning(journal, domains, every, warns):
    got = journal(*[(2 + n * every, servfail(f"www.a{n}.example"))
                    for n in range(domains)])
    assert keys(got) == ({"servfail": ("warning", 1)} if warns else {})
    if warns:
        assert "10 different domains" in got.problems[0].detail["en"]
        assert "tunnel" in got.problems[0].detail["en"]
        assert "a3.example" not in got.problems[0].detail["en"]


@pytest.mark.parametrize("ago, warns", [(0, True), (45, True), (56, True),
                                        (61, False)])
def test_any_ten_minutes_since_the_last_look_count(journal, ago, warns):
    """Also those that began before it. Not those that it has seen whole."""
    got = journal(*[(ago + n, servfail(f"a{n}.example")) for n in range(10)])
    assert bool(got.problems) is warns


@pytest.mark.parametrize("names", [
    [f"a{n}.shop.co.uk" for n in range(12)],
    [f"h{n}.corp.com.tr" for n in range(12)],
    [f"HOST{n}.Corp.Example" for n in range(12)],
    [f"printer{n}" for n in range(12)]])
def test_names_of_one_domain_are_one(journal, names):
    assert journal(*[(1, servfail(n)) for n in names]).problems == []


def test_different_domains_under_one_ending_are_different(journal):
    assert set(keys(journal(*[(1, servfail(f"www.shop{n}.co.uk"))
                              for n in range(10)]))) == {"servfail"}


def test_the_limits_come_from_the_config(look, journal, unbound):
    cfg = look.cfg
    cfg.health_servfail_domains, cfg.health_servfail_minutes = 3, 2
    assert journal((1, servfail("a.example")), (2, servfail("b.example")),
                   (3, servfail("c.example"))).problems
    assert not journal((1, servfail("a.example")), (2, servfail("b.example")),
                       (3.1, servfail("c.example"))).problems
    cfg.health_unbound_late_percent, cfg.health_unbound_late_min = 5, 10
    cfg.health_unbound_queue_percent = 1
    look.previous = {}
    unbound(0, 0)
    unbound(100, 6)
    assert set(keys(unbound(200, 12, user=11))) == {"late", "queue"}


@pytest.mark.parametrize("line, good", [
    ("unbound_late_percent = 0", False), ("unbound_late_percent = 100", True),
    ("unbound_late_percent = 101", False), ("unbound_late_min = 0", False),
    ("unbound_late_min = 1", True), ("unbound_queue_percent = 0", False),
    ("unbound_queue_percent = 101", False),
    ("unbound_queue_percent = 75.5", True), ("servfail_domains = 1", False),
    ("servfail_domains = 2", True), ("servfail_minutes = 61", False),
    ("servfail_minutes = 60", True), ("servfail_minutes = ten", False)])
def test_the_new_limits_have_bounds(deployment, line, good):
    with open(deployment.config, encoding="utf-8") as fh:
        text = fh.read()
    assert "[health]\n" in text
    with open(deployment.config, "w", encoding="utf-8") as fh:
        fh.write(text.replace("[health]\n", f"[health]\n{line}\n"))
    if good:
        load(deployment.config)
        return
    with pytest.raises(ConfigError, match=line.split()[0]):
        load(deployment.config)


def test_without_them_the_config_works_as_before(hcfg):
    assert (hcfg.health_unbound_late_percent, hcfg.health_unbound_late_min,
            hcfg.health_unbound_queue_percent, hcfg.health_servfail_domains,
            hcfg.health_servfail_minutes) == (0.5, 100, 50, 10, 10)


# --------------------------------------------------------------------------
# the rules of the health center itself
# --------------------------------------------------------------------------

@pytest.fixture
def center(hcfg, machine, dns_says, monkeypatch, deployment):
    """A healthy server, ready to be broken."""
    monkeypatch.setattr(resources, "disks", lambda: [])
    monkeypatch.setattr(resources, "memory", lambda: {
        "percent": 10, "used": 1, "total": 10, "swap_total": 0,
        "swap_percent": None})
    monkeypatch.setattr(resources, "conntrack", lambda: None)
    exits(machine)
    machine.say(CHECK, "OK\n")
    machine.say("du", "1\t/var/log\n")
    machine.say("unbound-control stats_noreset", STATS.format(
        q=100, n=0, all=1, user=1, up=1000, more=""))
    machine.say("unbound-control get_option num-queries-per-thread", "512\n")
    machine.say("unbound-control get_option num-threads", "2\n")
    store = Store(str(deployment.root / "health.db"))
    c = HealthCenter(hcfg, store, resources.Sampler(store))
    monkeypatch.setattr(c.commands, "run", machine.run)
    yield c
    store.close()


def ids(center) -> set[str]:
    return {f.fingerprint for f in center.findings()}


def test_a_changed_unbound_file_runs_its_check_at_once(center):
    """A fix is seen in seconds, not at the next hourly run."""
    assert center.run()
    ran = []
    one = center._one
    center._one = lambda c: (ran.append(c.id), one(c))
    assert center.poll() is False and ran == []
    path = os.path.join(center.cfg.unbound_dir, "10-smartdns.conf")
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
    assert center.poll() is True and ran == ["unbound"]
    assert center.poll() is False and ran == ["unbound"]
    # a new file in the folder counts too
    with open(os.path.join(center.cfg.unbound_dir, "99-new.conf"), "w",
              encoding="utf-8") as fh:
        fh.write("server:\n  serve-expired-client-timeout: 1\n")
    os.utime(center.cfg.unbound_dir, ns=(st.st_atime_ns,
                                        st.st_mtime_ns + 2 * 10**9))
    assert center.poll() is True and ran == ["unbound", "unbound"]
    assert "health:unbound" in ids(center)


def test_a_healthy_server_has_no_findings(center):
    assert center.run() is True
    levels = {r["id"]: r["level"] for r in center.current()}
    assert set(levels.values()) <= {"ok", "idle"}, levels
    assert center.findings() == []


def test_the_history_says_which_address_it_was_for_a_while(center, machine):
    """The event ends when the address is back, and says what it was about;
    one that ends for another reason keeps its own words."""
    def look(**by):
        exits(machine, **by)
        assert center.run()
        alerts.reconcile(center.store, center.findings(),
                         words=center.last_words)
        return center.store.recent_events(10)
    assert look() == []
    ev, = look(google=B)
    assert ev["resolved_at"] is None and "changed from" in ev["detail_en"]
    ev, = look()
    assert ev["resolved_at"] and f"was {B} from " in ev["detail_en"]
    assert A in ev["detail_fa"] and "مثل قبل" in ev["detail_fa"]
    assert center.exits()["google"] == A
    # Another problem of the same check, within the same day.
    look(ipify="", icanhazip="")
    ev = look()[0]
    assert ev["resolved_at"] and "tunnel" in ev["detail_en"]


# What may be started, and with what. Anything else would be a change.
READS = re.compile(r"""
    systemctl\ (show|list-unit-files)\ .*
  | journalctl\ -q\ .*
  | unbound-control\ (stats_noreset|list_forwards|get_option\ [a-z-]+)
  | setup-udp-relay\.sh\ --check
  | curl\ -q\ -4\ -s\ -m\ 8\ .*
  | du\ -sxk\ /var/log
""", re.X)


@pytest.mark.parametrize("broken", [False, True])
def test_nothing_but_reading_commands_is_ever_started(
        center, machine, dns_says, broken):
    if broken:
        machine.units = dict.fromkeys(checks.UNITS, "failed/failed")
        dns_says[None] = (None, [])
        machine.say(CHECK, "WRONG", rc=1)
        machine.timers = {"provider-downloads": "enabled"}
    center.cfg.health_role = "dns-psn-direct"
    center.names = SimpleNamespace(on=lambda: True, health=lambda: {
        "since": time.time(), "ok": None if broken else time.time(),
        "ips": 3, "apart": 0.0})
    center.games = lambda: [{
        "key": "a", "id": "a", "label": "Login", "group": "racer",
        "state": "waiting", "ms": None}]
    center.telegram = lambda: {
        "last_ok": None, "waiting": 2 if broken else 0, "why": None,
        "since": 1.0 if broken else None, "gone": int(broken), "moved": {},
        "refused": [], "where": []}
    checks_run = center.checks()
    assert len(checks_run) == len(checks.CHECKS)
    center.run()
    for call in machine.calls:
        assert READS.fullmatch(" ".join(call)), call
    assert len(machine.calls) > 8


def test_no_fix_restarts_unbound_or_resets_its_counters(center, machine,
                                                        dns_says):
    machine.units = dict.fromkeys(checks.UNITS, "failed/failed")
    dns_says[None] = (None, [])
    center.run()
    fixes = " ".join(f for c in center.view()["checks"] for f in c["fixes"])
    assert "systemctl start unbound dnsdist" in fixes
    assert not re.search(r"restart unbound|restart dnsdist|control stats\b"
                         r"|flush", fixes)


def test_a_stopped_service_is_an_event_after_one_run(center, machine):
    machine.units["unbound"] = "failed/failed"
    center.run()
    assert ids(center) == {"health:services"}


def test_a_check_is_one_problem_however_much_it_finds(center):
    """A real server had four deviations and showed four problems."""
    unbound = center.cfg.unbound_dir
    os.unlink(os.path.join(unbound, center.cfg.health_quad9_file))
    with open(os.path.join(unbound, "10-smartdns.conf"), "w",
              encoding="utf-8") as fh:
        fh.write("forward-zone:\n  name: .\n  forward-addr: 8.8.8.8\n")
    center.run()
    found, = center.findings()
    assert (found.fingerprint, found.severity, found.subject) == (
        "health:unbound", "warning", "unbound")
    assert [p["key"] for p in found.parts] == [
        "forwarders", "google", "quad9", "timeout"]
    for part in found.parts:            # for a list, and for one short line
        assert part["detail"]["en"] in found.detail["en"]
        assert 0 < len(part["short"]["en"]) < 40 and part["short"]["fa"]
    shown = next(c for c in center.view()["checks"] if c["id"] == "unbound")
    assert len(shown["problems"]) == 4

    state = AppState(center.cfg)
    state.health = center
    both = health.assess(state._findings({}, {"conns": 0, "rate": 0}),
                         {}, "sniproxy")
    state._alerts_once({})
    events = state.store.open_events()
    state.store.close()
    assert health.verdict(both)["problems"] == ["health:unbound"]
    assert [e["fingerprint"] for e in events] == ["health:unbound"]
    assert len(events[0]["parts"]) == 4


def test_check_now_is_not_lost_to_a_run_that_just_began(center):
    """The button was pressed; a scheduled run took the lock a moment later.
    The pressed one waits for it instead of doing nothing."""
    center._taken.acquire()
    threading.Timer(0.3, center._taken.release).start()
    assert center.run([], wait=5) is True
    with pytest.raises(Busy):              # and while one runs, it says so
        center._taken.acquire()
        try:
            center.start_manual()
        finally:
            center._taken.release()


def test_times_in_messages_name_their_zone(look, machine, monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    machine.starts("dnsdist", 60)
    r = checks.services(look)
    p = next(p for p in r.problems if p.key == "dnsdist_restart")
    assert re.search(r"last at \d\d:\d\d UTC\.", p.detail["en"])
    assert re.search("\u2066[۰-۹]{2}:[۰-۹]{2} UTC\u2069", p.detail["fa"])


def test_with_alerts_off_what_was_open_still_closes(center, machine):
    """Turned off after something was found: it must not stay open for ever
    in the Events panel and the strip."""
    machine.units["unbound"] = "failed/failed"
    center.run()
    state = AppState(center.cfg)
    state.health = center
    state._alerts_once({})
    center.cfg.alerts_enabled = False
    machine.units["unbound"] = "active/running"
    center.run()
    state._close_only({})
    left = state.store.open_events()
    machine.units["sniproxy"] = "failed/failed"
    center.run()
    state._close_only({})
    opened = state.store.open_events()
    state.store.close()
    assert left == [] and opened == []


def test_a_check_is_as_bad_as_the_worst_thing_it_found(center, machine):
    machine.units["sniproxy"] = "failed/failed"
    machine.starts("dnsdist", 60)
    center.run()
    found, = center.findings()
    assert found.severity == "critical"
    assert sorted(p["severity"] for p in found.parts) == [
        "critical", "warning"]


@pytest.mark.parametrize("break_it,event", [
    (lambda m, d: m.say(CHECK, "WRONG a", rc=1), "health:relay"),
    (lambda m, d: d.update({None: (None, [])}), "health:dns"),
])
def test_a_failed_query_or_relay_check_needs_two_in_a_row(
        center, machine, dns_says, break_it, event):
    fine = dict(machine.outputs), dict(dns_says)

    def repair():
        machine.outputs.update(fine[0])
        dns_says.update(fine[1])
    break_it(machine, dns_says)
    center.run()
    assert ids(center) == set()
    shown = {c["id"]: c for c in center.view()["checks"]}
    assert shown[event.split(":")[1]]["waiting"] is True
    repair()
    center.run()                            # the row is broken
    break_it(machine, dns_says)
    center.run()
    assert ids(center) == set()
    center.run()
    assert ids(center) == {event}
    repair()
    center.run()
    assert ids(center) == set()


def test_two_failures_with_a_long_break_between_are_not_in_a_row(
        center, machine):
    machine.say(CHECK, "WRONG a", rc=1)
    center.run()
    center.results["relay"]["ran_at"] -= 86400
    center.run()
    assert ids(center) == set()


def test_a_changed_exit_address_is_told_once_until_it_changes_again(
        center, machine):
    from smartdns_dash import alerts
    sent = []

    class Phone(alerts.Notifier):
        name = "phone"

        def enabled(self):
            return True

        def send(self, event, lang="en"):
            assert event["fingerprint"] == "health:exit"
            sent.append(event["detail_en"].split(" to ")[1].split()[0])
            return True
    phone = Phone()

    def round_():
        center.run()
        alerts.reconcile(center.store, center.findings())
        alerts.dispatch(center.store, [phone])
    round_()
    assert sent == []
    exits(machine, ipify="198.51.100.9")
    for _ in range(3):
        round_()
    assert sent == ["198.51.100.9"]
    exits(machine, ipify="198.51.100.10")
    round_()
    round_()
    assert sent == ["198.51.100.9", "198.51.100.10"]


def test_a_second_run_is_dropped_while_one_is_going(center, machine,
                                                    monkeypatch):
    inside, go_on = threading.Event(), threading.Event()
    monkeypatch.setattr(center, "_one",
                        lambda check: (inside.set(), go_on.wait(5)))
    t = threading.Thread(target=center.run, args=(checks.CHECKS[:1],))
    t.start()
    assert inside.wait(5)
    assert center.run() is False
    with pytest.raises(Busy):
        center.start_manual()
    go_on.set()
    t.join(5)
    assert center.run(checks.CHECKS[:1]) is True


@linux
def test_another_process_with_the_lock_makes_a_run_skip(center, machine):
    import fcntl
    os.makedirs(os.path.dirname(center.cfg.health_lock), exist_ok=True)
    with open(center.cfg.health_lock, "w", encoding="ascii") as other:
        # Even a shared lock: a run wants the file for itself.
        fcntl.flock(other, fcntl.LOCK_SH)
        assert center.run() is False
        assert machine.calls == []
    assert center.run() is True


def test_a_stop_of_the_service_ends_a_round_at_the_next_question(
        center, monkeypatch):
    asked = []

    def ask(name, servers):
        asked.append(name)
        center.stop()                       # while this one is under way
        return {"rcode": None, "addresses": []}
    monkeypatch.setattr(dd, "ask", ask)
    assert center.run() is False
    assert len(asked) == 1
    assert "dns" not in center.results      # nothing false is remembered


def test_a_check_that_crashes_does_not_stop_the_others(center, monkeypatch):
    def broken(look):
        raise RuntimeError("bug")
    monkeypatch.setattr(center, "checks", lambda: [
        checks.Check("dns", broken, "fast"), checks.CHECKS[0]])
    center.run()
    assert center.results["dns"]["level"] == "unknown"
    assert center.results["services"]["level"] == "ok"


def test_results_and_rows_of_failures_outlive_a_restart(center, machine):
    machine.say(CHECK, "WRONG a", rc=1)
    center.run()
    again = HealthCenter(center.cfg, center.store, center.sampler)
    again.commands.run = machine.run
    assert again.view()["checks"]
    again.run()
    assert "health:relay" in ids(again)


def test_an_old_result_says_nothing_about_now(center, machine):
    machine.units["unbound"] = "failed/failed"
    center.run()
    for r in center.results.values():
        r["ran_at"] -= 4 * 3600
    # What was found stands until a run can tell: not known is not fixed.
    assert ids(center) == {"health:services"}
    assert {r["level"] for r in center.current()} == {"unknown"}
    assert all(c["problems"] == [] for c in center.view()["checks"])
    assert center.exits() == {"public": None, "google": None}


class Counting(alerts.Notifier):
    name = "counting"

    def __init__(self):
        super().__init__()
        self.sent: list[dict] = []

    def enabled(self):
        return True

    def send(self, event, lang="en"):
        self.sent.append(event)
        return True


def test_a_run_that_cannot_tell_neither_closes_nor_reopens(center, machine):
    """A command that times out once must not close the event and tell
    everybody again at the next run."""
    store, told = center.store, Counting()

    def tick():
        center.run()
        alerts.reconcile(store, center.findings())
        alerts.dispatch(store, [told])
        return [(e["id"], e["resolved_at"]) for e in
                store.recent_events() if e["fingerprint"] == "health:services"]

    machine.units["unbound"] = "failed/failed"
    first = tick()
    assert len(first) == 1 and first[0][1] is None and len(told.sent) == 1
    machine.say("systemctl show", subprocess.TimeoutExpired("systemctl", 20))
    assert tick() == first
    assert center.results["services"]["level"] == "unknown"
    del machine.outputs["systemctl show"]
    assert tick() == first and len(told.sent) == 1
    # It counts on from where it was: the same problem, seen a second time.
    assert center.results["services"]["problems"][0]["seen"] == 2
    machine.units["unbound"] = "active/running"
    assert tick()[0][1] is not None             # a real pass closes it


def test_one_run_of_a_check_is_one_occurrence(center, machine):
    """The status poll looks at the last result every few seconds. An hourly
    check that fails is one occurrence an hour, not one a poll; a run that
    cannot tell, or a result grown too old, is none."""
    store = center.store

    def occurrences(polls=30):
        for _ in range(polls):
            alerts.reconcile(store, center.findings())
        return [e["occurrences"] for e in store.open_events()
                if e["fingerprint"] == "health:services"]

    machine.units["unbound"] = "failed/failed"
    center.run()
    assert occurrences() == [1]
    center.run()
    assert occurrences() == [2]
    machine.say("systemctl show", subprocess.TimeoutExpired("systemctl", 20))
    center.run()
    assert occurrences() == [2]
    del machine.outputs["systemctl show"]
    center.run()
    assert occurrences() == [3]
    for r in center.results.values():
        r["ran_at"] -= 4 * 3600                     # too old to tell
    assert occurrences() == [3]
    # And so after a restart of the dashboard, which reads them back.
    again = HealthCenter(center.cfg, store, center.sampler)
    for _ in range(30):
        alerts.reconcile(store, again.findings())
    assert [e["occurrences"] for e in store.open_events()
            if e["fingerprint"] == "health:services"] == [3]


def test_a_check_that_never_can_tell_is_an_event_of_its_own(center, machine):
    machine.say("systemctl show", subprocess.TimeoutExpired("systemctl", 20))
    for _ in range(healthcenter.UNKNOWN_RUNS):
        assert "health:services:unknown" not in ids(center)
        center.run()
    got = next(f for f in center.findings()
               if f.fingerprint == "health:services:unknown")
    assert got.severity == "info" and "3 times in a row" in got.detail["en"]
    del machine.outputs["systemctl show"]
    center.run()
    assert "health:services:unknown" not in ids(center)


def test_no_secret_gets_into_a_result(center, machine, deployment):
    """It comes from a script or a journal that quotes one."""
    env = deployment.root / "etc" / "smartdns.env"
    env.write_text("SMARTDNS_DNSDIST_KEY=c2VjcmV0LWtleQ==\n"
                   "SMARTDNS_DNSDIST_WEB_PASSWORD='hunter2 hunter2'\n")
    machine.say(CHECK, "WRONG setKey(c2VjcmV0LWtleQ==) hunter2 hunter2 "
                + center.cfg.secret_key, rc=1)
    center.run()
    everything = json.dumps([center.view(), center.brief(),
                             center.store.saved_checks()])
    assert "WRONG setKey(***) *** ***" in everything
    for secret in ("c2VjcmV0", "hunter2", center.cfg.secret_key):
        assert secret not in everything


# --------------------------------------------------------------------------
# the schedule
# --------------------------------------------------------------------------

def due(center, at) -> set[str]:
    return {c.every for c in center.due(at)}


def test_five_minutes_ten_minutes_and_an_hour(center):
    t = 1_000_000.0
    assert due(center, t) == set()
    assert due(center, t + 30) == {"fast", "relay", "slow"}
    runs = {at: due(center, t + 30 + at * 60) for at in range(1, 61)}
    assert [at for at, d in runs.items() if "fast" in d] == list(
        range(5, 61, 5))
    assert [at for at, d in runs.items() if "relay" in d] == list(
        range(10, 61, 10))
    assert [at for at, d in runs.items() if "slow" in d] == [60]


def test_missed_rounds_are_not_made_up_for(center):
    t = 1_000_000.0
    due(center, t)
    due(center, t + 30)
    assert "fast" in due(center, t + 30 + 1000)     # three rounds late
    assert due(center, t + 30 + 1001) == set()
    assert "fast" in due(center, t + 30 + 1200)     # back in step


def test_a_restart_does_not_repeat_the_hourly_checks(center):
    center.run()
    again = HealthCenter(center.cfg, center.store, center.sampler)
    now = time.time()
    assert due(again, now) == set()
    assert due(again, now + 60) == set()
    assert due(again, now + 301) == {"fast"}


def test_after_an_update_everything_is_looked_at_again(center):
    """The old results are in the words of the old version."""
    center.run()
    for r in center.results.values():
        r["by"] = "1.5.0"
        for p in r["problems"]:
            del p["short"]                  # it had none
        center.store.save_check(r["id"], r["ran_at"], json.dumps(r))
    again = HealthCenter(center.cfg, center.store, center.sampler)
    assert due(again, time.time()) == set()
    assert due(again, time.time() + 31) == {"fast", "relay", "slow"}


def test_a_result_of_the_version_before_can_still_be_shown(center, machine):
    machine.units["unbound"] = "failed/failed"
    center.run()
    for p in center.results["services"]["problems"]:
        del p["short"]
    found, = center.findings()
    assert found.parts[0]["short"]["en"] == "unbound"
    assert center.view()["checks"]


def test_check_now_works_once_a_minute_for_everybody_together(center):
    center.start_manual()
    with pytest.raises(Busy) as e:
        center.start_manual()
    assert "seconds" in e.value.msg["en"]
    center._manual_at -= healthcenter.MANUAL_S
    center.start_manual()


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

@linux
def test_commands_run_at_the_lowest_priority():
    out = Quiet().run(["sh", "-c", "nice; ionice -p $$ 2>/dev/null || "
                                   "echo idle"], timeout=10).stdout.split()
    assert out == ["19", "idle"]


@linux
def test_a_command_that_takes_too_long_ends_with_all_its_children(tmp_path):
    """Each of them holds the writing end of a pipe, which says when the
    last one is gone; by themselves they would be there for ten minutes."""
    for timeout in (0.5, 5, 50):        # until it was up in time to be ended
        started = tmp_path / f"started-{timeout}"
        r, w = os.pipe()
        try:
            with pytest.raises(subprocess.TimeoutExpired):
                Quiet().run(["sh", "-c", f"sleep 600 & (sleep 600; true) & "
                             f"touch {started}; wait"],
                            timeout=timeout, pass_fds=(w,))
        finally:
            os.close(w)
        with os.fdopen(r, "rb") as end:
            ended, _, _ = select.select([end], [], [], 20)
            assert ended and end.read() == b""
        if started.exists():
            return
    pytest.fail("the command never got to start its children")


@linux
def test_a_shutdown_does_not_wait_for_a_command():
    """The command would take ten minutes. Waited for, it would be a
    TimeoutExpired, not a Stopped."""
    quiet = Quiet()

    def stop_it_once_it_runs():
        while quiet._proc is None:
            time.sleep(0.01)
        quiet.stop()
    threading.Thread(target=stop_it_once_it_runs, daemon=True).start()
    with pytest.raises(Stopped):
        quiet.run(["sleep", "600"], timeout=60)
    with pytest.raises(Stopped):                # nor is a new one started
        quiet.run(["true"], timeout=60)


@linux
def test_a_child_that_left_the_group_cannot_hang_the_checks(tmp_path):
    """It keeps the output open after the group was killed: waiting for the
    end of the output would wait for ever, and no check would run again.
    So it is still there when the check has long been given up."""
    pid = tmp_path / "pid"
    with pytest.raises(subprocess.TimeoutExpired):
        Quiet().run(["sh", "-c", f"setsid sh -c 'echo $$ > {pid}.new; mv "
                     f"{pid}.new {pid}; exec sleep 40' & "
                     f"while [ ! -e {pid} ]; do sleep 0.05; done; sleep 40"],
                    timeout=2)
    left = int(pid.read_text())
    os.kill(left, 0)                    # raises if it is gone
    os.kill(left, signal.SIGKILL)


@linux
def test_a_program_that_is_not_there_is_named():
    with pytest.raises(FileNotFoundError, match="no-such-program"):
        Quiet().run(["no-such-program"], timeout=5)


# --------------------------------------------------------------------------
# config
# --------------------------------------------------------------------------

def add_health(deployment, text):
    with open(deployment.config, encoding="utf-8") as fh:
        old = fh.read()
    with open(deployment.config, "w", encoding="utf-8") as fh:
        fh.write(old.replace("[health]\n", "[health]\n" + text))
    return load(deployment.config)


def test_expectations_come_from_the_config(deployment):
    c = add_health(deployment, "role = heavy-only\nforwarders = 192.0.2.1\n"
                   "allowed_timers =\nslow_minutes = 0\ndisk_percent = 70\n")
    assert (c.health_role, c.health_forwarders, c.health_allowed_timers,
            c.health_slow_minutes, c.health_disk_percent) == (
                "heavy-only", ["192.0.2.1"], [], 1, 70)


def test_a_role_that_does_not_exist_is_refused(deployment):
    with pytest.raises(ConfigError, match="dns-psn-direct"):
        add_health(deployment, "role = psn\n")


# --------------------------------------------------------------------------
# the web side, and status --json
# --------------------------------------------------------------------------

@pytest.fixture
def started(monkeypatch):
    """Counts the runs, and makes them end at once."""
    runs = []
    monkeypatch.setattr(HealthCenter, "run",
                        lambda self, only=None, wait=0: bool(runs.append(only)) or True)
    return runs


def test_a_viewer_may_check_now_but_not_twice(viewer_client, started,
                                              wait_for):
    c = viewer_client
    assert c.post("/api/health/run").status_code == 403         # no token
    assert c.post("/api/health/run", headers=c.h).status_code == 200
    assert wait_for(lambda: started)
    r = c.post("/api/health/run", headers=c.h)
    assert r.status_code == 429 and "دقیقه" in r.json()["detail"]["fa"]
    assert len(started) == 1
    log = c.app.state.dash.store.audit_log(action="health-check")
    # The request without a token is refused, and so is the second check:
    # both are recorded too.
    assert [(e["actor"], e["outcome"]) for e in log] == [
        ("viewer", "refused"), ("viewer", "ok"), ("viewer", "refused")]


def test_nobody_gets_the_results_without_a_session(anon_client):
    for path in ("/api/health", "/api/resources"):
        assert anon_client.get(path).status_code == 401
    assert anon_client.post("/api/health/run").status_code == 401


def test_only_the_operator_may_change_the_role(client, viewer_client):
    role = {"role": "dns-psn-direct"}
    assert viewer_client.post("/api/settings/health", json=role,
                              headers=viewer_client.h).status_code == 403
    assert client.post("/api/settings/health", json={"role": "boss"},
                       headers=client.h).status_code == 400
    r = client.post("/api/settings/health", json=role, headers=client.h)
    assert r.status_code == 200
    assert client.get("/api/health").json()["role"] == "dns-psn-direct"
    assert load(client.app.state.cfg.path).health_role == "dns-psn-direct"
    log = client.app.state.dash.store.audit_log(action="settings:health")
    assert [e["outcome"] for e in log] == ["applied", "refused"]


def test_status_json_takes_the_results_from_the_service(center, machine,
                                                        monkeypatch):
    machine.units["unbound"] = "failed/failed"
    center.run()
    center.cfg.history_path = center.store.path
    monkeypatch.setattr(HealthCenter, "run",
                        lambda *a: pytest.fail("status ran a check"))
    state = AppState(center.cfg, read_only=True)
    s = state.summary()
    state.store.close()
    assert s["health"]["checks"]["services"]["level"] == "bad"
    assert s["health"]["checks"]["dns"]["level"] == "ok"
    assert "health:services" in s["health"]["problems"]
    assert (s["exit_ip"], s["exit_ip_google"], s["role"]) == (
        "198.51.100.1", "198.51.100.2", "dns")


def test_dns_problems_are_not_repeated_while_dnsdist_is_down(
        center, dns_says, monkeypatch):
    dns_says[None] = (None, [])
    center.run()
    center.run()
    state = AppState(center.cfg)
    state.health = center
    rate = {"conns": 0, "rate": 0}
    down = {"services": [{"unit": "dnsdist", "state": "down"}]}
    both = [{f.fingerprint for f in state._findings(status, rate)}
            for status in ({}, down)]
    state.store.close()
    assert both == [{"health:dns"}, {"service:dnsdist:down"}]


def test_memory_and_disk_sizes_are_written_as_everywhere_in_the_page(
        look, monkeypatch):
    """KB, MB and GB of 1024, one decimal under 10: not GiB."""
    gb = 1 << 30
    monkeypatch.setattr(resources, "memory", lambda: {
        "percent": 40, "used": 3.2 * gb, "total": 16 * gb})
    monkeypatch.setattr(resources, "disks", lambda: [
        {"path": "/", "percent": 50, "used": 512 * (1 << 20), "size": gb}])
    monkeypatch.setattr(resources, "conntrack", lambda: None)
    said = [d["en"] for d in checks.server(look).details]
    assert any("(3.2 GB / 16 GB)" in d for d in said), said
    assert any("(512 MB / 1 GB)" in d for d in said), said
    assert not any("GiB" in d for d in said)
    fa = [d["fa"] for d in checks.server(look).details]
    assert any("\u2066۳٫۲ GB\u2069" in d for d in fa), fa


def test_a_size_is_the_same_as_the_pages():
    from smartdns_dash import i18n
    got = [i18n.size(n)["en"] for n in (0, 1023, 122880, 1468006,
                                         5 * (1 << 30), 12.34 * (1 << 30))]
    assert got == ["0 B", "1023 B", "120 KB", "1.4 MB", "5 GB", "12 GB"]
    assert i18n.size(1468006)["fa"] == "\u2066۱٫۴ MB\u2069"


def test_a_round_that_finds_the_run_taken_runs_right_after(center,
                                                          monkeypatch):
    """The ping check run again on its own held the lock when the round was
    due: the round runs at the next look, not five minutes later."""
    center.run()
    t = [time.time()]
    monkeypatch.setattr(healthcenter.time, "time", lambda: t[0])
    center.due(t[0])                         # the clock begins
    t[0] += 3600                             # a round is due
    ran = []
    one = center._one
    center._one = lambda c: (ran.append(c.id), one(c))
    center._taken.acquire()                  # the ping re-run
    try:
        assert center.poll() is False and ran == []
    finally:
        center._taken.release()
    t[0] += 15                               # the next look
    assert center.poll() is True
    fast = {c.id for c in center.checks() if c.every == "fast"}
    assert fast and fast <= set(ran)
    ran.clear()
    t[0] += 15
    assert center.poll() is False and ran == []   # owed once, not for ever


# --------------------------------------------------------------------------
# a program that was cut off says nothing (1.9.6)
# --------------------------------------------------------------------------

def late(cmd="x"):
    return subprocess.TimeoutExpired(cmd, 5)


def test_a_journal_that_is_late_does_not_end_a_restart(look, machine):
    machine.starts("dnsdist", 60)
    got = checks.services(look)
    assert keys(got) == {"dnsdist_restart": ("warning", 1)}
    machine.say("journalctl -q --no-pager -o json", late())
    look.previous = json.loads(json.dumps(got.data))
    again = checks.services(look)
    assert keys(again) == {"dnsdist_restart": ("warning", 1)}
    # But it is over ten minutes after the restart, whoever is silent.
    look.previous = again.data
    look.now += 600
    assert checks.services(look).problems == []


def test_a_systemctl_that_is_late_is_not_a_stopped_service(look, machine):
    look.previous = {"stopped": [], "starts": [1.0]}
    for why in (late(), OSError(11, "again")):
        machine.say("systemctl show", why)
        got = checks.services(look)
        assert (got.level, got.problems, got.data) == ("unknown", [],
                                                       look.previous)


def test_unbound_gets_a_second_chance_before_its_files_are_judged(
        look, machine, monkeypatch):
    """The files need not say what unbound uses. But an unbound that hangs
    makes its program late as well, so twice is an answer."""
    path = os.path.join(look.cfg.unbound_dir, "10-smartdns.conf")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("server:\n")
    forwards = ". IN forward " + " ".join(look.cfg.health_forwarders) + "\n"
    late_for, asked = [0], []

    def run(cmd, **kw):
        if cmd[0] != "unbound-control":
            return machine.run(cmd, **kw)
        asked.append(cmd)
        if late_for[0]:
            late_for[0] -= 1
            raise late()
        return subprocess.CompletedProcess(
            cmd, 0, "500\n" if "get_option" in cmd else forwards, "")
    look.run = run
    got = checks.unbound_config(look)
    assert (got.problems, got.data["live"]) == ([], True)
    look.previous = got.data
    late_for[0] = 1
    got = checks.unbound_config(look)
    assert (got.problems, got.data["live"]) == ([], True)
    late_for[0] = 9
    got = checks.unbound_config(look)
    assert got.problems and got.data["live"] is False
    # Where it does not answer anyway, it is asked once.
    look.previous, late_for[0] = got.data, 0
    del asked[:]
    machine.say("unbound-control", "", rc=1, err="refused")
    look.run = lambda cmd, **kw: asked.append(cmd) or machine.run(cmd, **kw)
    assert checks.unbound_config(look).problems
    assert len([c for c in asked if c[0] == "unbound-control"]) == 1


CURL = "curl -q -4 -s -m 8 --max-filesize 1000 https://"
IPIFY, ICANHAZ = CURL + "api.ipify.org", CURL + "icanhazip.com"


@pytest.mark.parametrize("first, second, level", [
    (late(), late(), "critical"),               # waits for dead name servers
    (late(), (28, "", ""), "critical"),
    ((6, "", ""), late(), "critical"),
    ((28, "", ""), OSError(11, "again"), "critical"),
    (OSError(11, "again"), (28, "", ""), "critical"),
    (OSError(11, "again"), OSError(11, "again"), "unknown"),
    (late(), (0, "198.51.100.1", ""), ""),
    (OSError(11, "again"), (0, "198.51.100.1", ""), "")])
def test_a_dead_tunnel_is_critical_however_curl_ends(look, machine, first,
                                                     second, level):
    """Only a curl that could not even be started says nothing."""
    exits(machine)
    before = look.previous = checks.exit_ips(look).data
    for line, got in ((IPIFY, first), (ICANHAZ, second)):
        machine.outputs[line] = got if isinstance(got, tuple) else (0, got, "")
    found = checks.exit_ips(look)
    if level == "critical":
        assert keys(found) == {"tunnel": ("critical", 1)}
    else:
        assert (found.level, found.problems) == (level, [])
    assert found.data["public"] == before["public"]


def test_our_own_words_in_the_details_are_persian_too(look, machine, dns_says):
    dns_says["accounts.ea.com"] = (None, [])
    dns_says[None] = (None, [])
    got = checks.dns(look)
    said = {p.key: p.detail for p in got.problems}["spoof"]
    assert "the answer is: no answer." in said["en"]
    assert "no answer" not in said["fa"] and "بی‌جواب" in said["fa"]
    ours = [d for d in got.details if "no answer" in json.dumps(
        d, ensure_ascii=False)]
    assert len(ours) == 6
    assert all("no answer" not in d["fa"] for d in ours)
    # The console's own reason, in this test that there is no key.
    assert any(isinstance(d, dict) and "کلید کنسول" in d["fa"]
               for d in got.details)
    machine.say("curl", "", rc=28)
    for d in checks.exit_ips(look).details:
        assert "no answer" in d["en"] and "no answer" not in d["fa"]
    machine.say("journalctl", late())
    cut_off, = checks.kernel(look).details
    assert "60 seconds" in cut_off["en"] and "۶۰ ثانیه" in cut_off["fa"]
    machine.say("unbound-control stats_noreset", STATS.format(
        q=100, n=0, all=1, user=1, up=1000, more=""))
    said = [d for d in checks.unbound_stats(look).details
            if isinstance(d, dict) and "queries" in d["en"]]
    assert said and all("queries" not in d["fa"] for d in said)


def test_the_reason_of_a_console_is_said_in_both_languages(
        client, monkeypatch):
    state = client.app.state.dash

    def fails(*a, **kw):
        raise dd.NoAnswer({"en": "in time", "fa": "به‌موقع"})
    monkeypatch.setattr(state.console, "run", fails)
    assert state.grepq("198.51.100.20")["error"] == {"en": "in time",
                                                     "fa": "به‌موقع"}
    finding, = alerts.rule_console_unreachable(
        {"dnsdist": {"problem": {"en": "in time", "fa": "به‌موقع"}}})
    assert "unreachable: in time." in finding.detail["en"]
    assert "به‌موقع" in finding.detail["fa"]
    finding, = alerts.rule_console_unreachable(
        {"dnsdist": {"problem": {"en": "refused", "fa": "refused"}}})
    assert "refused" in finding.detail["fa"]


# --------------------------------------------------------------------------
# after an update from 1.12.0
# --------------------------------------------------------------------------

def test_the_open_events_of_1_12_0_close_by_themselves(center, machine):
    """Dropped queries, and one SERVFAIL that came 26 times."""
    store, now = center.store, time.time()
    for check, key, data in (("unbound_stats", "exceeded", {"exceeded": 3}),
                             ("warnings", "repeated", {})):
        words = {"en": "old", "fa": "old"}
        part = {"key": key, "severity": "warning", "subject": "unbound",
                "detail": words, "short": words, "needs": 1, "fix": "",
                "grade": 0, "seen": 9}
        store.save_check(check, now - 60, json.dumps({
            "id": check, "by": "1.12.0", "ran_at": now - 60, "took_ms": 1,
            "level": "warn", "summary": words, "details": [],
            "problems": [part], "decided_at": now - 60, "data": data}))
        store.open_event(f"health:{check}", "health", "warning", "unbound",
                         words, parts=[{k: part[k] for k in (
                             "key", "severity", "detail", "short", "grade")}])
    machine.say("journalctl -q --no-pager -o short-unix", "".join(
        f"{now - n:.6f} host unbound[7]: {servfail('wpad.corp.example')}\n"
        for n in range(26)))
    machine.say("unbound-control stats_noreset", STATS.format(
        q=100, n=30, all=1, user=1, up=1000, more=""))
    again = HealthCenter(center.cfg, store, center.sampler)
    again.commands.run = machine.run
    assert {f.fingerprint for f in again.findings()} == {
        "health:unbound_stats", "health:warnings"}
    assert again.due(now) == []
    assert {c.id for c in again.due(now + 31)} >= {"unbound_stats", "warnings"}
    again.run()
    alerts.reconcile(store, again.findings())
    assert store.open_events() == []


def test_two_looks_in_a_row_open_an_event_and_one_does_not(center, machine):
    def look_at(q, n):
        machine.say("unbound-control stats_noreset", STATS.format(
            q=q, n=n, all=1, user=1, up=10 ** 6, more=""))
        for x in center.results.get("unbound_stats", {}).get(
                "data", {}).get("looks", []):
            x["at"] -= 300
        center.run([c for c in center.checks() if c.id == "unbound_stats"])
        return ids(center)
    assert look_at(0, 0) == look_at(5_000, 0) == set()
    assert look_at(10_000, 200) == set()                # the first
    assert center.results["unbound_stats"]["level"] == "warn"
    # The same burst once more: it is within these ten minutes, too.
    assert look_at(15_000, 201) == set()
    assert center.results["unbound_stats"]["level"] == "ok"
    assert look_at(20_000, 400) == set()                # the first again
    assert look_at(25_000, 600) == {"health:unbound_stats"}
    assert look_at(30_000, 601) == set()


# --------------------------------------------------------------------------
# somebody's work on the list
# --------------------------------------------------------------------------

@pytest.mark.parametrize("explained, severity", [
    (True, "info"), (False, "warning")])
def test_a_restart_after_a_change_of_the_list_is_no_warning(
        look, machine, explained, severity):
    machine.starts("dnsdist", 200)
    look.explained = lambda t: explained
    got = checks.services(look)
    assert keys(got)["dnsdist_restart"][0] == severity
    assert ("somebody is working on it" in got.problems[0].detail["en"]
            ) is explained


def test_one_restart_that_no_change_explains_is_enough(look, machine):
    machine.starts("dnsdist", 500, 200)
    changed = look.now - 520
    look.explained = lambda t: changed <= t <= changed + 60
    assert keys(checks.services(look))["dnsdist_restart"][0] == "warning"


@pytest.mark.parametrize("way_open", (True, False))
def test_two_sites_that_are_silent_are_no_tunnel_that_is_down(
        hcfg, monkeypatch, way_open):
    """If somebody else outside answers. Otherwise nobody knows better."""
    state = AppState(hcfg)
    monkeypatch.setattr(checks.shutil, "which", lambda n: "/usr/bin/curl")
    monkeypatch.setattr(checks, "_address", lambda look, urls: None)
    monkeypatch.setattr(state.way, "open", lambda: way_open)
    check = next(c for c in checks.CHECKS if c.id == "exit")
    for _ in range(3):
        state.health.run([check])
    alerts.reconcile(state.store, state.health.findings())
    got = alertkinds.alerts_of(state.store.open_events(), {})
    seen = [p["key"] for r in state.health.current() if r["id"] == "exit"
            for p in r["problems"]]
    state.store.close()
    assert [(a.grade, a.kind) for a in got] == (
        [] if way_open else [(3, "tunnel")])
    assert ("sites" if way_open else "tunnel") in seen
