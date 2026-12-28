"""`doctor --ready`: is this server ready? (ready.py)

The machine is a pretend one on which everything is right. Each test breaks
one thing and looks at the one row that has to say so.
"""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import subprocess
import time
from types import SimpleNamespace

import pytest

from smartdns_dash import (
    __version__,
    firewall,
    peerapi,
    ready,
    settings,
    updater,
)
from smartdns_dash.__main__ import main
from smartdns_dash.config import load
from smartdns_dash.store import Store

SECRET = "ab" * 32


@pytest.fixture
def machine(deployment, monkeypatch, tmp_path):
    """Everything the check asks the machine about; all of it is right."""
    from smartdns_dash.activity import interfaces
    from smartdns_dash.sources import dnsdist, sysinfo
    running = {"LoadState": "loaded", "ActiveState": "active",
               "SubState": "running", "MainPID": "4242",
               "UnitFileState": "enabled"}
    app = tmp_path / "opt" / "smartdns-dashboard"
    app.mkdir(parents=True)
    m = SimpleNamespace(
        path=deployment.config,
        units={u: dict(running) for u in ("smartdns-dashboard", "dnsdist",
                                          "unbound", "sniproxy")},
        started=time.time() + 5, answers=True, runs=__version__, rcode=0, console=None,
        no_answer=False, clock="yes\n", percent=40.0, free=50 << 30,
        udp=["0.0.0.0"], app=app, room=(100 << 20, 50 << 30),
        listeners=[{"addr": "0.0.0.0", "port": 53, "process": "dnsdist",
                    "pid": 9}],
        ufw=None, iptables="", missing_tools=())
    monkeypatch.setattr(sysinfo, "show_units", lambda units, props, run=None: [
        m.units.get(u, {"LoadState": "not-found", "ActiveState": "inactive",
                        "SubState": "dead", "MainPID": "0"}) for u in units])
    monkeypatch.setattr(sysinfo, "process_start_time",
                        lambda pid: m.started if pid else None)
    monkeypatch.setattr(updater, "health", lambda config: None
                        if not m.answers else {
                            "status": "ok", "listen": "127.0.0.1",
                            "version": m.runs} if m.runs else {
                                "status": "ok"})
    monkeypatch.setattr(updater, "APP_DIR", str(app))
    monkeypatch.setattr(updater, "space_for_update", lambda a: m.room)
    monkeypatch.setattr(ready.preflight, "listeners", lambda: m.listeners)
    monkeypatch.setattr(interfaces, "listening", lambda *a: m.udp)
    monkeypatch.setattr(dnsdist, "ask", lambda *a, **k: {
        "rcode": m.rcode, "addresses": []})

    def problem(self):
        self.no_answer = m.no_answer
        return m.console
    monkeypatch.setattr(dnsdist.DnsdistConsole, "problem", problem)
    monkeypatch.setattr(ready.resources, "disk", lambda path: {
        "path": path, "used": 10 << 30, "size": (10 << 30) + m.free,
        "device": 1, "percent": m.percent})

    def timedatectl(*args):
        if isinstance(m.clock, Exception):
            raise m.clock
        return m.clock
    monkeypatch.setattr(ready, "_run", timedatectl)

    def tool(name, *a, **k):
        if name in ("ufw", "iptables"):
            return f"/usr/sbin/{name}" if m.ufw is not None or (
                name == "iptables" and m.iptables) else None
        return None if name in (*m.missing_tools, "nft", "firewall-cmd") \
            else f"/usr/bin/{name}"
    monkeypatch.setattr(firewall.shutil, "which", tool)

    def run(args, **kw):
        assert args in (["ufw", "status", "numbered"],
                        ["iptables", "-S", "INPUT"]), args
        return subprocess.CompletedProcess(
            args, 0, m.ufw if args[0] == "ufw" else m.iptables, "")
    monkeypatch.setattr(firewall, "_runner", run)
    monkeypatch.setattr(ready, "known_problems", None)      # its own tests
    monkeypatch.setattr(ready, "ITEMS", tuple(
        i for i in ready.ITEMS if i[0] != "problems"))
    settings.write(m.path, [("server", "public_ip", "203.0.113.7")])
    # Everything a server has once it ran for a while.
    (deployment.root / "etc" / "domains.proxy").write_text("")
    m.cfg = dataclasses.replace(load(m.path), restart=["sniproxy", "dnsdist"])
    m.check = lambda **kw: {i["id"]: i for i in ready.check(
        dataclasses.replace(m.cfg, **kw) if kw else m.cfg)["items"]}
    return m


def ufw_text(*rules, state="active") -> str:
    return f"Status: {state}\n\n" + "\n".join(
        f"[{n:2}] {to:<26} ALLOW IN    {src}" for n, (to, src)
        in enumerate(rules, 1)) + "\n"


def test_a_server_with_nothing_wrong_is_ready(machine, capsys):
    rows = machine.check()
    assert {k: r["text"] for k, r in rows.items()
            if r["state"] != "ready"} == {}
    assert main(["-c", machine.path, "doctor", "--ready"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("=== ready? ===\n")
    assert out.rstrip().endswith("READY. Nothing was changed.")
    assert "listen port" not in out             # only this part


OUTSIDE = {"bind": ["0.0.0.0"], "allow_ips": ["192.0.2.5"], "port": 9443}
PAIRED = {**OUTSIDE, "peer_enabled": True, "peer_host": "192.0.2.2",
          "peer_port": 9443, "peer_api_secret": SECRET, "peer_name": "DNS-02"}


@pytest.mark.parametrize("change, row, state, says", [
    ({"active": "failed"}, "service", "not", "is failed"),
    ({"active": ""}, "service", "look", "does not say"),
    ({"answers": False}, "service", "not", "does not answer"),
    ({"enabled": "disabled"}, "service", "look", "does not start with"),
    ({"started": 1000.0}, "config", "look", "changed after"),
    ({"pid": "0"}, "config", "look", "could not be checked"),
    ({"down": "dnsdist"}, "dns", "not", "dnsdist does not run"),
    ({"down": "sniproxy"}, "dns", "not", "sniproxy does not run"),
    ({"gone": "unbound"}, "dns", "look", "no service called unbound"),
    ({"gone": "sniproxy"}, "dns", "not", "sniproxy is not installed"),
    ({"udp": ["127.0.0.53"]}, "dns", "not", "over UDP"),
    ({"listeners": [{"addr": "0.0.0.0", "port": 53, "pid": 1,
                     "process": "systemd-resolve"}]}, "dns", "not",
     "held by systemd-resolve"),
    ({"listeners": [{"addr": "127.0.0.53%lo", "port": 53, "pid": 1,
                     "process": "systemd-resolve"}]}, "dns", "not",
     "over TCP"),
    ({"rcode": None}, "dns", "look", "got no answer"),
    ({"console": {"en": "wrong key", "fa": "x"}}, "console", "not",
     "wrong key"),
    ({"console": {"en": "no answer", "fa": "x"}, "no_answer": True},
     "console", "look", "no answer"),
    ({"missing_tools": ("dnsdist",)}, "files", "not", "dnsdist is missing"),
    ({"missing_tools": ("dig",)}, "files", "look", "dig is missing"),
    ({"percent": 90.0}, "disk", "look", "90% full"),
    ({"percent": 98.0}, "disk", "not", "98% full"),
    ({"free": 100 << 20}, "disk", "not", "free"),
    ({"room": (300 << 20, 200 << 20)}, "disk", "look", "an update needs 300"),
    ({"clock": "no\n"}, "clock", "look", "not synchronised"),
    ({"clock": ""}, "clock", "look", "could not be checked"),
    ({"clock": FileNotFoundError("x")}, "clock", "look",
     "could not be checked")])
def test_each_thing_that_is_wrong_is_said_in_its_row(machine, change, row,
                                                     state, says):
    dash = machine.units["smartdns-dashboard"]
    for k, v in change.items():
        if k == "active":
            dash["ActiveState"] = v
        elif k == "enabled":
            dash["UnitFileState"] = v
        elif k == "pid":
            dash["MainPID"] = v
        elif k == "down":
            machine.units[v].update(ActiveState="inactive", SubState="dead")
        elif k == "gone":
            del machine.units[v]
        else:
            setattr(machine, k, v)
    rows = machine.check()
    assert (rows[row]["state"], says in rows[row]["text"]) == (state, True), \
        rows[row]
    assert all(r["do"] for r in rows.values() if r["state"] != "ready")


@pytest.mark.parametrize("cfg, ufw, iptables, state, says", [
    ({}, None, "", "ready", "this machine only"),
    (OUTSIDE, None, "", "look", "no other firewall"),
    (OUTSIDE, ufw_text(state="inactive"), "-P INPUT DROP\n", "not",
     "iptables does not let"),
    ({**OUTSIDE, "allow_ips": ["127.0.0.1"]}, None, "-P INPUT DROP\n",
     "ready", "Only this machine is on the allow-list"),
    (OUTSIDE, None, "-P INPUT DROP\n-A INPUT -s 192.0.2.5/32 -p tcp -m tcp "
     "--dport 9443 -j ACCEPT\n", "ready", "iptables filters, and lets in"),
    (OUTSIDE, None, "-P INPUT DROP\n-A INPUT -j MINE\n", "look",
     "iptables filters here; its rules are not judged"),
    (OUTSIDE, ufw_text(("Anywhere", "192.0.2.0/24")), "", "ready", "lets in"),
    (OUTSIDE, ufw_text(("9000:9999/tcp", "Anywhere")), "", "ready", "lets in"),
    (OUTSIDE, ufw_text(("9443/tcp", "Anywhere")).replace("ALLOW", "DENY "), "",
     "not", "its rule 1 (9443/tcp DENY Anywhere) keeps 192.0.2.5 away"),
    (OUTSIDE, ufw_text(("Mail", "Anywhere"), ("9443/tcp", "192.0.2.5")
                       ).replace("ALLOW", "DENY ", 1), "", "look",
     "rule 1 (Mail DENY Anywhere) may keep 192.0.2.5 away"),
    (OUTSIDE, ufw_text(("9443/tcp", "192.0.2.5"),
                       ("9443/tcp", "192.0.2.2  # smartdns-dashboard-peer")),
     "", "look", "lets in 192.0.2.2 as the other server"),
    ({**OUTSIDE, "allow_ips": []}, ufw_text(
        ("9443/tcp", "192.0.2.66"), ("9443/tcp", "Anywhere")
        ).replace("ALLOW", "DENY ", 1), "", "look", "may keep some away"),
    (OUTSIDE, ufw_text(("22/tcp", "Anywhere")), "", "not",
     "does not let in 192.0.2.5"),
    (OUTSIDE, ufw_text(("9443/tcp", "192.0.2.5")), "", "ready", "lets in"),
    (PAIRED, ufw_text(("9443/tcp", "192.0.2.5")), "", "not",
     "does not let in 192.0.2.2"),
    (PAIRED, ufw_text(("9443/tcp", "192.0.2.0/24")), "", "ready", "lets in"),
    ({**OUTSIDE, "allow_ips": []}, ufw_text(), "", "look",
     "nobody is on the allow-list"),
    ({**OUTSIDE, "allow_ips": []}, ufw_text(("9443/tcp", "Anywhere")), "",
     "ready", "lets in"),
    (OUTSIDE, "", "", "look", "ufw did not answer")])
def test_the_firewall_row(machine, monkeypatch, cfg, ufw, iptables, state,
                          says):
    monkeypatch.setattr(peerapi, "test", lambda link: {
        "ok": True, "version": __version__, "reason": None})
    machine.ufw, machine.iptables = ufw, iptables
    row = machine.check(**cfg)["firewall"]
    assert (row["state"], says in row["text"]) == (state, True), row
    assert row["do"] or state == "ready"
    if state == "not" and "192.0.2.2" in says:
        assert row["do"] == ("ufw allow from 192.0.2.2 to any port 9443 proto "
                             "tcp comment smartdns-dashboard-peer")
    if "does not let" in says and iptables:
        assert row["do"] == ("iptables -I INPUT -s 192.0.2.5 -p tcp --dport "
                             "9443 -j ACCEPT")


def test_a_listen_address_of_another_machine(machine):
    rows = machine.check(bind=["192.0.2.77"], allow_ips=["192.0.2.5"])
    assert rows["port"]["state"] == "not"
    assert "has not got the address 192.0.2.77" in rows["port"]["text"]
    assert "reconfigure --listen" in rows["port"]["do"]
    assert rows["identity"]["state"] == "look"


def test_the_role_decides_what_is_needed(machine):
    machine.units["dnsdist"].update(ActiveState="inactive", SubState="dead")
    machine.listeners, machine.udp = [], []
    machine.console = {"en": "no key", "fa": "x"}
    machine.missing_tools = ("dnsdist",)
    rows = machine.check(health_role="heavy-only")
    assert {rows[k]["state"] for k in ("dns", "console", "files")} == {"ready"}
    assert "heavy-only" in rows["dns"]["text"]


def test_who_can_reach_it(machine):
    assert machine.check(**{**OUTSIDE, "allow_ips": []})["reach"][
        "state"] == "look"
    assert machine.check(**OUTSIDE)["reach"]["state"] == "ready"


NGINX = {"behind_proxy": True, "forwarded_allow_ips": "192.0.2.20",
         "port": 9443}


@pytest.mark.parametrize("cfg, ufw, state, says", [
    ({"bind": ["127.0.0.1"], "forwarded_allow_ips": "127.0.0.1"}, None,
     "ready", "through the proxy 127.0.0.1: whoever it lets in"),
    ({"bind": ["127.0.0.1"], "allow_ips": ["192.0.2.5"]}, None, "ready",
     "1 address(es) or ranges on the allow-list"),
    ({"bind": ["0.0.0.0"]}, None, "look", "whoever reaches port 9443"),
    ({"bind": ["0.0.0.0"]}, ufw_text(("9443/tcp", "Anywhere")), "look",
     "whoever reaches port 9443"),
    ({"bind": ["0.0.0.0"]}, ufw_text(("22/tcp", "Anywhere"),
                                     ("9443/tcp", "192.0.2.20")), "ready",
     "ufw keeps others away")])
def test_who_can_reach_it_through_a_proxy(machine, cfg, ufw, state, says):
    machine.ufw = ufw
    row = machine.check(**{**NGINX, **cfg})["reach"]
    assert (row["state"], says in row["text"]) == (state, True), row
    assert "only from this machine" not in row["text"]


@pytest.mark.parametrize("runs, started, state", [
    ("1.9.6", 5, "not"),                # it says so itself
    (__version__, -3600, "ready"),      # whatever the clock says
    (None, 5, "ready"), (None, -3600, "not")])
def test_the_version_that_runs_counts_not_the_installed_one(
        machine, monkeypatch, runs, started, state):
    now = time.time()
    monkeypatch.setattr(ready, "_installed_at", lambda: now)
    machine.runs, machine.started = runs, now + started
    row = machine.check()["service"]
    assert row["state"] == state, row
    if state == "not":
        assert row["do"] == "systemctl restart smartdns-dashboard"
        assert f"version {__version__} is installed" in row["text"]


def test_an_older_dashboard_does_not_say_its_version(machine, monkeypatch):
    monkeypatch.setattr(updater, "health", lambda config: {
        "status": "ok", "listen": "127.0.0.1", "port": 9443})
    assert machine.check()["service"]["state"] == "not"
    # Nothing is known: not ready, and said.
    monkeypatch.setattr(updater, "health", lambda config: {"status": "ok"})
    machine.started = None
    row = machine.check()["service"]
    assert row["state"] == "look" and "could not be found out" in row["text"]


@pytest.mark.parametrize("got, state, says", [
    ({"ok": True, "version": __version__, "reason": None}, "ready",
     "it answers"),
    ({"ok": True, "version": "1.6.0", "reason": None}, "look", "1.6.0"),
    ({"ok": False, "version": None,
      "reason": {"en": f"refused, {SECRET}", "fa": "x"}}, "not", "refused")])
def test_the_pairing_row(machine, monkeypatch, got, state, says):
    monkeypatch.setattr(peerapi, "test", lambda link: got)
    r = ready.check(dataclasses.replace(machine.cfg, **PAIRED))
    row = {i["id"]: i for i in r["items"]}["pairing"]
    assert (row["state"], says in row["text"]) == (state, True), row
    assert SECRET not in json.dumps(r)
    # Without a pairing, and with an address that was only kept.
    machine_row = machine.check(peer_enabled=True, peer_host="192.0.2.2")
    assert machine_row["pairing"]["state"] == "look"
    assert machine.check(peer_host="192.0.2.2")["pairing"]["state"] == "ready"
    peerapi.make_offer(machine.path, "admin")
    assert "offer" in machine.check()["pairing"]["text"]


def test_a_clock_that_is_off_matters_more_to_a_paired_server(machine,
                                                             monkeypatch):
    monkeypatch.setattr(peerapi, "test", lambda link: {
        "ok": True, "version": __version__, "reason": None})
    machine.clock = "no\n"
    row = machine.check(**PAIRED)["clock"]
    assert row["state"] == "not" and "paired" in row["text"]


@pytest.mark.parametrize("result, to, state", [
    ("ok", __version__, "ready"), ("rolled-back", "9.9.9", "look"),
    ("failed", "9.9.9", "look"), ("broken", "9.9.9", "not"),
    ("failed", __version__, "ready"), (None, "9.9.9", "look")])
def test_an_update_that_did_not_end_well(machine, monkeypatch, result, to,
                                         state):
    from smartdns_dash import oplock, update
    monkeypatch.setattr(update, "last_run", lambda cfg: {
        "result": result, "version": to, "running": result is None})
    monkeypatch.delenv(oplock.FD_VAR, raising=False)
    assert machine.check()["half_done"]["state"] == state


def test_what_an_update_left_behind(machine):
    pathlib.Path(str(machine.app) + ".previous.new").mkdir()
    row = machine.check()["half_done"]
    assert row["state"] == "not" and ".previous.new" in row["text"]


def test_a_settings_change_that_waits(machine, monkeypatch):
    from smartdns_dash import identity
    settings.begin(machine.path, [("server", "name", "x")], "access", "admin")
    monkeypatch.setattr(identity, "service_active", lambda: True)
    assert machine.check()["half_done"]["state"] == "look"


def test_a_change_of_the_panel_is_in_use_and_one_of_a_shell_is_not(machine):
    machine.started = os.stat(machine.path).st_mtime - 3600
    store = Store(machine.cfg.history_path)
    store.audit("cli/root", "reconfigure", "applied")
    assert machine.check()["config"]["state"] == "look"
    store.audit("admin", "login", "ok")             # writes nothing there
    store.audit("admin", "settings:access", "refused")
    assert machine.check()["config"]["state"] == "look"
    store.audit("admin", "settings:access", "applied")
    store.close()
    assert machine.check()["config"]["state"] == "ready"


def test_the_activity_log_row(machine, monkeypatch):
    from smartdns_dash.activity import interfaces, overview
    s = {"state": "recording", "problem": "", "problems": [],
         "interface": "eth0"}
    monkeypatch.setattr(overview, "summary", lambda cfg: s)
    found = SimpleNamespace(interfaces=["eth0"], error="")
    monkeypatch.setattr(interfaces, "find", lambda cfg: found)

    def row():
        return machine.check(activity_enabled=True)["activity"]["state"]
    assert row() == "ready"
    s.update(problem="warn", problems=["near"])
    assert row() == "look"
    s.update(problem="", problems=[], state="stopped")
    assert row() == "not"
    s.update(state="recording")
    found.interfaces, found.error = [], "nothing answers DNS here"
    assert row() == "not"


@pytest.mark.parametrize("looks, since, state", [
    (3, 5.0, "ready"),          # it only took a moment
    (99, 5.0, "ready"),         # still starting, after an orderly stop
    (99, None, "look")])        # nobody knows of a recorder at all
def test_a_recorder_that_is_just_starting_is_normal(
        machine, monkeypatch, looks, since, state):
    from smartdns_dash.activity import interfaces, overview
    monkeypatch.setattr(ready, "STARTS_S", 0.6)
    asked = []

    def summary(cfg):
        asked.append(1)
        return {"state": "recording" if len(asked) >= looks else "starting",
                "since": since, "problem": "", "problems": [],
                "interface": "eth0"}
    monkeypatch.setattr(overview, "summary", summary)
    monkeypatch.setattr(interfaces, "find", lambda cfg: SimpleNamespace(
        interfaces=["eth0"], error=""))
    row = machine.check(activity_enabled=True)["activity"]
    assert row["state"] == state
    assert ("recording on eth0" in row["text"]) is (looks == 3)
    if looks == 99 and since:
        assert "normal" in row["text"]


def test_known_problems_of_the_dashboard(cfg):
    """The real one, from the state of a server whose checks never ran."""
    row = ready.known_problems(cfg)
    assert row.state in ("look", "not") and row.text


@pytest.mark.parametrize("health, state", [
    ({"level": "bad", "problems": ["service:sniproxy:down"], "checks": {}},
     "not"),
    ({"level": "warn", "problems": ["health:disk"], "checks": {}}, "look"),
    ({"level": "ok", "problems": [], "checks": {}}, "look"),
    ({"level": "ok", "problems": [], "checks": {"a": {"level": "unknown"}}},
     "look"),
    ({"level": "ok", "problems": [], "checks": {"a": {"level": "ok"}}},
     "ready")])
def test_known_problems_follow_the_dashboards_verdict(cfg, monkeypatch,
                                                      health, state):
    from smartdns_dash.state import AppState
    monkeypatch.setattr(AppState, "summary", lambda self: {"health": health})
    row = ready.known_problems(cfg)
    assert row.state == state
    assert all(p in row.text for p in health["problems"])


def test_what_hangs_costs_its_own_row_and_no_more(machine, monkeypatch):
    monkeypatch.setattr(ready, "ITEMS", (
        ("slow", "slow", lambda cfg: time.sleep(20), 0.3),
        ("breaks", "breaks", lambda cfg: 1 // 0, 3),
        ("fine", "fine", lambda cfg: ready.Row("ready", "yes"), 3)))
    began = time.monotonic()
    r = ready.check(machine.cfg)
    assert time.monotonic() - began < 5
    rows = {i["id"]: i for i in r["items"]}
    assert rows["slow"]["state"] == rows["breaks"]["state"] == "look"
    assert "within 0.3 seconds" in rows["slow"]["text"]
    assert "could not be checked" in rows["breaks"]["text"]
    assert rows["slow"]["do"] and rows["breaks"]["do"]
    assert rows["fine"]["state"] == "ready" and r["ready"] == "look"
    assert max(limit for *_, limit in ready.ITEMS) <= ready.ALL_S


def test_exit_codes_and_json(machine, capsys, deployment):
    def run(*args):
        rc = main(["-c", machine.path, "doctor", *args])
        return rc, capsys.readouterr().out
    machine.clock = "no\n"
    rc, out = run("--ready")
    assert rc == 1 and "ready, with 1 item to look at" in out
    assert "do                   timedatectl set-ntp true" in out
    machine.answers = False
    rc, out = run("--ready")
    assert rc == 2 and "NOT READY: 1 item, 1 more to look at" in out
    rc, out = run("--ready", "--json")
    assert rc == 2 and out.count("\n") == 1
    got = json.loads(out)
    assert got["ready"] == "not" and got["version"] == __version__
    assert [i["id"] for i in got["items"] if i["state"] != "ready"] == [
        "service", "clock"]
    assert set(got["items"][0]) == {"id", "name", "state", "text", "do"}
    # Plain doctor: as before, whatever this part says; and it comes last.
    rc, out = run()
    assert rc == 0 and "0 fatal" in out
    assert out.index("=== ready? ===") > out.index("0 fatal")
    # A config that does not load is still one line for a loop.
    settings_text = pathlib.Path(machine.path).read_text()
    pathlib.Path(machine.path).write_text(
        settings_text.replace("port = 19443", "port = 53"))
    rc, out = run("--ready", "--json")
    assert rc == 2 and json.loads(out)["ready"] == "not"


def test_it_only_reads(machine, monkeypatch, deployment):
    monkeypatch.setattr(peerapi, "test", lambda link: {
        "ok": False, "version": None, "reason": {"en": "no", "fa": "no"}})
    store = Store(machine.cfg.history_path)
    store.audit("admin", "login", "ok")
    store.close()

    def seen():
        return {str(p): p.read_bytes() for p in deployment.root.rglob("*")
                if p.is_file() and not p.name.endswith(("-wal", "-shm"))}
    before = seen()
    machine.ufw = ufw_text()                # a rule is missing: not added
    r = ready.check(dataclasses.replace(machine.cfg, **PAIRED))
    assert r["ready"] == "not"
    assert seen() == before
    text = json.dumps(r)
    for secret in (machine.cfg.secret_key, machine.cfg.password_hash,
                   machine.cfg.dnsdist_key(), SECRET):
        assert secret not in text


def test_what_other_systems_are_given_is_a_secret_too(machine):
    from smartdns_dash import webhooks
    assert not {None, ""} & ready._secrets(machine.cfg)
    secret = webhooks.Webhook(machine.cfg).set(
        "https://203.0.113.9/hook?key=abcdef", "", "admin")
    assert {secret, "https://203.0.113.9/hook?key=abcdef"} <= ready._secrets(
        machine.cfg)
