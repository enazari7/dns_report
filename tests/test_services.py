"""Is a service really failing its clients, and who keeps restarting it?

systemd calls a unit "activating" for as long as its ExecStartPost scripts
run, although the main process has been serving all along. These tests feed
the real code the output of `systemctl show` for each state.
"""

from __future__ import annotations

import io
import os
import socket
import subprocess
import threading
import time

import pytest

from smartdns_dash import alerts
from smartdns_dash.i18n import pick
from smartdns_dash.sources import dnsdist as dd
from smartdns_dash.sources import sysinfo
from smartdns_dash.state import AppState, RestartLog
from smartdns_dash.store import NullStore, Store

START_US = 5_000_000


class FakeSystemd:
    """Answers `systemctl show` in its real format, and journalctl."""

    def __init__(self):
        self.units: dict[str, dict] = {}
        self.fails: Exception | None = None
        self.calls: list[list[str]] = []

    def set(self, unit, active, sub, pid=os.getpid(), **props):
        self.units[unit] = {"ActiveState": active, "SubState": sub,
                            "MainPID": str(pid), "NRestarts": "0",
                            "Result": "success", "ExecMainStatus": "0",
                            "ExecMainStartTimestampMonotonic": str(START_US),
                            **{k: str(v) for k, v in props.items()}}

    def run(self, cmd, **kw):
        self.calls.append(list(cmd))
        out = ""
        if cmd[:2] == ["systemctl", "show"]:
            if self.fails:
                raise self.fails
            blocks, names = [], cmd[cmd.index("-p") + 1].split(",")
            for unit in cmd[2:cmd.index("-p")]:
                if unit.endswith("@"):      # the answer ends at this one
                    return subprocess.CompletedProcess(
                        cmd, 1, "\n".join(blocks), "Failed to get properties:"
                        f" Unit name {unit}.service is neither a valid "
                        "invocation ID nor unit name.")
                props = self.units.get(unit, {
                    "ActiveState": "inactive", "SubState": "dead",
                    "MainPID": "0"})
                blocks.append("".join(f"{k}={props[k]}\n" for k in names
                                      if k in props))
            out = "\n".join(blocks)
        elif cmd[0] == "journalctl":
            out = "".join(f"line {i}\n" for i in range(int(cmd[4])))
        return subprocess.CompletedProcess(cmd, 0, out, "")


@pytest.fixture
def systemd(monkeypatch):
    fake = FakeSystemd()
    monkeypatch.setattr(sysinfo.subprocess, "run", fake.run)
    return fake


@pytest.fixture
def state(cfg, systemd, monkeypatch):
    """An AppState for dnsdist and sniproxy, both fine, whose probes can be
    told what to find."""
    monkeypatch.setattr("smartdns_dash.config.local_addresses",
                        lambda: ["10.0.0.5"])
    cfg.restart = ["sniproxy", "dnsdist"]
    st = AppState(cfg)
    st.dns, st.problem, st.listens = True, None, True
    st.console_asked = 0

    def console():
        st.console_asked += 1
        return st.problem
    monkeypatch.setattr(dd, "answers", lambda *a, **k: st.dns)
    monkeypatch.setattr(st.console, "problem", console)
    monkeypatch.setattr(st.console, "available", lambda: None)
    monkeypatch.setattr(sysinfo, "accepts_connections",
                        lambda pid, port=443: st.listens)
    # What the kernel knows, also while systemctl is silent.
    monkeypatch.setattr(sysinfo, "running_units", lambda: {
        f"{unit}.service": [int(props["MainPID"])]
        for unit, props in systemd.units.items() if props["MainPID"] != "0"})
    monkeypatch.setattr("smartdns_dash.addresses.is_local", lambda ip: True)
    systemd.set("sniproxy", "active", "running")
    systemd.set("dnsdist", "active", "running")
    yield st
    st.store.close()


def look(state, unit="dnsdist"):
    """(state of the unit, the findings about it)."""
    status = state._status_once()
    sv = next(s for s in status["services"] if s["unit"] == unit)
    found = {f.fingerprint: f for f in alerts.evaluate(status, {})
             if unit in f.fingerprint and f.kind != "config"}
    return sv, found


# --------------------------------------------------------------------------
# the states
# --------------------------------------------------------------------------

def test_active_running_is_up(state):
    sv, found = look(state)
    assert (sv["state"], sv["healthy"], found) == ("up", True, {})


def test_post_start_scripts_with_dns_answering_are_no_incident(state, systemd):
    systemd.set("dnsdist", "activating", "start-post")
    sv, found = look(state)
    assert (sv["state"], sv["healthy"], found) == ("post_start", True, {})


def test_post_start_scripts_with_dns_silent_is_critical(state, systemd):
    systemd.set("dnsdist", "activating", "start-post")
    state.dns, state.problem = False, "timed out"
    sv, found = look(state)
    assert (sv["state"], sv["healthy"]) == ("mute", False)
    assert list(found) == ["service:dnsdist:down"]      # and no second alert
    assert found["service:dnsdist:down"].severity == "critical"
    assert "does not answer" in pick(found["service:dnsdist:down"].detail)


def test_post_start_without_a_main_process_is_down(state, systemd):
    systemd.set("dnsdist", "activating", "start-post", pid=0)
    state.dns, state.problem = False, "refused"
    assert look(state)[0]["state"] == "down"


@pytest.mark.parametrize("active,sub,pid", [
    ("activating", "start", os.getpid()),
    ("failed", "failed", 0),
    ("inactive", "dead", 0),
])
def test_not_running_and_not_answering_is_critical(
        state, systemd, active, sub, pid):
    systemd.set("dnsdist", active, sub, pid=pid)
    state.dns, state.problem = False, "refused"
    sv, found = look(state)
    assert (sv["state"], sv["healthy"]) == ("down", False)
    assert found["service:dnsdist:down"].severity == "critical"
    assert f"{active}/{sub}" in pick(found["service:dnsdist:down"].detail)


def test_another_program_on_port_53_does_not_hide_a_dead_dnsdist(
        state, systemd):
    systemd.set("dnsdist", "failed", "failed", pid=0)
    state.dns, state.problem = True, "connection refused"
    assert look(state)[0]["state"] == "down"


def test_a_dnsdist_started_by_hand_is_a_warning_not_an_outage(state, systemd):
    systemd.set("dnsdist", "inactive", "dead", pid=0)
    sv, found = look(state)
    assert sv["state"] == "unmanaged"
    assert [f.severity for f in found.values()] == ["warning"]


def test_dns_silent_but_console_answering_is_a_warning(state):
    """dnsdist's ACL may simply not include this server."""
    state.dns = False
    sv, found = look(state)
    assert sv["state"] == "up"
    assert [(f.fingerprint, f.severity) for f in found.values()] == [
        ("dnsdist:dns", "warning")]


def test_a_console_failure_alone_stays_a_warning(state):
    state.problem = "the key does not match"
    sv, found = look(state)
    assert sv["state"] == "up"
    assert [(f.fingerprint, f.severity) for f in found.values()] == [
        ("dnsdist:console", "warning")]


@pytest.mark.parametrize("active,sub,listens,expected", [
    ("active", "running", True, "up"),
    ("active", "running", None, "up"),                  # cannot tell
    ("active", "running", False, "mute"),
    ("activating", "start-post", True, "post_start"),
    ("activating", "start-post", False, "mute"),
])
def test_sniproxy_is_judged_by_its_listening_socket(
        state, systemd, active, sub, listens, expected):
    systemd.set("sniproxy", active, sub)
    state.listens = listens
    sv, found = look(state, "sniproxy")
    assert sv["state"] == expected
    assert bool(found) == (expected == "mute")


def test_the_console_costs_a_process_once_a_minute_while_all_is_well(state):
    for _ in range(4):
        state._status_once()
    assert state.console_asked == 1
    state.dns = False
    state._status_once()
    assert state.console_asked == 2


# --------------------------------------------------------------------------
# the probes themselves
# --------------------------------------------------------------------------

@pytest.fixture
def udp_server():
    """A DNS server on loopback; `reply` turns a query into an answer."""
    made = []

    def start(reply):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        s.settimeout(0.05)
        stop = threading.Event()

        def serve():
            while not stop.is_set():
                try:
                    data, peer = s.recvfrom(512)
                except OSError:
                    continue
                out = reply(data)
                if out:
                    s.sendto(out, peer)
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        made.append((s, stop, t))
        return s.getsockname()[1]
    yield start
    for s, stop, t in made:
        stop.set()
        t.join()
        s.close()


def test_any_reply_means_dns_is_answering(udp_server):
    refused = udp_server(lambda q: q[:2] + b"\x81\x05" + q[4:])
    assert dd.answers("www.example.com", ["127.0.0.1"], refused)


def test_one_lost_packet_is_not_an_outage(udp_server):
    seen = []

    def reply(q):
        seen.append(q)
        return None if len(seen) == 1 else q[:2] + b"\x81\x80" + q[4:]
    assert dd.answers("example.com", ["127.0.0.1"], udp_server(reply), 0.6)


def test_silence_and_somebody_elses_reply_are_no_answer(udp_server):
    silent = udp_server(lambda q: None)
    wrong_id = udp_server(lambda q: bytes([q[0] ^ 1]) + q[1:2] + b"\x81\x80"
                          + q[4:])
    for port in (silent, wrong_id):
        assert not dd.answers("example.com", ["127.0.0.1"], port, 0.2)


def test_the_dns_check_never_asks_another_machine(cfg, monkeypatch):
    """On a clone the configured address can still be the original's."""
    monkeypatch.setattr("smartdns_dash.config.local_addresses",
                        lambda: ["10.0.0.5", "10.0.0.6"])
    cfg.local_ip = "198.51.100.10"
    assert cfg.dns_targets() == ["10.0.0.5", "10.0.0.6"]
    cfg.local_ip = "10.0.0.6"
    assert cfg.dns_targets() == ["10.0.0.6"]
    cfg.dns_check = "off"
    assert cfg.dns_targets() == []


@pytest.mark.skipif(not os.path.exists("/proc/net/tcp"), reason="needs /proc")
def test_a_listening_socket_is_found_without_connecting():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        assert not sysinfo.accepts_connections(os.getppid(), port)
        s.listen()
        assert sysinfo.accepts_connections(os.getppid(), port)
        # Also when it is this process's, on a port nobody told us about.
        assert sysinfo.accepts_connections(os.getpid(), 1)


# --------------------------------------------------------------------------
# restarts
# --------------------------------------------------------------------------

NOW = 1_800_000_000.0


def started(log, key, minutes_ago, now=NOW):
    sv = {"unit": "dnsdist", "start_key": key,
          "last_start": now - minutes_ago * 60}
    log.note(sv, now)
    return sv


def test_the_first_start_ever_seen_is_not_a_restart():
    sv = started(RestartLog(NullStore()), "a", 10)
    assert (sv["restarts_1h"], sv["restarts_24h"]) == (0, 0)


def test_each_start_counts_once_however_often_it_is_polled():
    log = RestartLog(NullStore())
    for key, ago in (("a", 300), ("b", 200), ("c", 50), ("d", 5)):
        for _ in range(3):
            sv = started(log, key, ago)
    assert (sv["restarts_1h"], sv["restarts_24h"]) == (2, 3)
    assert sv["restart_times"] == [NOW - 3000, NOW - 300]


def test_old_restarts_stop_counting():
    log = RestartLog(NullStore())
    started(log, "a", 10)
    started(log, "b", 5)
    later = started(log, "b", 5 + 61, now=NOW + 3660)
    assert (later["restarts_1h"], later["restarts_24h"]) == (0, 1)
    assert started(log, "b", 0, now=NOW + 90000)["restarts_24h"] == 0


def test_restarts_survive_a_restart_of_the_dashboard(tmp_path):
    path = str(tmp_path / "h.db")
    for key in ("a", "b", "c"):
        store = Store(path)
        sv = started(RestartLog(store), key, 30 - ord(key) % 97)
        store.close()
    assert sv["restarts_1h"] == 2


def test_a_restart_after_days_of_calm_is_still_recognised(tmp_path):
    """The newest start outlives the retention period."""
    store = Store(str(tmp_path / "h.db"), retention_days=14)
    started(RestartLog(store), "a", 60 * 24 * 40)
    store.prune(force=True)
    assert started(RestartLog(store), "b", 1)["restarts_1h"] == 1
    store.close()


def test_the_read_only_command_records_nothing(tmp_path):
    store = Store(str(tmp_path / "h.db"))
    started(RestartLog(store, read_only=True), "a", 5)
    assert store.service_starts("dnsdist", 0) == []
    store.close()


def test_repeated_restarts_open_a_warning_and_close_again(cfg):
    log, store = RestartLog(NullStore()), Store(cfg.history_path)

    def open_events(sv):
        alerts.reconcile(store, alerts.rule_restarts({"services": [sv]}, 3))
        return {e["fingerprint"]: e for e in store.open_events()}

    for i in range(8):
        sv = started(log, f"k{i}", 40 - 5 * i)
        events = open_events(sv)
        assert bool(events) == (i >= 3)          # the first is no restart
    text = events["service:dnsdist:restarts"]["detail_en"]
    assert "restarted 7 times in the last hour" in text
    assert time.strftime("%H:%M", time.localtime(NOW - 300)) in text
    assert events["service:dnsdist:restarts"]["severity"] == "warning"
    assert not open_events(started(log, "k7", 65, now=NOW + 3600))
    store.close()


def test_restarts_that_the_list_explains_are_not_counted():
    """Of the services that a change of the list restarts, and only those
    restarts."""
    sv = {"unit": "dnsdist", "restart_times": [NOW - 900, NOW - 600, NOW - 60]}

    def rule(explained, by_list=("dnsdist",)):
        return alerts.rule_restarts({"services": [sv]}, 3, None, explained,
                                    frozenset(by_list))
    assert rule(lambda t: False) and rule(lambda t: True, ())
    assert rule(lambda t: True) == [] == rule(lambda t: t == NOW - 60)


def test_zero_switches_the_restart_warning_off():
    sv = {"unit": "dnsdist", "restarts_1h": 50, "restart_times": [NOW] * 50}
    assert alerts.rule_restarts({"services": [sv]}, 0) == []


@pytest.mark.skipif(not hasattr(time, "clock_gettime"), reason="needs Linux")
def test_the_start_time_is_systemds_not_the_order_of_the_polls(systemd):
    systemd.set("dnsdist", "active", "running")
    sv = sysinfo.service_status("dnsdist")
    expected = time.time() - time.monotonic() + START_US / 1e6
    assert abs(sv["last_start"] - expected) < 2
    systemd.set("dnsdist", "active", "running",
                ExecMainStartTimestampMonotonic=START_US + 1)
    assert sysinfo.service_status("dnsdist")["start_key"] != sv["start_key"]


# --------------------------------------------------------------------------
# what happened before the last stop
# --------------------------------------------------------------------------

@pytest.mark.skipif(not hasattr(time, "clock_gettime"), reason="needs Linux")
def test_the_log_before_the_last_stop_is_one_short_read_only_call(
        client, systemd):
    systemd.set("sniproxy", "active", "running",
                ActiveExitTimestampMonotonic=START_US - 2_000_000,
                InactiveEnterTimestampMonotonic=START_US - 1_000_000)
    systemd.calls.clear()
    r = client.get("/api/services/sniproxy/last-stop").json()
    assert len(r["lines"]) == 10
    calls = [c for c in systemd.calls if c[0] == "journalctl"]
    assert len(calls) == 1
    until = float(calls[0][calls[0].index("--until") + 1].lstrip("@"))
    assert abs(until - r["stopped_at"]) < 1
    assert abs(r["stopped_at"]
               - (time.time() - time.monotonic() + 3)) < 2


def test_a_unit_that_never_stopped_needs_no_journal(client, systemd):
    systemd.set("sniproxy", "active", "running")
    r = client.get("/api/services/sniproxy/last-stop").json()
    assert (r["stopped_at"], r["lines"]) == (None, [])
    assert not [c for c in systemd.calls if c[0] == "journalctl"]


def test_the_system_journal_is_for_operators_and_watched_units_only(
        client, viewer_client):
    assert viewer_client.get(
        "/api/services/sniproxy/last-stop").status_code == 403
    assert client.get("/api/services/ssh/last-stop").status_code == 404


# --------------------------------------------------------------------------
# is the running config the one on disk?
# --------------------------------------------------------------------------

def test_the_start_of_a_process_is_known_to_a_fraction_of_a_second(
        monkeypatch):
    """Booted 500.25 s before 1000000.7, and started 120.5 s after boot."""
    real_open = open

    def fake_open(path, *a, **kw):
        if path == "/proc/4242/stat":
            return io.StringIO("4242 (sni (x) proxy) S " + "0 " * 18
                               + f"{int(120.5 * sysinfo._CLK_TCK)} 0\n")
        return real_open(path, *a, **kw)
    monkeypatch.setattr("builtins.open", fake_open)
    monkeypatch.setattr(sysinfo.time, "time", lambda: 1_000_000.7)
    monkeypatch.setattr(sysinfo.time, "clock_gettime", lambda clock: 500.25)
    assert sysinfo.process_start_time(4242) == pytest.approx(
        1_000_000.7 - 500.25 + 120.5, abs=0.011)


@pytest.mark.parametrize("written_after_start, stale", [
    (-5, False), (0.2, False), (2, True)])
def test_a_restart_right_after_the_write_is_not_stale(
        tmp_path, written_after_start, stale):
    f = tmp_path / "sniproxy.conf"
    f.write_text("x")
    started = time.time() - 60
    os.utime(f, (started + written_after_start,) * 2)
    got = sysinfo.staleness("sniproxy", [str(f)], {"started_at": started})
    assert got["stale"] is stale
    assert got["files"][0]["stale"] is stale
    assert bool(got["lag_s"]) is stale


# --------------------------------------------------------------------------
# not known is not down (1.9.6)
# --------------------------------------------------------------------------

LATE = subprocess.TimeoutExpired("systemctl", 10)
UNSURE = sysinfo.UNSURE_AFTER


class Told(alerts.Notifier):
    """What would be sent, and how often the poll is taken."""

    name = "told"

    def __init__(self):
        super().__init__()
        self.sent: list[tuple[str, str]] = []

    def enabled(self):
        return True

    def send(self, event, lang="en"):
        self.sent.append((event["severity"], event["fingerprint"]))
        return True


@pytest.fixture
def told(state):
    state.notifiers = [Told()]
    long_ago = time.time() - 7 * 86400
    for path in (state.cfg.domains, state.cfg.generated_proxy):
        if path and os.path.exists(path):
            os.utime(path, (long_ago, long_ago))

    def poll():
        status = state.status_cache = state._status_once(poll=True)
        state._alerts_once(status)
        assert "error" not in state.alert_summary, state.alert_summary
        return {s["unit"]: s for s in status["services"]}
    state.poll = poll
    return state.notifiers[0].sent


def shows(systemd) -> list[list[str]]:
    return [c for c in systemd.calls if c[:2] == ["systemctl", "show"]]


def test_all_units_cost_one_process(state, systemd):
    state.cfg.restart = ["sniproxy", "dnsdist", "unbound"]
    state._status_once()
    assert len(shows(systemd)) == 1
    assert shows(systemd)[0][2:5] == ["sniproxy", "dnsdist", "unbound"]


def test_the_addresses_of_this_machine_cost_a_process_a_minute(
        state, monkeypatch):
    """Two a poll, 11,500 a day, for the same answer."""
    read, asked, mine = [], [], ["10.0.0.5"]
    clock = [1000.0]
    here = threading.get_ident()        # not what another test left running

    def addresses():
        if threading.get_ident() == here:
            read.append(1)
        return list(mine)
    monkeypatch.setattr("smartdns_dash.config.local_addresses", addresses)
    monkeypatch.setattr("smartdns_dash.state.time.monotonic",
                        lambda: clock[0])
    state.cfg.dns_check, state.cfg.local_ip = "auto", "auto"
    monkeypatch.setattr(dd, "answers", lambda name, servers: asked.append(
        list(servers)) or servers == mine)
    monkeypatch.setattr(type(state.cfg), "bind_ips", lambda self: [])
    state.cfg.public, state.cfg.resolved_local_ip  # noqa: B018 - theirs
    del read[:]
    for _ in range(20):                         # five minutes
        got = state._status_once(poll=True)
        clock[0] += 15
    assert len(read) == 5
    assert got["dnsdist"]["dns_asked"] == ["10.0.0.5"]
    # Another address: not "no answer", and not for a minute.
    mine[:] = ["10.0.0.9"]
    state.cfg._local = None
    got = state._status_once(poll=True)
    assert asked[-2:] == [["10.0.0.5"], ["10.0.0.9"]]
    assert (got["dnsdist"]["dns_answers"], got["dnsdist"]["dns_asked"]) == (
        True, ["10.0.0.9"])
    state.cfg.dns_check = "192.0.2.9"           # changed in the file
    assert state.dns_targets() == ["192.0.2.9"]


def test_a_name_that_systemctl_refuses_does_not_hide_the_others(
        state, systemd):
    """It ends the answer of systemctl there and then."""
    state.cfg.restart = ["sniproxy", "relay@", "nosuch", "dnsdist"]
    systemd.set("dnsdist", "failed", "failed", pid=0)
    state.dns, state.problem = False, "refused"
    got = {s["unit"]: s["state"] for s in state._status_once()["services"]}
    assert got == {"sniproxy": "up", "relay@": "down", "nosuch": "down",
                   "dnsdist": "down"}


@pytest.mark.parametrize("why", [LATE, BlockingIOError(11, "again")])
def test_a_systemctl_that_does_not_answer_once_or_twice_changes_nothing(
        state, systemd, told, why):
    before = state.poll()
    systemd.fails = why
    for n in range(1, UNSURE):
        now = state.poll()
        for unit, sv in now.items():
            assert (sv["state"], sv["misses"], sv["unsure"]) == (
                "up", n, False), unit
            assert sv["start_key"] == before[unit]["start_key"]
    assert told == [] and state.store.open_events() == []


def test_after_several_in_a_row_it_is_said_that_it_is_not_known(
        state, systemd, told):
    state.poll()
    systemd.fails = LATE
    for _ in range(UNSURE):
        now = state.poll()
    assert {(s["state"], s["unsure"]) for s in now.values()} == {
        ("unknown", True)}
    # Both answer, so nobody who counts healthy services is alarmed.
    assert all(s["healthy"] for s in now.values())
    events = {e["fingerprint"]: e for e in state.store.open_events()}
    assert set(events) == {"service:sniproxy:unknown",
                           "service:dnsdist:unknown"}
    text = events["service:sniproxy:unknown"]
    assert text["severity"] == "warning"
    assert "could not be checked whether sniproxy" in text["detail_en"]
    assert "has not answered since" in text["detail_en"]
    assert "not running" not in text["detail_en"]
    assert "systemctl از ساعت" in text["detail_fa"]
    got = state.overview()
    assert (got["proxy"]["level"], got["server"]["level"]) == ("warn", "warn")
    for _ in range(20):
        state.poll()
    assert sorted(told) == [("warning", "service:dnsdist:unknown"),
                            ("warning", "service:sniproxy:unknown")]
    systemd.fails = None
    assert {s["state"] for s in state.poll().values()} == {"up"}
    assert state.store.open_events() == []


def test_right_after_a_start_nothing_is_known_and_nothing_is_down(
        state, systemd, told):
    systemd.fails = LATE
    for n in range(1, UNSURE):
        now = state.poll()
        assert now["sniproxy"]["state"] == "unknown", n
        assert (state.overview()["proxy"]["level"], told) == ("idle", [])
    state.poll()
    assert ("warning", "service:sniproxy:unknown") in told
    assert not any(s == "critical" for s, _ in told)
    event = next(e for e in state.store.open_events()
                 if e["subject"] == "sniproxy")
    assert "systemctl does not answer" in event["detail_en"]


def test_a_service_that_stops_is_reported_with_the_first_answer(
        state, systemd, told):
    state.poll()
    systemd.set("sniproxy", "failed", "failed", pid=0)
    assert state.poll()["sniproxy"]["state"] == "down"
    assert told == [("critical", "service:sniproxy:down")]


def test_a_service_that_is_down_stays_down_while_systemctl_is_silent(
        state, systemd, told):
    systemd.set("sniproxy", "failed", "failed", pid=0)
    state.poll()
    systemd.fails = LATE
    for _ in range(3 * UNSURE):
        assert state.poll()["sniproxy"]["state"] == "down"
    systemd.fails = None
    state.poll()
    assert [x for x in told if "sniproxy" in x[1]] == [
        ("critical", "service:sniproxy:down")]


@pytest.mark.parametrize("answers", [False, True])
def test_a_dnsdist_that_stops_answering_is_critical_at_once(
        state, systemd, told, answers):
    """Whatever systemctl says or does not say: clients are failing."""
    state.poll()
    systemd.fails = None if answers else LATE
    state.dns, state.problem = False, "refused"
    assert state.poll()["dnsdist"]["state"] == "mute"
    assert ("critical", "service:dnsdist:down") in told


def test_without_a_word_of_systemd_silence_is_not_called_a_running_process(
        state, systemd, told):
    systemd.fails = LATE
    state.dns, state.problem = False, "refused"
    assert state.poll()["dnsdist"]["state"] == "mute"
    event, = state.store.open_events()
    assert "systemctl did not say whether it runs" in event["detail_en"]


@pytest.mark.parametrize("unit", ["sniproxy", "dnsdist", "relay"])
@pytest.mark.parametrize("kernel_tells", [True, False])
def test_a_process_that_has_ended_is_down_whatever_systemctl_says(
        state, systemd, told, monkeypatch, unit, kernel_tells):
    state.cfg.restart = ["sniproxy", "dnsdist", "relay"]
    systemd.set("relay", "active", "running")
    child = subprocess.Popen(["sleep", "60"])
    try:
        systemd.set(unit, "active", "running", pid=child.pid)
        assert state.poll()[unit]["state"] == "up"
    finally:
        child.kill()                    # and nobody has collected it yet
    systemd.set(unit, "failed", "failed", pid=0)
    systemd.fails = LATE
    if not kernel_tells:
        monkeypatch.setattr(sysinfo, "running_units", lambda: None)
    if unit == "dnsdist":
        state.dns, state.problem = False, "refused"
    state.listens = False
    deadline = time.monotonic() + 5
    while sysinfo._start_ticks(child.pid) and time.monotonic() < deadline:
        time.sleep(0.01)
    sv = state.poll()[unit]
    child.wait()
    assert (sv["state"], sv["pid"], sv["started_at"]) == ("down", 0, None)
    assert not {"alive", "pids", "stopped"} & set(sv)
    assert ("critical", f"service:{unit}:down") in told


def test_a_service_that_was_started_again_is_not_down(state, systemd, told):
    """Another process than the one systemd named last, while it is silent."""
    child = subprocess.Popen(["sleep", "60"])
    systemd.set("sniproxy", "active", "running", pid=child.pid)
    state.poll()
    child.kill()
    child.wait()
    systemd.set("sniproxy", "active", "running")
    systemd.fails = LATE
    assert state.poll()["sniproxy"]["state"] == "unknown"
    assert told == []
    state.listens = False               # it runs, and does not take calls
    assert state.poll()["sniproxy"]["state"] == "mute"
    assert told == [("critical", "service:sniproxy:down")]


@pytest.mark.parametrize("kernel_tells", [True, False])
def test_a_restart_of_the_dashboard_does_not_end_what_is_not_known(
        cfg, state, systemd, told, monkeypatch, kernel_tells):
    cfg.restart = ["sniproxy", "dnsdist", "relay"]
    systemd.set("dnsdist", "inactive", "dead", pid=0)       # by hand
    systemd.set("sniproxy", "failed", "failed", pid=0)
    systemd.set("relay", "failed", "failed", pid=0)
    state.poll()
    before = {e["fingerprint"]: e["id"] for e in state.store.open_events()}
    assert set(before) == {"service:dnsdist:unmanaged",
                           "service:sniproxy:down", "service:relay:down"}
    # As after a start: nothing is remembered.
    state.units = sysinfo.UnitWatch()
    del told[:]
    systemd.fails, state.listens = LATE, False
    if not kernel_tells:
        monkeypatch.setattr(sysinfo, "running_units", lambda: None)
    for _ in range(UNSURE + 2):
        assert state.poll()["relay"]["state"] == (
            "down" if kernel_tells else "unknown")
    assert state.overview()["proxy"]["level"] == "bad"
    systemd.fails = None
    state.poll()
    assert told == []
    assert {e["fingerprint"]: e["id"]
            for e in state.store.open_events()} == before


def test_an_outdated_config_stays_known(state, systemd, told, deployment):
    """The start of the process is not known, so the files cannot be compared
    with it: that is no reason to call it settled."""
    later = time.time() + 1000
    os.utime(state.cfg.domains, (later, later))
    state.poll()
    assert ("warning", "stale:sniproxy") not in told        # just now
    first = state._stale_clock._first
    first["sniproxy"] = (first["sniproxy"][0], time.time() - 301)
    state.poll()
    assert ("warning", "stale:sniproxy") in told
    state.units = sysinfo.UnitWatch()
    systemd.fails = LATE
    state.status_cache = {"ts": 0}
    for _ in range(5):                  # five pages, before the first poll
        state.overview()
    assert state.poll()["sniproxy"]["misses"] == 2
    assert "stale:sniproxy" in {e["fingerprint"]
                                for e in state.store.open_events()}


def test_a_day_with_a_flapping_systemctl(state, systemd, told):
    """It fails every third time, now and then twice in a row, and once for
    ten minutes. 1.9.5 sent a critical alert and its end for each."""
    state.poll()
    for i in range(5760):
        systemd.fails = LATE if (i % 3 == 0 or i % 50 == 1
                                 or 3000 <= i < 3040) else None
        state.poll()
    assert sorted(set(told)) == [
        ("resolved", "service:dnsdist:unknown"),
        ("resolved", "service:sniproxy:unknown"),
        ("warning", "service:dnsdist:unknown"),
        ("warning", "service:sniproxy:unknown")]
    assert len(told) == 4


def test_a_console_that_is_late_once_is_no_problem(state, monkeypatch, told):
    """The client is a program too. DNS is answered, so dnsdist is well."""
    state.poll()
    state._console_ok_until = 0.0
    monkeypatch.setattr(state.console, "no_answer", True)
    state.problem = "the console did not answer within 3 s"
    for _ in range(UNSURE - 1):
        assert state._status_once(True)["dnsdist"]["problem"] is None
        assert state._status_once()["dnsdist"]["problem"] is None    # a page
    assert state._status_once(True)["dnsdist"]["problem"]
    state.problem = None
    assert state._status_once()["dnsdist"]["problem"] is None
    # Refused is an answer.
    state._console_ok_until, state.problem = 0.0, "refused"
    monkeypatch.setattr(state.console, "no_answer", False)
    assert state._status_once()["dnsdist"]["problem"] == "refused"


def test_a_late_console_client_is_told_from_one_that_was_refused(monkeypatch):
    con = dd.DnsdistConsole("127.0.0.1:5199", lambda: "a2V5")
    monkeypatch.setattr(dd.shutil, "which", lambda name: name)
    for fails, late in ((LATE, True), (OSError(11, "again"), True),
                        (FileNotFoundError(), False)):
        def run(*a, _why=fails, **kw):
            raise _why
        con._run = run
        why = con.problem()
        assert why["en"] and why["fa"] != why["en"]
        assert con.no_answer is late
    con._run = lambda *a, **kw: subprocess.CompletedProcess(
        a, 1, "", "Unable to connect")
    assert con.problem() == {"en": "Unable to connect",
                             "fa": "Unable to connect"}
    assert not con.no_answer


def test_the_metric_says_nothing_about_what_is_not_known(state):
    from smartdns_dash.app import _render_metrics
    sv = {"unit": "sniproxy", "state": "unknown", "healthy": False}
    state.status_cache = {"ts": time.time(), "services": [
        sv, {"unit": "dnsdist", "state": "down", "healthy": False}]}

    def healthy():
        return [line.split(",")[-1] for line in _render_metrics(
            state.cfg, state).splitlines()
            if line.startswith("smartdns_service_healthy{")]
    assert healthy() == ['unit="dnsdist"} 0']
    sv["healthy"] = True
    assert healthy() == ['unit="sniproxy"} 1', 'unit="dnsdist"} 0']


def test_the_command_says_at_once_that_it_could_not_check(cfg, systemd,
                                                          monkeypatch):
    systemd.set("sniproxy", "active", "running")
    systemd.set("dnsdist", "active", "running")
    monkeypatch.setattr(sysinfo, "running_units", lambda: {
        "sniproxy.service": [os.getpid()], "dnsdist.service": [os.getpid()]})
    monkeypatch.setattr(sysinfo, "accepts_connections",
                        lambda pid, port=443: True)
    systemd.fails = LATE
    monkeypatch.setattr(dd, "answers", lambda *a, **k: None)
    st = AppState(cfg, read_only=True)
    got = st.summary()
    st.store.close()
    assert "service:sniproxy:unknown" in got["health"]["problems"]
    assert (got["service"], got["health"]["proxy"],
            got["health"]["level"]) == ("unknown", "warn", "warn")


def test_when_a_unit_stopped_may_not_be_known(client, systemd):
    systemd.fails = LATE
    r = client.get("/api/services/sniproxy/last-stop").json()
    assert "did not answer" in r["error"]["en"] and r["lines"] == []
    assert not [c for c in systemd.calls if c[0] == "journalctl"]


# --------------------------------------------------------------------------
# every way to be down, told as fast and as severely as in 1.9.5
# --------------------------------------------------------------------------

PIDS = {"sniproxy": 101, "dnsdist": 102, "relay": 103}
# What systemd would say, and whether the unit has a process.
WAYS = {"stopped": ("inactive", "dead", False),
        "failed": ("failed", "failed", False),
        "killed": ("activating", "auto-restart", False),
        "port taken": ("failed", "failed", False),  # by another program
        "masked": ("inactive", "dead", False),
        "hanging": ("active", "running", True)}
SYSTEMCTL = ("answers", "silent from the start", "falls silent with it",
             "silent before")


class World:
    """Three units, what systemd and the kernel would say about them, and
    what is found when somebody asks."""

    def __init__(self, state, systemd, monkeypatch, dns_check):
        self.state, self.systemd = state, systemd
        state.cfg.restart = list(PIDS)
        state.cfg.dns_check, state.cfg.local_ip = dns_check, "10.0.0.5"
        self.down: dict[str, str] = {}
        began = time.time()
        for name, value in {
                "running_units": lambda: {
                    f"{u}.service": [PIDS[u]] for u in PIDS if self.runs(u)},
                "accepts_connections": self.accepts, "_unit_of": lambda p: None,
                "process_start_time": lambda pid: began,
                "_start_ticks": lambda pid: "7" if any(
                    self.runs(u) for u in PIDS if PIDS[u] == pid) else None,
                }.items():
            monkeypatch.setattr(sysinfo, name, value, raising=False)
        monkeypatch.setattr(dd, "answers", lambda name, servers:
                            "dnsdist" not in self.down
                            or self.down["dnsdist"] == "port taken")
        monkeypatch.setattr(state.console, "problem", self.console)
        for unit in PIDS:
            self.put(unit)

    def runs(self, unit) -> bool:
        return unit not in self.down or WAYS[self.down[unit]][2]

    def accepts(self, pid, port=443) -> bool:
        """With `port`, anybody's; the process's own in any case."""
        way = self.down.get("sniproxy")
        return way is None or (way == "port taken" and port == 443)

    def console(self):
        way = self.down.get("dnsdist")
        self.state.console.no_answer = way == "hanging"
        return {None: None, "hanging": "no answer within 3 s"}.get(
            way, "refused")

    def put(self, unit, way=None):
        if way:
            self.down[unit] = way
        active, sub, runs = WAYS.get(way, ("active", "running", True))
        self.systemd.set(unit, active, sub, pid=PIDS[unit] if runs else 0)


def told_after(state, systemd, monkeypatch, unit, way, systemctl, dns_check):
    """What is told about it, as (which poll, severity, event): 1 is the
    first poll that finds the unit as it is."""
    world = World(state, systemd, monkeypatch, dns_check)
    sent, clock = state.notifiers[0].sent, [1000.0]
    monkeypatch.setattr("smartdns_dash.state.time.monotonic",
                        lambda: clock[0])
    once = state.poll

    def poll():
        once()
        clock[0] += 15
    monkeypatch.setattr(state, "poll", poll)
    if systemctl == "silent before":
        state.poll()
    if systemctl.startswith("silent"):
        systemd.fails = LATE
    if systemctl != "silent from the start" and way != "masked":
        for _ in range(UNSURE - 1):
            state.poll()
    assert sent == []
    world.put(unit, way)
    if systemctl == "falls silent with it":
        systemd.fails = LATE
    out = []
    for n in range(1, 2 * UNSURE + 1):
        state.poll()
        out += [(n, severity, event) for severity, event in sent
                if unit in event]
        del sent[:]
    return out


def as_in_195(unit, way, systemctl, dns_check) -> tuple[int, str, str]:
    """When and how 1.9.5 told it. (This table was run against 1.9.5.)"""
    if (way == "hanging" and unit == "dnsdist" and dns_check == "off"
            and systemctl == "answers"):
        # The console is asked once a minute while all is well.
        return 2, "warning", "dnsdist:console"
    return 1, "critical", f"service:{unit}:down"


CASES = [(unit, way, systemctl, dns_check)
         for unit in PIDS for way in WAYS for systemctl in SYSTEMCTL
         for dns_check in (("auto", "off", "10.0.0.5") if unit == "dnsdist"
                           else ("auto",))
         if not (way == "port taken" and unit == "relay")
         # Nothing asks such a unit anything: in 1.9.5 neither.
         and not (way == "hanging" and unit == "relay")
         # It never ran, so nothing went before.
         and not (way == "masked" and systemctl not in SYSTEMCTL[:2])]


@pytest.mark.parametrize("unit, way, systemctl, dns_check", CASES)
def test_what_is_down_is_told_as_in_195(state, systemd, told, monkeypatch,
                                        unit, way, systemctl, dns_check):
    got = told_after(state, systemd, monkeypatch, unit, way, systemctl,
                     dns_check)
    n, severity, event = as_in_195(unit, way, systemctl, dns_check)
    assert (n, severity, event) in got, got
    # Told once, and not as over while it is not.
    assert [g for g in got if g[2] == event] == [(n, severity, event)]


@pytest.mark.parametrize("dns_check", ["auto", "off", "10.0.0.5"])
@pytest.mark.parametrize("systemctl", ["silent from the start",
                                       "silent before"])
def test_what_runs_is_not_told_as_down(state, systemd, told, monkeypatch,
                                       systemctl, dns_check):
    """1.9.5 said that all three were down. A unit that nobody can ask is
    the only thing left that hangs unnoticed: see below."""
    World(state, systemd, monkeypatch, dns_check)
    if systemctl == "silent before":
        state.poll()
    systemd.fails = LATE
    for _ in range(3 * UNSURE):
        state.poll()
    assert sorted(told) == [("warning", f"service:{unit}:unknown")
                            for unit in sorted(PIDS)]


def test_a_unit_that_hangs_and_that_nothing_asks_is_not_known(
        state, systemd, told, monkeypatch):
    """With an answer of systemctl nobody notices it, in 1.9.5 neither;
    without one, that it was "down" there was a guess."""
    assert told_after(state, systemd, monkeypatch, "relay", "hanging",
                      "answers", "auto") == []
    del told[:]
    state.units = sysinfo.UnitWatch()
    systemd.fails = LATE
    for n in range(UNSURE):
        assert told == [], n
        state.poll()
    assert ("warning", "service:relay:unknown") in told


# -- what the kernel says ----------------------------------------------

@pytest.mark.skipif(not os.path.isdir("/proc/1"), reason="needs /proc")
def test_the_service_of_a_process_is_read_from_its_cgroup(monkeypatch):
    files = {
        1: "0::/init.scope", 2: "0::/system.slice/sniproxy.service",
        3: "0::/system.slice/system-relay.slice/relay@a.service/sub",
        4: "4:memory:/other.service\n1:name=systemd:/system.slice/dnsdist"
           ".service",
        5: "0::/user.slice/user-0.slice/user@0.service/app.slice/x.service",
        6: "0::/system.slice/ended.service"}
    real = open

    def fake(path, *a, **kw):
        for pid, text in files.items():
            if path == f"/proc/{pid}/cgroup":
                return io.StringIO(text + "\n")
            if path == f"/proc/{pid}/stat":
                return io.StringIO(f"{pid} (x) y) {'Z' if pid == 6 else 'S'} "
                                   + "0 " * 18 + f"{pid}00 0\n")
        return real(path, *a, **kw)
    monkeypatch.setattr("builtins.open", fake)
    monkeypatch.setattr(sysinfo.os, "listdir",
                        lambda path: [*map(str, files), "self", "net"])
    monkeypatch.setattr(sysinfo.os.path, "isdir", lambda path: True)
    assert sysinfo.running_units() == {"sniproxy.service": [2],
                                       "relay@a.service": [3],
                                       "dnsdist.service": [4]}
    assert sysinfo._start_ticks(2) == "200" and not sysinfo._start_ticks(6)
    # A machine without systemd, or one of which only a part is seen.
    monkeypatch.setattr(sysinfo.os, "listdir", lambda path: ["2"])
    assert sysinfo.running_units() is None
    monkeypatch.setattr(sysinfo.os.path, "isdir", lambda path: False)
    assert sysinfo.running_units() is None


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt",
                    reason="needs links")
def test_a_unit_is_found_under_its_real_name_too(tmp_path, monkeypatch):
    monkeypatch.setattr(sysinfo, "_UNIT_DIRS", (str(tmp_path),))
    (tmp_path / "sniproxy2.service").write_text("[Service]\n")
    (tmp_path / "sniproxy.service").symlink_to(tmp_path / "sniproxy2.service")
    (tmp_path / "relay.service").symlink_to("/dev/null")
    assert sysinfo._names_of("sniproxy") == {"sniproxy.service",
                                             "sniproxy2.service"}
    assert sysinfo._names_of("sniproxy.service") == sysinfo._names_of(
        "sniproxy")
    assert sysinfo._names_of("relay") == {"relay.service"}
    monkeypatch.setattr(sysinfo, "show_units", lambda *a: [None])
    monkeypatch.setattr(sysinfo, "running_units",
                        lambda: {"sniproxy2.service": [os.getpid()]})
    assert sysinfo.UnitWatch().look(["sniproxy"])[0]["alive"] is True


# -- this machine's addresses ------------------------------------------

def test_no_address_is_not_remembered(state, systemd, told, monkeypatch):
    """`ip` was late, or it is early in the boot. dnsdist hangs."""
    world = World(state, systemd, monkeypatch, "auto")
    mine, clock = [], [1000.0]
    monkeypatch.setattr("smartdns_dash.config.local_addresses",
                        lambda: list(mine))
    monkeypatch.setattr("smartdns_dash.state.time.monotonic",
                        lambda: clock[0])
    world.put("dnsdist", "hanging")
    state.poll()
    assert ("critical", "service:dnsdist:down") not in told
    mine[:] = ["10.0.0.5"]
    clock[0] += 15
    state.poll()
    assert ("critical", "service:dnsdist:down") in told


def test_an_ip_that_is_late_when_dns_is_silent_hides_nothing(
        state, systemd, told, monkeypatch):
    world = World(state, systemd, monkeypatch, "auto")
    state.poll()
    monkeypatch.setattr("smartdns_dash.config.local_addresses", lambda: [])
    world.put("dnsdist", "hanging")
    assert state.poll()["dnsdist"]["state"] == "mute"
    assert ("critical", "service:dnsdist:down") in told


def test_an_address_that_moved_away_is_not_asked(state, monkeypatch):
    """To the other server, say: that one would answer for a dead dnsdist."""
    mine = ["10.0.0.5"]
    monkeypatch.setattr("smartdns_dash.config.local_addresses",
                        lambda: list(mine))
    monkeypatch.setattr("smartdns_dash.addresses.is_local",
                        lambda ip: ip in mine)
    state.cfg.dns_check, state.cfg.local_ip = "auto", "10.0.0.5"
    assert state.dns_targets() == ["10.0.0.5"]
    mine[:] = ["10.0.0.9"]
    assert state.dns_targets() == ["10.0.0.9"]


@pytest.mark.skipif(os.name == "nt", reason="needs Linux")
def test_an_address_of_this_machine_is_known_without_a_process():
    from smartdns_dash import addresses
    assert addresses.is_local("127.0.0.1")
    assert not addresses.is_local("not an address")


def test_a_late_console_waits_only_while_dns_is_answered(state, told):
    state.cfg.dns_check = "off"
    state.poll()
    state._console_ok_until, state.console.no_answer = 0.0, True
    state.problem = "the console did not answer within 3 s"
    state.poll()
    assert told == [("warning", "dnsdist:console")]


def test_a_console_that_never_worked_does_not_make_dnsdist_dead(
        state, systemd, told, monkeypatch):
    """No key for it, say, and DNS is not asked: nothing is known, whatever
    systemctl does."""
    World(state, systemd, monkeypatch, "off")
    monkeypatch.setattr(state.console, "problem", lambda: "refused")
    systemd.fails = LATE
    for _ in range(UNSURE):
        state.poll()
    assert ("warning", "dnsdist:console") in told
    assert not [t for t in told if t[0] == "critical"]
