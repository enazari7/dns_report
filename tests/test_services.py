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
            props = self.units.get(cmd[2], {
                "ActiveState": "inactive", "SubState": "dead", "MainPID": "0"})
            out = "".join(f"{k}={props[k]}\n" for k in cmd[4].split(",")
                          if k in props)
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
                        lambda pid: st.listens)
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
