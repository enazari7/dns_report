"""What the server and the dashboard use: reading it, keeping a week of it, and
warning when the dashboard itself becomes a burden."""

from __future__ import annotations

import re
import sqlite3
import subprocess
import time

import pytest

from smartdns_dash import checks, resources
from smartdns_dash.resources import FIELDS, Sampler
from smartdns_dash.store import NullStore, Store

GROUP = "/sys/fs/cgroup/system.slice/smartdns-dashboard.service"
MB = 1 << 20


class Proc:
    """A pretend /proc and /sys, and the clock that goes with it."""

    def __init__(self):
        self.files: dict[str, str] = {}
        self.clock = 1000.0
        self.busy = self.idle = self.rx = self.tx = self.own_us = 0
        self.mem, self.cache = 100 * MB, 0
        self.cards = {"eth0"}
        self.write()

    def write(self):
        net = "".join(
            f"  {name}: {self.rx} 1 0 0 0 0 0 0 {self.tx} 1 0 0 0 0 0 0\n"
            for name in ("lo", "eth0", "tun0"))
        self.files.update({
            "/proc/stat": f"cpu  {self.busy} 0 0 {self.idle} 0 0 0 0 0 0\n",
            "/proc/meminfo": "MemTotal: 1000 kB\nMemFree: 10 kB\n"
                             "MemAvailable: 400 kB\nSwapTotal: 100 kB\n"
                             "SwapFree: 75 kB\n",
            "/proc/net/dev": "head\nhead\n" + net,
            "/proc/self/cgroup": "0::/system.slice/smartdns-dashboard.service",
            "/proc/sys/net/netfilter/nf_conntrack_count": "50\n",
            "/proc/sys/net/netfilter/nf_conntrack_max": "200\n",
            GROUP + "/cpu.stat": f"usage_usec {self.own_us}\nuser_usec 1\n",
            GROUP + "/cpu.max": "60000 100000\n",
            GROUP + "/memory.current": f"{self.mem}\n",
            GROUP + "/memory.max": f"{512 * MB}\n",
            GROUP + "/memory.peak": f"{300 * MB}\n",
            GROUP + "/memory.stat": f"anon 1\ninactive_file {self.cache}\n",
        })

    def minute(self, cpu=0.0, own_cores=0.0, rx=0, tx=0):
        """Let one go by, with this much used in it."""
        self.clock += 60
        self.busy += round(6000 * cpu)
        self.idle += round(6000 * (1 - cpu))
        self.own_us += round(60e6 * own_cores)
        self.rx += 60 * rx
        self.tx += 60 * tx
        self.write()


@pytest.fixture
def proc(monkeypatch):
    p = Proc()
    monkeypatch.setattr(resources, "_read", lambda path: p.files.get(path, ""))
    monkeypatch.setattr(resources.os.path, "exists", lambda path: (
        path == GROUP + "/cpu.stat"
        or any(path == f"/sys/class/net/{c}/device" for c in p.cards)))
    monkeypatch.setattr(resources.os, "getloadavg", lambda: (1.5, 1, 1),
                        raising=False)
    monkeypatch.setattr(resources, "disk", lambda path: {
        "path": path, "used": 30, "size": 100, "percent": 30.0,
        "device": len(path)})

    class Clock:
        @staticmethod
        def monotonic():
            return p.clock

        @staticmethod
        def time():
            return 1_000_000 + p.clock
    monkeypatch.setattr(resources, "time", Clock)
    return p


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "h.db"))
    yield s
    s.close()


def test_one_sample_has_everything_as_a_rate_or_a_share(proc, store):
    s = Sampler(store)
    assert s.sample() is None                   # a rate needs two
    proc.minute(cpu=0.25, own_cores=0.06, rx=1000, tx=2000)
    row = s.sample()
    assert set(row) == {"ts", *FIELDS, "steal"}
    assert (row["cpu"], row["load1"], row["mem"], row["swap"]) == (
        25.0, 1.5, 60.0, 25.0)
    assert (row["disk_root"], row["disk_log"]) == (30.0, 30.0)
    assert (row["conntrack"], row["conntrack_n"]) == (25.0, 50)
    # Only the real card, or the tunnel's traffic would count twice.
    assert (row["net_rx"], row["net_tx"]) == (1000, 2000)
    # 0.06 cores are a tenth of the 60% that systemd allows.
    assert row["self_cpu"] == 10.0
    assert row["self_mem"] == 19.5 and row["self_mem_peak"] == 300 * MB
    assert row["db_bytes"] > 0


def test_sampling_starts_no_process(proc, store, monkeypatch):
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: pytest.fail("started a process"))
    s = Sampler(store)
    for _ in range(3):
        proc.minute()
        s.sample()
    assert len(s.recent) == 2


def test_counters_that_start_again_give_zero_and_not_less(proc, store):
    s = Sampler(store)
    proc.rx = 10_000
    proc.write()
    s.sample()
    proc.rx = 0
    proc.minute()
    assert s.sample()["net_rx"] == 0


def test_on_a_kernel_without_these_files_the_rest_still_works(proc, store):
    for path in list(proc.files):
        if "conntrack" in path or path.endswith("memory.peak"):
            del proc.files[path]
    s = Sampler(store)
    s.sample()
    proc.clock += 60
    row = s.sample()
    assert row["conntrack"] is None and row["self_mem_peak"] is None
    assert row["mem"] == 60.0


def test_outside_of_a_service_there_is_no_group(proc):
    proc.files["/proc/self/cgroup"] = "0::/user.slice/session-1.scope"
    assert resources.own_cgroup() is None


def test_samples_are_written_five_at_a_time_and_at_the_end(proc, store,
                                                           monkeypatch):
    writes = []
    real = store.add_samples
    monkeypatch.setattr(store, "add_samples",
                        lambda rows: (writes.append(len(rows)), real(rows)))
    s = Sampler(store)
    for _ in range(13):
        proc.minute()
        s.sample()
    s.flush()
    s.flush()
    assert writes == [5, 5, 2]
    assert len(store.samples(0, 60)) == 12


def test_the_chart_also_shows_what_is_not_written_yet(proc, store):
    s = Sampler(store)
    for _ in range(8):
        proc.minute(cpu=0.5)
        s.sample()
    view = s.view(3)
    assert [r["cpu"] for r in view["series"]] == [50.0] * 7
    assert view["now"]["cpu"] == 50.0 and view["peaks"]["cpu"]["value"] == 50.0


def test_without_a_history_the_last_hours_are_still_there(proc):
    s = Sampler(NullStore())
    for _ in range(11):
        proc.minute(cpu=0.5)
        s.sample()
    assert len(s.view(3)["series"]) == 10
    assert {r["cpu"] for r in s.view(24)["series"]} == {50.0}


# --------------------------------------------------------------------------
# a week
# --------------------------------------------------------------------------

def row(ts, cpu):
    return {"ts": ts, **dict.fromkeys(FIELDS), "cpu": cpu}


def count(store, table):
    with sqlite3.connect(store.path) as db:
        return db.execute(f"SELECT COUNT(*), MIN(ts) FROM {table}").fetchone()


def test_a_day_of_minutes_a_week_of_five_minutes_and_then_nothing(store):
    start, days = 1_700_006_400, 9              # midnight
    for first in range(0, days * 1440, 60):
        store.add_samples([row(start + 60 * m, m % 5)
                           for m in range(first, first + 60)])
    newest = start + 60 * (days * 1440 - 1)
    n, oldest = count(store, "samples")
    assert 1440 <= n <= 1446 and newest - oldest < 86400 + 300
    n, oldest = count(store, "samples_5m")
    assert 6 * 288 - 1 <= n <= 6 * 288 + 1
    assert newest - oldest <= 7 * 86400
    week = store.samples(newest - 7 * 86400, 1800)
    assert {r["cpu"] for r in week} == {2.0}    # the mean of 0 1 2 3 4
    assert len(week) in (7 * 48, 7 * 48 + 1)


def test_a_peak_outlives_the_averaging(store):
    start = 1_700_006_400
    store.add_samples([row(start, 99)])
    store.add_samples([row(start + 300, 5)])        # later on the same day
    for day in range(1, 7):
        store.add_samples([row(start + day * 86400, 5)])
    now = start + 6 * 86400
    assert store.sample_peaks(now - 7 * 86400)["cpu"] == {
        "value": 99, "ts": start}
    store.add_samples([row(start + 9 * 86400, 5)])
    assert store.sample_peaks(start + 2 * 86400)["cpu"]["value"] == 5


def test_a_history_from_before_this_version_gets_the_tables(store):
    for table in ("samples", "samples_5m", "sample_peaks", "health_checks"):
        store._exec(f"DROP TABLE {table}")
    store.close()
    reader = Store(store.path, read_only=True)  # `status` before the restart
    assert reader.saved_checks() == []
    reader.close()
    again = Store(store.path)
    again.add_samples([row(60, 1)])
    assert len(again.samples(0, 60)) == 1
    again.close()


def test_a_clock_that_was_ahead_leaves_nothing_behind(store):
    """Thirty days ahead for a while, then put right: the week before is
    still there, and nothing from the future shows or stays."""
    start = 1_700_006_400
    for day in range(6):
        store.add_samples([row(start + day * 86400 + m * 60, 10)
                           for m in range(5)])
    ahead = start + 36 * 86400
    store.add_samples([row(ahead, 99)], prune=False)
    assert count(store, "samples_5m")[1] == start       # nothing thrown away
    back = start + 6 * 86400
    store.add_samples([row(back, 10)])
    assert max(r["ts"] for r in store.samples(0, 60)) <= back
    assert store.sample_peaks(start)["cpu"]["value"] == 10
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT COUNT(*) FROM samples WHERE ts > ?",
                          (back + 300,)).fetchone() == (0,)


def test_rows_from_the_future_are_not_shown_even_before_they_go(store,
                                                                monkeypatch):
    now = 1_700_006_400
    store.add_samples([row(now - 60, 1), row(now, 2)])
    monkeypatch.setattr("smartdns_dash.store.time.time", lambda: now - 3600)
    assert store.samples(0, 60) == []
    assert store.sample_peaks(0) == {}


def test_the_sampler_holds_back_pruning_after_the_clock_jumps(proc):
    class Keeping(NullStore):
        got: list = []

        def __init__(self):
            super().__init__()
            self.enabled = True

        def add_samples(self, rows, prune=True):
            self.got.append(prune)
    k = Keeping()
    s = Sampler(k)
    s.sample()
    proc.minute()
    s.sample()
    s.flush()
    proc.minute()
    s.sample(now=1_000_000 + proc.clock + 30 * 86400)   # the clock jumped
    s.flush()
    assert k.got == [True, False]


def test_a_newer_or_older_version_can_write_the_samples(store):
    """A column added by a later version, or one that an older version
    did not have, does not stop writing (rollback after an update)."""
    store._exec("ALTER TABLE samples ADD COLUMN from_the_future REAL")
    store.add_samples([row(60, 1)])
    assert store.error is None and len(store.samples(0, 60)) == 1
    store._exec("DROP TABLE samples_5m")
    store._exec("CREATE TABLE samples_5m (ts INTEGER PRIMARY KEY, cpu REAL)")
    store.close()
    again = Store(store.path)
    again.add_samples([row(60 + 2 * 86400, 3)])
    assert again.error is None
    assert again.samples(0, 300)[0]["cpu"] == 1.0
    again.close()


def test_steal_is_shown_beside_the_processor(cfg, proc, store, monkeypatch):
    """On a crowded host the processor looks busy although this server does
    little: the check says how much of it the host took."""
    monkeypatch.setattr(resources, "disks", lambda: [])
    s = Sampler(store)
    user, idle, steal = 100, 900, 0
    for _ in range(6):
        proc.files["/proc/stat"] = (
            f"cpu  {user} 0 0 {idle} 0 0 0 {steal} 0 0\n")
        s.sample()
        proc.clock += 60
        user, idle, steal = user + 2600, idle + 400, steal + 3000
    assert s.recent[-1]["steal"] == 50.0 and s.recent[-1]["cpu"] == 93.3
    look = checks.Look(cfg, None, None, s, checks.ErrorCounter())
    r = checks.server(look)
    cpu = next(p for p in r.problems if p.key == "cpu")
    assert "Of this, 50% is steal" in cpu.detail["en"]
    assert "steal" in cpu.detail["fa"]
    assert any("steal 50%" in d["en"] for d in r.details
               if isinstance(d, dict))


def test_a_hybrid_host_has_its_group_under_unified(monkeypatch):
    unified = "/sys/fs/cgroup/unified/system.slice/smartdns-dashboard.service"
    monkeypatch.setattr(resources, "_read", lambda path: (
        "1:name=systemd:/system.slice/smartdns-dashboard.service\n"
        "0::/system.slice/smartdns-dashboard.service"))
    monkeypatch.setattr(resources.os.path, "exists",
                        lambda path: path == unified + "/cpu.stat")
    assert resources.own_cgroup() == unified


# --------------------------------------------------------------------------
# the warning about the dashboard itself
# --------------------------------------------------------------------------

@pytest.mark.parametrize("cores,mem,cache,minutes,expected", [
    (0.17, 100, 0, 10, set()),                  # 28% of the quota
    (0.20, 100, 0, 9, set()),                   # not long enough
    (0.20, 100, 0, 10, {"cpu"}),                # 33%
    (0, 350, 0, 10, set()),                     # 68% of the memory
    (0, 400, 0, 10, {"memory"}),                # 78%
    (0, 400, 200, 10, set()),                   # half of it is file cache
])
def test_the_dashboard_warns_about_itself_after_ten_minutes(
        cfg, proc, cores, mem, cache, minutes, expected):
    proc.mem, proc.cache = mem * MB, cache * MB
    proc.write()
    s = Sampler(NullStore())
    s.sample()
    for _ in range(minutes):
        proc.minute(own_cores=cores)
        s.sample()
    got = checks.dashboard(checks.Look(cfg, None, None, s, None))
    assert {p.key for p in got.problems} == expected
    assert all(p.severity == "warning" for p in got.problems)


def test_one_calm_minute_starts_the_ten_again(cfg, proc):
    s = Sampler(NullStore())
    s.sample()
    for n in range(15):
        proc.minute(own_cores=0.0 if n == 8 else 0.5)
        s.sample()
    assert not s.over("self_cpu", 30)


# --------------------------------------------------------------------------
# the web side
# --------------------------------------------------------------------------

def test_a_chart_may_ask_for_the_fields_it_draws(client):
    s = client.app.state.dash.sampler
    now = int(time.time())
    rows = [{**dict.fromkeys(FIELDS), "ts": now - 60 * n, "cpu": 5.0,
             "net_rx": 1000 * n, "net_tx": 7} for n in range(3, 0, -1)]
    s.store.add_samples(rows)
    s.recent.append({**rows[-1], "steal": None})
    for hours, step in ((1, 60), (6, 300), (24, 300), (168, 1800)):
        r = client.get(f"/api/resources?hours={hours}&fields=net_rx,net_tx")
        got = r.json()
        assert got["step"] == step and got["enabled"] is True
        assert got["series"] and all(
            set(row) == {"ts", "net_rx", "net_tx"} for row in got["series"])
        assert got["now"] == {"ts": now - 60, "net_rx": 1000, "net_tx": 7}
        assert got["peaks"]["net_rx"]["value"] == 3000      # bytes a second
        assert set(got["peaks"]) == {"net_rx", "net_tx"}
    # Without the parameter everything, as before.
    whole = client.get("/api/resources?hours=3").json()
    assert set(whole["series"][0]) == {"ts", *FIELDS}
    assert "cpu" in whole["peaks"]


@pytest.mark.parametrize("fields", [
    "steal", "net_rx,", "net_rx,nothing", "ts) FROM samples --", "*"])
def test_only_fields_of_a_sample_can_be_asked_for(client, fields):
    r = client.get("/api/resources", params={"hours": 6, "fields": fields})
    assert r.status_code == 400


def test_chosen_fields_without_a_history(proc):
    s = Sampler(NullStore())
    for _ in range(8):
        proc.minute(rx=1000, tx=2000)
        s.sample()
    for hours in (1, 6):
        got = s.view(hours, ("net_rx",))
        assert {tuple(r) for r in got["series"]} == {("ts", "net_rx")}
        assert set(got["now"]) == {"ts", "net_rx"}
        assert got["peaks"]["net_rx"]["value"] == 1000


def test_the_charts_have_three_spans(client):
    r = client.get("/api/resources?hours=168").json()
    assert r["enabled"] is True and r["step"] == 1800
    assert set(r) >= {"series", "now", "peaks", "limits"}
    assert client.get("/api/resources?hours=5").status_code == 400


# -- the dashboard's own runs (1.9.5) ------------------------------------------

class Clock:
    """The clock of the machine and its monotonic time."""

    def __init__(self, monkeypatch, now=1_800_000_000.0):
        self.now, self.mono = now, 1000.0
        monkeypatch.setattr(time, "time", lambda: self.now)
        monkeypatch.setattr(time, "monotonic", lambda: self.mono)

    def go(self, seconds):
        self.now += seconds
        self.mono += seconds


@pytest.fixture
def clock(monkeypatch):
    return Clock(monkeypatch)


def run(path, clock, minutes, clean=True):
    """One run of the dashboard; what it noted."""
    store = Store(path)
    store.begin_run()
    for _ in range(minutes):
        clock.go(60)
        store.note_alive(50)
    if clean:
        clock.go(20)
        store.end_run()
        store.note_alive(0)                 # too late: it has ended
    store.close()


def down(path, clock, hours=24):
    store = Store(path)
    got = store.pauses(clock.now - hours * 3600, clock.now)
    store.close()
    return [(to - at) for at, to in got]


def test_a_restart_is_a_pause_from_the_last_run_to_this_one(tmp_path, clock):
    path = str(tmp_path / "h.db")
    run(path, clock, 10)
    assert down(path, clock) == []          # nothing is known before it
    at = clock.now
    clock.go(6)
    run(path, clock, 5)
    store = Store(path)
    assert store.pauses(at - 60, clock.now) == [[int(at), int(at + 6)]]
    assert store.pauses(at + 60, clock.now) == []       # not in this range
    store.close()


def test_a_crash_is_a_pause_from_when_it_was_last_noted(tmp_path, clock):
    path = str(tmp_path / "h.db")
    run(path, clock, 10, clean=False)
    clock.go(30)                            # it ran on, then it died
    clock.go(5)
    run(path, clock, 1)
    assert down(path, clock) == [35]


def test_a_hand_over_within_a_second_is_no_pause(tmp_path, clock):
    path = str(tmp_path / "h.db")
    run(path, clock, 3)
    clock.go(1)
    run(path, clock, 3)
    assert down(path, clock) == []


def test_two_processes_at_once_are_no_pause(tmp_path, clock):
    """The old one is still there when the new one starts."""
    path = str(tmp_path / "h.db")
    old = Store(path)
    old.begin_run()
    clock.go(60)
    old.note_alive(0)
    clock.go(40)
    new = Store(path)
    new.begin_run()
    clock.go(3)
    old.end_run()
    clock.go(60)
    new.note_alive(0)
    assert new.pauses(0, clock.now) == []
    old.close()
    new.close()


@pytest.mark.parametrize("jump", [7200, -7200])
def test_a_clock_that_is_set_is_no_pause(tmp_path, clock, jump):
    path = str(tmp_path / "h.db")
    store = Store(path)
    store.begin_run()
    clock.go(3600)
    store.note_alive(0)
    clock.now += jump
    clock.go(60)
    store.note_alive(0)
    clock.go(60)
    store.end_run()
    store.close()
    assert down(path, clock) == []
    clock.go(200)
    run(path, clock, 2)
    assert down(path, clock) == [200]       # and the next one is known again


def test_a_start_with_a_clock_that_is_behind_says_nothing(tmp_path, clock):
    path = str(tmp_path / "h.db")
    run(path, clock, 5)
    clock.go(100)
    clock.now -= 86400
    run(path, clock, 0)
    clock.now += 86400
    clock.go(30)
    run(path, clock, 1)
    assert all(n < 200 for n in down(path, clock, 72))


def test_what_another_version_measured_is_no_pause(tmp_path, clock):
    """Back to 1.9.4 for an hour, which notes no runs, and forward again."""
    path = str(tmp_path / "h.db")
    run(path, clock, 5)
    clock.go(3600)
    store = Store(path)
    store.add_ping([("icmp:198.51.100.40@", int(clock.now) - 60, b"\x01\x01")])
    store.close()
    clock.go(5)
    run(path, clock, 1)
    assert down(path, clock) == []


def test_the_minute_that_is_written_anyway_notes_the_run(tmp_path, clock):
    path = str(tmp_path / "h.db")
    store = Store(path)
    store.begin_run()
    writes = []
    clock.go(62)
    store.add_ping([("icmp:198.51.100.40@", int(clock.now) - 62, b"\x01\x01")])
    store._conn.set_trace_callback(writes.append)
    store.note_alive()                      # not again
    assert writes == []
    store._conn.set_trace_callback(None)
    assert store._query("SELECT started_at AS at FROM service_starts")[0][
        "at"] == clock.now
    clock.go(71)                            # without a ping target
    store.note_alive()
    assert store._query("SELECT started_at AS at FROM service_starts")[0][
        "at"] == clock.now
    store.close()


def test_the_runs_go_with_the_history(tmp_path, clock):
    path = str(tmp_path / "h.db")
    run(path, clock, 5)
    clock.go(20 * 86400)
    run(path, clock, 5)
    store = Store(path, retention_days=14)
    store.prune(force=True)
    assert len(store._query("SELECT 1 FROM service_starts")) == 1
    assert store.pauses(0, clock.now) == []
    store.close()


def test_the_runs_are_no_restart_of_a_service(tmp_path, clock):
    from smartdns_dash.store import RUNS
    assert not re.fullmatch(r"[A-Za-z0-9:_.\\-]+", RUNS)     # no unit's name
    store = NullStore()
    store.begin_run()
    store.note_alive(0)
    store.end_run()
    assert store.pauses(0, clock.now) == []


def test_a_service_that_starts_and_stops_has_one_run(cfg):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    for _ in range(2):
        app = create_app(cfg)
        with TestClient(app):
            assert app.state.dash.store._run is not None
    store = Store(cfg.history_path)
    rows = store._query("SELECT unit, restart FROM service_starts "
                        "WHERE unit = '@dashboard' ORDER BY start_key")
    assert [r["restart"] for r in rows] == [0, 1]
    store.close()
