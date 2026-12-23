"""What the status poll says when something it needs does not work, when the
dashboard was just restarted, and when the clock was wrong for a while."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time

import pytest

from smartdns_dash import alerts, checks, config, i18n, ping, resources, update
from smartdns_dash.activity import collector as coll
from smartdns_dash.resources import FIELDS
from smartdns_dash.sources import dnsdist as dd
from smartdns_dash.sources import sysinfo
from smartdns_dash.state import AppState
from smartdns_dash.store import NullStore, Store

linux = pytest.mark.skipif(sys.platform == "win32", reason="needs Linux")
DAY = 86400
UP = {"ActiveState": "active", "SubState": "running",
      "MainPID": str(os.getpid())}
DEAD = {"ActiveState": "inactive", "SubState": "dead", "MainPID": "0"}


class Told(alerts.Notifier):
    name = "told"

    def __init__(self):
        super().__init__()
        self.sent: list[tuple[str, str]] = []

    def enabled(self):
        return True

    def send(self, event, lang="en"):
        self.sent.append((event["severity"], event["fingerprint"]))
        return True


class World:
    """The services of a server, and a dashboard that can be restarted."""

    def __init__(self, cfg, monkeypatch):
        self.cfg, self.units = cfg, {"sniproxy": UP, "dnsdist": UP}
        self.silent, self.console, self.late = False, None, False
        self.now: AppState | None = None
        self.sent: list[tuple[str, str]] = []
        cfg.restart = ["sniproxy", "dnsdist"]
        old = time.time() - 7 * DAY
        for path in (cfg.domains, cfg.generated_proxy):
            if path and os.path.exists(path):
                os.utime(path, (old, old))
        monkeypatch.setattr(sysinfo, "show_units", lambda units, p, run=None: [
            None if self.silent else self.units.get(u, DEAD) for u in units])
        monkeypatch.setattr(sysinfo, "running_units", lambda: {
            f"{u}.service": [os.getpid()] for u, p in self.units.items()
            if p is UP})
        monkeypatch.setattr(sysinfo, "accepts_connections",
                            lambda *a: self.units.get("sniproxy") is UP)
        monkeypatch.setattr(dd, "answers", lambda *a, **k: self.units.get(
            "dnsdist") is UP)
        monkeypatch.setattr(AppState, "dns_targets",
                            lambda s, again=False: ["10.0.0.5"])

    def restart(self) -> AppState:
        if self.now:
            self.now.store.close()
        s = self.now = AppState(self.cfg)
        told = Told()
        told.sent = self.sent
        s.notifiers = [told]

        def problem():
            s.console.no_answer = self.late
            return self.console or (
                None if self.units.get("dnsdist") is UP
                else i18n.M("refused", "رد شد"))
        s.console.problem = problem
        s.console.available = lambda: None
        return s

    def poll(self, times: int = 1) -> dict:
        for _ in range(times):
            st = self.now.status_cache = self.now._status_once(True)
            self.now._alerts_once(st)
            assert "error" not in self.now.alert_summary
        return st

    def open(self) -> list[str]:
        return sorted(e["fingerprint"] for e in self.now.store.open_events())

    def news(self) -> list[tuple[str, str]]:
        got = list(self.sent)
        self.sent.clear()
        return got


@pytest.fixture
def world(cfg, monkeypatch):
    w = World(cfg, monkeypatch)
    w.restart()
    yield w
    w.now.store.close()


def polls(state, until, seconds=30.0):
    """The real loop, until something is true."""
    async def go():
        state._loop = asyncio.get_running_loop()
        task = asyncio.create_task(state._poll_status())
        end = time.monotonic() + seconds
        while not until() and time.monotonic() < end:
            await asyncio.sleep(0.02)
        assert not task.done()
        task.cancel()
        assert until()
    asyncio.run(go())


# -- a part of the poll that fails (1.9.7) -------------------------------------

@pytest.mark.parametrize("part", ["_note_update", "prune", "note_alive",
                                  "publish"])
def test_a_side_job_that_fails_does_not_replace_the_status(
        world, monkeypatch, part, capsys):
    s = world.now
    world.units.clear()
    ran = []

    def full(*a, **k):
        ran.append(part)
        raise OSError(28, "No space left on device")
    monkeypatch.setattr({"_note_update": s, "publish": s.broadcaster}.get(
        part, s.store), part, full)
    last = []
    if part != "prune":
        monkeypatch.setattr(s.store, "prune", lambda: last.append(1))
    polls(s, lambda: ran and (last or part == "prune"))
    assert s.status_cache["services"] and "error" not in s.status_cache
    o = s.overview()
    assert (o["server"]["level"], o["proxy"]["level"]) == ("bad", "bad")
    assert {"service:sniproxy:down", "service:dnsdist:down"} <= set(
        world.open())                       # and the alerts are not lost
    assert "No space left" in capsys.readouterr().out


def test_an_update_that_cannot_be_noted_does_not_hide_the_services(
        world, monkeypatch):
    s = world.now
    world.units.clear()
    folder = update.folder(world.cfg)
    os.makedirs(folder, exist_ok=True)
    now = time.time()
    with open(os.path.join(folder, "state.json"), "w") as fh:
        json.dump({"result": "ok", "updated": now, "started": now - 60,
                   "version": "9.9.9", "from": "9.9.8", "by": "admin",
                   "error": "", "step": "done"}, fh)
    real, tried = os.open, []

    def full(path, flags, *a, **k):
        if str(path).endswith("state.json.tmp"):
            tried.append(path)
            raise OSError(28, "No space left on device")
        return real(path, flags, *a, **k)
    monkeypatch.setattr(os, "open", full)
    polls(s, lambda: tried)
    assert s.overview()["server"]["level"] == "bad"


def test_the_same_trouble_is_said_once(world, capsys):
    async def go():
        for why in ("full", "full", "", "full", "read-only"):
            async def job(why=why):
                if why:
                    raise OSError(why)
            await world.now._apart("a job", job())
    asyncio.run(go())
    assert capsys.readouterr().out.count("status poll: a job") == 3


@pytest.mark.parametrize("before", [True, False])
def test_a_status_that_cannot_be_made_is_not_a_healthy_server(
        world, monkeypatch, before):
    s = world.now
    if before:                              # down, and then nothing is known
        world.units.clear()
        world.poll()
        world.news()

    def broken(poll=False):
        raise OSError(5, "Input/output error")
    monkeypatch.setattr(s, "_status_once", broken)
    seen = [] if before else [s.overview()]         # before the first poll
    polls(s, lambda: s.status_cache.get("error"))
    assert "Input/output error" in s.status_cache["error"]
    assert "services" not in s.status_cache
    for o in [*seen, s.overview()]:
        want = "bad" if before else "warn"
        assert (o["server"]["level"], o["proxy"]["level"]) == (want, want)
        said = {f["id"]: f for p in ("server", "proxy")
                for f in o[p]["findings"]}
        assert "Input/output error" in said["dashboard:status"]["detail"]["fa"]
        assert ("service:sniproxy:unknown" in said) is not before
    assert world.news() == []               # once is no news


def test_a_status_that_stays_away_is_told_and_ends(world, monkeypatch):
    s = world.now
    world.units = {"sniproxy": UP}
    world.poll()
    assert world.news() == [("critical", "service:dnsdist:down")]
    works = s._status_once
    monkeypatch.setattr(s, "_status_once",
                        lambda poll=False: json.loads("no status"))

    async def go(n):
        for _ in range(n):
            await s._apart("the status", s._new_status())
            await s._apart("the alerts", s._new_alerts())
    asyncio.run(go(sysinfo.UNSURE_AFTER - 1))
    assert world.news() == []
    asyncio.run(go(3))
    assert world.news() == [("warning", "dashboard:status")]
    assert world.open() == ["dashboard:status", "service:dnsdist:down"]
    monkeypatch.setattr(s, "_status_once", works)
    asyncio.run(go(2))
    assert world.news() == [("resolved", "dashboard:status")]
    assert world.open() == ["service:dnsdist:down"]


def test_the_metrics_say_nothing_that_is_not_known(world):
    from smartdns_dash.app import _render_metrics

    def names():
        return {line.split("{")[0] for line in _render_metrics(
            world.cfg, world.now).splitlines() if not line.startswith("#")}
    world.poll()
    of_status = {"smartdns_service_healthy", "smartdns_config_stale",
                 "smartdns_config_stale_seconds",
                 "smartdns_allowlist_entries", "smartdns_allowlist_problems"}
    assert of_status <= names()
    world.now.status_cache = {"ts": time.time(), "error": "Input/output"}
    assert not of_status & names()
    assert {"smartdns_dashboard_up", "smartdns_events_open",
            "smartdns_feed_buffered_rows"} <= names()


# -- a restart while something is wrong (1.9.7) ---------------------------------

@pytest.fixture
def recorder(world):
    """The activity log's recorder, as its status file tells it."""
    cfg = world.cfg
    cfg.activity_enabled = True
    cfg.activity_dir = os.path.join(os.path.dirname(cfg.history_path), "act")
    os.makedirs(cfg.activity_dir, exist_ok=True)

    def says(kind):
        st = {"state": "recording", "updated": time.time(),
              "pid": os.getpid(), "interfaces": {}}
        if kind == "failed":
            st.update(state="failed", error="no such device")
        elif kind == "capped":
            st.update(state="capped", disk={
                "why": "disk", "percent": 91, "max_percent": 85})
        elif kind == "disk":
            st["disk"] = {"near": "disk", "percent": 80, "max_percent": 85}
        elif kind == "stopped":
            st.update(state="stopped", error="")
        coll.write_file(cfg, st)
    return says


def begins(world):
    s = world.restart()
    time.sleep(0.01)
    s.collector_since = coll.service_started()
    return s


@pytest.mark.parametrize("kind, name", [
    ("failed", "activity:capture"), ("capped", "activity:capped"),
    ("disk", "activity:disk")])
def test_a_restart_does_not_end_a_problem_of_the_recorder(
        world, recorder, kind, name):
    recorder(kind)
    world.poll(2)
    assert [f for _, f in world.news()] == [name]
    if kind != "failed":
        recorder("stopped")                 # in order, by the restart
        world.poll()
    for _ in range(2):
        begins(world)
        world.poll(3)                       # it has not reported yet
        assert (world.news(), world.open()) == ([], [name])
        assert name in [f["id"] for f in
                        world.now.overview()["server"]["findings"]]
        recorder(kind)
        world.poll(2)
        assert (world.news(), world.open()) == ([], [name])
    # And one that ended meanwhile is told as ended, once.
    begins(world)
    world.poll()
    recorder("fine")
    world.poll(3)
    assert (world.news(), world.open()) == ([("resolved", name)], [])


def test_a_recorder_that_never_reports_does_not_end_the_problem(
        world, recorder):
    recorder("capped")
    world.poll()
    world.news()
    s = begins(world)
    s.collector_since -= 400
    old = coll.read_status(world.cfg)
    coll.write_file(world.cfg, {**old, "updated": time.time() - 4000})
    world.poll(2)
    assert world.news() == [("warning", "activity:collector")]
    assert world.open() == ["activity:capped", "activity:collector"]


@pytest.mark.parametrize("alerts_on", [True, False])
def test_a_log_that_was_switched_off_has_no_problem_any_more(
        world, recorder, alerts_on):
    recorder("capped")
    world.poll()
    world.news()
    world.cfg.activity_enabled = False
    s = world.restart()
    if alerts_on:
        world.poll(2)
        assert world.news() == [("resolved", "activity:capped")]
    else:
        s._close_only(s._status_once(True))
    assert world.open() == []


def test_a_restart_does_not_end_a_problem_of_the_recorder_in_health(
        world, recorder):
    from smartdns_dash.checks import CHECKS
    check = [c for c in CHECKS if c.id == "activity"]
    recorder("capped")
    world.now.health.run(check)
    world.poll()
    assert "health:activity" in world.open()
    world.news()
    recorder("stopped")
    s = begins(world)
    s.health.run(check)
    assert s.health.results["activity"]["level"] == "bad"
    world.poll()
    assert world.news() == [] and "health:activity" in world.open()
    recorder("capped")
    s.health.run(check)
    world.poll()
    assert world.news() == []
    recorder("fine")
    s.health.run(check)
    world.poll()
    assert ("resolved", "health:activity") in world.news()


def test_a_restart_does_not_end_a_console_that_does_not_answer(world):
    world.console, world.late = i18n.M("no answer in 3 s", "بی‌جواب"), True
    n = sysinfo.UNSURE_AFTER
    world.poll(n + 1)
    assert world.news() == [("warning", "dnsdist:console")]
    for _ in range(2):
        world.restart()
        assert world.now.overview()["server"]["level"] == "warn"
        world.poll(n + 2)
        assert (world.news(), world.open()) == ([], ["dnsdist:console"])
    world.restart()
    world.poll()
    world.console = None                    # answers again
    world.poll(3)
    assert (world.news(), world.open()) == (
        [("resolved", "dnsdist:console")], [])
    world.restart()                         # it was known to be well
    world.poll()
    world.console = i18n.M("late", "دیر")
    world.now._console_ok_until = 0.0
    assert world.poll()["dnsdist"]["unsure"] is False
    assert world.news() == []


def test_a_restart_does_not_end_a_systemctl_that_does_not_answer(world):
    world.silent = True
    n = sysinfo.UNSURE_AFTER
    both = [("warning", "service:dnsdist:unknown"),
            ("warning", "service:sniproxy:unknown")]
    world.poll(n + 1)
    assert sorted(world.news()) == both
    world.restart()
    world.poll(n + 2)
    assert world.news() == [] and len(world.open()) == 2
    # One of them is not watched any more, the other answers.
    world.cfg.restart = ["sniproxy"]
    world.restart()
    world.poll()
    assert world.news() == [("resolved", "service:dnsdist:unknown")]
    world.silent = False
    world.poll(3)
    assert world.news() == [("resolved", "service:sniproxy:unknown")]
    assert world.open() == []


def test_a_service_that_came_back_while_the_dashboard_was_off_is_told_once(
        world):
    world.units = {"sniproxy": UP}
    world.poll()
    assert world.news() == [("critical", "service:dnsdist:down")]
    world.units["dnsdist"] = UP
    world.restart()
    world.poll(3)
    world.restart()
    world.poll(3)
    assert world.news() == [("resolved", "service:dnsdist:down")]


def test_failures_are_not_over_because_nothing_is_counted_yet(
        world, monkeypatch):
    rate = {"conns": 100, "problems": 60, "rate": 0.6}
    none = {"conns": 3, "problems": 0, "rate": 0.0}
    said = [rate]
    monkeypatch.setattr(Store, "problem_rate", lambda s, minutes=15: said[0])
    world.poll()
    assert world.news() == [("warning", "traffic:problem_rate")]
    said[0] = none
    s = world.restart()
    world.poll()
    said[0] = rate
    world.poll()
    assert (world.news(), world.open()) == ([], ["traffic:problem_rate"])
    said[0] = none                          # and it stays quiet
    s._started_mono -= 901
    world.poll()
    assert world.news() == [("resolved", "traffic:problem_rate")]


# -- only the proxy is used (1.9.7) ---------------------------------------------

def test_dnsdist_need_not_run_where_only_the_proxy_is_used(world):
    world.units = {"sniproxy": UP}
    world.now.health.results["dns"] = {
        "id": "dns", "ran_at": time.time(), "level": "bad", "took_ms": 1,
        "summary": i18n.M("x", "x"), "details": [], "problems": [{
            "key": "none", "severity": "critical", "subject": "DNS",
            "detail": i18n.M("x", "x"), "short": i18n.M("x", "x"),
            "needs": 1, "seen": 1, "fix": "", "grade": 0}]}
    world.poll()
    assert world.open() == ["service:dnsdist:down"]
    world.news()
    world.cfg.health_role = "heavy-only"        # in the Settings panel
    assert world.now.overview()["server"]["level"] == "ok"
    world.poll(3)
    assert (world.news(), world.open()) == (
        [("resolved", "service:dnsdist:down")], [])
    world.silent = True                         # nor when nobody can say
    world.poll(sysinfo.UNSURE_AFTER + 1)
    assert world.open() == ["service:sniproxy:unknown"]
    world.silent, world.units = False, {}
    world.poll()
    assert world.open() == ["service:sniproxy:down"]
    world.cfg.health_role = "dns"
    world.poll()
    assert "service:dnsdist:down" in world.open()


# -- the clock (1.9.7) ----------------------------------------------------------

class Clock:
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


def counts(store):
    return [store._query(f"SELECT COUNT(*) AS n FROM {t}")[0]["n"]
            for t in ("samples", "samples_5m", "sample_peaks")]


def test_a_clock_that_is_behind_at_boot_deletes_no_samples(tmp_path, clock):
    path = str(tmp_path / "h.db")
    s = Store(path)
    s.begin_run()
    now = int(clock.now)
    s.add_samples([{"ts": now - i * 300, **dict.fromkeys(FIELDS, 1.0)}
                   for i in range(7 * 288 - 1, -1, -1)])
    before = counts(s)
    s.end_run()
    s.close()
    clock.mono = 10.0                           # a reboot
    clock.now -= 3 * DAY
    s = Store(path)
    s.begin_run()
    sampler = resources.Sampler(s)
    for _ in range(7):
        sampler.sample()
        clock.go(60)
    after = counts(s)
    assert all(a >= b for a, b in zip(after, before, strict=True))
    assert max(r["ts"] for r in s.samples(0, 300)) <= clock.now + 300
    clock.now += 3 * DAY                        # the time is set
    for _ in range(7):
        sampler.sample()
        clock.go(60)
    assert len(s.samples(clock.now - 6 * DAY, 300)) >= 6 * 288 - 1
    s.close()


def one_run(path, clock, minutes=10):
    s = Store(path)
    s.begin_run()
    trusted = s.clock.trusted()
    clock.go(60 * minutes)
    s.end_run()
    s.close()
    return trusted


def test_one_run_with_a_clock_far_ahead_is_not_believed_for_ever(
        tmp_path, clock):
    path = str(tmp_path / "h.db")
    one_run(path, clock)
    clock.go(600)
    clock.now += 30 * DAY
    assert not one_run(path, clock)
    clock.go(600)
    clock.now -= 30 * DAY
    began = clock.now
    # Its own time is not known, so neither is the pause before this one.
    assert not one_run(path, clock)
    s = Store(path)
    assert s.pauses(began - DAY, clock.now) == []
    s.close()
    # Ten hours on, two off: each pause is marked, and a day later what is
    # old may go again.
    trusted = []
    for _ in range(4):
        clock.go(7200)
        trusted.append(one_run(path, clock, 600))
    assert trusted == [False, False, True, True]
    s = Store(path)
    assert [to - at for at, to in s.pauses(began, clock.now)] == [7200] * 4
    s.close()


@linux
def test_minutes_from_the_future_are_in_no_ping_number(cfg, deployment):
    with open(deployment.config, "a") as fh:
        fh.write("\n[ping]\ninterval=10\n[ping1]\nhost=192.0.2.1\n")
    cfg = config.load(deployment.config)
    t = cfg.ping_targets[0]
    store = Store(cfg.history_path)
    now = time.time()
    minute = int(now // 60 * 60)
    lost = (ping.LOST).to_bytes(2, sys.byteorder) * 6
    fine = (200).to_bytes(2, sys.byteorder) * 6
    store.add_ping([(t.key, minute - 60 * i, fine) for i in range(1, 60)]
                   + [(t.key, minute + 60 * i, lost) for i in range(1, 60)])
    line = ping.series(cfg, store, None, 1, now)["lines"][t.slot]
    assert line["stats"]["loss"] == 0.0
    assert line["stats"]["sent"] == sum(p["sent"] for p in line["series"])
    assert [n["loss"] for _, _, n in ping.levels(cfg, store, now)] == [0.0]
    store.close()


def looks(cfg, out="", **more):
    def run(cmd, **k):
        return subprocess.CompletedProcess(cmd, 0, out, "")
    return checks.Look(cfg, run, None, resources.Sampler(NullStore()),
                       checks.ErrorCounter(), pause=lambda s: None, **more)


@pytest.mark.parametrize("ahead, after", [(20 * DAY, None), (600, 900)])
def test_the_growth_of_the_logs_is_measured_again_after_a_clock_ahead(
        cfg, ahead, after):
    now = time.time()
    was = {"mb": 100.0, "at": now + ahead, "grown": 900}
    got = checks.logs(looks(cfg, "204800\t/var/log\n", previous=was, now=now))
    assert got.data.get("grown") == after
    assert bool(got.problems) == bool(after)
    if not after:                           # and an hour later it is known
        got = checks.logs(looks(cfg, "206848\t/var/log\n", previous=got.data,
                                now=now + 3600))
        assert got.data["grown"] == 2 and got.problems == []


def test_a_new_exit_address_is_no_news_for_ever_after_a_clock_ahead(
        cfg, monkeypatch):
    monkeypatch.setattr(checks.shutil, "which", lambda name: name)
    now = time.time()
    data = {"public": "198.51.100.8", "google": "198.51.100.8", "changed": {
        "public": {"from": "198.51.100.7", "to": "198.51.100.8",
                   "at": now + 20 * DAY}}}
    for later, shown in ((0, 1), (3600, 1), (DAY + 60, 0)):
        got = checks.exit_ips(looks(cfg, "198.51.100.8\n", previous=data,
                                    now=now + later))
        assert len(got.problems) == shown
        data = got.data


def test_a_long_problem_stays_in_the_history_when_it_ends(tmp_path):
    s = Store(str(tmp_path / "h.db"))
    now = time.time()
    for name, began, ended in (("long", 100, 0), ("old", 100, 61),
                               ("open", 100, None)):
        s.open_event(name, "config", "warning", now=now - began * DAY)
        if ended is not None:
            s.close_event(name, now=now - ended * DAY)
    s.prune(force=True)
    assert {e["fingerprint"] for e in s.recent_events()} == {"long", "open"}
    s.close()


# -- a service that runs again while systemctl is silent (1.9.7) ----------------

@linux
def test_a_service_that_was_started_again_is_not_down(world, monkeypatch):
    world.cfg.restart = ["sniproxy", "dnsdist", "unbound"]
    left_over = os.getpid()                 # older than systemd's last word
    procs = {"unbound.service": [left_over]}
    monkeypatch.setattr(sysinfo, "running_units", lambda: {
        "sniproxy.service": [left_over], "dnsdist.service": [left_over],
        **procs})
    world.poll()
    assert world.news() == [("critical", "service:unbound:down")]

    def unbound():
        return next(s for s in world.poll()["services"]
                    if s["unit"] == "unbound")
    world.silent = True
    assert unbound()["state"] == "down"
    time.sleep(0.05)
    with subprocess.Popen(["sleep", "60"]) as new:
        try:
            procs["unbound.service"] = [left_over, new.pid]
            sv = unbound()
            assert (sv["state"], sv["back"]) == ("unknown", True)
            assert world.news() == [("resolved", "service:unbound:down")]
            world.poll(sysinfo.UNSURE_AFTER)
            assert ("warning", "service:unbound:unknown") in world.news()
        finally:
            new.kill()
    procs["unbound.service"] = []           # and it ended again
    assert unbound()["state"] == "down"
    assert ("critical", "service:unbound:down") in world.news()


# -- what the page shows (1.9.7) ------------------------------------------------

def test_every_notice_of_the_page_is_in_both_languages(cfg):
    cfg.dnsdist_conf = cfg.env_file = "/nowhere/at-all"
    cfg.public_ip = ""
    cfg.metrics_enabled, cfg.metrics_token = True, ""
    cfg.triage_enabled = True
    cfg.behind_proxy, cfg.forwarded_allow_ips = True, "*"
    type_ = type(cfg)
    spoof = type_.spoof_ip
    try:
        type_.spoof_ip = property(lambda self: "")
        got = config.warnings(cfg)
    finally:
        type_.spoof_ip = spoof
    texts = [w for w in got if w not in cfg.public.notes]
    assert len(texts) >= 4
    for w in texts:
        assert isinstance(w, dict) and w["en"] != w["fa"], w
        assert any("\u0600" <= c <= "\u06ff" for c in w["fa"])
    said = " ".join(i18n.pick_all(got))
    for part in ("Could not determine the address", "[metrics] is enabled",
                 "[triage]", "forwarded_allow_ips is '*'"):
        assert part in said


def services(cfg, monkeypatch, units, **more):
    monkeypatch.setattr(sysinfo, "show_units", lambda names, p, run=None: [
        {"LoadState": "not-found", **DEAD} if units.get(u) is None
        else units[u] for u in names])
    return checks.services(looks(cfg, **more))


def test_a_masked_service_is_only_mentioned_unless_it_is_watched(
        cfg, monkeypatch):
    fine, masked = ({"LoadState": "loaded", **UP},
                    {"LoadState": "masked", **DEAD})
    units = {"dnsdist": fine, "unbound": fine, "sniproxy": fine,
             "sniproxy-extra": masked}
    got = services(cfg, monkeypatch, units)
    assert got.problems == [] and "3 services" in got.summary["en"]
    assert any("sniproxy-extra" in d["en"] and "on purpose" in d["en"]
               for d in got.details)
    for name in ("sniproxy-extra", "sniproxy-extra.service"):
        got = services(cfg, monkeypatch, units, watched=frozenset({name}))
        assert [(p.key, p.severity) for p in got.problems] == [
            ("sniproxy-extra", "critical")]
        assert "systemctl unmask sniproxy-extra; systemctl restart " \
            "sniproxy-extra" in got.problems[0].fix
        assert "on purpose" not in json.dumps(got.details)
    # Masked, but it runs: like any other.
    got = services(cfg, monkeypatch, {
        **units, "sniproxy-extra": {**fine, "LoadState": "masked"}})
    assert got.problems == [] and "4 services" in got.summary["en"]


def test_a_server_without_the_services_is_not_called_fine(cfg, monkeypatch):
    got = services(cfg, monkeypatch, {})
    assert got.level == "idle" and got.problems == []
    assert "0 services" not in got.summary["en"]
    assert "sniproxy" in got.summary["fa"]
    # Those that need not run are not counted as running.
    cfg.health_role = "heavy-only"
    got = services(cfg, monkeypatch, {
        "dnsdist": {"LoadState": "loaded", **DEAD},
        "sniproxy": {"LoadState": "loaded", **UP}})
    assert got.problems == [] and got.level == ""
    assert got.summary["en"] == "1 service is running."


def test_when_this_client_asked_is_kept_beside_when_anybody_did(
        cfg, monkeypatch):
    s = AppState(cfg)
    now = time.time()
    s.store.note_domains([{"name": n, "upstream": True, "client": "x"}
                          for n in ("a.example", "b.example")],
                         now=now - 9 * DAY)
    monkeypatch.setattr(s.console, "grepq", lambda ip, n: [])
    entry = {"count": 1, "last_ts": now}
    monkeypatch.setattr(dd, "classify", lambda rows: {
        "unproxied": [{"name": "a.example", "first_ts": now - 50, **entry}],
        "proxied": [{"name": "b.example", "first_ts": now - 40, **entry}],
        "total_rows": 2})
    got = s.grepq("198.51.100.20")
    assert got["error"] is None
    for e, ago in ((got["unproxied"][0], 50), (got["proxied"][0], 40)):
        assert e["first_seen"] == pytest.approx(now - 9 * DAY)
        assert e["client_seen"] == pytest.approx(now - ago)
    s.store.close()
