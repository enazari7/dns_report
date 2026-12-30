"""What the status poll says when something it needs does not work, when the
dashboard was just restarted, and when the clock was wrong for a while."""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
import threading
import time

import pytest

from smartdns_dash import (
    alerts,
    checks,
    config,
    i18n,
    ping,
    resources,
    telegram,
    update,
)
from smartdns_dash.activity import collector as coll
from smartdns_dash.activity import overview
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


@pytest.mark.parametrize("what", ["the list", "the start"])
def test_the_metrics_leave_out_what_could_not_be_read(
        world, monkeypatch, what):
    from smartdns_dash.app import _render_metrics
    world.poll()
    if what == "the list":
        os.remove(world.cfg.domains)
        os.mkdir(world.cfg.domains)
        gone = "smartdns_allowlist_"
    else:                                   # of sniproxy
        monkeypatch.setattr(sysinfo, "running_units", lambda: None)
        world.silent = True
        world.restart()
        gone = "smartdns_config_stale"
    assert not world.poll().get("error")
    names = {line.split("{")[0] for line in _render_metrics(
        world.cfg, world.now).splitlines() if not line.startswith("#")}
    assert not [n for n in names if n.startswith(gone)]
    assert len([n for n in names if n.startswith(
        ("smartdns_allowlist_", "smartdns_config_stale"))]) == 2


# -- a disk without room (1.9.7) ------------------------------------------------

@pytest.fixture
def full(world, monkeypatch):
    """Which writes of the events fail now, by a word in the statement."""
    fails = []
    real = Store._exec

    def exec_(self, sql, params=(), commit=True):
        if " events" in sql and not sql.startswith("SELECT") and any(
                word in sql for word in fails):
            self._fails("events", "database or disk is full")
            return None
        return real(self, sql, params, commit)
    monkeypatch.setattr(Store, "_exec", exec_)
    return fails


def rows(world):
    return world.now.store._query("SELECT * FROM events ORDER BY id")


@pytest.mark.parametrize("fails", ["events", "notified_at = ?"])
def test_a_full_disk_does_not_keep_a_problem_from_being_told_once(
        world, full, fails):
    full.append(fails)                      # no room at all, or for one write
    down, up = {"dnsdist": UP}, {"sniproxy": UP, "dnsdist": UP}
    for _ in range(2):                      # and the next time as well
        world.units = down
        world.poll(5)
        assert world.news() == [("critical", "service:sniproxy:down")]
        assert world.open() == ["service:sniproxy:down"]
        world.units = up
        world.poll(5)
        assert world.news() == [("resolved", "service:sniproxy:down")]
        assert world.open() == []
    world.units = down
    world.poll(2)
    world.news()
    full.clear()                            # there is room again
    world.poll(2)
    assert (world.news(), world.open()) == ([], ["service:sniproxy:down"])
    got = rows(world)
    assert [bool(e["resolved_at"]) for e in got] == [True, True, False]
    assert all(e["notified_at"] for e in got)
    assert world.now.store._unwritten == {}
    world.restart()                         # it is in the file now
    world.poll(2)
    assert world.news() == []
    world.units = up
    world.poll(2)
    assert world.news() == [("resolved", "service:sniproxy:down")]


def test_what_was_open_before_the_disk_was_full_ends_and_comes_again(
        world, full):
    down, up = {"dnsdist": UP}, world.units
    world.units = down
    world.poll()
    full.append("events")
    world.units = up
    world.poll(2)
    world.units = down
    world.poll(2)
    assert world.news() == [
        ("critical", "service:sniproxy:down"),
        ("resolved", "service:sniproxy:down"),
        ("critical", "service:sniproxy:down")]
    full.clear()
    world.poll(2)
    assert world.news() == [] and len(rows(world)) == 2


def test_one_that_did_not_take_it_gets_it_when_there_is_room_again(
        world, full):
    class Late(Told):
        def send(self, event, lang="en"):
            return works and super().send(event, lang)
    works, late = False, Late()
    world.now.notifiers.append(late)
    full.append("events")
    world.units = {"dnsdist": UP}
    world.poll(2)
    full.clear()
    world.poll()
    works, late.retry_at = True, 0.0
    world.poll(2)
    assert late.sent == world.news() == [("critical", "service:sniproxy:down")]


def test_a_dashboard_that_starts_on_a_full_disk_still_tells(
        world, monkeypatch):
    world.now.store.close()
    real = sys.modules["smartdns_dash.store"].sqlite3.connect

    def connect(*a, **k):
        raise sys.modules["smartdns_dash.store"].sqlite3.OperationalError(
            "database or disk is full")
    monkeypatch.setattr(sys.modules["smartdns_dash.store"].sqlite3,
                        "connect", connect)
    world.units = {"dnsdist": UP}
    world.restart()
    monkeypatch.setattr(sys.modules["smartdns_dash.store"].sqlite3,
                        "connect", real)
    world.poll(3)
    assert world.news() == [("critical", "service:sniproxy:down")]


def test_without_a_history_no_event_is_kept_anywhere():
    s = NullStore()
    s.open_event("a", "service", "critical")
    assert s.open_events() == s.recent_events() == []
    assert s.events_pending_notification() == [] and not s._unwritten


def test_an_event_that_is_not_in_the_file_yet_can_be_acknowledged(
        world, full):
    full.append("events")
    s = world.now.store
    s.open_event("a", "service", "warning")
    first = s.open_events()[0]["id"]
    assert re.fullmatch("[0-9]{1,18}", str(first))      # as the page's
    assert s.ack_event(first) and s.open_events()[0]["acked_at"]
    # One that can never be written does not hold up the others.
    s.open_event("b", "service", "warning", "\ud800")
    s.open_event("c", "service", "warning")
    full.clear()
    s.write_events()
    assert [e["fingerprint"] for e in rows(world)] == ["a", "c"]
    assert rows(world)[0]["acked_at"]
    assert len(s.open_events()) == 3
    s.open_event("d", "service", "warning")
    assert not s.ack_event(first)           # a page from before: not "d"
    assert not [e for e in s.open_events()
                if e["fingerprint"] == "d" and e["acked_at"]]


def test_problems_that_ended_do_not_pile_up_on_a_full_disk(world, full):
    full.append("events")
    s = world.now.store
    s.open_event("open", "service", "warning")
    for i in range(s.UNWRITTEN_MAX + 50):
        s.open_event(f"x{i}", "service", "warning")
        s.close_event(f"x{i}")
    assert len(s._unwritten) <= s.UNWRITTEN_MAX + 1
    assert [e["fingerprint"] for e in s.open_events()] == ["open"]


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
    monkeypatch.setattr(Store, "failing", lambda s, minutes=15: {
        "clients": 9, "names": 5, "worst": []})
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


def test_a_restart_without_an_address_does_not_end_a_dns_without_answers(
        world, monkeypatch):
    says = [False]
    monkeypatch.setattr(dd, "answers", lambda *a, **k: says[0])
    world.poll(2)
    assert world.news() == [("warning", "dnsdist:dns")]
    where = AppState.dns_targets
    monkeypatch.setattr(AppState, "dns_targets", lambda s, again=False: [])
    world.restart()                         # the network is not up yet
    world.poll(3)
    assert (world.news(), world.open()) == ([], ["dnsdist:dns"])
    monkeypatch.setattr(AppState, "dns_targets", where)
    world.poll(2)
    assert (world.news(), world.open()) == ([], ["dnsdist:dns"])
    # Switched off in the config, it is no question any more.
    monkeypatch.setattr(AppState, "dns_targets", lambda s, again=False: [])
    world.cfg.dns_check = "off"
    world.poll()
    assert world.open() == []


def test_right_after_a_start_what_nobody_knows_is_not_fine(
        world, monkeypatch):
    monkeypatch.setattr(sysinfo, "running_units", lambda: None)
    monkeypatch.setattr(AppState, "dns_targets", lambda s, again=False: [])
    world.silent = True
    world.restart()
    for _ in range(sysinfo.UNSURE_AFTER - 1):
        st = world.poll()
        assert "unknown" in [sv["state"] for sv in st["services"]
                             if sv["unit"] == "dnsdist"]
        server = world.now.overview()["server"]
        assert server["level"] == "warn"
        assert [f["id"] for f in server["findings"]] == [
            "service:dnsdist:unknown"]
        assert (world.news(), world.open()) == ([], [])     # but no news
    world.cfg.health_role = "heavy-only"
    assert world.now.overview()["server"]["level"] == "ok"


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
    # Nobody is told that it is over: dnsdist is as dead as before.
    assert (world.news(), world.open()) == ([], [])
    world.silent = True                         # nor when nobody can say
    world.poll(sysinfo.UNSURE_AFTER + 1)
    assert world.open() == ["service:sniproxy:unknown"]
    world.silent, world.units = False, {}
    world.poll()
    assert world.open() == ["service:sniproxy:down"]
    world.cfg.health_role = "dns"
    world.poll()
    assert "service:dnsdist:down" in world.open()


def test_what_an_older_version_said_of_dnsdist_ends_without_a_word(world):
    world.units, world.cfg.health_role = {"sniproxy": UP}, "heavy-only"
    s = world.now.store
    for name, kind in (("service:dnsdist:down", "service"),
                       ("dnsdist:console", "datasource"),
                       ("service:sniproxy:down", "service")):
        s.open_event(name, kind, "critical")
        s.mark_notified(s.open_events()[0]["id"])
    for ev in s.open_events():
        s.mark_notified(ev["id"])
    world.restart()
    world.poll(3)
    assert world.open() == []               # what did end is still told
    assert world.news() == [("resolved", "service:sniproxy:down")]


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


def test_one_run_with_the_clock_behind_does_not_lose_a_new_exit_address(
        cfg, monkeypatch):
    monkeypatch.setattr(checks.shutil, "which", lambda name: name)
    now = time.time()
    data = {"public": "198.51.100.8", "google": "198.51.100.8", "changed": {
        "public": {"from": "198.51.100.7", "to": "198.51.100.8",
                   "at": now - 3600}}}
    want = i18n.at(now - 3600, "%Y-%m-%d %H:%M")["en"]
    for later, shown in ((0, 1), (-30 * DAY, 1), (60, 1), (DAY, 0)):
        got = checks.exit_ips(looks(cfg, "198.51.100.8\n", previous=data,
                                    now=now + later))
        assert len(got.problems) == shown
        data = json.loads(json.dumps(got.data))
        if later >= 0:
            assert data["changed"]["public"]["at"] == now - 3600
            assert want in (got.problems[0].detail["en"] if shown
                            else got.details[-1]["en"])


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


def test_a_long_problem_that_just_ended_is_among_the_newest(tmp_path):
    s = Store(str(tmp_path / "h.db"))
    now = time.time()
    s.open_event("long", "service", "warning", now=now - 50 * DAY)
    s.open_event("open", "service", "warning", now=now - 50 * DAY)
    for i in range(12):
        s.open_event(f"x{i}", "service", "warning", now=now - 9 * DAY + i)
        s.close_event(f"x{i}", now=now - 9 * DAY + i)
    s.open_event("open", "service", "warning", now=now)
    s.close_event("long", now=now - 60)
    assert [e["fingerprint"] for e in s.recent_events(4)] == [
        "open", "long", "x11", "x10"]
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


# -- the words of a problem of the activity log (1.9.7) -------------------------

def test_every_problem_of_the_activity_log_has_a_few_words():
    with open(overview.__file__, encoding="utf-8") as fh:
        text = fh.read()
    codes = set(re.findall(
        r'"level": "(?:bad|warn)",\s*"code": "(\w+)"', text)
        + re.findall(r'\badd\("(?:bad|warn)", "(\w+)"', text))
    assert {"no_card", "stopped", "write", "day_aside"} <= codes
    assert codes <= set(checks.ACTIVITY_SHORT)
    for words in checks.ACTIVITY_SHORT.values():
        assert words["en"] and re.search("[\u0600-\u06ff]", words["fa"])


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


def test_a_poll_from_before_a_change_does_not_hide_the_change(
        world, monkeypatch):
    """1.17.1: the poll began first and ended last, on a busy server. Its
    status was shown until the next one, and the change was not in it."""
    s, sent = world.now, []

    async def publish(what, data):
        sent.append((what, data["ts"]))
    monkeypatch.setattr(s.broadcaster, "publish", publish)

    def overtaken(poll=False):
        s.status_cache = {"ts": 9, "of": "after the change"}
        return {"ts": 5, "of": "before it"}
    monkeypatch.setattr(s, "_status_or_why", overtaken)
    asyncio.run(s._new_status())
    assert s.status_cache["of"] == "after the change"
    assert sent == [("status", 9)]          # and every open page is told
    monkeypatch.setattr(s, "_status_or_why",
                        lambda poll=False: {"ts": 12, "of": "the next"})
    asyncio.run(s._new_status())
    assert s.status_cache["of"] == "the next" and sent[1:] == [("status", 12)]
    asyncio.run(s.planned_changed())        # the same status, told again
    assert sent[2:] == [("status", 12)]


# -- alerts by Telegram, from the poll to the message (1.18.0) -----------------

def _tell(s) -> None:
    """What _poll_telegram does, as long as there is something to do."""
    for _ in range(20):
        if not s.telegram.due():
            return
        s.telegram.step()
    raise AssertionError("it never ends")


def test_a_service_that_stops_and_comes_back_is_one_message(
        world, telegram_api):
    s = world.now
    world.poll(2)
    s.telegram.set("admin", token=telegram_api.token, chat=telegram_api.GROUP)
    _tell(s)
    assert telegram_api.sent == []
    world.units["sniproxy"] = DEAD
    world.poll(2)
    _tell(s)
    [m] = telegram_api.sent
    assert m["text"].startswith("🔴") and "sniproxy" in m["text"]
    assert not m["silent"]
    # A restart tells nothing twice, and still knows which message it was.
    s.telegram.stop()
    s = world.restart()
    world.poll(2)
    _tell(s)
    assert len(telegram_api.sent) == 1 and m["edits"] == 0
    world.units["sniproxy"] = UP
    world.poll(3)
    _tell(s)
    assert m["text"].startswith("✅")
    assert [x["reply"] for x in telegram_api.sent] == [None, m["id"]]
    assert telegram_api.sent[1]["silent"]


def test_planned_work_is_not_told(world, telegram_api):
    s = world.now
    world.poll(2)
    s.telegram.set("admin", token=telegram_api.token, chat=telegram_api.GROUP)
    s.planned.begin(30, "made up", "admin")
    world.units["sniproxy"] = DEAD
    world.poll(3)
    _tell(s)
    assert telegram_api.sent == []
    assert any("service:sniproxy" in f for f in world.open()), "History has it"
    s.planned.end()
    world.poll(2)
    _tell(s)
    assert ["sniproxy" in m["text"] for m in telegram_api.sent] == [True]


def test_what_an_outage_leaves_behind_is_not_told_at_once(
        world, telegram_api):
    """The share of failed connections looks back over a quarter of an
    hour, and a health check stands until its next run."""
    s = world.now
    world.poll(2)
    s.telegram.set("admin", token=telegram_api.token, chat=telegram_api.GROUP)
    now = time.time()
    s.way.last, s.way._loaded = (now - 1200, now - 100), True

    def after(fp):
        return s._after_outage({"fingerprint": fp})
    assert after("traffic:problem_rate") and after("games:red")
    assert not after("service:sniproxy:down")
    s.health.results["sniproxy"] = {"level": "warning", "ran_at": now - 200}
    assert after("health:sniproxy")
    s.health.results["sniproxy"]["ran_at"] = now - 50       # looked again
    assert not after("health:sniproxy")
    s.way.last = (now - 5000, now - 4000)
    assert not after("traffic:problem_rate")
    # And it is asked, for each event.
    asked = []
    s._after_outage = lambda ev: asked.append(ev["fingerprint"]) or True
    world.units["sniproxy"] = DEAD
    world.poll(2)
    _tell(s)
    assert telegram_api.sent == [] and "service:sniproxy:down" in asked


def test_a_telegram_that_does_not_answer_holds_up_nothing(
        world, telegram_api, monkeypatch):
    s = world.now
    world.poll(2)
    s.telegram.set("admin", token=telegram_api.token, chat=telegram_api.GROUP)
    world.units["sniproxy"] = DEAD
    asked, go = threading.Event(), threading.Event()

    def hangs(_line):
        asked.set()
        go.wait(20)
        raise telegram.NotSent(telegram.NOBODY)
    monkeypatch.setattr(telegram.Line, "connect", hangs)
    world.poll()
    t = threading.Thread(target=s.telegram.step)
    t.start()
    try:
        assert asked.wait(5)
        began = time.monotonic()
        world.poll()
        s.telegram.view(), s.telegram.health()
        assert time.monotonic() - began < 5
        assert t.is_alive()
    finally:
        go.set()
        t.join()
