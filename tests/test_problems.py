"""Planned work, the notes on a problem, the hour before it, and what is said
before something ends: a certificate, the room on a disk (1.10.3)."""

from __future__ import annotations

import calendar
import contextlib
import json
import os
import shutil
import ssl
import subprocess
import time
import types
from array import array

import pytest

from smartdns_dash import (
    alerts,
    certs,
    checks,
    ping,
    planned,
    resources,
    timeline,
    viewer,
    webhooks,
)
from smartdns_dash.settings import SettingsError
from smartdns_dash.store import NullStore, Store, Unreadable

NOW = 1_800_000_000.0
MIN, HOUR, DAY = 60, 3600, 86400


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "history.db"), retention_days=14)
    yield s
    s.close()


@pytest.fixture
def work(store):
    return planned.Planned(store)


def down(store, name="sniproxy", now=NOW):
    store.open_event(f"service:{name}:down", "service", "critical", name,
                     {"en": f"{name} is down", "fa": "x"}, now=now)


def up(store, name="sniproxy", now=NOW):
    store.close_event(f"service:{name}:down", now=now)


# --------------------------------------------------------------------------
# planned work
# --------------------------------------------------------------------------

def test_it_ends_by_itself(work):
    work.begin(30, "a new kernel", "ann", now=NOW)
    got = work.now(NOW + 29 * MIN)
    assert got == {"started": NOW, "until": NOW + 30 * MIN,
                   "reason": "a new kernel", "by": "ann"}
    assert work.now(NOW + 30 * MIN) is None


def test_it_is_never_longer_than_four_hours_however_often_it_is_extended(work):
    work.begin(240, "x", "ann", now=NOW)
    work.begin(240, "still", "ann", now=NOW + 3 * HOUR)
    got = work.now(NOW + 3 * HOUR)
    assert (got["started"], got["until"]) == (NOW, NOW + 4 * HOUR)
    with pytest.raises(SettingsError):
        work.begin(30, "again", "ann", now=NOW + 4 * HOUR - 30)
    assert work.now(NOW + 4 * HOUR) is None
    # A new one is a new decision.
    assert work.begin(30, "new", "ann", now=NOW + 4 * HOUR)["started"] \
        == NOW + 4 * HOUR


def test_it_can_be_made_shorter_and_ended(work):
    work.begin(120, "x", "ann", now=NOW)
    work.begin(5, "nearly done", "ann", now=NOW + MIN)
    assert work.now(NOW + MIN)["until"] == NOW + 6 * MIN
    assert work.end(now=NOW + 2 * MIN)["reason"] == "nearly done"
    assert work.now(NOW + 2 * MIN) is None
    with pytest.raises(SettingsError):
        work.end(now=NOW + 3 * MIN)


@pytest.mark.parametrize(("minutes", "reason"), [
    (0, "x"), (-5, "x"), (241, "x"), (True, "x"), (30, ""), (30, "  \n"),
    (30, "x" * 201)])
def test_what_is_no_planned_work(work, minutes, reason):
    with pytest.raises(SettingsError):
        work.begin(minutes, reason, "ann", now=NOW)
    assert work.now(NOW) is None


def test_a_restart_and_another_process_see_the_same_one(store, work):
    work.begin(30, "x", "ann", now=NOW)
    other = Store(store.path)
    try:
        assert planned.Planned(other).now(NOW + MIN)["by"] == "ann"
        planned.Planned(other).end(now=NOW + MIN)
    finally:
        other.close()
    assert work.now(NOW + MIN) is None


def test_a_clock_that_was_put_back_does_not_make_it_longer(work):
    work.begin(30, "x", "ann", now=NOW)
    assert work.now(NOW - 30)
    assert work.now(NOW - DAY) is None


def test_a_busy_file_does_not_let_the_alarms_out(store, work, monkeypatch):
    work.begin(30, "x", "ann", now=NOW)

    def busy(*_a):
        raise Unreadable("locked")
    monkeypatch.setattr(store, "reading", busy)
    assert work.now(NOW + MIN)
    assert work.now(NOW + 31 * MIN) is None


def test_what_cannot_be_written_is_not_claimed(store, work, monkeypatch):
    monkeypatch.setattr(store, "set_meta", lambda *_a: False)
    with pytest.raises(SettingsError):
        work.begin(30, "x", "ann", now=NOW)
    assert work.now(NOW) is None


def test_without_a_history_there_is_nothing_to_silence():
    with pytest.raises(SettingsError):
        planned.Planned(NullStore()).begin(30, "x", "ann", now=NOW)


@pytest.mark.parametrize("kept", ["", "{}", "null", "[1]", '{"started": "x"}'])
def test_a_damaged_value_is_no_planned_work(store, work, kept):
    store.set_meta(planned.KEY, kept)
    assert work.now(NOW) is None and work.last() is None


class Phone(alerts.Notifier):
    name = "phone"

    def __init__(self):
        super().__init__()
        self.got = []

    def enabled(self):
        return True

    def send(self, event, lang="en"):
        self.got.append((event["subject"], event["severity"]))
        return True


class Journal(Phone):
    name, sends = "journal", False


def test_the_journal_gets_it_and_nobody_else_until_it_is_over(store):
    phone, journal = Phone(), Journal()
    down(store, "a")
    down(store, "b")
    for _ in range(2):
        alerts.dispatch(store, [journal, phone], quiet=True)
    assert phone.got == [] and len(journal.got) == 2
    up(store, "a", NOW + MIN)
    alerts.dispatch(store, [journal, phone])
    # What came and went is not told; what is still wrong is, and once.
    assert phone.got == [("b", "critical")] and len(journal.got) == 2
    alerts.dispatch(store, [journal, phone])
    assert len(phone.got) == 1


def test_the_log_of_the_program_itself_is_the_journal():
    assert alerts.LogNotifier.sends is False
    assert alerts.WebhookNotifier.sends and alerts.TelegramNotifier.sends


def test_the_end_of_what_was_told_before_is_told_after_long_work(store, work):
    """An end is news for an hour; the work may take four."""
    now = time.time()
    phone = Phone()
    down(store, "a", now - 4 * HOUR)
    alerts.dispatch(store, [phone])
    work.begin(180, "x", "ann", now=now - 3.5 * HOUR)
    up(store, "a", now - 3 * HOUR)
    since = work.held_since(alerts.ENDS_KEPT_S, now)
    assert since == now - 3.5 * HOUR - alerts.ENDS_KEPT_S
    alerts.dispatch(store, [phone], quiet=True, ends_since=since)
    assert phone.got == [("a", "critical")]
    alerts.dispatch(store, [phone], ends_since=since)
    assert phone.got[1:] == [("a", "resolved")]


def parts(*keys):
    return [{"key": k, "severity": "warning", "grade": 0, "short": {},
             "detail": {}} for k in keys]


def server(store, now, *keys):
    """What a health check found, which has parts."""
    store.open_event("health:server", "health", "warning", "server",
                     {"en": "x", "fa": "x"}, now=now, parts=parts(*keys),
                     seen=str(now))


def tick(store, work, notifiers, now):
    alerts.dispatch(store, notifiers, quiet=work.now(now) is not None,
                    ends_since=work.held_since(alerts.ENDS_KEPT_S, now))


def test_what_got_worse_in_the_work_and_is_over_has_an_end_too(store, work):
    now, phone = time.time(), Phone()
    server(store, now - 40 * MIN, "disk")
    tick(store, work, [Journal(), phone], now - 40 * MIN)
    work.begin(30, "x", "ann", now=now - 35 * MIN)
    server(store, now - 30 * MIN, "disk", "memory")
    tick(store, work, [Journal(), phone], now - 30 * MIN)
    store.close_event("health:server", now=now - 20 * MIN)
    tick(store, work, [Journal(), phone], now - 20 * MIN)
    tick(store, work, [Journal(), phone], now)
    assert phone.got == [("server", "warning"), ("server", "resolved")]


def test_what_began_and_got_worse_and_ended_in_it_is_not_told(store, work):
    now, phone = time.time(), Phone()
    work.begin(30, "x", "ann", now=now - 35 * MIN)
    for ago, keys in ((30, ["disk"]), (29, ["disk", "memory"])):
        server(store, now - ago * MIN, *keys)
        tick(store, work, [phone], now - ago * MIN)
    store.close_event("health:server", now=now - 20 * MIN)
    tick(store, work, [phone], now)
    assert phone.got == []


def test_what_got_worse_and_better_again_is_not_told_twice(store, work):
    now, phone = time.time(), Phone()
    server(store, now - 40 * MIN, "disk")
    tick(store, work, [phone], now - 40 * MIN)
    store.ack_event(store.open_events()[0]["id"])
    work.begin(30, "x", "ann", now=now - 35 * MIN)
    server(store, now - 30 * MIN, "disk", "memory")
    tick(store, work, [phone], now - 30 * MIN)
    assert store.open_events()[0]["acked_at"] is None
    server(store, now - 20 * MIN, "disk")
    tick(store, work, [phone], now)
    assert phone.got == [("server", "warning")]
    ev, = store.open_events()
    assert ev["acked_at"] and ev["worse_at"] is None and "told_as" not in ev
    # And afterwards it can get worse as ever.
    server(store, now, "disk", "memory")
    tick(store, work, [phone], now)
    assert len(phone.got) == 2


def test_one_work_after_another_loses_no_end(store, work):
    now, phone = time.time(), Phone()
    at = now - 5 * HOUR
    down(store, "a", at - 600)
    tick(store, work, [phone], at - 600)
    work.begin(240, "x", "ann", now=at)
    up(store, "a", at + 30 * MIN)
    work.end(now=at + 4 * HOUR - 30)
    work.begin(30, "still", "ann", now=at + 4 * HOUR - 20)
    work.begin(30, "still going", "ann", now=at + 4 * HOUR)
    tick(store, work, [phone], at + 4 * HOUR + 10)
    assert len(phone.got) == 1
    tick(store, work, [phone], now)
    assert phone.got[1:] == [("a", "resolved")]


def test_an_end_that_waited_for_another_try_is_not_lost(store, work):
    now, phone = time.time(), Phone()
    at = now - 3 * HOUR
    down(store, "a", at - 600)
    tick(store, work, [phone], at - 600)
    up(store, "a", at - 60)                 # and nobody could be reached
    work.begin(120, "x", "ann", now=at)
    tick(store, work, [phone], at + HOUR)
    tick(store, work, [phone], at + 2 * HOUR + 1)
    assert phone.got[1:] == [("a", "resolved")]


def test_a_clock_that_was_ahead_does_not_bring_the_silence_back(work):
    work.begin(30, "x", "ann", now=NOW + 2 * HOUR)
    assert work.now(NOW) is None
    assert work.now(NOW + 2 * HOUR + MIN) is None


def test_a_broken_history_is_said_as_it_is(tmp_path):
    path = tmp_path / "history.db"
    path.write_bytes(b"not a database at all" * 200)
    s = Store(str(path))
    with pytest.raises(SettingsError) as no:
        planned.Planned(s).begin(30, "x", "ann")
    assert "still told" in no.value.msg["en"]
    phone = Phone()
    down(s, "a", time.time())
    alerts.dispatch(s, [phone])
    assert phone.got                        # as it says
    s.close()


def after(dash, ago):
    """Work that ended `ago` seconds ago."""
    now = time.time()
    dash.planned.begin(30, "x", "ann", now=now - ago - 60)
    dash.planned.end(now=now - ago)
    return now - ago


def test_restarts_on_purpose_are_no_problem_once_it_is_over(dash):
    ended = after(dash, 60)
    times = [ended - 50, ended - 40, ended - 30]
    status = {"services": [{"unit": "sniproxy", "restart_times": times}]}

    def said():
        return [f.detail["en"] for f in dash._findings(
            status, {"conns": 0, "problems": 0, "rate": 0.0})
            if f.fingerprint == "service:sniproxy:restarts"]
    assert said() == []
    times += [ended + 10, ended + 20]
    assert said() == []
    times += [ended + 30]
    assert "restarted 3 times" in said()[0]
    dash.planned.begin(30, "x", "ann")
    assert "restarted 6 times" in said()[0]     # during it they are shown


def test_what_only_stands_from_the_work_is_not_told_before_it_is_looked_at(
        dash):
    phone, noted = Phone(), []
    dash.notifiers = [phone]
    dash._findings = lambda *_a: [alerts.Finding(
        "health:server", "health", "warning", "server", {"en": "", "fa": ""},
        parts=parts("disk"))]
    dash.webhook.note = lambda events, _of, hold: noted.append(
        [e["fingerprint"] for e in events if not hold(e)])
    ended = after(dash, 30)
    dash.health.results["server"] = {"decided_at": ended - 5, "problems": [1]}
    dash._alerts_once({})
    assert "error" not in dash.alert_summary
    assert phone.got == [] and noted == [[]]
    dash.health.results["server"]["decided_at"] = ended + 1
    dash._alerts_once({})
    assert phone.got == [("server", "warning")]
    assert noted[-1] == ["health:server"]


def test_the_checks_that_found_something_run_again_at_once(
        dash, monkeypatch):
    """Whichever round they belong to, and once."""
    center, now, ran = dash.health, time.time(), []
    center._next = dict.fromkeys(("fast", "relay", "slow"), now + 300)
    found = {"level": "warn", "problems": [{"key": "a"}], "by": "x"}
    for c in center.checks():
        center.results[c.id] = {"ran_at": now - 300, "level": "ok"}
    slow = [c.id for c in center.checks() if c.every == "slow"][:2]
    fast = next(c.id for c in center.checks() if c.every == "fast")
    center.results[slow[0]] = {**found, "ran_at": now - 300}
    center.results[fast] = {"ran_at": now - 300, "level": "unknown",
                            "carried": found["problems"]}
    monkeypatch.setattr(center, "_changed", lambda _c: False)
    taken = [False]

    def run(due):
        ran.append(sorted(c.id for c in due))
        for c in due:
            if not taken[0]:
                center.results[c.id]["ran_at"] = time.time()
        return not taken[0]
    monkeypatch.setattr(center, "run", run)
    assert not center.poll()
    after(dash, 30)
    dash._alerts_once({})
    taken[0] = True
    center.poll()
    taken[0] = False
    center.poll()
    dash._alerts_once({})
    center.poll()
    assert ran == [sorted([slow[0], fast])] * 2
    # The clock is put back: they do not run at every look until then.
    center._again = time.time() + HOUR
    center.poll()
    assert len(ran) == 2


def test_a_clock_put_back_after_the_work_holds_nothing(dash):
    now = time.time()
    dash.planned.begin(30, "x", "ann", now=now + 2 * HOUR)
    dash.planned.end(now=now + 2 * HOUR + MIN)
    hold, minutes = dash._after_work(False)
    assert minutes == 15 and dash.planned.over() is None
    assert not hold({"fingerprint": "health:dns"})


def test_few_connections_after_the_work_do_not_end_a_problem(
        dash, monkeypatch):
    """24 in a quarter of an hour, a third of them fail, all the time."""
    phone = Phone()
    dash.notifiers, dash._started_mono = [phone], -HOUR
    monkeypatch.setattr(dash.store, "problem_rate", lambda minutes: {
        "conns": int(minutes * 1.6), "problems": int(minutes * 0.6),
        "rate": 0.35})
    monkeypatch.setattr(dash.store, "failing", lambda minutes: {
        "clients": 5, "names": 4, "worst": []})
    dash._alerts_once({})
    assert phone.got == [("proxy failures", "warning")]
    for ago in (30, 660, 1300):
        after(dash, ago)
        dash._alerts_once({})
        assert [e["subject"] for e in dash.store.open_events()] == [
            "proxy failures"], ago
        dash.store.set_meta(planned.KEY, "")
    assert len(phone.got) == 1


def test_another_reason_leaves_the_end(work):
    with pytest.raises(SettingsError):
        work.begin(0, "x", "ann", now=NOW)
    was = work.begin(30, "typo", "ann", now=NOW)
    now = work.begin(0, "no typo", "bob", now=NOW + 10 * MIN)
    assert now == {**was, "reason": "no typo", "by": "bob"}


@pytest.mark.parametrize(("hot", "keep"), [(3, 14), (7, 21), (30, 183)])
def test_a_log_that_begins_each_day_empty_has_its_size(
        look, monkeypatch, tmp_path, hot, keep):
    """The real plan of a log that is weeks older than all its days."""
    from smartdns_dash.activity import overview
    from smartdns_dash.activity import store as logs
    look.cfg.activity_enabled, look.cfg.activity_dir = True, str(tmp_path)
    look.disk.update(device=os.stat(tmp_path).st_dev, size=10**12)
    pol = overview.Policy(hot_days=hot, keep_days=keep, max_gb=0,
                          max_share=80, at_limit="stop")
    grew, size = [], 10**9
    for hour in range(0, 24, 3):
        have = {}
        for ago in range(keep):
            day = time.strftime("%Y-%m-%d", time.gmtime(NOW - ago * DAY))
            fast = ago < hot + logs.HOT_EXTRA
            have[day] = {"kind": "hot" if fast else "archive",
                         "bytes": size * hour // 24 if not ago
                         else size if fast else size // 5}
        today = time.strftime("%Y-%m-%d", time.gmtime(NOW))
        p = overview.plan(have, today, pol, 10**12)
        used = sum(e["bytes"] for e in have.values())
        monkeypatch.setattr(overview, "header", lambda *_a, p=p, used=used: {
            "plan": p, "rate": p["rate"], "disk": {"used": used}})
        grew.append(checks._log_grows_yet(look, look.disk))
    assert grew == [False] * 8


def test_a_log_that_does_not_fit_is_said_at_once(look, monkeypatch, tmp_path):
    from smartdns_dash.activity import overview
    look.cfg.activity_enabled, look.cfg.activity_dir = True, str(tmp_path)
    look.disk["device"] = os.stat(tmp_path).st_dev
    monkeypatch.setattr(overview, "header", lambda *_a: {
        "plan": {"steady_bytes": 60}, "rate": {"hot": 1},
        "disk": {"used": 5}})
    assert checks.server(look).problems


def test_the_share_of_failures_is_counted_without_the_work(dash, monkeypatch):
    asked = []
    monkeypatch.setattr(dash.store, "problem_rate", lambda minutes: (
        asked.append(round(minutes)), {"conns": 0, "problems": 0,
                                       "rate": 0.0})[1])
    ev = {"fingerprint": "traffic:problem_rate"}
    held = []
    for ago in (60, 660, 900, 1300):
        after(dash, ago)
        dash._alerts_once({})
        held.append(dash._after_work(False)[0](ev))
        dash.store.set_meta(planned.KEY, "")
    assert asked == [5, 6, 10, 15] and held == [True, False, False, False]


def test_a_look_that_took_long_does_not_hide_a_work_that_began_meanwhile(
        dash):
    import asyncio
    sent = []

    async def publish(_what, data):
        sent.append(data["planned"] and data["planned"]["reason"])

    async def go():
        dash.broadcaster.publish = publish

        def slow(_poll):
            dash.planned.begin(30, "meanwhile", "ann")
            return {"ts": 2, "planned": None}
        dash._status_or_why = slow
        await dash._new_status()
        assert dash.status_cache["ts"] == 2
        await dash.planned_changed()
    asyncio.run(go())
    assert sent == ["meanwhile", "meanwhile"]


def test_without_planned_work_an_old_end_is_no_news(work):
    assert work.held_since(HOUR, NOW) == NOW - HOUR
    work.begin(30, "x", "ann", now=NOW - 5 * HOUR)
    assert work.held_since(HOUR, NOW) == NOW - HOUR


@pytest.fixture
def dash(cfg):
    """The state of a dashboard that is not started."""
    from smartdns_dash.state import AppState
    st = AppState(cfg)
    yield st
    st.store.close()


def test_the_webhook_is_told_afterwards_what_is_still_wrong(dash, monkeypatch):
    noted = []
    monkeypatch.setattr(dash.webhook, "note",
                        lambda *_a, **_kw: noted.append(True))
    monkeypatch.setattr(dash, "_findings", lambda *_a: [])
    dash.planned.begin(30, "x", "ann")
    dash._alerts_once({})
    down(dash.store)
    dash._close_only({})
    assert "error" not in dash.alert_summary and not noted
    dash.planned.end()
    dash._alerts_once({})
    assert noted == [True] and "error" not in dash.alert_summary


def test_the_heartbeat_says_that_somebody_works_on_it(cfg):
    at = {"until": NOW}
    hook = webhooks.Webhook(cfg, None, lambda: at)
    body = hook._delivery("heartbeat", None, NOW)
    assert body["planned_work_until"] == webhooks.iso(NOW)
    hook.planned = lambda: None
    assert hook._delivery("heartbeat", None, NOW)[
        "planned_work_until"] is None


def test_the_page_begins_and_ends_it(client):
    r = client.post("/api/planned", json={"minutes": 45, "reason": "a <disk>"},
                    headers=client.h)
    assert r.status_code == 200, r.text
    got = r.json()["planned"]
    assert got["reason"] == "a <disk>" and 44 * MIN < got[
        "until"] - time.time() <= 45 * MIN
    assert client.get("/api/events").json()["planned"] == got
    assert client.post("/api/planned/end", json={},
                       headers=client.h).json() == {"planned": None}
    assert client.get("/api/events").json()["planned"] is None
    r = client.post("/api/planned/end", json={}, headers=client.h)
    assert r.status_code == 400 and r.json()["detail"]["fa"]
    log = [(e["action"], e["outcome"]) for e in client.get(
        "/api/audit").json()["entries"] if e["action"].startswith("planned:")]
    assert log == [("planned:end", "refused"), ("planned:end", "applied"),
                   ("planned:begin", "applied")]


def test_every_open_page_is_told_at_once(client, wait_for):
    wait_for(lambda: client.app.state.dash.status_cache.get("ts"))
    client.post("/api/planned", json={"reason": "x"}, headers=client.h)
    got = client.app.state.dash.status_cache["planned"]
    assert got["until"] - got["started"] == planned.DEFAULT_MIN * MIN


def test_a_viewer_sees_it_and_cannot_begin_it(viewer_client):
    c = viewer_client
    r = c.post("/api/planned", json={"reason": "x"}, headers=c.h)
    assert r.status_code == 403
    c.app.state.dash.planned.begin(30, "a new disk", "ann")
    assert c.get("/api/events").json()["planned"]["reason"] == "a new disk"


def test_the_command_does_the_same(cfg, deployment, capsys):
    from smartdns_dash.__main__ import main
    run = ["-c", deployment.config, "quiet"]
    assert main([*run, "show"]) == 0
    assert "No planned work" in capsys.readouterr().out
    assert main([*run, "begin", "20", "--reason", "a new disk"]) == 0
    assert "a new disk" in capsys.readouterr().out
    assert main([*run, "show", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["by"] == "cli/root"
    assert main([*run, "begin", "999", "--reason", "x"]) == 2
    assert main([*run, "end"]) == 0
    assert main([*run, "end"]) == 2
    capsys.readouterr()
    s = Store(cfg.history_path)
    try:
        assert [(e["action"], e["outcome"]) for e in s.audit_log()] == [
            ("planned:end", "refused"), ("planned:end", "applied"),
            ("planned:begin", "refused"), ("planned:begin", "applied")]
    finally:
        s.close()


def test_the_command_says_when_it_cannot_know(cfg, deployment, capsys):
    from smartdns_dash.__main__ import main
    os.makedirs(os.path.dirname(cfg.history_path), exist_ok=True)
    with open(cfg.history_path, "wb") as fh:
        fh.write(b"broken" * 500)
    assert main(["-c", deployment.config, "quiet", "show"]) == 1
    assert "cannot be opened" in capsys.readouterr().err


# --------------------------------------------------------------------------
# notes
# --------------------------------------------------------------------------

def an_event(client, name="x"):
    store = client.app.state.dash.store
    down(store, name, time.time())
    return next(e for e in store.open_events() if e["subject"] == name)


@pytest.fixture
def still(no_alerts, client):
    """Nothing is opened or closed behind the test's back."""
    return client


def test_a_note_is_there_again_when_the_same_problem_returns(still):
    c, store = still, still.app.state.dash.store
    ev = an_event(c)
    r = c.post("/api/events/note", json={
        "id": ev["id"], "text": " The cable.\r\nNow a new one. \x07"},
        headers=c.h)
    assert r.status_code == 200, r.text
    up(store, "x", time.time())
    an_event(c)
    got = c.get("/api/events").json()
    note, = got["notes"]["service:x:down"]
    assert note["text"] == "The cable.\nNow a new one."
    assert note["author"] and note["started_at"] == ev["started_at"]
    # The log says that there is one, and not what it says.
    row = c.get("/api/audit").json()["entries"][0]
    assert (row["action"], row["target"]) == ("note:add", "service:x:down")
    assert "cable" not in json.dumps(row)


def test_a_note_can_be_removed(still):
    c = still
    ev = an_event(c)
    n = c.post("/api/events/note", json={"id": ev["id"], "text": "a secret"},
               headers=c.h).json()["id"]
    assert c.post("/api/events/note/remove", json={"id": n},
                  headers=c.h).status_code == 200
    assert c.get("/api/events").json()["notes"] == {}
    assert c.post("/api/events/note/remove", json={"id": n},
                  headers=c.h).status_code == 404


@pytest.mark.parametrize("body", [
    {}, {"id": 7_000_000, "text": "x"}, {"id": -1, "text": "x"},
    {"id": 10 ** 30, "text": "x"}, {"text": "x"}])
def test_a_note_belongs_to_a_problem(still, body):
    r = still.post("/api/events/note", json=body, headers=still.h)
    assert r.status_code in (400, 404) and r.json()["detail"]["fa"]


@pytest.mark.parametrize("text", ["", " \n ", "x" * 1001])
def test_what_is_no_note(still, text):
    ev = an_event(still)
    r = still.post("/api/events/note", json={"id": ev["id"], "text": text},
                   headers=still.h)
    assert r.status_code == 400
    assert still.app.state.dash.store.notes() == {}


def test_a_viewer_reads_the_notes_without_the_hidden_addresses(
        viewer_client, cfg):
    c = viewer_client
    c.app.state.dash._alerts_once = lambda _status: None
    ev = an_event(c)
    c.app.state.dash.store.add_note(ev, "ann", "seen from 198.51.100.77")
    got = c.get("/api/events").json()
    assert got["notes"]["service:x:down"][0]["text"].startswith("seen from")
    cfg.allow_ips = ["198.51.100.77"]
    assert viewer.Filter(cfg).view("events", got)["notes"][
        "service:x:down"][0]["text"] == "seen from •••"
    cfg.allow_ips = []
    assert c.post("/api/events/note", json={"id": ev["id"], "text": "x"},
                  headers=c.h).status_code == 403


def test_a_note_that_cannot_be_removed_is_not_called_gone(still, monkeypatch):
    store = still.app.state.dash.store
    ev = an_event(still)
    note = store.add_note(ev, "ann", "a secret")
    real = store._exec
    monkeypatch.setattr(store, "_exec", lambda sql, *a: (
        None if sql.startswith("DELETE FROM problem_notes")
        else real(sql, *a)))
    r = still.post("/api/events/note/remove", json={"id": note},
                   headers=still.h)
    assert r.status_code == 500 and "still there" in r.text
    assert store.notes()


def test_a_problem_that_could_not_be_written_keeps_the_id_a_page_has(
        store, monkeypatch):
    real = store._exec
    monkeypatch.setattr(store, "_exec", lambda *_a: None)
    down(store, "a")
    old = store.open_events()[0]["id"]
    monkeypatch.setattr(store, "_exec", real)
    store.write_events()
    ev, = store.open_events()
    assert ev["id"] != old and store.event(old) == ev
    down(store, "b")
    assert len(store._written_as) == 1      # only those that had waited


def test_the_newest_notes_stay_and_the_old_ones_go(store):
    down(store)
    ev, = store.open_events()
    for i in range(55):
        store.add_note(ev, "ann", f"note {i}", now=NOW + i)
    got = store.notes()["service:sniproxy:down"]
    assert [n["text"] for n in got[:1] + got[-1:]] == ["note 54", "note 5"]
    other = {"fingerprint": "gone", "started_at": 1.0}
    store.add_note(other, "ann", "old", now=time.time() - 366 * DAY)
    store.add_note(other, "ann", "newer", now=time.time() - 364 * DAY)
    down(store, "dnsdist")
    still_open = next(e for e in store.open_events()
                      if e["subject"] == "dnsdist")
    store.add_note(still_open, "ann", "of an open one",
                   now=time.time() - 366 * DAY)
    store.prune(force=True)
    left = store.notes()
    assert [n["text"] for n in left["gone"]] == ["newer"]
    assert [n["text"] for n in left["service:dnsdist:down"]] == [
        "of an open one"]


# --------------------------------------------------------------------------
# the hour before
# --------------------------------------------------------------------------

@pytest.fixture
def before(cfg, store):
    cfg.ping_targets = [ping.Target(1, "192.0.2.1", label="gate")]
    now = time.time() // 60 * 60

    def ask(**kw):
        ev = next(e for e in store.recent_events()
                  if e["subject"] == "sniproxy")
        return timeline.before(cfg, store, ev, **kw)
    ask.now = now
    down(store, now=now)
    return ask


def test_what_was_changed_is_there_and_what_was_only_looked_at_is_not(
        before, store):
    now = before.now
    store.audit("ann", "add", "applied", "example.net", now=now - 600)
    store.audit("ann", "update", "failed", now=now - 500)
    store.audit("ann", "add", "applied", "too old", now=now - 3700)
    store.audit("ann", "add", "applied", "afterwards", now=now + 5)
    store.audit("ann", "add", "refused", "com", now=now - 400)
    for quiet in ("login", "logs:search", "preview:add", "probe", "note:add",
                  "logs", "ack-event", "portwatch:start", "domains:export",
                  "backup:make", "backup:download"):
        store.audit("ann", quiet, "ok", now=now - 300)
    got = before()
    assert [(c["action"], c["target"]) for c in got["changes"]] == [
        ("update", ""), ("add", "example.net")]
    assert got["changes_known"] is True and got["more"] is False
    assert (got["from"], got["until"]) == (now - 3600, now)


def test_restarts_and_other_problems_are_there(before, store):
    now = before.now
    store.note_start("dnsdist", "1", now - 7200, False)
    store.note_start("dnsdist", "2", now - 900, True)
    store.note_start("sniproxy", "1", now - 800, False)     # first ever seen
    down(store, "began", now - 1200)
    down(store, "ended", now - 9000)
    up(store, "ended", now - 100)
    down(store, "long", now - 9000)
    down(store, "later", now + 10)
    got = before()
    assert got["starts"] == [{"unit": "dnsdist", "started_at": now - 900}]
    assert {e["subject"] for e in got["problems"]} == {"began", "ended"}


def test_lost_pings_are_put_together(before, store):
    now = int(before.now)
    key = ping.Target(1, "192.0.2.1", label="gate").key

    def minute(ago, lost):
        rtts = [300] * (10 - lost) + [ping.LOST] * lost
        return key, now - ago * 60, array("H", rtts).tobytes()
    store.add_ping([minute(a, {40: 5, 39: 10, 37: 1, 20: 2, 70: 9}.get(a, 0))
                    for a in range(1, 75)])
    got = before()["ping"]
    assert [((now - p["from"]) // 60, (now - p["until"]) // 60, p["lost"],
             p["sent"]) for p in got] == [(40, 36, 16, 30), (20, 19, 2, 10)]
    assert got[0]["label"] == "gate"


def test_of_an_old_problem_the_changes_are_not_known(cfg, store):
    cfg.ping_targets = []
    down(store, now=time.time() - 20 * DAY)
    ev, = store.open_events()
    assert timeline.before(cfg, store, ev)["changes_known"] is False


def test_the_route_answers_a_viewer_without_what_is_hidden(viewer_client, cfg):
    c, store = viewer_client, viewer_client.app.state.dash.store
    c.app.state.dash._alerts_once = lambda _status: None
    store.audit("ann", "settings:access", "applied", "198.51.100.77",
                detail="allow 198.51.100.77", now=time.time() - 60)
    ev = an_event(c)
    r = c.get(f"/api/events/before?id={ev['id']}")
    assert r.status_code == 200, r.text
    row, = r.json()["changes"]
    assert row["action"] == "settings:access" and "198.51.100.77" not in r.text
    assert c.get("/api/events/before?id=99999999").status_code == 404
    assert c.get(f"/api/events/before?id={10 ** 30}").status_code == 404

    @contextlib.contextmanager
    def busy():
        raise Unreadable("locked")
        yield
    store.reading = busy
    assert c.get(f"/api/events/before?id={ev['id']}").status_code == 503


# --------------------------------------------------------------------------
# the certificate
# --------------------------------------------------------------------------

def tlv(tag, content):
    n = len(content)
    size = bytes([n]) if n < 128 else b"\x82" + n.to_bytes(2, "big")
    return bytes([tag]) + size + content


def certificate(since, until, version=True, general=False):
    """The part of one that is read, with something before and after it."""
    def when(t):
        fmt = "%Y%m%d%H%M%SZ" if general else "%y%m%d%H%M%SZ"
        return tlv(0x18 if general else 0x17,
                   time.strftime(fmt, time.gmtime(t)).encode())
    signed = tlv(0x30, (tlv(0xa0, b"\x02\x01\x02") if version else b"")
                 + tlv(2, b"\x05") + tlv(0x30, b"") + tlv(0x30, b"i" * 300)
                 + tlv(0x30, when(since) + when(until)) + tlv(0x30, b"s"))
    return tlv(0x30, signed + tlv(0x30, b"") + tlv(3, b"\x00"))


def written(path, der, before=0):
    path.write_text("some text\n" + ssl.DER_cert_to_PEM_cert(der))
    os.utime(path, (NOW - before, NOW - before))


@pytest.fixture
def served(tmp_path):
    def make(since, until):
        path = tmp_path / "cert.pem"
        written(path, certificate(since, until), before=100)
        return certs.Served(types.SimpleNamespace(
            serving_https=True, tls_cert=str(path))), path
    return make


@pytest.mark.parametrize("general", [False, True])
@pytest.mark.parametrize("version", [False, True])
def test_the_dates_of_a_certificate(general, version):
    assert certs.valid(certificate(NOW, NOW + DAY, version, general)) == (
        NOW, NOW + DAY)


@pytest.mark.skipif(shutil.which("openssl") is None,
                    reason="openssl is not installed")
def test_the_dates_of_a_real_one(tmp_path):
    out = tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(tmp_path / "k.pem"), "-out", str(out),
                    "-days", "90", "-subj", "/CN=dns.example.com"],
                   check=True, capture_output=True)
    since, until = certs.valid(certs.first_der(str(out)))
    said = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-in",
                           str(out)], check=True, capture_output=True,
                          text=True).stdout.strip().split("=")[1]
    assert until == calendar.timegm(time.strptime(
        said, "%b %d %H:%M:%S %Y %Z"))
    assert until - since == 90 * DAY


def test_what_is_no_certificate_is_no_crash():
    whole = certificate(NOW, NOW + DAY)
    for n in range(0, len(whole) - 20, 7):
        with pytest.raises(ValueError):
            certs.valid(whole[:n])


def test_it_is_said_two_weeks_before_and_again_when_it_is_over(served):
    c, _ = served(NOW, NOW + 90 * DAY)
    assert c.ending(NOW + 75 * DAY) is None
    soon = c.ending(NOW + 77 * DAY)
    assert soon == {"until": NOW + 90 * DAY, "over": False, "renewed": False}
    f, = alerts.rule_certificate(soon)
    over, = alerts.rule_certificate(c.ending(NOW + 91 * DAY))
    assert (f.parts[0]["grade"], over.parts[0]["grade"]) == (0, 1)
    assert "ended on" in over.detail["en"] and f.severity == "warning"


def test_a_short_one_is_not_ending_all_its_life(served):
    c, _ = served(NOW, NOW + 6 * DAY)
    assert c.ending(NOW + 4 * DAY) is None
    assert c.ending(NOW + 5 * DAY)


def test_a_renewed_file_does_not_help_before_the_restart(served):
    """uvicorn has read the old one."""
    c, path = served(NOW, NOW + 90 * DAY)
    written(path, certificate(NOW + 60 * DAY, NOW + 150 * DAY))
    got = c.ending(NOW + 80 * DAY)
    assert got["renewed"] is True
    f, = alerts.rule_certificate(got)
    assert "restart" in f.detail["en"]
    assert certs.Served(c.cfg).ending(NOW + 80 * DAY) is None


def test_no_https_or_no_file_is_no_warning(served):
    c, path = served(NOW, NOW + DAY)
    c.cfg.serving_https = False
    assert certs.Served(c.cfg).ending(NOW + 2 * DAY) is None
    c.cfg.serving_https = True
    path.write_text("nothing")
    assert certs.Served(c.cfg).ending(NOW + 2 * DAY) is None


def test_the_dashboard_says_so(dash):
    dash.certificate = types.SimpleNamespace(ending=lambda: {
        "until": NOW, "over": False, "renewed": False})
    dash.status_cache = {}
    assert "tls:certificate" in {f.fingerprint for f in dash._findings(
        dash._status_or_why(), {"conns": 0, "problems": 0, "rate": 0.0})}


# --------------------------------------------------------------------------
# the room on a disk
# --------------------------------------------------------------------------

def grows(percent_of):
    """A history of 4 days; `percent_of(hours ago)`."""
    def samples(since, step, fields):
        assert step == 3600
        rows = [{"ts": NOW - h * HOUR, fields[0]: percent_of(h)}
                for h in range(95, -1, -1)]
        return [r for r in rows if r["ts"] >= since]
    return types.SimpleNamespace(samples=samples)


def test_a_disk_that_grows_each_day_is_full_in_so_many():
    days, rate = resources.full_in(grows(lambda h: 70 - h / 24 * 3),
                                   "disk_root", NOW)
    assert days == pytest.approx(10, abs=0.1) and rate == pytest.approx(3)


@pytest.mark.parametrize("shape", [
    lambda h: 60,                                   # as it was
    lambda h: 60 + h / 24,                          # it gets less
    lambda h: 60 + (95 - h) % 24,                   # rotated away each night
    lambda h: 40 if h > 30 else 70,                 # one big copy
    lambda h: None])
def test_what_is_no_growth(shape):
    assert resources.full_in(grows(shape), "disk_root", NOW) is None


def warned(level, first, last, kept=14):
    """The hours of those days in which the disk is said to be full soon, as
    checks._fills_up says it; `level(day)` in percent."""
    out, said = [], False
    for hour in range(first * 24, last * 24):
        now = hour * HOUR + 1800

        def samples(since, step, fields, now=now):
            t = max(int(since), now - kept * DAY) // step * step
            return [{"ts": t, fields[0]: level(t / DAY)}
                    for t in range(t, now, step)
                    if level(t / DAY) is not None]
        store = types.SimpleNamespace(samples=samples)
        got = resources.full_in(store, "disk_log", now)
        said = bool(got and got[0] <= (17 if said else 14)
                    and not resources.rotated_weekly(
                        store, "disk_log", now, got[0], said))
        if said:
            out.append(hour / 24)
    return out


@pytest.mark.parametrize("level", [
    lambda t: 40 + 4 * (t % 7),
    lambda t: 48 + 6 * (t % 7),                         # up to 90%
    # Not to the hour, as a timer with a random delay has it.
    lambda t: 40 + 4 * ((t - (0.1 if t // 7 % 2 else 0)) % 7),
    lambda t: 40 + 4 * (t % 7) + (1 if t % 1 > 0.5 else 0),     # the evenings
])
def test_logs_that_are_rotated_weekly_are_no_full_disk(level):
    assert warned(level, 100, 121) == []


def test_a_disk_that_really_fills_up_is_said():
    """With logs that are rotated weekly on it, or were until now."""
    def broken(t):                      # no rotation on day 119
        return 40 + 4 * (t % 7) if t < 119 else 68 + 4 * (t - 119)
    assert warned(broken, 117, 121)[0] < 119.6          # at 70%
    assert len(warned(broken, 120, 126)) == 6 * 24

    def faster(t):                      # full before the next one
        return 40 + 4 * (t % 7) if t < 119 else 40 + 10 * (t - 119)
    assert warned(faster, 117, 125)[0] < 123            # at 79%

    def something_else(t):              # 2% a day more, that stays
        return 5 + 4 * (t % 7) + 2 * (t - 91)
    assert warned(something_else, 112, 116)


def test_one_clean_up_by_hand_is_no_weekly_rotation():
    """It took away as much as a week brings."""
    def level(t):
        return 20 + 4 * (t - 100) - (28 if t >= 113 else 0)
    # From when three whole days of growth are known again, without a break.
    got = warned(level, 113, 122)
    assert got[0] < 117.1 and len(got) == round((122 - got[0]) * 24)


def test_a_short_history_hides_nothing():
    assert warned(lambda t: 40 + 4 * (t % 7), 103, 105, kept=7)


def test_the_check_asks_whether_it_ends_by_itself(look, monkeypatch):
    asked = []
    monkeypatch.setattr(resources, "rotated_weekly",
                        lambda *a: asked.append(a[1:]) or True)
    assert not checks.server(look).problems
    assert asked == [("disk_root", NOW, 10.0, False)]
    look.days = 50.0                    # not soon: the long look is not taken
    checks.server(look)
    assert len(asked) == 1


def test_after_two_days_nobody_knows_yet():
    young = grows(lambda h: 70 - h if h < 50 else None)
    assert resources.full_in(young, "disk_root", NOW) is None


@pytest.fixture
def look(cfg, monkeypatch):
    cfg.activity_enabled = False
    disk = {"path": "/", "used": 70, "size": 100, "device": 1, "percent": 70.0}
    monkeypatch.setattr(resources, "disks", lambda: [disk])
    monkeypatch.setattr(resources, "conntrack", lambda: None)
    monkeypatch.setattr(resources, "memory", lambda: {
        "percent": 10, "used": 1, "total": 10})
    out = types.SimpleNamespace(
        cfg=cfg, standing=[], now=NOW, disk=disk, days=10.0,
        previous={},
        sampler=types.SimpleNamespace(store=grows(lambda _h: None),
                                      average=lambda *_a: None))
    monkeypatch.setattr(resources, "full_in",
                        lambda *_a: (out.days, 3.0))
    return out


def test_the_check_says_when_the_disk_will_be_full(look):
    p, = checks.server(look).problems
    assert (p.key, p.severity) == ("fills:/", "warning")
    assert "in about 10 days" in p.detail["en"]


def test_it_does_not_come_and_go(look):
    look.days = 15.0
    assert not checks.server(look).problems
    look.standing = [{"key": "fills:/"}]
    assert checks.server(look).problems
    look.days = 18.0
    assert not checks.server(look).problems


def test_over_its_limit_it_is_said_once(look):
    look.disk["percent"] = 91.0
    assert [p.key for p in checks.server(look).problems] == ["disk:/"]


@pytest.mark.parametrize(("settled", "said"), [
    (15, False),        # 10 more, and there is room for them
    (60, True),         # there is not
    (5.1, True),        # it has all its days: something else grows
    (None, False)])     # its first day
def test_the_activity_log_grows_until_it_has_its_days(
        look, monkeypatch, tmp_path, settled, said):
    from smartdns_dash.activity import overview
    look.cfg.activity_enabled, look.cfg.activity_dir = True, str(tmp_path)
    look.disk["device"] = os.stat(tmp_path).st_dev
    monkeypatch.setattr(overview, "header", lambda *_a: {
        "plan": {"steady_bytes": settled}, "rate": {"hot": 0},
        "disk": {"used": 5}})
    grew = {"log_grew:/": NOW - 4 * DAY}
    look.previous = grew
    assert bool(checks.server(look).problems) is said
    # The days it is judged by were days in which the log still grew; and
    # after an update nobody knows. Without room for it nothing waits.
    full = settled == 60
    look.previous = {"log_grew:/": NOW - 3 * DAY}
    assert bool(checks.server(look).problems) is full
    look.previous = {}
    first = checks.server(look)
    assert bool(first.problems) is full
    assert first.data == ({} if full else {"log_grew:/": NOW})
    look.disk["device"] = -1            # it is on another disk
    assert checks.server(look).problems


def test_a_log_that_has_just_its_size_is_no_false_alarm(
        look, monkeypatch, tmp_path):
    """The disk grew by 3% a day until the log had all its days, and no more
    since: hour by hour from two days before to five days after."""
    from smartdns_dash.activity import overview
    monkeypatch.undo()
    monkeypatch.setattr(resources, "disks", lambda: [look.disk])
    monkeypatch.setattr(resources, "conntrack", lambda: None)
    monkeypatch.setattr(resources, "memory", lambda: {
        "percent": 10, "used": 1, "total": 10})
    look.cfg.activity_enabled, look.cfg.activity_dir = True, str(tmp_path)
    look.disk["device"] = os.stat(tmp_path).st_dev

    def level(hour):
        return 62 + min(0, hour) * 3 / 24
    said = []
    for hour in range(-48, 120):
        look.now = NOW + hour * HOUR
        look.sampler.store = types.SimpleNamespace(
            samples=lambda since, _step, fields, hour=hour: [
                {"ts": look.now - h * HOUR, fields[0]: level(hour - h)}
                for h in range(96) if look.now - h * HOUR >= since])
        look.disk.update(used=level(hour), percent=level(hour))
        monkeypatch.setattr(overview, "header", lambda *_a, hour=hour: {
            "plan": {"steady_bytes": 42}, "rate": {"hot": 0.1},
            "disk": {"used": level(hour) - 20}})
        r = checks.server(look)
        look.previous = r.data
        said += [hour] * bool(r.problems)
    assert said == []
