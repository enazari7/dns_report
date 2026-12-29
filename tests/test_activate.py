""""Activate again": when a service did not start after a change, or runs an
older list than the one on the disk. Only then, only what needs it, and once.
"""

from __future__ import annotations

import os
import threading
import time
from types import SimpleNamespace

import pytest

from smartdns_dash import i18n
from smartdns_dash.sources import activation, sysinfo
from smartdns_dash.sources import domains as dom

NEW = "new.example.net"
WORD = activation.TARGET


@pytest.fixture
def box(cfg, request, deployment, monkeypatch, tmp_path):
    """The dashboard on a server whose services started at `started` (None:
    does not run). `failing`: units that do not start. `script`: what the
    update script does here, instead of writing the table."""
    table = tmp_path / "domains.proxy"
    # Before the app starts: its first look would know of one service only,
    # and takes the mark of the other away.
    cfg.restart, cfg.generated_proxy = ["sniproxy", "dnsdist"], str(table)
    client = request.getfixturevalue("client")
    state = client.app.state.dash
    assert state.cfg is cfg
    b = SimpleNamespace(
        ran=[], failing=set(), rc=0, state=state, client=client, cfg=cfg,
        table=table, started={"sniproxy": 5000.0, "dnsdist": 5000.0},
        list=deployment.domains, answers=set(), silent=set())
    table.write_text("a\n")
    for p in (table, deployment.domains):
        os.utime(p, (1000, 1000))

    def made():
        table.write_text("# made now\n" + "\n".join(
            dom.parse(cfg.domains).active) + "\n")
    b.script = made
    made()
    os.utime(table, (1000, 1000))

    def run(cmd, timeout):
        if cmd[0] != "systemctl":
            b.ran.append("update")
            if b.rc == 0:
                b.script()
            return b.rc, "said by the script"
        b.ran.append(cmd[2])
        b.started[cmd[2]] = (None if cmd[2] in b.failing
                             else time.time() + .01)
        return (1, "no") if cmd[2] in b.failing else (0, "")
    monkeypatch.setattr(dom, "_run", run)
    real = state.units.look

    def looked(sv):
        at = b.started[sv["unit"]]
        up = {"state": "up", "active_state": "active",
              "sub_state": "running", "pid": 1}
        down = {"state": "down", "active_state": "failed", "sub_state": "",
                "pid": 0}
        return {**sv, "started_at": at, **(
            {"state": "unknown", "active_state": "unknown", "started_at": None}
            if sv["unit"] in b.silent else up if at else down)}
    monkeypatch.setattr(state.units, "look", lambda *a, **k: [
        looked(sv) for sv in real(*a, **k)])

    def ask(services, name, counts=True):
        for sv in services:
            if sv["unit"] in b.answers:
                sv["state"] = "unmanaged"
        return None, None
    monkeypatch.setattr(state, "_ask_services", ask)

    def post(path, **body):
        return client.post(path, headers=client.h, json=body)
    b.post = post
    b.now = lambda poll=False: state._status_once(poll)["activate"]
    b.preview = lambda: post("/api/domains/preview",
                             action="activate").json()

    def go():
        p = b.preview()
        assert p["ok"], p["blockers"]
        return post("/api/domains/apply", token=p["token"],
                    confirm=WORD).json()
    b.go = go
    b.add = lambda: dom.apply_plan(
        dom.build_add_plan(cfg.domains, NEW, []), cfg.domains,
        cfg.backup_dir, cfg.update_script, cfg.restart,
        table=cfg.generated_proxy)
    return b


def runs(got) -> dict[str, str]:
    return {s["unit"]: s["runs"] for s in got["services"]}


def test_nothing_is_offered_while_every_service_runs_the_list(box):
    assert box.now() == {
        "needed": False, "units": [], "message": None, "services": [
            {"unit": "sniproxy", "runs": "this"},
            {"unit": "dnsdist", "runs": "this"}]}
    p = box.preview()
    assert (p["ok"], p["blockers"]) == (False, [i18n.ACTIVATE_NOTHING])
    row = box.state.store.audit_log()[0]
    assert (row["action"], row["outcome"]) == ("preview:activate", "refused")
    assert box.ran == []


def test_a_service_that_only_crashed_is_not_a_change_that_failed(box):
    """It is no general button to restart things with."""
    box.started["dnsdist"] = None
    assert box.now()["needed"] is False
    assert runs(box.now())["dnsdist"] == "down"
    assert box.preview()["ok"] is False


def test_after_a_failed_restart_only_the_one_that_is_down(box):
    box.failing.add("dnsdist")
    assert box.add()["ok"] is False
    box.failing.clear()
    del box.ran[:]
    now = box.now()
    assert (now["needed"], now["units"]) == (True, ["dnsdist"])
    assert runs(now) == {"sniproxy": "this", "dnsdist": "down"}
    assert "Not running: dnsdist." in now["message"]["en"]

    p = box.preview()
    said = " ".join(m["en"] for m in p["warnings"] + p["notes"])
    assert p["restart_units"] == ["dnsdist"] and p["both"] is False
    for words in ("this is restarted, once: dnsdist.", "Users notice",
                  "On the disk: ", "Running with this list: sniproxy."):
        assert words in said, words
    assert "cut" not in said                    # sniproxy goes on
    before = box.list.read_bytes(), os.stat(box.list).st_mtime_ns
    # The word has to be typed.
    r = box.post("/api/domains/apply", token=p["token"], confirm="activate")
    assert r.status_code == 400 and box.ran == []
    r = box.post("/api/domains/apply", token=p["token"], confirm=WORD).json()
    assert r["ok"] is True, r
    assert box.ran == ["update", "dnsdist"]
    assert (box.list.read_bytes(), os.stat(box.list).st_mtime_ns) == before
    assert runs(r) == {"sniproxy": "this", "dnsdist": "this"}
    assert r["said"][0]["en"].startswith("On the disk: ")
    assert r["said"][1]["en"] == "Running with this list: sniproxy, dnsdist."
    assert os.path.exists(r["backup"])
    assert not os.path.exists(dom.unread_path(box.cfg.domains))
    assert box.now()["needed"] is False
    row = box.state.store.audit_log()[0]
    assert (row["action"], row["outcome"], row["target"]) == (
        "activate", "applied", WORD)
    assert "Running with this list" in row["detail"] and row["backup"]
    # A plan works once.
    assert box.post("/api/domains/apply", token=p["token"],
                    confirm=WORD).status_code == 400


def test_one_that_runs_an_older_list_is_restarted_too(box):
    """The list was edited by hand and only sniproxy started since."""
    os.utime(box.list, (6000, 6000))
    box.started["sniproxy"] = 7000.0
    assert box.now()["units"] == ["dnsdist"]
    assert box.go()["ok"] is True
    assert box.ran == ["update", "dnsdist"]


def test_the_table_written_again_does_not_make_a_service_old(box):
    """The script writes it anew: the same names in it, so sniproxy, which is
    not restarted, has not missed anything."""
    os.utime(box.list, (4000, 4000))
    box.started["dnsdist"] = 3000.0
    assert box.go()["ok"] is True
    assert os.stat(box.table).st_mtime == 1000
    assert box.state._status_once()["staleness"]["stale"] is False
    # Other names in it are news, and said.
    os.utime(box.list, (box.started["sniproxy"] - 1,) * 2)
    box.started["dnsdist"] = 3000.0
    box.script = lambda: box.table.write_text("another\n")
    r = box.go()
    assert box.ran == ["update", "dnsdist"] * 2, "not said before: not done"
    assert r["ok"] is False and runs(r)["sniproxy"] == "older"
    assert "still does not run with the list on the disk: sniproxy" \
        in r["error"]["en"]
    assert box.now()["units"] == ["sniproxy"]


def test_a_failed_script_with_the_old_list_back_leaves_no_false_alarm(box):
    """The update script fails with a change; with the old list it works, and
    writes the table of before again: nobody runs an older one."""
    real, calls = box.script, []

    def script():
        calls.append(1)
        real()
    box.script, box.rc = script, 1
    run = dom._run

    def once(cmd, timeout):
        got = run(cmd, timeout)
        box.rc = 0
        return got
    dom._run, was = once, run
    try:
        assert box.add()["ok"] is False
    finally:
        dom._run = was
    assert calls == [1] and NEW not in box.list.read_text()
    assert box.state._status_once()["staleness"]["stale"] is False
    assert box.now()["needed"] is False


def test_it_fails_again_and_nothing_is_tried_twice(box):
    box.failing.add("dnsdist")
    box.add()
    del box.ran[:]
    r = box.go()
    assert box.ran == ["update", "dnsdist"]
    assert r["ok"] is False
    assert "Did not start: dnsdist." in r["error"]["en"]
    assert "journalctl -u dnsdist" in r["error"]["en"]
    assert runs(r) == {"sniproxy": "this", "dnsdist": "down"}
    # Still offered, and it works once the reason is gone.
    box.failing.clear()
    assert box.go()["ok"] is True


def test_a_script_that_fails_restarts_nothing(box):
    os.utime(box.list, (6000, 6000))
    box.rc = 3
    r = box.go()
    assert box.ran == ["update"] and r["ok"] is False
    assert "nothing was restarted" in r["error"]["en"]
    assert "exit 3" in r["error"]["en"]
    assert box.now()["units"] == ["sniproxy", "dnsdist"]


def test_what_runs_goes_on_when_another_does_not_start(box):
    """DNS first: with the first one down, the second one, which runs an
    older list, is not stopped. One that is down is still tried."""
    os.utime(box.list, (6000, 6000))
    box.failing.add("sniproxy")
    r = box.go()
    assert box.ran == ["update", "sniproxy"]
    assert runs(r) == {"sniproxy": "down", "dnsdist": "older"}
    assert "left-running dnsdist" in [s["name"] for s in r["steps"]]
    assert box.now()["units"] == ["sniproxy", "dnsdist"]
    box.started["dnsdist"] = None
    del box.ran[:]
    assert box.go()["ok"] is False
    assert box.ran == ["update", "sniproxy", "dnsdist"]


def test_what_the_script_restarted_is_not_restarted_again(box):
    os.utime(box.list, (6000, 6000))
    real = box.script

    def script():
        real()
        box.started["dnsdist"] = time.time() + 1
        box.started["sniproxy"] = time.time() + 1
    box.script = script
    r = box.go()
    assert r["ok"] is True and box.ran == ["update"]
    assert not os.path.exists(dom.unread_path(box.cfg.domains))
    # With no service of its own to restart, the script is all there is.
    box.cfg.restart = []
    os.utime(box.list, (time.time() + 9,) * 2)
    p = box.preview()
    assert p["restart_units"] == []
    assert "No service is restarted after it" in " ".join(
        w["en"] for w in p["warnings"])


def test_refused_if_things_are_not_as_in_the_preview(box):
    os.utime(box.list, (6000, 6000))

    def refused(change):
        p = box.preview()
        change()
        r = box.post("/api/domains/apply", token=p["token"],
                     confirm=WORD).json()
        assert r["ok"] is False and r["steps"] == [] and box.ran == []
        return r["error"]
    assert refused(lambda: box.started.update(dnsdist=7000.0)) \
        == i18n.ACTIVATE_OTHER
    assert refused(lambda: box.started.update(sniproxy=7000.0)) \
        == i18n.ACTIVATE_NOTHING
    box.started["dnsdist"] = 5000.0
    assert refused(lambda: box.list.write_text("other.example\n")) \
        == i18n.file_changed()


def test_not_while_somebody_else_writes_and_not_for_both(box):
    os.utime(box.list, (6000, 6000))
    p = box.preview()
    with dom.writing(box.cfg.domains) as mine:
        assert mine
        r = box.post("/api/domains/apply", token=p["token"],
                     confirm=WORD).json()
    assert r["error"] == i18n.LIST_BEING_WRITTEN and box.ran == []
    box.cfg.peer_enabled, box.cfg.peer_host = True, "192.0.2.2"
    p = box.preview()
    assert p["both"] is False and p["peer_reminder"] is None
    r = box.post("/api/domains/apply-both", token=p["token"], confirm=WORD)
    assert r.status_code == 400 and box.ran == []


def test_an_empty_list_is_not_activated(box):
    box.list.write_text("# nothing\n")
    assert box.preview()["blockers"] == [i18n.ACTIVATE_EMPTY]


def test_not_known_and_answering_all_the_same_are_not_need(box):
    """systemctl says nothing, or that it does not run while it answers:
    neither is a reason to restart it."""
    box.failing.add("dnsdist")
    box.add()
    box.silent.add("dnsdist")
    assert runs(box.now())["dnsdist"] == "unknown"
    assert box.now()["needed"] is False
    box.silent.clear()
    box.answers.add("dnsdist")
    assert box.now()["needed"] is False
    box.answers.clear()
    assert box.now()["units"] == ["dnsdist"]


def test_one_that_was_not_known_stays_marked(box):
    os.utime(box.list, (6000, 6000))
    dom._unread(box.cfg.domains, True)
    box.silent.add("dnsdist")
    r = box.go()
    assert box.ran == ["update", "sniproxy"] and r["ok"] is True
    box.silent.clear()
    box.started["dnsdist"] = None
    assert box.now()["units"] == ["dnsdist"]


def test_the_mark_goes_when_somebody_restarted_them_by_hand(box):
    """Else the next service that stops, for whatever reason, would be called
    one that did not start after a change."""
    box.failing.add("dnsdist")
    box.add()
    mark = dom.unread_path(box.cfg.domains)
    box.now(poll=True)
    assert os.path.exists(mark)
    box.started["dnsdist"] = time.time() + 1
    box.now()                                   # a page only looks
    assert os.path.exists(mark)
    with dom.writing(box.cfg.domains):          # nor while one is written
        box.now(poll=True)
    assert os.path.exists(mark)
    box.now(poll=True)
    assert not os.path.exists(mark)
    box.started["dnsdist"] = None
    assert box.now()["needed"] is False


def test_after_a_script_that_failed_with_the_old_list_all_need_it(box):
    """The unit that was tried again has read what a failed script left."""
    run = dom._run
    updates = []

    def bad(cmd, timeout):
        if cmd[0] != "systemctl":
            updates.append(1)
            box.rc = 1 if len(updates) == 2 else 0
        got = run(cmd, timeout)
        if cmd[0] == "systemctl":
            box.failing.clear()
        return got
    box.failing.add("sniproxy")
    dom._run = bad
    try:
        assert box.add()["rolled_back"] is True
    finally:
        dom._run = run
    assert box.started["sniproxy"] is not None
    assert box.now()["units"] == ["sniproxy", "dnsdist"]


def test_the_status_says_it_to_the_viewer_without_the_button(
        box, viewer_client):
    st = viewer_client.get("/api/status").json()
    assert set(st["activate"]) == {"needed", "units", "services", "message"}
    r = viewer_client.post("/api/domains/preview", headers=viewer_client.h,
                           json={"action": "activate"})
    assert r.status_code == 403


@pytest.mark.parametrize("again", [0, 1])
def test_a_service_that_the_script_took_down(box, again):
    """The script restarts dnsdist itself, which does not start, and says so:
    also then it is down since the change. What runs has missed nothing."""
    box.rc = 1
    run = dom._run

    def script(cmd, timeout):
        got = run(cmd, timeout)
        box.started["dnsdist"], box.rc = None, again
        return got
    dom._run = script
    try:
        assert box.add()["ok"] is False
    finally:
        dom._run = run
    now = box.now()
    assert now["units"] == ["dnsdist"] and runs(now)["sniproxy"] == "this"
    assert box.state._status_once()["staleness"]["stale"] is False
    box.rc = 0
    del box.ran[:]
    assert box.go()["ok"] is True
    assert box.ran == ["update", "dnsdist"]


def test_a_failed_script_leaves_no_mark_when_all_run(box):
    box.rc = 1
    box.add()
    assert box.now()["needed"] is False
    box.now(poll=True)
    assert not os.path.exists(dom.unread_path(box.cfg.domains))


def test_a_restart_by_hand_is_not_enough_after_a_failed_script(box):
    """The table does not have the list yet, whoever has started since."""
    os.utime(box.list, (6000, 6000))
    box.rc = 3
    assert box.go()["ok"] is False
    box.started.update(sniproxy=time.time() + 1, dnsdist=time.time() + 1)
    box.now(poll=True)
    assert box.now()["units"] == ["sniproxy", "dnsdist"]
    # The script has worked since, by hand, and then they were restarted.
    later = time.time() + 5
    box.script()
    os.utime(box.table, (later, later))
    box.started.update(sniproxy=later + 1, dnsdist=later + 1)
    box.now(poll=True)
    assert box.now()["needed"] is False
    assert not os.path.exists(dom.unread_path(box.cfg.domains))


def test_activating_works_after_a_failed_script(box):
    os.utime(box.list, (6000, 6000))
    box.rc = 3
    box.go()
    box.rc = 0
    r = box.go()
    assert r["ok"] is True, r["error"]
    assert not os.path.exists(dom.unread_path(box.cfg.domains))


def test_the_preview_says_that_the_script_may_restart_more(box):
    os.utime(box.list, (6000, 6000))
    box.started["dnsdist"] = 7000.0
    p = box.preview()
    assert p["restart_units"] == ["sniproxy"]
    assert "The script may restart services itself, on some servers " \
        "dnsdist too" in p["warnings"][0]["en"]


def test_the_first_screen_and_the_alert_say_it_too(box):
    """Not only of sniproxy."""
    from smartdns_dash import alerts
    os.utime(box.list, (6000, 6000))
    box.started["sniproxy"] = 7000.0
    # Nothing was seen before that says it was fine a moment ago; nor does a
    # poll that began before the two lines above, and ends after this one.
    me = threading.get_ident()

    class Clock(sysinfo.StaleClock):
        def note(self, stale, now=None):
            return super().note(stale, now) \
                if threading.get_ident() == me else stale
    box.state._stale_clock = Clock()
    st = box.state._status_once()
    assert st["activate"]["units"] == ["dnsdist"]
    assert st["staleness"]["stale"] and st["staleness"]["unit"] == "dnsdist"
    assert [f.subject for f in alerts.rule_config_stale(st)] == ["dnsdist"]


def test_nobody_is_asked_while_a_change_is_on_its_way(box):
    os.utime(box.list, (6000, 6000))
    box.started["sniproxy"] = 7000.0
    with box.state.write_lock:
        now = box.now(poll=True)
        assert (now["needed"], now["units"], now["message"]) == (
            False, [], None)
        assert box.state._status_once()["staleness"]["stale"] is False
        assert box.state.which_lists()["units"] == ["dnsdist"]
    assert box.now()["units"] == ["dnsdist"]


@pytest.mark.parametrize("at", [1, 2, 3])
def test_a_status_that_cannot_be_read_is_told_and_logged(
        box, monkeypatch, at):
    """1: before anything, 2: after the script, 3: at the end."""
    os.utime(box.list, (6000, 6000))
    p, real, calls = box.preview(), box.state._status_once, []

    def once(poll=False, own=False):
        calls.append(own)
        if own and calls.count(True) == at:
            raise RuntimeError("no such thing")
        return real(poll, own)
    monkeypatch.setattr(box.state, "_status_once", once)
    r = box.post("/api/domains/apply", token=p["token"], confirm=WORD).json()
    row = box.state.store.audit_log()[0]
    assert row["action"] == "activate"
    if at == 2:         # each once, as it was said, and then all is known
        assert r["ok"] is True and box.ran == ["update", *box.cfg.restart]
        return
    assert r["ok"] is False and "no such thing" in r["error"]["en"]
    assert "could not be read" in row["detail"]
    assert box.ran == (["update", *box.cfg.restart] if at == 3 else [])


def test_no_preview_without_the_state_of_the_services(box, monkeypatch):
    def broken(poll=False, own=False):
        raise RuntimeError("no such thing")
    monkeypatch.setattr(box.state, "_status_once", broken)
    p = box.preview()
    assert p["ok"] is False and "no such thing" in p["blockers"][0]["en"]
