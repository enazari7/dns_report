"""1.11.0: names moved from group to group in one guarded step, and a write
that restarts nothing when the active names are the same after it."""

from __future__ import annotations

import hashlib
import os
import random
import re
import time
from types import SimpleNamespace

import pytest

from smartdns_dash import i18n
from smartdns_dash.sources import domains as dom
from smartdns_dash.sources import sysinfo

OFF = "# DISABLED via dashboard 2026-01-12 21:04:10 - x | "
LIST = ("# games\n# @group sky\nA.example\nb.example # note\n"
        f"{OFF}off.example\nc.example\n# @endgroup\n"
        "free.example\n# spare.example\none.example   # why @group Alone\n"
        "# @group two\nd.example\n\n# the end of it\n# @endgroup\n"
        "last.example\n")


@pytest.fixture
def listed(deployment):
    deployment.domains.write_text(LIST)
    return deployment


def where(text: str) -> dict[str, str]:
    pf = dom.parse_bytes(text.encode())
    return {e.suffix: e.group for e in (*pf.entries, *pf.disabled)}


def active(text: str) -> list[str]:
    return [e.suffix for e in dom.parse_bytes(text.encode()).entries]


def move(d, names, group):
    return dom.build_move_plan(str(d.domains), names, group)


def put(d, plan, units=("sniproxy",), script=None):
    return dom.apply_plan(plan, str(d.domains), str(d.backups),
                          script or str(d.update_script), units)


@pytest.fixture
def ran(deployment, tmp_path, monkeypatch):
    """What was regenerated and restarted, in order."""
    log = tmp_path / "ran.log"
    bin_ = tmp_path / "ran-bin"
    bin_.mkdir()
    for path, word in ((bin_ / "systemctl", '"$@"'),
                       (deployment.update_script, "update")):
        path.write_text(f"#!/bin/sh\necho {word} >> {log}\n")
        path.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    return lambda: [x for x in (log.read_text().split("\n")
                                if log.exists() else [])
                    if x.startswith(("update", "restart"))]


# --------------------------------------------------------------------------
# where a name goes, and what stays
# --------------------------------------------------------------------------

@pytest.mark.parametrize("names,group,changed", [
    # From no group, from a block and from a line of its own, switched off
    # or not, into one that is there.
    (["free.example", "b.example", "off.example", "one.example"], "two", [
        ("b.example # note", "b.example # note @group two"),
        (OFF + "off.example", OFF + "off.example  # @group two"),
        ("free.example", "free.example  # @group two"),
        ("one.example   # why @group Alone",
         "one.example   # why @group two")]),
    # A new one, whatever its letters.
    (["last.example"], "New.One", [
        ("last.example", "last.example  # @group new.one")]),
    # Back into the block it stands in: no marker is needed there.
    (["one.example"], "", [
        ("one.example   # why @group Alone", "one.example   # why")]),
])
def test_a_move_changes_only_the_lines_of_its_names(
        listed, names, group, changed):
    p = move(listed, names, group)
    assert p.ok, p.blockers
    text = LIST
    for a, b in changed:
        assert text.count(a + "\n") == 1
        text = text.replace(a + "\n", b + "\n")
    assert p.rendered == text
    assert p.names_same is True
    was, now = where(LIST), where(p.rendered)
    assert now == {**was, **dict.fromkeys(names, group.lower())}
    assert p.would_capture == sorted(names)


@pytest.mark.parametrize("line", [
    "x.example      # some note", "x.example  # some note", "x.example",
    "x.example\t#note", "x.example  # a # b", OFF + "x.example  # some note"])
@pytest.mark.parametrize("tag", ["  # @group two", " @group two",
                                 "  # @group two  # @group one", " #@group two"])
def test_out_of_a_group_the_line_is_what_it_was(listed, line, tag):
    if "#" not in line.removeprefix(OFF) and "#" not in tag:
        tag = "  #" + tag
    listed.domains.write_text(f"first.example\n{line}{tag}\nlast.example\n")
    p = move(listed, ["x.example"], "")
    assert p.ok, p.blockers
    assert p.rendered == f"first.example\n{line}\nlast.example\n"


@pytest.mark.parametrize("line,out", [
    ("x.example  # @group two  # a note", "x.example  # a note"),
    ("x.example  # a  # @group two  # b", "x.example  # a  # b"),
    # The "#" before it is the one of the words after it, too.
    ("x.example  # a  # @group two b", "x.example  # a  # b"),
    ("x.example  # @group two b", "x.example  # b"),
])
def test_a_note_after_the_marker_stays(listed, line, out):
    listed.domains.write_text(line + "\n")
    p = move(listed, ["x.example"], "")
    assert p.ok and p.rendered == out + "\n"


def test_there_and_back_leaves_nothing(listed):
    """The user's own line; into another group and out of that one."""
    line = "itopsdk.com      # some note"
    listed.domains.write_text(line + "\n")
    for group in ("codm", "sky", ""):
        assert put(listed, move(listed, ["itopsdk.com"], group))["ok"]
    assert listed.domains.read_text() == line + "\n"
    # From one group to another only the marker's word changes.
    listed.domains.write_text(line + "  # @group codm\n")
    assert put(listed, move(listed, ["itopsdk.com"], "sky"))["ok"]
    assert listed.domains.read_text() == line + "  # @group sky\n"


@pytest.mark.parametrize("names,lines", [
    (["b.example"], ["A.example", "# @endgroup", "b.example # note",
                     "# @group sky", OFF + "off.example", "c.example"]),
    # Several in a row need the block closed once.
    (["b.example", "off.example"], [
        "A.example", "# @endgroup", "b.example # note", OFF + "off.example",
        "# @group sky", "c.example"]),
    # The last of a block: nothing follows that needs it open.
    (["c.example"], ["A.example", "b.example # note", OFF + "off.example",
                     "# @endgroup", "c.example"]),
])
def test_out_of_a_block_closes_it_around_the_name(listed, names, lines):
    p = move(listed, names, "")
    assert p.ok, p.blockers
    got = p.rendered.split("\n")
    assert got[2:2 + len(lines)] == lines
    assert active(p.rendered) == active(LIST)
    assert where(p.rendered) == {**where(LIST), **dict.fromkeys(names, "")}
    # Every line that was there is still there, in its order.
    rest = iter(got)
    assert all(any(x == y for y in rest) for x in LIST.split("\n"))


def test_a_name_keeps_its_new_group_when_the_group_is_switched(listed):
    put(listed, move(listed, ["b.example", "off.example"], "two"))
    for action in ("disable", "enable"):
        p = dom.build_group_plan(str(listed.domains), "two", action)
        assert p.ok, p.blockers
        put(listed, p)
        now = where(listed.domains.read_text())
        assert (now["b.example"], now["off.example"]) == ("two", "two")


def test_every_copy_of_a_name_goes_with_it(listed):
    listed.domains.write_text(LIST + "b.example\n" + OFF + "b.example\n")
    p = move(listed, ["b.example"], "two")
    assert len(re.findall(r"b\.example .*@group two", p.rendered)) == 3


@pytest.mark.parametrize("names,group,why", [
    ([], "two", i18n.NOTHING_CHOSEN),
    ([5, " "], "two", i18n.NOTHING_CHOSEN),
    (["b.example"], None, i18n.NO_GROUP_CHOSEN),
    (["b.example"], "a/b", i18n.bad_group_name("a/b")),
    (["b.example", "spare.example", "nope.example"], "two",
     i18n.not_in_the_list(["nope.example", "spare.example"])),
    (["b.example", "c.example"], "SKY", i18n.already_there("sky")),
    (["free.example"], "", i18n.already_there("")),
])
def test_a_move_that_says_nothing_clear_is_refused(listed, names, group, why):
    p = move(listed, names, group)
    assert (p.ok, p.blockers, p.rendered) == (False, [why], "")


def test_names_that_are_there_already_are_said_and_left(listed):
    p = move(listed, ["d.example", "free.example"], "two")
    assert p.ok and p.would_capture == ["free.example"]
    assert p.rendered.count("d.example\n") == 1
    assert p.notes[-1] == i18n.move_stay(1)


def test_a_move_that_would_take_others_along_is_refused(
        listed, monkeypatch):
    """The last look at the result, whatever made it wrong."""
    monkeypatch.setattr(dom, "_tagged", lambda raw, group: raw + "x")
    p = move(listed, ["free.example"], "two")
    assert (p.ok, p.blockers) == (False, [i18n.ADD_WOULD_MOVE])
    assert p.rendered == p.diff == ""


def test_the_old_way_for_one_name_takes_it_out_of_a_block_too(listed):
    p = dom.build_tag_plan(str(listed.domains), "b.example", "")
    assert p.ok and where(p.rendered)["b.example"] == ""
    assert dom.build_tag_plan(
        str(listed.domains), "b.example", "sky").blockers == [
            i18n.already_there("sky")]


def test_any_list_and_any_choice_keep_every_other_name(deployment):
    rnd = random.Random(1110)
    names = [f"n{i}.example" for i in range(9)]
    parts = ["# @group one", "# @group Two", "# @endgroup", "#@group one", "",
             "# note", "bad name", "*.wild.example"]
    for _ in range(400):
        lines = []
        for _ in range(rnd.randint(1, 16)):
            n = rnd.choice(names)
            tail = rnd.choice(["", "", " # why", "  # @group three",
                               "# x @group one @group two "])
            lines.append(rnd.choice([rnd.choice(parts), n + tail, n + tail,
                                     OFF + n + tail, "# " + n]))
        text = rnd.choice(["\n", "\r\n"]).join(lines) + rnd.choice(["", "\n"])
        deployment.domains.write_bytes(text.encode())
        was = where(text)
        if not was:
            continue
        chosen = rnd.sample(sorted(was), rnd.randint(1, len(was)))
        group = rnd.choice(["", "one", "two", "new"])
        p = move(deployment, chosen, group)
        if p.blockers == [i18n.already_there(group)]:
            continue
        assert p.ok, (text, chosen, group, p.blockers)
        assert where(p.rendered) == {**was, **dict.fromkeys(chosen, group)}
        assert active(p.rendered) == active(text)
        assert p.names_same is dom.same_names(
            text.encode(), p.rendered.encode())
        assert p.names_same or not text.endswith("\n") or "\r" in text


# --------------------------------------------------------------------------
# through the panel
# --------------------------------------------------------------------------

def test_a_move_goes_through_every_guard_and_is_written_down(
        client, listed, ran):
    ask = {"action": "move", "names": ["free.example", "b.example"],
           "group": "two"}
    p = client.post("/api/domains/preview", json=ask, headers=client.h).json()
    assert p["ok"] and p["names_same"] is True and p["target"] == "two"
    wrong = client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": "free.example"})
    assert wrong.status_code == 400 and listed.domains.read_text() == LIST
    p = client.post("/api/domains/preview", json=ask, headers=client.h).json()
    go = {"token": p["token"], "confirm": "two"}
    r = client.post("/api/domains/apply", json=go, headers=client.h).json()
    assert r["ok"] is True and r["names_same"] is True, r
    assert ran() == []
    with open(r["backup"], encoding="utf-8") as fh:
        assert fh.read() == LIST
    assert client.post("/api/domains/apply", json=go,
                       headers=client.h).status_code == 400
    row = next(e for e in client.get("/api/audit").json()["entries"]
               if e["action"] == "move" and e["outcome"] == "applied")
    assert row["target"] == "two" and row["actor"] == "admin"
    assert "b.example" in row["diff"]
    assert row["detail"] == i18n.NAMES_SAME["en"]
    # So a start of dnsdist now is not this dashboard's doing.
    state = client.app.state.dash
    assert state.last_change["ok"] and state.health.applied_at() == 0
    p = client.post("/api/domains/preview", headers=client.h, json={
        "action": "add", "domain": "new.example.net"}).json()
    t = time.time()
    assert client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": p["target"]}).json()["ok"]
    assert ran() and t <= state.health.applied_at() <= time.time()


def test_out_of_a_group_is_confirmed_with_words(client, listed):
    p = client.post("/api/domains/preview", headers=client.h, json={
        "action": "move", "names": ["b.example"], "group": ""}).json()
    assert p["ok"] and p["target"] == "no group"
    # Without a group at all it is not a wish to take them out.
    p = client.post("/api/domains/preview", headers=client.h, json={
        "action": "move", "names": ["b.example"]}).json()
    assert p["ok"] is False


def test_a_viewer_moves_nothing(viewer_client, listed):
    r = viewer_client.post("/api/domains/preview", headers=viewer_client.h,
                           json={"action": "move", "names": ["b.example"],
                                 "group": "two"})
    assert r.status_code == 403 and "dlPick" not in viewer_client.get("/").text


# --------------------------------------------------------------------------
# a restart only for other names
# --------------------------------------------------------------------------

@pytest.mark.parametrize("new,same", [
    ("# x\na.example\nb.example # y\n", True),
    ("\ta.example  #\r\n\n  b.example \n", True),
    ("a.example\nb.example\n# the end", True),
    ("a.example\nb.example\na.example\n", True),    # a copy changes nothing
    ("b.example\na.example\n", False),
    ("a.example\n", False),
    ("a.example\nb.example\nc.example\n", False),
    ("a.example\nB.example\n", False),      # the script may tell them apart
    ("a.example\n*.b.example\n", False),
    ("a.example\nb.example\nno name\n", False),
    # Of these the update script may make something else.
    ("a.example\r\nb.example\r\n", False),
    ("a.example\nb.example", False),
    ("", False),
])
def test_what_counts_as_the_same_names(new, same):
    old = b"a.example\nb.example\n"
    assert dom.same_names(old, new.encode()) is same
    assert dom.same_names(new.encode(), old) is same


def test_the_files_decide_and_not_the_name_of_the_change(listed, ran):
    """A plan that calls itself a move, and says that nothing is restarted."""
    p = move(listed, ["free.example"], "two")
    p.rendered += "added.example\n"
    r = put(listed, p)
    assert r["ok"] is True and not r.get("names_same")
    assert ran() == ["update", "restart sniproxy"]


def test_a_real_change_restarts_as_ever(listed, ran):
    p = dom.build_add_plan(str(listed.domains), "new.example.net", [])
    assert p.names_same is False
    assert put(listed, p)["ok"] is True
    assert ran() == ["update", "restart sniproxy"]


@pytest.mark.parametrize("old,new", [
    ("a.example\r\nb.example\r\n", "a.example\nb.example\n"),
    ("a.example\nb.example", "a.example\nb.example\n"),
])
def test_a_list_that_is_repaired_reaches_the_services(
        deployment, ran, old, new):
    """The update script may have made something else of the old one."""
    deployment.domains.write_bytes(old.encode())
    backup = deployment.backups / "domains.txt.1"
    backup.parent.mkdir(exist_ok=True)
    backup.write_bytes(new.encode())
    p = dom.build_restore_plan(str(backup), str(deployment.domains),
                               backup.name)
    assert p.ok and p.names_same is False
    r = dom.apply_restore_plan(
        p, str(deployment.domains), str(deployment.backups),
        str(deployment.update_script), ["sniproxy"])
    assert r["ok"] and ran() == ["update", "restart sniproxy"]
    # And a move in such a list does what its preview says.
    deployment.domains.write_bytes(old.encode())
    p = move(deployment, ["a.example"], "two")
    assert p.ok and p.names_same is False, p.blockers


def test_a_line_that_looks_like_the_name_but_is_not_moves_too(listed):
    listed.domains.write_text(LIST + "odd.example\u00a0\n")
    p = move(listed, ["odd.example"], "two")
    assert p.ok and where(p.rendered)["odd.example"] == "two"


# --------------------------------------------------------------------------
# a change that did not reach every service
# --------------------------------------------------------------------------

@pytest.fixture
def units(ran, tmp_path, monkeypatch):
    """systemctl that fails for `failing`, and the starts of the units."""
    failing: set[str] = set()
    started = {"sniproxy": 5.0, "dnsdist": 5.0}
    real = dom._run

    def run(cmd, timeout):
        if cmd[0] != "systemctl":
            return real(cmd, timeout)
        if cmd[2] in failing:
            return 1, "no"
        started[cmd[2]] = time.time() + 1
        return 0, ""
    monkeypatch.setattr(dom, "_run", run)
    return SimpleNamespace(failing=failing, started=started)


def _status(client, monkeypatch, units):
    state = client.app.state.dash
    state.cfg.restart = ["sniproxy", "dnsdist"]
    real = state.units.look
    monkeypatch.setattr(state.units, "look", lambda *a, **k: [
        {**sv, "started_at": units.started.get(sv["unit"])}
        for sv in real(*a, **k)])
    state.cfg.generated_proxy = ""
    return lambda: state._status_once()["staleness"]


def test_a_unit_that_missed_a_change_is_told_until_it_has_read_it(
        client, listed, units, monkeypatch):
    stale = _status(client, monkeypatch, units)
    os.utime(listed.domains, (1, 1))
    assert stale()["stale"] is False
    units.failing.add("dnsdist")
    both = ("sniproxy", "dnsdist")
    add = dom.build_add_plan(str(listed.domains), "new.example.net", [])
    assert put(listed, add, units=both)["ok"] is False
    got = stale()
    assert (got["stale"], got["unit"]) == (True, "dnsdist")
    # Sorting restarts nothing, says so, and does not hide it.
    client.app.state.dash.status_cache = client.app.state.dash._status_once()
    p = client.post("/api/domains/preview", headers=client.h, json={
        "action": "move", "names": ["free.example"], "group": "two"}).json()
    assert p["names_same"] is True and i18n.STILL_UNREAD in p["warnings"]
    units.failing.clear()
    assert client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": "two"}).json()["ok"] is True
    assert stale()["unit"] == "dnsdist" and stale()["stale"]
    # Restarted by hand: over. And so after a change that reaches both.
    units.started["dnsdist"] = time.time() + 1
    assert stale()["stale"] is False
    units.started["dnsdist"] = 5.0
    assert stale()["stale"] is True
    add = dom.build_add_plan(str(listed.domains), "more.example.net", [])
    assert put(listed, add, units=both)["ok"] is True
    units.started["dnsdist"] = 5.0
    assert not os.path.exists(dom.unread_path(str(listed.domains)))


def test_a_rollback_that_did_not_reach_every_unit_is_told(
        client, listed, units, monkeypatch):
    """The old list is back, with its old time; sniproxy runs the new one."""
    stale = _status(client, monkeypatch, units)
    os.utime(listed.domains, (1, 1))
    old = listed.domains.read_bytes()
    real, calls = dom._run, []

    def run(cmd, timeout):
        calls.append(cmd[-1])
        if calls.count("sniproxy") == 2 and cmd[-1] == "sniproxy":
            return 1, "no"
        return real(cmd, timeout)
    monkeypatch.setattr(dom, "_run", run)
    units.failing.add("dnsdist")
    r = dom.apply_from_peer(
        old + b"new.example.net\n", hashlib.sha256(old).hexdigest(),
        str(listed.domains), str(listed.backups), str(listed.update_script),
        ["sniproxy", "dnsdist"])
    assert r["rolled_back"] is True and not r["ok"]
    assert listed.domains.read_bytes() == old
    units.started["sniproxy"] = time.time() - 60
    assert stale()["stale"] is True


# --------------------------------------------------------------------------
# the last moment before the write
# --------------------------------------------------------------------------

@pytest.mark.parametrize("way", ["apply", "restore", "peer"])
def test_an_edit_by_hand_during_the_backup_is_not_lost(
        listed, ran, monkeypatch, way):
    path, real = str(listed.domains), dom.backup
    by_hand = LIST + "by-hand.example\n"

    def backup(*a, **k):
        made = real(*a, **k)
        listed.domains.write_text(by_hand)
        return made
    where_ = (path, str(listed.backups), str(listed.update_script),
              ["sniproxy"])
    add = dom.build_add_plan(path, "new.example.net", [])
    old = real(path, str(listed.backups))
    listed.domains.write_text(LIST + "x.example\n")
    back = dom.build_restore_plan(old, path, "it")
    if way != "restore":
        listed.domains.write_text(LIST)
        add.file_mtime = os.path.getmtime(path)
    monkeypatch.setattr(dom, "backup", backup)
    r = (dom.apply_plan(add, *where_) if way == "apply"
         else dom.apply_restore_plan(back, *where_) if way == "restore"
         else dom.apply_from_peer(
             b"z.example\n", hashlib.sha256(LIST.encode()).hexdigest(),
             *where_))
    assert r["ok"] is False
    assert r["error"] == (i18n.PEER_LIST_CHANGED if way == "peer"
                          else i18n.file_changed())
    assert way != "peer" or (r["differs"], r["state"]) == (True, "unchanged")
    assert listed.domains.read_text() == by_hand and ran() == []


# --------------------------------------------------------------------------
# a preview shows all of it, or says that it does not
# --------------------------------------------------------------------------

def test_a_last_line_without_an_end_does_not_run_into_the_next(deployment):
    deployment.domains.write_text("a.example\nb.example")
    old = deployment.root / "old.txt"
    old.write_text("a.example\nc.example")
    p = dom.build_restore_plan(str(old), str(deployment.domains), "old.txt")
    for diff in (p.diff, dom.diff_backup(str(old), str(deployment.domains))):
        rows = diff.splitlines()
        assert {r[1:] for r in rows if r[0] in "+-" and r[1] not in "+-"} == {
            "b.example", "c.example"}
        assert rows.count("\\ No newline at end of file") == 2


def test_a_preview_that_is_cut_says_so(deployment, monkeypatch):
    long = "".join(f"n{i}.example\n" for i in range(6000))
    deployment.domains.write_text("a.example\n")
    old = deployment.root / "old.txt"
    old.write_text(long)
    p = dom.build_restore_plan(str(old), str(deployment.domains), "old.txt")
    assert p.ok and p.diff.count("\n") == dom.DIFF_ROWS
    assert p.warnings == [i18n.diff_cut(6000 + 1 + 3 - dom.DIFF_ROWS)]
    got = dom.sync_changes(long.encode(), b"a.example\n")
    assert got["cut"] == 6000 + 1 + 1 - 5000
    assert dom.sync_changes(b"a.example\n", b"b.example\n")["cut"] == 0


def test_a_backup_with_the_same_names_is_put_back_without_a_restart(
        client, listed, ran):
    r = put(listed, move(listed, ["free.example"], "two"))
    name = os.path.basename(r["backup"])
    p = client.post("/api/backups/restore/preview", json={"name": name},
                    headers=client.h).json()
    assert p["names_same"] is True
    r = client.post("/api/backups/restore", headers=client.h, json={
        "token": p["token"], "confirm": p["target"]}).json()
    assert r["ok"] is True and r["names_same"] is True
    assert listed.domains.read_text() == LIST and ran() == []


def test_the_stale_check_tells_a_real_change_from_sorting(listed, ran):
    """`old`: the service has read the list; then sorted, then changed, then
    sorted again: it must be told from the change on, and only then."""
    path = str(listed.domains)
    os.utime(path, (1000, 1000))

    def stale(started):
        return sysinfo.staleness("sniproxy", [path],
                                 {"started_at": started})["stale"]

    assert stale(2000) is False
    assert put(listed, move(listed, ["free.example"], "two"))["ok"]
    assert stale(2000) is False
    # Written, but the restart did not come.
    add = dom.build_add_plan(path, "new.example.net", [])
    assert put(listed, add, units=())["ok"]
    assert stale(2000) is True
    assert put(listed, move(listed, ["last.example"], "two"))["ok"]
    assert stale(2000) is True
    # Restarted since the change: the sorting asks for no other one.
    assert stale(os.stat(path).st_mtime + 1) is False
