"""Applying one change to both servers, with a real shell as the other one.

Only ssh is replaced: what it would run over there runs here, under `sh`, on
a second set of files.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import shutil
from types import SimpleNamespace

import pytest

from smartdns_dash import i18n
from smartdns_dash.sources import domains as dom
from smartdns_dash.sources import peer

LIST = "# @group codm\ncodmwest.com   # matchmaking\n# @endgroup\na.example.com\n"
LONG = "".join(f"host-{i}.example.net\n" for i in range(20_000))


def _script(path: pathlib.Path, body: str) -> str:
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)
    return str(path)


@pytest.fixture(params=["dash", "bash"])
def other(request, tmp_path, monkeypatch):
    """The other server. `ssh` is what stands in for the connection: a shell
    command line with the remote command as its first argument."""
    shell = shutil.which(request.param)
    if shell is None:
        pytest.skip(f"no {request.param} here")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "sh").symlink_to(shell)
    log = tmp_path / "ran.log"
    _script(bin_ / "systemctl", f'echo "$@" >> {log}')
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(peer.shutil, "which", lambda name: "/usr/bin/" + name)
    etc = tmp_path / "other"
    etc.mkdir()
    o = SimpleNamespace(
        domains=etc / "domains.txt", backups=etc / "backups", log=log,
        bin=bin_, ssh='exec sh -c "$1"',
        update=_script(etc / "update.sh", f"echo update >> {log}"))
    o.domains.write_text(LIST)
    monkeypatch.setattr(
        peer, "ssh_command",
        lambda host, user, port, key, timeout, remote:
            ["sh", "-c", o.ssh, "ssh", remote])
    return o


def _send(o, content: str, old: str = LIST) -> dict:
    return peer.apply_remote(
        "192.0.2.2", "root", 22, "", 8, str(o.domains), str(o.backups),
        o.update, ["sniproxy", "dnsdist"], content,
        hashlib.sha256(old.encode()).hexdigest())


@pytest.mark.parametrize("content", [LIST + "b.example.com\n", LONG],
                         ids=["short", "long"])
def test_the_other_server_gets_the_whole_list(other, content):
    r = _send(other, content)
    assert r["ok"] is True and r["state"] == "changed", r
    assert other.domains.read_text() == content
    assert pathlib.Path(r["backup"]).read_text() == LIST
    assert other.log.read_text().split("\n")[:3] == [
        "update", "restart sniproxy", "restart dnsdist"]


SORTED = LIST.replace("a.example.com\n", "a.example.com  # @group codm\n")


@pytest.mark.parametrize("new,same", [
    (SORTED, True),
    ("# only a note\n  codmwest.com\t# x\r\n\na.example.com\n# |", True),
    (LIST.removesuffix("\n"), False),
    (LIST.replace("\n", "\r\n"), False),
    (LIST.replace("a.example.com\n", "A.example.com\n"), False),
    ("a.example.com\ncodmwest.com\n", False),
    (LIST + "*.b.example.com\n", False),
    ("# a.example.com\ncodmwest.com\n", False),
])
def test_the_other_server_restarts_only_for_other_names(other, new, same):
    """It looks at its own two files, and answers as this one would."""
    os.utime(other.domains, (1000, 1000))
    r = _send(other, new)
    assert r["ok"] is True and r["state"] == "changed", r
    assert r["names_same"] is same is dom.same_names(
        LIST.encode(), new.encode())
    assert other.domains.read_bytes() == new.encode()
    assert pathlib.Path(r["backup"]).read_text() == LIST
    assert other.log.exists() is not same
    # Its own check for a stale config goes by this time.
    assert (os.stat(other.domains).st_mtime == 1000) is same


def test_two_backups_of_one_second_are_two(other):
    _script(other.bin / "date", "echo 20260112-101112")
    made = []
    for i, now in enumerate((SORTED, LIST, SORTED)):
        r = _send(other, now, LIST if i % 2 == 0 else SORTED)
        assert r["ok"] is True, r
        made.append(pathlib.Path(r["backup"]))
    assert len(set(made)) == 3
    assert [b.read_text() for b in made] == [LIST, SORTED, LIST]
    assert [dom.backup_made(b.name)[1] for b in made] == [0, 1, 2]


def test_an_edit_over_there_during_the_backup_is_not_lost(other):
    real = shutil.which("chown")
    _script(other.bin / "chown",
            f'echo by-hand.example >> {other.domains}; exec {real} "$@"')
    r = _send(other, LIST + "b.example.com\n")
    assert (r["differs"], r["state"]) == (True, "unchanged"), r
    assert other.domains.read_text() == LIST + "by-hand.example\n"
    assert not other.log.exists()


def test_a_restart_that_is_due_over_there_leaves_its_mark(other):
    mark = pathlib.Path(dom.unread_path(str(other.domains)))
    assert _send(other, LIST + "b.example.com\n")["ok"] and not mark.exists()
    _script(other.bin / "systemctl", '[ "$2" != dnsdist ]')
    was = LIST + "b.example.com\n"
    assert not _send(other, LIST, was)["ok"]            # and `was` is back
    assert mark.exists()
    now = SORTED + "b.example.com\n"
    assert _send(other, now, was)["ok"] and mark.exists()   # nothing restarted
    _script(other.bin / "systemctl", "exit 0")
    assert _send(other, LIST + "c.example.com\n", now)["ok"]
    assert not mark.exists()


def test_a_list_that_arrives_incomplete_is_not_used(other):
    other.ssh = 'head -c 1000 | sh -c "$1"'
    r = _send(other, LONG)
    assert r["ok"] is False and r["state"] == "unchanged"
    assert other.domains.read_text() == LIST
    assert not other.log.exists()
    # The lock file stays, as it has to (see domains.lock_path).
    assert sorted(os.listdir(other.domains.parent)) == [
        ".domains.txt.dash.lock", "domains.txt", "update.sh"]


def test_a_file_that_is_not_the_expected_one_is_left_alone(other):
    other.domains.write_text(LIST + "theirs.example.com\n")
    r = _send(other, LIST + "b.example.com\n")
    assert r["differs"] is True and r["state"] == "unchanged"
    assert other.domains.read_text() == LIST + "theirs.example.com\n"
    assert not other.log.exists()


def test_a_failed_update_script_puts_the_old_list_back(other):
    _script(pathlib.Path(other.update), "echo no such zone >&2; exit 1")
    r = _send(other, LIST + "b.example.com\n")
    assert r["ok"] is False and r["state"] == "unchanged"
    assert "no such zone" in r["error"]
    assert other.domains.read_text() == LIST


def test_a_failed_restart_puts_the_old_list_back_too(other):
    """As the signed API does; see test_failed_restart.py."""
    _script(other.bin / "systemctl", "exit 1")
    r = _send(other, LIST + "b.example.com\n")
    assert r["ok"] is False and r["state"] == "unchanged"
    assert r["rolled_back"] is True
    assert other.domains.read_text() == LIST


def test_a_lost_connection_is_reported_as_unknown_but_still_finishes(other):
    other.ssh = 'sh -c "$1" | head -c 1 >/dev/null; exit 255'
    r = _send(other, LIST + "b.example.com\n")
    assert r["ok"] is False and r["state"] == "unknown"
    # Over there, the change is not left without its restart.
    assert "restart dnsdist" in other.log.read_text()


# --------------------------------------------------------------------------
# the whole action
# --------------------------------------------------------------------------

@pytest.fixture
def both(cfg, deployment, monkeypatch):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    cfg.peer_enabled, cfg.peer_host = True, "192.0.2.2"
    sent = []
    b = SimpleNamespace(
        sent=sent, theirs=deployment.domains.read_text(),
        answer={"ok": True, "state": "changed", "differs": False, "steps": []})
    monkeypatch.setattr(peer, "fetch_via_ssh", lambda *a, **k: b.theirs)
    monkeypatch.setattr(peer, "test", lambda *a: {
        "ok": True, "ssh": True, "version": "1.3.3", "reason": None})
    monkeypatch.setattr(peer, "apply_remote",
                        lambda *a: sent.append(a) or b.answer)
    with TestClient(create_app(cfg)) as c:
        c.post("/login", data={"username": "admin",
                               "password": deployment.password})
        h = {"X-CSRF-Token": c.get("/").text.split('data-csrf="')[1]
             .split('"')[0]}

        def preview() -> dict:
            return c.post("/api/domains/preview", headers=h, json={
                "action": "add", "domain": "dl.newgame.net"}).json()

        def apply(p: dict) -> dict:
            return c.post("/api/domains/apply-both", headers=h, json={
                "token": p["token"], "confirm": p["target"]}).json()

        b.preview, b.apply = preview, apply
        b.state = c.app.state.dash
        yield b


def test_both_servers_are_sent_the_same_bytes(both, deployment):
    before = deployment.domains.read_bytes()
    r = both.apply(both.preview())
    assert r["ok"] is True, r
    (*_, content, old), = both.sent
    assert deployment.domains.read_text() == content
    assert old == hashlib.sha256(before).hexdigest()


def test_the_other_server_is_not_touched_if_this_file_changed(
        both, deployment):
    p = both.preview()
    deployment.domains.write_text(
        deployment.domains.read_text() + "late.example.com\n")
    both.theirs = deployment.domains.read_text()
    r = both.apply(p)
    assert r["ok"] is False and both.sent == []
    assert "Re-run the preview" in r["error"]["en"]


@pytest.mark.parametrize("answer, text", [
    ({"state": "unchanged"}, "still carry the old list"),
    ({"state": "changed"}, "now DIFFER"),
    ({"state": "unknown"}, "not known which list"),
    ({"state": "unchanged", "differs": True}, "comments, groups"),
])
def test_a_failure_over_there_changes_nothing_here_and_says_what_is_known(
        both, deployment, answer, text):
    before = deployment.domains.read_text()
    both.answer = {"ok": False, "differs": False, "steps": [], **answer}
    r = both.apply(both.preview())
    assert r["ok"] is False and r["local"] is None
    assert text in r["error"]["en"]
    assert deployment.domains.read_text() == before


# --------------------------------------------------------------------------
# names that are in the file more than once
# --------------------------------------------------------------------------

TWICE = ("# @group codm\nx.example.com  # first\ny.example.com\n# @endgroup\n"
         "keep.example.org\nx.example.com  # again\n")


def test_disabling_a_name_switches_off_every_copy(deployment):
    deployment.domains.write_text(TWICE)
    p = dom.build_disable_plan(str(deployment.domains), "x.example.com")
    assert dom.normalize_text(p.rendered) == ["keep.example.org",
                                              "y.example.com"]
    deployment.domains.write_text(p.rendered)
    back = dom.build_enable_plan(str(deployment.domains), "x.example.com")
    deployment.domains.write_text(back.rendered)
    pf = dom.parse(str(deployment.domains))
    assert pf.normalized() == dom.normalize_text(TWICE)
    assert pf.duplicates == []


def test_disabling_a_group_switches_off_copies_outside_it(deployment):
    deployment.domains.write_text(TWICE)
    p = dom.build_group_plan(str(deployment.domains), "codm", "disable")
    assert dom.normalize_text(p.rendered) == ["keep.example.org"]
    assert "all 2 entries" in p.warnings[0]["en"]


def test_moving_a_name_to_a_group_moves_every_copy(deployment):
    deployment.domains.write_text(TWICE)
    p = dom.build_tag_plan(str(deployment.domains), "x.example.com", "other")
    assert p.rendered.count("x.example.com  # first @group other") == 1
    assert p.rendered.count("x.example.com  # again @group other") == 1


def test_disabling_a_covered_name_says_that_it_stays_proxied(deployment):
    deployment.domains.write_text(TWICE + "example.com\n")
    path = str(deployment.domains)
    for p in (dom.build_disable_plan(path, "x.example.com"),
              dom.build_group_plan(path, "codm", "disable")):
        assert p.ok
        assert "x.example.com (example.com)" in p.warnings[-1]["en"]
    p = dom.build_disable_plan(path, "keep.example.org")
    assert p.warnings == []


def test_a_symlinked_list_over_there_stays_one(other):
    real = other.domains.parent / "real-list"
    other.domains.rename(real)
    other.domains.symlink_to(real)
    r = _send(other, LIST + "b.example.com\n")
    assert r["ok"] is True, r
    assert other.domains.is_symlink()
    assert real.read_text() == LIST + "b.example.com\n"
    assert pathlib.Path(r["backup"]).name.startswith("domains.txt.")


def test_bytes_that_are_not_utf_8_arrive_as_they_are(other):
    r = _send(other, dom.parse(str(_bytes_file(other))).lines[0] + "\n")
    assert r["ok"] is True, r
    assert other.domains.read_bytes() == b"a.example.com # \xe9\n"


def _bytes_file(other):
    f = other.domains.parent / "mine"
    f.write_bytes(b"a.example.com # \xe9\n")
    return f


# --------------------------------------------------------------------------
# one writer of a list at a time, from either server
# --------------------------------------------------------------------------

def test_the_other_server_refuses_while_its_list_is_being_written(other):
    with dom.writing(str(other.domains)) as mine:
        assert mine
        r = _send(other, LIST + "b.example.com\n")
    assert r["ok"] is False and r["state"] == "unchanged", r
    assert "being written" in r["error"]
    assert other.domains.read_text() == LIST
    assert not other.log.exists()
    # ...and once the other writer is done, it is written.
    assert _send(other, LIST + "b.example.com\n")["ok"] is True


def test_the_lock_over_there_is_held_until_the_restarts_are_done(other):
    """...and is the file this server's own writes lock (dom.writing)."""
    lock = dom.lock_path(str(other.domains))
    check = (f'if flock -n "{lock}" true; then echo "$0 FREE" >> {other.log};'
             f' else echo "$0 HELD" >> {other.log}; fi; '
             f'[ -e /proc/$$/fd/9 ] && echo "$0 FD9" >> {other.log}; :')
    _script(pathlib.Path(other.update), check)
    _script(other.bin / "systemctl", check)
    r = _send(other, LIST + "b.example.com\n")
    assert r["ok"] is True, r
    ran = other.log.read_text().split("\n")
    assert [line.split()[-1] for line in ran if line] == ["HELD"] * 3, ran
    with dom.writing(str(other.domains)) as mine:
        assert mine                     # and it is free again


def test_this_server_refuses_while_its_list_is_being_written(deployment):
    path = str(deployment.domains)
    with dom.writing(path):
        r = dom.apply_plan(dom.build_add_plan(path, "c.example.com"), path,
                           str(deployment.backups),
                           str(deployment.update_script), [])
    assert r["ok"] is False and r["error"] == i18n.LIST_BEING_WRITTEN
    assert r["steps"] == [] and "c.example.com" not in deployment.domains \
        .read_text()


def test_a_restore_is_refused_while_the_list_is_being_written(deployment):
    path = str(deployment.domains)
    before = deployment.domains.read_text()
    bak = deployment.backups / "domains.txt.20260101-000000"
    bak.write_text("old.example.com\n")
    plan = dom.build_restore_plan(str(bak), path, bak.name)
    assert plan.ok
    with dom.writing(path):
        r = dom.apply_restore_plan(plan, path, str(deployment.backups),
                                   str(deployment.update_script), [])
    assert r["ok"] is False and r["error"] == i18n.LIST_BEING_WRITTEN
    assert r["steps"] == [] and deployment.domains.read_text() == before


# --------------------------------------------------------------------------
# "apply to both" that stops half-way
# --------------------------------------------------------------------------

def _open_alert(state) -> dict | None:
    state._alerts_once(state._status_once())
    return next((e for e in state.store.open_events()
                 if e["fingerprint"] == "peer:diverged"), None)


@pytest.mark.parametrize("answer, new_there", [
    ({"state": "changed", "error": "restart sniproxy failed"}, True),
    ({"state": "unknown", "error": "ssh to 192.0.2.2 timed out"}, None),
])
def test_a_half_done_change_opens_the_alert_until_the_lists_agree(
        both, deployment, answer, new_there):
    before = deployment.domains.read_text()
    both.answer = {"ok": False, "differs": False, "steps": [], **answer}
    p = both.preview()
    r = both.apply(p)
    assert r["ok"] is False and r["local"] is None
    state = both.state
    d = state.last_peer_diff
    assert d["in_sync"] is False and d["split"]["peer"] == answer["state"]
    assert d["split"]["here_changed"] is False
    here = hashlib.sha256(before.encode()).hexdigest()
    assert d["my_sha256"] == here
    ev = _open_alert(state)
    assert ev is not None
    assert here[:12] in ev["detail_en"] and "not changed" in ev["detail_en"]
    assert "dl.newgame.net" in ev["detail_en"]
    assert ("the new list" in ev["detail_en"]) is bool(new_there)
    assert ("not known whether" in ev["detail_en"]) is not bool(new_there)
    assert "اینجا" in ev["detail_fa"]
    # The audit log has it as what it was.
    [row] = state.store.audit_log(action="mirror:add")
    assert row["outcome"] == "peer-failed" and row["diff"]

    # Compared again: still the new list over there, so still open...
    both.theirs = before + "dl.newgame.net  # added\n"
    state._recheck_peer()
    assert state.last_peer_diff["in_sync"] is False
    assert state.last_peer_diff["split"]["peer"] == answer["state"]
    assert state.last_peer_diff["only_theirs"] == ["dl.newgame.net"]
    assert _open_alert(state) is not None
    # ...until somebody puts the two right.
    both.theirs = before
    state._recheck_peer()
    assert state.last_peer_diff["in_sync"] is True
    assert _open_alert(state) is None


def test_a_change_that_failed_here_after_the_peer_opens_the_alert(
        both, deployment):
    deployment.update_script.write_text("#!/bin/sh\nexit 1\n")
    r = both.apply(both.preview())
    assert r["ok"] is False and r["local"]["ok"] is False
    d = both.state.last_peer_diff
    assert d["in_sync"] is False and d["only_theirs"] == ["dl.newgame.net"]
    assert d["their_sha256"] == hashlib.sha256(
        both.sent[0][-2].encode()).hexdigest()
    assert _open_alert(both.state) is not None
    [row] = both.state.store.audit_log(action="mirror:add")
    assert row["outcome"] == "failed"


def test_a_failed_restart_here_after_the_peer_opens_the_alert(
        both, deployment, monkeypatch):
    """The old list is back here, and the other server has the new one."""
    before = deployment.domains.read_bytes()
    both.state.cfg.restart = ["sniproxy"]
    real = dom._run
    monkeypatch.setattr(dom, "_run", lambda cmd, timeout: (
        (1, "no") if cmd[0] == "systemctl" else real(cmd, timeout)))
    r = both.apply(both.preview())
    assert r["error"] == i18n.MIRROR_LOCAL_FAILED
    assert r["local"]["rolled_back"] is True
    assert deployment.domains.read_bytes() == before
    assert both.state.last_peer_diff["only_theirs"] == ["dl.newgame.net"]
    assert _open_alert(both.state) is not None
    [row] = both.state.store.audit_log(action="mirror:add")
    assert "now DIFFER" in row["detail"]
    assert "On the disk: the old list" in row["detail"]


def test_a_failed_restart_over_ssh_leaves_both_with_the_old_list(both):
    both.answer = {"ok": False, "differs": False, "steps": [],
                   "state": "unchanged", "rolled_back": True,
                   "error": i18n.restart_failed("sniproxy")}
    r = both.apply(both.preview())
    assert r["error"] == i18n.MIRROR_PEER_ROLLED_BACK and r["local"] is None
    assert _open_alert(both.state) is None


def test_nothing_is_said_when_the_peer_kept_the_old_list(both):
    both.answer = {"ok": False, "differs": False, "steps": [],
                   "state": "unchanged", "error": "update failed"}
    both.apply(both.preview())
    assert both.state.last_peer_diff is None
    assert _open_alert(both.state) is None


def test_a_change_to_both_that_worked_says_nothing_either(both):
    assert both.apply(both.preview())["ok"] is True
    assert _open_alert(both.state) is None
    [row] = both.state.store.audit_log(action="mirror:add")
    assert row["outcome"] == "applied"


@pytest.mark.parametrize("setup, outcome", [
    ("file-changed", "refused"),
    ("lists-differ", "refused"),
    ("files-differ", "refused"),
])
def test_a_change_to_both_that_stops_early_is_in_the_audit_log(
        both, deployment, setup, outcome):
    p = both.preview()
    if setup == "file-changed":
        deployment.domains.write_text(
            deployment.domains.read_text() + "late.example.com\n")
        both.theirs = deployment.domains.read_text()
    elif setup == "lists-differ":
        both.theirs += "theirs.example.com\n"
    else:
        both.answer = {"ok": False, "differs": True, "steps": [],
                       "state": "unchanged", "error": "not the same file"}
    r = both.apply(p)
    assert r["ok"] is False and r["error"]
    [row] = both.state.store.audit_log(action="mirror:add")
    assert row["outcome"] == outcome and row["detail"]
    # The lists that differ before anything is written are flagged too.
    diverged = setup == "lists-differ"
    assert (_open_alert(both.state) is not None) is diverged
