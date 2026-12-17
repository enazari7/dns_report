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


def test_a_list_that_arrives_incomplete_is_not_used(other):
    other.ssh = 'head -c 1000 | sh -c "$1"'
    r = _send(other, LONG)
    assert r["ok"] is False and r["state"] == "unchanged"
    assert other.domains.read_text() == LIST
    assert not other.log.exists()
    assert sorted(os.listdir(other.domains.parent)) == ["domains.txt",
                                                        "update.sh"]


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


def test_a_failed_restart_is_reported_as_changed(other):
    _script(other.bin / "systemctl", "exit 1")
    r = _send(other, LIST + "b.example.com\n")
    assert r["ok"] is False and r["state"] == "changed"
    assert "b.example.com" in other.domains.read_text()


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
