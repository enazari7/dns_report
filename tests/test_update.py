"""Updating to a published release, and coming back from a bad one.

Nothing is downloaded: the releases are a directory, and the service that is
replaced is a directory with a version in it. tests/installer_sandbox.sh does
the same with the real installer.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import http.client
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import textwrap
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

import pytest

from smartdns_dash import (
    __version__,
    healthcenter,
    oplock,
    settings,
    update,
    updater,
)
from smartdns_dash.__main__ import main
from smartdns_dash.config import load
from smartdns_dash.store import NullStore, Store

CHANGELOG = f"""# Changelog

## [99.1.0]

- the newest

## [99.0.0] - 2030-01-01

- in between

## [{__version__}]

- what is installed

## [0.1.0]

- old
"""

# Stands in for the real install.py: the app is one file with a version in it.
INSTALLER = """
import pathlib, sys
app = pathlib.Path({app!r})
if sys.argv[1:] == ["--check-only"]:
    sys.exit({check})
assert sys.argv[1:] == ["--yes"], sys.argv
print("installing")
(app / "version").write_text({version!r})
(app / "new-file").write_text("x")
pathlib.Path({unit!r}).write_text("new unit")
if {restarts}:
    pathlib.Path({running!r}).write_text({version!r})
sys.exit({code})
"""


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A server with version 1.0.0 running, and a directory of releases."""
    class World:
        app = tmp_path / "opt" / "app"
        unit = tmp_path / "unit.service"
        running = tmp_path / "running"
        dir = tmp_path / "update"
        releases = tmp_path / "releases"
        commands: list = []

        def release(self, version="1.1.0", check=0, code=0, restarts=True,
                    checksum=None):
            d = self.releases / f"v{version}"
            d.mkdir(parents=True, exist_ok=True)
            text = INSTALLER.format(
                app=str(self.app), unit=str(self.unit), version=version,
                running=str(self.running), check=check, code=code,
                restarts=restarts).encode()
            (d / "install.py").write_bytes(text)
            (d / "install.py.sha256").write_text(
                (checksum or hashlib.sha256(text).hexdigest())
                + "  install.py\n")
            (d / "CHANGELOG.md").write_text(CHANGELOG)
            (self.releases / "latest").write_text(version + "\n")

        def run(self, version="1.1.0"):
            progress = updater.Progress(str(self.dir), version=version,
                                        by="admin", **{"from": "1.0.0"})
            code = updater.run(version, str(self.dir), progress,
                               str(tmp_path / "config.ini"), str(self.app),
                               str(self.unit))
            return code, json.loads((self.dir / "state.json").read_text())

        def files(self):
            return sorted(p.name for p in self.app.iterdir())

    w = World()
    w.commands = []
    for d in (w.app, w.dir, w.releases):
        d.mkdir(parents=True)
    (w.app / "version").write_text("1.0.0")
    w.unit.write_text("old unit")
    w.running.write_text("1.0.0")

    def systemctl(*args):
        w.commands.append(args[0])
        if args[0] == "restart":
            w.running.write_text((w.app / "version").read_text())
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setenv(updater.SOURCE_VAR, str(w.releases))
    monkeypatch.setattr(updater, "HEALTHY_WITHIN_S", 0)
    monkeypatch.setattr(updater, "WATCH_S", 0)
    monkeypatch.setattr(updater, "systemctl", systemctl)
    monkeypatch.setattr(updater, "main_pid",
                        lambda: int(w.running.read_text().replace(".", "")))
    monkeypatch.setattr(updater, "answers", lambda config:
                        not w.running.read_text().startswith("6"))
    monkeypatch.setattr(updater, "comes_up", lambda config:
                        updater.answers(config))
    monkeypatch.setattr(updater, "installed_version", lambda app:
                        (w.app / "version").read_text())
    return w


# ----------------------------------------------------------------------
# the updater
# ----------------------------------------------------------------------

def test_an_update_replaces_the_app_and_keeps_the_previous_one(world):
    world.release()
    code, state = world.run()
    assert code == 0 and state["result"] == "ok", state
    assert world.running.read_text() == "1.1.0"
    kept = world.app.with_name("app.previous")
    assert (kept / "version").read_text() == "1.0.0"
    assert (world.dir / "previous.service").read_text() == "old unit"
    assert "  installing" in state["log"]


def test_a_version_that_does_not_answer_is_rolled_back(world):
    world.release("6.6.6")
    code, state = world.run("6.6.6")
    assert code == 1 and state["result"] == "rolled-back"
    assert "does not answer" in state["error"]
    assert world.running.read_text() == "1.0.0"
    assert world.files() == ["version"]
    assert world.unit.read_text() == "old unit"
    assert "daemon-reload" in world.commands


def test_an_installer_that_fails_is_rolled_back(world):
    world.release(code=1)
    _, state = world.run()
    assert state["result"] == "rolled-back"
    assert world.running.read_text() == "1.0.0"
    assert world.files() == ["version"]


def test_a_dashboard_that_was_not_touched_is_not_restarted(world):
    """Its config may be what the installer refused: it would not come back."""
    world.release(code=1, restarts=False)
    _, state = world.run()
    assert state["result"] == "rolled-back"
    assert world.files() == ["version"]
    assert not {"restart", "stop"} & set(world.commands)


def test_whatever_goes_wrong_on_the_way_the_old_version_comes_back(
        world, monkeypatch):
    def stuck(app):
        raise subprocess.TimeoutExpired("python", 60)
    monkeypatch.setattr(updater, "installed_version", stuck)
    world.release()
    _, state = world.run()
    assert state["result"] == "rolled-back" and "timed out" in state["error"]
    assert world.running.read_text() == "1.0.0"


def test_a_release_with_another_version_in_it_is_rolled_back(world):
    world.release("1.1.0")
    shutil.copytree(world.releases / "v1.1.0", world.releases / "v1.2.0")
    _, state = world.run("1.2.0")
    assert state["result"] == "rolled-back" and "1.1.0" in state["error"]


@pytest.mark.parametrize("bad, says", [
    ({"checksum": "0" * 64}, "checksum"), ({"check": 1}, "its own check")])
def test_a_damaged_download_is_not_installed(world, bad, says):
    world.release(**bad)
    code, state = world.run()
    assert code == 1 and state["result"] == "failed" and says in state["error"]
    assert world.files() == ["version"] and world.commands == []
    assert not world.app.with_name("app.previous").exists()


def test_without_room_for_the_copy_nothing_is_installed(world, monkeypatch):
    world.release()
    monkeypatch.setattr(updater.shutil, "disk_usage",
                        lambda p: shutil._ntuple_diskusage(10, 10, 0))
    _, state = world.run()
    assert state["result"] == "failed" and "disk space" in state["error"]
    assert world.running.read_text() == "1.0.0"


def test_a_copy_that_fails_half_way_leaves_nothing_behind(world,
                                                          monkeypatch):
    """On a full disk the half copy would keep it full."""
    def half(src, dst, **kw):
        os.makedirs(dst)
        pathlib.Path(dst, "version").write_text("1.0")
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(updater.shutil, "copytree", half)
    world.release()
    _, state = world.run()
    assert state["result"] == "failed" and "No space" in state["error"]
    assert not world.app.with_name("app.previous.new").exists()
    assert not world.app.with_name("app.previous").exists()
    assert world.files() == ["version"] and world.commands == []


def test_the_updater_needs_nothing_from_the_app_it_replaces(tmp_path):
    source = pathlib.Path(updater.__file__).read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0 and node.module == "__future__"
        elif isinstance(node, ast.Import):
            assert {a.name.split(".")[0] for a in node.names} <= set(
                sys.stdlib_module_names)
    alone = tmp_path / "updater.py"
    alone.write_text(source, encoding="utf-8")
    r = subprocess.run([sys.executable, "-I", str(alone), "--help"],
                       capture_output=True, text=True, cwd="/")
    assert r.returncode == 0 and "--version" in r.stdout


@pytest.mark.parametrize("ini, url", [
    ("bind = 0.0.0.0\nport = 9450\ntls_cert = c\ntls_key = k",
     "https://127.0.0.1:9450/healthz"),
    ("bind = 10.0.0.5\nport =", "http://10.0.0.5:9443/healthz"),
    ("bind = localhost", "http://127.0.0.1:9443/healthz"),
    ("bind = ::\nport = 9450", "http://[::1]:9450/healthz"),
    ("bind = ::1", "http://[::1]:9443/healthz"),
    ("bind = 2001:db8::5, 127.0.0.1", "http://[2001:db8::5]:9443/healthz"),
    ("bind = dash.example.net", "http://dash.example.net:9443/healthz")])
def test_the_health_check_asks_where_the_dashboard_listens(tmp_path, ini, url):
    path = tmp_path / "c.ini"
    path.write_text("[server]\n" + ini + "\n")
    assert updater.health_url(str(path)) == url
    assert urllib.parse.urlsplit(url).port    # a URL that urllib can open


# ----------------------------------------------------------------------
# where releases come from
# ----------------------------------------------------------------------

class _Page(io.BytesIO):
    def __init__(self, url, data=b""):
        super().__init__(data)
        self.geturl = lambda: url


@pytest.mark.parametrize("url, latest", [
    (updater.REPOSITORY + "/releases/tag/v1.4.1", "1.4.1"),
    (updater.REPOSITORY + "/releases", None),
    (updater.REPOSITORY + "/releases/tag/v1.5.0-rc1", None),
    ("https://example.com/releases/tag/v9.9.9", None)])
def test_the_latest_release_is_what_github_redirects_to(monkeypatch, url,
                                                        latest):
    asked = []
    monkeypatch.setattr(updater.GitHub, "_open", lambda self, u:
                        asked.append(u) or _Page(url))
    if latest:
        assert updater.GitHub().latest() == latest
    else:
        with pytest.raises(updater.UpdateError):
            updater.GitHub().latest()
    assert asked == [updater.REPOSITORY + "/releases/latest"]


def test_a_download_never_leaves_https():
    with pytest.raises(updater.UpdateError):
        updater._HttpsOnly().redirect_request(
            None, None, 302, "", {}, "http://example.com/install.py")


def test_releases_come_from_github_unless_told_otherwise(monkeypatch):
    monkeypatch.delenv(updater.SOURCE_VAR, raising=False)
    assert isinstance(updater.releases(), updater.GitHub)


def test_every_version_in_between_is_shown():
    got = update.changes_between(CHANGELOG, __version__, "99.1.0")
    assert [c["version"] for c in got] == ["99.1.0", "99.0.0"]
    assert got[1]["text"] == "- in between"


def test_the_releases_are_looked_at_once_an_hour_unless_asked(
        world, monkeypatch):
    world.release("99.1.0")
    looked = []
    latest = updater.Folder.latest
    monkeypatch.setattr(updater.Folder, "latest", lambda self:
                        looked.append(1) or latest(self))
    c = update.Checker()
    assert c.check()["newer"] and c.check()["latest"] == "99.1.0"
    assert len(looked) == 1
    c.check(force=True)
    assert len(looked) == 2
    c.last["checked_at"] -= 3601
    c.check()
    assert len(looked) == 3


def test_no_connection_is_said_and_is_no_crash(monkeypatch, capsys,
                                               deployment):
    """`no_network` stands in for a server that cannot reach GitHub."""
    monkeypatch.delenv(updater.SOURCE_VAR, raising=False)
    got = update.Checker().check()
    assert "GitHub cannot be reached" in got["error"]["en"]
    assert "در دسترس نیست" in got["error"]["fa"] and not got["newer"]
    assert main(["-c", deployment.config, "update", "--check"]) == 1
    assert "GitHub cannot be reached" in capsys.readouterr().err


def test_an_answer_that_is_not_http_is_no_crash_either(monkeypatch):
    """A filter on the way may answer in GitHub's place."""
    def garbled(self, url):
        raise http.client.BadStatusLine("garbage")
    monkeypatch.setattr(updater.GitHub, "_open", garbled)
    with pytest.raises(updater.UpdateError, match="cannot be reached"):
        updater.GitHub().latest()
    with pytest.raises(updater.UpdateError, match="cannot be reached"):
        updater.GitHub().read("1.4.1", "install.py")


# ----------------------------------------------------------------------
# starting it
# ----------------------------------------------------------------------

@pytest.fixture
def systemd(monkeypatch):
    """Notes what systemd-run was asked to run, and runs nothing."""
    calls = []
    real = subprocess.run

    def run(cmd, *args, **kw):
        if cmd[0] == "systemd-run":
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return real(cmd, *args, **kw)
    monkeypatch.setattr(update.subprocess, "run", run)
    monkeypatch.setattr(update, "unavailable", lambda: None)
    return calls


def test_it_runs_outside_the_dashboard_and_its_virtualenv(cfg, systemd):
    update.start(cfg, "99.1.0", "admin")
    cmd, = systemd
    assert "--unit=smartdns-dashboard-update" in cmd
    at = cmd.index("-I")
    assert cmd[at - 1] == os.path.realpath(sys.executable)
    script = pathlib.Path(cmd[at + 1])
    assert script.parent == pathlib.Path(update.folder(cfg))
    assert script.read_bytes() == pathlib.Path(updater.__file__).read_bytes()
    assert not {"--new-identity", "--force-config"} & set(cmd)
    assert update.last_run(cfg)["running"]


def test_only_one_at_a_time_and_never_backwards(cfg, systemd, monkeypatch):
    for version in ("1.0.0", __version__, "main", "99.1", "99.1.0; reboot"):
        with pytest.raises(updater.UpdateError):
            update.start(cfg, version, "admin")
    update.start(cfg, "99.1.0", "admin")
    with pytest.raises(updater.UpdateError, match="running already"):
        update.start(cfg, "99.1.0", "admin")
    assert len(systemd) == 1


def test_an_update_that_died_is_not_running_for_ever(cfg, systemd,
                                                     monkeypatch):
    update.start(cfg, "99.1.0", "admin")
    monkeypatch.setattr(update, "_unit_active", lambda: False)
    state = pathlib.Path(update.folder(cfg)) / "state.json"
    data = json.loads(state.read_text())
    state.write_text(json.dumps({**data, "updated": time.time() - 60}))
    run = update.last_run(cfg)
    assert run["result"] == "interrupted" and not run["running"]


def test_the_command_follows_the_update_to_its_end(world, deployment, systemd,
                                                   monkeypatch, capsys):
    world.release("99.1.0")

    def finish(_):
        path = pathlib.Path(deployment.root) / "update" / "state.json"
        p = updater.Progress(str(path.parent))
        p.data = json.loads(path.read_text())
        with contextlib.redirect_stdout(io.StringIO()):     # its journal
            p.stage("install", "installing v99.1.0")
            p.finish("rolled-back", "the new version does not answer")
    monkeypatch.setattr(update.time, "sleep", finish)
    assert main(["-c", deployment.config, "update"]) == 1
    out = capsys.readouterr()
    assert out.out.count("installing v99.1.0") == 1
    assert f"{__version__} is back" in out.err


# ----------------------------------------------------------------------
# from the panel
# ----------------------------------------------------------------------

def _start(c, **body):
    return c.post("/api/update/start", json=body, headers=c.h)


def test_the_panel_starts_it_after_a_typed_confirmation(client, world,
                                                        systemd):
    world.release("99.1.0")
    got = client.get("/api/update").json()
    assert (got["current"], got["latest"]) == (__version__, "99.1.0")
    assert _start(client, version="99.1.0", confirm="yes").status_code == 400
    assert _start(client, version="99.0.0", confirm="99.0.0").status_code == 409
    assert systemd == []
    r = _start(client, version="99.1.0", confirm="99.1.0")
    assert r.status_code == 200 and r.json()["run"]["running"]
    assert len(systemd) == 1
    log = [(e["action"], e["outcome"], e["target"])
           for e in client.get("/api/audit").json()["entries"]]
    assert log[0] == ("update", "started", "99.1.0")
    assert [o for _, o, _ in log].count("refused") == 2


def test_the_panel_says_in_both_languages_what_holds_the_lock(client, world,
                                                             systemd):
    world.release("99.1.0")
    with oplock.held("reconfigure"):
        r = _start(client, version="99.1.0", confirm="99.1.0")
    assert r.status_code == 409, r.text
    assert "reconfigure is running" in r.json()["detail"]["en"]
    assert "در حال اجراست" in r.json()["detail"]["fa"]
    assert systemd == []
    e = client.get("/api/audit").json()["entries"][0]
    assert (e["action"], e["outcome"]) == ("update", "refused")


def test_the_viewer_sees_the_version_and_starts_nothing(viewer_client, world,
                                                        systemd):
    world.release("99.1.0")
    assert viewer_client.get("/api/update").json()["newer"]
    for path in ("check", "start"):
        assert viewer_client.post(
            f"/api/update/{path}", headers=viewer_client.h,
            json={"version": "99.1.0", "confirm": "99.1.0"}).status_code == 403
    assert systemd == []


def test_not_while_a_settings_change_is_on_trial(client, world, systemd):
    world.release("99.1.0")
    client.post("/api/settings/access/apply", headers=client.h, json={
        "allow_ips": ["203.0.113.4"],
        "confirm": "testclient"})
    # The test client's own address is not on that list any more.
    client.app.state.cfg.allow_ips = []
    assert _start(client, version="99.1.0",
                  confirm="99.1.0").status_code == 409
    assert systemd == []


def test_nothing_is_changed_while_an_update_may_restart_the_dashboard(
        client, cfg, deployment, systemd, monkeypatch):
    """It would be cut off in the middle."""
    plan = client.post("/api/domains/preview", headers=client.h, json={
        "action": "add", "domain": "dl.newgame.net"}).json()
    list_before = pathlib.Path(cfg.domains).read_bytes()
    backup = pathlib.Path(cfg.backup_dir) / "domains.txt.20260101-000000.bak"
    backup.parent.mkdir(exist_ok=True)
    backup.write_text("other.example.net\n")
    ini = pathlib.Path(deployment.config).read_bytes()
    name = client.get("/api/backups").json()["backups"][0]["name"]
    restore = client.post("/api/backups/restore/preview", headers=client.h,
                          json={"name": name}).json()
    from smartdns_dash.activity import control
    monkeypatch.setattr(control, "switch", lambda cfg, on: control.Change(
        [("activity", "enabled", "true")], "activity:on", ""))
    state = client.app.state.dash
    restarted = []
    state.trial.restart = lambda: restarted.append(1)
    update.start(cfg, "99.1.0", "admin")
    for path, body in (
            ("domains/apply", {"token": plan["token"],
                               "confirm": "dl.newgame.net"}),
            ("backups/restore", {"token": restore["token"],
                                 "confirm": name}),
            ("settings/access/apply", {"allow_ips": [
                "203.0.113.4"], "confirm": "testclient"}),
            # These restart the dashboard to be applied.
            ("activity/settings", {"hot_days": 1, "keep_days": 5,
                                   "max_gb": 3, "max_share": 0,
                                   "at_limit": "stop"}),
            ("activity/switch", {"on": True})):
        r = client.post("/api/" + path, headers=client.h, json=body)
        assert r.status_code == 409, path
        assert "being updated" in r.json()["detail"]["en"], path
    assert pathlib.Path(cfg.domains).read_bytes() == list_before
    assert pathlib.Path(deployment.config).read_bytes() == ini
    assert restarted == []
    refused = [e["action"] for e in state.store.audit_log()
               if e["outcome"] == "refused"]
    assert {"activity:settings", "activity:on"} <= set(refused)
    updater.Progress(update.folder(cfg)).finish("ok")
    assert state.start_writing() is None, "the lock was left taken"
    state.write_lock.release()


def test_how_it_ended_is_in_the_audit_log_once(client, cfg, systemd):
    update.start(cfg, "99.1.0", "admin")
    state = client.app.state.dash
    state._note_update()
    p = updater.Progress(update.folder(cfg), version="99.1.0", by="admin",
                         **{"from": __version__})
    p.finish("rolled-back", "the new version does not answer")
    state._note_update()
    state._note_update()
    log = [(e["actor"], e["action"], e["outcome"], e["target"])
           for e in client.get("/api/audit").json()["entries"]
           if e["action"] == "update"]
    assert log == [("admin", "update", "rolled-back", "99.1.0")]


def test_two_looks_at_the_same_time_note_the_end_once(client, cfg, systemd,
                                                      monkeypatch):
    update.start(cfg, "99.1.0", "admin")
    state = client.app.state.dash
    read = update.last_run

    def slowly(cfg):
        run = read(cfg)
        time.sleep(0.2)         # time for the others to read the same
        return run
    monkeypatch.setattr(update, "last_run", slowly)
    updater.Progress(update.folder(cfg), version="99.1.0", by="admin",
                     **{"from": __version__}).finish("ok")
    with ThreadPoolExecutor(4) as pool:
        for done in [pool.submit(state._note_update) for _ in range(4)]:
            done.result()
    log = [e for e in client.get("/api/audit").json()["entries"]
           if e["action"] == "update"]
    assert len(log) == 1


def test_the_next_update_does_not_hide_how_the_last_one_ended(client, cfg,
                                                              systemd):
    update.start(cfg, "99.0.0", "root (command line)")
    updater.Progress(update.folder(cfg), version="99.0.0", by="root",
                     **{"from": __version__}).finish("ok")
    update.start(cfg, "99.1.0", "admin")        # before anybody looked
    state = client.app.state.dash
    state._note_update()
    state._note_update()
    assert [(e["actor"], e["outcome"], e["target"])
            for e in client.get("/api/audit").json()["entries"]
            if e["action"] == "update"] == [("root", "applied", "99.0.0")]


# ----------------------------------------------------------------------
# one at a time: update, install.py, reconfigure
# ----------------------------------------------------------------------

@contextlib.contextmanager
def _being_started():
    """A process that another thread starts just now: until its program runs
    it has a copy of all that is open here."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(w)
        os.read(r, 1)                   # to the end of the test
        os._exit(0)
    try:
        yield
    finally:
        os.close(w)
        os.close(r)
        os.waitpid(pid, 0)


def test_a_lock_that_was_let_go_is_free(cfg, deployment):
    """Or an update, or a change of the list, that comes right after another
    one is refused: "is running already"."""
    from smartdns_dash.sources import domains as dom
    path = str(deployment.domains)
    with contextlib.ExitStack() as started:
        with oplock.held("update"):
            started.enter_context(_being_started())
        with oplock.held("update"):
            pass
        for hold in (dom.writing, oplock.list_held):
            with hold(path):
                started.enter_context(_being_started())
            with dom.writing(path) as mine:
                assert mine is True, hold
        cfg.health_lock = os.path.join(os.path.dirname(path), "health.lock")
        center = healthcenter.HealthCenter(cfg, NullStore(), None)

        def look(_check):
            started.enter_context(_being_started())
        center._one = look
        for _ in range(2):
            assert center.run([None]) is True


@pytest.fixture
def updating():
    """The lock as the updater in its unit holds it, to the end."""
    updater.take_lock("99.1.0", "admin", wait=0)
    yield updater._lock_fd
    os.close(updater._lock_fd)


def test_no_update_starts_while_reconfigure_runs(cfg, systemd):
    with oplock.held("reconfigure"), pytest.raises(oplock.Busy) as got:
        update.start(cfg, "99.1.0", "admin")
    en, fa = got.value.msg["en"], got.value.msg["fa"]
    assert f"reconfigure is running (pid {os.getpid()}, since " in en
    assert "در حال اجراست" in fa and str(os.getpid()) in fa
    assert systemd == [] and update.last_run(cfg) is None
    update.start(cfg, "99.1.0", "admin")    # and it was let go
    assert len(systemd) == 1


def test_no_update_starts_while_the_update_unit_runs(cfg, systemd,
                                                     monkeypatch):
    monkeypatch.setattr(update, "_unit_active", lambda: True)
    with pytest.raises(updater.UpdateError, match="running already"):
        update.start(cfg, "99.1.0", "admin")
    assert systemd == [] and update.last_run(cfg) is None


def test_reconfigure_is_refused_while_an_update_runs(deployment, updating,
                                                     capsys):
    before = pathlib.Path(deployment.config).read_bytes()
    for args in (["--name", "other"], ["--reset-secret"],
                 ["--password", "a-new-long-password"]):
        assert main(["-c", deployment.config, "reconfigure", *args]) == 2
        err = capsys.readouterr().err
        assert "an update to 99.1.0 is running (pid" in err, err
    assert pathlib.Path(deployment.config).read_bytes() == before
    # Each refusal is in the audit log, with whom it waits for.
    log = Store(load(deployment.config).history_path).audit_log()
    assert [(e["actor"], e["action"], e["outcome"]) for e in log] == [
        ("cli/root", "reconfigure", "refused")] * 3
    assert "an update to 99.1.0 is running" in log[0]["detail"]
    assert main(["-c", deployment.config, "reconfigure", "--show"]) == 0


def test_reconfigure_that_install_py_hands_the_lock_goes_ahead(
        deployment, updating, monkeypatch, capsys):
    monkeypatch.setenv(updater.LOCK_FD_VAR, str(updating))
    assert main(["-c", deployment.config, "reconfigure", "--name",
                 "other"]) == 0
    assert "name = other" in pathlib.Path(deployment.config).read_text()


def test_a_number_in_the_environment_is_not_the_lock(deployment, updating,
                                                     monkeypatch, tmp_path):
    other = os.open(tmp_path / "x", os.O_RDWR | os.O_CREAT)
    monkeypatch.setenv(updater.LOCK_FD_VAR, str(other))
    assert main(["-c", deployment.config, "reconfigure", "--name",
                 "other"]) == 2
    os.close(other)


def test_the_installer_the_updater_starts_has_its_lock(updating, own_lock,
                                                       tmp_path):
    script = tmp_path / "install.py"
    script.write_text(textwrap.dedent(f"""
        import fcntl, os, sys
        fd = int(os.environ[{updater.LOCK_FD_VAR!r}])
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        other = os.open({own_lock!r}, os.O_RDWR)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("handed the lock, which nobody else gets")
    """))
    progress = updater.Progress(str(tmp_path))
    with contextlib.redirect_stdout(io.StringIO()):
        assert updater.install(str(script), progress)
    assert progress.data["log"] == ["  handed the lock, which nobody else gets"]


def test_the_updater_does_not_run_while_something_else_holds_it(
        world, monkeypatch, capsys):
    world.release()
    monkeypatch.setattr(updater, "LOCK_WAIT_S", 0)
    with oplock.held("install"):
        code = updater.main(["--version", "1.1.0", "--from", "1.0.0", "--by",
                             "admin", "--dir", str(world.dir)])
    state = json.loads((world.dir / "state.json").read_text())
    assert code == 1 and state["result"] == "failed"
    assert "install (pid" in state["error"]
    assert world.files() == ["version"] and world.commands == []


def test_the_command_line_refuses_an_update_during_a_settings_trial(
        deployment, systemd, capsys):
    settings.begin(deployment.config, [("server", "name", "other")],
                   "access", "admin")
    assert main(["-c", deployment.config, "update", "--version",
                 "99.1.0"]) == 2
    assert "waiting to be kept or undone" in capsys.readouterr().err
    assert systemd == []


def test_a_start_and_a_look_at_the_same_time_note_the_end_once(
        client, cfg, systemd, monkeypatch):
    update.start(cfg, "99.0.0", "root (command line)")
    updater.Progress(update.folder(cfg), version="99.0.0", by="root",
                     **{"from": __version__}).finish("ok")
    read = update.last_run

    def slowly(cfg):
        run = read(cfg)
        time.sleep(0.2)         # time for the other to read the same
        return run
    monkeypatch.setattr(update, "last_run", slowly)
    state = client.app.state.dash
    starting = threading.Thread(target=update.start,
                                args=(cfg, "99.1.0", "admin"))
    starting.start()
    state._note_update()
    starting.join()
    monkeypatch.setattr(update, "last_run", read)
    state._note_update()
    assert [(e["actor"], e["outcome"], e["target"])
            for e in client.get("/api/audit").json()["entries"]
            if e["action"] == "update"] == [("root", "applied", "99.0.0")]
    assert update.last_run(cfg)["version"] == "99.1.0"


# ----------------------------------------------------------------------
# releasing
# ----------------------------------------------------------------------

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _check_tag(tag: str) -> int:
    return subprocess.run([sys.executable, str(ROOT / "tools/check_tag.py"),
                           tag], capture_output=True).returncode


def test_a_tag_must_name_the_version_of_the_code():
    assert _check_tag("v" + __version__) == 0
    for tag in (__version__, "v99.0.0", "main", ""):
        assert _check_tag(tag) == 1


def test_the_release_is_checked_and_has_what_an_update_needs():
    text = (ROOT / ".github/workflows/release.yml").read_text()
    assert 'python tools/check_tag.py "$GITHUB_REF_NAME"' in text
    files = re.search(r"files: \|\n((?: {12}\S+\n)+)", text).group(1).split()
    assert {"install.py", "install.py.sha256", "CHANGELOG.md"} <= set(files)


def test_the_release_publishes_only_what_passed_every_check():
    text = (ROOT / ".github/workflows/release.yml").read_text()
    publish = text.index("action-gh-release")
    for check in ("merge-base --is-ancestor \"$GITHUB_SHA\" origin/main",
                  "bash .github/scripts/run-tests.sh", "node --check",
                  "check-i18n.mjs",
                  "node --test tests/frontend.test.mjs",
                  "bash tests/installer_sandbox.sh",
                  "-r requirements.txt -c constraints.txt"):
        assert -1 < text.find(check) < publish, check


@pytest.mark.skipif(not shutil.which("bash"), reason="a script for bash")
def test_the_check_runs_every_test_file_and_fails_with_any_of_them(tmp_path):
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert ci.count("bash .github/scripts/run-tests.sh") == 2   # two Pythons

    def run():
        return subprocess.run(
            ["bash", str(ROOT / ".github/scripts/run-tests.sh"),
             sys.executable], cwd=tmp_path, capture_output=True, text=True)
    assert run().returncode != 0                # nothing to run is no pass
    (tmp_path / "tests/deeper").mkdir(parents=True)
    assert run().returncode != 0
    names = ["tests/test_a.py", "tests/test_b.py", "tests/deeper/test_c.py"]
    for name in names:
        (tmp_path / name).write_text("def test_it():\n    pass\n")
    got = run()
    assert got.returncode == 0, got.stdout + got.stderr
    assert all(f"== {name} (exit 0)" in got.stdout for name in names)
    for wrong in ("def test_it():\n    assert False\n", "import nothing_such\n",
                  "import os\nos._exit(255)\n", "# no test at all\n"):
        (tmp_path / names[1]).write_text(wrong)
        assert run().returncode != 0, wrong


def test_actions_are_pinned_by_commit():
    """A tag can be moved to other code; a commit cannot."""
    for workflow in (ROOT / ".github/workflows").glob("*.yml"):
        uses = re.findall(r"uses:\s*(\S+)(.*)", workflow.read_text())
        assert uses, workflow
        for action, comment in uses:
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", action), \
                (workflow.name, action)
            assert re.fullmatch(r" # v\d+(\.\d+)*", comment), action


def test_the_docs_say_what_an_update_needs_and_how_to_come_back():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert '--password "$(cat' not in readme     # the process list
    deployment = (ROOT / "docs/DEPLOYMENT.md").read_text(encoding="utf-8")
    fleet = (ROOT / "docs/FLEET.md").read_text(encoding="utf-8")
    for text in (deployment, fleet):
        assert "files.pythonhosted.org" in text
    assert "### An update that was interrupted" in deployment
    assert "update/previous.service" in deployment
    assert "After a\n  rollback that copy is what runs again" in fleet


# ----------------------------------------------------------------------
# 1.9.1: what restarts the dashboard from outside the panel waits for a
# change of the allow-list, and for the others that restart it
# ----------------------------------------------------------------------

@pytest.fixture
def restarts(monkeypatch, deployment):
    """The dashboard runs. Each restart is noted, with whether the list's
    write lock was held by somebody at that moment."""
    from smartdns_dash import identity
    from smartdns_dash.sources import domains as dom
    got = []

    def restart():
        with dom.writing(str(deployment.domains)) as free:
            got.append("list locked" if not free else "list free")
        return True
    monkeypatch.setattr(identity, "service_active", lambda: True)
    monkeypatch.setattr(identity, "restart_service", restart)
    return got


@pytest.fixture
def commands(deployment, tmp_path):
    """Commands that change the config and restart the dashboard, with what
    the audit log calls each."""
    pw = tmp_path / "pw"
    pw.write_text("a long logs password\n")
    return {
        "ping set": (["ping", "set", "--slot", "1", "--host",
                      "198.51.100.40"], "settings:ping"),
        "logs-account set": (["logs-account", "set", "--password-file",
                              str(pw)], "logs-account:set"),
        "activity off": (["activity", "off"], "activity:off"),
    }


def _log(deployment) -> list[dict]:
    store = Store(load(deployment.config).history_path)
    try:
        return store.audit_log()
    finally:
        store.close()


@pytest.mark.parametrize("op, said", [
    ("peer", "smartdns-dashboard peer"),
    ("activity", "smartdns-dashboard activity"),
    ("ping", "smartdns-dashboard ping"),
    ("logs-account", "smartdns-dashboard logs-account")])
def test_the_lock_says_which_command_holds_it(op, said):
    with oplock.held(op), pytest.raises(oplock.Busy) as got, \
            oplock.held("reconfigure"):
        pass
    assert f"{said} is running (pid {os.getpid()}" in got.value.msg["en"]
    assert said in got.value.msg["fa"] and "در حال اجراست" in got.value.msg[
        "fa"]


@pytest.mark.parametrize("name", ["ping set", "logs-account set",
                                  "activity off"])
def test_a_command_that_restarts_is_refused_while_another_runs(
        name, commands, deployment, restarts, capsys):
    args, action = commands[name]
    before = pathlib.Path(deployment.config).read_bytes()
    with oplock.held("reconfigure"):
        assert main(["-c", deployment.config, *args]) == 2
    assert "reconfigure is running (pid" in capsys.readouterr().err
    assert pathlib.Path(deployment.config).read_bytes() == before
    assert restarts == []
    e = _log(deployment)[0]
    assert (e["actor"], e["action"], e["outcome"]) == ("cli/root", action,
                                                      "refused")
    assert "reconfigure is running" in e["detail"]


@pytest.mark.parametrize("name", ["ping set", "logs-account set",
                                  "activity off"])
def test_a_restart_is_refused_when_a_change_of_the_list_does_not_end(
        name, commands, deployment, restarts, monkeypatch, capsys):
    from smartdns_dash.sources import domains as dom
    args, action = commands[name]
    monkeypatch.setattr(oplock, "LIST_WAIT_S", 0.3,
                        raising=False)
    before = pathlib.Path(deployment.config).read_bytes()
    with dom.writing(str(deployment.domains)) as mine:
        assert mine
        assert main(["-c", deployment.config, *args]) == 2
    err = capsys.readouterr().err
    assert "waiting for a change of the allow-list" in err
    assert "a change of the allow-list" in err and "Nothing was" in err
    assert pathlib.Path(deployment.config).read_bytes() == before
    assert restarts == []
    e = _log(deployment)[0]
    assert (e["action"], e["outcome"]) == (action, "refused")
    assert "allow-list" in e["detail"]
    # Free, it holds the lock through the restart.
    assert main(["-c", deployment.config, *args]) == 0
    assert restarts == ["list locked"]
    assert pathlib.Path(deployment.config).read_bytes() != before


def test_a_command_goes_on_when_the_change_of_the_list_has_finished(
        commands, deployment, restarts, monkeypatch, capsys):
    from smartdns_dash.sources import domains as dom
    lock = os.open(dom.lock_path(str(deployment.domains)),
                   os.O_WRONLY | os.O_CREAT)
    import fcntl
    fcntl.flock(lock, fcntl.LOCK_EX)
    threading.Timer(0.5, os.close, (lock,)).start()
    assert main(["-c", deployment.config, *commands["ping set"][0]]) == 0
    assert "waiting for a change" in capsys.readouterr().err
    assert restarts == ["list locked"]


def test_removing_a_logs_account_that_is_not_there_changes_nothing(
        deployment, restarts, capsys):
    before = pathlib.Path(deployment.config).read_bytes()
    assert main(["-c", deployment.config, "logs-account", "remove"]) == 2
    assert "there is no logs account" in capsys.readouterr().err
    assert pathlib.Path(deployment.config).read_bytes() == before
    assert restarts == [] and _log(deployment) == []


def test_the_updater_finds_the_lists_lock_where_the_dashboard_does(
        deployment, tmp_path):
    from smartdns_dash.config import Config
    from smartdns_dash.sources import domains as dom
    assert updater.list_lock_path(deployment.config) == dom.lock_path(
        str(deployment.domains))
    assert updater.list_lock_path(str(tmp_path / "none.ini")) == \
        dom.lock_path(Config(path="").domains)


def test_the_updater_gives_up_when_a_change_of_the_list_does_not_end(
        world, deployment, monkeypatch):
    from smartdns_dash.sources import domains as dom
    world.release()
    monkeypatch.setattr(updater, "LIST_WAIT_S", 0.3,
                        raising=False)
    with dom.writing(str(deployment.domains)) as mine:
        assert mine
        code = updater.main(["--version", "1.1.0", "--from", "1.0.0", "--by",
                             "admin", "--dir", str(world.dir), "--config",
                             deployment.config])
    os.close(updater._lock_fd)
    state = json.loads((world.dir / "state.json").read_text())
    assert code == 1 and state["result"] == "failed"
    assert "a change of the allow-list" in state["error"]
    assert world.files() == ["version"] and world.commands == []
    # Taken, it is held to the end of the run.
    fd = updater.take_list_lock(deployment.config, wait=0)
    with dom.writing(str(deployment.domains)) as mine:
        assert not mine
    os.close(fd)


# -- watched before it is kept; a time limit for the whole update -----------

def _watching(world, monkeypatch, after):
    """The new version answers at once; `after(n)` says, at the n-th look
    while it is watched, what systemd and the health check say then."""
    looks = []
    monkeypatch.setattr(updater, "WATCH_S", 0.3)
    monkeypatch.setattr(updater, "WATCH_EVERY_S", 0.01)
    real_pid, real_answers = updater.main_pid, updater.answers

    def now() -> dict:
        st = json.loads((world.dir / "state.json").read_text())
        return after(len(looks)) if st.get("stage") == "watch" else {}

    def pid():
        if json.loads((world.dir / "state.json").read_text()).get(
                "stage") == "watch":
            looks.append(1)
        return now().get("pid", real_pid())
    monkeypatch.setattr(updater, "main_pid", pid)
    monkeypatch.setattr(updater, "n_restarts",
                        lambda: now().get("restarts", 0))
    monkeypatch.setattr(updater, "answers", lambda config: now().get(
        "answers", True) and real_answers(config))
    return looks


@pytest.mark.parametrize("after, says", [
    (lambda n: {"pid": 999} if n > 5 else {}, "its process changed"),
    (lambda n: {"restarts": 1} if n > 5 else {}, "restarted by systemd"),
    (lambda n: {"answers": False} if n > 5 else {}, "stopped answering"),
])
def test_a_version_that_answers_once_then_fails_is_put_back(
        world, monkeypatch, after, says):
    looks = _watching(world, monkeypatch, after)
    world.release()
    code, state = world.run()
    assert code == 1 and state["result"] == "rolled-back", state
    assert says in state["error"]
    assert world.running.read_text() == "1.0.0"
    assert len(looks) > 5


def test_a_version_is_kept_after_a_minute_of_running_and_answering(
        world, monkeypatch):
    looks = _watching(world, monkeypatch, lambda n: {})
    world.release()
    code, state = world.run()
    assert code == 0 and state["result"] == "ok", state
    assert len(looks) >= 10                   # looked at all along
    assert any(line.startswith("watching the new version for")
               for line in state["log"])
    assert updater.WATCH_S == 0.3 and updater.n_restarts() == 0


def test_the_settings_say_while_the_new_version_is_watched():
    js = (pathlib.Path(updater.__file__).parent / "static" /
          "settings.js").read_text(encoding="utf-8")
    assert "watch: t('upd.watch')" in js


def test_an_update_that_takes_too_long_puts_the_old_one_back(
        world, monkeypatch):
    world.release()
    path = world.releases / "v1.1.0" / "install.py"
    text = path.read_text().replace(
        'print("installing")', 'print("installing", flush=True)\n'
        'import time\ntime.sleep(60)')
    path.write_text(text)
    (world.releases / "v1.1.0" / "install.py.sha256").write_text(
        hashlib.sha256(text.encode()).hexdigest() + "  install.py\n")
    monkeypatch.setattr(updater, "DEADLINE_S", 2)
    began = time.monotonic()
    code, state = world.run()
    assert time.monotonic() - began < 20
    assert code == 1 and state["result"] == "rolled-back", state
    assert "took longer than" in state["error"]
    assert world.running.read_text() == "1.0.0"


def test_the_update_unit_ends_itself_if_even_that_hangs(cfg, systemd):
    update.start(cfg, "99.1.0", "admin")
    cmd, = systemd
    assert f"--property=RuntimeMaxSec={updater.RUNTIME_MAX_S}" in cmd
    assert updater.RUNTIME_MAX_S > updater.DEADLINE_S


# -- 1.9.5 -------------------------------------------------------------------

@pytest.mark.parametrize("misses", [{6}, {6, 7}, {6, 7, 9, 10, 12}])
def test_a_look_or_two_without_an_answer_do_not_undo_an_update(
        world, monkeypatch, misses):
    looks = _watching(world, monkeypatch, lambda n: {
        "answers": n not in misses})
    world.release()
    code, state = world.run()
    assert code == 0 and state["result"] == "ok", state
    assert len(looks) > 13


def test_the_watch_does_not_end_while_the_version_is_silent(monkeypatch):
    """No answer to the last look: it is asked again, and either answers or
    has stopped."""
    monkeypatch.setattr(updater, "main_pid", lambda: 7)
    monkeypatch.setattr(updater, "n_restarts", lambda: 0)
    for says, kept in (([False, True], True), ([False, False, True], True),
                       ([False, False, False], False)):
        left = list(says)
        monkeypatch.setattr(updater, "answers", lambda c, g=left: g.pop(0))
        why = updater.stays_up("", seconds=0.01, every=0.01)
        assert (why is None) is kept and left == [], says
    # A process that is another one is never waited for.
    pids = iter([7, 8])
    monkeypatch.setattr(updater, "main_pid", lambda: next(pids))
    monkeypatch.setattr(updater, "answers", lambda c: True)
    assert "process changed" in updater.stays_up("", 0.01, 0.01)


def _slow_installer(tmp_path) -> tuple[pathlib.Path, pathlib.Path]:
    """An install.py whose child (a pip) writes into the app a while later."""
    written = tmp_path / "written-late"
    script = tmp_path / "install.py"
    script.write_text(textwrap.dedent(f"""
        import subprocess, sys
        print("installing", flush=True)
        subprocess.run([sys.executable, "-c",
                        "import time; time.sleep(2.5); "
                        "open({str(written)!r}, 'w').write('x')"],
                       capture_output=True)
    """))
    return script, written


def test_what_the_installer_started_ends_with_it(tmp_path, monkeypatch):
    script, written = _slow_installer(tmp_path)
    progress = updater.Progress(str(tmp_path))
    monkeypatch.setattr(updater, "_deadline", time.monotonic() + 1)
    with contextlib.redirect_stdout(io.StringIO()), \
            pytest.raises(updater.TooLong):
        updater.install(str(script), progress)
    assert time.monotonic() < updater._deadline + 1.4, "it was waited for"

    # The same when the updater itself fails on the way.
    monkeypatch.setattr(updater, "_deadline", None)

    def full(line):
        raise OSError("No space left on device")
    monkeypatch.setattr(progress, "say", full)
    with pytest.raises(OSError, match="No space"):
        updater.install(str(script), progress)
    time.sleep(3)
    assert not written.exists()


def test_nothing_is_installed_after_the_deadline(tmp_path, monkeypatch):
    began = tmp_path / "began"
    script = tmp_path / "install.py"
    script.write_text(f"open({str(began)!r}, 'w').write('x')")
    monkeypatch.setattr(updater, "_deadline", time.monotonic() - 1)
    with pytest.raises(updater.TooLong):
        updater.install(str(script), updater.Progress(str(tmp_path)))
    time.sleep(0.5)
    assert not began.exists()


# -- 1.9.6: why it failed, on one line ----------------------------------------

REFUSED = [
    "", "\x1b[1;34m==>\x1b[0m Checking prerequisites",
    "    \x1b[1;32m+\x1b[0m python 3.12", "",
    "\x1b[1;31m  x version 9.9.9 does not take the config that is there, so "
    "nothing was changed:",
    "      config.ini: line 7: [server] port",
    "      must be a number\x1b[0m", ""]


@pytest.mark.parametrize("lines, code, says", [
    (REFUSED, 1, "version 9.9.9 does not take the config that is there, so "
                 "nothing was changed: config.ini: line 7: [server] port must "
                 "be a number"),
    # What to do by hand, and what comes after it, is not the reason.
    (["  x it does not answer on 192.0.2.1:9443", "",
      "      The log above says why"], 1,
     "it does not answer on 192.0.2.1:9443"),
    (["  x pip install failed:", "      no such package",
      "    ! put the previous virtualenv back"], 1,
     "pip install failed: no such package"),
    (["  x one", "", "  x two"], 1, "two"),
    (["Traceback (most recent call last):", '  File "x", line 1',
      "OSError: [Errno 28] No space left on device", ""], 1,
     "OSError: [Errno 28] No space left on device"),
    (["==> installing"], -9, "the installer was killed (signal 9)"),
    (["==> installing"], 3, "the installer ended with code 3 and did not say "
                            "why"),
    ([], 1, "the installer ended with code 1 and did not say why")])
def test_the_reason_is_the_installers_own_on_one_line(lines, code, says):
    got = updater.reason(lines, code)
    assert got == says and "\n" not in got.fa and "\x1b" not in got.fa
    assert re.search("[آ-ی]", got.fa)


def test_a_reason_without_an_end_is_cut_and_stays_whole_in_the_log():
    got = updater.reason(["  x " + "word " * 500])
    assert len(got) <= updater.REASON_MAX and got.endswith(" …")


def _saying(world, text: str, *, when: str, restarts=False) -> None:
    """A release whose install.py says `text` and gives up: when it is asked
    to check itself, or when it is to install."""
    world.release(code=1, restarts=restarts)
    d = world.releases / "v1.1.0"
    line = f"sys.stderr.write({text!r}); sys.exit(1)\n"
    script = (d / "install.py").read_text()
    script = (script.replace("    sys.exit(0)\n", "    " + line)
              if when == "check" else script.replace("sys.exit(1)\n", line))
    assert line in script
    (d / "install.py").write_text(script)
    (d / "install.py.sha256").write_text(
        hashlib.sha256(script.encode()).hexdigest() + "  install.py\n")


def test_a_config_that_the_new_version_refuses_is_said_before_any_change(
        world, capsys):
    _saying(world, "\n".join(REFUSED), when="check")
    code, state = world.run()
    assert code == 1 and state["result"] == "failed"
    assert state["error"].startswith("version 9.9.9 does not take the config")
    assert state["error"].endswith("[server] port must be a number")
    assert state["why"]["en"] == state["error"]
    assert state["error"] in state["why"]["fa"] != state["error"]
    # Not even a copy was made, and the service was not asked for.
    assert world.files() == ["version"] and world.commands == []
    assert not world.app.with_name("app.previous").exists()
    # The journal says it as well, and how the server is left.
    assert (f"failed: {state['error']} (nothing was changed)"
            in capsys.readouterr().out)


@pytest.mark.parametrize("restarts", [True, False])
def test_an_install_that_gives_up_says_why_and_that_the_old_one_is_back(
        world, capsys, restarts):
    _saying(world, "\n\x1b[1;31m  x pip install failed:\n      no route to "
            "pypi.org\n\n      Check the proxy\x1b[0m\n", when="install",
            restarts=restarts)
    _, state = world.run()
    assert state["result"] == "rolled-back"
    assert state["error"] == "pip install failed: no route to pypi.org"
    assert world.running.read_text() == "1.0.0"
    assert (f"rolled-back: {state['error']} (the version before is running "
            "again)" in capsys.readouterr().out)
    # All of it is in the log, without the colours.
    assert "        Check the proxy" in state["log"]
    assert not any("\x1b" in line for line in state["log"])


def _ended(cfg, result: str, error) -> None:
    updater.Progress(update.folder(cfg), version="99.1.0", by="admin",
                     **{"from": __version__}).finish(result, error)


def test_the_panel_and_the_audit_log_have_the_reason(client, cfg, world,
                                                     systemd):
    world.release("99.1.0")
    update.start(cfg, "99.1.0", "admin")
    _ended(cfg, "failed", updater.reason(REFUSED))
    client.app.state.dash._note_update()
    run = client.get("/api/update").json()["run"]
    assert "port must be a number" in run["why"]["en"]
    assert run["why"]["fa"].startswith("نصب‌کننده")
    # A version before 1.9.6 puts `error` on the page and in its database.
    assert run["error"] == run["why"]["en"]
    e, = [e for e in client.get("/api/audit").json()["entries"]
          if e["action"] == "update"]
    assert (e["outcome"], e["detail"]) == ("failed", run["error"])


@pytest.mark.parametrize("result, says", [
    ("failed", "Nothing was changed. "),
    ("rolled-back", "is back and running again"),
    ("broken", "Look at: systemctl status")])
def test_the_command_ends_with_the_reason_and_what_runs_now(
        world, deployment, systemd, monkeypatch, capsys, result, says):
    world.release("99.1.0")
    cfg = load(deployment.config)

    def finish(_):
        with contextlib.redirect_stdout(io.StringIO()):     # its journal
            _ended(cfg, result, updater.reason(REFUSED))
    monkeypatch.setattr(update.time, "sleep", finish)
    assert main(["-c", deployment.config, "update"]) == 1
    err = capsys.readouterr().err
    assert "The update failed: version 9.9.9 does not take the config" in err
    assert says in err


def test_a_state_file_of_an_older_version_is_still_read(client, cfg, world,
                                                        systemd):
    world.release("99.1.0")
    update.start(cfg, "99.1.0", "admin")
    _ended(cfg, "rolled-back", "the installer failed")
    path = pathlib.Path(update.folder(cfg)) / "state.json"
    old = json.loads(path.read_text())
    del old["why"]                          # as 1.9.5 wrote it
    path.write_text(json.dumps(old))
    run = client.get("/api/update").json()["run"]
    assert run["error"] == "the installer failed" and "why" not in run


def test_every_reason_of_the_updater_has_its_persian():
    for name in ("updater.py", "update.py"):
        source = (pathlib.Path(updater.__file__).parent / name).read_text(
            encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Call) and getattr(
                    node.func, "id", "") in ("UpdateError", "TooLong", "Said"):
                # Folder is only for the tests and the demo; said() passes on
                # what a program or the system said.
                own = ast.unparse(node)
                if "exc.strerror" in own or own == "Said(_why(exc))":
                    continue
                assert len(node.args) == 2, own
    # A Persian sentence that starts with a Latin word stays right to left.
    assert updater.Said("a", "GitHub نیست").fa == "\u200fGitHub نیست"
    assert updater.UpdateError("a", "بله").msg["fa"] == "بله"
    assert updater.Said("a").fa == "a"


def test_an_update_that_cannot_start_says_so_in_persian(client, world,
                                                        monkeypatch, systemd):
    world.release("99.1.0")
    monkeypatch.setattr(update, "_unit_active", lambda: True)
    r = _start(client, version="99.1.0", confirm="99.1.0")
    assert r.status_code == 502
    assert "running already" in r.json()["detail"]["en"]
    assert "در حال اجراست" in r.json()["detail"]["fa"]


# -- 1.9.6: a config with a mistake, before anybody confirms -----------------

def test_a_config_with_a_mistake_is_said_before_the_update_and_stops_nothing(
        client, viewer_client, deployment, world, systemd):
    world.release("99.1.0")
    assert client.get("/api/update").json()["config_problem"] is None
    path = pathlib.Path(deployment.config)
    path.write_text(path.read_text().replace("port = 19443", "port = many"))
    said = client.get("/api/update").json()["config_problem"]
    assert "[server] port" in said["en"] and "nothing is changed" in said["en"]
    assert "[server] port" in said["fa"] and "تغییر نمی‌کند" in said["fa"]
    # It quotes the file: not for the read-only account.
    assert "config_problem" not in viewer_client.get("/api/update").json()
    # The new version may take what this one does not.
    assert _start(client, version="99.1.0",
                  confirm="99.1.0").status_code == 200


# -- 1.9.6: the locks ---------------------------------------------------------

def test_the_wait_for_the_lock_is_the_one_that_is_set(monkeypatch):
    """It was fixed when the module was read, so a test of a busy lock waited
    for the real minute."""
    monkeypatch.setattr(updater, "LOCK_WAIT_S", 0)
    began = time.monotonic()
    with oplock.held("install"), pytest.raises(updater.UpdateError,
                                               match="another update"):
        updater.take_lock("1.1.0", "admin")
    assert time.monotonic() - began < 5


def test_the_installer_is_handed_the_lists_lock_as_well(
        updating, deployment, tmp_path, monkeypatch):
    from smartdns_dash.sources import domains as dom
    fd = updater.take_list_lock(deployment.config, wait=0)
    monkeypatch.setattr(updater, "_list_fd", fd)
    script = tmp_path / "install.py"
    script.write_text(textwrap.dedent(f"""
        import fcntl, os
        fd = int(os.environ[{updater.LIST_FD_VAR!r}])
        there = os.stat({dom.lock_path(str(deployment.domains))!r})
        assert os.fstat(fd).st_ino == there.st_ino
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print("handed both")
    """))
    progress = updater.Progress(str(tmp_path))
    with contextlib.redirect_stdout(io.StringIO()):
        assert updater.install(str(script), progress), progress.data["log"]
    os.close(fd)
    assert progress.data["log"] == ["  handed both"]


def test_a_unit_is_put_in_its_place_whole_or_not_at_all(tmp_path,
                                                        monkeypatch):
    unit = tmp_path / "x.service"
    unit.write_text("old unit")
    (tmp_path / "previous").write_text("previous unit")

    def half(src, dst):
        pathlib.Path(dst).write_text("prev")
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as m:
        m.setattr(updater.shutil, "copy2", half)
        with pytest.raises(OSError):
            updater._put_file(str(tmp_path / "previous"), str(unit))
    assert unit.read_text() == "old unit"
    updater._put_file(str(tmp_path / "previous"), str(unit))
    assert unit.read_text() == "previous unit"


# -- 1.9.6: a settings trial that ran out while the dashboard was down -------

@pytest.fixture
def ran_out(deployment):
    """A change of who may connect that nobody kept, from yesterday."""
    settings.begin(deployment.config, [("server", "allow_ips",
                                        "203.0.113.4, 127.0.0.1")],
                   "access", "admin")
    path = pathlib.Path(deployment.config + ".pending")
    path.write_text(json.dumps({**json.loads(path.read_text()),
                                "deadline": time.time() - 86400}))
    return path


@pytest.mark.parametrize("runs", [True, False])
def test_a_trial_that_ran_out_stops_an_update_only_while_the_dashboard_runs(
        deployment, ran_out, systemd, monkeypatch, capsys, runs):
    """A running one is about to undo it itself. One that is down never will,
    and the update is what starts it again."""
    from smartdns_dash import identity
    monkeypatch.setattr(identity, "service_active", lambda: runs)
    monkeypatch.setattr(update, "_follow", lambda cfg: 0)
    code = main(["-c", deployment.config, "update", "--version", "99.1.0"])
    assert (code, len(systemd)) == ((2, 0) if runs else (0, 1))
    assert ("waiting to be kept or undone" in capsys.readouterr().err) is runs
    assert ran_out.exists()             # the next start undoes it, and says so


def _paired(deployment, allow: str) -> None:
    settings.write(deployment.config, [
        ("server", "allow_ips", allow), ("peer", "enabled", "true"),
        ("peer", "host", "192.0.2.7"), ("peer", "api_port", "9443"),
        ("peer", "api_secret", "b" * 64),
        ("peer", "added_allow", "192.0.2.7")])


def test_unpairing_undoes_a_trial_that_ran_out_and_notes_it(
        deployment, monkeypatch, capsys):
    from smartdns_dash import identity
    monkeypatch.setattr(identity, "service_active", lambda: False)
    _paired(deployment, "192.0.2.7, 203.0.113.99, 127.0.0.1")
    settings.begin(deployment.config, [("server", "allow_ips",
                                        "192.0.2.7, 127.0.0.1")],
                   "access", "admin")
    path = pathlib.Path(deployment.config + ".pending")
    p = json.loads(path.read_text())
    # Still running: refused, as before.
    assert main(["-c", deployment.config, "peer", "unpair"]) == 2
    path.write_text(json.dumps({**p, "deadline": time.time() - 86400}))
    assert main(["-c", deployment.config, "peer", "unpair"]) == 0
    assert load(deployment.config).allow_ips == ["203.0.113.99", "127.0.0.1"]
    assert not path.exists()
    assert "not confirmed in time" in capsys.readouterr().out
    assert [(e["action"], e["outcome"]) for e in _log(deployment)] == [
        ("settings:peer-unpair", "applied"), ("settings:access", "reverted"),
        ("settings:peer-unpair", "refused")]


# -- 1.9.6: what changed while a command waited stays ------------------------

def _while_it_waits(deployment, monkeypatch, change) -> None:
    """The panel changes the config while the command waits for the list."""
    import fcntl

    from smartdns_dash.sources import domains as dom
    fd = os.open(dom.lock_path(str(deployment.domains)),
                 os.O_WRONLY | os.O_CREAT)
    fcntl.flock(fd, fcntl.LOCK_EX)

    def panel():
        change()
        os.close(fd)
    monkeypatch.setattr(oplock, "tell_waiting", panel)


def test_unpairing_keeps_an_address_that_was_allowed_while_it_waited(
        deployment, restarts, monkeypatch):
    _paired(deployment, "192.0.2.7, 127.0.0.1")
    _while_it_waits(deployment, monkeypatch, lambda: settings.write(
        deployment.config, [("server", "allow_ips",
                             "192.0.2.7, 203.0.113.99, 127.0.0.1")]))
    assert main(["-c", deployment.config, "peer", "unpair"]) == 0
    assert load(deployment.config).allow_ips == ["203.0.113.99", "127.0.0.1"]


def test_pairing_keeps_an_address_that_was_allowed_while_it_asked(
        deployment, restarts, monkeypatch, tmp_path):
    from smartdns_dash import peerapi
    settings.write(deployment.config, [("server", "allow_ips", "127.0.0.1")])

    def hello(*a):                      # it takes its time to answer
        settings.write(deployment.config, [
            ("server", "allow_ips", "203.0.113.99, 127.0.0.1")])
        return "http", {"name": "BRAVO", "hostname": "bravo"}
    monkeypatch.setattr(peerapi, "hello", hello)
    (tmp_path / "secret").write_text("a" * 64 + "\n")
    assert main(["-c", deployment.config, "peer", "pair", "--host",
                 "192.0.2.7", "--port", "9443", "--secret-file",
                 str(tmp_path / "secret")]) == 0
    assert load(deployment.config).allow_ips == [
        "203.0.113.99", "127.0.0.1", "192.0.2.7"]


def test_a_trial_that_began_while_a_pairing_waited_is_not_ended_by_it(
        deployment, restarts, monkeypatch, capsys):
    _paired(deployment, "192.0.2.7, 127.0.0.1")
    _while_it_waits(deployment, monkeypatch, lambda: settings.begin(
        deployment.config, [("server", "allow_ips", "203.0.113.4, 127.0.0.1")],
        "access", "admin"))
    assert main(["-c", deployment.config, "peer", "unpair"]) == 2
    assert "waiting to be kept or undone" in capsys.readouterr().err
    assert settings.pending(deployment.config) and restarts == []


def test_a_config_that_broke_while_a_pairing_waited_is_said(
        deployment, restarts, monkeypatch, capsys):
    _paired(deployment, "192.0.2.7, 127.0.0.1")
    path = pathlib.Path(deployment.config)
    _while_it_waits(deployment, monkeypatch, lambda: path.write_text(
        path.read_text().replace("port = 19443", "port = many")))
    assert main(["-c", deployment.config, "peer", "unpair"]) == 2
    assert "[server] port" in capsys.readouterr().err and restarts == []


# -- 1.9.6: a systemctl that does not answer ----------------------------------

class _Systemd:
    """systemctl show, as the updater asks it. `at(n)` says what the n-th
    call ends with: a dict of values, or None when it does not answer."""

    def __init__(self, monkeypatch, at, healthy=lambda n: True):
        self.calls = self.looks = 0
        self.at, self.healthy = at, healthy
        self.how = "timeout"
        monkeypatch.setattr(updater, "systemctl", self)
        monkeypatch.setattr(updater, "answers", self.answers)

    def __call__(self, *args):
        self.calls += 1
        got = self.at(self.calls)
        if got is None:
            if self.how == "timeout":
                raise subprocess.TimeoutExpired("systemctl", 30)
            return subprocess.CompletedProcess(
                args, 1 if self.how == "error" else 0, "", "timed out")
        return subprocess.CompletedProcess(
            args, 0, f"{args[-1]}={got[args[-1]]}\n", "")

    def answers(self, config):
        self.looks += 1
        return self.healthy(self.looks)


GOOD = {"MainPID": 77, "NRestarts": 0}


@pytest.mark.parametrize("how", ["timeout", "error", "empty"])
@pytest.mark.parametrize("silent", [
    {1}, {2}, {1, 2}, {5}, {6}, {7}, {5, 6, 9}, {1, 2, 3, 6, 7}])
def test_silence_of_systemctl_does_not_undo_an_update(monkeypatch, how,
                                                      silent):
    sd = _Systemd(monkeypatch, lambda n: None if n in silent else GOOD)
    sd.how = how
    assert updater.stays_up("", seconds=0.2, every=0.01) is None
    assert sd.calls > max(silent)


def test_a_systemctl_that_stays_silent_is_the_reason_and_no_other(
        monkeypatch):
    sd = _Systemd(monkeypatch, lambda n: GOOD if n < 5 else None)
    why = updater.stays_up("", seconds=5, every=0.01)
    assert "systemd did not say" in why and "systemd نگفت" in why.fa
    assert sd.looks == 1 + updater.MISSES_IN_A_ROW
    # The dashboard is silent as well: then that is what is wrong.
    _Systemd(monkeypatch, lambda n: None, healthy=lambda n: False)
    assert "stopped answering" in updater.stays_up("", 5, 0.01)


@pytest.mark.parametrize("change, says", [
    ({"MainPID": 78}, "process changed"), ({"MainPID": 0}, "process changed"),
    ({"NRestarts": 1}, "restarted by systemd")])
@pytest.mark.parametrize("silent", [set(), {1, 2}, {5}])
def test_a_real_change_is_seen_at_the_next_answer(monkeypatch, change, says,
                                                  silent):
    sd = _Systemd(monkeypatch, lambda n: None if n in silent else
                  {**GOOD, **(change if n >= 5 else {})})
    assert says in updater.stays_up("", seconds=5, every=0.01)
    assert sd.calls <= 7


def test_the_watch_is_whole_from_the_first_pid_that_is_known(monkeypatch):
    sd = _Systemd(monkeypatch, lambda n: None if n < 4 else GOOD)
    began = time.monotonic()
    assert updater.stays_up("", seconds=0.5, every=0.2) is None
    assert time.monotonic() - began >= 0.85 and sd.looks >= 4


def test_it_comes_up_when_only_systemctl_says_nothing(monkeypatch):
    monkeypatch.setattr(updater.time, "sleep", lambda s: None)
    _Systemd(monkeypatch, lambda n: None if n < 3 else GOOD)
    assert updater.comes_up("", 5)
    _Systemd(monkeypatch, lambda n: None)
    assert updater.comes_up("", 0)
    _Systemd(monkeypatch, lambda n: None, healthy=lambda n: False)
    assert not updater.comes_up("", 0)
    # Something else answers on the port, and the service is down.
    _Systemd(monkeypatch, lambda n: {"MainPID": 0})
    assert not updater.comes_up("", 0)


def test_an_untouched_dashboard_is_known_at_the_second_look(world,
                                                            monkeypatch):
    """Its config may be what was refused: restarted, it would not come
    back."""
    pid, asked = updater.main_pid, []

    def main_pid():
        asked.append(1)
        return None if len(asked) in (1, 3) else pid()
    monkeypatch.setattr(updater, "main_pid", main_pid)
    monkeypatch.setattr(updater.time, "sleep", lambda s: None)
    world.release(code=1, restarts=False)
    _, state = world.run()
    assert state["result"] == "rolled-back"
    assert not {"restart", "stop"} & set(world.commands)


@pytest.fixture
def active(monkeypatch, tmp_path):
    """What `systemctl is-active` of the update's unit ends with."""
    from smartdns_dash import identity
    got = {"code": None, "then": lambda: None}
    real = subprocess.run

    def run(cmd, *args, **kw):
        if cmd[:2] == ["systemctl", "is-active"]:
            got["then"]()
            if got["code"] is None:
                raise subprocess.TimeoutExpired(cmd, 10)
            return subprocess.CompletedProcess(cmd, got["code"], "", "")
        if cmd[0] == "systemd-run":
            raise AssertionError("an update was started")
        return real(cmd, *args, **kw)
    monkeypatch.setattr(update.subprocess, "run", run)
    monkeypatch.setattr(identity, "SYSTEMD", str(tmp_path), raising=False)
    return got


def _running_state(cfg, age: float = 60, **more) -> pathlib.Path:
    os.makedirs(update.folder(cfg), exist_ok=True)
    path = pathlib.Path(update.folder(cfg)) / "state.json"
    now = time.time()
    path.write_text(json.dumps({
        "stage": "watch", "result": None, "error": None, "log": [],
        "lines": 0, "version": "99.1.0", "by": "admin", "from": __version__,
        "started": now - age - 30, "updated": now - age, **more}))
    return path


def test_an_update_is_not_over_because_systemctl_is_silent(client, cfg,
                                                           active):
    path = _running_state(cfg)
    before = path.read_text()
    state = client.app.state.dash
    for active["code"] in (None, 1):
        assert update.last_run(cfg)["running"]
        assert update.finished_and_not_noted(cfg) == []
        state._note_update()
        assert path.read_text() == before
        assert state.updating() and state.start_writing()
    assert not [e for e in client.get("/api/audit").json()["entries"]
                if e["action"] == "update"]
    active["code"] = 0
    assert update.last_run(cfg)["running"]
    for active["code"] in (3, 4):       # over, or gone after a reboot
        run = update.last_run(cfg)
        assert run["result"] == "interrupted" and not run["running"]
    assert state.updating() is None


def test_a_silent_systemctl_does_not_hold_everything_for_ever(cfg, active):
    """The unit would have ended itself long ago."""
    _running_state(cfg, age=updater.RUNTIME_MAX_S - 60)
    assert update.last_run(cfg)["running"]
    _running_state(cfg, age=updater.RUNTIME_MAX_S + 600)
    assert update.last_run(cfg)["result"] == "interrupted"


def test_an_end_just_before_it_was_asked_about_is_no_interruption(cfg,
                                                                  active):
    path = _running_state(cfg)
    active["code"] = 3
    active["then"] = lambda: path.write_text(json.dumps(
        {**json.loads(path.read_text()), "result": "ok"}))
    assert update.last_run(cfg)["result"] == "ok"
    # Or the next one has begun.
    _running_state(cfg)
    active["then"] = lambda: _running_state(cfg, age=0)
    assert update.last_run(cfg)["running"]


def test_no_update_starts_when_one_may_be_running(cfg, active):
    with pytest.raises(updater.UpdateError, match="not known") as got:
        update.start(cfg, "99.1.0", "admin")
    assert "معلوم نیست" in got.value.msg["fa"]
    assert not os.path.exists(os.path.join(update.folder(cfg), "state.json"))
