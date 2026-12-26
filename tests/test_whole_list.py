"""The list of names is whole at every moment: the old one or the new one.

Whatever happens in the middle of a change: a full disk, also one that
another program fills while the change runs, or a dashboard that ends between
any two steps. The disk and the end are made here; everything else is the
real path of a change.
"""

from __future__ import annotations

import builtins
import errno
import hashlib
import os
import pathlib
import shutil

import pytest

from smartdns_dash import settings
from smartdns_dash.sources import domains as dom
from smartdns_dash.sources import peer

FULL = OSError(errno.ENOSPC, "No space left on device")
OLD = "".join(f"host{i}.example.com\n" for i in range(400))
NEW = "dl.newgame.net"


class Disk:
    """What `open` and `shutil.copy2` do on a disk with `room` bytes left:
    the part that fits is written, then it is full. `files`: whom it is full
    for (a part of the path), so that a test can say which step fails."""

    def __init__(self, monkeypatch, module):
        self.room: dict[str, int] = {}
        monkeypatch.setattr(module, "open", self.open, raising=False)
        monkeypatch.setattr(shutil, "copy2", self.copy2)

    def _room(self, path) -> int | None:
        return next((n for part, n in self.room.items()
                     if part in str(path)), None)

    def open(self, path, mode="r", *a, **k):
        # A file of settings.py is opened by its number.
        where = (os.readlink(f"/proc/self/fd/{path}")
                 if isinstance(path, int) else path)
        fh = builtins.open(path, mode, *a, **k)     # noqa: SIM115
        room = self._room(where) if "w" in mode else None
        if room is not None:
            real = fh.write

            class Short:
                def __getattr__(self, name):
                    return getattr(fh, name)

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    fh.close()

                def write(self, data):
                    real(data[:room])
                    fh.flush()
                    raise FULL
            return Short()
        return fh

    def copy2(self, src, dst):
        data = pathlib.Path(src).read_bytes()
        room = self._room(dst)
        pathlib.Path(dst).write_bytes(data if room is None else data[:room])
        if room is not None:
            raise FULL
        shutil.copystat(src, dst)
        return dst


@pytest.fixture
def disk(deployment, monkeypatch):
    deployment.domains.write_text(OLD)
    return Disk(monkeypatch, dom)


def _add(deployment, units=()):
    plan = dom.build_add_plan(str(deployment.domains), NEW, [])
    assert plan.ok, plan.blockers
    return dom.apply_plan(plan, str(deployment.domains),
                          str(deployment.backups),
                          str(deployment.update_script), units)


def _left(deployment) -> list[str]:
    """What does not belong beside the list, or among its backups."""
    return [n for d in (deployment.domains.parent, deployment.backups)
            for n in os.listdir(d) if n.endswith((".tmp", ".old"))]


def _whole(deployment) -> bool:
    text = deployment.domains.read_text()
    return text == OLD or (text.startswith(OLD) and NEW in text
                           and text.endswith("\n"))


def test_a_full_disk_leaves_the_list_as_it_was(deployment, disk):
    """Neither the new file nor another copy of the old one fits."""
    before = os.stat(deployment.domains)
    disk.room = {"etc/domains.txt": 50}
    r = _add(deployment)
    assert r["ok"] is False and "No space left" in r["error"]["en"]
    assert "unchanged" in r["error"]["en"]
    assert deployment.domains.read_text() == OLD
    after = os.stat(deployment.domains)
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino,
                                                 before.st_mtime_ns)
    assert [s["name"] for s in r["steps"]] == ["backup", "write"]
    assert _left(deployment) == []
    # The next change starts from the whole list.
    disk.room = {}
    assert _add(deployment)["ok"]
    assert deployment.domains.read_text().startswith(OLD)


def test_a_backup_that_does_not_fit_is_not_kept(deployment, disk):
    disk.room = {"backups/": 50}
    r = _add(deployment)
    assert r["ok"] is False and r["backup"] is None
    assert "nothing written" in r["error"]["en"]
    assert deployment.domains.read_text() == OLD
    assert os.listdir(deployment.backups) == []


def test_a_full_disk_does_not_keep_the_old_list_away(deployment, disk):
    """The update script filled the disk, and failed for it."""
    real = dom._run

    def script(cmd, timeout):
        disk.room = {"etc/domains.txt": 50, "backups/": 50}
        return real(cmd, timeout)
    deployment.update_script.write_text("#!/bin/sh\nexit 3\n")
    before = os.stat(deployment.domains)
    dom._run, keep = script, dom._run
    try:
        r = _add(deployment)
    finally:
        dom._run = keep
    assert r["steps"][-1]["name"] == "restore-backup" and r["steps"][-1]["ok"]
    assert deployment.domains.read_text() == OLD
    assert os.stat(deployment.domains).st_mtime_ns == before.st_mtime_ns
    assert _left(deployment) == []


@pytest.fixture
def no_links(monkeypatch):
    """A disk where a file has one name only: then a restore needs space."""
    def link(a, b):
        raise OSError(errno.EPERM, "Operation not permitted")
    monkeypatch.setattr(dom.os, "link", link)


def test_the_old_list_that_cannot_be_put_back_is_said(deployment, disk,
                                                      no_links):
    """Another program filled the disk after the new list was written, and
    the update script failed."""
    ran = deployment.root / "ran"
    deployment.update_script.write_text(f"#!/bin/sh\necho x >>{ran}\nexit 3\n")
    real = dom._run

    def script(cmd, timeout):
        disk.room = {"etc/domains.txt": 50}
        return real(cmd, timeout)
    dom._run, keep = script, dom._run
    try:
        r = _add(deployment)
    finally:
        dom._run = keep
    assert r["ok"] is False and r["not_restored"] is True
    text = deployment.domains.read_text()
    assert text.startswith(OLD) and NEW in text         # the new one, whole
    for lang, words in (("en", "could NOT be put back"),
                        ("fa", "لیست قبلی برنگشت")):
        assert words in r["error"][lang]
        assert "exited 3" in r["error"][lang] or "۳" in r["error"][
            lang] or "3" in r["error"][lang]
        assert os.path.basename(r["backup"]) in r["error"][lang]
    assert r["steps"][-1] == {"name": "restore-backup", "ok": False,
                              "detail": str(FULL)}
    assert pathlib.Path(r["backup"]).read_text() == OLD
    assert _left(deployment) == []
    # Not generated once more: it would only fail again.
    assert ran.read_text() == "x\n"


@pytest.mark.parametrize("links", [True, False])
def test_the_old_list_comes_back_as_it_was(deployment, tmp_path, links,
                                           request):
    """A link stays one; the mode and the time are those of before, so the
    services are not said to run with an older list than the file's."""
    if not links:
        request.getfixturevalue("no_links")
    real = tmp_path / "elsewhere" / "list"
    real.parent.mkdir()
    real.write_text(OLD)
    real.chmod(0o640)
    os.utime(real, (1_700_000_000, 1_700_000_000))
    deployment.domains.unlink()
    deployment.domains.symlink_to(real)
    deployment.update_script.write_text("#!/bin/sh\nexit 3\n")
    r = _add(deployment)
    assert r["steps"][-1]["name"] == "restore-backup" and r["steps"][-1]["ok"]
    assert deployment.domains.is_symlink()
    st = os.stat(real)
    assert real.read_text() == OLD
    assert st.st_mode & 0o7777 == 0o640 and st.st_mtime == 1_700_000_000
    # Nothing half made, only the mark for a service that the script took down.
    assert sorted(os.listdir(real.parent)) == [
        ".list.dash.lock", ".list.dash.unread", "list"]


def test_the_owner_of_the_list_is_kept(deployment, monkeypatch, no_links):
    """Of both writes: the new list and the old one that comes back."""
    asked = []
    monkeypatch.setattr(dom.os, "chown", lambda p, u, g: asked.append((u, g)))
    st = os.stat(deployment.domains)
    deployment.update_script.write_text("#!/bin/sh\nexit 3\n")
    _add(deployment)
    assert asked == [(st.st_uid, st.st_gid)] * 2


class Ended(BaseException):
    """The process is gone: nothing after it runs, no clean-up either."""


@pytest.mark.parametrize("script, links", [(0, True), (3, True), (3, False)])
def test_an_end_between_any_two_steps_leaves_a_whole_list(
        deployment, monkeypatch, script, links, request):
    if not links:
        request.getfixturevalue("no_links")
    deployment.update_script.write_text(f"#!/bin/sh\nexit {script}\n")
    at = {"left": 0}
    paused = []

    def step(real, half=None):
        def call(*a, **k):
            if paused:
                return real(*a, **k)
            if at["left"] <= 0:
                if half and at["left"] == 0:
                    half(*a)
                at["left"] = -1
                raise Ended
            at["left"] -= 1
            return real(*a, **k)
        return call

    def half_copy(src, dst):
        """It ended in the middle of copying."""
        data = pathlib.Path(src).read_bytes()
        pathlib.Path(dst).write_bytes(data[:len(data) // 2])
    reals = {n: getattr(os, n) for n in ("replace", "fsync", "chmod", "utime",
                                         "unlink", "fstat", "link")}
    for n, real in reals.items():
        monkeypatch.setattr(dom.os, n, step(real))
    monkeypatch.setattr(dom.shutil, "copy2", step(shutil.copy2, half_copy))
    monkeypatch.setattr(dom, "open", step(builtins.open), raising=False)
    monkeypatch.setattr(dom, "_run", step(dom._run))
    ends = 0
    paused.append(1)
    for n in range(1, 60):
        for d in (deployment.domains.parent, deployment.backups):
            for f in os.listdir(d):
                if ".tmp" in f or ".old" in f or f.startswith("domains.txt."):
                    (d / f).unlink()
        deployment.domains.write_text(OLD)
        plan = dom.build_add_plan(str(deployment.domains), NEW, [])
        paused.clear()
        at["left"] = n
        try:
            dom.apply_plan(plan, str(deployment.domains),
                           str(deployment.backups),
                           str(deployment.update_script), [])
        except Ended:
            ends += 1
        done = at["left"] >= 0
        paused.append(1)
        assert _whole(deployment), f"cut short at step {n}"
        for b in dom.list_backups(str(deployment.backups)):
            assert pathlib.Path(b["path"]).read_text() == OLD, n
        # What such an end leaves is gone after the next start.
        dom.tidy(str(deployment.domains), str(deployment.backups))
        assert _left(deployment) == []
        if done:
            break
    assert done and ends > 8


def test_the_start_clears_what_a_cut_off_write_left(cfg, deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    left = [deployment.domains.parent / "domains.txt.dash.tmp",
            deployment.domains.parent / "domains.txt.dash.old",
            deployment.backups / ".domains.txt.backup.tmp"]
    for f in left:
        f.write_text("host0.exam")
    with TestClient(create_app(cfg)):
        assert not any(f.exists() for f in left)


# --------------------------------------------------------------------------
# the other server's half: received through the signed API
# --------------------------------------------------------------------------

def _receive(deployment, units=()):
    new = (OLD + NEW + "\n").encode()
    return dom.apply_from_peer(
        new, hashlib.sha256(OLD.encode()).hexdigest(),
        str(deployment.domains), str(deployment.backups),
        str(deployment.update_script), units)


def test_a_received_list_that_does_not_fit_changes_nothing(deployment, disk):
    disk.room = {"etc/domains.txt": 50}
    r = _receive(deployment)
    assert r["ok"] is False and r["state"] == "unchanged"
    assert deployment.domains.read_text() == OLD
    assert _left(deployment) == []


@pytest.mark.parametrize("what", ["script", "restart"])
def test_the_sender_hears_that_the_old_list_is_not_back(
        deployment, disk, monkeypatch, no_links, what):
    """It would take the two for the same otherwise."""
    def run(cmd, timeout):
        disk.room = {"etc/domains.txt": 50}
        failed = (cmd[0] == "systemctl") == (what == "restart")
        return (1, "no") if failed else (0, "")
    monkeypatch.setattr(dom, "_run", run)
    r = _receive(deployment, ["sniproxy"])
    assert r["ok"] is False and r["state"] == "changed"
    assert not r.get("rolled_back")
    assert "could NOT be put back" in r["error"]["en"]
    assert ".." not in r["error"]["en"].replace("...", "")
    if what == "restart":
        assert "Did not start, so probably not running: sniproxy" in r[
            "error"]["en"]
    assert deployment.domains.read_text() == OLD + NEW + "\n"


# --------------------------------------------------------------------------
# ...and over SSH, where the script runs in the other server's shell
# --------------------------------------------------------------------------

@pytest.fixture(params=["dash", "bash"])
def there(request, tmp_path, monkeypatch):
    """The other server, whose `cp` runs out of space: it writes the half
    and fails, from the call whose number is in the file `full` on."""
    shell = shutil.which(request.param)
    if shell is None:
        pytest.skip(f"no {request.param} here")
    cp = shutil.which("cp")
    bin_, etc = tmp_path / "bin", tmp_path / "there"
    bin_.mkdir()
    etc.mkdir()
    (bin_ / "sh").symlink_to(shell)
    full, calls = tmp_path / "full", tmp_path / "calls"
    calls.write_text("")

    def script(path, body):
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)
    script(bin_ / "systemctl", "exit 0")
    script(bin_ / "cp", f"""echo x >> {calls}
if [ "$(wc -l < {calls})" -lt "$(cat {full})" ]; then exec {cp} "$@"; fi
for last; do src=$dst; dst=$last; done
head -c 100 "$src" > "$dst"
echo "cp: No space left on device" >&2; exit 1""")
    script(etc / "update.sh", "exit 3")
    # A disk where a file has one name only (see no_links).
    script(bin_ / "ln", "exit 1")
    (etc / "domains.txt").write_text(OLD)
    (etc / "domains.txt").chmod(0o640)
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(peer.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(peer, "ssh_command", lambda *a: ["sh", "-c", a[-1]])

    def send(at: int) -> dict:
        full.write_text(str(at))
        return peer.apply_remote(
            "192.0.2.2", "root", 22, "", 8, str(etc / "domains.txt"),
            str(etc / "backups"), str(etc / "update.sh"), ["sniproxy"],
            OLD + NEW + "\n", hashlib.sha256(OLD.encode()).hexdigest())
    send.etc, send.bin = etc, bin_
    return send


def test_over_ssh_half_a_backup_is_not_kept(there):
    r = there(1)
    assert r["ok"] is False and r["state"] == "unchanged"
    assert (there.etc / "domains.txt").read_text() == OLD
    assert os.listdir(there.etc / "backups") == []


def test_over_ssh_a_list_that_cannot_be_put_back_stays_whole(there):
    r = there(2)
    assert (there.etc / "domains.txt").read_text() == OLD + NEW + "\n"
    assert r["ok"] is False and r["state"] == "changed"
    assert "could not put its old list back" in r["error"]
    assert pathlib.Path(r["backup"]).read_text() == OLD
    assert not [f for f in os.listdir(there.etc) if f.endswith(".tmp")]


def test_over_ssh_the_old_list_comes_back_whole(there):
    r = there(99)
    assert r["state"] == "unchanged" and "rolled its own" in r["error"]
    f = there.etc / "domains.txt"
    assert f.read_text() == OLD and f.stat().st_mode & 0o7777 == 0o640
    assert sorted(os.listdir(there.etc)) == [
        ".domains.txt.dash.lock", ".domains.txt.dash.unread", "backups",
        "domains.txt", "update.sh"]


def test_over_ssh_the_list_is_said_that_stays_after_a_failed_restart(there):
    """The new one on the disk, and it could not be taken back."""
    (there.etc / "update.sh").write_text("#!/bin/sh\nexit 0\n")
    (there.bin / "systemctl").write_text("#!/bin/sh\nexit 1\n")
    r = there(2)
    assert (there.etc / "domains.txt").read_text() == OLD + NEW + "\n"
    assert r["ok"] is False and r["state"] == "changed"
    assert not r.get("rolled_back")
    for words in ("restart sniproxy failed", "could NOT be put back",
                  "The new list is still in place", "not running: sniproxy",
                  os.path.basename(r["backup"])):
        assert words in r["error"]["en"], words


def test_over_ssh_a_full_disk_does_not_keep_the_old_list_away(there):
    (there.bin / "ln").unlink()
    r = there(2)                        # the backup fits, nothing after it
    assert r["state"] == "unchanged" and "rolled its own" in r["error"]
    f = there.etc / "domains.txt"
    assert f.read_text() == OLD and f.stat().st_mode & 0o7777 == 0o640
    assert not [n for n in os.listdir(there.etc) if n.endswith(".old")]


# --------------------------------------------------------------------------
# config.ini is written the same way
# --------------------------------------------------------------------------

def test_a_config_that_does_not_load_is_never_cut_short(deployment,
                                                       monkeypatch):
    """The new one does not load and the old one does not fit any more."""
    path = deployment.config
    before = pathlib.Path(path).read_text()
    disk = Disk(monkeypatch, settings)
    real = settings.load

    def load(p):
        disk.room = {"config.ini": 50}
        return real(p)
    monkeypatch.setattr(settings, "load", load)
    with pytest.raises(settings.SettingsError) as exc:
        settings.write(path, [("server", "port", "none")])
    assert "could NOT be put back" in exc.value.msg["en"]
    now = pathlib.Path(path).read_text()
    assert now == before.replace("port = 19443", "port = none")
    [copy] = settings.backups(path)
    assert copy in exc.value.msg["en"] and copy in exc.value.msg["fa"]
    assert pathlib.Path(copy).read_text() == before
    assert not [f for f in os.listdir(os.path.dirname(path))
                if f.endswith(".tmp")]


def test_a_config_that_does_not_load_comes_back(deployment):
    path = pathlib.Path(deployment.config)
    before = path.read_bytes()
    with pytest.raises(settings.SettingsError) as exc:
        settings.write(str(path), [("server", "port", "none")])
    assert "old ones are back" in exc.value.msg["en"]
    assert path.read_bytes() == before
    assert path.stat().st_mode & 0o7777 == 0o600


def test_half_a_copy_of_the_config_is_not_kept(deployment, monkeypatch):
    path = deployment.config
    before = pathlib.Path(path).read_text()
    Disk(monkeypatch, settings).room = {".bak": 50}
    with pytest.raises(OSError):
        settings.write(path, [("server", "port", "19444")])
    assert settings.backups(path) == []
    assert pathlib.Path(path).read_text() == before
