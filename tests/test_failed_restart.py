"""A restart that fails with a new list: one rule, however the change came.

Made here, a backup put back, received through the signed API, or over SSH in
the script peer.REMOTE_APPLY. The old list comes back and the services are
restarted with it, once; if that fails too, the answer says which list is on
the disk, which one runs, and what to do. Every case runs all four ways and
has to end the same, to the word.
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import re
import time
from types import SimpleNamespace

import pytest

from smartdns_dash.sources import domains as dom
from smartdns_dash.sources import peer
from smartdns_dash.sources.sysinfo import STALE_TOLERANCE_S

UNITS = ["sniproxy", "dnsdist"]
OLD = "# ours\na.example\nb.example  # note\n"
NEW = "new.example.net"


@pytest.fixture
def world(deployment, tmp_path, monkeypatch):
    """`fails`: which calls do not work, as "update 2" or "restart dnsdist 1"
    (that one's first)."""
    bin_, log, fails = tmp_path / "fr-bin", tmp_path / "fr.log", tmp_path / "f"
    bin_.mkdir()
    log.write_text("")
    for path, word in ((bin_ / "systemctl", "$*"),
                       (deployment.update_script, "update")):
        path.write_text(f"""#!/bin/sh
echo "{word}" >> {log}
grep -qx "{word} $(grep -cx "{word}" {log})" {fails} && exit 1
exit 0
""")
        path.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(peer.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(peer, "ssh_command", lambda *a: ["sh", "-c", a[-1]])
    deployment.domains.write_text(OLD)
    os.utime(deployment.domains, (1000, 1000))
    d = str(deployment.domains)
    rest = (str(deployment.backups), str(deployment.update_script), UNITS)

    def local():
        return dom.apply_plan(dom.build_add_plan(d, NEW, []), d, *rest)

    def restore():
        b = deployment.backups / "domains.txt.20260101-000000"
        b.write_text(OLD + NEW + "\n")
        return dom.apply_restore_plan(
            dom.build_restore_plan(str(b), d, b.name), d, *rest)

    def api():
        return dom.apply_from_peer(
            (OLD + NEW + "\n").encode(),
            hashlib.sha256(OLD.encode()).hexdigest(), d, *rest)

    def ssh():
        return peer.apply_remote(
            "192.0.2.2", "root", 22, "", 8, d, *rest, OLD + NEW + "\n",
            hashlib.sha256(OLD.encode()).hexdigest())

    def run(way, *what):
        fails.write_text("".join(x + "\n" for x in what))
        r = {"local": local, "restore": restore, "api": api, "ssh": ssh}[way]()
        return SimpleNamespace(
            r=r, ran=log.read_text().split("\n")[:-1],
            last=os.stat(log).st_mtime,
            due=os.path.exists(dom.unread_path(d)))
    run.domains = pathlib.Path(d)
    return run


ways = pytest.mark.parametrize("way", ["local", "restore", "api", "ssh"])


def _back(world, got):
    """The old list, with its old time, and said to be that."""
    assert got.r["ok"] is False and got.r["rolled_back"] is True, got.r
    assert got.r.get("state", "unchanged") == "unchanged"
    assert world.domains.read_text() == OLD
    assert os.stat(world.domains).st_mtime == 1000
    assert not re.search("[a-zA-Z]{4,}", re.sub(
        "\u2066.*?\u2069", "", got.r["error"]["fa"])), got.r["error"]["fa"]


@ways
@pytest.mark.parametrize("failed", UNITS)
def test_the_old_list_and_the_services_with_it(world, way, failed):
    got = world(way, f"restart {failed} 1")
    _back(world, got)
    first = UNITS[:UNITS.index(failed) + 1]
    assert got.ran == ["update", *(f"restart {u}" for u in first),
                       "update", *(f"restart {u}" for u in UNITS)]
    assert got.due is False
    text = got.r["error"]["en"]
    assert f"systemctl restart {failed} failed with the new list" in text
    assert "restarted with it" in text and f"journalctl -u {failed}" in text


@ways
def test_a_service_that_starts_with_neither(world, way):
    got = world(way, "restart dnsdist 1", "restart dnsdist 2")
    _back(world, got)
    # Once, and never again by itself.
    assert got.ran == ["update", "restart sniproxy", "restart dnsdist"] * 2
    assert got.due is True
    for words in ("On the disk: the old list.",
                  "Running with the old list: sniproxy.",
                  "probably not running: dnsdist.", "with both lists",
                  "then run: systemctl restart dnsdist"):
        assert words in got.r["error"]["en"], words
    assert "new list: " not in got.r["error"]["en"]


@ways
def test_another_service_that_does_not_come_back(world, way):
    got = world(way, "restart dnsdist 1", "restart sniproxy 2")
    _back(world, got)
    assert got.due is True
    for words in ("Running with the old list: dnsdist.",
                  "probably not running: sniproxy.",
                  "journalctl -u sniproxy", "systemctl restart sniproxy"):
        assert words in got.r["error"]["en"], words
    assert "with both lists" not in got.r["error"]["en"]


@ways
@pytest.mark.parametrize("failed,runs", [
    ("dnsdist", "Running with the new list: sniproxy."),
    ("sniproxy", "Running with the old list: dnsdist.")])
def test_an_update_script_that_fails_with_the_old_list(
        world, way, failed, runs):
    """What it left is not to be trusted: what runs is not restarted with it,
    and only the one that may be down is tried."""
    got = world(way, f"restart {failed} 1", "update 2")
    _back(world, got)
    assert got.ran[-2:] == ["update", f"restart {failed}"]
    assert got.due is True
    # Also the one that was tried has yet to read a list that can be named.
    mark = os.stat(dom.unread_path(str(world.domains))).st_mtime
    assert mark > got.last + STALE_TOLERANCE_S
    for words in ("On the disk: the old list.", runs,
                  f"not known with which list: {failed}.",
                  "update.sh failed with the old list too",
                  "systemctl restart sniproxy dnsdist"):
        assert words in got.r["error"]["en"], words


@pytest.mark.parametrize("what", [
    ["restart sniproxy 1"], ["restart dnsdist 1", "restart dnsdist 2"],
    ["restart dnsdist 1", "update 2"]])
def test_every_way_says_the_same(world, what):
    said = []
    for way in ("local", "restore", "api", "ssh"):
        world.domains.write_text(OLD)
        os.utime(world.domains, (1000, 1000))
        world.domains.parent.parent.joinpath("fr.log").write_text("")
        said.append(world(way, *what).r["error"])
    assert said[1:] == said[:1] * 3


@ways
@pytest.mark.parametrize("again", [[], ["update 2"]])
def test_a_failed_script_leaves_a_mark_for_who_is_down(world, way, again):
    """It may have stopped a service. The mark is older than any start, so
    who runs is not called behind."""
    got = world(way, "update 1", *again)
    assert got.r["ok"] is False and got.ran == ["update", "update"]
    assert got.due is True
    assert os.stat(dom.unread_path(str(world.domains))).st_mtime < 1


# --------------------------------------------------------------------------
# what happens meanwhile (1.20.1)
# --------------------------------------------------------------------------

def _where(deployment) -> tuple[str, str, str]:
    return (str(deployment.domains), str(deployment.backups),
            str(deployment.update_script))


@pytest.mark.parametrize("way", ["local", "ssh"])
@pytest.mark.parametrize("fail", ["script", "unit"])
def test_an_edit_by_hand_during_a_change_that_fails_is_kept(
        deployment, tmp_path, monkeypatch, fail, way):
    d, b, s = _where(deployment)
    flag, bin_ = tmp_path / "once", tmp_path / "x"
    bin_.mkdir()
    once = (f"[ -e {flag} ] && exit 0; touch {flag}\n"
            f"printf 'byhand.example.org\\n' >> {d}\nexit 1\n")
    deployment.update_script.write_text(
        "#!/bin/sh\n" + (once if fail == "script" else "exit 0\n"))
    (bin_ / "systemctl").write_text("#!/bin/sh\n" + once)
    (bin_ / "systemctl").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_}:{os.environ['PATH']}")
    old = deployment.domains.read_text()
    if way == "ssh":
        monkeypatch.setattr(peer.shutil, "which", lambda n: "/usr/bin/" + n)
        monkeypatch.setattr(peer, "ssh_command",
                            lambda *a: ["sh", "-c", a[-1]])
        r = peer.apply_remote(
            "192.0.2.2", "root", 22, "", 8, d, b, s, ["sniproxy"],
            old + NEW + "\n", hashlib.sha256(old.encode()).hexdigest())
    else:
        r = dom.apply_plan(dom.build_add_plan(d, NEW, []), d, b, s,
                           ["sniproxy"])
    assert not r["ok"] and deployment.domains.read_text() == old
    kept = [p for p in deployment.backups.iterdir()
            if "byhand.example.org" in p.read_text()]
    assert len(kept) == 1 and kept[0].name in r["error"]["en"]
    assert kept[0].name in [x["name"] for x in dom.list_backups(b)]


def test_a_script_that_takes_too_long_leaves_nobody_behind(
        deployment, tmp_path):
    """What it has started would write the table of the refused list over the
    one of the list that is back."""
    d, b, s = _where(deployment)
    late, flag = tmp_path / "late", tmp_path / "once"
    deployment.update_script.write_text(
        f"#!/bin/sh\n[ -e {flag} ] && exit 0; touch {flag}\n"
        f"(sleep 2; cp {d} {late}) &\nwait\n")
    r = dom.apply_plan(dom.build_add_plan(d, NEW, []), d, b, s, [],
                       timeout=1)
    assert not r["ok"] and NEW not in deployment.domains.read_text()
    time.sleep(1.6)
    assert not late.exists()
