"""Taking the last change back: only that one, and only while the list is
still, to the byte, what it had written."""

from __future__ import annotations

import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from smartdns_dash import i18n
from smartdns_dash.sources import domains as dom
from smartdns_dash.sources import peer

NEW = "dl.newgame.net"


@pytest.fixture
def panel(client, deployment, monkeypatch):
    state = client.app.state.dash
    state.cfg.restart = ["sniproxy", "dnsdist"]
    ran: list[str] = []
    monkeypatch.setattr(dom, "_run", lambda cmd, t: ran.append(
        cmd[-1] if cmd[0] == "systemctl" else "update") or (0, ""))

    def post(path, **body):
        return client.post(path, headers=client.h, json=body)

    def preview(action, **body):
        return post("/api/domains/preview", action=action, **body).json()

    def apply(p, both=False):
        return post("/api/domains/apply" + "-both" * both, token=p["token"],
                    confirm=p["target"]).json()

    def change(action="add", **body):
        r = apply(preview(action, **(body or {"domain": NEW})))
        assert r["ok"], r
        return r
    return SimpleNamespace(
        post=post, preview=preview, apply=apply, change=change, ran=ran,
        last=lambda: client.get("/api/domains/last-change").json(),
        list=deployment.domains, state=state, backups=deployment.backups,
        client=client)


def test_nothing_was_changed_yet(panel):
    assert panel.last() == {"change": None, "can": False, "diff": "",
                            "why": i18n.UNDO_NONE, "names_same": False}
    p = panel.preview("undo")
    assert (p["ok"], p["blockers"]) == (False, [i18n.UNDO_NONE])


def test_the_last_change_goes_back_to_the_byte_and_can_come_again(panel):
    was = panel.list.read_bytes()
    r = panel.change()
    assert "wrote" not in r
    now = panel.list.read_bytes()
    last = panel.last()
    assert last["can"] is True and last["why"] is None
    c = last["change"]
    assert (c["action"], c["target"], c["by"], c["both"], c["of"]) == (
        "add", NEW, "admin", False, "")
    assert f"+{NEW}" in last["diff"]
    p = panel.preview("undo")
    assert p["ok"] and p["target"] == NEW and p["names_same"] is False
    assert f"-{NEW}" in p["diff"]
    assert f"Takes back: Add, {NEW}, by admin" in p["notes"][0]["en"]
    assert f"افزودن، \u2066{NEW}\u2069" in p["notes"][0]["fa"]
    # The word is typed, and a wrong one writes nothing.
    assert panel.post("/api/domains/apply", token=p["token"],
                      confirm="undo").status_code == 400
    assert panel.list.read_bytes() == now
    del panel.ran[:]
    r = panel.apply(p)
    assert r["ok"] and panel.list.read_bytes() == was
    assert panel.ran == ["update", "sniproxy", "dnsdist"]
    with open(r["backup"], "rb") as fh:
        assert fh.read() == now
    row = panel.state.store.audit_log()[0]
    assert (row["action"], row["target"], row["detail"]) == (
        "undo", NEW, "undone: add by admin")
    # Itself the last change now, and so it can be taken back.
    c = panel.last()["change"]
    assert (c["action"], c["of"], c["target"]) == ("undo", "add", NEW)
    assert panel.apply(panel.preview("undo"))["ok"]
    assert panel.list.read_bytes() == now
    assert panel.last()["change"]["of"] == "undo"


def test_nothing_restarts_if_the_names_stay_the_same(panel):
    os.utime(panel.list, (1000, 1000))
    was = panel.list.read_bytes()
    first = dom.parse(str(panel.list)).entries[0].suffix
    panel.change("move", names=[first], group="fresh")
    assert panel.last()["names_same"] is True
    p = panel.preview("undo")
    assert p["names_same"] is True
    r = panel.apply(p)
    assert r["ok"] and r["names_same"] and panel.ran == []
    assert panel.list.read_bytes() == was
    assert os.stat(panel.list).st_mtime == 1000
    # The history says so too, after what was undone.
    assert panel.state.store.audit_log()[0]["detail"] == (
        "undone: move by admin | " + i18n.NAMES_SAME["en"])


def test_a_later_edit_is_never_overwritten(panel):
    panel.change()
    p = panel.preview("undo")
    with open(panel.list, "ab") as fh:
        fh.write(b"# mine\n")
    edited = panel.list.read_bytes()
    # Neither with the preview of before...
    r = panel.apply(p)
    assert r["ok"] is False and r["error"] == i18n.file_changed()
    # ...nor with a new one.
    last = panel.last()
    assert (last["can"], last["why"], last["diff"]) == (
        False, i18n.UNDO_CHANGED_SINCE, "")
    assert last["change"]["target"] == NEW          # it is still told
    p = panel.preview("undo")
    assert (p["ok"], p["blockers"]) == (False, [i18n.UNDO_CHANGED_SINCE])
    assert "Backups" in i18n.UNDO_CHANGED_SINCE["en"]
    assert panel.list.read_bytes() == edited


@pytest.mark.parametrize("damage", ["gone", "other"])
def test_not_without_the_backup_as_it_was(panel, damage):
    r = panel.change()
    if damage == "gone":
        os.unlink(r["backup"])
    else:
        with open(r["backup"], "ab") as fh:
            fh.write(b"x.example\n")
    last = panel.last()
    assert last["can"] is False and "is gone or is not" in last["why"]["en"]
    assert panel.preview("undo")["ok"] is False


def test_a_list_is_not_emptied(panel):
    panel.list.write_text("")
    panel.change()
    assert panel.last()["why"] == i18n.UNDO_EMPTY
    assert panel.preview("undo")["blockers"] == [i18n.UNDO_EMPTY]


def test_every_change_of_the_list_has_words():
    for action in (*dom.LOCAL_ACTIONS, "sync", "restore"):
        said = i18n.undo_what(action, "x", "ann", 0)
        assert f": {action}," not in said["en"], action


def test_a_change_that_was_rolled_back_is_not_the_last_one(
        panel, monkeypatch):
    panel.change()
    monkeypatch.setattr(dom, "_run", lambda cmd, t: (
        (1, "no") if cmd[0] == "systemctl" else (0, "")))
    r = panel.apply(panel.preview("add", domain="b.example.net"))
    assert r["ok"] is False and r["rolled_back"]
    assert panel.last()["change"]["target"] == NEW
    assert panel.last()["can"] is True


def test_nor_is_activating_again(panel):
    panel.change()
    os.utime(panel.list, None)
    was = panel.last()["change"]
    panel.state.record_change(
        {"action": "activate", "target": "activate-again", "ok": True,
         "error": None, "by": "admin", "backup": "/b/x"},
        {"ok": True, "backup": "/b/x", "steps": []}, "activate")
    assert panel.last()["change"] == was


def test_a_restored_backup_can_be_undone(panel):
    was = panel.list.read_bytes()
    b = panel.backups / "domains.txt.20260101-000000"
    b.write_text("a.example\n")
    p = panel.post("/api/backups/restore/preview", name=b.name).json()
    assert panel.post("/api/backups/restore", token=p["token"],
                      confirm=b.name).json()["ok"]
    c = panel.last()["change"]
    assert (c["action"], c["target"]) == ("restore", b.name)
    assert panel.apply(panel.preview("undo"))["ok"]
    assert panel.list.read_bytes() == was


def test_it_is_known_after_a_restart_and_only_root_may_read_it(panel):
    from smartdns_dash.lastchange import LastChange
    panel.change()
    path = panel.state.last_written.path
    assert os.stat(path).st_mode & 0o777 == 0o600
    cfg = panel.state.cfg
    assert LastChange(path).shown(cfg.domains, cfg.backup_dir)["can"] is True
    # Another list than the one it was made in, and a file that is no use.
    assert LastChange(path).shown(
        str(panel.backups / "x"), cfg.backup_dir)["change"] is None
    for bad in ("{", "[]", json.dumps({"ts": "x"})):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(bad)
        assert panel.last()["change"] is None


def test_the_viewer_neither_sees_nor_does_it(panel, viewer_client):
    for path in ("/api/domains/last-change", "/api/domains/suggestions"):
        assert viewer_client.get(path).status_code == 403


# --------------------------------------------------------------------------
# two servers
# --------------------------------------------------------------------------

@pytest.fixture
def pair(panel, monkeypatch):
    """The other server's list is `theirs`; what it is sent, it takes."""
    cfg = panel.state.cfg
    cfg.peer_enabled, cfg.peer_host = True, "192.0.2.2"
    cfg.peer_name = "DNS-B"
    panel.theirs = panel.list.read_text()
    monkeypatch.setattr(peer, "fetch_via_ssh", lambda *a, **k: panel.theirs)
    monkeypatch.setattr(peer, "test", lambda *a: {
        "ok": True, "ssh": True, "version": "1.11.0", "reason": None})

    def apply_remote(*a):
        content, old = a[-2], a[-1]
        if hashlib.sha256(panel.theirs.encode()).hexdigest() != old:
            return {"ok": False, "state": "unchanged", "differs": True,
                    "steps": []}
        panel.theirs = content
        return {"ok": True, "state": "changed", "differs": False, "steps": []}
    monkeypatch.setattr(peer, "apply_remote", apply_remote)
    return panel


def test_what_went_to_both_is_undone_on_both(pair):
    was = pair.list.read_text()
    assert pair.apply(pair.preview("add", domain=NEW), both=True)["ok"]
    assert pair.theirs == pair.list.read_text() != was
    assert pair.last()["change"]["both"] is True
    p = pair.preview("undo")
    assert p["both"] is True and i18n.undo_both("DNS-B") in p["warnings"]
    assert pair.apply(p, both=True)["ok"]
    assert pair.theirs == pair.list.read_text() == was
    c = pair.last()["change"]
    assert (c["action"], c["both"], c["of"]) == ("undo", True, "add")


def test_the_other_one_may_not_have_it_any_more(pair):
    """Its own half can have failed after this server took it."""
    pair.apply(pair.preview("add", domain=NEW), both=True)
    said = pair.preview("undo")["warnings"][0]
    assert "If DNS-B does not have it any more, undo it only here" \
        in said["en"]


def test_undone_here_only_it_is_said_before_and_after(pair):
    assert pair.apply(pair.preview("add", domain=NEW), both=True)["ok"]
    p = pair.preview("undo")
    assert "the two lists are different" in p["warnings"][0]["en"]
    r = pair.apply(p)
    assert r["ok"] and pair.theirs != pair.list.read_text()
    assert pair.last()["change"]["both"] is False


def test_not_on_both_if_the_other_list_is_another_one_by_now(pair):
    assert pair.apply(pair.preview("add", domain=NEW), both=True)["ok"]
    here = pair.list.read_text()
    pair.theirs += "# theirs\n"
    r = pair.apply(pair.preview("undo"), both=True)
    assert r["refused"] is True and r["error"] == i18n.MIRROR_FILES_DIFFER
    assert pair.list.read_text() == here and pair.theirs.endswith("theirs\n")


def test_what_only_this_server_got_is_not_undone_on_the_other(pair):
    """The other one never had the list from before it: it would lose names
    nobody took back there."""
    pair.change()
    pair.theirs = pair.list.read_text()         # made the same since
    p = pair.preview("undo")
    assert p["both"] is False
    assert i18n.undo_only_here("DNS-B") in p["warnings"]
    r = pair.post("/api/domains/apply-both", token=p["token"], confirm=NEW)
    assert r.status_code == 400
    assert NEW in pair.theirs and NEW in pair.list.read_text()
    assert pair.apply(p)["ok"], "the preview is still good for this one"
