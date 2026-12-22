"""Putting a backup back goes the way of every other change: a preview of
what it changes in the list as it is now, a single-use plan for this route,
the list checked against the preview, the backup's name typed, the write
lock, a backup of the list first, and the restart."""

from __future__ import annotations

import os
import time

from smartdns_dash import i18n
from smartdns_dash.sources import domains as dom

OLD = "sg.msdkfaas.com\nold.example.net\n"
NAME = "domains.txt.20260101-000000"


def _backup(deployment, text=OLD, name=NAME):
    (deployment.backups / name).write_text(text)
    return name


def _preview(client, name=NAME):
    r = client.post("/api/backups/restore/preview", headers=client.h,
                    json={"name": name})
    assert r.status_code == 200, r.text
    return r.json()


def _restore(client, token, confirm=NAME):
    return client.post("/api/backups/restore", headers=client.h,
                       json={"token": token, "confirm": confirm})


def _audit(client, action):
    return client.get("/api/audit", params={"action": action}).json()[
        "entries"]


def test_a_restore_is_previewed_then_applied_with_the_backups_name(
        client, deployment):
    _backup(deployment)
    before = deployment.domains.read_text()
    p = _preview(client)
    assert p["ok"] and p["target"] == NAME and p["token"]
    assert "+old.example.net" in p["diff"] and "-codmwest.com" in p["diff"]
    assert deployment.domains.read_text() == before     # nothing yet
    r = _restore(client, p["token"]).json()
    assert r["ok"], r
    assert deployment.domains.read_text() == OLD
    steps = [s["name"] for s in r["steps"]]
    assert steps[:3] == ["backup-current", "write", "update-script"]
    # The list as it was is kept first.
    with open(r["backup"]) as fh:
        assert fh.read() == before
    [row] = _audit(client, "restore")
    assert (row["outcome"], row["target"]) == ("applied", NAME)
    assert "+old.example.net" in row["diff"]
    # Single use.
    again = _restore(client, p["token"])
    assert again.status_code == 400
    assert again.json()["detail"] == i18n.PLAN_EXPIRED


def test_a_wrong_word_is_refused_and_the_preview_kept(client, deployment):
    _backup(deployment)
    p = _preview(client)
    for word in ("RESTORE", "domains.txt", ""):
        r = _restore(client, p["token"], word)
        assert r.status_code == 400
        assert r.json()["detail"] == i18n.type_to_confirm(NAME)
    assert deployment.domains.read_text() != OLD
    assert _restore(client, p["token"]).json()["ok"]
    got = [(e["outcome"], e["target"]) for e in _audit(client, "restore")]
    assert got == [("applied", NAME)] + [("refused", NAME)] * 3


def test_a_stale_preview_is_refused(client, deployment):
    _backup(deployment)
    p = _preview(client)
    deployment.domains.write_text(deployment.domains.read_text()
                                  + "new.example.org\n")
    now = deployment.domains.read_text()
    r = _restore(client, p["token"]).json()
    assert not r["ok"] and r["error"] == i18n.file_changed()
    assert deployment.domains.read_text() == now
    # Only touched: the same bytes, another time.
    p = _preview(client)
    st = os.stat(deployment.domains)
    os.utime(deployment.domains, (st.st_atime, st.st_mtime + 5))
    r = _restore(client, p["token"]).json()
    assert not r["ok"] and r["error"] == i18n.file_changed()
    assert deployment.domains.read_text() == now
    got = [e["outcome"] for e in _audit(client, "restore")]
    assert got == ["refused", "refused"]


def test_a_plan_of_another_route_is_refused_and_kept_for_its_own(
        client, deployment):
    _backup(deployment)
    add = client.post("/api/domains/preview", headers=client.h, json={
        "action": "add", "domain": "dl.newgame.net"}).json()
    r = _restore(client, add["token"], "dl.newgame.net")
    assert r.status_code == 400
    assert r.json()["detail"] == i18n.PLAN_OTHER_ROUTE
    restore = _preview(client)
    r = client.post("/api/domains/apply", headers=client.h, json={
        "token": restore["token"], "confirm": NAME})
    assert r.status_code == 400
    assert r.json()["detail"] == i18n.PLAN_OTHER_ROUTE
    r = client.post("/api/peer/sync/apply", headers=client.h, json={
        "token": restore["token"], "confirm": NAME})
    assert r.status_code == 400
    # Each still works where it belongs.
    assert _restore(client, restore["token"]).json()["ok"]
    r = client.post("/api/domains/apply", headers=client.h, json={
        "token": add["token"], "confirm": "dl.newgame.net"}).json()
    assert not r["ok"] and r["error"] == i18n.file_changed()


def test_a_backup_that_would_empty_the_list_is_refused(client, deployment):
    name = _backup(deployment, "\n  \n", "domains.txt.20260101-000001")
    p = _preview(client, name)
    assert not p["ok"] and p["blockers"] == [i18n.RESTORE_EMPTY]
    r = _restore(client, p["token"], name)
    assert r.status_code == 400 and r.json()["detail"] == i18n.PLAN_EXPIRED
    [row] = _audit(client, "preview:restore")
    assert row["outcome"] == "refused" and "empty" in row["detail"]
    # And the write itself refuses it, whatever plan it is handed.
    _backup(deployment)
    plan = dom.build_restore_plan(str(deployment.backups / NAME),
                                  str(deployment.domains), NAME)
    plan.rendered = ""
    got = dom.apply_restore_plan(plan, str(deployment.domains),
                                 str(deployment.backups),
                                 str(deployment.update_script), [])
    assert not got["ok"] and got["error"] == i18n.RESTORE_EMPTY
    assert deployment.domains.read_text().strip()


def test_the_same_list_needs_no_restore(client, deployment):
    _backup(deployment, deployment.domains.read_text())
    p = _preview(client)
    assert not p["ok"] and p["blockers"] == [i18n.RESTORE_SAME]


def test_the_read_only_account_cannot_prepare_a_restore(viewer_client,
                                                        deployment):
    _backup(deployment)
    r = viewer_client.post("/api/backups/restore/preview",
                           headers=viewer_client.h, json={"name": NAME})
    assert r.status_code == 403


# --------------------------------------------------------------------------
# when a backup was made (1.9.6)
# --------------------------------------------------------------------------

def _local(text):
    return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))


def test_a_backup_says_when_it_was_made_and_the_last_one_is_first(
        client, deployment):
    """By its name, in every form there is: the file's own time is the
    list's, which a backup keeps."""
    made = {
        "domains.txt.20261220-161225": "2026-12-20 16:12:25",
        "domains.txt.20261220-161225.1": "2026-12-20 16:12:25",
        "domains.txt.20261220-161225.2.peer": "2026-12-20 16:12:25",
        "domains.txt.20261220-161224.sync": "2026-12-20 16:12:24",
        "domains.txt.20261219-090000.peer": "2026-12-19 09:00:00",
        "domains.txt.before-sync.20261201-101112": "2026-12-01 10:11:12",
        "domains.txt.2026-11-23-1448": "2026-11-23 14:48:00",
        "domains.txt.before-sync.2026-11-22-0905": "2026-11-22 09:05:00",
    }
    # No time in the name, or none there is: the file's own.
    own = {"domains.txt.bak": "2026-12-05 08:00:00",
           "domains.txt.20261340-996199": "2026-12-04 08:00:00",
           "domains.txt.20261203": "2026-12-03 08:00:00"}
    listed = _local("2026-12-19 14:49:02")      # the list's last change
    for name in made:
        (deployment.backups / name).write_text("a.example.com\n")
        os.utime(deployment.backups / name, (listed, listed))
    for name, at in own.items():
        (deployment.backups / name).write_text("a.example.com\n")
        os.utime(deployment.backups / name, (_local(at), _local(at)))
    got = client.get("/api/backups").json()["backups"]
    assert {b["name"]: (b["at"], b["at_from"], b["mtime"]) for b in got} == {
        **{n: (_local(at), "name", listed) for n, at in made.items()},
        **{n: (_local(at), "file", _local(at)) for n, at in own.items()}}
    assert [b["name"] for b in got] == [
        "domains.txt.20261220-161225.2.peer", "domains.txt.20261220-161225.1",
        "domains.txt.20261220-161225", "domains.txt.20261220-161224.sync",
        "domains.txt.20261219-090000.peer", "domains.txt.bak",
        "domains.txt.20261340-996199", "domains.txt.20261203",
        "domains.txt.before-sync.20261201-101112",
        "domains.txt.2026-11-23-1448",
        "domains.txt.before-sync.2026-11-22-0905"]


def test_the_backup_of_a_change_is_the_first_of_the_list(deployment):
    """Also when the list was last changed long before an older backup was
    taken."""
    old = deployment.backups / "domains.txt.20260101-000000"
    old.write_text("a.example.com\n")
    long_ago = time.time() - 90 * 86400
    os.utime(deployment.domains, (long_ago, long_ago))
    before = time.time() - 2
    new = dom.backup(str(deployment.domains), str(deployment.backups))
    first, second = dom.list_backups(str(deployment.backups))
    assert (first["path"], second["path"]) == (new, str(old))
    assert before <= first["at"] <= time.time()
    assert abs(first["mtime"] - long_ago) < 2
