"""The guarded write path.

Adding a domain means "route this through the proxy", and for a service already
reachable directly that is a regression. Three real outages during development
came from speculative additions. So every guard here is load-bearing, and each
one gets a test.
"""

from __future__ import annotations

import os
import time

import pytest

from smartdns_dash.sources import domains as dom

OBSERVED = [
    "west-gvoice.codmwest.com",
    "west-tdm.codmwest.com",
    "a.newgame.net",
    "b.newgame.net",
    "voice.newgame.net",
]


def _en(msgs):
    return " ".join(m["en"] for m in msgs)


# --------------------------------------------------------------------------
# refusals
# --------------------------------------------------------------------------

def test_refuses_entry_already_covered_by_a_suffix(deployment):
    p = dom.build_add_plan(str(deployment.domains), "sub.codmwest.com", OBSERVED)
    assert p.ok is False
    assert p.covered_by == "codmwest.com"
    assert "codmwest.com" in _en(p.blockers)
    assert "fa" in p.blockers[0]


def test_refuses_exact_duplicate(deployment):
    p = dom.build_add_plan(str(deployment.domains), "sg.msdkfaas.com", OBSERVED)
    assert p.ok is False
    assert "already listed" in _en(p.blockers)


def test_refuses_non_hostnames(deployment):
    for bad in ["https://x.com/path", "x.com:443", "nodot", ""]:
        p = dom.build_add_plan(str(deployment.domains), bad, OBSERVED)
        assert p.ok is False, bad


def test_refuses_when_the_file_is_unreadable(tmp_path):
    p = dom.build_add_plan(str(tmp_path / "nope.txt"), "a.example.com")
    assert p.ok is False
    assert p.blockers


# --------------------------------------------------------------------------
# warnings
# --------------------------------------------------------------------------

def test_bare_root_warns_and_lists_observed_subdomains(deployment):
    p = dom.build_add_plan(str(deployment.domains), "newgame.net", OBSERVED)
    assert p.ok is True                      # allowed, but loudly
    text = _en(p.warnings)
    assert "bare root" in text
    assert "voice.newgame.net" in text       # what it would silently capture
    assert p.observed_subdomains == ["a.newgame.net", "b.newgame.net",
                                     "voice.newgame.net"]
    assert any("fa" in w for w in p.warnings)


def test_bare_root_with_nothing_observed_says_so(deployment):
    p = dom.build_add_plan(str(deployment.domains), "unseen.net", [])
    assert p.ok is True
    assert "cannot see what you are about to capture" in _en(p.warnings)


def test_warns_when_the_new_suffix_subsumes_existing_entries(deployment):
    deployment.domains.write_text("a.deep.example.org\nb.deep.example.org\n")
    p = dom.build_add_plan(str(deployment.domains), "deep.example.org", [])
    assert p.ok is True
    assert p.would_capture == ["a.deep.example.org", "b.deep.example.org"]
    assert "subsume" in _en(p.warnings)


def test_good_fqdn_has_no_warnings_but_still_carries_the_notes(deployment):
    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", OBSERVED)
    assert p.ok is True
    assert p.warnings == []
    text = _en(p.notes)
    assert "SNI" in text                       # the TCP/SNI-only caveat
    assert "real failure" in text              # do not add speculatively
    assert "other server" in text              # keep the pair in sync


# --------------------------------------------------------------------------
# apply
# --------------------------------------------------------------------------

def test_apply_backs_up_writes_and_regenerates(deployment):
    before = deployment.domains.read_text()
    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", OBSERVED,
                           comment="observed unproxied")
    r = dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                       str(deployment.update_script), [])
    assert r["ok"] is True
    steps = {s["name"]: s["ok"] for s in r["steps"]}
    assert steps["backup"] and steps["write"] and steps["update-script"]

    after = deployment.domains.read_text()
    assert "dl.newgame.net" in after
    assert "observed unproxied" in after      # the reason is recorded in-file
    backups = list(deployment.backups.iterdir())
    assert len(backups) == 1
    assert backups[0].read_text() == before   # untouched copy of the original


def test_what_you_confirmed_is_what_gets_written(deployment):
    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", [],
                           comment="my reason")
    assert "my reason" in p.diff
    dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                   str(deployment.update_script), [])
    written = deployment.domains.read_text().splitlines()[-1]
    assert written in p.rendered
    assert "my reason" in written


def test_replay_is_refused_after_the_file_changes(deployment):
    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", [])
    dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                   str(deployment.update_script), [])
    again = dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                           str(deployment.update_script), [])
    assert again["ok"] is False
    assert "en" in again["error"]
    assert "changed" in again["error"]["en"]


def test_failed_update_script_restores_the_backup(deployment, tmp_path):
    bad = tmp_path / "bad.sh"
    bad.write_text("#!/bin/sh\necho boom >&2\nexit 3\n")
    bad.chmod(0o755)
    before = deployment.domains.read_text()

    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", [])
    r = dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                       str(bad), [])
    assert r["ok"] is False
    assert deployment.domains.read_text() == before      # rolled back
    assert any(s["name"] == "restore-backup" and s["ok"] for s in r["steps"])


def test_apply_refuses_a_plan_with_blockers(deployment):
    p = dom.build_add_plan(str(deployment.domains), "sg.msdkfaas.com", [])
    r = dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                       str(deployment.update_script), [])
    assert r["ok"] is False
    assert r["error"]["en"]


def test_restart_failure_is_reported_not_swallowed(deployment):
    """A regenerate without a restart leaves sniproxy serving the old table
    while the file on disk looks right. That must never look like success."""
    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", [])
    r = dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                       str(deployment.update_script),
                       ["definitely-not-a-real-unit"])
    assert r["ok"] is False
    assert "en" in r["error"]
    assert any(not s["ok"] for s in r["steps"])


# --------------------------------------------------------------------------
# disable / restore
# --------------------------------------------------------------------------

def test_disable_comments_the_line_out(deployment):
    p = dom.build_disable_plan(str(deployment.domains), "example.com",
                               "broke voice chat")
    assert p.ok is True
    assert "DISABLED" in p.diff
    assert "broke voice chat" in p.diff
    dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                   str(deployment.update_script), [])
    text = deployment.domains.read_text()
    assert "# DISABLED" in text
    pf = dom.parse(str(deployment.domains))
    assert "example.com" not in pf.active     # no longer active
    assert "example.com" in text              # but still visible in the file


def test_disable_refuses_a_name_that_is_not_an_active_entry(deployment):
    p = dom.build_disable_plan(str(deployment.domains), "sub.codmwest.com")
    assert p.ok is False
    assert "codmwest.com" in _en(p.blockers)  # names what actually covers it


def _restore(deployment, backup):
    """The way the panel goes: a plan from the backup, then written."""
    plan = dom.build_restore_plan(str(backup), str(deployment.domains),
                                  os.path.basename(str(backup)))
    assert plan.ok, plan.blockers
    return dom.apply_restore_plan(plan, str(deployment.domains),
                                  str(deployment.backups),
                                  str(deployment.update_script), [])


def test_restore_from_backup_round_trips(deployment):
    original = deployment.domains.read_text()
    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", [])
    dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                   str(deployment.update_script), [])
    assert "dl.newgame.net" in deployment.domains.read_text()

    [bk] = dom.list_backups(str(deployment.backups))
    r = _restore(deployment, bk["path"])
    assert r["ok"] is True
    assert deployment.domains.read_text() == original


def test_restore_refuses_paths_outside_the_backup_dir(client, deployment):
    """Only a name of the list of backups is one: no path, and no link in
    the folder that leads out of it. One that stays inside is a backup."""
    outside = deployment.root / "elsewhere.txt"
    outside.write_text("stranger.example.net\n")
    link = deployment.backups / "domains.txt.20260102-000000"
    link.symlink_to(outside)
    good = deployment.backups / "domains.txt.20260101-000000"
    good.write_text("old.example.com\n")
    (deployment.backups / "domains.txt.last").symlink_to(good.name)
    before = deployment.domains.read_text()
    for name in ("/etc/passwd", str(outside), "../elsewhere.txt",
                 "../backups/" + good.name, link.name, ""):
        r = client.post("/api/backups/restore/preview", headers=client.h,
                        json={"name": name})
        assert r.status_code == 404, name
        [row, *_] = client.get("/api/audit").json()["entries"]
        assert (row["action"], row["outcome"]) == ("preview:restore",
                                                   "refused")
        r = client.get("/api/backups/diff", params={"name": name})
        assert r.status_code == 404 and "stranger" not in r.text, name
    assert deployment.domains.read_text() == before
    assert {b["name"] for b in dom.list_backups(str(deployment.backups))} == {
        good.name, "domains.txt.last"}


def test_backup_diff_shows_the_change(deployment):
    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", [])
    dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                   str(deployment.update_script), [])
    bk = dom.list_backups(str(deployment.backups))[0]
    d = dom.diff_backup(bk["path"], str(deployment.domains))
    assert "+dl.newgame.net" in d


# --------------------------------------------------------------------------
# plan store
# --------------------------------------------------------------------------

def test_plan_tokens_are_single_use():
    store = dom.PlanStore(ttl_s=300)
    p = dom.Plan(token="tok", action="add", target="a.com", ok=True)
    store.put(p)
    assert store.take("tok") is p
    assert store.take("tok") is None


def test_plans_expire(monkeypatch):
    """Good to the last second of its time, and not one longer: also when
    it was put back after a typo, which does not start its time again."""
    now = [1_800_000_000.0]
    monkeypatch.setattr(dom.time, "time", lambda: now[0])
    store = dom.PlanStore(ttl_s=300)
    p, q = (dom.Plan(token=t, action="add", target="a.com", ok=True,
                     created=now[0]) for t in "pq")
    store.put(p)
    store.put(q)
    now[0] += 299
    assert store.take("p") is p
    store.put(p)
    now[0] += 2
    assert store.take("p") is None and store.take("q") is None


def test_a_preview_is_good_for_five_minutes(client, deployment, monkeypatch):
    before = deployment.domains.read_text()
    real, late = time.time, [0.0]

    def preview(name):
        p = client.post("/api/domains/preview", headers=client.h, json={
            "action": "add", "domain": name}).json()
        return {"token": p["token"], "confirm": name}
    old, new = preview("one.example.net"), preview("two.example.net")
    monkeypatch.setattr(dom.time, "time", lambda: real() + late[0])
    late[0] = 330.0
    r = client.post("/api/domains/apply", headers=client.h, json=old)
    assert r.status_code == 400 and "expired" in r.json()["detail"]["en"]
    assert deployment.domains.read_text() == before
    # All the plans of that time are gone, not only the one asked for.
    late[0] = 0.0
    assert client.post("/api/domains/apply", headers=client.h,
                       json=new).status_code == 400
    again = preview("one.example.net")
    late[0] = 270.0
    assert client.post("/api/domains/apply", headers=client.h,
                       json=again).json()["ok"] is True


# --------------------------------------------------------------------------
# removing duplicates
# --------------------------------------------------------------------------

REPEATED = """\
# allow-list
a.example.com   # the first, with its comment
# @group clash
b.example.com
A.Example.com.  # a later copy
# @endgroup
b.example.com
a.example.com
"""


def _dedupe(deployment):
    deployment.domains.write_text(REPEATED)
    return dom.build_dedupe_plan(str(deployment.domains))


def test_dedupe_keeps_the_first_and_comments_out_the_rest(deployment):
    p = _dedupe(deployment)
    assert p.ok is True
    old, new = REPEATED.splitlines(), p.rendered.splitlines()
    assert len(new) == len(old)
    for i, line in enumerate(old):
        if i in (4, 6, 7):
            assert new[i].startswith(dom.DISABLED_PREFIX)
            assert new[i].endswith(" | " + line)        # nothing is lost
        else:
            assert new[i] == line
    assert p.diff.count("\n-") - p.diff.count("\n---") == 3


def test_dedupe_does_not_change_what_is_proxied(deployment):
    p = _dedupe(deployment)
    before = dom.parse(str(deployment.domains))
    r = dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                       str(deployment.update_script), [])
    assert r["ok"] is True
    after = dom.parse(str(deployment.domains))
    assert after.normalized() == before.normalized()
    assert after.duplicates == []
    assert after.groups() == before.groups()
    assert len(list(deployment.backups.iterdir())) == 1


def test_a_removed_duplicate_is_not_a_switched_off_name(deployment):
    """...or the panel would offer to enable 40 names that are on."""
    path = str(deployment.domains)
    deployment.domains.write_text(_dedupe(deployment).rendered)
    assert dom.parse(path).disabled == []
    deployment.domains.write_text(
        dom.build_disable_plan(path, "a.example.com").rendered)
    assert [e.lineno for e in dom.parse(path).disabled] == [2]
    deployment.domains.write_text(
        dom.build_enable_plan(path, "a.example.com").rendered)
    assert dom.parse(path).duplicates == []


def test_dedupe_refuses_when_there_is_nothing_to_do(deployment):
    p = dom.build_dedupe_plan(str(deployment.domains))
    assert p.ok is False
    assert "no duplicate" in _en(p.blockers)


def test_dedupe_goes_through_every_guard(client, deployment):
    deployment.domains.write_text(REPEATED)
    body = {"action": "dedupe"}
    assert client.post("/api/domains/preview", json=body).status_code == 403
    p = client.post("/api/domains/preview", headers=client.h, json=body).json()
    assert p["diff"] and p["target"] == "remove-duplicates"
    assert deployment.domains.read_text() == REPEATED   # a preview only

    def apply(confirm):
        return client.post("/api/domains/apply", headers=client.h, json={
            "token": p["token"], "confirm": confirm})
    assert apply("yes").status_code == 400
    assert deployment.domains.read_text() == REPEATED
    r = apply("remove-duplicates").json()
    assert [s["name"] for s in r["steps"]][:3] == [
        "backup", "write", "update-script"]
    assert dom.parse(str(deployment.domains)).duplicates == []
    assert apply("remove-duplicates").status_code == 400   # single use


def test_dedupe_is_refused_when_the_file_changed_after_the_preview(deployment):
    p = _dedupe(deployment)
    deployment.domains.write_text(REPEATED + "c.example.com\n")
    r = dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                       str(deployment.update_script), [])
    assert r["ok"] is False
    assert "c.example.com" in deployment.domains.read_text()


def test_dedupe_is_never_written_to_the_peer(cfg, deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app

    cfg.peer_enabled, cfg.peer_host = True, "198.51.100.20"
    deployment.domains.write_text(REPEATED)
    with TestClient(create_app(cfg)) as c:
        c.post("/login", data={"username": "admin",
                               "password": deployment.password})
        h = {"X-CSRF-Token": c.get("/").text.split('data-csrf="')[1]
             .split('"')[0]}
        p = c.post("/api/domains/preview", headers=h,
                   json={"action": "dedupe"}).json()
        assert p["ok"] is True and p["both"] is False
        r = c.post("/api/domains/apply-both", headers=h, json={
            "token": p["token"], "confirm": p["target"]})
        assert r.status_code == 400
        assert "other server" in r.json()["detail"]["en"]
    assert deployment.domains.read_text() == REPEATED


def test_a_viewer_cannot_remove_duplicates(viewer_client, deployment):
    deployment.domains.write_text(REPEATED)
    assert viewer_client.post(
        "/api/domains/preview", headers=viewer_client.h,
        json={"action": "dedupe"}).status_code == 403


# --------------------------------------------------------------------------
# when the update script or a restore goes wrong
# --------------------------------------------------------------------------

@pytest.mark.parametrize("script, mode", [
    (b"#!/bin/sh\nexit 0\n", 0o644),                         # not executable
    (b"#!/no/such/interpreter\n", 0o755),
    (b"#!/bin/sh\nprintf 'caf\\351\\n'\nexit 3\n", 0o755),     # not UTF-8
])
def test_a_script_that_cannot_run_or_prints_junk_is_rolled_back(
        deployment, script, mode):
    before = deployment.domains.read_text()
    deployment.update_script.write_bytes(script)
    deployment.update_script.chmod(mode)
    p = dom.build_add_plan(str(deployment.domains), "dl.newgame.net", [])
    r = dom.apply_plan(p, str(deployment.domains), str(deployment.backups),
                       str(deployment.update_script), [])
    assert r["ok"] is False and r["error"]
    assert r["steps"][-1]["name"] == "restore-backup"
    assert deployment.domains.read_text() == before


def _old_backup(deployment):
    bak = deployment.backups / "domains.txt.20260101-000000"
    bak.write_bytes(b"old.example.com\n# caf\xe9\n")
    os.utime(bak, (1_700_000_000, 1_700_000_000))
    return bak


def test_a_failed_restore_is_rolled_back(deployment):
    bak = _old_backup(deployment)
    before = deployment.domains.read_text()
    deployment.update_script.write_text("#!/bin/sh\nexit 1\n")
    r = _restore(deployment, bak)
    assert r["ok"] is False and r["error"]
    assert r["steps"][-1]["name"] == "restore-backup"
    assert deployment.domains.read_text() == before


def test_a_restored_file_is_the_same_bytes_but_counts_as_changed_now(
        deployment):
    bak = _old_backup(deployment)
    started = time.time() - 1
    r = _restore(deployment, bak)
    assert r["ok"] is True
    assert deployment.domains.read_bytes() == bak.read_bytes()
    assert os.path.getmtime(deployment.domains) > started


# --------------------------------------------------------------------------
# what is written is the file that was there, with one change
# --------------------------------------------------------------------------

def _apply(deployment, plan):
    return dom.apply_plan(plan, str(deployment.domains),
                          str(deployment.backups),
                          str(deployment.update_script), [])


def test_a_symlinked_list_stays_a_symlink(deployment, tmp_path):
    real = tmp_path / "elsewhere" / "list"
    real.parent.mkdir()
    os.rename(deployment.domains, real)
    deployment.domains.symlink_to(real)
    before = real.read_text()
    for script in ("exit 1", "exit 0"):         # put back, and written
        deployment.update_script.write_text(f"#!/bin/sh\n{script}\n")
        r = _apply(deployment, dom.build_add_plan(
            str(deployment.domains), "new.example.net", OBSERVED))
        assert r["ok"] is (script == "exit 0"), r
        assert deployment.domains.is_symlink()
        assert ("new.example.net" in real.read_text()) is r["ok"]
    r = _restore(deployment, r["backup"])
    assert r["ok"] and deployment.domains.is_symlink()
    assert real.read_text() == before


WINDOWS = (b"# caf\xe9, written on Windows\r\na.example.com\r\n"
           b"b.example.com  # \xff\r\nunix.example.com\n")


@pytest.mark.parametrize("build, expected", [
    (lambda p: dom.build_enable_plan(p, "off.example.com"), None),
    (lambda p: dom.build_add_plan(p, "new.example.net"), None),
    (lambda p: dom.build_disable_plan(p, "b.example.com"), None),
    (lambda p: dom.build_tag_plan(p, "a.example.com", "games"),
     WINDOWS.replace(b"a.example.com\r", b"a.example.com  # @group games\r")),
], ids=["enable", "add", "disable", "tag"])
def test_every_other_byte_of_the_list_stays(deployment, build, expected):
    data = WINDOWS + ((dom.DISABLED_PREFIX + " 2026-01-01 00:00:00"
                       + dom.DISABLED_DELIM + "off.example.com\r\n").encode()
                      if expected is None else b"")
    deployment.domains.write_bytes(data)
    plan = build(str(deployment.domains))
    if not plan.ok:
        pytest.fail(str(plan.blockers))
    plan.diff.encode("utf-8")               # goes to the browser
    assert _apply(deployment, plan)["ok"]
    got = deployment.domains.read_bytes()
    if expected is not None:
        assert got == expected
        return
    old, new = data.splitlines(True), got.splitlines(True)
    assert sum(a != b for a, b in zip(old, new, strict=False)) \
        + len(new) - len(old) == 1, got


def test_a_change_of_bytes_that_look_the_same_is_noticed(deployment):
    """Both are a question mark to a reader that replaces what it cannot
    decode."""
    deployment.domains.write_bytes(b"a.example.com # \xe9\n")
    plan = dom.build_add_plan(str(deployment.domains), "new.example.net")
    at = os.stat(deployment.domains)
    deployment.domains.write_bytes(b"a.example.com # \xe8\n")
    os.utime(deployment.domains, ns=(at.st_atime_ns, at.st_mtime_ns))
    assert _apply(deployment, plan)["ok"] is False


def test_a_slow_restart_is_waited_for(deployment, monkeypatch):
    """systemd allows 90 s to stop and 90 s to start."""
    waited = {}
    monkeypatch.setattr(dom, "_run", lambda cmd, timeout:
                        waited.update({cmd[0]: timeout}) or (0, ""))
    dom.apply_plan(
        dom.build_add_plan(str(deployment.domains), "new.example.net"),
        str(deployment.domains), str(deployment.backups),
        str(deployment.update_script), ["sniproxy"])
    assert waited["systemctl"] > 180


# Groups, a copy of a name and a switched-off line, written on Windows.
GROUPED = (b"# caf\xe9, written on Windows\r\n# @group games\r\n"
           b"a.example.com  # \xff\r\n"
           + (dom.DISABLED_PREFIX + " 2026-01-01 00:00:00"
              + dom.DISABLED_DELIM + "off.example.com\r\n").encode()
           + b"# @endgroup\r\nb.example.com\r\nb.example.com  # again \xe9\r\n"
           b"unix.example.com\n")


@pytest.mark.parametrize("build", [
    dom.build_dedupe_plan,
    lambda p: dom.build_group_plan(p, "games", "disable"),
    lambda p: dom.build_group_plan(p, "games", "enable"),
], ids=["dedupe", "group-disable", "group-enable"])
def test_every_other_byte_stays_for_the_actions_on_many_lines(
        deployment, build):
    deployment.domains.write_bytes(GROUPED)
    plan = build(str(deployment.domains))
    if not plan.ok:
        pytest.fail(str(plan.blockers))
    plan.diff.encode("utf-8")               # goes to the browser
    assert _apply(deployment, plan)["ok"]
    got = deployment.domains.read_bytes()
    old, new = GROUPED.splitlines(True), got.splitlines(True)
    assert len(new) == len(old)
    changed = [(a, b) for a, b in zip(old, new, strict=True) if a != b]
    assert len(changed) == 1, changed
    a, b = changed[0]
    assert b.endswith(b"\r\n") and a.rstrip(b"\r\n") in b \
        or b.rstrip(b"\r\n") in a


def test_a_dedupe_preview_of_bytes_that_are_not_utf_8(client, deployment):
    deployment.domains.write_bytes(GROUPED)
    r = client.post("/api/domains/preview", headers=client.h,
                    json={"action": "dedupe"})
    assert r.status_code == 200 and r.json()["ok"] is True
    r = client.post("/api/domains/apply", headers=client.h, json={
        "token": r.json()["token"], "confirm": dom.DEDUPE_TARGET})
    assert r.json()["ok"] is True
    [row] = client.get("/api/audit", params={"action": "dedupe"}).json()[
        "entries"]
    assert row["outcome"] == "applied" and "again \ufffd" in row["diff"]


# --------------------------------------------------------------------------
# entries that a broader one covers (1.9.0)
# --------------------------------------------------------------------------

COVERED = """\
example.com
a.example.com
b.a.example.com   # note
# @group games
c.example.com
# @endgroup
c.example.com
other.example.net
"""


@pytest.mark.parametrize("names", [
    ["a.example.com"], ["b.a.example.com"], ["c.example.com"],
    # the nearest cover goes too: the root still covers both
    ["a.example.com", "b.a.example.com"],
    ["a.example.com", "b.a.example.com", "c.example.com"]])
def test_covered_entries_go_and_nothing_stops_being_proxied(
        deployment, names):
    path = str(deployment.domains)
    deployment.domains.write_text(COVERED)
    before = dom.parse(path)
    p = dom.build_redundant_plan(path, names)
    assert p.ok, p.blockers
    assert dom.apply_plan(p, path, str(deployment.backups),
                          str(deployment.update_script), [])["ok"]
    after = dom.parse(path)
    assert set(after.active) == set(before.active) - set(names)
    for name in before.active:
        assert dom.match_suffix(name, after) or name == "other.example.net"
        assert dom.match_suffix("x." + name, after)
    # Commented out, with what covers it: nothing is lost.
    text = deployment.domains.read_text()
    assert all(line in text for line in COVERED.splitlines())
    assert "covered by " in text


@pytest.mark.parametrize("names", [
    ["example.com"], ["other.example.net"], ["not.in.the.list"], [],
    ["a.example.com", "example.com"],
    ["a.example.com", "other.example.net"], [None, 7], ["", " "]])
def test_an_entry_that_nothing_covers_is_never_taken_out(deployment, names):
    deployment.domains.write_text(COVERED)
    p = dom.build_redundant_plan(str(deployment.domains), names)
    assert p.ok is False and p.blockers and not p.rendered


def test_the_review_of_covered_entries_goes_through_every_guard(
        client, deployment):
    deployment.domains.write_text(COVERED)
    listed = client.get("/api/domains").json()["redundant"]
    assert ["a.example.com", "example.com"] in listed
    body = {"action": "redundant", "names": ["a.example.com"]}
    assert client.post("/api/domains/preview", json=body).status_code == 403
    p = client.post("/api/domains/preview", headers=client.h, json=body
                    ).json()
    assert p["ok"] and "a.example.com" in p["diff"]
    assert deployment.domains.read_text() == COVERED        # a preview only

    def apply(confirm):
        return client.post("/api/domains/apply", headers=client.h, json={
            "token": p["token"], "confirm": confirm})
    assert apply("yes").status_code == 400
    assert deployment.domains.read_text() == COVERED
    assert apply("disable-redundant").json()["ok"] is True
    assert apply("disable-redundant").status_code == 400    # single use
    assert "a.example.com" not in dom.parse(
        str(deployment.domains)).active
    assert len(list(deployment.backups.iterdir())) == 1
    bad = client.post("/api/domains/preview", headers=client.h, json={
        "action": "redundant", "names": "a.example.com"})
    assert bad.status_code == 400


def _covered_plan(c, *names):
    p = c.post("/api/domains/preview", headers=c.h, json={
        "action": "redundant", "names": list(names)}).json()
    assert p["ok"], p
    return p


def test_the_review_of_covered_entries_is_in_the_audit_log(
        client, deployment):
    deployment.domains.write_text(COVERED)
    p = _covered_plan(client, "a.example.com", "c.example.com")
    r = client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": "disable-redundant"}).json()
    assert r["ok"]
    [row] = client.get("/api/audit", params={"action": "redundant"}).json()[
        "entries"]
    assert (row["actor"], row["outcome"], row["target"]) == (
        "admin", "applied", "disable-redundant")
    # Which names, and what covers them; and the way back.
    assert "-a.example.com" in row["diff"] and "-c.example.com" in row["diff"]
    assert "covered by example.com" in row["diff"]
    assert (deployment.backups / row["backup"]).read_text() == COVERED
    # A refused one as well, with the reason.
    client.post("/api/domains/preview", headers=client.h, json={
        "action": "redundant", "names": ["other.example.net"]})
    [row] = client.get("/api/audit", params={
        "action": "preview:redundant"}).json()["entries"]
    assert row["outcome"] == "refused"
    assert "other.example.net" in row["detail"]


@pytest.mark.parametrize("changed", [
    COVERED + "new.example.org\n",
    # What covered it is gone: taking it out would now stop proxying it.
    COVERED.replace("example.com\n", "", 1)])
def test_the_review_is_refused_when_the_file_changed_after_the_preview(
        client, deployment, changed):
    deployment.domains.write_text(COVERED)
    p = _covered_plan(client, "a.example.com")
    deployment.domains.write_text(changed)
    r = client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": "disable-redundant"}).json()
    assert r["ok"] is False and "changed" in r["error"]["en"]
    assert deployment.domains.read_text() == changed
    assert dom.match_suffix("a.example.com",
                            dom.parse(str(deployment.domains)))
    assert list(deployment.backups.iterdir()) == []
    [row] = client.get("/api/audit", params={"action": "redundant"}).json()[
        "entries"]
    assert row["outcome"] == "failed" and "changed" in row["detail"]


def test_a_viewer_sees_the_covered_entries_and_takes_none_out(
        viewer_client, deployment):
    deployment.domains.write_text(COVERED)
    assert viewer_client.get("/api/domains").json()["redundant"]
    for path, body in (
            ("preview", {"action": "redundant", "names": ["a.example.com"]}),
            ("apply", {"token": "x", "confirm": "disable-redundant"}),
            ("apply-both", {"token": "x", "confirm": "disable-redundant"})):
        r = viewer_client.post("/api/domains/" + path,
                               headers=viewer_client.h, json=body)
        assert r.status_code == 403, path
    assert deployment.domains.read_text() == COVERED
