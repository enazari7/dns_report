"""1.10.4: the list in its groups, a new name put into one, the list and its
backups as files, and a backup that somebody asked for."""

from __future__ import annotations

import os
import re
import time

import pytest

from smartdns_dash import i18n, lists_api
from smartdns_dash.sources import domains as dom

NOTES = "2026-01-12 21:04:10"


@pytest.fixture
def written(tmp_path):
    def write(text: str | bytes) -> str:
        p = tmp_path / "domains.txt"
        p.write_bytes(text if isinstance(text, bytes) else text.encode())
        return str(p)
    return write


def groups_in(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for e in dom.parse_bytes(text.encode()).entries:
        out.setdefault(e.group, []).append(e.suffix)
    return out


def audit(client, action):
    return client.get("/api/audit", params={"action": action}).json()[
        "entries"]


# --------------------------------------------------------------------------
# reading
# --------------------------------------------------------------------------

def test_the_list_comes_with_the_group_of_every_name(client, long_list):
    before = (long_list.read_bytes(), long_list.stat().st_mtime_ns)
    got = client.get("/api/domains").json()
    by: dict[str, int] = {}
    for e in got["entries"]:
        by[e["group"]] = by.get(e["group"], 0) + 1
    assert len(by) == 56 and by[""] == 12 and by["golden-harbor"] == 340
    assert min(by.values()) == 1
    # Marked line by line, and in three places: one group each.
    text = long_list.read_text()
    assert text.count("# @group silent-legion\n") == 3
    assert by["silent-legion"] == text.count(".silent-legion.example") > 3
    assert "ember-arena" in by and "\n# @group ember-arena\n" not in text
    # What was switched off here says its group; what a hand has commented
    # out, and notes, are no names at all.
    off = {e["suffix"]: e["group"] for e in got["disabled"]}
    assert off["voice.amber-arena.example"] == "amber-arena"
    assert not any("spare" in n or "old." in n for n in (
        *off, *(e["suffix"] for e in got["entries"])))
    # Looking changes nothing.
    client.get("/api/groups")
    assert (long_list.read_bytes(), long_list.stat().st_mtime_ns) == before


# --------------------------------------------------------------------------
# a new name goes into its group
# --------------------------------------------------------------------------

LIST = ("# games\n# @group sky-raiders\nA.example\nb.example # note\n"
        f"# DISABLED via dashboard {NOTES} - x | off.example\n# @endgroup\n"
        "free.example\n# @group Two\nc.example\n# @endgroup\n"
        "one.example # @group Alone\n# @group sky-raiders\nd.example\n\n"
        "# the end of it\n# @endgroup\nlast.example\n")


def added(path, group, comment=""):
    plan = dom.build_add_plan(path, "new.example", comment=comment,
                              group=group)
    assert plan.ok, plan.blockers
    return plan, plan.rendered.splitlines()


@pytest.mark.parametrize("group, above, marker", [
    ("two", "c.example", ""),
    # Its last block, after the last name there.
    ("sky-raiders", "d.example", ""),
    # As the page writes it, and in capitals.
    ("Sky Raiders", "d.example", ""),
    # Only marked on the line: so is the new one, spelled the same way.
    ("alone", "one.example # @group Alone", " @group Alone"),
    ("", "last.example", ""),
])
def test_a_new_name_goes_into_its_group(written, group, above, marker):
    path = written(LIST)
    plan, lines = added(path, group)
    [new] = [i for i, x in enumerate(lines) if x.startswith("new.example")]
    assert lines[new - 1] == above
    assert re.fullmatch(r"new\.example  # added via dashboard [\d: -]{19}"
                        + marker, lines[new])
    # One line more, and every other as it was.
    del lines[new]
    assert lines == LIST.splitlines()
    want = dom.group_key(group)
    assert "new.example" in groups_in(plan.rendered)[want]
    # In the preview: the line, and where it goes.
    assert [x for x in plan.diff.splitlines() if x.startswith("+new")]
    said = any(m["en"].startswith("new.example goes into the group")
               for m in plan.notes)
    assert said is bool(group)
    with open(path) as fh:                  # a preview writes nothing
        assert fh.read() == LIST


def test_the_preview_counts_what_the_group_has(written):
    plan, _ = added(written(LIST), "sky raiders")
    assert plan.notes[0] == i18n.add_to_group("new.example", "sky-raiders", 4)
    assert "4 names" in plan.notes[0]["en"] and "۴" in plan.notes[0]["fa"]


def test_a_new_group_is_a_block_of_its_own_at_the_end(written):
    plan, lines = added(written(LIST), "Night Shift", "why not")
    assert lines[:len(LIST.splitlines())] == LIST.splitlines()
    gap, head, name, foot = lines[-4:]
    assert (gap, head, foot) == ("", "# @group night-shift", "# @endgroup")
    assert name.startswith("new.example  # added") and name.endswith("why not")
    assert "starts a new group" in plan.notes[0]["en"]


def test_a_name_without_a_group_does_not_fall_into_an_open_block(written):
    """The last block has no end: the names after it are in it."""
    text = "a.example\n# @group open\nb.example\n"
    plan, lines = added(written(text), "")
    assert lines[-2] == "# @endgroup"
    assert groups_in(plan.rendered) == {
        "": ["a.example", "new.example"], "open": ["b.example"]}
    plan, _ = added(written(text), "open")
    assert groups_in(plan.rendered)["open"] == ["b.example", "new.example"]


def test_a_group_may_be_named_in_the_note_as_before(written):
    plan, _ = added(written(LIST), "", "for the voice # @group two")
    assert "new.example" in groups_in(plan.rendered)["two"]
    assert "added via dashboard" in plan.rendered
    # The field counts more than the note, which names no second group.
    plan, _ = added(written(LIST), "two", "x @gro#up alone")
    assert groups_in(plan.rendered)["two"] == ["c.example", "new.example"]
    assert groups_in(plan.rendered)["alone"] == ["one.example"]


@pytest.mark.parametrize("group", [
    "x" * 41, "a/b", "گروه", "a#b", "+", "a\n# @endgroup"])
def test_a_group_that_the_file_cannot_have_is_refused(written, group):
    path = written(LIST)
    plan = dom.build_add_plan(path, "new.example", group=group)
    assert not plan.ok and not plan.rendered
    assert plan.blockers == [i18n.bad_group_name(dom.group_key(group))]


def test_every_line_keeps_its_own_end(written):
    raw = (b"# @group w\r\na.example\r\n# @endgroup\r\nb.example\n"
           b"\xff\xfe odd\nc.example\n")
    plan = dom.build_add_plan(written(raw), "new.example", group="w")
    out = dom.to_bytes(plan.rendered)
    [line] = re.findall(rb"new\.example[^\r\n]*\r\n", out)
    assert out.replace(line, b"") == raw
    assert out.index(line) == raw.index(b"# @endgroup")


def test_nothing_else_may_change_its_group(written, monkeypatch):
    """The last look before the preview: whatever put the line there."""
    real = dom._into_group
    monkeypatch.setattr(dom, "_into_group", lambda pf, line, group: (
        real(pf, line, group)[0], ["# @endgroup", line]))
    plan = dom.build_add_plan(written(LIST), "new.example", group="two")
    assert plan.blockers == [i18n.ADD_WOULD_MOVE]
    assert not plan.ok and not plan.rendered and not plan.diff


def test_a_name_that_is_switched_off_moves_to_the_group_it_is_added_to(
        written):
    """Its old line would count again as soon as the new one is switched
    off: the name would be in the other group, and stay off with it."""
    off = f"# DISABLED via dashboard {NOTES} - x | New.example"
    text = (f"# @group alpha\r\na.example\r\n{off}\r\n# @endgroup\r\n"
            f"# new.example by hand\n# @group beta\nb.example\n{off}  # y\n"
            "# @endgroup\n")
    path = written(text)
    plan = dom.build_add_plan(path, "new.example", group="beta")
    assert plan.ok, plan.blockers
    assert plan.notes[:2] == [
        i18n.add_to_group("new.example", "beta", 1),
        i18n.add_replaces("new.example", "alpha")]
    [line] = [x for x in plan.rendered.split("\n") if x.startswith("new.ex")]
    # The two lines are gone and one has come; all else is to the byte.
    assert dom.to_bytes(plan.rendered).decode() == text.replace(
        off + "\r\n", "").replace(f"{off}  # y", line)
    for action in ("disable", "enable"):
        path = written(dom.to_bytes(plan.rendered))
        plan = dom.build_group_plan(path, "beta", action)
        assert plan.ok, plan.blockers
    assert groups_in(plan.rendered) == {
        "alpha": ["a.example"], "beta": ["b.example", "new.example"]}


def test_a_name_goes_beside_those_that_are_switched_off(written):
    off = f"# DISABLED via dashboard {NOTES} - x | off.example"
    path = written(f"# @group all-off\n{off}\n\n# a note\n# @endgroup\n"
                   f"{off.replace('off.', 'two.')} # @group Lone\nz.example\n")
    for group, above in (("all-off", "off.example"), ("lone", "@group Lone")):
        _, lines = added(path, group)
        [new] = [i for i, x in enumerate(lines) if x.startswith("new.ex")]
        assert lines[new - 1].endswith(above), group


def test_a_name_is_added_to_a_group_through_the_guarded_flow(
        client, long_list):
    before = long_list.read_text()
    p = client.post("/api/domains/preview", headers=client.h, json={
        "action": "add", "domain": "new.example",
        "group": "Silent Legion"}).json()
    assert p["ok"], p
    assert "'silent-legion'" in p["notes"][0]["en"]
    assert long_list.read_text() == before
    r = client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": "new.example"}).json()
    assert r["ok"], r
    assert "new.example" in groups_in(long_list.read_text())["silent-legion"]
    assert len(long_list.read_text().splitlines()) == len(
        before.splitlines()) + 1


# --------------------------------------------------------------------------
# the list as a file
# --------------------------------------------------------------------------

def export(c, **body):
    return c.post("/api/domains/export", headers=c.h, json=body)


def file_name(r) -> str:
    return re.fullmatch(r'attachment; filename="([A-Za-z0-9._-]+)"',
                        r.headers["content-disposition"])[1]


def test_the_list_is_exported_to_the_byte(client, deployment):
    raw = b"\xef\xbb\xbfa.example\r\n# n\xc3\xa9 \xff\n\n\tB.example  # x\r\nz.example"
    deployment.domains.write_bytes(raw)
    r = export(client, what="file")
    assert (r.status_code, r.content) == (200, raw)
    assert r.headers["cache-control"] == "no-store"
    day = time.strftime("%Y-%m-%d")
    name = file_name(r)
    assert name.startswith("domains-") and name.endswith(f"-{day}.txt")
    [row] = audit(client, "domains:export")
    assert (row["outcome"], row["target"]) == ("applied", "domains.txt")
    assert row["detail"].startswith(f"the whole file, {len(raw)} bytes, sha256")
    assert deployment.domains.read_bytes() == raw


def test_only_the_active_names_are_exported(client, long_list):
    got = client.get("/api/domains").json()
    r = export(client, what="names")
    assert r.content.decode() == "".join(
        e["suffix"] + "\n" for e in got["entries"])
    assert b"voice." not in r.content and b"#" not in r.content
    assert "-active-" in file_name(r)
    one = export(client, what="names", group="silent legion")
    names = one.text.splitlines()
    assert names == [e["suffix"] for e in got["entries"]
                     if e["group"] == "silent-legion"] and len(names) > 3
    assert "-silent-legion-" in file_name(one)
    last, first = audit(client, "domains:export")
    assert (first["target"], last["target"]) == ("names", "silent-legion")
    assert last["detail"] == f"active names: {len(names)}"


def test_the_files_name_has_the_servers(cfg, monkeypatch):
    cfg.name = 'Büro "1"/../x\r\nSet-Cookie: a'
    monkeypatch.setattr(type(cfg), "display_name", cfg.name)
    assert lists_api.server_word(cfg) == "B-ro-1-..-x-Set-Cookie-a"
    monkeypatch.setattr(type(cfg), "display_name", "سرور")
    monkeypatch.setattr(lists_api.socket, "gethostname", lambda: "box-7")
    assert lists_api.server_word(cfg) == "box-7"
    monkeypatch.setattr(lists_api.socket, "gethostname", lambda: "سرور")
    assert lists_api.server_word(cfg) == "server"


@pytest.mark.parametrize("body, status, why", [
    ({}, 400, i18n.EXPORT_WHAT),
    ({"what": "/etc/passwd"}, 400, i18n.EXPORT_WHAT),
    ({"what": "file", "group": "two"}, 400, i18n.EXPORT_WHAT),
    ({"what": "names", "group": "a/b"}, 400, i18n.bad_group_name("a/b")),
    ({"what": "names", "group": "nobody"}, 404, i18n.GROUP_HAS_NONE),
])
def test_an_export_that_is_none(client, long_list, body, status, why):
    r = export(client, **body)
    assert (r.status_code, r.json()["detail"]) == (status, why)
    assert audit(client, "domains:export")[0]["outcome"] == "refused"


def test_a_list_that_cannot_be_read_is_no_empty_file(client, deployment):
    deployment.domains.unlink()
    for what in ("file", "names"):
        r = export(client, what=what)
        assert r.status_code == 500 and "read" in r.json()["detail"]["en"]
        assert audit(client, "domains:export")[0]["outcome"] == "failed"


# --------------------------------------------------------------------------
# a backup now
# --------------------------------------------------------------------------

def make(c, **body):
    return c.post("/api/backups/make", headers=c.h, json=body)


def test_a_backup_now_is_one_more_and_marked(client, deployment, monkeypatch):
    raw = deployment.domains.read_bytes()
    old = deployment.backups / "domains.txt.20260101-000000"
    old.write_text("old.example\n")
    monkeypatch.setattr(dom.time, "strftime", lambda f, *a: "20261220-161225")
    first = make(client, note=" before the\nbig  change ").json()
    second = make(client).json()
    assert first["ok"] and second["ok"]
    # Two in one second are two.
    assert [first["name"], second["name"]] == [
        "domains.txt.20261220-161225.manual",
        "domains.txt.20261220-161225.1.manual"]
    for r in (first, second):
        assert (deployment.backups / r["name"]).read_bytes() == raw
    assert old.read_text() == "old.example\n"
    listed = client.get("/api/backups").json()["backups"]
    assert [(b["name"], b["manual"], b["note"]) for b in listed] == [
        (second["name"], True, ""),
        (first["name"], True, "before the big  change"),
        (old.name, False, "")]
    assert deployment.domains.read_bytes() == raw
    rows = audit(client, "backup:make")
    assert [(r["outcome"], r["target"], r["detail"]) for r in rows] == [
        ("applied", second["name"], ""),
        ("applied", first["name"], "before the big  change")]


def test_a_note_is_cut_and_only_a_backup_by_hand_has_one(client, deployment):
    r = make(client, note="n" * 500).json()
    assert r["note"] == "n" * dom.MOST_NOTE
    # One that the dashboard made before a change has none, whatever lies
    # beside it.
    (deployment.backups / "domains.txt.20260101-000000").write_text("x\n")
    (deployment.backups / ".domains.txt.20260101-000000.note").write_text("?")
    assert [b["note"] for b in client.get("/api/backups").json()["backups"]
            ] == [r["note"], ""]


def test_no_backup_while_the_list_is_written(client, cfg, deployment):
    lock = client.app.state.dash.write_lock
    assert lock.acquire(blocking=False)
    try:
        assert make(client).status_code == 409
    finally:
        lock.release()
    with dom.writing(str(deployment.domains)) as mine:
        assert mine
        r = make(client)
    assert (r.status_code, r.json()["detail"]) == (409,
                                                   i18n.LIST_BEING_WRITTEN)
    assert os.listdir(deployment.backups) == []
    assert [e["outcome"] for e in audit(client, "backup:make")] == [
        "refused", "refused"]
    # And both locks are free again.
    assert make(client).json()["ok"]
    assert lock.acquire(blocking=False)
    lock.release()


def test_a_backup_that_fails_says_so(client, deployment, monkeypatch):
    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(dom.shutil, "copy2", full)
    r = make(client, note="x")
    assert r.status_code == 500
    assert "No space left" in r.json()["detail"]["en"]
    assert os.listdir(deployment.backups) == []
    assert [e["outcome"] for e in audit(client, "backup:make")] == ["failed"]


def test_a_backup_counts_without_its_note(client, deployment, monkeypatch):
    def full(path, note):
        with open(path, "w") as fh:
            fh.write(note[:3])
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(dom, "_keep_note", full)
    r = make(client, note="after the move").json()
    [b] = client.get("/api/backups").json()["backups"]
    assert (b["manual"], b["note"]) == (True, "")       # nor half of it
    assert r["ok"] and r["note"] == "" and "not its note" in r["warning"]["en"]
    [row] = audit(client, "backup:make")
    assert row["outcome"] == "applied" and "not its note" in row["detail"]


# --------------------------------------------------------------------------
# a backup as a file
# --------------------------------------------------------------------------

def download(c, name):
    return c.post("/api/backups/download", headers=c.h, json={"name": name})


def test_every_backup_of_the_list_can_be_downloaded(client, deployment):
    raw = b"a.example\r\n\xff\n"
    name = "domains.txt.20260101-000000"
    (deployment.backups / name).write_bytes(raw)
    r = download(client, name)
    assert (r.status_code, r.content, file_name(r)) == (200, raw, name)
    assert r.headers["cache-control"] == "no-store"
    [row] = audit(client, "backup:download")
    assert (row["outcome"], row["target"], row["detail"]) == (
        "applied", name, f"{len(raw)} bytes")


def test_only_what_the_list_shows_can_be_downloaded(client, deployment):
    folder = deployment.backups
    (folder / "domains.txt.real").write_text("a.example\n")
    (folder / "notes.txt").write_text("private")
    (folder / ".domains.txt.real.note").write_text("private")
    (folder / "domains.txt.dir").mkdir()
    (folder / "domains.txt.out").symlink_to(deployment.root / "config.ini")
    names = [str(folder / "domains.txt.real"), "./domains.txt.real",
             "domains.txt.real/../notes.txt", "../etc/domains.txt",
             "../config.ini", "notes.txt", ".domains.txt.real.note",
             "domains.txt.dir", "domains.txt.out", "domains.txt", "",
             "domains.txt.real\x00", "domains.txt.real "]
    for name in names:
        r = download(client, name)
        assert (r.status_code, r.json()["detail"]) == (
            404, i18n.BACKUP_NOT_FOUND), name
    rows = audit(client, "backup:download")
    assert [e["outcome"] for e in rows] == ["refused"] * len(names)
    assert download(client, "domains.txt.real").status_code == 200


# --------------------------------------------------------------------------
# the read-only account
# --------------------------------------------------------------------------

ASKED = [("/api/domains/export", {"what": "file"}),
         ("/api/domains/export", {"what": "names"}),
         ("/api/backups/make", {}),
         ("/api/backups/download", {"name": "domains.txt.real"})]


def test_a_viewer_sees_the_groups_and_takes_nothing_out(
        viewer_client, long_list, deployment):
    """The logs account is refused with every changing route: test_routes."""
    (deployment.backups / "domains.txt.real").write_text("a.example\n")
    got = viewer_client.get("/api/domains").json()
    assert {e["group"] for e in got["entries"]} >= {"", "golden-harbor"}
    for path, body in ASKED:
        r = viewer_client.post(path, headers=viewer_client.h, json=body)
        assert (r.status_code, r.json()["detail"]) == (
            403, i18n.READ_ONLY), path
    assert os.listdir(deployment.backups) == ["domains.txt.real"]
    seen = viewer_client.app.state.dash.store.audit_log(limit=len(ASKED))
    assert [e["outcome"] for e in seen] == ["refused"] * len(ASKED)
    page = viewer_client.get("/").text
    for part in ("dlCopies", "dlBackup", "bkNow", "data-export"):
        assert part not in page
    assert 'id="allowBody"' in page and 'id="dlViews"' in page


def test_an_admin_has_the_buttons(client):
    page = client.get("/").text
    for part in ("dlCopies", 'id="dlBackup"', 'id="bkNow"',
                 'data-export="file"', 'data-export="names"'):
        assert part in page


