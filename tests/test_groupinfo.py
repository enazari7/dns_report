"""Groups that say more (1.17.0): playing and downloading told apart, kinds
of one's own, important groups, platforms, names for people, and one file of
all of it for the other servers."""

from __future__ import annotations

import json
import os

import pytest

from smartdns_dash import __main__ as cli
from smartdns_dash import choices, games, groupinfo, parts
from smartdns_dash.sources import domains as dom
from smartdns_dash.store import Store

MB = parts.MIB
LIST = """# @group racer
racer.example.com
cars.example.net
# @endgroup
# @group shooter
shooter.example.org
# @endgroup
# @group films
films.example.com
# @endgroup
loose.example.com
"""
EVERY = {"kind": "own", "pin": True, "platforms": ["xbox", "pc"],
         "en": "Fast Cars", "fa": "ماشین‌های تند"}


@pytest.fixture
def own(tmp_path):
    return choices.Choices(str(tmp_path / "config.ini"))


@pytest.fixture
def box(site, as_role):
    """As an admin, with that list: box.use(rows) puts (name, connections,
    failed, bytes down, bytes up) into the history of the last hour."""
    with open(site.cfg.domains, "w") as fh:
        fh.write(LIST)
    c = as_role("operator")
    c.dash.groups.take(dom.parse(site.cfg.domains))
    c.about, c.as_role, c.cfg = c.dash.choices.about, as_role, c.dash.cfg

    def use(*rows):
        s = Store(site.cfg.history_path)
        t = (site.now // 300 - 2) * 300
        s._conn.executemany(
            "INSERT INTO sni_traffic(bucket, sni, conns, problems, "
            "from_origin, to_origin) VALUES (?, ?, ?, ?, ?, ?)",
            [(t, *r) for r in rows])
        s._conn.commit()
        s.close()
    c.use = use
    site.cfg.history_enabled = True
    return c


def listed_of(text, path):
    path.write_text(text)
    g = games.Groups()
    g.take(dom.parse(str(path)))
    return g


# --------------------------------------------------------------------------
# A: which part a name is
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name,worked,down,want", [
    ("a.example", 10, 10 * MB, ("download", False)),        # just at it
    ("a.example", 10, 10 * MB - 1, ("", False)),
    ("a.example", 100, 25 * MB, ("", False)),               # not under it
    ("a.example", 100, 25 * MB - 100, ("play", False)),
    ("cdn2.a.example", 10, 5 * MB, ("download", True)),
    ("eu.dl.a.example", 10, 5 * MB, ("download", True)),
    ("game-content.a.example", 10, 5 * MB, ("download", True)),
    ("cdn.a.example", 100, MB, ("play", False)),            # many small ones
    ("candle.a.example", 10, 5 * MB, ("", False)),          # no "dl" of its own
    ("updated.a.example", 10, 5 * MB, ("", False)),
    ("a.example", 0, 0, ("", False)),                       # none worked
    ("a.example", 0, 90 * MB, ("", False)),
])
def test_the_rule_and_its_limits(name, worked, down, want):
    assert parts.part(name, worked, down, 1, .25) == want


def test_a_group_that_is_half_downloads_and_half_play_to_the_byte(box):
    """What failed carries nothing and does not make a download look small;
    what goes up counts as data, and not for the rule."""
    box.use(("big.racer.example.com", 5, 3, 4 * MB, 7),
            ("play.racer.example.com", 1000, 0, 4 * MB - 7, 14),
            ("mid.cars.example.net", 10, 0, 5 * MB, 1),
            ("films.example.com", 1, 0, 9 * MB, 2))
    got = box.get("/api/groups/use?hours=1").json()
    racer = {g["group"]: g for g in got["groups"]}["racer"]
    assert (racer["download"], racer["play"]) == (4 * MB + 7, 4 * MB + 7)
    assert racer["from_origin"] + racer["to_origin"] == \
        racer["download"] + racer["play"] + 5 * MB + 1      # not clear
    assert got["limits"] == {"download_mb": 1, "play_mb": .25}
    # The biggest downloads of all groups, whatever kind they are.
    assert [(d["sni"], d["group"], d["from_origin"] + d["to_origin"])
            for d in got["downloads"]] == [
        ("films.example.com", "films", 9 * MB + 2),
        ("big.racer.example.com", "racer", 4 * MB + 7)]
    one = box.get("/api/groups/open?hours=1&group=racer").json()
    assert {n["sni"]: (n["part"], n["said"]) for n in one["names"]} == {
        "big.racer.example.com": ("download", None),
        "play.racer.example.com": ("play", None),
        "mid.cars.example.net": ("", None)}


def test_an_admin_overrules_a_name_and_takes_it_back(box):
    name = "play.racer.example.com"
    box.use((name, 1000, 0, 4 * MB, 0), ("big.racer.example.com", 1, 0,
                                         3 * MB, 0))

    def told():
        got = box.get("/api/groups/use?hours=1").json()
        racer = got["groups"][0]
        one = box.get("/api/groups/open?hours=1&group=racer").json()
        said = {n["sni"]: n for n in one["names"]}[name]
        return (racer["download"], racer["play"], said["part"], said["said"],
                [d["sni"] for d in got["downloads"]])
    assert told() == (3 * MB, 4 * MB, "play", None, ["big.racer.example.com"])
    box.ask("/api/groups/part", name=name, part="download")
    down, play, part, said, biggest = told()        # not the answer of before
    assert (down, play, part) == (7 * MB, 0, "download")
    assert (said["part"], said["by"]) == ("download", "admin") and said["at"]
    assert biggest == [name, "big.racer.example.com"]
    assert [(n["sni"], n["group"], n["part"]) for n in box.get(
        "/api/groups/names").json()["names"]] == [(name, "racer", "download")]
    box.ask("/api/groups/part", name=name, part="")
    assert told()[:4] == (3 * MB, 4 * MB, "play", None)
    box.ask("/api/groups/part", 400, name=name, part="")
    box.ask("/api/groups/part", 400, name=name, part="toy")
    box.ask("/api/groups/part", 400, name="198.51.100.7", part="play")
    rows = [(e["outcome"], e["target"], e["detail"])
            for e in box.store.audit_log(9, action="group:part")]
    assert ("applied", name, "always a download") in rows
    assert ("applied", name, "as its numbers say") in rows


def test_how_many_used_the_biggest_downloads(box, site):
    """Also of one that is on the list no more, and if nobody has asked for
    the table before."""
    box.cfg.activity_enabled = True
    t = (site.now // 3600) * 3600 - 1800
    names = ("big.racer.example.com", "gone.example.net")
    box.use(*((n, 1, 0, (3 - i) * MB, 0) for i, n in enumerate(names)))
    site.log((t, "198.51.100.7", names[0], 5), (t, "198.51.100.8", names[0],
                                                5),
             (t, "198.51.100.9", names[0], 5), (t, "198.51.100.9", names[1],
                                                5))
    for who, ip in (("ali", "198.51.100.7"), ("ali", "198.51.100.8"),
                    ("sara", "198.51.100.9")):
        site.had(ip, who, t - 9 * 86400)
    want = {names[0]: 2, names[1]: 1}
    assert box.get("/api/groups/users?hours=6").json()["names"] == want
    assert [d["sni"] for d in box.get("/api/groups/use?hours=6").json()[
        "downloads"]] == list(names)
    got = box.get("/api/groups/users?hours=6").json()
    assert got["names"] == want and got["groups"] == {"racer": 2}


def test_the_limits_are_in_the_config(box):
    box.use(("a.racer.example.com", 10, 0, 20 * MB, 0))
    box.cfg.groups_download_mb, box.cfg.groups_play_mb = 3, 2.5
    assert box.get("/api/groups/use?hours=1").json()["groups"][0][
        "play"] == 20 * MB


# --------------------------------------------------------------------------
# B: what is said of the groups
# --------------------------------------------------------------------------

def test_all_of_it_is_said_shown_and_written_down(box):
    kind = box.ask("/api/groups/kinds", en=" Racing  sims ", fa="مسابقه",
                   colour=4)["id"]
    box.ask("/api/groups/say", groups=["racer"], kind=kind, pin=True,
            platforms=["pc", "xbox"], en="Fast Cars", fa="ماشین‌های تند")
    got = box.get("/api/groups/said").json()
    assert got["kinds"] == [{"id": kind, "en": "Racing sims", "fa": "مسابقه",
                             "colour": 4}]
    assert got["groups"] == {"racer": {**EVERY, "kind": kind}}
    assert got["all"] == ["films", "racer", "shooter"]
    # A field that is not there stays as it is; one that says nothing goes.
    v = got["v"]
    box.ask("/api/groups/say", groups=["racer"], pin=False, fa="")
    got = box.get("/api/groups/said").json()
    assert got["groups"]["racer"] == {**EVERY, "kind": kind, "pin": False,
                                      "fa": ""}
    # The first page tells every open page that there is something new.
    assert got["v"] != v
    assert box.get("/api/overview").json()["games"]["said"] == got["v"]
    # Several at once: only what they have in common is said.
    box.ask("/api/groups/say", groups=["racer", "films"], add=["mobile"],
            drop=["xbox"], kind="other")
    assert {g: (x["kind"], x["platforms"]) for g, x in box.get(
        "/api/groups/said").json()["groups"].items()} == {
        "racer": ("other", ["pc", "mobile"]), "films": ("other", ["mobile"])}
    e = box.store.audit_log(9, action="group:say")[0]
    assert (e["actor"], e["target"]) == ("admin", "racer, films")
    assert "- racer, kind: Racing sims\n+ racer, kind: other" in e["diff"]
    with open(box.cfg.domains) as fh:       # the list says nothing of it
        assert fh.read() == LIST


@pytest.mark.parametrize("code,body", [
    (404, {"groups": ["nobody"], "pin": True}),
    (404, {"groups": [], "pin": True}),
    (400, {"groups": [7]}),
    (400, {"groups": ["racer"], "platforms": ["toaster"]}),
    (400, {"groups": ["racer"], "add": ["toaster"]}),
    (400, {"groups": ["racer"], "kind": "toy"}),
    (400, {"groups": ["racer"], "en": "x" * 41}),
    (400, {"groups": ["racer"], "fa": "a\u202eb"}),
    (400, {"groups": ["racer", "films"], "en": "Both"}),
])
def test_what_makes_no_sense_changes_nothing(box, code, body):
    box.ask("/api/groups/say", code, **body)
    assert not os.path.exists(box.about.file.path)


def test_kinds_of_ones_own(box):
    ids = [box.ask("/api/groups/kinds", en=f"Kind {n}", fa=f"نوع {n}",
                   colour=n % 8 + 1)["id"] for n in range(12)]
    assert len(set(ids)) == 12
    box.ask("/api/groups/kinds", 400, en="One more", fa="یکی دیگر", colour=1)
    # Another name and colour, and the group stays of it.
    box.ask("/api/groups/say", groups=["racer"], kind=ids[0])
    box.ask("/api/groups/kinds", id=ids[0], en="Sims", fa="شبیه‌ساز",
            colour=8)
    said = box.get("/api/groups/said").json()
    assert {"id": ids[0], "en": "Sims", "fa": "شبیه‌ساز", "colour": 8
            } in said["kinds"]
    assert said["groups"]["racer"]["kind"] == ids[0]
    for bad in ({"en": "sims", "fa": "x"}, {"en": "Games", "fa": "x"},
                {"en": "x", "fa": ""}, {"en": "x", "fa": "y", "colour": 9},
                {"en": "x", "fa": "y", "id": "own-nobody"}):
        box.ask("/api/groups/kinds", 400, **{"colour": 1, **bad})
    box.ask("/api/groups/kinds/remove", 400, id="game")
    box.ask("/api/groups/kinds/remove", 400, id="nobody")


def test_a_kind_that_is_removed_while_groups_use_it(box):
    kind = box.ask("/api/groups/kinds", id="streaming", en="Streaming",
                   fa="پخش آنلاین", colour=4)["id"]
    assert kind == "streaming"
    assert "streaming" not in {k["id"] for k in box.get(
        "/api/groups/said").json()["offered"]}
    box.ask("/api/groups/say", groups=["films", "racer"], kind=kind)
    box.ask("/api/groups/say", groups=["films"], pin=True)
    assert box.ask("/api/groups/kinds/remove", id=kind)["groups"] == [
        "films", "racer"]
    got = box.get("/api/groups/said").json()
    assert got["groups"] == {"films": {"kind": "", "pin": True,
                                       "platforms": [], "en": "", "fa": ""}}
    assert box.get("/api/groups/use?hours=1").json()["kinds"] == {}
    # The same kind again is not theirs by itself.
    box.ask("/api/groups/kinds", id="streaming", en="Streaming",
            fa="پخش آنلاین", colour=4)
    assert box.dash.choices.kinds() == {}


def test_the_tiles_have_a_kind_of_ones_own(box):
    """The kind of 1.16.0 and one's own come from the same place."""
    kind = box.ask("/api/groups/kinds", en="Films", fa="فیلم", colour=4)["id"]
    box.ask("/api/groups/kind", group="films", kind=kind)
    box.ask("/api/groups/kind", group="racer", kind="game")
    assert box.dash.choices.kinds() == {"films": kind, "racer": "game"}


# --------------------------------------------------------------------------
# renamed, merged, gone
# --------------------------------------------------------------------------

def test_a_rename_and_a_merge_with_everything_set(own, tmp_path):
    path, about = tmp_path / "domains.txt", own.about
    kind, _, _ = about.keep_kind(None, "Sims", "شبیه‌ساز", 3, "admin")
    g = listed_of(LIST, path)
    g.moved = about.moved
    racer = {"kind": kind, "pin": True, "platforms": ["xbox", "pc"],
             "en": "Fast Cars", "fa": "ماشین‌های تند"}
    about.say(["racer"], "admin", **racer)
    about.say(["shooter"], "admin", en="Shooter", fa="تیرانداز")

    def now(text):
        path.write_text(text)
        g.take(dom.parse(str(path)))
        return about.said(g.names())["groups"]
    # The new name takes over all of it, and the old one shows nowhere.
    renamed = dom.build_rename_plan(str(path), "racer", "fast-cars").rendered
    assert now(renamed) == {"fast-cars": racer, "shooter": {
        "kind": "", "pin": False, "platforms": [], "en": "Shooter",
        "fa": "تیرانداز"}}
    # Something else is said, and the name is taken back: that goes with it.
    about.say(["fast-cars"], "admin", kind="other", pin=False)
    assert now(LIST)["racer"] == {**racer, "kind": "other", "pin": False}
    about.say(["racer"], "admin", kind=kind, pin=True)
    # Into a group that was there: that one keeps its names, and what nobody
    # had said of it is the other one's.
    merged = dom.build_rename_plan(str(path), "racer", "shooter").rendered
    assert now(merged) == {"shooter": {
        "kind": kind, "pin": True, "platforms": ["xbox", "pc"],
        "en": "Shooter", "fa": "تیرانداز"}}
    # And taken back, the first is what it was.
    assert now(LIST)["racer"] == racer
    # A merge into one that has all of its own changes nothing of it.
    about.say(["films"], "admin", kind="other", platforms=["mobile"])
    path.write_text(LIST)
    films = dom.build_rename_plan(str(path), "racer", "films").rendered
    assert now(films)["films"] == {"kind": "other", "pin": True, "platforms": [
        "mobile"], "en": "", "fa": ""}


def test_a_new_name_that_was_used_long_ago_brings_nothing_back(own, tmp_path):
    about = own.about
    g = listed_of(LIST, tmp_path / "d")
    g.moved = about.moved
    about.say(["fast-cars"], "admin", pin=True, en="Old")   # not on the list
    assert about.said(g.names())["groups"] == {}
    (tmp_path / "d").write_text(LIST.replace("racer\n", "fast-cars\n", 1))
    g.take(dom.parse(str(tmp_path / "d")))
    assert "fast-cars" in g.names()
    assert about.said(g.names())["groups"] == {}


def test_two_renames_at_once_do_not_mix(own, tmp_path):
    """The list of the other server may bring both."""
    about = own.about
    g = listed_of(LIST, tmp_path / "d")
    g.moved = about.moved
    about.say(["racer"], "admin", en="R")
    about.say(["shooter"], "admin", en="S")
    # racer is now called shooter, and shooter is called arena.
    (tmp_path / "d").write_text(LIST.replace("@group shooter", "@group arena")
                                .replace("@group racer", "@group shooter"))
    g.take(dom.parse(str(tmp_path / "d")))
    assert {g: x["en"] for g, x in about.said(g.names())["groups"].items()
            } == {"arena": "S", "shooter": "R"}


def test_what_is_gone_from_the_list_shows_nowhere(box):
    box.ask("/api/groups/say", groups=["films"], pin=True, en="Films")
    box.ask("/api/groups/kind", group="films", kind="other")
    box.ask("/api/groups/part", name="films.example.com", part="download")
    with open(box.cfg.domains, "w") as fh:
        fh.write(LIST.replace("films.example.com\n", "").replace(
            "# @group films\n# @endgroup\n", ""))
    box.dash.groups.take(dom.parse(box.cfg.domains))
    for path in ("said", "names", "use?hours=1"):
        r = box.get(f"/api/groups/{path}")
        assert r.status_code == 200 and "films" not in r.text.lower(), path
    r = box.post("/api/groups/export", headers=box.h, json={})
    assert "films" not in r.text.lower()


# --------------------------------------------------------------------------
# one file for all servers
# --------------------------------------------------------------------------

def filled(about, listed):
    kind, _, _ = about.keep_kind(None, "Sims", "شبیه‌ساز", 3, "boss")
    about.keep_kind("streaming", "Streaming", "پخش آنلاین", 4, "boss")
    about.say(["racer"], "boss", **{**EVERY, "kind": kind})
    about.say(["films"], "boss", kind="streaming")
    about.say(["shooter"], "boss", kind="game")
    about.put_name("big.racer.example.com", "play", "boss", listed)
    about.put_name("films.example.com", "download", "boss", listed)
    return kind


def test_from_one_server_to_another_that_lacks_two_of_the_groups(tmp_path):
    one = choices.Choices(str(tmp_path / "one" / "config.ini")).about
    two = choices.Choices(str(tmp_path / "two" / "config.ini")).about
    for a in (one, two):
        os.makedirs(os.path.dirname(a.file.path))
    here = listed_of(LIST, tmp_path / "a")
    there = listed_of("# @group racer\nracer.example.com\n# @endgroup\n"
                      "# @group chess\nchess.example.com\n# @endgroup\n",
                      tmp_path / "b")
    filled(one, here.listed)
    text = json.dumps(one.export(here.names(), here.listed))
    assert "boss" not in text                   # no user, not even an admin
    two.say(["racer"], "x", kind="other", fa="تند")
    two.say(["chess"], "x", kind="game")
    was = json.dumps(two.file.get(), sort_keys=True)
    got = two.preview(text, there.names(), there.listed)
    assert json.dumps(two.file.get(), sort_keys=True) == was
    assert got["left_out"] == {"groups": ["films", "shooter"],
                               "names": ["films.example.com"]}
    kind = next(k["id"] for k in got["kinds"] if k["now"]["en"] == "Sims")
    assert [(g["id"], g["was"], g["now"]) for g in got["groups"]] == [
        ("racer", {"kind": "other", "pin": False, "platforms": [], "en": "",
                   "fa": "تند"}, {**EVERY, "kind": kind})]
    assert [(n["id"], n["was"], n["now"]) for n in got["names"]] == [
        ("big.racer.example.com", None, "play")]
    two.take(text, got["stamp"], there.names(), there.listed, "me")
    said = two.said(there.names())
    assert said["groups"] == {
        "racer": {**EVERY, "kind": kind},
        "chess": {"kind": "game", "pin": False, "platforms": [], "en": "",
                  "fa": ""}}
    assert two.parts()["big.racer.example.com"]["by"] == "me"
    kept = two.file.get()
    assert not {"films", "shooter"} & {*kept["groups"], *kept["kinds"]}
    # Again there is nothing to change; and it goes on to a third as it is.
    again = two.preview(text, there.names(), there.listed)
    assert not (again["kinds"] or again["groups"] or again["names"])


def test_a_kind_that_was_made_on_both_servers_is_one(own, tmp_path):
    g = listed_of(LIST, tmp_path / "d")
    other = choices.Choices(str(tmp_path / "x.ini"))
    other.file.path = str(tmp_path / "other.json")
    filled(other.about, g.listed)
    mine, _, _ = own.about.keep_kind(None, "sims", "سیم", 1, "me")
    text = json.dumps(other.about.export(g.names(), g.listed))
    p = own.about.preview(text, g.names(), g.listed)
    own.about.take(text, p["stamp"], g.names(), g.listed, "me")
    said = own.about.said(g.names())
    assert [k["id"] for k in said["kinds"]] == [mine, "streaming"]
    assert said["kinds"][0]["fa"] == "شبیه‌ساز"
    assert said["groups"]["racer"]["kind"] == mine


def test_an_import_is_what_was_shown_or_nothing(own, tmp_path):
    g = listed_of(LIST, tmp_path / "d")
    text = json.dumps(own.about.export(g.names(), g.listed))
    p = own.about.preview(text, g.names(), g.listed)
    own.about.say(["racer"], "somebody", pin=True)
    with pytest.raises(groupinfo.Refused, match="since you looked"):
        own.about.take(text, p["stamp"], g.names(), g.listed, "me")
    assert own.about.said(g.names())["groups"]["racer"]["pin"] is True


@pytest.mark.parametrize("text", [
    "", "x", "[]", "{}", '{"format": "dns-report-groups"}',
    '{"format": "dns-report-groups", "version": 1, "kinds": [], "groups": '
    '{"racer": {"kind": "gone", "pin": false, "platforms": [], "en": "", '
    '"fa": ""}}, "names": {}}',
    '{"format": "dns-report-groups", "version": 1, "kinds": [], "groups": '
    '{"racer": {"kind": "", "pin": 1, "platforms": [], "en": "", '
    '"fa": ""}}, "names": {}}',
    '{"format": "dns-report-groups", "version": 1, "kinds": [], "groups": '
    '{}, "names": {"198.51.100.7": "play"}}',
    '{"format": "dns-report-groups", "version": 1, "kinds": [{"id": "game", '
    '"en": "a", "fa": "b", "colour": 1}], "groups": {}, "names": {}}',
    '{"format": "dns-report-groups", "version": 2}', "[" * 100_000,
])
def test_a_file_that_is_none_is_refused_whole(box, text):
    for path in ("import/preview", "import"):
        box.ask(f"/api/groups/{path}", 400, text=text)
    assert not os.path.exists(box.about.file.path)


def test_the_export_and_the_import_are_written_down(box):
    filled(box.about, box.dash.groups.listed)
    text = box.post("/api/groups/export", headers=box.h, json={}).text
    box.ask("/api/groups/say", groups=["racer"], pin=False)
    p = box.ask("/api/groups/import/preview", text=text)
    assert [g["id"] for g in p["groups"]] == ["racer"]
    assert not box.store.audit_log(9, action="group:import")
    box.ask("/api/groups/import", text=text, stamp=p["stamp"])
    box.ask("/api/groups/import", 409, text=text, stamp=p["stamp"])
    done, = box.store.audit_log(9, action="group:export")
    assert done["detail"] == "3 groups, 2 kinds, 2 names"
    no, yes = box.store.audit_log(9, action="group:import")
    assert (no["outcome"], yes["outcome"]) == ("refused", "applied")
    assert "+ racer, important: yes" in yes["diff"]
    assert yes["detail"] == "left out: nothing"


# --------------------------------------------------------------------------
# who may
# --------------------------------------------------------------------------

@pytest.mark.parametrize("role", ["viewer", "support"])
def test_viewers_and_support_see_all_of_it_and_change_none(box, role):
    filled(box.about, box.dash.groups.listed)
    box.use(("big.racer.example.com", 5, 0, 9 * MB, 7))
    admin = {p: box.get(f"/api/groups/{p}").json() for p in (
        "said", "names", "open?hours=1&group=racer")}
    was = json.dumps(box.about.file.get())
    c = box.as_role(role)
    assert c.get("/api/groups/said").json() == admin["said"]
    names = c.get("/api/groups/names").json()["names"]
    assert [(n["sni"], n["part"]) for n in names] == [
        (n["sni"], n["part"]) for n in admin["names"]["names"]]
    # Which admin it was is for the admins.
    assert {n["by"] for n in names} == {""}
    one = c.get("/api/groups/open?hours=1&group=racer").json()["names"][0]
    assert (one["part"], one["said"]["by"]) == ("play", "")
    for path, body in (
            ("kind", {"group": "racer", "kind": "other"}),
            ("say", {"groups": ["racer"], "pin": False}),
            ("kinds", {"en": "a", "fa": "b", "colour": 1}),
            ("kinds/remove", {"id": "streaming"}),
            ("part", {"name": "racer.example.com", "part": "play"}),
            ("export", {}), ("import/preview", {"text": "{}"}),
            ("import", {"text": "{}", "stamp": "x"})):
        c.ask(f"/api/groups/{path}", 403, **body)
    assert json.dumps(box.about.file.get()) == was


# --------------------------------------------------------------------------
# the file, and 1.16.0
# --------------------------------------------------------------------------

def test_a_kind_that_is_not_there_is_not_said(own):
    """In a file from a backup, or one that somebody wrote."""
    kind, _, _ = own.about.keep_kind(None, "Sims", "سیم", 1, "admin")
    own.about.say(["racer"], "admin", kind=kind, pin=True)
    with open(own.file.path) as fh:
        d = json.load(fh)
    with open(own.file.path, "w") as fh:
        json.dump({**d, "own_kinds": {}}, fh)
    os.utime(own.file.path, ns=(1, 1))
    assert own.about.said({"racer"})["groups"]["racer"]["kind"] == ""
    assert "racer" not in own.kinds()


def test_the_logs_account_gets_the_names_for_people_and_no_more(box):
    filled(box.about, box.dash.groups.listed)
    box.about.say(["shooter"], "admin", en="", fa="", pin=True)
    v = box.get("/api/groups/said").json()["v"]
    c = box.as_role("logs")
    got = c.get("/api/groups/said").json()
    assert got["groups"]["racer"] == {
        "kind": "", "pin": False, "platforms": [], "en": "Fast Cars",
        "fa": "ماشین‌های تند"}
    assert "shooter" not in got["groups"]
    assert (got["v"], got["kinds"], got["platforms"]) == (v, [], [])
    assert set(got) == {"v", "kinds", "platforms", "groups"}
    assert c.get("/api/groups/names").status_code == 403
    c.ask("/api/groups/export", 403)


def test_a_damaged_entry_hides_nothing_else(own):
    own.hide("dead.example", "admin")
    own.about.say(["racer"], "admin", pin=True)
    with open(own.file.path) as fh:
        d = json.load(fh)
    for key, bad in (("own_kinds", {"x": {"en": ""}}),
                     ("groups", {"racer": {"pin": "yes", "by": "", "at": 0}}),
                     ("parts", {"a.example": {"part": "?", "by": "", "at": 0}}
                      )):
        with open(own.file.path, "w") as fh:
            json.dump({**d, key: bad}, fh)
        os.utime(own.file.path, ns=(1, hash(key) % 10 ** 9))
        assert "dead.example" in own.hidden() and own.file.trouble
        assert own.about.said({"racer"})["groups"]["racer"]["pin"]


def test_1_16_0_reads_the_file_and_leaves_the_rest_in_it(own):
    """It refuses a kind that it does not know, and with it the hidden
    destinations and the tests: so none is where it looks."""
    kind, _, _ = own.about.keep_kind(None, "Sims", "شبیه‌ساز", 3, "a")
    own.about.say(["racer"], "a", kind=kind, pin=True)
    own.about.say(["shooter"], "a", kind="game")
    with open(own.file.path) as fh:
        d = json.load(fh)
    assert d["kinds"] == {"shooter": "game"} and d["version"] == 1
    # It says "other" of the group meanwhile: that is the newer word.
    d["kinds"]["racer"] = "other"
    with open(own.file.path, "w") as fh:
        json.dump(d, fh)
    os.utime(own.file.path, ns=(5, 5))
    assert own.kinds() == {"racer": "other", "shooter": "game"}
    assert own.about.said({"racer"})["groups"]["racer"]["pin"]


def test_names_that_are_off_the_list_make_room(own, monkeypatch):
    monkeypatch.setattr(groupinfo, "MOST_PARTS", 3)
    on = {"a.example", "b.example", "c.example", "d.example"}

    def listed(n):
        return "g" if n in on else None
    for n in ("a.example", "b.example", "gone.example"):
        own.about.put_name(n, "play", "x", lambda n: "g")
    own.about.put_name("c.example", "play", "x", listed)
    assert set(own.about.parts()) == {"a.example", "b.example", "c.example"}
    with pytest.raises(groupinfo.Refused):
        own.about.put_name("d.example", "play", "x", listed)


# --------------------------------------------------------------------------
# the command
# --------------------------------------------------------------------------

def test_the_command_does_the_same(cfg, tmp_path, capsys):
    with open(cfg.domains, "w") as fh:
        fh.write(LIST)

    def run(*args, code=0):
        assert cli.main(["-c", cfg.path, "groups", *args]) == code
        return capsys.readouterr()
    out = str(tmp_path / "out.json")
    run("kind", "Sims", "شبیه‌ساز", "--colour", "3")
    run("set", "racer", "--kind", "sims", "--important", "yes",
        "--platforms", "pc,xbox", "--name-en", "Fast Cars")
    run("part", "big.racer.example.com", "play")
    said = run("list").out
    assert "racer: important; Sims; xbox, pc; Fast Cars" in said
    assert "big.racer.example.com: always play" in said
    run("export", out)
    run("set", "racer", "--kind", "none", "--important", "no",
        "--platforms", "none")
    assert "+ racer, important: yes" in run("import", out).out
    assert "important" not in run("list").out           # it only said so
    run("import", out, "--yes")
    got = json.loads(run("list", "--json").out)
    assert got["groups"]["racer"]["pin"] is True
    assert got["names"] == {"big.racer.example.com": "play"}
    run("part", "big.racer.example.com", "auto")
    assert "Sims" in run("kind-remove", "Sims").out
    for bad in (("set", "nobody", "--important", "yes"),
                ("set", "racer", "--kind", "toy"),
                ("import", cfg.domains), ("kind-remove", "x")):
        assert "nothing was changed" in run(*bad, code=2).err


# --------------------------------------------------------------------------
# 1.17.1: what a review of it found
# --------------------------------------------------------------------------

def test_a_damaged_file_is_not_exported_as_an_empty_one(box, capsys):
    """Whoever kept that as a copy would have had nothing."""
    box.ask("/api/groups/say", groups=["racer"], pin=True)
    text = box.post("/api/groups/export", headers=box.h, json={}).text
    with open(box.about.file.path, "w") as fh:
        fh.write('{"kinds": ')
    os.utime(box.about.file.path, ns=(1, 1))
    for path, body in (("export", {}), ("import/preview", {"text": text})):
        said = box.ask(f"/api/groups/{path}", 400, **body)["detail"]["en"]
        assert "cannot be read" in said, path
    capsys.readouterr()
    for args in (["export", "-"], ["list"]):
        assert cli.main(["-c", box.cfg.path, "groups", *args]) == 2
        out = capsys.readouterr()
        # A script that takes the output for the file gets none of it.
        assert out.out == "" and "cannot be read" in out.err


def test_a_file_that_could_not_be_looked_at_once_is_read_again(
        own, monkeypatch):
    own.about.say(["racer"], "admin", pin=True)
    real = os.stat

    def refuse(path, *a, **k):
        if path == own.file.path:
            raise PermissionError("not now")
        return real(path, *a, **k)
    with monkeypatch.context() as m:
        m.setattr(os, "stat", refuse)
        with pytest.raises(groupinfo.SettingsError):
            own.file.sure()
    assert own.file.sure()["groups"]["racer"]["pin"] is True


def test_an_import_is_refused_if_the_list_or_the_text_is_another_one(box):
    filled(box.about, box.dash.groups.listed)
    text = box.post("/api/groups/export", headers=box.h, json={}).text
    box.ask("/api/groups/say", groups=["films"], kind="")
    p = box.ask("/api/groups/import/preview", text=text)
    other = text.replace("Sims", "Sums")
    box.ask("/api/groups/import", 409, text=other, stamp=p["stamp"])
    with open(box.cfg.domains, "w") as fh:
        fh.write(LIST.replace("@group films", "@group cinema"))
    said = box.ask("/api/groups/import", 409, text=text, stamp=p["stamp"])
    assert "since you looked" in said["detail"]["en"]
    p = box.ask("/api/groups/import/preview", text=text)
    assert p["left_out"]["groups"] == ["films"]
    box.ask("/api/groups/import", text=text, stamp=p["stamp"])


@pytest.mark.parametrize("change,to", [
    ([("@group racer", "@group rally"), ("cars.example.net\n", "")], "rally"),
    # Into one that was there: what is left of racer is no sign of that.
    ([("@group racer", "@group shooter"), ("cars.example.net\n", "")], None),
])
def test_a_rename_beside_a_name_that_is_removed(own, tmp_path, change, to):
    path = tmp_path / "d"
    g = listed_of(LIST, path)
    g.moved = own.about.moved
    own.about.say(["racer"], "admin", pin=True, en="Fast Cars")
    text = LIST
    for a, b in change:
        text = text.replace(a, b)
    path.write_text(text)
    g.take(dom.parse(str(path)))
    said = own.about.said(g.names())["groups"]
    assert {n: s["en"] for n, s in said.items()} == (
        {to: "Fast Cars"} if to else {})


def kinds_file(*kinds):
    return json.dumps({
        "format": "dns-report-groups", "version": 1, "groups": {},
        "names": {}, "kinds": [dict(zip(
            ("id", "en", "fa", "colour"), k, strict=True)) for k in kinds]})


def taken(about, text):
    p = about.preview(text, (), lambda n: None)
    about.take(text, p["stamp"], (), lambda n: None, "me")
    return [(k["id"], k["en"]) for k in about.said(())["kinds"]]


def test_an_import_that_changes_the_names_of_two_kinds(own):
    a, b = "own-0000000a", "own-0000000b"
    assert taken(own.about, kinds_file((a, "One", "یک", 1),
                                       (b, "Two", "دو", 2))) == [
        (a, "One"), (b, "Two")]
    assert taken(own.about, kinds_file((a, "Two", "دو", 1),
                                       (b, "One", "یک", 2))) == [
        (b, "One"), (a, "Two")]
    # A new one with the name of one that the file calls something else now
    # is a kind of its own, and not that one.
    c = "own-0000000c"
    assert taken(own.about, kinds_file(
        (c, "One", "یک", 3), (b, "Three", "سه", 2))) == [
        (c, "One"), (b, "Three"), (a, "Two")]
    # Two that would be called the same are refused, and nothing is kept.
    was = json.dumps(own.file.get())
    with pytest.raises(groupinfo.Refused, match="There is a kind Two"):
        own.about.preview(kinds_file((b, "Two", "چیز", 2)), (),
                          lambda n: None)
    assert json.dumps(own.file.get()) == was


def test_names_that_look_the_same_are_the_same(own):
    own.about.keep_kind(None, "Films", "فیلم‌ها", 1, "admin")
    for en, fa in (("Clips", "فیلمها"), ("Fi\u200clms", "کلیپ")):
        with pytest.raises(groupinfo.Refused, match="already"):
            own.about.keep_kind(None, en, fa, 2, "admin")
    own.about.keep_kind(None, "Books", "کتاب", 1, "admin")
    with pytest.raises(groupinfo.Refused, match="already"):
        own.about.keep_kind(None, "Texts", "\u0643تاب", 2, "admin")
    # And one of letters that nobody sees is none.
    for en, fa in (("\u200c", "نام"), ("Name", "\u200c\u200c")):
        with pytest.raises(groupinfo.Refused):
            own.about.keep_kind(None, en, fa, 2, "admin")
    with pytest.raises(groupinfo.Refused):
        own.about.say(["racer"], "admin", fa="\u200c")


@pytest.mark.parametrize("key", ["-", "none", "__proto__", "own-1", "x" * 40])
def test_a_kind_in_a_file_has_an_id_that_we_gave(own, key):
    with pytest.raises(groupinfo.Refused):
        own.about.preview(kinds_file((key, "One", "یک", 1)), (),
                          lambda n: None)
    assert taken(own.about, kinds_file(("streaming", "S", "پ", 1)))


def test_a_name_that_is_too_long_is_not_kept_as_another_one(box):
    box.ask("/api/groups/part", 400, part="play",
            name=".".join(["a" * 49] * 5) + ".com.example")
    assert box.about.parts() == {}
    box.ask("/api/groups/say", 404, groups=["x" * 100_000], pin=True)
    entry, = box.store.audit_log(9, action="group:say")
    assert len(entry["target"]) <= 300
    said = box.ask("/api/groups/say", 400, groups=["racer"] * 1001, pin=True)
    assert "At most 1000" in said["detail"]["en"]


def test_a_group_that_was_just_made_is_there_without_any_traffic(box):
    """The list was only read again when the proxy had logged something."""
    with open(box.cfg.domains, "a") as fh:
        fh.write("# @group chess\nchess.example.com\n# @endgroup\n")
    assert "chess" in box.get("/api/groups/said").json()["all"]
    box.ask("/api/groups/say", groups=["chess"], pin=True)
