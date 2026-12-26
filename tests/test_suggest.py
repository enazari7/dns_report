"""Suggested groups: from the list alone, with a reason, and none rather than
a weak one."""

from __future__ import annotations

import pytest

from smartdns_dash.sources import domains as dom
from smartdns_dash.sources import suggest

OFF = "# DISABLED via dashboard 2026-01-02 03:04:05 - why | "


def hints(text: str) -> dict[str, str]:
    got = suggest.suggest(dom.parse_bytes(text.encode()))
    return {n["suffix"]: g["group"] for g in got["groups"]
            for n in g["names"]}


def why(text: str) -> dict[str, list[str]]:
    got = suggest.suggest(dom.parse_bytes(text.encode()))
    return {n["suffix"]: [w["en"] for w in n["why"]] for g in got["groups"]
            for n in g["names"]}


GAME = "# @group game\na.play.example.com\nb.play.example.com\n# @endgroup\n"


def test_names_under_the_same_domain():
    text = GAME + "c.play.example.com\n" + OFF + "x.y.play.example.com\n" \
        "other.example.com\nelse.example.org\n"
    assert hints(text) == {"c.play.example.com": "game",
                           "x.y.play.example.com": "game",
                           "other.example.com": "game"}
    assert why(text)["c.play.example.com"] == [
        "all 2 names with a group under play.example.com are in this one"]
    assert why(text)["other.example.com"] == [
        "all 2 names with a group under example.com are in this one"]
    got = suggest.suggest(dom.parse_bytes(text.encode()))
    assert (got["without"], got["shared"]) == (4, 0)
    assert [n["off"] for n in got["groups"][0]["names"]] == [
        False, False, True]


def test_the_reason_is_true_for_two_beside_one():
    text = "a.play.example.com # @group game\n\n" \
        "b.play.example.com\nc.play.example.com\n"
    assert set(map(tuple, why(text).values())) == {(
        "the only name with a group under play.example.com is in this one",)}
    assert len(why(text)) == 2


def test_the_closest_domain_decides():
    """A publisher has several games: what is near counts, not the whole."""
    text = GAME + ("one.other.example.com # @group second\n\n"
                   "two.other.example.com\nthree.play.example.com\n"
                   "\nwww.example.com\nexample.com\n")
    assert hints(text) == {"two.other.example.com": "second",
                           "three.play.example.com": "game"}


def test_one_name_under_the_registered_domain_is_no_pattern():
    text = "fifa.example.com # @group fifa\n\nother.example.com\n"
    assert hints(text) == {}
    assert hints(text.replace(".com", ".co.uk")) == {}
    assert hints(text.replace(".com", ".net.pl")) == {}
    # Two countries' registries are not a domain of anybody.
    assert hints("a.one.co.uk # @group x\nb.one.co.uk # @group x\n"
                 "\ntwo.co.uk\n") == {}


def test_between_two_names_of_a_group():
    text = ("one.example # @group game\nmid.example.net\n"
            f"{OFF}off.example.org\ntwo.example # @group game\n")
    assert hints(text) == {"mid.example.net": "game",
                           "off.example.org": "game"}
    assert why(text)["mid.example.net"] == [
        "stands between one.example and two.example, both in this group"]


@pytest.mark.parametrize("text", [
    # Another group on one side; nothing on one side.
    "a.example # @group x\nm.example.net\nb.example # @group y\n",
    "a.example # @group x\nm.example.net\n",
    # An empty line, a note, or a block in between: another matter begins.
    "a.example # @group x\n\nm.example.net\nb.example # @group x\n",
    "a.example # @group x\n# now this\nm.example.net\nb.example # @group x\n",
    "# @group x\na.example\n# @endgroup\nm.example.net\n"
    "# @group x\nb.example\n# @endgroup\n",
    # Too many of them.
    "a.example # @group x\n" + "".join(f"m{i}.ex{i}.net\n" for i in range(4))
    + "b.example # @group x\n",
    # The two hints do not agree; also when one of them alone is too weak.
    "one.play.example.com # @group y\n\na.example # @group x\n"
    "m.play.example.com\nb.example # @group x\n",
    "one.example.com # @group y\n\na.example # @group x\nm.example.com\n"
    "b.example # @group x\n",
])
def test_no_suggestion_is_better_than_a_weak_one(text):
    assert hints(text) == {}


@pytest.mark.parametrize("name", [
    "fonts.googleapis.com", "x.cloudfront.net", "s3.eu-west-1.amazonaws.com",
    "e1.akamaiedge.net", "me.github.io", "x.examplecdn.net",
    "x.some-cloud.com", "me.duckdns.org", "x.supabase.co", "googleapis.com", "x.mycdn.co.uk"])
def test_a_host_of_many_gets_none_whatever_stands_beside_it(name):
    parent = name.partition(".")[2]
    text = (f"a.{name} # @group game\nb.{name} # @group game\n"
            f"c.{parent} # @group game\n{name}\nd.{parent} # @group game\n")
    assert hints(text) == {}
    got = suggest.suggest(dom.parse_bytes(text.encode()))
    assert (got["without"], got["shared"]) == (1, 1)


def test_a_cdn_of_the_service_itself_is_not_one_of_many():
    assert hints("a.cdn.example.com # @group game\n\nb.cdn.example.com\n") \
        == {"b.cdn.example.com": "game"}


@pytest.mark.parametrize("name,root", [
    ("a.b.example.com", "example.com"), ("example.com", "example.com"),
    ("com", ""), ("co.uk", ""), ("a.example.co.uk", "example.co.uk"),
    ("a.example.com.vn", "example.com.vn"), ("a.example.ir", "example.ir"),
    ("a.example.co.ir", "example.co.ir"), ("a.b.io", "b.io")])
def test_the_registered_domain(name, root):
    assert suggest.registered(name) == root


def test_the_route_only_reads_and_the_move_step_takes_it(client, deployment):
    deployment.domains.write_text(GAME + "c.play.example.com\n")
    was = deployment.domains.read_bytes()
    got = client.get("/api/domains/suggestions").json()
    assert got["error"] is None
    (g,) = got["groups"]
    assert set(g["names"][0]["why"][0]) == {"en", "fa"}
    assert deployment.domains.read_bytes() == was
    p = client.post("/api/domains/preview", headers=client.h, json={
        "action": "move", "group": g["group"],
        "names": [n["suffix"] for n in g["names"]]}).json()
    assert p["ok"] is True and p["names_same"] is True


def test_the_made_up_list_is_quick_and_has_no_wrong_hint(
        deployment, long_list):
    text = deployment.domains.read_text()
    pf = dom.parse_bytes(text.encode())
    # Each name is under a domain of its group: take the group off some.
    lines, loose = text.split("\n"), {}
    for e in pf.entries[::9]:
        if "@group" in lines[e.lineno - 1] and e.group:
            lines[e.lineno - 1] = e.suffix
            loose[e.suffix] = e.group
    got = hints("\n".join(lines))
    assert loose and set(got) <= set(loose)
    assert all(loose[n] == g for n, g in got.items())
