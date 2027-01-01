"""What two paired servers have the same (same.py, sameparts.py).

Two whole dashboards (pair.py). The worker that looks every two seconds is
switched off here: a test says when each of the two looks (`beat`).
"""

from __future__ import annotations

import dataclasses
import json
import os
import pathlib
import threading
import time

import pytest

from pair import B_PORT, audit, change, login, pair
from smartdns_dash import (
    alertkinds,
    auth,
    gametests,
    identity,
    oplock,
    peerapi,
    same,
    sameparts,
    sealed,
    settings,
    systems,
)
from smartdns_dash.config import load
from smartdns_dash.sources import peer as peermod
from smartdns_dash.state import AppState

BOT = "123456789:" + "made-up_token_" * 3
OTHER_BOT = "987654321:" + "another_made-up" * 3
GROUP = "-1001234567890"
TOKEN = "made-up-" + "token-of-the-users-system"
PARTS = ("groups", "accounts", "decisions", "tests", "telegram", "system",
         "limits")
APART = 0.2         # seconds between two changes that are not at once


@pytest.fixture(autouse=True)
def by_hand(monkeypatch):
    async def idle(self) -> None:
        return None
    monkeypatch.setattr(AppState, "_poll_same", idle)


def restart(side) -> None:
    """The dashboard starts again with what its config.ini says."""
    new = load(str(side.path))
    for f in dataclasses.fields(new):
        setattr(side.cfg, f.name, getattr(new, f.name))
    old = side.state.same
    side.state.with_people(side.app.state.users)
    fresh = side.state.same
    vars(old).update(vars(fresh))
    side.state.same = old


@pytest.fixture
def both(two):
    """Paired, and nothing is ticked yet."""
    pair(two)
    for side in (two.a, two.b):
        side.restarts = 0

        def again(side=side) -> None:
            side.restarts += 1
        side.state.trial.restart = again
        side.same = side.state.same
        side.choices = side.state.choices
        side.people = side.app.state.users
    return two


def beat(*sides) -> None:
    """Each looks once, as it would by itself after a change."""
    for side in sides:
        side.same.step()
        if side.same.parts["limits"].waits:
            restart(side)


def tick(two, *parts, how: str = "both", by=None, skip=()) -> dict:
    side = by or two.a
    r = side.client.post("/api/same/look", headers=side.h,
                         json={"parts": list(parts)})
    assert r.status_code == 200, r.text
    r = side.client.post("/api/same/choose", headers=side.h, json={
        "token": r.json()["token"], "how": dict.fromkeys(parts, how),
        "skip": list(skip)})
    assert r.status_code == 200, r.text
    for s in (two.a, two.b):
        if s.same.parts["limits"].waits:
            restart(s)
    return r.json()


def values(side, part: str) -> dict:
    return side.same.parts[part].read()


def agree(two, *parts) -> None:
    for part in parts or PARTS:
        assert values(two.a, part) == values(two.b, part), part


def states(side) -> dict[str, str]:
    return {p["id"]: p["state"] for p in side.same.view()["parts"]}


def signs_in(side, name: str, password: str) -> bool:
    return auth.verify_password(password, side.people.all()[name]["hash"])


def limit(side, section: str, **keys) -> None:
    """Set in config.ini by hand, and the dashboard started again."""
    change(side.path, *((section, k, str(v)) for k, v in keys.items()))
    restart(side)


def telegram(side, **what) -> None:
    side.state.telegram.set("anna", **what)


def system(side, url: str = "https://users.example.com/api",
           token: str = TOKEN) -> None:
    with side.state.names.file.changing() as d:
        d["names"] = {"url": url, "pin": "", "token": token,
                      "kind": systems.NAME_KINDS[0], "id": "0a1b2c3d",
                      "on": True, "viewers": False, "first": False,
                      "by": "anna", "created": 1}


def fill(side) -> None:
    """Something in each part."""
    about = side.choices.file
    with about.changing() as d:
        d["own_kinds"]["own-0a1b2c3d"] = {
            "en": "School", "fa": "مدرسه", "colour": 3, "by": "x", "at": 1}
        d["groups"]["clash"] = {
            "kind": "own-0a1b2c3d", "pin": True, "platforms": ["mobile"],
            "en": "Clash games", "fa": "کلش", "by": "x", "at": 1}
        d["parts"]["example.com"] = {"part": "download", "by": "x", "at": 1}
    side.choices.hide("ads.example.net", "x")
    side.choices.not_this("cdn.example.net", "x")
    side.choices.know("198.51.100.9", "x")
    side.choices.add_test("Clash", "example.com", 443, "tls", "clash", "x")
    side.people.do("add", "anna", "a long enough password", "operator")
    telegram(side, token=BOT, chat=GROUP, topic=5,
             kinds={"games": {"chat": "", "topic": 7}})
    side.state.telegram.set_how({"lang": "fa", "grades": {"tunnel": 0},
                                 "quiet": {"on": True}})
    system(side)
    limit(side, "alerts", warn_after=7)
    limit(side, "unusual", flood=900)
    limit(side, "groups", download_mb=3)


# --------------------------------------------------------------------------
# both directions
# --------------------------------------------------------------------------

@pytest.mark.parametrize("which", ["a", "b"])
def test_everything_goes_over_the_first_time_whichever_was_filled(both,
                                                                  which):
    full, empty = (both.a, both.b) if which == "a" else (both.b, both.a)
    fill(full)
    before = {p: values(full, p) for p in PARTS}
    tick(both, *PARTS, how="here" if which == "a" else "there")
    agree(both)
    assert {p: values(full, p) for p in PARTS} == before
    assert set(states(both.a).values()) == set(states(both.b).values()) == {
        "same"}
    # It works there, too: one signs in, and the bot is set up.
    assert signs_in(empty, "anna", "a long enough password")
    assert empty.state.telegram.current()["token"] == BOT


CHANGES = {
    "groups": lambda s, n: s.app.state.dash.choices.set_kind(
        "clash", ("game", "download", "other")[n], "anna"),
    "accounts": lambda s, n: s.people.do(
        "add", f"user-{n}", "a long enough password", "viewer"),
    "decisions": lambda s, n: s.choices.hide(f"ad{n}.example.net", "anna"),
    "tests": lambda s, n: s.choices.add_test(
        f"Test {n}", "example.com", 443 + n, "tcp", "clash", "anna"),
    "telegram": lambda s, n: s.state.telegram.set_how(
        {"grades": {"console": n + 1}}),
    "system": lambda s, n: system(s, f"https://u{n}.example.com/api"),
    "limits": lambda s, n: limit(s, "alerts", warn_after=n + 10),
}


@pytest.mark.parametrize("part", PARTS)
def test_a_change_on_either_goes_to_the_other_by_itself(both, part):
    fill(both.a)
    tick(both, *PARTS, how="here")
    for n, (here, there) in enumerate(((both.a, both.b), (both.b, both.a))):
        was = values(there, part)
        CHANGES[part](here, n)
        assert values(there, part) == was != values(here, part)
        here.same.step()
        if there.same.parts["limits"].waits:
            restart(there)
        agree(both)
        assert values(there, part) != was
        rows = [e for e in audit(there) if e["action"] == f"same:{part}"]
        assert rows[0]["outcome"] == "applied" and rows[0][
            "actor"] == f"peer:{here.cfg.display_name}"


@pytest.mark.parametrize("what", [
    lambda s: s.choices.show("ads.example.net"),
    lambda s: s.choices.unknow("198.51.100.9"),
    lambda s: s.choices.maybe_this("cdn.example.net"),
    lambda s: s.choices.drop_test(s.choices.tests()[0].id),
    lambda s: s.people.do("remove", "anna"),
    lambda s: s.state.telegram.remove(),
    lambda s: s.state.names.remove(),
    lambda s: s.choices.let_support_export(False),
    lambda s: s.app.state.dash.choices.set_kind("clash", None)])
def test_what_is_taken_away_is_taken_away_there(both, what):
    fill(both.a)
    tick(both, *PARTS, how="here")
    what(both.b)
    beat(both.b)
    agree(both)
    beat(both.a, both.b, both.a)
    agree(both)


def test_a_pair_with_very_many_groups_and_names(both):
    """Far more than fits into the small bodies of the other calls."""
    with both.a.choices.file.changing() as d:
        for i in range(600):
            d["groups"][f"game{i}"] = {
                "kind": "game", "platforms": ["pc", "xbox"],
                "en": f"Game number {i}", "fa": f"بازی {i}",
                "by": "x", "at": 1}
    tick(both, "groups", how="here")
    agree(both, "groups")
    assert len(values(both.b, "groups")) >= 600
    both.b.choices.about.say(["game7"], "x", en="Another name")
    beat(both.b)
    agree(both, "groups")
    assert values(both.a, "groups")["group/game7"]["en"] == "Another name"


def test_a_tick_is_the_same_on_both_and_so_is_taking_it_away(both):
    tick(both, "groups", "decisions")
    assert states(both.a) == states(both.b)
    assert [p for p, s in states(both.b).items() if s != "off"] == [
        "groups", "decisions"]
    r = both.b.client.post("/api/same/off", headers=both.b.h,
                           json={"part": "groups"})
    assert r.status_code == 200, r.text
    assert states(both.a)["groups"] == "off"
    CHANGES["groups"](both.a, 0)
    beat(both.a, both.b)
    assert values(both.a, "groups") != values(both.b, "groups")
    # The other server is off while it is taken away: it hears of it later,
    # though nothing else is ticked.
    where = dict(both.net.at)
    both.net.at.clear()
    both.a.client.post("/api/same/off", headers=both.a.h,
                       json={"part": "decisions"})
    assert states(both.b)["decisions"] != "off"
    both.net.at.update(where)
    both.a.same._next = 0
    assert both.a.same.due()
    beat(both.a)
    assert states(both.b)["decisions"] == "off"


# --------------------------------------------------------------------------
# the first time
# --------------------------------------------------------------------------

def test_the_preview_shows_both_sides_and_changes_nothing(both):
    fill(both.a)
    was = [values(s, p) for s in (both.a, both.b) for p in PARTS]
    r = both.b.client.post("/api/same/look", headers=both.b.h,
                           json={"parts": list(PARTS)})
    got = {p["id"]: p for p in r.json()["parts"]}
    row = next(x for x in got["groups"]["rows"] if x["key"] == "group/clash")
    assert row["here"] is None and "Clash games" in row["there"]["en"]
    assert row["both_is"] == "there"
    row = next(x for x in got["limits"]["rows"]
               if x["key"] == "warn-after")
    assert (row["here"]["en"], row["there"]["en"]) == ("3", "7")
    assert [values(s, p) for s in (both.a, both.b) for p in PARTS] == was
    assert set(states(both.a).values()) == {"off"}
    # No secret in it, not even a hash.
    for word in (BOT, TOKEN, "scrypt", both.b.cfg.peer_api_secret):
        assert word not in r.text


def test_an_empty_side_wipes_nothing_unless_an_admin_says_so(both):
    fill(both.a)
    before = {p: values(both.a, p) for p in PARTS}
    tick(both, *PARTS, how="both", by=both.b)       # the empty one asks
    for p in PARTS[:-1]:
        for k, v in before[p].items():
            assert values(both.b, p)[k] == v, (p, k)
    both.a.client.post("/api/same/off", headers=both.a.h,
                       json={"part": "groups"})
    with both.b.choices.file.changing() as d:
        d["groups"], d["kinds"], d["parts"], d["own_kinds"] = {}, {}, {}, {}
    # It says so: this side's, which is nothing.
    tick(both, "groups", how="here", by=both.b)
    assert values(both.a, "groups") == values(both.b, "groups") == {}


def test_both_put_together_keeps_what_each_has(both):
    a, b = both.a.choices, both.b.choices
    for side, key, en in ((a, "own-aaaaaaaa", "School"),
                          (b, "own-bbbbbbbb", "school")):
        with side.file.changing() as d:
            d["own_kinds"][key] = {"en": en, "fa": "مدرسه", "colour": 2,
                                   "by": "x", "at": 1}
    a.set_kind("clash", "game", "x")
    b.set_kind("clash", "other", "x")
    with a.file.changing() as d:
        d["groups"]["clash"] = {"pin": True, "by": "x", "at": 1}
    with b.file.changing() as d:
        d["groups"]["clash"] = {"platforms": ["pc"], "en": "Clash",
                                "by": "x", "at": 1}
        d["groups"]["codm"] = {"kind": "own-bbbbbbbb", "by": "x", "at": 1}
    tick(both, "groups")
    agree(both, "groups")
    got = values(both.a, "groups")
    # One kind of that name, and the group there goes by it; a field that
    # is empty here is filled from there.
    assert [k for k in got if k.startswith("kind/")] == ["kind/own-aaaaaaaa"]
    assert got["group/codm"] == {"kind": "own-aaaaaaaa"}
    assert got["group/clash"] == {"kind": "game", "pin": True,
                                  "platforms": ["pc"], "en": "Clash"}


def test_a_bot_is_never_put_together_out_of_two(both):
    telegram(both.a, token=BOT, chat=GROUP, topic=5)
    telegram(both.b, token=OTHER_BOT, chat="-1009876543210",
             kinds={"games": {"chat": "", "topic": 7}})
    tick(both, "telegram")
    agree(both, "telegram")
    tg = both.b.state.telegram.current()
    assert (tg["token"], tg["chat"], tg["kinds"]) == (BOT, GROUP, {})


def test_what_changed_since_the_preview_is_looked_at_again(both):
    fill(both.a)
    look = both.a.client.post("/api/same/look", headers=both.a.h,
                              json={"parts": ["groups"]}).json()
    CHANGES["groups"](both.b, 0)
    r = both.a.client.post("/api/same/choose", headers=both.a.h, json={
        "token": look["token"], "how": {"groups": "here"}})
    assert r.status_code == 400 and "changed since" in r.json()["detail"][
        "en"], r.text
    assert set(states(both.a).values()) == {"off"}
    r = both.a.client.post("/api/same/choose", headers=both.a.h, json={
        "token": "none", "how": {"groups": "here"}})
    assert r.status_code == 400


def test_a_choice_that_cannot_be_is_refused(both):
    for n in range(8):
        for side, port in ((both.a, 1000), (both.b, 2000)):
            side.choices.add_test(f"T{n}", "example.com", port + n, "tcp",
                                  "clash", "x")
    look = both.a.client.post("/api/same/look", headers=both.a.h,
                              json={"parts": ["tests"]}).json()
    r = both.a.client.post("/api/same/choose", headers=both.a.h, json={
        "token": look["token"], "how": {"tests": "both"}})
    assert r.status_code == 400 and str(gametests.MOST) in r.json()[
        "detail"]["en"], r.text
    assert len(values(both.a, "tests")) == len(values(both.b, "tests")) == 8


# --------------------------------------------------------------------------
# changed on both
# --------------------------------------------------------------------------

def rows(side, action: str) -> list[dict]:
    return [e for e in audit(side) if e["action"] == action]


@pytest.mark.parametrize("first_asks", ["earlier", "later"])
def test_the_later_change_wins_and_the_other_can_be_put_back(both,
                                                             first_asks):
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    for side, kind, name in ((both.a, "game", "one.example.net"),
                             (both.b, "download", "two.example.net")):
        r = side.client.post("/api/groups/kind", headers=side.h,
                             json={"group": "clash", "kind": kind})
        assert r.status_code == 200, r.text
        side.choices.hide(name, "x")
        beat(side)
        time.sleep(APART)
    both.net.at.update(where)
    for side in (both.a, both.b):
        side.same._next = 0
    beat(both.a if first_asks == "earlier" else both.b)
    agree(both)
    # One thing, not the whole part: what each had hidden is hidden on both.
    assert values(both.a, "groups")["group/clash"]["kind"] == "download"
    assert {"hidden/one.example.net", "hidden/two.example.net"} <= values(
        both.a, "decisions").keys()
    for side in (both.a, both.b):
        got = rows(side, "same:replaced")
        assert len(got) == 1, got
        assert "admin on ALPHA" in got[0]["detail"]
        assert "admin on BRAVO" in got[0]["detail"]
        assert len(side.same.view()["replaced"]) == 1
    # Put back, from either.
    which = both.b.same.view()["replaced"][0]["id"]
    r = both.b.client.post("/api/same/put-back", headers=both.b.h,
                           json={"id": which})
    assert r.status_code == 200, r.text
    agree(both)
    assert values(both.a, "groups")["group/clash"]["kind"] == "game"
    beat(both.a, both.b)
    assert values(both.b, "groups")["group/clash"]["kind"] == "game"


@pytest.mark.parametrize("gone_first", [True, False])
@pytest.mark.parametrize("asks", ["a", "b"])
def test_an_account_removed_here_and_changed_there_stays_removed(
        both, gone_first, asks):
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    steps = [lambda: (both.a.people.do("remove", "anna"), beat(both.a)),
             lambda: (both.b.people.do("password", "anna",
                                       "another long password"),
                      beat(both.b))]
    for step in steps if gone_first else reversed(steps):
        step()
        time.sleep(APART)
    both.net.at.update(where)
    for side in (both.a, both.b):
        side.same._next = 0
    beat(getattr(both, asks))
    beat(both.a, both.b)
    for side in (both.a, both.b):
        assert "anna" not in side.people.all()
        assert len(rows(side, "same:replaced")) == 1
        assert "scrypt" not in json.dumps(rows(side, "same:replaced"))


@pytest.mark.parametrize("asks", ["a", "b"])
def test_a_password_here_and_a_role_there_are_both_kept(both, asks):
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    both.a.people.do("password", "anna", "another long password")
    beat(both.a)
    both.b.people.do("role", "anna", role="viewer")
    beat(both.b)
    both.net.at.update(where)
    for side in (both.a, both.b):
        side.same._next = 0
    beat(getattr(both, asks))
    beat(both.b, both.a)
    agree(both)
    for side in (both.a, both.b):
        assert signs_in(side, "anna", "another long password")
        assert side.people.all()["anna"]["role"] == "viewer"
        assert rows(side, "same:replaced") == []


# --------------------------------------------------------------------------
# what happens while the two talk, and answers that are lost
# --------------------------------------------------------------------------

def during_answer(both, monkeypatch, act=lambda: None, lose=False) -> None:
    """`act` when the other server has answered the next talk, and this one
    has not got it yet. `lose`: it never gets it."""
    net, done = both.net, []

    def line(method, url, *rest):
        got = net(method, url, *rest)
        done.append(url)
        if url.endswith("/sealed") and len(done) == 2:
            act()
            if lose:
                raise peermod.PeerError("the line is cut")
        return got
    monkeypatch.setattr(peerapi, "transport", line)


def again(*sides) -> None:
    for side in sides:
        side.same._next = 0
        beat(side)


def test_what_changes_during_a_talk_is_told_in_the_next(both, monkeypatch):
    fill(both.a)
    tick(both, *PARTS, how="here")
    CHANGES["groups"](both.a, 0)
    during_answer(both, monkeypatch,
                  lambda: both.a.people.do("remove", "anna"))
    beat(both.a)
    monkeypatch.setattr(peerapi, "transport", both.net)
    assert "anna" in both.b.people.all()
    assert both.a.same._new(both.a.same.data())
    both.a.same.changed = True
    beat(both.a)
    assert "anna" not in both.b.people.all()
    agree(both)


def test_what_changes_again_during_a_talk_is_not_taken_for_agreed(
        both, monkeypatch):
    """The other server has the first change, and not the second."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    both.a.people.do("password", "anna", "the first new password")
    during_answer(both, monkeypatch, lambda: both.a.people.do(
        "password", "anna", "the second new password"))
    beat(both.a)
    monkeypatch.setattr(peerapi, "transport", both.net)
    assert signs_in(both.b, "anna", "the first new password")
    assert both.a.same._new(both.a.same.data())
    # And what they have in common is the first one, not the one before it.
    time.sleep(APART)
    both.b.people.do("role", "anna", role="viewer")
    again(both.b, both.a)
    agree(both)
    for side in (both.a, both.b):
        assert signs_in(side, "anna", "the second new password")
        assert side.people.all()["anna"]["role"] == "viewer"
        assert rows(side, "same:replaced") == []


def test_unticked_during_a_talk_is_told_in_the_next(both, monkeypatch):
    fill(both.a)
    tick(both, *PARTS, how="here")
    CHANGES["decisions"](both.a, 0)
    where = dict(both.net.at)

    def off() -> None:              # and it cannot say so at once
        both.net.at.clear()
        both.a.same.switch_off("groups", "admin")
        both.net.at.update(where)
    during_answer(both, monkeypatch, off)
    beat(both.a)
    monkeypatch.setattr(peerapi, "transport", both.net)
    assert states(both.a)["groups"] == "off" != states(both.b)["groups"]
    assert both.a.same._new(both.a.same.data())
    again(both.a)
    assert states(both.b)["groups"] == "off"


def test_a_change_on_top_of_the_other_ones_gives_way_to_nothing(both,
                                                                 monkeypatch):
    """B has A's change and changes it once more; that B has it, A does not
    know yet. Nothing was changed at the same time."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    CHANGES["groups"](both.a, 0)
    during_answer(both, monkeypatch, lose=True)
    beat(both.a)
    monkeypatch.setattr(peerapi, "transport", both.net)
    time.sleep(APART)
    CHANGES["groups"](both.b, 1)
    again(both.b, both.a)
    agree(both)
    assert values(both.a, "groups")["group/clash"]["kind"] == "download"
    for side in (both.a, both.b):
        assert rows(side, "same:replaced") == []


@pytest.mark.parametrize("lost", [True, False])
def test_an_account_removed_during_a_talk_does_not_come_back(
        both, monkeypatch, lost):
    """Removed on one, and changed on the other before it has heard of it."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    if lost:                        # B says so, and A never hears it
        both.b.people.do("remove", "anna")
        gone, other = both.b, both.a
    else:                           # A does, when B has answered already
        gone, other = both.a, both.b
    CHANGES["groups"](both.a, 0)
    during_answer(both, monkeypatch, lose=lost, act=(
        (lambda: None) if lost else
        lambda: both.a.people.do("remove", "anna")))
    beat(both.a)
    monkeypatch.setattr(peerapi, "transport", both.net)
    assert "anna" not in gone.people.all() and "anna" in other.people.all()
    time.sleep(APART)
    other.people.do("password", "anna", "another long password")
    again(other, gone, other)
    for side in (both.a, both.b):
        assert "anna" not in side.people.all()
        assert len(rows(side, "same:replaced")) == 1
    agree(both)


def test_what_was_switched_off_stays_so_whatever_was_agreed_before(both):
    """What the two last had in common is always the last that both had."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    both.a.people.do("disable", "anna")
    beat(both.a)
    time.sleep(APART)
    both.b.people.do("enable", "anna")
    CHANGES["groups"](both.a, 0)
    beat(both.a, both.b)            # A asks first, B has the later one
    assert both.a.people.all()["anna"]["disabled"] is False
    where = dict(both.net.at)
    both.net.at.clear()
    time.sleep(APART)
    both.b.people.do("disable", "anna")
    beat(both.b)
    time.sleep(APART)
    both.a.people.do("password", "anna", "another long password")
    beat(both.a)
    both.net.at.update(where)
    again(both.a, both.b)
    for side in (both.a, both.b):
        assert side.people.all()["anna"]["disabled"] is True
        assert signs_in(side, "anna", "another long password")


@pytest.mark.parametrize("asks", ["a", "b"])
def test_an_account_out_of_two_changes_survives_a_lost_answer(
        both, monkeypatch, asks):
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    both.a.people.do("password", "anna", "another long password")
    beat(both.a)
    time.sleep(APART)
    both.b.people.do("role", "anna", role="viewer")
    beat(both.b)
    both.net.at.update(where)
    one = getattr(both, asks)
    one.same._next = 0
    during_answer(both, monkeypatch, lose=True)
    beat(one)
    monkeypatch.setattr(peerapi, "transport", both.net)
    again(both.a, both.b, both.a)
    agree(both)
    for side in (both.a, both.b):
        assert signs_in(side, "anna", "another long password")
        assert side.people.all()["anna"]["role"] == "viewer"
        assert rows(side, "same:replaced") == []


def test_an_account_that_was_not_written_yet_is_not_lost_with_the_process(
        both, monkeypatch):
    """Put together out of two changes while an update runs here, the answer
    cut off, and then the dashboard starts again."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    both.a.people.do("password", "anna", "another long password")
    beat(both.a)
    time.sleep(APART)
    both.b.people.do("role", "anna", role="viewer")
    beat(both.b)
    both.net.at.update(where)
    both.b.same._next = 0
    during_answer(both, monkeypatch, lose=True)
    with oplock.held("update"):
        beat(both.b)                    # A has put it together
    monkeypatch.setattr(peerapi, "transport", both.net)
    assert both.a.same._give
    assert both.a.people.all()["anna"]["role"] == "operator"
    restart(both.a)
    again(both.a, both.b, both.a)
    agree(both)
    for side in (both.a, both.b):
        assert signs_in(side, "anna", "another long password")
        assert side.people.all()["anna"]["role"] == "viewer"
        assert rows(side, "same:replaced") == []


def test_the_later_of_two_common_states_counts(both, monkeypatch):
    """B's last answer was lost: what it knows the two to have had in common
    is older than what A knows."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    both.b.people.do("disable", "anna")
    during_answer(both, monkeypatch, lose=True)
    beat(both.b)                        # A has it, and B does not know that
    monkeypatch.setattr(peerapi, "transport", both.net)
    assert both.a.people.all()["anna"]["disabled"] is True
    time.sleep(APART)
    both.b.people.do("enable", "anna")
    time.sleep(APART)
    both.a.people.do("password", "anna", "another long password")
    again(both.a, both.b)
    agree(both)
    for side in (both.a, both.b):
        assert side.people.all()["anna"]["disabled"] is False
        assert signs_in(side, "anna", "another long password")


@pytest.mark.parametrize("merged", [False, True])
def test_a_change_here_before_what_came_was_written(both, monkeypatch,
                                                    merged):
    """An update holds the lock while a new password arrives, and somebody
    changes the role here in that moment. `merged`: this server had changed
    the account already."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    if merged:
        both.b.people.do("disable", "anna")
        beat(both.b)
        time.sleep(APART)
    both.a.people.do("password", "anna", "another long password")
    beat(both.a)
    both.net.at.update(where)
    with oplock.held("update"):
        again(both.a)
        assert not signs_in(both.b, "anna", "another long password")
        time.sleep(APART)
        both.b.people.do("role", "anna", role="viewer")
        again(both.b)
    again(both.a, both.b, both.a, both.b)
    agree(both)
    for side in (both.a, both.b):
        assert signs_in(side, "anna", "another long password")
        assert side.people.all()["anna"]["role"] == "viewer"
        assert side.people.all()["anna"]["disabled"] is merged
        assert rows(side, "same:replaced") == []


def test_an_account_made_on_both_is_off_if_one_has_switched_it_off(both):
    """Nothing says what the two had in common: rather too strict."""
    tick(both, "accounts")
    where = dict(both.net.at)
    both.net.at.clear()
    both.a.people.do("add", "zoe", "a long enough password", "viewer")
    both.a.people.do("disable", "zoe")
    beat(both.a)
    time.sleep(APART)
    both.b.people.do("add", "zoe", "another long password", "viewer")
    beat(both.b)
    both.net.at.update(where)
    again(both.a, both.b, both.a)
    agree(both, "accounts")
    assert both.a.people.all()["zoe"]["disabled"] is True


def test_what_gave_way_is_told_although_the_line_was_cut(both, monkeypatch):
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    for n, side in enumerate((both.a, both.b)):
        CHANGES["groups"](side, n)
        beat(side)
        time.sleep(APART)
    both.net.at.update(where)
    both.a.same._next = 0
    during_answer(both, monkeypatch, lose=True)
    beat(both.a)
    monkeypatch.setattr(peerapi, "transport", both.net)
    again(both.b, both.a)
    for side in (both.a, both.b):
        assert len(rows(side, "same:replaced")) == 1
        assert not side.same._new(side.same.data())


def test_a_thing_that_is_ahead_there_and_not_written_waits(both):
    """The row comes without its value: that is not `removed`."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    b = both.b.same
    d, was = b.data(), values(both.b, "accounts")
    row = dict(d["things"]["accounts/user/anna"])
    back = b.hear({"what": "things", "id": d["other"], "now": time.time(),
                   "offset": 0, "allow": [], "ticks": {}, "lost": [],
                   "things": {"accounts/user/anna": [
                       time.time() + 5, d["other"], "eve", [0.0, "", None, None, None]]}})
    assert "error" not in back
    assert b.data()["things"]["accounts/user/anna"] == row
    beat(both.b)
    assert values(both.b, "accounts") == was


def test_a_limit_that_was_left_out_a_moment_ago_is_not_taken(both):
    """The other server has said its own before it heard of that."""
    tick(both, "limits", how="here", skip=["limits/warn-after"])
    b = both.b.same
    d, was = b.data(), values(both.b, "limits")
    b.hear({"what": "things", "id": d["other"], "now": time.time(),
            "offset": 0, "allow": [], "ticks": {}, "lost": [],
            "things": {"limits/warn-after": [
                time.time() + 5, d["other"], "eve", [0.0, "", None, None, None],
                {"warn_after": "44"}]}})
    restart(both.b)
    assert values(both.b, "limits") == was


def test_after_a_talk_with_changes_there_is_silence(both, monkeypatch):
    """Both know that the other one has it, so nothing more is said."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    for side, n in ((both.a, 0), (both.b, 1), (both.a, 2)):
        CHANGES["groups"](side, n)
        beat(side)
        beat(both.a, both.b)
        assert not both.a.same._new(both.a.same.data())
        assert not both.b.same._new(both.b.same.data())
    # Not even about something that the other one, a version before, does
    # not know.
    limits = both.b.same.parts["limits"]
    monkeypatch.setattr(limits, "knows", lambda key: key != "warn-after")
    monkeypatch.setattr(limits, "read", lambda _read=limits.read: {
        k: v for k, v in _read().items() if k != "warn-after"})
    beat(both.b, both.a)
    CHANGES["limits"](both.a, 1)
    beat(both.a)
    assert not both.a.same._new(both.a.same.data())


# --------------------------------------------------------------------------
# a later version there, and a server that takes no part
# --------------------------------------------------------------------------

def test_what_a_later_version_has_more_is_left_alone(both):
    fill(both.a)
    tick(both, *PARTS, how="here")
    b = both.b.same
    with b._lock, b.file.changing() as d:
        said = json.loads(json.dumps(b._say(d)))
    new = [time.time() + 1, said["id"], "x", [0.0, "", None, None, None], {"a": "1"}]
    said["things"].update({"limits/of-a-later-version": new,
                           "nothing/known": new})
    said["ticks"]["part:nothing"] = said["ticks"][
        "skip:limits/of-a-later-version"] = {
            "yes": True, "at": time.time() + 1, "on": said["id"], "by": "x"}
    assert "error" not in both.a.same.hear({"what": "things", **said})
    r = both.a.client.get("/api/same")
    assert r.status_code == 200 and "later-version" not in r.text
    CHANGES["groups"](both.a, 1)
    beat(both.a, both.b)
    agree(both)
    assert set(states(both.a).values()) == {"same"}


def test_a_server_that_takes_no_part_gives_nothing_and_takes_nothing(both):
    telegram(both.a, token=BOT, chat=GROUP)
    r = both.a.client.post("/api/settings/peer/same", headers=both.a.h,
                           json={"accept": False})
    assert r.status_code == 200 and r.json()["accepts"] is False, r.text
    assert rows(both.a, "settings:peer-same")[0]["target"] == "no"
    before = {p: values(both.a, p) for p in PARTS}
    r = both.b.client.post("/api/same/look", headers=both.b.h,
                           json={"parts": list(PARTS)})
    assert r.status_code == 502 or r.status_code == 400
    assert "ALPHA does not let" in r.text and BOT not in r.text
    # Asked past the page, by a server that has the secret of the pair.
    link = peerapi.link_of(both.b.cfg)
    back = sealed.ask(link, {"what": "look", "parts": list(PARTS)})
    assert set(back) == {"error"}
    # Nor does it ask by itself, also with something ticked before.
    both.a.client.post("/api/settings/peer/same", headers=both.a.h,
                       json={"accept": True})
    tick(both, "groups")
    both.a.client.post("/api/settings/peer/same", headers=both.a.h,
                       json={"accept": False})
    was = values(both.b, "groups")
    CHANGES["groups"](both.a, 0)
    both.a.same._next = 0
    assert not both.a.same.due()
    beat(both.a)
    assert values(both.b, "groups") == was
    CHANGES["groups"](both.b, 1)
    beat(both.b)
    assert values(both.a, "groups")["group/clash"]["kind"] == "game"
    assert both.a.client.get("/api/same").json()["not_now"]
    # And back.
    both.a.client.post("/api/settings/peer/same", headers=both.a.h,
                       json={"accept": True})
    again(both.b, both.a)
    agree(both, "groups")
    assert values(both.a, "accounts") == before["accounts"]


def test_who_is_read_for_a_comparison_has_it_in_its_audit_log(both):
    assert both.b.client.post("/api/same/look", headers=both.b.h, json={
        "parts": ["accounts", "telegram"]}).status_code == 200
    [row] = [r for r in rows(both.a, "same:look")
             if r["actor"] == "peer:BRAVO"]
    assert row["target"] == "accounts, telegram"


def test_two_admins_at_once_on_both(both):
    """Many changes on each, while both talk all the time."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    wrong = []

    def work(side, who: str) -> None:
        try:
            for n in range(8):
                side.choices.hide(f"{who}{n}.example.net", who)
                side.choices.set_kind("clash", ("game", "other")[n % 2], who)
                side.same._next = 0
                side.same.step()
        except Exception as exc:  # noqa: BLE001 - told by the test
            wrong.append(repr(exc))
    threads = [threading.Thread(target=work, args=(s, w)) for s, w in (
        (both.a, "a"), (both.b, "b"), (both.a, "c"), (both.b, "d"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not wrong
    for side in (both.a, both.b, both.a):
        side.same._next = 0
        beat(side)
    agree(both)
    hidden = values(both.a, "decisions")
    assert all(f"hidden/{w}{n}.example.net" in hidden
               for w in "abcd" for n in range(8))


# --------------------------------------------------------------------------
# a line, a clock, an old version
# --------------------------------------------------------------------------

def test_a_server_that_was_off_for_a_week(both, monkeypatch):
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = both.net.at.pop((both.b.addr, both.b.port))
    # BRAVO has something of its own from just before it went off.
    both.b.choices.hide("late.example.net", "x")
    both.a.people.do("remove", "anna")
    CHANGES["groups"](both.a, 1)
    began = time.monotonic()
    beat(both.a)
    assert time.monotonic() - began < 2         # nobody waits for it
    assert states(both.a)["groups"] == "waiting"
    assert "BRAVO" in both.a.same.view()["error"]["en"] or both.a.same.view()[
        "error"]
    # Tried again, less and less often, and never in between.
    waits = []
    for _ in range(7):
        both.a.same._next = 0
        both.a.same.step()
        waits.append(both.a.same._next - time.monotonic())
    assert [round(w) for w in waits] == [30, 60, 120, 300, 300, 300, 300]
    assert not both.a.same.due()
    # What the page needs does not wait either.
    began = time.monotonic()
    assert both.a.client.get("/api/same").status_code == 200
    assert time.monotonic() - began < 1
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 7 * 86400)
    monkeypatch.setattr(sameparts.time, "time", time.time)
    for s in (both.a, both.b):
        s.h = login(s.client, password="correct horse battery staple")
    both.a.choices.hide("week.example.net", "x")
    both.a.same._next = 0
    beat(both.a)
    both.net.at[(both.b.addr, both.b.port)] = where
    both.b.same._next = 0
    beat(both.b)                                # it asks when it is back
    agree(both)
    assert "anna" not in both.b.people.all()
    assert {"hidden/late.example.net", "hidden/week.example.net"} <= values(
        both.a, "decisions").keys()


@pytest.mark.parametrize("wrong", ["a", "b"])
@pytest.mark.parametrize("by", [300, -300])
def test_clocks_five_minutes_apart(both, monkeypatch, wrong, by):
    """The later change wins by the time of the pair, and a change to what
    the other server has just made always counts as later."""
    side = getattr(both, wrong)
    real_sign, real_check = peerapi.sign, peerapi.Gate.look
    now = threading.local()

    class Clock:
        """time.time() by whose turn it is."""
        def __call__(self) -> float:
            return REAL() + (by if getattr(now, "wrong", False) else 0)
    REAL = time.time
    clock = Clock()
    for mod in (same, sameparts, peerapi):
        monkeypatch.setattr(mod, "time", type("T", (), {
            "time": staticmethod(clock), "monotonic": staticmethod(
                time.monotonic)}))
    for s in (both.a, both.b):
        for name in ("step", "hear", "talk", "choose"):
            def run(*a, _f=getattr(s.same, name), _w=s is side, **kw):
                was = getattr(now, "wrong", False)
                now.wrong = _w
                try:
                    return _f(*a, **kw)
                finally:
                    now.wrong = was
            monkeypatch.setattr(s.same, name, run)
    # The signature's own check: each by its own clock.
    monkeypatch.setattr(peerapi, "sign", real_sign)
    monkeypatch.setattr(peerapi.Gate, "look", real_check)
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    CHANGES["groups"](both.a, 0)
    beat(both.a)
    time.sleep(APART)
    CHANGES["groups"](both.b, 1)                # really the later one
    beat(both.b)
    both.net.at.update(where)
    for s in (both.a, both.b):
        s.same._next = 0
    beat(both.a, both.b)
    agree(both)
    assert values(both.a, "groups")["group/clash"]["kind"] == "download"
    # Back and forth: each change counts, whoever's clock is behind.
    for n, s in enumerate((both.a, both.b, both.a, both.b)):
        CHANGES["groups"](s, n % 3)
        beat(s)
        agree(both, "groups")
        assert values(both.a, "groups")["group/clash"]["kind"] == (
            "game", "download", "other")[n % 3]


@pytest.mark.parametrize("cut", [1, 2])
@pytest.mark.parametrize("before", [True, False])
def test_a_line_that_is_cut_in_the_middle(both, monkeypatch, cut, before):
    """At the first or the second request, before it arrives or before its
    answer does: the next talk ends the same."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    CHANGES["groups"](both.a, 0)
    both.a.choices.hide("cut.example.net", "x")
    net, n = both.net, 0

    def line(method, url, *rest):
        nonlocal n
        n += 1
        if n == cut and before:
            raise peermod.PeerError("the line is cut")
        got = net(method, url, *rest)
        if n == cut:
            raise peermod.PeerError("the line is cut")
        return got
    monkeypatch.setattr(peerapi, "transport", line)
    beat(both.a)
    assert states(both.a)["groups"] == "waiting"
    if before or cut == 1:
        assert values(both.a, "groups") != values(both.b, "groups")
    CHANGES["groups"](both.b, 1)
    both.a.same._next = 0
    beat(both.a, both.b)
    agree(both)
    assert values(both.a, "groups")["group/clash"]["kind"] == "download"
    assert set(states(both.a).values()) == {"same"}


def test_a_choice_that_did_not_go_over_leaves_the_other_parts_as_they_are(
        both, monkeypatch):
    fill(both.a)
    tick(both, "groups", how="here")
    look = both.a.client.post("/api/same/look", headers=both.a.h,
                              json={"parts": ["decisions"]}).json()

    def cut(by=None):
        raise peermod.PeerError("the line is cut")
    with monkeypatch.context() as m:
        m.setattr(both.a.same, "talk", cut)
        r = both.a.client.post("/api/same/choose", headers=both.a.h, json={
            "token": look["token"], "how": {"decisions": "here"},
            "skip": []})
    assert r.status_code >= 400
    assert states(both.a)["groups"] == "same"
    assert states(both.a)["decisions"] == "off"


def test_the_same_name_with_another_password_is_said_to_differ(both):
    for side, word in ((both.a, "one long password"),
                       (both.b, "another long password")):
        side.people.do("add", "anna", word, "operator")
        side.people.do("add", "ben", word, "operator" if side is both.a
                       else "viewer")
    got = both.a.client.post("/api/same/look", headers=both.a.h,
                             json={"parts": ["accounts"]}).json()
    rows_ = {r["key"]: r for r in got["parts"][0]["rows"]}
    assert rows_["user/anna"]["here"] == rows_["user/anna"]["there"]
    assert rows_["user/anna"]["secret"] is True
    assert rows_["user/ben"]["secret"] is False


def test_a_line_cut_during_the_first_choice_leaves_it_unmade(both,
                                                             monkeypatch):
    fill(both.a)
    look = both.a.client.post("/api/same/look", headers=both.a.h,
                              json={"parts": list(PARTS)}).json()
    net, n = both.net, 0

    def line(method, url, *rest):
        nonlocal n
        n += 1
        if n > 2:                   # it has looked again, and then
            raise peermod.PeerError("the line is cut")
        return net(method, url, *rest)
    monkeypatch.setattr(peerapi, "transport", line)
    was = [values(s, p) for s in (both.a, both.b) for p in PARTS]
    r = both.a.client.post("/api/same/choose", headers=both.a.h, json={
        "token": look["token"], "how": dict.fromkeys(PARTS, "there")})
    assert r.status_code == 502 and "BRAVO" in r.json()["detail"]["en"]
    assert set(states(both.a).values()) == set(
        states(both.b).values()) == {"off"}
    assert [values(s, p) for s in (both.a, both.b) for p in PARTS] == was


def test_a_choice_that_ends_with_the_process_wipes_nothing(both,
                                                          monkeypatch):
    """Take the empty side's, and the dashboard is killed before the other
    server has heard of it."""
    fill(both.a)
    was = {p: values(both.a, p) for p in PARTS}
    look = both.a.client.post("/api/same/look", headers=both.a.h,
                              json={"parts": list(PARTS)}).json()

    class Killed(BaseException):
        pass

    def killed(by=None):
        raise Killed
    with monkeypatch.context() as m, pytest.raises(Killed):
        m.setattr(both.a.same, "talk", killed)
        both.a.same.choose(look["token"], dict.fromkeys(PARTS, "there"), [],
                           "admin")
    restart(both.a)
    again(both.a, both.b, both.a, both.b)
    agree(both)
    for p in ("groups", "accounts", "decisions", "tests"):
        assert was[p].items() <= values(both.a, p).items()


def test_an_old_word_does_not_untick(both):
    tick(both, "groups")
    old = {"what": "things", **json.loads(json.dumps(
        both.b.same._say(both.b.same.data())))}
    both.b.client.post("/api/same/off", headers=both.b.h,
                       json={"part": "groups"})
    beat(both.b)
    assert states(both.a)["groups"] == "off"
    both.a.same.hear(old)
    assert states(both.a)["groups"] == "off"


def test_an_older_dashboard_on_the_other_side(both, monkeypatch):
    monkeypatch.setattr(peerapi, "transport", lambda *a: (
        404, {}, b'{"detail":"Not Found"}'))
    r = both.a.client.post("/api/same/look", headers=both.a.h,
                           json={"parts": ["groups"]})
    assert r.status_code == 502 and sealed.MIN_VERSION in r.json()["detail"][
        "en"], r.text
    got = both.a.client.get("/api/same").json()
    assert got["older"] is True and set(states(both.a).values()) == {"off"}


def test_a_dashboard_that_went_back_to_an_older_version(both, monkeypatch):
    """It leaves same.json alone, and here nothing is lost."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    net = both.net
    monkeypatch.setattr(peerapi, "transport", lambda *a: (
        404, {}, b'{"detail":"Not Found"}'))
    CHANGES["groups"](both.a, 0)
    beat(both.a)
    view = both.a.same.view()
    assert view["older"] and sealed.MIN_VERSION in view["error"]["en"]
    monkeypatch.setattr(peerapi, "transport", net)
    both.a.same._next = 0
    beat(both.a)
    agree(both)
    assert both.a.same.view()["older"] is False


# --------------------------------------------------------------------------
# the last admin, and whose session ends
# --------------------------------------------------------------------------

def test_there_is_always_an_admin_who_can_sign_in(both):
    """Each server's admin switches the other one off, at the same time."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    where = dict(both.net.at)
    both.net.at.clear()
    both.a.people.do("disable", "anna")
    beat(both.a)
    both.b.people.do("disable", "admin")
    beat(both.b)
    both.net.at.update(where)
    for _ in range(3):
        for side in (both.a, both.b):
            side.same._next = 0
            beat(side)
    agree(both)
    got = both.a.people.all()
    active = [n for n, u in got.items()
              if u["role"] == "operator" and not u["disabled"]]
    assert len(active) == 1
    assert rows(both.a, "same:accounts") and rows(both.b, "same:accounts")


def test_a_choice_without_an_admin_is_refused(both):
    look = both.a.client.post("/api/same/look", headers=both.a.h,
                              json={"parts": ["accounts"]}).json()
    real = sameparts.Accounts.read
    both.a.same.parts["accounts"].read = lambda: {
        k: v for k, v in real(both.a.same.parts["accounts"]).items()
        if k != "user/admin"}
    both.a.same._plans[look["token"]]["here"]["accounts"] = sameparts.digest(
        both.a.same.parts["accounts"].read())
    r = both.a.client.post("/api/same/choose", headers=both.a.h, json={
        "token": look["token"], "how": {"accounts": "here"}})
    assert r.status_code == 400 and "admin" in r.json()["detail"]["en"]


@pytest.mark.parametrize("what", ["remove", "disable", "password"])
def test_who_is_removed_here_is_signed_out_there_at_once(both, what):
    fill(both.a)
    tick(both, *PARTS, how="here")
    c = both.b.client
    c.cookies.clear()
    c.post("/login", data={"username": "anna",
                           "password": "a long enough password"})
    assert c.get("/api/me").status_code != 401
    ended = []
    both.b.people.ended = ended.append
    both.a.people.do(what, "anna", "another long password"
                     if what == "password" else "")
    beat(both.a)
    assert ended == ["anna"]
    assert c.get("/api/settings/users").status_code == 401


def test_accounts_of_the_config_file_go_over_and_stay_in_it(both):
    """The three of [auth] are accounts like the others: another password of
    one of them stands in the other server's config.ini as well."""
    tick(both, "accounts")
    both.a.people.do("password", "viewer", "a new viewer password")
    beat(both.a)
    new = load(str(both.b.path))
    assert auth.verify_password("a new viewer password",
                                new.viewer_password_hash)
    assert signs_in(both.b, "viewer", "a new viewer password")
    assert new.secret_key == both.b.cfg.secret_key
    assert not settings.staged(both.b.cfg)


# --------------------------------------------------------------------------
# an old file put back, a clone, another pairing
# --------------------------------------------------------------------------

def test_a_restored_backup_does_not_overwrite_the_other(both, tmp_path):
    fill(both.a)
    tick(both, *PARTS, how="here")
    etc = pathlib.Path(both.b.path).parent
    names = ("users.json", "choices.json", "systems.json")
    old = {n: (etc / n).read_bytes() for n in names}
    CHANGES["groups"](both.a, 0)
    CHANGES["decisions"](both.a, 1)
    CHANGES["telegram"](both.a, 1)
    both.a.people.do("remove", "anna")
    beat(both.a)
    agree(both)
    now = {p: values(both.a, p) for p in PARTS}
    for n in names:
        (etc / n).write_bytes(old[n])
    assert "anna" in both.b.people.all()
    beat(both.b)
    agree(both)
    assert {p: values(both.a, p) for p in PARTS} == now
    assert any("older file" in e["detail"] for e in audit(both.b))
    # And everything put back, with what it knew of the pair.
    everything = {n: (etc / n).read_bytes() for n in (*names, "same.json")}
    CHANGES["groups"](both.a, 2)
    beat(both.a)
    now = values(both.a, "groups")
    for n, data in everything.items():
        (etc / n).write_bytes(data)
    both.b.same._next = 0
    beat(both.b)
    agree(both)
    assert values(both.a, "groups") == now


def test_a_config_that_was_put_back_waits_for_a_decision(both):
    fill(both.a)
    tick(both, *PARTS, how="here")
    old = both.b.path.read_text()
    limit(both.a, "alerts", warn_after=21)
    beat(both.a)
    if both.b.same.parts["limits"].waits:
        restart(both.b)
    beat(both.b)
    agree(both, "limits")
    copies = settings.backups(str(both.b.path))
    assert old in [pathlib.Path(p).read_text() for p in copies]
    both.b.path.write_text(old)
    restart(both.b)
    beat(both.b, both.a, both.b)
    assert values(both.a, "limits")["warn-after"] == {"warn_after": "21"}
    row = next(p for p in both.b.same.view()["parts"] if p["id"] == "limits")
    assert row["state"] == "differs" and row["apart"][0]["held"] is True
    # The pair's again, or this one's for both.
    r = both.b.client.post("/api/same/settle", headers=both.b.h, json={
        "key": "limits/warn-after", "whose": "there"})
    assert r.status_code == 200, r.text
    restart(both.b)
    beat(both.b)
    assert values(both.b, "limits")["warn-after"] == {"warn_after": "21"}
    # By hand is no old file: it goes over.
    limit(both.b, "alerts", warn_after=33)
    beat(both.b)
    assert load(str(both.a.path)).alerts_warn_after == 33


def test_accounts_of_a_config_that_was_put_back_stay_as_they_are_now(both):
    """The old password of an account in [auth] does not come back."""
    tick(both, "accounts")
    old = both.b.path.read_text()
    both.a.people.do("password", "viewer", "a new viewer password")
    beat(both.a, both.b)
    assert signs_in(both.b, "viewer", "a new viewer password")
    both.b.path.write_text(old)
    os.utime(both.b.path, (1, 1))
    restart(both.b)
    assert not signs_in(both.b, "viewer", "a new viewer password")
    again(both.b, both.a, both.b)
    for side in (both.a, both.b):
        assert signs_in(side, "viewer", "a new viewer password")


def test_two_that_say_they_are_the_same_server_exchange_nothing(both):
    fill(both.a)
    tick(both, *PARTS, how="here")
    was = values(both.b, "groups")
    b = both.b.same
    said = {"what": "things", **both.a.same._say(both.a.same.data())}
    back = b.hear({**said, "id": b.data()["id"]})
    assert "one of the two is a copy" in back["error"]["en"]
    assert values(both.b, "groups") == was


def test_with_another_pairing_nothing_is_ticked_from_the_first_moment(both):
    tick(both, *PARTS)
    both.b.cfg.peer_api_secret = "ab" * 32
    assert set(states(both.b).values()) == {"off"}


def test_a_clone_sends_and_takes_nothing(both, monkeypatch):
    fill(both.a)
    tick(both, *PARTS, how="here")
    monkeypatch.setattr(identity, "clone_warning", lambda cfg: (
        {"en": "it may be a clone", "fa": "شاید کلون است"}
        if cfg is both.a.cfg else None))
    was = values(both.b, "groups")
    CHANGES["groups"](both.a, 0)
    beat(both.a)
    assert values(both.b, "groups") == was
    assert both.a.same.view()["not_now"]["en"] == "it may be a clone"
    CHANGES["decisions"](both.b, 0)
    here = values(both.a, "decisions")
    beat(both.b)
    assert values(both.a, "decisions") == here


def test_a_new_identity_and_an_ended_pairing_end_it(both):
    fill(both.a)
    tick(both, *PARTS, how="here")
    path = pathlib.Path(same.path_of(str(both.a.path)))
    assert path.stat().st_mode & 0o777 == 0o600
    assert same.forget(str(both.a.path)) and not path.exists()
    both.a.client.post("/api/settings/peer/unpair", headers=both.a.h)
    assert both.a.client.get("/api/same").json()["paired"] is False
    CHANGES["groups"](both.a, 0)
    both.a.same._next = 0
    assert not both.a.same.due()
    # Paired anew with another secret: nothing is ticked on either.
    both.b.client.post("/api/settings/peer/unpair", headers=both.b.h)
    assert not pathlib.Path(same.path_of(str(both.b.path))).exists()
    pair(both)
    assert set(states(both.a).values()) == set(
        states(both.b).values()) == {"off"}


# --------------------------------------------------------------------------
# the limits
# --------------------------------------------------------------------------

def test_a_limit_can_be_left_out_and_taken_in_again(both):
    limit(both.b, "alerts", warn_after=9)
    tick(both, "limits", how="here", skip=["limits/warn-after"])
    assert [values(s, "limits")["warn-after"]["warn_after"]
            for s in (both.a, both.b)] == ["3", "9"]
    assert states(both.b)["limits"] == "same"
    limit(both.a, "alerts", warn_after=4)
    beat(both.a, both.b)
    assert both.b.cfg.alerts_warn_after == 9
    r = both.b.client.post("/api/same/leave-out", headers=both.b.h, json={
        "key": "limits/warn-after", "out": False, "whose": "there"})
    assert r.status_code == 200, r.text
    restart(both.b)
    beat(both.b, both.a)
    assert both.b.cfg.alerts_warn_after == 4 == both.a.cfg.alerts_warn_after
    r = both.a.client.post("/api/same/leave-out", headers=both.a.h, json={
        "key": "limits/warn-after", "out": True})
    assert r.status_code == 200, r.text
    assert both.b.same.view()["left_out"][0]["key"] == "limits/warn-after"
    r = both.a.client.post("/api/same/leave-out", headers=both.a.h, json={
        "key": "groups/clash", "out": True})
    assert r.status_code == 400


def test_a_limit_never_deletes_the_log_of_the_other_server(both,
                                                           monkeypatch):
    fill(both.a)
    tick(both, *PARTS, how="here")
    monkeypatch.setattr(both.b.same.parts["limits"], "_deletes",
                        lambda new: 40)
    limit(both.a, "activity", hot_days=5, keep_days=10)
    was = both.b.restarts
    beat(both.a)
    assert both.b.restarts == was
    assert not both.b.same.parts["limits"].waits
    assert load(str(both.b.path)).activity_keep_days != 10
    row = next(p for p in both.b.same.view()["parts"] if p["id"] == "limits")
    assert row["state"] == "differs" and "40 days" in row["apart"][0]["why"][
        "en"]
    # And what is refused there stays as it is here, without more talk of it.
    beat(both.b, both.a)
    assert both.a.cfg.activity_keep_days == 10
    for side in (both.a, both.b):
        assert not side.same._new(side.same.data())
        assert not side.same._missing(side.same.data())


def test_after_a_refused_limit_a_later_one_is_asked_for_until_it_is_written(
        both, monkeypatch):
    fill(both.a)
    tick(both, *PARTS, how="here")
    with monkeypatch.context() as m:
        m.setattr(both.b.same.parts["limits"], "_deletes", lambda new: 40)
        limit(both.a, "activity", hot_days=5, keep_days=10)
        beat(both.a)
    time.sleep(APART)
    limit(both.a, "activity", hot_days=5, keep_days=11)
    with oplock.held("update"):
        beat(both.a)
    assert load(str(both.b.path)).activity_keep_days not in (10, 11)
    assert both.b.same._missing(both.b.same.data())
    again(both.b)
    assert load(str(both.b.path)).activity_keep_days == 11


def test_a_limit_left_out_during_a_talk_does_not_come_with_the_answer(
        both, monkeypatch):
    fill(both.a)
    tick(both, *PARTS, how="here")
    mine = both.a.cfg.alerts_warn_after
    limit(both.b, "alerts", warn_after=mine + 5)
    where = dict(both.net.at)

    def out() -> None:              # and it cannot say so at once
        both.net.at.clear()
        both.a.same.leave_out("limits/warn-after", True, "", "admin")
        both.net.at.update(where)
    during_answer(both, monkeypatch, out)
    both.a.same.talk()
    monkeypatch.setattr(peerapi, "transport", both.net)
    again(both.a, both.b)
    assert load(str(both.a.path)).alerts_warn_after == mine
    assert load(str(both.b.path)).alerts_warn_after == mine + 5


def test_new_limits_wait_for_a_change_of_both_lists_and_come_then(both):
    tick(both, "limits", how="here")
    both.b.state.turns.job.begin("both", False, "x", "admin")
    limit(both.a, "alerts", warn_after=9)
    beat(both.a)
    assert values(both.b, "limits")["warn-after"] != values(
        both.a, "limits")["warn-after"]
    both.b.state.turns.job.end(True)
    again(both.b, both.a)
    agree(both, "limits")
    assert states(both.b)["limits"] == "same"


def test_new_limits_wait_until_nothing_else_is_going_on(both):
    fill(both.a)
    tick(both, *PARTS, how="here")
    was = both.b.path.read_text()
    limit(both.a, "alerts", warn_after=12)
    assert both.b.state.write_lock.acquire(blocking=False)
    try:
        beat(both.a)
        assert both.b.path.read_text() == was
    finally:
        both.b.state.write_lock.release()
    both.a.same._next = 0
    both.b.same._next = 0
    both.b.same.step()
    assert both.b.same.parts["limits"].waits
    restart(both.b)
    agree(both, "limits")


# --------------------------------------------------------------------------
# secrets, roles, cost
# --------------------------------------------------------------------------

def test_no_secret_on_the_line_in_a_log_a_page_or_an_error(both, capfd,
                                                           monkeypatch):
    seen = []
    net = both.net

    def line(method, url, headers, body, timeout):
        got = net(method, url, headers, body, timeout)
        seen.append((json.dumps(headers), body or b"", got[2],
                     json.dumps(got[1])))
        return got
    monkeypatch.setattr(peerapi, "transport", line)
    fill(both.a)
    system(both.a)
    tick(both, *PARTS, how="here")
    telegram(both.b, token=OTHER_BOT)
    beat(both.b)
    where = dict(both.net.at)
    both.net.at.clear()
    telegram(both.a, token=BOT)
    beat(both.a)
    telegram(both.b, token="555555555:" + "third_made-up__" * 3)
    beat(both.b)
    both.net.at.update(where)
    both.a.same._next = 0
    beat(both.a)
    hashes = [u["hash"] for u in both.a.people.all().values()]
    secrets = [BOT, OTHER_BOT, "third_made-up", TOKEN, "scrypt$",
               both.a.cfg.peer_api_secret, *hashes]
    assert len(seen) > 6
    for row in seen:
        for part in row:
            data = part if isinstance(part, bytes) else part.encode()
            for word in secrets:
                assert word.encode() not in data
    pages = [s.client.get(u).text for s in (both.a, both.b)
             for u in ("/api/same", "/api/audit", "/api/settings")]
    out, err = capfd.readouterr()
    for text in (*pages, out, err, *(json.dumps(audit(s))
                                     for s in (both.a, both.b))):
        for word in secrets:
            assert word not in text


ROUTES = {"/api/same/look": {"parts": ["groups"]},
          "/api/same/choose": {"token": "x", "how": {"groups": "here"}},
          "/api/same/off": {"part": "groups"}, "/api/same/now": {},
          "/api/same/leave-out": {"key": "limits/restarts", "out": True},
          "/api/same/settle": {"key": "limits/restarts", "whose": "here"},
          "/api/same/put-back": {"id": "x"}}


@pytest.mark.parametrize("role", ["viewer", "support", "logs"])
def test_only_admins_may(both, role):
    side = both.a
    side.people.do("add", f"a-{role}", "a long enough password", role)
    side.client.cookies.clear()
    side.client.headers["x-test-from"] = "198.51.100.7"
    side.client.post("/login", data={"username": f"a-{role}",
                                     "password": "a long enough password"})
    h = {"X-CSRF-Token": side.client.get("/").text.split(
        'data-csrf="')[1].split('"')[0]}
    assert side.client.get("/api/same").status_code == 403
    for url, body in ROUTES.items():
        assert side.client.post(url, headers=h, json=body
                                ).status_code == 403, url


def test_an_admin_without_the_csrf_token_may_not_either(both):
    for url, body in ROUTES.items():
        assert both.a.client.post(url, json=body).status_code == 403, url


def test_odd_input_is_refused(both):
    for url, body in (("look", {"parts": [5]}), ("look", {"parts": None}),
                      ("choose", {"token": "x", "how": {"groups": 5}}),
                      ("choose", {"token": "x", "how": {}, "skip": [{}]}),
                      ("off", {"part": "nothing"}),
                      ("leave-out", {"key": "limits/restarts"}),
                      ("settle", {"key": "limits/none", "whose": "here"}),
                      ("put-back", {"id": "none"})):
        r = both.a.client.post(f"/api/same/{url}", headers=both.a.h,
                               json=body)
        assert r.status_code == 400, (url, body, r.text)


@pytest.mark.parametrize("bad", [
    {"what": "things"}, {"what": "things", "id": "x", "now": "?",
                         "allow": [], "ticks": {}, "things": {}},
    {"what": "look", "parts": 5}, {"what": "?"}, {},
    {"what": "things", "id": "x", "now": 1, "allow": [], "ticks": {},
     "things": {"groups/group/clash": [float("nan"), "x", "y",
                                       [0, "", None, None, None], {}]}},
    {"what": "things", "id": "x", "now": 1, "allow": [], "things": {},
     "ticks": {"skip:limits/restarts": {
         "yes": True, "at": float("inf"), "on": "x", "by": "y"}}},
    {"what": "things", "id": "x", "now": float("inf"), "allow": [],
     "ticks": {}, "things": {}}])
def test_what_is_not_usable_changes_nothing(both, bad):
    tick(both, "groups")
    was = values(both.b, "groups")
    assert "error" in both.b.same.hear(bad)
    assert values(both.b, "groups") == was


@pytest.mark.parametrize("key,value", [
    ("groups/group/clash", {"kind": "no-such-kind"}),
    ("groups/group/clash", {"kind": ["x"]}),
    ("groups/group/../x", {"kind": "game"}),
    ("groups/name/example.com", "sideways"),
    ("accounts/user/eve", {"role": "root", "hash": "x" * 30, "off": False}),
    ("accounts/user/eve", {"role": "viewer", "hash": "x\n[server]" * 4,
                           "off": False}),
    ("accounts/user/e\nve", {"role": "viewer", "hash": "x" * 30,
                             "off": False}),
    ("tests/x|y|z", {"label": "x", "group": "x"}),
    ("telegram/bot", {"token": "no token"}),
    ("telegram/grade/tunnel", 77), ("telegram/lang", "xx"),
    ("system/source", {"url": "file:///etc/passwd", "pin": "", "token": "x",
                       "kind": systems.NAME_KINDS[0]}),
    ("limits/warn-after", {"warn_after": "-5"}),
    ("limits/warn-after", {"warn_after": "5\n[auth]\nx = 1"}),
    ("limits/warn-after", {"other": "5"}),
    ("limits/download", {"download_mb": "1", "play_mb": "9"})])
def test_a_value_that_cannot_be_is_not_taken(both, key, value):
    """Signed or not: what comes is looked at like what a person types."""
    tick(both, *PARTS)
    b = both.b.same
    d = b.data()
    before = {p: values(both.b, p) for p in PARTS}
    text = both.b.path.read_text()
    back = b.hear({"what": "things", "id": d["other"], "now": time.time(),
                   "offset": 0, "allow": [], "ticks": {},
                   "things": {key: [time.time() + 5, d["other"], "eve",
                                    [0.0, "", None, None, None], value]}})
    assert "error" not in back
    assert {p: values(both.b, p) for p in PARTS} == before
    assert both.b.path.read_text() == text
    assert states(both.b)[key.partition("/")[0]] == "differs"


def test_while_nothing_changes_nothing_is_sent_or_written(both):
    fill(both.a)
    tick(both, *PARTS, how="here")
    beat(both.a, both.b, both.a, both.b)
    both.net.sent.clear()
    files = [pathlib.Path(same.path_of(str(s.path)))
             for s in (both.a, both.b)]
    was = [f.stat().st_mtime_ns for f in files]
    for side in (both.a, both.b):
        assert not side.same.due()
        assert side.same._saw is None       # nor in a moment
    assert both.net.sent == []
    # Every ten minutes, one short question.
    both.a.same._next = 0
    assert both.a.same.due()
    beat(both.a)
    assert both.net.sent == [("POST", peerapi.PREFIX + "same")]
    assert [f.stat().st_mtime_ns for f in files] == was
    assert 500 < both.a.same._next - time.monotonic() <= same.CHECK_S


def test_a_change_is_noticed_a_moment_later(both, monkeypatch):
    tick(both, "decisions")
    beat(both.a)
    now = time.monotonic()
    clock = [now]
    monkeypatch.setattr(same, "time", type("T", (), {
        "time": staticmethod(time.time),
        "monotonic": staticmethod(lambda: clock[0])}))
    both.a.choices.hide("ads.example.net", "x")
    assert not both.a.same.due()        # a second click may follow
    clock[0] += 1.5
    assert both.a.same.due()


def test_the_addresses_that_may_connect_are_only_compared(both):
    tick(both, "groups")
    got = both.a.client.get("/api/same").json()
    assert got["allow"] == {"here": [both.b.addr], "there": [both.a.addr]}
    assert "allow" not in " ".join(sameparts.LIMITS)
    assert "ping" in got["never"]["en"]


def test_each_part_has_its_name_in_both_languages(both):
    fill(both.a)
    for side in (both.a, both.b):
        for p in side.same.parts.values():
            assert p.title["en"] and p.title["fa"]
            for key, value in p.read().items():
                for msg in (p.name(key), p.tell(key, value)):
                    assert msg["en"] and msg["fa"], (p.id, key)
    for kind in alertkinds.KINDS:
        assert both.a.same.parts["telegram"].name(f"grade/{kind}")["fa"]


# --------------------------------------------------------------------------
# the topics of Telegram: made once for both
# --------------------------------------------------------------------------

ROWS = ["critical", "games"]


def make(side) -> dict:
    return side.client.post("/api/settings/telegram/topics", headers=side.h,
                            json={"rows": ROWS}).json()


def test_topics_are_made_once_for_both(both, telegram_api):
    telegram(both.a, token=telegram_api.token, chat=telegram_api.GROUP)
    tick(both, "telegram", how="here")
    assert all(m["ok"] for m in make(both.a)["made"])
    # Nothing had to go by itself: the other one asks first.
    assert make(both.b)["made"] == []
    assert len(telegram_api.groups[telegram_api.GROUP]["made"]) == 2
    agree(both, "telegram")


def test_topics_are_made_by_one_server_at_a_time(both):
    tick(both, "telegram", how="here")
    with both.a.same.alone("telegram"):
        assert both.b.state.turns.blocked()
        with pytest.raises(settings.SettingsError), \
                both.b.same.alone("telegram"):
            pass
    assert not both.b.state.turns.blocked()


def test_topics_of_which_the_other_one_has_not_heard_are_not_made_again(
        both, telegram_api, monkeypatch):
    telegram(both.a, token=telegram_api.token, chat=telegram_api.GROUP)
    tick(both, "telegram", how="here")
    talk, n = both.a.same.talk, []

    def once(by=None):
        n.append(1)
        if len(n) > 1:
            raise peermod.PeerError("the line is cut")
        return talk(by)
    with monkeypatch.context() as m:
        m.setattr(both.a.same, "talk", once)
        assert len(make(both.a)["made"]) == 2
    assert len(n) == 2
    assert values(both.a, "telegram") != values(both.b, "telegram")
    assert make(both.b)["made"] == []
    assert len(telegram_api.groups[telegram_api.GROUP]["made"]) == 2
    agree(both, "telegram")


def test_topics_asked_for_on_both_at_once_are_made_once(both, telegram_api):
    telegram(both.a, token=telegram_api.token, chat=telegram_api.GROUP)
    tick(both, "telegram", how="here")
    got = []
    them = [threading.Thread(target=lambda s=s: got.append(make(s)))
            for s in (both.a, both.b)]
    for t in them:
        t.start()
    for t in them:
        t.join(60)
    assert len(got) == 2
    assert len(telegram_api.groups[telegram_api.GROUP]["made"]) == 2
    agree(both, "telegram")


@pytest.mark.parametrize("ticked", [True, False])
def test_topics_asked_for_twice_on_one_server_are_made_once(
        both, telegram_api, ticked):
    telegram(both.a, token=telegram_api.token, chat=telegram_api.GROUP)
    if ticked:
        tick(both, "telegram", how="here")
    telegram_api.groups[telegram_api.GROUP]["slow"] = 0.3
    presses = [threading.Thread(target=make, args=(both.a,))
               for _ in range(3)]
    for t in presses:
        t.start()
    for t in presses:
        t.join(60)
    made = telegram_api.groups[telegram_api.GROUP]["made"]
    assert len(made) == len(set(made)) > 0


def test_no_topic_is_made_that_could_not_be_kept(both, telegram_api):
    """An update runs: nothing is made at Telegram either."""
    telegram(both.a, token=telegram_api.token, chat=telegram_api.GROUP)
    with oplock.held("update"):
        r = both.a.client.post("/api/settings/telegram/topics",
                               headers=both.a.h, json={"rows": ["critical"]})
    assert r.status_code in (400, 409), r.text
    assert telegram_api.groups[telegram_api.GROUP].get("made", []) == []


def test_a_topic_that_was_made_and_not_kept_says_its_number(both,
                                                            telegram_api):
    telegram(both.a, token=telegram_api.token, chat=telegram_api.GROUP)
    bot = both.a.state.telegram

    def full(what):
        raise settings.SettingsError("The disk is full.", "دیسک پر است.")
    made = bot.topics(["critical", "games"], full)
    assert [m["ok"] for m in made] == [False]
    assert str(made[0]["topic"]) in made[0]["why"]["en"]
    assert "disk is full" in made[0]["why"]["en"]


def test_no_topics_while_the_other_one_cannot_be_asked(both, telegram_api):
    telegram(both.a, token=telegram_api.token, chat=telegram_api.GROUP)
    tick(both, "telegram", how="here")
    del both.net.at[(both.b.addr, B_PORT)]
    r = both.a.client.post("/api/settings/telegram/topics", headers=both.a.h,
                           json={"rows": ROWS})
    assert r.status_code == 400 and "asked first" in r.text, r.text
    assert "made" not in telegram_api.groups[telegram_api.GROUP]


# --------------------------------------------------------------------------
# what the review of 1.19.0 found
# --------------------------------------------------------------------------

def test_an_account_switched_off_comes_when_the_other_can_write_again(both):
    """config.ini cannot be read there for a moment: that is no reason to
    leave the account as it is for good."""
    both.a.people.do("add", "anna", "a long enough password", "operator")
    tick(both, "accounts")
    good = both.b.path.read_text()
    both.b.path.write_text(good + "\n[server]\nx\n")
    both.a.people.do("disable", "admin")
    beat(both.a)
    assert not both.b.people.all()["admin"]["disabled"]
    assert states(both.b)["accounts"] == "trouble"
    row = both.a.same.view()["parts"]
    row = next(p for p in row if p["id"] == "accounts")
    assert row["state"] == "waiting", "and the first one knows"
    assert [a["key"] for a in row["away"]] == ["accounts/user/admin"]
    again(both.b, both.b)
    said = [e for e in audit(both.b) if e["action"] == "same:accounts"
            and e["outcome"] != "applied"]
    assert [e["outcome"] for e in said] == ["failed"], "said once"
    both.b.path.write_text(good)
    again(both.b)
    assert both.b.people.all()["admin"]["disabled"]
    again(both.b, both.a)
    assert set(states(both.a).values()) == {"same", "off"}


def test_it_is_not_tried_every_few_seconds(both, monkeypatch):
    both.a.people.do("add", "anna", "a long enough password", "operator")
    tick(both, "accounts")
    good = both.b.path.read_text()
    both.b.path.write_text(good + "\n[server]\nx\n")
    both.a.people.do("disable", "admin")
    beat(both.a)
    waits = []
    for _ in range(7):
        both.b.same._next = 0
        both.b.same.step()
        waits.append(round(both.b.same._next - time.monotonic()))
    assert waits == sorted(waits) and waits[-1] == same.WAITS[-1]


def older_users(both) -> str:
    """users.json of BRAVO from a time when `eve` was one of them; now
    nobody is."""
    both.b.people.do("add", "eve", "a long enough password", "operator")
    old = pathlib.Path(both.b.people.file.path).read_text()
    both.b.people.do("remove", "eve")
    return old


@pytest.mark.parametrize("kept", [True, False], ids=["same.json", "rebuilt"])
def test_who_was_removed_before_the_tick_does_not_come_back(both, kept):
    """With an older file, or a whole machine that was rebuilt out of one."""
    old = older_users(both)
    tick(both, "accounts")
    pathlib.Path(both.b.people.file.path).write_text(old)
    if not kept:
        same.forget(str(both.b.path))
    restart(both.b)
    assert "eve" in both.b.people.all()
    both.b.same._next = both.a.same._next = 0
    beat(both.b, both.a, both.b)
    again(both.a, both.b)
    for side in (both.a, both.b):
        assert "eve" not in side.people.all()
    agree(both, "accounts")


def test_an_older_file_and_a_process_that_ends_before_the_talk(both):
    old = older_users(both)
    tick(both, "accounts")
    pathlib.Path(both.b.people.file.path).write_text(old)
    where = dict(both.net.at)
    both.net.at.clear()
    restart(both.b)
    again(both.b)
    restart(both.b)
    again(both.b)
    both.net.at.update(where)
    again(both.b, both.a, both.b)
    for side in (both.a, both.b):
        assert "eve" not in side.people.all()


def test_an_older_config_that_is_looked_at_before_the_restart(both):
    """Between the copy and the restart the dashboard looks at its files."""
    fill(both.a)
    tick(both, *PARTS, how="here")
    old = both.b.path.read_text()
    limit(both.a, "alerts", warn_after=21)
    both.a.people.do("password", "viewer", "a new viewer password")
    beat(both.a)
    restart(both.b)
    beat(both.b)
    agree(both, "limits", "accounts")
    both.b.path.write_text(old)
    os.utime(both.b.path, (1, 1))
    CHANGES["decisions"](both.a, 0)
    beat(both.a)                    # it asks BRAVO, which looks
    restart(both.b)
    again(both.b, both.a, both.b)
    for side in (both.a, both.b):
        assert signs_in(side, "viewer", "a new viewer password")
    assert values(both.a, "limits")["warn-after"] == {"warn_after": "21"}


def test_a_zone_that_the_other_does_not_know_leaves_the_bot(both,
                                                            monkeypatch):
    from smartdns_dash import telegram as tele
    telegram(both.a, token=BOT, chat=GROUP)
    both.a.state.telegram.set_how({"zone": "Europe/Berlin", "quiet": {
        "on": True}})
    real = tele.is_zone
    monkeypatch.setattr(tele, "is_zone",
                        lambda z: z != "Europe/Berlin" and real(z))
    tick(both, "telegram", how="here")
    there = both.b.state.telegram.current()
    assert there and (there["token"], there["chat"]) == (BOT, GROUP)


def test_with_a_full_list_one_can_be_replaced(both):
    def add(name: str) -> None:
        both.a.choices.add_test(name, f"{name}.example.com", 443, "tls", "",
                                "anna")
    for n in range(gametests.MOST):
        add(f"m{n:02}")
    tick(both, "tests", how="here")
    both.a.choices.drop_test(both.a.choices.tests()[0].id)
    add("a")
    beat(both.a)
    agree(both, "tests")
    assert "a.example.com|443|tls" in values(both.b, "tests")


def test_a_busy_server_says_so(both, monkeypatch):
    tick(both, "limits")
    both.a.same.parts["limits"].waits = True
    for path, body in (("look", {"parts": ["limits"]}),
                       ("leave-out", {"key": "limits/warn-after", "out":
                                      False, "whose": "here"})):
        r = both.a.client.post(f"/api/same/{path}", headers=both.a.h,
                               json=body)
        assert r.status_code == 400, r.text
        assert "Try again in a moment" in r.json()["detail"]["en"]


def test_an_odd_number_in_the_answer(both, monkeypatch):
    fill(both.a)
    tick(both, "groups", how="here")
    real = sealed.ask
    monkeypatch.setattr(sealed, "ask", lambda *a, **k: {
        **real(*a, **k), "took": "x"})
    assert both.a.same.talk()["went"] == 0


# --------------------------------------------------------------------------
# 1.20.1
# --------------------------------------------------------------------------

def test_what_the_other_one_says_of_itself_is_not_said_of_this_one(both):
    """BRAVO is a clone and says what to run "on this server". On ALPHA's
    page that would have been ALPHA."""
    a, b = both.a, both.b
    tick(both, "groups")
    with open(identity.record_path(b.cfg), "w", encoding="utf-8") as fh:
        json.dump({"hostname": "old-bravo", "public_ip": "203.0.113.9"}, fh)
    assert identity.clone_warning(b.cfg) and not identity.clone_warning(a.cfg)
    a.choices.set_kind("g", "game", "anna")
    with pytest.raises(settings.SettingsError):
        a.same.talk()
    said = a.same.error
    assert said["en"].startswith("BRAVO says of itself")
    for lang in ("en", "fa"):
        assert "--new-identity" not in said[lang]
    with pytest.raises(settings.SettingsError) as no:
        a.same.preview(["groups"])
    assert no.value.msg["en"].startswith("BRAVO says of itself")


def test_an_answer_of_the_last_pairing_is_nothing_for_the_next(
        both, monkeypatch):
    a, b = both.a, both.b
    b.people.do("add", "bob", "a long enough password", "operator")
    tick(both, "accounts")
    again(a, b, a, b)

    def paired_anew():
        change(a.path, ("peer", "api_secret", "c" * 64),
               ("peer", "name", "CHARLIE"))
        a.cfg.peer_api_secret, a.cfg.peer_name = "c" * 64, "CHARLIE"
    during_answer(both, monkeypatch, paired_anew)
    with pytest.raises(peermod.PeerError):
        a.same.talk()
    d = a.same.data()
    assert not d["ticks"] and not d["things"]


def test_telegram_that_is_off_there_stays_off_with_the_next_bot(both):
    a, b = both.a, both.b
    telegram(a, token=BOT, chat=GROUP)
    tick(both, "telegram", how="here")
    b.state.telegram.set("anna", on=False)
    again(a, b)
    a.state.telegram.remove()
    again(a, b, a, b)
    telegram(a, token=BOT, chat=GROUP)
    again(a, b, a, b)
    assert b.state.telegram.current()["on"] is False
    # Until somebody there switches it on.
    b.state.telegram.set("anna", on=True)
    assert b.state.telegram.current()["on"] is True


def test_what_was_said_after_a_rename_outlives_the_list(both, tmp_path):
    """A group is renamed on ALPHA and then given another kind, and only then
    does BRAVO get the list: it took the kind of the old name for the new
    one, and sent it back as the last word."""
    a, b = both.a, both.b
    lines = "# @group {}\na.example\nb.example\n# @endgroup\nk.example\n"
    for s in (a, b):
        pathlib.Path(s.cfg.domains).write_text(lines.format("sky"))
        s.state.regroup()
    a.choices.set_kind("sky", "game", "anna")
    tick(both, "groups")
    pathlib.Path(a.cfg.domains).write_text(lines.format("blue"))
    a.state.regroup()
    again(a, b)
    time.sleep(APART)
    a.choices.set_kind("blue", "download", "anna")
    again(a, b)
    pathlib.Path(b.cfg.domains).write_text(lines.format("blue"))
    b.state.regroup()
    again(b, a, b, a)
    for s in (a, b):
        assert s.choices.kinds()["blue"] == "download"


def test_a_group_that_is_renamed_here_takes_all_with_it(both):
    a, b = both.a, both.b
    lines = "# @group {}\na.example\nb.example\n# @endgroup\nk.example\n"
    for s in (a, b):
        pathlib.Path(s.cfg.domains).write_text(lines.format("sky"))
        s.state.regroup()
    a.choices.set_kind("sky", "game", "anna")
    tick(both, "groups")
    for s in (b, a):
        pathlib.Path(s.cfg.domains).write_text(lines.format("blue"))
        s.state.regroup()
        assert s.choices.kinds()["blue"] == "game"


@pytest.mark.parametrize("role", ("viewer", "support"))
def test_what_goes_over_is_not_for_who_only_looks(both, role):
    a, b = both.a, both.b
    b.people.do("add", "secretboss", "a-good-password1", "operator")
    system(b, url="https://users.example.com/api")
    tick(both, "accounts", "system")
    beat(a, b, a)
    a.people.do("add", "looker", "a-good-password1", role)
    a.client.cookies.clear()
    a.client.post("/login", data={"username": "looker",
                                  "password": "a-good-password1"})
    got = a.client.get("/api/audit?limit=500").json()["entries"]
    assert [e for e in got if e["action"].startswith("same")]
    text = json.dumps(got)
    for secret in ("secretboss", "users.example.com"):
        assert secret not in text
