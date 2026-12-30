"""User names next to addresses (ipnames/): a made-up system that knows the
users, fetched from, and what the panel says of an address at a time."""

from __future__ import annotations

import csv
import email.utils
import io
import json
import os
import pathlib
import re
import sqlite3
import time
import urllib.parse

import pytest

from smartdns_dash import (
    apiv1,
    checks,
    identity,
    names_api,
    outbound,
    resources,
    settings,
    systems,
)
from smartdns_dash.activity import store as log
from smartdns_dash.ipnames import adapter, source, table
from smartdns_dash.ipnames.adapter import Row

URL = "https://panel.example.com"
TOKEN = "made-up-token-0123456789"
A, B, C6 = "198.51.100.7", "198.51.100.8", "2001:db8::7"
T0 = 1_790_000_000              # some day; `now` in the tests of the fetching


def iso(ts):
    return None if ts is None else time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                 time.gmtime(ts))


class Panel:
    """The other system: `log` is every change in its order, and a cursor is
    how many of them somebody has."""

    def __init__(self):
        self.log: list[dict] = []
        self.asked: list[str] = []
        self.headers: list[dict] = []
        self.token, self.error, self.answers = TOKEN, None, {}
        self.first, self.ahead = 0, 0.0
        self.per_page = 5000
        self.listed = None          # what `current` says instead
        self.meanwhile = lambda what: None

    def give(self, ip, user, start, end=None, **more):
        row = {"ip": ip, "username": user, "start": iso(start),
               "end": iso(end), **more}
        self.log.append(row)
        return row

    def open_ones(self):
        if self.listed is not None:
            return self.listed
        last = {}
        for r in self.log:
            last[r["ip"], r.get("subscription_id") or r["username"],
                 r["start"]] = r
        return [r for r in last.values() if r["end"] is None]

    def ask(self, method, url, headers, body=None, pin="", timeout=0, most=0):
        u = urllib.parse.urlsplit(url)
        what = u.path.removeprefix("/api/ip-assignments/")
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        assert method == "GET" and url.startswith(URL + "/api/")
        assert TOKEN not in url and timeout and most
        self.asked.append(what + ("?" + u.query if u.query else ""))
        self.headers.append(headers)
        self.meanwhile(what)
        if isinstance(self.error, Exception):
            raise self.error
        if headers["Authorization"] != f"Bearer {self.token}":
            return self.say({"error": "Unauthenticated."}, 401)
        if self.error:
            return self.say(*self.error)
        if what in self.answers:
            return self.say(self.answers[what])
        if what == "health":
            return self.say({
                "status": "ok", "active_assignments": len(self.open_ones()),
                "server_time_utc": iso(time.time() + self.ahead),
                "latest_cursor": str(len(self.log)), "retention_days": 180,
                "oldest_record_utc": self.log[0]["start"] if self.log
                else None})
        if what == "current":
            n, page = min(int(q["per_page"]), self.per_page), int(q["page"])
            rows = self.open_ones()
            return self.say({"items": rows[(page - 1) * n:page * n],
                             "total": len(rows), "page": page, "per_page": n,
                             "total_pages": -(-len(rows) // n),
                             "has_more": page * n < len(rows)})
        assert what == "changes"
        since, n = q["since"], int(q["limit"])      # else only 30 days
        if "T" in since:
            at = next((i for i, r in enumerate(self.log)
                       if (r["end"] or r["start"]) >= since), len(self.log))
        elif 0 < int(since) < self.first:
            return self.say({"error": "cursor too old"}, 410)
        else:
            at = int(since)
        return self.say({"items": self.log[at:at + n],
                         "next_cursor": str(min(at + n, len(self.log))),
                         "has_more": at + n < len(self.log)})

    def say(self, what, status=200):
        # The Date is that of a proxy in front, which keeps the right time.
        return outbound.Answer(status, {"date": email.utils.formatdate(
            time.time())}, json.dumps(what).encode())


@pytest.fixture
def panel():
    return Panel()


@pytest.fixture
def names(cfg, panel):
    """Set up and on. `names.go(now)`: one round at that time."""
    n = source.Names(cfg, panel.ask)
    n.set(n.wanted(URL + "/", TOKEN), "admin")
    panel.asked.clear()

    def go(now=T0):
        with n._busy:
            try:
                return n._round(n.on(), now)
            except source._Gone:
                return None
    n.go = go
    return n


def spans(names, ip=A):
    with sqlite3.connect(names.table.path) as db:
        return db.execute(
            "SELECT name, start, end FROM spans JOIN users ON users.id = user "
            "WHERE ip = ? ORDER BY start",
            (table.ipaddress.ip_address(ip).packed,)).fetchall()


def at(names, t, ip=A, t1=None):
    (had, sure), = names.table.who([(ip, t, t if t1 is None else t1)])
    return [h.user for h in had], sure


# --------------------------------------------------------------------------
# who had it: the rule that must not blame the wrong one
# --------------------------------------------------------------------------

def test_a_row_shows_the_user_of_its_own_second(names, panel):
    """The most important one: before the change the old user, from it on the
    new one."""
    panel.give(A, "ali", T0 - 7200, T0 - 3600)
    panel.give(A, "sara", T0 - 3600)
    names.go()
    assert at(names, T0 - 3601) == (["ali"], True)
    assert at(names, T0 - 3600) == (["sara"], True)
    assert at(names, T0 - 7200) == (["ali"], True)
    assert at(names, T0 - 7201) == ([], False)
    assert at(names, T0) == (["sara"], True)


def test_an_end_may_be_the_second_before_the_next_begins(names, panel):
    panel.give(A, "ali", T0 - 7200, T0 - 3601)
    panel.give(A, "sara", T0 - 3600)
    names.go()
    assert at(names, T0 - 3601) == (["ali"], True)
    assert at(names, T0 - 3600) == (["sara"], True)


def test_two_changes_in_an_hour(names, panel):
    panel.give(A, "ali", T0 - 3000, T0 - 2000)
    panel.give(A, "sara", T0 - 2000, T0 - 1000)
    panel.give(A, "ali", T0 - 1000)
    names.go()
    assert [at(names, T0 - s)[0] for s in (2001, 2000, 1001, 1000)] == [
        ["ali"], ["sara"], ["sara"], ["ali"]]
    # A span over all of it: everyone, each once per time, and not certain.
    (had, sure), = names.table.who([(A, T0 - 3000, T0)])
    assert [(h.user, h.start, h.end) for h in had] == [
        ("ali", T0 - 3000, T0 - 2000), ("sara", T0 - 2000, T0 - 1000),
        ("ali", T0 - 1000, None)]
    assert not sure and not any(h.shared for h in had)


def test_a_minute_with_a_change_in_it_is_not_certain(names, panel):
    """A DNS answer is known by the minute."""
    minute = T0 // 60 * 60
    panel.give(A, "ali", T0 - 7200, minute + 30)
    panel.give(A, "sara", minute + 30)
    names.go()
    assert at(names, minute, t1=minute + 59) == (["ali", "sara"], False)
    assert at(names, minute - 60, t1=minute - 1) == (["ali"], True)
    assert at(names, minute + 60, t1=minute + 119) == (["sara"], True)


def test_in_a_gap_nobody_had_it(names, panel):
    panel.give(A, "ali", T0 - 7200, T0 - 3600)
    panel.give(A, "sara", T0 - 1800)
    names.go()
    assert at(names, T0 - 3599) == ([], False)
    assert at(names, T0 - 1801) == ([], False)
    # Partly in the gap: said, but not as certain.
    assert at(names, T0 - 1801, t1=T0) == (["sara"], False)
    assert at(names, T0 - 3600) == (["ali"], True)      # its last second


def test_after_the_last_one_ended_it_is_not_certain(names, panel):
    panel.give(A, "ali", T0 - 7200, T0 - 3600)
    names.go()
    assert at(names, T0 - 3700, t1=T0 - 3600) == (["ali"], True)
    # The second after it: who else, where only a user gets through?
    assert at(names, T0 - 3700, t1=T0 - 3599) == (["ali"], table.INFERRED)
    assert at(names, T0 - 3700, t1=T0 - 3200) == (["ali"], False)
    names.table.infer = False
    assert at(names, T0 - 3700, t1=T0 - 3599) == (["ali"], False)


def test_nothing_is_said_without_the_right_or_while_the_past_comes_in(
        names, panel, monkeypatch):
    now = int(time.time())
    panel.give(A, "ali", now - 86400 * 30, now - 86400 * 20)
    panel.give(B, "ali", now - 60)
    names.go(now)
    asks, days = [(B, now, now)], (now - 86400 * 60, now)
    names.change(viewers=True)
    assert names.who(asks, "operator")[0][1]
    assert names.who(asks, "somebody") == [([], False)]
    # The read-only account does not learn of older addresses.
    for role, ips in (("operator", {A, B}), ("viewer", {B})):
        assert {s["ip"] for s in names.find("ali", *days, role)["spans"]
                } == ips
    names.change(viewers=False)
    assert names.who(asks, "viewer") == [([], False)]
    monkeypatch.setattr(source, "FIRST_ROWS", 1)
    monkeypatch.setattr(source, "PAGES", 1)
    panel.give(A, "sara", now - 50)
    panel.give(A, "sara", now - 50, now - 40)
    names.go(now + 60)
    assert names.brief()["loading"]
    assert names.find("ali", *days, "operator")["users"] == []


def test_over_its_limit_the_oldest_that_ended_go(names, panel, monkeypatch):
    for n in range(3000):
        panel.give(f"198.51.100.{n % 250}", f"user-{n}", T0 - 90000 + n,
                   T0 - 80000 + n)
    panel.give(A, "ali", T0 - 99999)
    names.go()
    limit = names.table.numbers()["bytes"] * 2 // 3
    monkeypatch.setattr(source, "MOST_BYTES", limit)
    names.go(T0 + 60)
    assert names.table.numbers()["bytes"] <= limit
    assert names.view()["trimmed"]["n"] >= 1000
    assert at(names, T0)[0] == ["ali"]              # an open one never goes
    assert names.table.users("user-0")[0] == []
    assert names.table.users("user-2999")[0] == ["user-2999"]


def test_two_at_the_same_time_are_not_certain(names, panel):
    panel.give(A, "ali", T0 - 7200, T0 - 1800)
    panel.give(A, "sara", T0 - 3600)
    names.go()
    assert at(names, T0 - 3601) == (["ali"], True)
    assert at(names, T0 - 2000) == (["ali", "sara"], False)
    (had, _), = names.table.who([(A, T0 - 7200, T0)])
    assert [h.shared for h in had] == [True, True]
    assert at(names, T0 - 1799) == (["sara"], True)


def test_two_open_ones_are_not_certain(names, panel):
    """The end of the first has not come: it is not guessed."""
    panel.give(A, "ali", T0 - 7200)
    panel.give(A, "sara", T0 - 3600)
    names.go()
    assert at(names, T0 - 10) == (["ali", "sara"], False)


def test_one_user_over_two_assignments_is_one(names, panel):
    panel.give(A, "ali", T0 - 7200, T0 - 3600)
    panel.give(A, "ali", T0 - 3600)
    names.go()
    (had, sure), = names.table.who([(A, T0 - 5000, T0)])
    assert sure and [(h.user, h.start, h.end) for h in had] == [
        ("ali", T0 - 7200, None)]


def test_one_user_with_two_subscriptions_on_one_address(names, panel):
    """From the same second on, as all that were open when the other system
    began to write it down. One ends, and it is still the user's."""
    panel.give(A, "ali", T0 - 7200, subscription_id=7)
    panel.give(A, "ali", T0 - 7200, subscription_id=8)
    panel.give(B, "sara", T0 - 7200, subscription_id=9)
    names.go()
    assert names.view()["list"]["note"] == ""       # as many as its total
    panel.give(A, "ali", T0 - 7200, T0 - 60, subscription_id=7)
    names.go(T0 + 60)
    assert at(names, T0) == (["ali"], True)
    panel.give(A, "ali", T0 - 7200, subscription_id=10)
    names.go(T0 + 120)
    # Ends that were missed: the list closes those, one by one.
    panel.listed = [panel.log[1], panel.log[2]]
    names.go(T0 + 1800)
    assert [s[2] is None for s in spans(names)].count(True) == 1
    assert at(names, T0 + 1800) == (["ali"], True)
    panel.listed, panel.log[-1:] = None, []
    panel.give(A, "ali", T0 - 7200, T0 + 70, subscription_id=8)
    panel.listed, gone = [panel.log[2]], panel.log.pop()
    names.go(T0 + 3600)
    assert gone and at(names, T0 + 3600) == ([], False)
    assert at(names, T0 + 3600, B) == (["sara"], True)


def test_a_renamed_user_is_still_the_same_one(names, panel):
    """And not two who had the address at once."""
    panel.give(A, "ali", T0 - 7200, subscription_id=7)
    names.go()
    panel.give(A, "ali-2", T0 - 7200, subscription_id=7)
    names.go(T0 + 60)
    assert at(names, T0 - 60) == (["ali-2"], True)


def test_one_that_was_over_in_its_first_second(names, panel):
    """It ends a second before the next one begins: before itself."""
    panel.give(A, "ali", T0 - 60, T0 - 61, subscription_id=7)
    panel.give(A, "sara", T0 - 60, subscription_id=8)
    names.go()
    assert names.view()["skipped"] is None
    assert at(names, T0 - 60) == (["sara"], True)
    # Two of that kind: both are named, not neither.
    for n, user in enumerate(("omid", "reza")):
        panel.give(B, user, T0 - 60, T0 - 60, subscription_id=20 + n)
    names.go(T0 + 60)
    assert at(names, T0 - 60, B) == (["omid", "reza"], False)


def test_an_address_is_the_same_in_every_spelling(names, panel):
    panel.give("::ffff:" + A, "ali", T0 - 60)
    panel.give("2001:0DB8:0::7", "sara", T0 - 60)
    names.go()
    assert at(names, T0) == (["ali"], True)
    assert at(names, T0, C6) == (["sara"], True)


# --------------------------------------------------------------------------
# fetching
# --------------------------------------------------------------------------

def test_the_same_row_again_with_an_end_is_the_same_row(names, panel):
    panel.give(A, "ali", T0 - 7200)
    names.go()
    assert spans(names) == [("ali", T0 - 7200, None)]
    panel.give(A, "ali", T0 - 7200, T0 + 30)
    names.go(T0 + 60)
    assert spans(names) == [("ali", T0 - 7200, T0 + 30)]


def test_the_cursor_goes_on_where_it_was(names, panel):
    panel.give(A, "ali", T0 - 60)
    names.go()
    assert panel.asked[0] == "changes?limit=1000&since=0"
    panel.asked.clear()
    names.go(T0 + 60)
    assert panel.asked == ["changes?limit=1000&since=1"]


def test_all_pages_are_read_with_a_limit_for_each_round(
        names, panel, monkeypatch):
    monkeypatch.setattr(source, "FIRST_ROWS", 2)
    monkeypatch.setattr(source, "MORE_ROWS", 3)
    monkeypatch.setattr(source, "PAGES", 3)
    for n in range(10):
        panel.give(f"198.51.100.{n}", f"u{n}", T0 - 100 + n)
    names.go()
    assert [a.split("=", 1)[1] for a in panel.asked] == [
        "2&since=0", "3&since=2", "3&since=5"]
    # Of what is still to come an end may be the next thing: nothing is said.
    how = names.brief(T0)
    assert how == {"ok": T0, "now": T0, "old": False, "loading": True,
                   "since": T0 - 100, "first": False}
    assert names.who([("198.51.100.1", T0, T0)], "operator") == [([], False)]
    names.go(T0 + 60)
    assert names.brief(T0 + 60)["loading"] is False
    assert names.who([("198.51.100.9", T0, T0)], "operator")[0][1]


def test_rows_and_cursor_are_written_together(names, panel, monkeypatch):
    names.go()
    panel.give(A, "ali", T0 - 60)

    def broken(self, _state):
        raise sqlite3.OperationalError("disk I/O error")
    with monkeypatch.context() as m:
        m.setattr(table.Writer, "_note", broken)
        with pytest.raises(sqlite3.Error):
            names.go(T0 + 60)
    assert spans(names) == []
    names.go(T0 + 120)
    assert spans(names) == [("ali", T0 - 60, None)]


def test_a_cursor_that_is_refused_begins_before_the_last_good_time(
        names, panel):
    panel.give(A, "ali", T0 - 7200)
    names.go()
    panel.first = 5
    panel.give(A, "ali", T0 - 7200, T0 + 10)
    panel.asked.clear()
    assert names.go(T0 + 60) == 0
    since = urllib.parse.quote(iso(T0 - source.BACK_S), safe="")
    assert panel.asked == ["changes?limit=1000&since=1",
                           f"changes?limit=1000&since={since}"]
    assert spans(names) == [("ali", T0 - 7200, T0 + 10)]


def test_the_same_cursor_with_more_is_no_endless_loop(names, panel):
    panel.answers["changes"] = {"items": [], "next_cursor": "7",
                                "has_more": True}
    names.go()
    assert len(panel.asked) == 2
    assert "same cursor" in names.view()["failed"]["why"]["en"]


@pytest.mark.parametrize("error, kind, words", [
    (({"error": "API token is not configured."}, 401), "token",
     'It says: "API token is not configured."'),
    (({"error": "Invalid API token."}, 401), "token", "type in the right"),
    (({"error": "Client IP is not allowed."}, 403), "denied",
     "be a private address; the other system's own log shows which"),
    (({"error": "x" * 500}, 403), "denied", '"' + "x" * 200 + '"'),
    (({"error": "Rate limit exceeded."}, 429), "answer", "Rate limit"),
    (({"message": "boom"}, 500), "answer", "with an error (500)"),
    (([], 302), "answer", "sends us to another address"),
    (outbound.Failed("panel.example.com does not answer in time"), "down",
     "does not answer in time")])
def test_what_goes_wrong_is_said_and_names_stay(names, panel, error, kind,
                                                words):
    panel.give(A, "ali", T0 - 60)
    names.go()
    panel.error = error
    assert names.go(T0 + 60) == (
        4 if kind in ("token", "denied") else 1)
    failed = names.view()["failed"]
    assert failed["kind"] == kind and words in failed["why"]["en"]
    assert at(names, T0) == (["ali"], True)
    panel.error = None
    assert names.go(T0 + 120) == 0 and names.view()["failed"] is None


def test_it_is_asked_less_often_while_it_fails(names, panel, monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: t[0])
    panel.error = ({}, 500)
    waits = []
    for _ in range(6):
        names.step()
        waits.append(names._next - t[0])
    assert waits == [120, 240, 480, 900, 900, 900]
    panel.error = ({}, 403)                 # not every minute
    names.table.path += "x"
    names.step()
    assert names._next - t[0] == 900
    panel.error = None
    names.step()
    assert names._next - t[0] == 60


def test_a_change_of_the_settings_is_tried_at_once(names, monkeypatch):
    t = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: t[0])
    names._began = t[0]
    assert names.due() is False             # a start: some seconds later
    assert 2 <= names._next - t[0] <= 60
    names._next = t[0] + 900
    assert names.due() is False
    names.change(on=False)
    assert names.due() is False
    names.change(on=True)
    t[0] += 100
    assert names.due() is True


def test_nothing_is_written_once_it_was_switched_off(names, panel):
    panel.give(A, "ali", T0 - 60)
    panel.meanwhile = lambda _what: names.change(on=False)
    assert names.go() is None
    assert spans(names) == []


# --------------------------------------------------------------------------
# the list of all that is open
# --------------------------------------------------------------------------

def lists(panel):
    return [a for a in panel.asked if a.startswith("current")]


def test_an_end_that_was_missed_is_found_by_the_list(names, panel):
    panel.give(A, "ali", T0 - 7200)
    panel.give(B, "sara", T0 - 7200)
    names.go()
    panel.listed = [panel.log[1]]
    names.go(T0 + 60)
    assert spans(names)[0][2] is None           # not yet asked again
    panel.asked.clear()
    names.go(T0 + 1800)
    # Twice: a row can slip between two pages. When it ended is not known, so
    # nobody is named after the last list that had it.
    assert len(lists(panel)) == 2
    assert spans(names) == [("ali", T0 - 7200, T0)]
    assert spans(names, B)[0][2] is None
    assert names.view()["list"]["closed"] == 1


def test_a_row_that_slips_between_two_pages_is_not_closed(names, panel):
    """While the pages are read one ends, and the rest move up."""
    for n in range(6):
        panel.give(f"198.51.100.{n}", f"u{n}", T0 - 7200)
    names.go()
    panel.per_page, state = 3, {"n": 0}

    def ends(what):
        if what == "current":
            state["n"] += 1
            if state["n"] == 2:
                panel.give("198.51.100.0", "u0", T0 - 7200, T0 + 1700)
                panel.give("198.51.100.50", "new", T0 + 1700)
    panel.meanwhile = ends
    names.go(T0 + 1800)
    assert spans(names, "198.51.100.3") == [("u3", T0 - 7200, None)]


def test_a_list_that_does_not_fit_its_total_closes_nothing(names, panel):
    panel.give(A, "ali", T0 - 7200)
    panel.give(B, "sara", T0 - 7200)
    names.go()
    panel.answers["current"] = {"items": [panel.log[1]], "total": 2}
    names.go(T0 + 1800)
    assert spans(names)[0][2] is None
    said = names.view()["list"]
    assert said["note"] == "partly"
    # And why, with its figures: without them nobody can tell what to repair.
    assert "there are 2, and 1 different" in said["why"]["en"]


def test_a_row_that_the_list_has_twice_makes_it_no_less_whole(names, panel):
    """On one page, that is in one answer: nobody is missing for it. The
    list would else be "partly" for as long as the two are open."""
    panel.give(A, "ali", T0 - 7200)
    panel.give(B, "sara", T0 - 7200)
    names.go()
    row = panel.log[1]
    panel.listed = [row, row]
    names.go(T0 + 1800)
    assert names.view()["list"]["note"] == ""
    assert spans(names)[0][2] == T0             # ali's has ended
    # On two pages it can stand for one that slipped through between them.
    panel.listed, panel.per_page = [row, row], 1
    names.go(T0 + 3600)
    said = names.view()["list"]
    assert said["note"] == "partly" and "are 2, and 1" in said["why"]["en"]


def closed(names):
    with sqlite3.connect(names.table.path) as db:
        return [n for n, in db.execute(
            "SELECT name FROM spans JOIN users ON users.id = user "
            "WHERE end IS NOT NULL ORDER BY name")]


@pytest.mark.parametrize("more", ["by the rows", "by the total", None])
@pytest.mark.parametrize("per_page,rows", [(5000, 4), (2, 4), (3, 6)])
def test_a_total_that_counts_a_double_row_once(
        names, panel, monkeypatch, more, per_page, rows):
    """The last rows are then on a page that the total does not ask for:
    without them an assignment that is open was closed."""
    for i in range(rows):
        panel.give(f"198.51.100.{100 + i}", f"u{i}", T0 - 7200)
    names.go()
    say, total = panel.say, [rows]

    def once(what, status=200):
        if "total" in what:
            what = {**what, "total": total[0]}
            if more == "by the total":
                what["has_more"] = what["page"] * per_page < total[0]
            elif more is None:
                del what["has_more"]
        return say(what, status)
    monkeypatch.setattr(panel, "say", once)
    panel.listed = [panel.log[0], *panel.log]
    panel.per_page = per_page
    names.go(T0 + 1800)
    assert (names.view()["list"]["note"], closed(names)) == ("", [])
    # One has ended and nobody said so: the list does.
    panel.listed = [panel.log[0], *panel.log[:-1]]
    total[0] -= 1
    names.go(T0 + 3600)
    assert (names.view()["list"]["note"], closed(names)) == (
        "", [f"u{rows - 1}"])


@pytest.mark.parametrize("after", ["nothing", "the last again", "no such page"])
def test_a_total_that_counts_rows_is_still_whole(
        names, panel, monkeypatch, after):
    """The page after the last one, however the other system answers it."""
    for i in range(4):
        panel.give(f"198.51.100.{100 + i}", f"u{i}", T0 - 7200)
    names.go()
    rows = [panel.log[0], *panel.log[:3]]
    real = panel.ask

    def ask(method, url, headers, **more):
        if "/current" in url:
            page = int(re.search(r"\bpage=(\d+)", url)[1])
            if page > 1 and after == "no such page":
                return panel.say({"error": "no such page"}, 404)
            return panel.say({
                "items": rows if page == 1 or after == "the last again"
                else [], "total": 4, "page": page, "per_page": 100,
                "total_pages": 1, "has_more": False})
        return real(method, url, headers, **more)
    monkeypatch.setattr(names, "_ask", ask)
    names.go(T0 + 1800)
    assert (names.view()["list"]["note"], closed(names)) == ("", ["u3"])


def test_a_start_of_the_service_does_not_ask_for_the_list_sooner(
        cfg, names, panel):
    """An update restarts it: what was read last, and how it came, is
    known afterwards, too, and the next list is due when it was."""
    panel.give(A, "ali", T0 - 7200)
    names.go()
    again = source.Names(cfg, panel.ask)
    panel.asked.clear()
    again._round(again.on(), T0 + 600)
    assert lists(panel) == [] and again.view()["list"]["note"] == ""
    again._round(again.on(), T0 + 1800)
    assert len(lists(panel)) == 1 and again.view()["list"]["note"] == ""


def test_a_list_with_a_row_that_does_not_fit_closes_nothing(names, panel):
    panel.give(A, "ali", T0 - 7200)
    panel.give(B, "sara", T0 - 7200)
    names.go()
    panel.answers["current"] = {"items": [
        panel.log[1], {**panel.log[0], "start": "yesterday"}], "total": 2}
    names.go(T0 + 1800)
    assert spans(names)[0][2] is None


@pytest.mark.parametrize("left", [0, 9])
def test_an_empty_or_much_shorter_list_wipes_nothing(names, panel, left):
    for n in range(20):
        panel.give(f"198.51.100.{n}", f"u{n}", T0 - 7200)
    names.go()
    panel.listed = panel.log[:left]
    names.go(T0 + 1800)
    assert names.table.numbers()["ips"] == 20
    assert names.view()["list"]["note"] == "short"
    look = checks.Look(None, None, None, None, None, now=T0 + 1800,
                       names=names.health())
    assert "names were kept" in checks.user_names(look).details[0]["en"]


def test_one_that_we_closed_and_comes_again_is_open_again(names, panel):
    panel.give(A, "ali", T0 - 7200)
    panel.give(B, "sara", T0 - 7200)
    names.go()
    panel.listed = [panel.log[1]]
    names.go(T0 + 1800)
    assert spans(names)[0][2] == T0
    panel.listed = None
    names.go(T0 + 3600)
    assert spans(names)[0][2] is None


def test_an_old_list_opens_nothing_that_has_ended(names, panel):
    panel.give(A, "ali", T0 - 7200)
    old = panel.open_ones()
    panel.give(A, "ali", T0 - 7200, T0 - 60)
    panel.listed = old
    names.go()
    assert spans(names) == [("ali", T0 - 7200, T0 - 60)]


def test_without_the_list_the_changes_still_count(names, panel):
    panel.answers["current"] = {"wrong": 1}
    panel.give(A, "ali", T0 - 60)
    assert names.go() == 0
    assert names.brief(T0)["ok"] == T0
    assert names.view()["list"]["note"] == "failed"
    # And is not asked for again in every round.
    panel.asked.clear()
    names.go(T0 + 60)
    assert lists(panel) == []
    names.go(T0 + 901)
    assert len(lists(panel)) == 1


def test_a_total_that_no_server_has_is_not_read(names, panel):
    panel.give(A, "ali", T0 - 60)
    panel.answers["current"] = {"items": [panel.log[0]], "total": 10 ** 9}
    names.go()
    assert len(lists(panel)) == 1 and spans(names)[0][2] is None


def test_another_system_ends_what_the_first_one_said(names, panel):
    panel.give(A, "ali", T0 - 7200)
    names.go()
    with names.file.changing() as d:
        d["names"]["id"] = "another"
    panel.log.clear()
    names.go(T0 + 600)
    assert spans(names) == [("ali", T0 - 7200, T0)]
    assert at(names, T0 + 600) == ([], False)


# --------------------------------------------------------------------------
# the shape of the answers
# --------------------------------------------------------------------------

def good(**more):
    return {"ip": A, "username": "ali", "start": iso(T0 - 60), "end": None,
            **more}


@pytest.mark.parametrize("answer, missing, there", [
    ({"data": [], "next_cursor": "1", "has_more": False}, "items", "data"),
    ({"items": [], "cursor": "1", "has_more": False}, "next_cursor",
     "cursor"),
    ({"items": [], "next_cursor": "1", "has_more": "no"}, "has_more", ""),
    ({"items": [], "next_cursor": True, "has_more": False}, "next_cursor",
     ""),
    ([], "has_more, items, next_cursor", ""),
    ({"items": [{"address": A, "username": "secret-name",
                 "start": iso(T0), "end": None}],
      "next_cursor": "1", "has_more": False}, "ip", "address"),
    ({"items": [{k: v for k, v in good().items() if k != "end"}],
      "next_cursor": "1", "has_more": False}, "end", ""),
    ({"items": [good()], "next_cursor": None, "has_more": False},
     "next_cursor", "")])
def test_another_shape_is_not_taken_and_its_fields_are_named(
        names, panel, answer, missing, there):
    panel.answers["changes"] = answer
    names.go()
    why = names.view()["failed"]["why"]
    assert f"not as agreed: {missing}." in why["en"]
    assert (f"There instead: {there}." in why["en"]) is bool(there)
    # The names of the fields, and never what is in them.
    assert "secret-name" not in json.dumps(names.view())
    assert spans(names) == [] and names.table.state().get("cursor") is None


@pytest.mark.parametrize("bad, field", [
    ({"ip": "198.51.100.0/24"}, "ip"), ({"ip": 5}, "ip"),
    ({"username": ""}, "username"), ({"username": 7}, "username"),
    ({"username": "x" * 201}, "username"),
    ({"start": "2026-09-01 10:00:00"}, "start"),
    ({"start": "2026-09-01T10:00:00"}, "start"),    # of which zone?
    ({"start": T0}, "start"), ({"start": "9999-01-01T00:00:00Z"}, "start"),
    ({"end": ""}, "end"), ({"end": iso(T0 - 62)}, "end"),
    ({"subscription_id": "7"}, "subscription_id"),
    ({"subscription_id": True}, "subscription_id")])
def test_a_row_that_does_not_fit_is_left_out_and_counted(names, panel, bad,
                                                         field):
    panel.log += [good(ip=B), good(**bad)]
    names.go()
    assert spans(names) == [] and len(spans(names, B)) == 1
    assert names.view()["skipped"]["n"] == 1
    with pytest.raises(adapter.Trouble) as e:
        adapter.IpAssignmentsV1._page({"items": [good(**bad)]}, "current",
                                      {"items": list})
    assert f": {field}." in e.value.msg["en"]


def test_other_zones_and_fractions_are_the_same_moment():
    for text in ("2026-09-21T14:13:20Z", "2026-09-21T14:13:20.999Z",
                 "2026-09-21T17:43:20+03:30", "2026-09-21T14:13:20+00:00"):
        assert adapter._seconds(text) == T0


def test_a_huge_answer_is_not_read(names, panel, monkeypatch):
    monkeypatch.setattr(adapter, "MOST_BYTES", 2000)
    for n in range(50):
        panel.give(A, f"u{n}", T0 - 60)
    names.go()
    assert "longer than" in names.view()["failed"]["why"]["en"]
    monkeypatch.setattr(adapter, "MOST_BYTES", 2 ** 20)
    monkeypatch.setattr(adapter, "MOST_ROWS", 49)
    names.go(T0 + 60)
    assert "More than 49 rows" in names.view()["failed"]["why"]["en"]


def test_a_name_that_would_turn_the_text_around_is_written_out(names, panel):
    panel.give(A, "ali\u202emoc.elpmaxe\n<b>", T0 - 60)
    panel.give(B, "می\u200cخواهم", T0 - 60)
    names.go()
    assert at(names, T0)[0] == ["ali\\u202emoc.elpmaxe\\u000a<b>"]
    assert at(names, T0, B)[0] == ["می\u200cخواهم"]


# --------------------------------------------------------------------------
# setting it up
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# another system, of another shape
# --------------------------------------------------------------------------

class OpenOnly:
    """A made-up one that knows only who has which address now: no cursor,
    no ends, other fields, and times in seconds. What `adapter` asks of a
    class for another system is what is here."""
    says: list[dict] = []
    error: Exception | None = None

    def __init__(self, url, token, pin="", ask=None):
        self.url, self.token = url, token

    def _all(self):
        if self.error:
            raise self.error
        return [Row(r["address"], r["login"], r["since"], None)
                for r in self.says]

    def health(self):
        return adapter.Health(["leases"])

    def changes(self, cursor="", since=None, limit=1000):
        assert cursor == ""             # it never gave one
        return adapter.Page(self._all())

    def current(self, page, per_page=5000):
        rows = self._all()
        return adapter.Page(rows[(page - 1) * per_page:page * per_page],
                            total=len(rows))

    def test(self):
        self._all()
        return [{"what": "leases", "ok": True,
                 "said": {"en": "It answers.", "fa": "It answers."}}]


@pytest.fixture
def other(cfg, monkeypatch):
    """names.go(now), with the list that such a system gives."""
    class Leases(OpenOnly):
        says: list[dict] = []
    monkeypatch.setitem(adapter.KINDS, "open-only", Leases)
    monkeypatch.setattr(systems, "NAME_KINDS",
                        (*systems.NAME_KINDS, "open-only"))
    n = source.Names(cfg)
    n.set({**n.wanted(URL, TOKEN), "kind": "open-only"}, "admin")

    def go(now, *leases):
        Leases.says = [{"address": ip, "login": user, "since": t}
                       for ip, user, t in leases]
        return n._round(n.on(), now)
    n.go, n.system = go, Leases
    return n


def test_a_system_that_only_knows_who_is_there_now(other):
    """Nothing beside the adapter knows of a cursor, or of an end that is
    told. What it cannot tell is not guessed: no wrong name."""
    ali, omid = (A, "ali", T0 - 7200), (B, "omid", T0 - 7200)
    assert other.go(T0, ali, omid) == 0
    assert not other.brief(T0)["loading"]
    assert at(other, T0 - 7200) == (["ali"], True)
    assert at(other, T0) == (["ali"], True)
    assert at(other, T0 - 7201) == ([], False)
    # A changes hands, and the list is not due: both can be meant.
    sara = (A, "sara", T0 + 600)
    assert other.go(T0 + 660, sara, omid) == 0
    assert at(other, T0) == (["ali"], True)
    assert at(other, T0 + 660) == (["ali", "sara"], False)
    # The list closes the one who is gone, at the last time ali was there.
    assert other.go(T0 + 1860, sara, omid) == 0
    assert spans(other) == [("ali", T0 - 7200, T0), ("sara", T0 + 600, None)]
    assert at(other, T0) == (["ali"], True)
    assert at(other, T0 + 300) == ([], False)
    assert at(other, T0 + 1860) == (["sara"], True)
    assert at(other, T0 + 1860, B) == (["omid"], True)


def test_such_a_system_that_fails_or_is_empty_wipes_nothing(other):
    many = [(f"198.51.100.{n}", f"user-{n}", T0 - 60) for n in range(20)]
    other.go(T0, *many)
    other.system.error = adapter.Trouble("down", "Not there.", "Not there.")
    assert other.go(T0 + 60) == 1
    assert other.view()["failed"]["kind"] == "down"
    other.system.error = None
    assert other.go(T0 + 1860) == 0
    assert other.view()["list"]["note"] == "short"
    assert at(other, T0 + 1860, "198.51.100.3") == (["user-3"], True)


def test_the_token_goes_into_the_header_and_nowhere_else(names, panel, cfg):
    panel.error = ({"error": f"bad token {TOKEN}"}, 401)
    names.go()
    assert panel.headers[-1]["Authorization"] == f"Bearer {TOKEN}"
    assert TOKEN not in json.dumps(names.view())
    assert "bad token ***" in names.view()["failed"]["why"]["en"]
    path = systems.path_of(cfg.path)
    if os.name == "posix":
        assert os.stat(path).st_mode & 0o777 == 0o600
        assert os.stat(names.table.path).st_mode & 0o777 == 0o600


def test_what_does_not_work_is_not_kept(cfg, panel):
    n = source.Names(cfg, panel.ask)
    panel.token = "another"
    with pytest.raises(settings.SettingsError, match="Nothing was changed"):
        n.set(n.wanted(URL, TOKEN))
    assert n.setup() is None and n.view()["set"] is False


def test_viewers_see_names_only_once_an_admin_wants_that(names):
    """Often they are mobile numbers."""
    def seen():
        return [names.seen_by(r) for r in ("operator", "logs", "viewer")]
    assert names.view()["viewers"] is False and seen() == [True, True, False]
    names.change(viewers=True)
    assert seen() == [True, True, True]
    # It stays with another token, and goes with the system.
    names.set(names.wanted(URL, TOKEN))
    assert names.view()["viewers"] is True
    names.remove()
    names.set(names.wanted(URL, TOKEN))
    assert names.view()["viewers"] is False


def test_the_kept_token_is_for_its_own_address_only(names):
    assert names.wanted(URL, "")["token"] == TOKEN
    with pytest.raises(settings.SettingsError, match="token is missing"):
        names.wanted("https://other.example.com", "")


@pytest.mark.parametrize("url", [
    "ftp://panel.example.com", "https://u:p@panel.example.com",
    "https://panel.example.com/?a=1", ""])
def test_an_address_that_is_none_is_refused(names, url):
    with pytest.raises(settings.SettingsError):
        names.wanted(url, TOKEN)


def test_the_test_says_each_step(names, panel):
    panel.give(A, "ali", T0, display_name="Ali R", plan="gold")
    steps = {s["what"]: s for s in names.test()}
    assert list(steps) == ["health", "clock", "changes", "current"]
    assert all(s["ok"] for s in steps.values())
    said = steps["health"]["said"]["en"]
    assert "It keeps 180 days. Its oldest row is of 2026-" in said
    assert steps["changes"]["said"]["en"] == (
        "1 rows as agreed. Fields that are not used: plan.")
    assert "Ali R" not in str(steps) and "gold" not in str(steps)
    panel.ahead = 300
    steps = {s["what"]: s for s in names.test()}
    assert steps["clock"]["ok"] is False
    # Another version, whose health is not known: the names of its fields,
    # and the clock by the answer's Date.
    panel.answers["health"] = {"now": iso(T0), "secret": "x-1"}
    steps = {s["what"]: s for s in names.test()}
    assert steps["health"]["said"]["en"] == (
        "It answers. Its fields: now, secret.")
    assert steps["clock"]["ok"] is True
    assert not any(a.startswith("lookup") for a in panel.asked)


def test_an_older_version_leaves_the_settings_as_they_are(names, cfg):
    """And a file of before has none."""
    systems.path_of(cfg.path)
    f = systems.kept(cfg.path)
    with f.changing() as d:
        d["tokens"] = []
    assert names.on()["url"] == URL


# --------------------------------------------------------------------------
# how much is kept
# --------------------------------------------------------------------------

def test_names_are_kept_as_long_as_the_log(names, panel, cfg):
    day = 86400
    cfg.activity_keep_days = 60
    panel.give(A, "old", T0 - 90 * day, T0 - 61 * day)
    panel.give(A, "ali", T0 - 70 * day, T0 - 59 * day)
    panel.give(B, "sara", T0 - 90 * day)
    names.go()
    assert [s[0] for s in spans(names)] == ["ali"]
    assert [s[0] for s in spans(names, B)] == ["sara"]
    assert names.table.users("old") == ([], False)


def test_the_file_has_a_limit_and_the_oldest_go_first(tmp_path):
    t = table.Table(str(tmp_path / "ip-names.db"))
    with t.writing() as w:
        w.put([Row(f"10.0.{n // 250}.{n % 250}", f"user{n % 500}", T0 + n,
                   T0 + n + 5) for n in range(20_000)]
              + [Row(A, "sara", T0 - 9, None)])
        before = table._size(w.db)
        gone = w.tidy(0, before // 2)
        assert table._size(w.db) <= before // 2 and 5000 < gone < 19_000
        first, = w.db.execute("SELECT min(start) FROM spans WHERE end").fetchone()
        assert first >= T0 + gone - 1
    assert t.who([(A, T0, T0)])[0][1]
    assert os.path.getsize(t.path) <= before // 2 + 2 ** 20


def test_a_damaged_file_is_put_away(names, panel):
    panel.give(A, "ali", T0 - 60)
    names.go()
    for p in table.files(names.table.path):
        os.unlink(p)
    pathlib.Path(names.table.path).write_bytes(b"no database" * 1000)
    assert at(names, T0) == ([], False)
    names.go(T0 + 60)
    assert at(names, T0) == (["ali"], True)
    assert os.path.exists(names.table.path + ".damaged")
    assert names.forget() >= 2 and table.files(names.table.path) == []


def test_a_clone_forgets_names_and_token(names, panel, cfg):
    panel.give(A, "ali", T0 - 60)
    names.go()
    identity.forget(cfg)
    assert table.files(names.table.path) == []
    assert systems.forget(cfg.path) and names.setup() is None


# --------------------------------------------------------------------------
# Health
# --------------------------------------------------------------------------

def look(names, now):
    return checks.user_names(checks.Look(None, None, None, None, None,
                                         now=now, names=names.health()))


def test_health_says_how_it_goes_without_a_name(names, panel):
    panel.give(A, "ali", T0 - 60)
    names.go()
    fine = look(names, T0 + 120)
    assert fine.problems == []
    assert fine.summary["en"].startswith("1 addresses have a user now; ")
    assert "2 minutes ago" in fine.summary["en"]
    panel.error = ({"error": "the panel's own words"}, 401)
    names.go(T0 + 1200)
    assert look(names, T0 + 1800).problems == []
    p, = look(names, T0 + 1801).problems
    assert (p.key, p.severity) == ("late", "warning")
    said = json.dumps([p.detail, p.short], ensure_ascii=False)
    assert "does not take the token" in said
    for secret in ("ali", "own words", "panel.example.com"):
        assert secret not in said


@pytest.mark.parametrize("ahead, warns", [(55, False), (70, True),
                                          (-70, True)])
def test_a_clock_that_is_off_is_a_warning(names, panel, ahead, warns):
    panel.ahead = ahead
    names.go()
    assert [(p.key, p.severity) for p in look(names, T0).problems] == (
        [("clock", "warning")] if warns else [])


def test_the_check_is_there_only_when_it_is_set_up(cfg, names):
    from smartdns_dash.healthcenter import HealthCenter
    from smartdns_dash.store import Store
    store = Store(cfg.history_path)
    try:
        center = HealthCenter(cfg, store, resources.Sampler(store))
        assert "names" in [c.id for c in center.checks()]
        names.change(on=False)
        assert "names" not in [c.id for c in center.checks()]
        assert names.health() is None
    finally:
        store.close()


# --------------------------------------------------------------------------
# the panel: roles, searches, CSV
# --------------------------------------------------------------------------

LOGS_PASSWORD = "only the logs, please"


@pytest.fixture
def site(deployment, tmp_path, panel, monkeypatch):
    """A dashboard with the names of today, and two rows of a change."""
    from smartdns_dash.config import load
    from smartdns_dash.state import AppState
    p = pathlib.Path(deployment.config)
    p.write_text(settings.set_ini(p.read_text(), "activity", "dir",
                                  str(tmp_path / "activity")))
    cfg = load(str(p))

    async def quiet(_self):
        return None
    monkeypatch.setattr(AppState, "_poll_names", quiet)
    monkeypatch.setattr(outbound, "ask", panel.ask)
    n = source.Names(cfg, panel.ask)
    n.set(n.wanted(URL, TOKEN), "admin")
    n.change(viewers=True)
    now = int(time.time())
    change = (now - now % 60) - 60 if now % 86400 > 200 else now - now % 86400
    panel.give(A, "=ali<b>", change - 86400 * 20, change)
    panel.give(A, "sara", change)
    panel.give(B, "=ali<b>", change + 1)
    n._round(n.on(), time.time())
    w = log.Writer(cfg.activity_dir)
    w.add_conn(change - 1, A, "before.example.com", 10, 10, 0.1, 0)
    w.add_conn(change, A, "after.example.com", 10, 10, 0.1, 0)
    w.add_conn(change + 1, B, "other.example.com", 10, 10, 0.1, 0)
    w.flush()
    w.close()

    class Site:
        pass
    s = Site()
    s.cfg, s.names, s.change = cfg, n, change
    return s


@pytest.fixture
def as_role(site):
    from fastapi.testclient import TestClient

    from smartdns_dash import users
    from smartdns_dash.app import create_app
    people = users.Users(site.cfg)
    for role in ("viewer", "logs", "support"):
        people.add(f"one-{role}", LOGS_PASSWORD, role)
    with TestClient(create_app(site.cfg)) as c:
        def sign_in(role):
            c.cookies.clear()
            c.post("/login", data={
                "username": "admin" if role == "operator" else f"one-{role}",
                "password": "correct horse battery staple"
                if role == "operator" else LOGS_PASSWORD})
            page = c.get("/")
            c.h = {"X-CSRF-Token": re.search(r'data-csrf="([^"]+)"',
                                             page.text)[1]}
            return c
        yield sign_in


def who(c, *asks):
    r = c.post("/api/names/at", headers=c.h, json={"asks": list(asks)})
    assert r.status_code == 200, r.text
    return r.json()


def test_each_role_sees_what_it_may(as_role, site):
    ask = [A, site.change, site.change]
    old = [A, site.change - 86400 * 16, site.change - 86400 * 16]
    for role in ("operator", "logs", "support", "viewer"):
        got = who(as_role(role), ask, old)
        assert got["who"][0]["had"][0]["user"] == "sara", role
        # The read-only account: no further back than its own pages go.
        assert bool(got["who"][1]["had"]) is (role != "viewer")
    site.names.change(viewers=False)
    for role in ("operator", "logs", "support", "viewer"):
        c = as_role(role)
        got = who(c, ask)
        assert bool(got["who"]) is (role != "viewer")
        assert (got["names"] is None) is (role == "viewer")
        found = c.post("/api/names/find", headers=c.h,
                       json={"user": "sara"}).json()
        assert found["user"] == ("" if role == "viewer" else "sara")
        if role != "logs":
            assert (c.get("/api/status").json()["names"] is None) is (
                role == "viewer")
    site.names.change(on=False)
    assert who(as_role("operator"), ask) == {"names": None, "who": []}


def test_only_an_admin_sees_and_changes_the_settings(as_role, site):
    for role in ("logs", "support", "viewer"):
        c = as_role(role)
        assert c.get("/api/settings/names").status_code == 403
        for what in ("test", "set", "switch", "remove", "forget"):
            assert c.post(f"/api/settings/names/{what}", headers=c.h,
                          json={}).status_code == 403, (role, what)
    assert site.names.on()


def test_who_is_not_signed_in_is_told_nothing(as_role, site):
    c = as_role("operator")
    c.cookies.clear()
    for path in ("at", "find"):
        assert c.post(f"/api/names/{path}", json={}).status_code == 401


@pytest.mark.parametrize("asks", [
    [[A, 5, 4]], [["x", 1, 1]], [[A, 1]], [[A, True, 1]], [5],
    [[A, 1, 1]] * 501, [[A, 1, 2 ** 60]]])
def test_a_question_that_is_none_is_refused(as_role, asks):
    c = as_role("operator")
    assert c.post("/api/names/at", headers=c.h,
                  json={"asks": asks}).status_code == 400
    entry, = [e for e in c.app.state.dash.store.audit_log(limit=5)
              if e["action"] == "names/at"]
    assert entry["outcome"] == "refused" and entry["actor"] == "admin"


@pytest.mark.parametrize("role", ["operator", "viewer", "logs"])
def test_another_site_cannot_ask_with_somebodys_session(as_role, role):
    c = as_role(role)
    for path in ("at", "find", "traffic")[:2 if role == "logs" else 3]:
        r = c.post(f"/api/names/{path}", json={"user": "sara"})
        assert r.status_code == 403 and "sara" not in r.text


def test_a_row_of_before_the_change_has_the_old_user(as_role, site):
    c = as_role("operator")
    got = who(c, [A, site.change - 1, site.change - 1],
              [A, site.change, site.change],
              [A, site.change - 60, site.change + 60])["who"]
    assert [[h["user"] for h in g["had"]] for g in got] == [
        ["=ali<b>"], ["sara"], ["=ali<b>", "sara"]]
    assert [g["sure"] for g in got] == [True, True, False]


def search(c, **body):
    r = c.post("/api/activity/search", headers=c.h, json=body)
    assert r.status_code == 200, r.text
    j = r.json()
    while not j["done"]:
        time.sleep(0.05)
        j = c.get(f"/api/activity/jobs/{j['id']}").json()
    assert not j["error"], j
    return j["result"]


def rows_of(c, **body):
    r = c.post("/api/activity/export", headers=c.h, json=body)
    assert r.status_code == 200, r.text
    return list(csv.DictReader(io.StringIO("".join(
        x for x in r.text.splitlines(True) if not x.startswith("#")))))


@pytest.mark.parametrize("role", ["operator", "logs"])
def test_a_search_by_user_is_of_that_users_own_times(as_role, site, role):
    c = as_role(role)
    got = search(c, view="user", user="=ali<b>", range="7d")
    assert {r["name"] for r in got["rows"]} == {
        "before.example.com", "other.example.com"}
    assert {s["ip"] for s in got["spans"]} == {A, B}
    assert [r["name"] for r in search(
        c, view="user", user="sara", range="7d")["rows"]] == [
        "after.example.com"]
    # The filters count as well, and a CSV has the same rows.
    assert search(c, view="user", user="sara", range="7d",
                  filters={"kind": "dns"})["rows"] == []
    assert {r["name"] for r in rows_of(
        c, view="user", user="=ali<b>", range="7d")} == {
        "before.example.com", "other.example.com"}


def test_a_dns_answer_in_the_minute_of_the_change_is_of_both(as_role, site):
    minute = site.change // 60 * 60
    ip = "198.51.100.99"
    with site.names.table.writing() as w:
        w.put([Row(ip, "omid", minute - 999, minute + 30),
               Row(ip, "neda", minute + 30, None)])
    w = log.Writer(site.cfg.activity_dir)
    w.add_dns(minute + 5, ip, "dns.example.com", 1, 0, True)
    w.flush()
    w.close()
    c = as_role("operator")
    for user in ("omid", "neda"):
        assert [r["name"] for r in search(
            c, view="user", user=user, range="7d")["rows"]] == [
            "dns.example.com"], user


def test_a_search_for_nobody_or_for_several_is_refused(as_role):
    c = as_role("operator")
    for user, words in (("nobody", "No such user"), ("a", "choose one")):
        r = c.post("/api/activity/search", headers=c.h,
                   json={"view": "user", "user": user, "range": "7d"})
        assert r.status_code == 400 and words in r.text


def test_the_audit_log_has_the_addresses_and_not_the_name(as_role, site):
    c = as_role("operator")
    search(c, view="user", user="sara", range="7d")
    entries = c.app.state.dash.store.audit_log(limit=50)
    e = next(e for e in entries if e["action"] == "logs:search")
    assert A in e["target"] and "sara" not in json.dumps(entries)


def test_the_csv_has_the_user_of_the_time_as_plain_text(as_role, site):
    got = {r["name"]: r["user"] for r in rows_of(
        as_role("logs"), view="rows", ip=A, range="7d")}
    assert got == {"before.example.com": "'=ali<b>",
                   "after.example.com": "sara"}
    # After the last good fetch the address may have gone to somebody else.
    with site.names.table.writing() as w:
        w.note({**w.state(), "ok": site.change - 3600})
    got = {r["name"]: r["user"] for r in rows_of(
        as_role("logs"), view="rows", ip=A, range="7d")}
    assert got["after.example.com"] == "sara (not certain)"
    site.names.change(on=False)
    assert "user" not in rows_of(as_role("operator"), view="rows", ip=A,
                                 range="7d")[0]


def test_the_csv_says_when_it_is_not_certain():
    had = [table.Had("ali", 1, 5), table.Had("sara", 5, None)]
    assert names_api.said(had, False) == "ali | sara (not certain)"
    assert names_api.said(had[:1], True) == "ali"
    assert names_api.said([], False) == ""


def test_no_name_goes_where_others_can_read_it(as_role, site, from_address,
                                               monkeypatch):
    """The lists of the pages, other systems, metrics, the page for the
    public: the names are only in the answers made for them."""
    from fastapi.testclient import TestClient
    c = as_role("operator")
    c.app.state.api["pause"] = 0
    # A busy computer that runs the tests: long queries would be refused.
    monkeypatch.setattr(apiv1, "pressure", lambda: 0.0)
    token = c.app.state.tokens.add("t", list(systems.SCOPES),
                                   "192.0.2.50")[0]
    paths = ["/api/status", "/api/feed", "/api/clients", "/api/overview",
             "/api/health", "/api/events", "/metrics", "/triage", "/healthz",
             "/api/audit", "/api/activity/now", "/api/activity/header"]
    for path in paths:
        assert "sara" not in c.get(path).text, path
    other = TestClient(from_address(c.app, "192.0.2.50"),
                       base_url="https://testserver")
    for path in ("server", "status", "health", "alerts", "traffic/clients",
                 f"traffic/clients/{A}", f"logs/search?ip={A}"):
        r = other.get(f"/api/v1/{path}", headers={
            "Authorization": f"Bearer {token}"})
        assert r.status_code == 200, (path, r.text)
        assert "sara" not in r.text and "panel.example.com" not in r.text


def test_setting_up_is_written_down_without_the_token(as_role, site, panel):
    c = as_role("operator")

    def post(what, **body):
        return c.post(f"/api/settings/names/{what}", headers=c.h, json=body)
    assert post("forget").status_code == 409            # it is on
    r = post("set", url=URL, token=TOKEN)
    assert r.status_code == 200 and r.json()["on"]
    assert r.json()["viewers"] is True          # as it was
    assert TOKEN not in r.text
    assert [s["what"] for s in r.json()["steps"]][-1] == "current"
    panel.token = "changed there"
    r = post("test")
    assert r.status_code == 200 and not r.json()["steps"][-1]["ok"]
    assert post("set", url=URL, token="wrong").status_code == 400
    assert post("switch", on=False).json()["on"] is False
    for yes in (False, True):
        assert post("switch", viewers=yes).json()["viewers"] is yes
    assert post("switch").status_code == 400
    assert post("forget").json()["stored"] is False
    gone = post("remove").json()
    assert gone["set"] is False and "url" not in gone
    entries = [e for e in c.app.state.dash.store.audit_log(limit=50)
               if e["action"].startswith("names:")]
    assert {e["action"] for e in entries} == {
        "names:set", "names:test", "names:switch", "names:forget",
        "names:remove"}
    assert TOKEN not in json.dumps(entries)
    assert all(e["target"] in ("", "panel.example.com") for e in entries)
    # A viewer sees that it happened, not with whom.
    seen = as_role("viewer").get("/api/audit").text
    assert "names:set" in seen and "panel.example.com" not in seen


def test_removing_can_delete_the_names_at_once(as_role, site):
    c = as_role("operator")
    r = c.post("/api/settings/names/remove", headers=c.h,
               json={"forget": True}).json()
    assert r["set"] is False and r["stored"] is False
    assert table.files(site.names.table.path) == []


def test_names_that_are_old_say_so(as_role, site, monkeypatch):
    c = as_role("operator")
    how = who(c, [A, site.change, site.change])["names"]
    assert how["old"] is False and how["loading"] is False
    assert site.names.brief(how["ok"] + 601)["old"] is True


# --------------------------------------------------------------------------
# the command
# --------------------------------------------------------------------------

def test_the_command_does_the_same(cfg, panel, monkeypatch, capsys):
    from smartdns_dash.__main__ import main
    monkeypatch.setattr(outbound, "ask", panel.ask)

    def run(*args, stdin=""):
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
        rc = main(["--config", cfg.path, "api", "names", *args])
        got = capsys.readouterr()
        assert TOKEN not in got.out + got.err
        return rc, got.out + got.err
    assert run("show") == (0, "  not set up\n")
    assert run("test")[0] == 2
    rc, said = run("set", URL, stdin="wrong\n")
    assert rc == 2 and "Unauthenticated" in said
    rc, said = run("set", URL, stdin=TOKEN + "\n")
    assert rc == 0 and "set up, and on" in said
    names = source.Names(cfg, panel.ask)
    panel.give(A, "ali", T0 - 60)
    names._round(names.on(), time.time())
    rc, said = run("show")
    assert rc == 0 and "addresses with a user now: 1" in said
    assert "the read-only accounts see names: no" in said
    assert run("test")[0] == 0
    assert run("viewers", "on")[0] == 0 and names.on()["viewers"]
    assert run("viewers", "off")[0] == 0 and not names.on()["viewers"]
    assert run("forget")[0] == 2
    rc, said = run("off")
    assert rc == 0 and "still stored" in said and names.on() is None
    assert run("forget")[0] == 0 and not names.view()["stored"]
    assert run("on")[0] == 0 and names.on()
    assert run("remove", "--forget")[0] == 0 and names.setup() is None


def test_a_usual_minute_does_not_read_the_whole_table(names, panel):
    """With years of rows it would cost more each month."""
    panel.give(A, "ali", T0 - 7200, T0 - 3600)
    names.go()
    said = []
    real = names.table._open

    def watched():
        db = real()
        db.set_trace_callback(said.append)
        return db
    names.table._open = watched
    names.go(T0 + 60)
    assert said and not [s for s in said if s.startswith("DELETE FROM spans")]
    names.go(T0 + 90000)
    assert [s for s in said if s.startswith("DELETE FROM spans")]


# --------------------------------------------------------------------------
# By client, for a user
# --------------------------------------------------------------------------

def test_the_traffic_of_a_user_is_of_whole_steps_in_their_own_time(
        as_role, site, panel):
    """The history knows five minutes at a time, and counts a connection when
    it ends: a step in which the address changed hands is nobody's, and nor are
    the two hours and a quarter after it, in which one of the user before may
    still end. (The kernel finds out that late that nobody is there.)"""
    step = names_api.BUCKET_SECONDS
    now = int(time.time())
    b = now // step * step - 36 * step
    ip = "198.51.100.77"
    for user, start, end in (("omid", b - 9999, b + step + 7),
                             ("neda", b + step + 7, None)):
        panel.give(ip, user, start, end)
    panel.give("198.51.100.78", "mina", b + 7, None)    # nobody's before her
    site.names.step()
    c = as_role("operator")
    db = c.app.state.dash.store
    for n, k in enumerate((0, 1, 2, 28, 29, 30)):
        for to in (ip, "198.51.100.78"):
            db._exec("INSERT INTO traffic(bucket, client_ip, conns, problems, "
                     "from_origin, to_origin) VALUES(?,?,?,?,?,?)",
                     (b + k * step, to, 10 ** n, 0, 10 ** n, 0))

    def of(user, role="operator"):
        r = as_role(role).post("/api/names/traffic", headers=as_role(role).h,
                               json={"user": user, "hours": 6})
        assert r.status_code == 200, r.text
        return r.json()
    assert [s["conns"] for s in of("omid")["series"]] == [1]
    d = of("neda")
    assert [s["conns"] for s in d["series"]] == [10 ** 4, 10 ** 5]
    assert d["top_clients"] == [{
        "client_ip": ip, "conns": 110000, "problems": 0,
        "from_origin": 110000, "to_origin": 0}]
    assert d["problem_rate"]["conns"] == 110000
    assert [s["conns"] for s in of("mina")["series"]] == [
        1, 10, 100, 1000, 10 ** 4, 10 ** 5]
    c.app.state.dash.names.table.infer = False      # where anybody gets in
    assert [s["conns"] for s in of("mina")["series"]] == [
        10, 100, 1000, 10 ** 4, 10 ** 5]
    c.app.state.dash.names.table.infer = True
    assert of("nobody-like-this")["user"] == ""
    site.names.change(viewers=False)
    assert of("neda", "viewer")["series"] == []
    c = as_role("logs")
    assert c.post("/api/names/traffic", headers=c.h,
                  json={"user": "neda"}).status_code == 403


def test_the_read_only_account_learns_nothing_older_than_its_pages(
        as_role, site, panel):
    """Not by a question that reaches back, nor by a name."""
    now, day = int(time.time()), 86400
    ip = "198.51.100.77"
    panel.give(ip, "long-gone", now - 60 * day, now - 50 * day)
    panel.give(ip, "since-then", now - 18 * day, now - 10 * day)
    site.names.step()
    answers = {}
    for role in ("operator", "viewer"):
        c = as_role(role)
        for b in (now - 18 * day + 9000, now - 12 * day):
            c.app.state.dash.store._exec(
                "INSERT OR REPLACE INTO traffic(bucket, client_ip, conns, "
                "problems, from_origin, to_origin) VALUES(?,?,?,?,?,?)",
                (b // 300 * 300, ip, 1, 0, 1, 0))

        def find(what, c=c, **body):
            return c.post(f"/api/names/{what}", headers=c.h, json=body).json()
        answers[role] = (
            [h["user"] for h in who(c, [ip, 0, now])["who"][0]["had"]],
            find("find", user="long", days=366)["users"],
            len(find("traffic", user="since-then", hours=720)["series"]))
    assert answers == {"operator": (["long-gone", "since-then"],
                                    ["long-gone"], 2),
                       "viewer": (["since-then"], [], 1)}


def test_one_bad_row_alone_does_not_stop_what_comes_after(names, panel):
    """In a quiet minute it is all that comes, and it would come again."""
    panel.give(A, "ali", T0 - 60)
    names.go()
    panel.log.append(good(username="  "))
    names.go(T0 + 60)
    assert names.view()["failed"] is None and names.view()["ok"] == T0 + 60
    assert names.view()["skipped"]["n"] == 1
    # Without a field, or many of them: that is another shape.
    for bad in ([{"ip": A, "user": "x", "start": iso(T0), "end": None}],
                [good(start="yesterday")] * 4):
        before = list(panel.log)
        panel.log += bad
        names.go(T0 + 120)
        assert names.view()["failed"]["kind"] == "shape"
        panel.log = before
        names.go(T0 + 120)
        assert names.view()["failed"] is None


@pytest.mark.parametrize("cursor", ["\ud800", "a\nb", "\u0661"])
def test_a_cursor_that_cannot_be_sent_is_refused(names, panel, cursor):
    panel.answers["changes"] = {"items": [], "next_cursor": cursor,
                                "has_more": False}
    names.step()
    assert names.view()["failed"]["kind"] == "shape"


@pytest.mark.parametrize("zone", ["GMT", "-0000", "+0000", ""])
def test_the_clock_is_compared_in_utc_wherever_the_server_is(
        panel, monkeypatch, zone):
    """A Date without a zone would be read as this server's own time."""
    monkeypatch.setenv("TZ", "Asia/Tehran")
    time.tzset()
    try:
        date = time.strftime("%a, %d %b %Y %H:%M:%S ", time.gmtime()) + zone
        it = adapter.IpAssignmentsV1(URL, TOKEN, ask=lambda *a, **k:
                                     outbound.Answer(200, {"date": date},
                                                     b"{}"))
        assert abs(it.health().ahead) < 5
    finally:
        monkeypatch.undo()
        time.tzset()


def test_the_demo_has_made_up_users_and_no_real_address():
    from smartdns_dash.demo.people import PANEL, Panel
    p = Panel(T0)
    it = adapter.IpAssignmentsV1(PANEL, "x", ask=lambda m, url, *a, **k:
                                 outbound.Answer(*p.answer(url)))
    assert all(s["ok"] for s in it.test())
    first = it.changes("", None, 100)
    assert len(first.rows) == 100 and first.more and not first.skipped
    page = it.current(1, 5000)
    assert page.total == len(page.rows) and not page.skipped
    assert all(r.ip.startswith(("192.0.2.", "198.51.100."))
               for r in page.rows)
