"""Both servers in one view (1.20.0): what a page gets while the other server
is slow, gone, older or cut off, who may see what of it, what is written down
on both, and what goes over the line."""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import contextvars
import dataclasses
import ipaddress
import json
import re
import sqlite3
import threading
import time
import urllib.error

import pytest

from pair import AT
from smartdns_dash import __version__, peerapi, sealed
from smartdns_dash.both import agree, answer, ask, desk
from smartdns_dash.both.lane import Lane, Stopped
from smartdns_dash.both.questions import (
    HEAVY,
    LONG,
    NotAnswered,
    Question,
)
from smartdns_dash.i18n import M
from smartdns_dash.ipnames.table import Times
from smartdns_dash.sources.peer import PeerError
from smartdns_dash.store import Unreadable
from twins import (
    IPS,
    Traffic,
    fill,
    get,
    look,
    made_up,
    named,
    post,
    sign_in,
    whole,
)
from twins import ask as once

SEALED = "/api/peer/v1/sealed"
LOG = {"view": "ip", "ip": "198.51.100.30", "range": "7d"}
# Something to ask for each question.
ASKED = {
    "first": {}, "traffic": {"hours": 6}, "game": {"group": "racer"},
    "user-traffic": {"user": "user03", "hours": 24},
    "groups-use": {"hours": 6}, "groups-users": {"hours": 6},
    "groups-open": {"group": "racer", "hours": 6},
    "usage-table": {"hours": 24}, "usage-export": {"hours": 24},
    "usage-what-if": {"per": "hour", "limit": 40},
    "usage-one": {"user": "user03", "hours": 24},
    "unusual": {}, "unusual-unknown": {"client_ip": "198.51.100.30"},
    "logs": LOG, "logs-export": LOG, "logs-now": {},
    "feed": {}, "clients": {}, "client": {"client_ip": "198.51.100.30"},
    "events": {}, "tests": {}, "side": {"what": "net", "hours": 6},
    "names-find": {"user": "user0"},
    "names-at": {"asks": [["198.51.100.30", 1_790_000_000, 1_790_000_100]]},
}


def book(side) -> dict[str, Question]:
    return side.app.state.answers.book.all


def there(two, **said) -> dict:
    """What BRAVO says to ALPHA; `said` as somebody might write it who has
    ALPHA's key."""
    if not hasattr(two, "forger"):
        two.forger = sealed.Line()
    return two.forger.ask(peerapi.link_of(two.a.cfg),
                          {"what": "both", **said}, 5)


def of_line(two) -> list[str]:
    return [p for _, p in two.net.sent if p == SEALED]


class Between:
    """The line between the two, with something done to what goes over it."""

    def __init__(self, two, monkeypatch):
        self.two, self.real = two, peerapi.transport
        self.after: list = []       # (n, headers, body) -> the answer
        self.n, self.seen = 0, []
        self.wait = 0.0
        self.off = False
        monkeypatch.setattr(peerapi, "transport", self)

    def __call__(self, method, url, headers, body, timeout):
        if self.off:
            raise PeerError("connection refused")
        self.n += 1
        time.sleep(self.wait)
        got = self.real(method, url, headers, body, timeout)
        self.seen += [bytes(body or b""), got[2]]
        for f in self.after:
            got = f(self.n, *got)
        return got


@pytest.fixture
def line(busy, monkeypatch):
    return Between(busy, monkeypatch)


# --------------------------------------------------------------------------
# who sees what
# --------------------------------------------------------------------------

def test_there_is_something_to_ask_for_each_question(three):
    assert set(book(three.a)) == set(ASKED)


@pytest.mark.parametrize("role", ("operator", "support", "logs", "viewer"))
def test_each_role_gets_its_questions_from_both_and_no_other(busy, role):
    three = busy
    if role != "operator":
        sign_in(three.a, role)
    for name, q in book(three.a).items():
        r = three.a.client.post(f"/api/both/{name}", headers=three.a.h,
                                json={"q": ASKED[name]})
        # It is asked of the other one directly, too, with a role that is
        # not the account's: the account there has the last word.
        said = there(three, do="ask", q=name, role="operator", by_user=True,
                     sees=True, user="admin" if role == "operator" else f"one-{role}",
                     list=three.a.state.groups.mark, disputed={},
                     body=q.clean(ASKED[name]))
        if "id" in said:
            there(three, do="stop", id=said["id"])
        if role in q.who:
            assert r.status_code == 200, (name, r.text)
            assert "refused" not in said or said["refused"][
                "code"] == "asked", (name, said)
        else:
            assert r.status_code == 403, name
            assert said["refused"]["code"] == "role", name
            assert "pieces" not in said


def test_the_logs_and_the_lists_are_whose_they_were(three):
    q = book(three.a)
    for name in ("logs", "logs-export", "logs-now"):
        assert "viewer" not in q[name].who
        assert {"operator", "support", "logs"} == set(q[name].who)
    for name in set(ASKED) - {"logs", "logs-export", "logs-now",
                              "names-find", "names-at",
                              "usage-one", "usage-export"}:     # for the page of a user
        assert "logs" not in q[name].who, name


@pytest.mark.parametrize("role", ("root", "", None, ["operator"]))
def test_a_role_that_there_is_not_gets_nothing(three, role):
    for do in ("hello", "names", "ask"):
        said = there(three, do=do, q="first", role=role, user="admin",
                     body={}, list=three.a.state.groups.mark, t0=0, t1=1,
                     upto=1)
        assert said["refused"]["code"] == "role"


def test_a_page_cannot_say_a_role(busy):
    sign_in(busy.a, "viewer")
    for body in ({"role": "operator"}, {"q": {}, "role": "operator"}):
        r = busy.a.client.post("/api/both/logs", headers=busy.a.h, json=body)
        assert r.status_code == 403
    entry = busy.a.state.store.audit_log(limit=1)[0]
    assert (entry["actor"], entry["outcome"]) == ("one-viewer", "refused")
    assert busy.a.client.post("/api/both/first", json={}).status_code == 403
    busy.a.client.cookies.clear()
    assert busy.a.client.post("/api/both/first", headers=busy.a.h, json={}
                              ).status_code == 401
    assert busy.a.client.get("/api/both").status_code == 401


def test_an_account_that_is_off_over_there_gets_nothing_from_there(busy):
    busy.b.app.state.users.set_disabled("one-support", True)
    sign_in(busy.a, "support")
    got = whole(busy.a, "traffic", {"hours": 6}, "missing")
    assert got["both"]["code"] == "account"
    assert "switched off" in got["both"]["why"]["en"]
    want = post(busy.a, "/api/names/clients", hours=6)
    assert got["traffic"]["top_snis"] == want["traffic"]["top_snis"]
    # That is no failure of the server: somebody else gets its part.
    assert busy.a.app.state.both.other.why is None
    # And what is on its way when it is switched off is not for long.
    busy.b.app.state.users.set_disabled("one-support", False)


def test_a_role_that_is_less_over_there_counts_there(busy):
    """On ALPHA one-logs is an account for the Logs; here on BRAVO it is made
    a viewer: none of its log."""
    people = busy.b.app.state.users
    people.remove("one-logs")
    people.add("one-logs", "Another-Made-up-1", "viewer")
    sign_in(busy.a, "logs")
    got = whole(busy.a, "logs", LOG, "missing")
    assert got["both"]["code"] == "role"
    assert got["totals"] == look(busy.a, **LOG)["totals"]


@pytest.mark.parametrize("who_says_no", ("a", "b"))
def test_a_viewer_gets_no_name_of_a_user_from_either(busy, who_says_no):
    with getattr(busy, who_says_no).state.names.file.changing() as d:
        d["names"]["viewers"] = False
    sign_in(busy.a, "viewer")
    seen = 0
    for name, q in book(busy.a).items():
        if "viewer" not in q.who:
            continue
        r = busy.a.client.post(f"/api/both/{name}", headers=busy.a.h,
                               json={"q": ASKED[name], "press": True})
        if name.startswith("names-") or "user" in ASKED[name]:
            if who_says_no == "a" and r.status_code == 200:
                got = whole(busy.a, name, ASKED[name])
                assert "Shown" not in json.dumps(got), name
                assert not got.get("users") and not got.get("spans"), name
            continue
        if name == "unusual-unknown":       # an address without a name
            if who_says_no == "a":
                assert r.status_code == 409     # as on its own page
            continue
        got = whole(busy.a, name, ASKED[name])
        seen += 1
        text = json.dumps(got)
        if who_says_no == "a":
            assert "user0" not in text and "user1" not in text, name
        else:
            # What BRAVO alone gave has none. ALPHA may say its own.
            its = there(busy, do="ask", q=name, role="viewer", by_user=True,
                        sees=True, user="one-viewer", list=busy.a.state.groups.mark,
                        disputed={}, body=got["both"]["q"])
            assert its["pieces"] and "user0" not in json.dumps(its), name
            assert "user1" not in json.dumps(its), name
    assert seen > 9


def test_a_viewer_gets_from_the_other_side_what_it_would_see_there(
        busy, monkeypatch):
    """Asked with ALPHA's key, past ALPHA's own look at the answer."""
    now = int(time.time())
    old = ("192.0.2.250", "user-of-long-ago", now - 29 * 86400,
           now - 20 * 86400)
    named(busy.b, [*busy.spans, old], now)
    # BRAVO's trusted proxy is not for viewers, and ALPHA does not know it.
    monkeypatch.setattr(busy.b.cfg, "forwarded_allow_ips", "192.0.2.99")
    busy.b.state.store.open_event(
        "made-up", "service", "warning", "made-up",
        {"en": "192.0.2.99 did it", "fa": "192.0.2.99 did it"})

    def said(role: str, **more) -> str:
        got = there(busy, role=role, user=f"nobody-{role}", **more)
        assert "refused" not in got, got
        return json.dumps(got)
    share = {"do": "names", "t0": 0, "t1": now, "upto": now,
             "shares": list(range(agree.SHARES))}
    events = {"do": "ask", "q": "events", "sees": True, "by_user": True,
              "list": busy.a.state.groups.mark, "disputed": {},
              "body": book(busy.a)["events"].clean({})}
    assert "user-of-long-ago" in said("operator", **share)
    names = said("viewer", **share)
    assert "user-of-long-ago" not in names and "user0" in names
    assert "192.0.2.99 did it" in said("operator", **events)
    seen = said("viewer", **events)
    assert "did it" in seen and "192.0.2.99" not in seen


def test_support_exports_only_what_both_let_it(busy):
    """Each server has its own word on whether support may take a file with
    it, and gives nothing of its own against it."""
    sign_in(busy.a, "support")
    ask_ = {"do": "ask", "role": "support", "user": "one-support",
            "list": busy.a.state.groups.mark, "disputed": {}}
    let = busy.b.state.choices.let_support_export
    for name in ("logs-export", "usage-export"):
        body = book(busy.a)[name].clean(ASKED[name])
        got = there(busy, q=name, body=body, **ask_)
        assert "refused" not in got, (name, got)
        there(busy, do="stop", id=got["id"])
        let(False)
        got = there(busy, q=name, body=body, **ask_)
        assert got["refused"]["code"] == "role" and not got.get(
            "pieces"), (name, got)
        let(True)
    # The rows on the page are another thing.
    let(False)
    assert "refused" not in there(busy, q="logs", body=book(busy.a)[
        "logs"].clean(LOG), **ask_)


def test_the_other_side_can_say_no(busy):
    whole(busy.a, "traffic", {"hours": 6})
    r = busy.b.client.post("/api/settings/peer/view", headers=busy.b.h,
                           json={"accept": False})
    assert r.status_code == 200, r.text
    assert busy.b.cfg.peer_accept_view is False
    got = whole(busy.a, "groups-use", {"hours": 6}, "missing")
    assert got["both"]["code"] == "closed"
    # It answers: the first page does not say that it is silent.
    assert the_pair(busy.a)["how"]["closed"] is True
    assert there(busy, do="names", role="operator", user="admin", t0=0,
                 t1=1, upto=1)["refused"]["code"] == "closed"
    # It says no to others, and may ask them.
    whole(busy.b, "traffic", {"hours": 6})
    assert busy.b.state.store.audit_log(limit=1)[0][
        "action"] == "settings:peer-view"


# --------------------------------------------------------------------------
# what is written down
# --------------------------------------------------------------------------

def test_a_search_is_in_the_audit_log_of_both(busy):
    sign_in(busy.a, "logs")
    whole(busy.a, "logs", LOG)
    here, = [e for e in busy.a.state.store.audit_log(limit=50)
             if e["actor"] == "one-logs" and "198.51.100.30" in e["detail"]]
    over, = [e for e in busy.b.state.store.audit_log(limit=50)
             if e["actor"] == "one-logs" and "198.51.100.30" in e["detail"]]
    assert here["action"] == over["action"]
    assert here["detail"].startswith("both servers: ")
    assert over["detail"].startswith("from ALPHA: ")
    # The next pages of a search wait without a word; who only says that it
    # waits is written down.
    n = len(busy.a.state.store.audit_log(limit=500))
    once(busy.a, "logs", {**LOG, "ip": "198.51.100.31"}, wait=True)
    log = busy.a.state.store.audit_log(limit=500)
    assert len(log) == n + 1 and "198.51.100.31" in log[0]["detail"]


def test_two_who_search_the_same_are_both_in_the_audit_log_of_both(busy):
    """One question is for everybody who asks the same, but not here."""
    for side in (busy.a, busy.b):
        side.app.state.users.add("two-logs", "Made-up-Word-2026", "logs")
    sign_in(busy.a, "logs")
    whole(busy.a, "logs", LOG)
    c = busy.a.client
    c.cookies.clear()
    c.post("/login", data={"username": "two-logs",
                           "password": "Made-up-Word-2026"})
    busy.a.h = {"X-CSRF-Token": c.get("/").text.split('data-csrf="')[1]
                .split('"')[0]}
    whole(busy.a, "logs", LOG)
    for side in (busy.a, busy.b):
        assert {e["actor"] for e in side.state.store.audit_log(limit=50)
                if e["action"] == "logs:search"} == {"one-logs", "two-logs"}


def test_a_user_that_is_searched_for_is_no_name_in_the_audit_log(busy):
    whole(busy.a, "logs", {"view": "user", "user": "user03", "range": "7d"})
    for side in (busy.a, busy.b):
        text = json.dumps(side.state.store.audit_log(limit=50))
        assert "user03" not in text and "Shown" not in text


# --------------------------------------------------------------------------
# the other one does not answer
# --------------------------------------------------------------------------

def own_and(busy, state: str) -> dict:
    """The page's answer is this server's part and says so."""
    got = whole(busy.a, "traffic", {"hours": 24}, state)
    want = post(busy.a, "/api/names/clients", hours=24)["traffic"]
    assert got["traffic"]["series"] == want["series"]
    assert sum(r["conns"] for r in got["traffic"]["top_snis"]) == sum(
        r["conns"] for r in want["top_snis"])
    return got["both"]


def test_one_that_is_gone_is_missing_and_comes_back(busy, line):
    line.off = True
    both = own_and(busy, "missing")
    assert both["code"] == "off" and "refused" in both["why"]["en"]
    assert time.time() - both["since"] < 60 and both["there"] == "BRAVO"
    other = busy.a.app.state.both.other
    for _ in range(6):
        other.try_now()
        with pytest.raises(NotAnswered):
            other.rights("operator", "admin", fresh=True)
    # It is asked less and less, whoever looks.
    assert 100 < other.again_in() <= 300
    n = other.requests
    for hours in (1, 6, 24):
        assert once(busy.a, "traffic", {"hours": hours})["both"][
            "state"] == "missing"
    with pytest.raises(NotAnswered):
        other.rights("operator", "admin", fresh=True)
    assert other.requests == n
    assert other.since == both["since"]
    line.off = False
    other._again = time.monotonic()         # that time is over,
    time.sleep(2.1)                         # and what it said last is old
    assert whole(busy.a, "traffic", {"hours": 24})["both"]["since"] is None
    # Or somebody presses.
    line.off = True
    with pytest.raises(NotAnswered):
        other.rights("operator", "admin", fresh=True)
    line.off = False
    for _ in range(3):
        other._failed(NotAnswered("off", answer.FAILED))
    assert other.again_in() > 5
    post(busy.a, "/api/both-again")
    whole(busy.a, "traffic", {"hours": 24})


def test_nothing_of_the_last_pairing_counts_for_the_next(busy, monkeypatch):
    whole(busy.a, "traffic", {"hours": 6})
    other = busy.a.app.state.both.other
    for _ in range(3):
        other._failed(NotAnswered("off", answer.FAILED))
    assert other.paired and other.me and other.since and other.again_in()
    assert other.known_rights("operator", "admin")
    monkeypatch.setattr(busy.a.cfg, "peer_host", "192.0.2.77")
    assert other.paired
    assert not (other.me or other.since or other.why or other.again_in())
    assert not other.known_rights("operator", "admin")


def test_pieces_that_are_not_the_next_ones_are_no_answer(busy, monkeypatch):
    """One that came twice would be counted twice."""
    both_get(busy, Question("numbers", many, numbers))
    assert len(whole(busy.a, "numbers")["all"]) == 18
    other = busy.a.app.state.both.other
    real = other._send
    monkeypatch.setattr(other, "_send", lambda what, *a, **k: (
        lambda got: {**got, "first": got["first"] + 1} if "first" in got
        else got)(real(what, *a, **k)))
    time.sleep(2.1)
    got = whole(busy.a, "numbers", {"another": 1}, "missing")
    assert got["both"]["code"] == "failed" and len(got["all"]) == 9


def test_a_no_is_not_asked_for_again_with_each_question(busy):
    """An account that is off over there: one question in a while."""
    sign_in(busy.a, "logs")
    with pytest.raises(NotAnswered):
        busy.a.app.state.both.other.rights("made-up-role", "one-logs")
    other = busy.a.app.state.both.other
    n = other.requests
    with pytest.raises(NotAnswered) as no:
        other.rights("made-up-role", "one-logs")
    assert no.value.code == "role" and other.requests == n


def test_a_slow_one_is_not_waited_for(busy, line, monkeypatch):
    line.wait = 1.2
    began = time.monotonic()
    got = once(busy.a, "traffic", {"hours": 6})
    assert time.monotonic() - began < 1.2
    assert got["both"]["state"] == "coming" and got["both"]["own"]
    assert not got["traffic"]["top_snis"][0].get("by")
    got = whole(busy.a, "traffic", {"hours": 6})
    assert got["traffic"]["top_snis"][0]["by"]
    # So slow that it counts as no answer.
    monkeypatch.setattr(ask, "ANSWERS_IN_S", 0.3)
    monkeypatch.setattr(ask.Other._send, "__defaults__", (0.3,))

    def late(method, url, headers, body, timeout):
        time.sleep(timeout)
        raise PeerError("timed out")
    monkeypatch.setattr(peerapi, "transport", late)
    assert own_and(busy, "missing")["code"] == "slow"


@pytest.mark.parametrize("cut", (
    lambda b: b[:len(b) // 2], lambda b: b"", lambda b: b"<html>",
    lambda b: b[:-40] + b"A" * 40))
def test_an_answer_that_is_cut_is_never_a_sum(busy, line, cut):
    assert whole(busy.a, "groups-use", {"hours": 6})
    first = line.n
    line.after.append(lambda n, code, head, body: (
        code, head, cut(body) if n > first else body))
    both = own_and(busy, "missing")
    assert both["code"] in ("off", "sealed", "refused", "failed")
    line.after.clear()
    busy.a.app.state.both.other.try_now()
    time.sleep(2.1)                     # a failure is as good as new so long
    whole(busy.a, "traffic", {"hours": 24})


def many(ctx, body):
    for n in range(9):
        ctx.turn.check()
        yield {"n": n, "at": ctx.cfg.display_name}


def numbers(ctx, body, parts):
    return {"all": [[p["at"], p["n"]] for x in parts for p in x.each()]}


def both_get(two, q: Question) -> None:
    for side in (two.a, two.b):
        book(side)[q.name] = q


def test_a_piece_that_got_lost_is_fetched_again(busy, line, monkeypatch):
    monkeypatch.setattr(answer, "AHEAD", 4)
    both_get(busy, Question("many", many, numbers))
    lost = []

    def lose(n, code, head, body):
        got = busy.b.app.state.answers._open
        if not lost and any(it.made > 4 for it in got.values()):
            lost.append(n)
            raise PeerError("connection reset")
        return code, head, body
    line.after.append(lose)
    got = whole(busy.a, "many")
    assert lost and got["all"] == [
        [name, n] for name in ("ALPHA", "BRAVO") for n in range(9)]


def test_an_older_one_says_its_version(busy, line, monkeypatch):
    # 1.19.0 knows the sealed line and not this.
    monkeypatch.setattr(peerapi, "call", lambda *a, real=peerapi.call, **k: {
        **real(*a, **k), "version": "1.19.0"})
    real = busy.b.app.state.answers.hear
    monkeypatch.setattr(busy.b.app.state.answers, "hear", lambda *a: {
        "error": "what?"})
    both = own_and(busy, "missing")
    assert both["code"] == "older"
    assert "1.19.0" in both["why"]["en"] and "1.20.0" in both["why"]["fa"]
    monkeypatch.setattr(busy.b.app.state.answers, "hear", real)
    # 1.18 has no such line at all.
    line.after.append(lambda n, code, head, body: (
        404, {}, b'{"detail":"Not Found"}'))
    other = busy.a.app.state.both.other
    other.try_now()
    with pytest.raises(NotAnswered) as exc:
        other.rights("operator", "admin", fresh=True)
    assert exc.value.code == "older"


def test_one_that_is_being_updated_says_so(busy, line, monkeypatch):
    whole(busy.a, "groups-use", {"hours": 6})
    monkeypatch.setitem(busy.a.app.state.both.other.me, "updating", True)
    line.off = True
    assert own_and(busy, "missing")["code"] == "updating"


def test_nobody_is_asked_while_nobody_looks_at_both(busy):
    busy.net.sent.clear()
    n = busy.a.app.state.both.other.requests
    for path in ("/", "/api/overview", "/api/both", "/api/traffic?hours=6",
                 "/api/clients", "/api/events", "/api/groups/use?hours=6"):
        assert busy.a.client.get(path).status_code == 200
    look(busy.a, **LOG)
    assert not of_line(busy)
    assert busy.a.app.state.both.other.requests == n


def test_who_looks_at_the_same_shares_one_question(busy, line):
    whole(busy.a, "groups-use", {"hours": 6})
    n = busy.a.app.state.both.other.requests
    cookies = dict(busy.a.client.cookies)
    for _ in range(4):
        whole(busy.a, "groups-use", {"hours": 6})
    assert busy.a.app.state.both.other.requests == n
    # Another admin: the account is asked for, the numbers are not.
    busy.a.app.state.users.add("two", "Another-Made-up-1", "operator")
    c = busy.a.client
    c.cookies.clear()
    c.post("/login", data={"username": "two",
                           "password": "Another-Made-up-1"})
    busy.a.h = {"X-CSRF-Token": re.search(r'data-csrf="([^"]+)"',
                                          c.get("/").text)[1]}
    whole(busy.a, "groups-use", {"hours": 6})
    assert busy.a.app.state.both.other.requests == n + 1
    assert cookies


# --------------------------------------------------------------------------
# clocks, names and lists that are not the same
# --------------------------------------------------------------------------

@pytest.fixture
def five_minutes(three, monkeypatch):
    """BRAVO's clock is five minutes ahead, in everything that it does."""
    monkeypatch.setattr(time, "time", lambda real=time.time: real() + (
        300 if AT.get() == "b" else 0))
    submit = concurrent.futures.ThreadPoolExecutor.submit
    monkeypatch.setattr(
        concurrent.futures.ThreadPoolExecutor, "submit",
        lambda self, f, *a, **k: submit(
            self, contextvars.copy_context().run, f, *a, **k))
    import random
    rng = random.Random(7)
    here = made_up(rng, three.now, IPS[:30], 500)
    over = made_up(rng, three.now, IPS[10:], 500)
    # What they were is what happened: BRAVO wrote it down by its own clock.
    # A user keeps an address here, as the names have one clock only.
    spans = [(ip, f"user{i % 14:02}", three.now - 30 * 86400, None)
             for i, ip in enumerate(IPS) if i % 4]
    for name, its in (("a", here), ("b", over.later(300)),
                      ("whole", here + over)):
        fill(getattr(three, name), its)
        named(getattr(three, name), spans, three.now)
    return three


def test_a_clock_that_is_five_minutes_ahead(five_minutes):
    two = five_minutes
    for body in ({"view": "rows", "ip": "198.51.100.30", "range": "7d"},
                 {"view": "slice", "range": "1h",
                  "filters": {"kind": "conn"}},
                 {"view": "user", "user": "user03", "range": "7d"}):
        got = whole(two.a, "logs", body)
        want = look(two.whole, **body)
        assert got["both"]["ahead"] == 300
        times = [r["t"] for r in got["rows"]]
        assert times == [r["t"] for r in want["rows"]] and len(times) > 5
        assert {r["server"] for r in got["rows"]} == {"ALPHA", "BRAVO"}
    got = whole(two.a, "traffic", {"hours": 6})
    want = post(two.whole, "/api/names/clients", hours=6)
    assert [s["bucket"] for s in got["traffic"]["series"]] == [
        s["bucket"] for s in want["traffic"]["series"]]
    assert [s["conns"] for s in got["traffic"]["series"]] == [
        s["conns"] for s in want["traffic"]["series"]]
    # The other way round it is five minutes behind.
    assert whole(two.b, "traffic", {"hours": 6})["both"]["ahead"] == -300


def test_an_address_that_the_two_name_differently_is_not_certain(three):
    ip = "198.51.100.30"
    t = three.now - 1800
    for side, who, n in ((three.a, "ali", 100), (three.b, "sara", 30)):
        its = Traffic()
        its.conns = [(t, ip, "a.racer.example.com", n, 0, 1.0, 0),
                     (t, "198.51.100.31", "a.racer.example.com", 7, 0, 1.0,
                      0)]
        fill(side, its)
        named(side, [(ip, who, three.now - 86400, None),
                     ("198.51.100.31", "omid", three.now - 86400, None)],
              three.now)
    got = whole(three.a, "traffic", {"hours": 6})
    assert got["both"]["disputed"] == 1
    text = json.dumps(got["traffic"]["top_users"])
    assert "omid" in text and "ali" not in text and "sara" not in text
    # Neither of the two is blamed in the Logs.
    rows = whole(three.a, "logs", {"view": "rows", "ip": ip, "range": "7d"}
                 )["rows"]
    assert len(rows) == 2, rows
    asks = [[r["ip"], r["t"], r["t"]] for r in rows]
    at = whole(three.a, "names-at", {"asks": asks})
    for who in at["who"]:
        assert not who["sure"]
        assert {h["user"] for h in who["had"]} == {"ali", "sara"}
    # Alone each is as sure as ever.
    who, = post(three.b, "/api/names/at", asks=asks[:1])["who"]
    assert who["sure"] and who["had"][0]["user"] == "sara"
    assert look(three.b, view="rows", ip=ip, range="7d")["rows"]
    # On the first page it counts as an address, and nobody is there for it.
    names = three.a.state.names
    assert names.table.now(three.now - 900)[0][ip] == "ali"
    now = agree.beside(names, {ip: [(three.now - 86400, None, "sara")]}
                       ).table.now(three.now - 900)[0]
    assert ip not in now and now["198.51.100.31"] == "omid"


@pytest.mark.parametrize("older", (False, True))
def test_what_many_differ_in_is_told_apart_from_all_the_others(
        three, monkeypatch, older):
    """Some sixty differences among ten thousand addresses were all rows of
    all of them: too many, and every question of a week failed."""
    at, more = three.now - 86400, 1500
    ips = [f"10.20.{i // 250}.{i % 250 + 1}" for i in range(more)]
    for side, who in ((three.a, "ali"), (three.b, "sara")):
        its = Traffic()
        its.conns = [(three.now - 1800, ip, "a.racer.example.com", 3, 0, 1.0,
                      0) for ip in ips[:200:10]]
        fill(side, its)
        named(side, [(ip, who if i < 200 else "omid", at, None)
                     for i, ip in enumerate(ips)], three.now)
    brought = []
    real = agree.read_rows

    def read_rows(said):
        brought.append(len(said))
        return real(said)
    monkeypatch.setattr(agree, "read_rows", read_rows)
    answers = three.b.app.state.answers
    if older:                                   # as 1.20.0 answers
        names = answers._names
        monkeypatch.setattr(answers, "_names", lambda role, said: names(
            role, {k: v for k, v in said.items() if k not in ("fine", "of")}))
    else:
        monkeypatch.setattr(agree, "MOST_ROWS", 600)
    got = whole(three.a, "traffic", {"hours": 6})
    assert got["both"]["disputed"] == 200
    assert "ali" not in json.dumps(got["traffic"]["top_users"])
    theirs = max(brought)
    assert theirs > 1300 if older else 200 <= theirs < 400


def test_names_that_differ_everywhere_are_said_to(three, monkeypatch):
    ips = [f"10.20.0.{i + 1}" for i in range(60)]
    for side, who in ((three.a, "ali"), (three.b, "sara")):
        named(side, [(ip, who, three.now - 86400, None) for ip in ips],
              three.now)
    monkeypatch.setattr(agree, "MOST_ROWS", 30)
    got = whole(three.a, "traffic", {"hours": 6}, "missing")
    assert got["both"]["code"] == "names"
    assert "different users" in got["both"]["why"]["en"]


def test_what_one_has_not_heard_yet_is_no_contradiction():
    now = 1_790_000_000
    # Nor is one who came back earlier for one of them than for the other.
    assert agree.disputed(
        {"192.0.2.9": [(now - 900, None, "ali")]},
        {"192.0.2.9": [(now - 700, None, "ali")]}) == ({}, {})
    a = {"192.0.2.9": [(now - 900, None, "ali")]}
    b = {"192.0.2.9": [(now - 900, now - 60, "ali"), (now - 50, None,
                                                      "sara")]}
    assert agree.disputed(a, b) != ({}, {})     # if that was all they knew

    class Known:
        def __init__(self, rows):
            self.table = self
            self.its = rows
            self.times = Times

        def each(self, t0, t1):
            for ip, rows in self.its.items():
                for r in rows:
                    if r[0] <= t1:
                        yield ipaddress.ip_address(ip).packed, *r
    upto = now - 120                            # as far as both have heard
    all_ = range(agree.SHARES)
    mine, theirs = (agree.rows(Known(x), now - 3600, now, upto, all_)
                    for x in (a, b))
    assert mine == theirs
    sums = [agree.sums(Known(x), now - 3600, now, upto) for x in (a, b)]
    assert sums[0] == sums[1] and len(set(sums[0])) == 2
    # Later they differ, in one share.
    late = [agree.sums(Known(x), now - 3600, now, now) for x in (a, b)]
    assert sum(x != y for x, y in zip(*late, strict=True)) == 1


def test_the_names_are_compared_once_for_a_while(three, monkeypatch):
    """And what they differ in counts only for its own time."""
    ip, now = "198.51.100.30", int(three.now)
    for side, who in ((three.a, "ali"), (three.b, "sara")):
        named(side, [(ip, who, now - 5 * 3600, now - 4 * 3600),
                     (ip, "omid", now - 4 * 3600, None)], three.now)
    other, asked = three.a.app.state.both.other, []
    real = other._send
    monkeypatch.setattr(other, "_send", lambda what, *a, **k: (
        asked.append(what["do"]), real(what, *a, **k))[1])

    def of(t0, t1):
        return other._agree(three.a.state.names, "operator", "admin",
                            (t0, t1), lambda: False)
    here, there = of(now - 6 * 3600, now)
    assert here[ip][0][2] == "sara" and there[ip][0][2] == "ali"
    assert asked == ["names", "names"]
    assert of(now - 6 * 3600, now + 60) == (here, there)
    assert of(now - 1800, now) == ({}, {})      # omid's, for both of them
    assert len(asked) == 2
    assert of(now - 86400, now)[0]              # longer than what was asked
    assert len(asked) == 4
    # What an admin was told is not what a viewer is told.
    other._agree(three.a.state.names, "viewer", "one-viewer",
                 (now - 3600, now), lambda: False)
    assert len(asked) > 4


def test_groups_are_counted_by_the_list_of_the_page(busy):
    from pathlib import Path
    p = Path(busy.b.cfg.domains)
    p.write_text("# @group other\nracer.example.com\n# @endgroup\n")
    busy.b.state.regroup()
    got = whole(busy.a, "groups-use", {"hours": 24})
    assert got["both"]["lists"] is False
    want = get(busy.whole, "/api/groups/use?hours=24")
    assert [(g["group"], g["from_origin"]) for g in got["groups"]] == [
        (g["group"], g["from_origin"]) for g in want["groups"]]
    # And by the other one's on its own page.
    names = {g["group"] for g in whole(busy.b, "groups-use", {"hours": 24}
                                       )["groups"]}
    assert "other" in names and "racer" not in names


# --------------------------------------------------------------------------
# what is dear, and what nobody waits for
# --------------------------------------------------------------------------

def test_what_is_dear_is_asked_for_when_somebody_presses(busy):
    n = busy.a.app.state.both.other.requests
    for q, body in (("traffic", {"hours": 168}),
                    ("usage-table", {"hours": 168}),
                    ("groups-use", {"hours": 336}),
                    ("usage-what-if", {"per": "hour", "limit": 40}),
                    ("logs", {**LOG, "range": "custom",
                              "from": "2026-01-01", "to": "2026-03-01"})):
        got = once(busy.a, q, body)
        while not got["both"]["own"]:
            got = once(busy.a, q, body, wait=True)
        assert got["both"]["state"] == "press", (q, got["both"])
    assert busy.a.app.state.both.other.requests <= n + 1    # the account
    assert whole(busy.a, "traffic", {"hours": 168})
    # It is there now, for a while, for everybody who asks.
    assert once(busy.a, "traffic", {"hours": 168})["both"]["state"] == "both"


class Endless:
    """A question that goes on until it is told to stop."""

    def __init__(self, two, lane=LONG):
        self.ticks = {"ALPHA": 0, "BRAVO": 0}
        self.ended: list[str] = []
        both_get(two, Question("endless", self.read, numbers, lane=lane))

    def read(self, ctx, body):
        me = ctx.cfg.display_name
        try:
            while True:
                self.ticks[me] += 1
                ctx.turn.check()
                time.sleep(0.01)
        finally:
            self.ended.append(me)

    def both_run(self):
        return min(self.ticks.values()) > 0


def test_what_is_cancelled_stops_on_both(busy, wait_for):
    it = Endless(busy)
    assert once(busy.a, "endless")["both"]["state"] == "coming"
    assert wait_for(it.both_run)
    post(busy.a, "/api/both/endless/stop", q={})
    assert wait_for(lambda: sorted(it.ended) == ["ALPHA", "BRAVO"], 5)


def test_who_cancels_takes_it_from_nobody_else(busy, deployment, wait_for):
    it = Endless(busy)
    first = once(busy.a, "endless")["both"]
    was = dict(busy.a.client.cookies), busy.a.h
    # The same admin, elsewhere.
    sign_in(busy.a, "operator", deployment.password)
    assert once(busy.a, "endless")["both"]["state"] == first["state"]
    assert wait_for(it.both_run)
    post(busy.a, "/api/both/endless/stop", q={})
    n = dict(it.ticks)
    assert wait_for(lambda: all(it.ticks[k] > n[k] + 20 for k in n), 5)
    assert not it.ended
    # The first one does not want it any more either.
    busy.a.client.cookies.clear()
    busy.a.client.cookies.update(was[0])
    busy.a.h = was[1]
    post(busy.a, "/api/both/endless/stop", q={})
    assert wait_for(lambda: sorted(it.ended) == ["ALPHA", "BRAVO"], 5)


def test_what_nobody_waits_for_any_more_stops_on_both(busy, wait_for,
                                                      monkeypatch):
    monkeypatch.setattr(desk, "LOOKED_AT_S", 0.6)
    it = Endless(busy)
    once(busy.a, "endless")
    assert wait_for(it.both_run)
    # The page is closed: it only does not ask any more.
    assert wait_for(lambda: sorted(it.ended) == ["ALPHA", "BRAVO"], 8)


def test_the_other_one_stops_when_this_one_is_gone(busy, line, wait_for,
                                                   monkeypatch):
    monkeypatch.setattr(answer, "GONE_S", 0.5)
    it = Endless(busy)
    once(busy.a, "endless")
    assert wait_for(it.both_run)
    line.off = True                     # no word of "stop" arrives
    assert wait_for(lambda: "BRAVO" in it.ended, 8)
    busy.a.app.state.both.shutdown()


def test_a_search_stops_on_both(busy, wait_for, monkeypatch):
    """The real one: it looks between the hours whether to go on."""
    from smartdns_dash.activity import search
    going, ended = {"a": 0, "b": 0}, []

    def slow(base, q, stop, progress=None):
        me = "a" if base == busy.a.cfg.activity_dir else "b"
        going[me] += 1
        while not stop():
            time.sleep(0.01)
        ended.append(me)
        yield from ()
    monkeypatch.setattr(search, "rows", slow)
    asked = once(busy.a, "logs", LOG)["both"]["q"]
    assert wait_for(lambda: min(going.values()) > 0, 5), going
    post(busy.a, "/api/both/logs/stop", q=asked)
    assert wait_for(lambda: sorted(ended) == ["a", "b"], 5)


# --------------------------------------------------------------------------
# what goes over the line
# --------------------------------------------------------------------------

def test_nothing_on_the_line_can_be_read(busy, line):
    whole(busy.a, "logs", {"view": "user", "user": "user03", "range": "7d"})
    whole(busy.a, "traffic", {"hours": 24})
    whole(busy.a, "names-find", {"user": "user0"})
    assert sum(map(len, line.seen)) > 5000
    for raw in line.seen:
        for text in (raw, *(base64.b64decode(b + b"=" * (-len(b) % 4))
                            for b in re.findall(rb"[A-Za-z0-9+/]{24,}",
                                                raw))):
            for word in (b"user0", b"Shown", b"racer", b"198.51.100",
                         b"one-", b"traffic", b"hours"):
                assert word not in text


def test_how_much_one_answer_can_be(monkeypatch):
    it = answer.Reading()
    monkeypatch.setattr(answer, "MOST_GIVEN", 1000)
    big = {"x": "y" * 700}

    def fill_it():
        for _ in range(5):
            it.put(big)
        it.ends()
    t = threading.Thread(target=fill_it)
    t.start()
    n, answers = 0, 0
    while True:
        got = it.give(n, 1)
        assert len(got["pieces"]) == 1      # two are too much for one
        n += 1
        answers += 1
        if got["done"]:
            break
    t.join()
    assert n == answers == 5


def test_the_line_stays_open_between_questions(busy, line):
    whole(busy.a, "groups-use", {"hours": 6})
    n = line.n
    whole(busy.a, "groups-users", {"hours": 6})
    # Two requests of an open line at most each: none to open it.
    assert line.n - n <= 4


def test_no_more_requests_than_leave_room_for_the_rest():
    b = ask.Bucket(80, 25)
    assert sum(b.take() == 0 for _ in range(100)) == 25
    assert 0 < b.take() < 1
    assert ask.A_MINUTE + ask.AT_ONCE < 120


# --------------------------------------------------------------------------
# one heavy question at a time
# --------------------------------------------------------------------------

def test_one_at_a_time_and_the_short_ones_first():
    lane, order = Lane(), []
    begun = threading.Event()

    def long():
        with lane.turn(lambda: False, 60, True) as turn:
            begun.set()
            for _ in range(60):
                turn.check()
                order.append("long")
                time.sleep(0.005)

    def short(n):
        with lane.turn(lambda: False, 60) as turn:
            for _ in range(3):
                turn.check()
                order.append(n)
                time.sleep(0.005)
    threads = [threading.Thread(target=long)]
    threads[0].start()
    begun.wait(5)
    threads += [threading.Thread(target=short, args=(n,)) for n in range(4)]
    for t in threads[1:]:
        t.start()
    for t in threads:
        t.join(20)
    assert lane.most_at_once == 1
    assert order[-1] == "long"
    for n in range(4):                  # nobody comes between a short one's
        i = order.index(n)
        assert order[i:i + 3] == [n] * 3


def test_a_turn_has_a_limit_and_waiting_is_not_in_it():
    lane = Lane()
    with pytest.raises(Stopped) as exc, lane.turn(lambda: False, 0.05) as t:
        while True:
            t.check()
            time.sleep(0.01)
    assert exc.value.late
    # Whoever waits and is not wanted any more leaves the line.
    with lane.turn(lambda: False, 5), pytest.raises(Stopped) as exc, \
            lane.turn(lambda: True, 5):
        raise AssertionError
    assert not exc.value.late
    with lane.turn(lambda: False, 5):
        pass


def test_too_many_at_once_are_told_to_come_again(busy, wait_for):
    Endless(busy, HEAVY)
    said = {"do": "ask", "q": "endless", "role": "operator", "user": "admin",
            "body": {}, "list": busy.a.state.groups.mark, "disputed": {}}
    ids = [there(busy, **said)["id"] for _ in range(answer.AT_ONCE)]
    assert there(busy, **said)["refused"]["code"] == "busy"
    for it in ids:
        there(busy, do="stop", id=it)
    ids.append(there(busy, **said)["id"])
    there(busy, do="stop", id=ids[-1])
    assert busy.b.app.state.answers.lane.most_at_once == 1


def test_no_comes_in_the_middle_of_an_answer_too(busy, monkeypatch):
    """The tick is taken away while an answer is on its way: the rest of it
    is not given any more, and it is said why."""
    Endless(busy, HEAVY)
    it = there(busy, do="ask", q="endless", role="operator", user="admin",
               body={}, list=busy.a.state.groups.mark, disputed={})["id"]
    monkeypatch.setattr(busy.b.cfg, "peer_accept_view", False)
    got = there(busy, do="more", id=it, next=0)
    assert got["refused"]["code"] == "closed" and "pieces" not in got
    # And nothing goes on over there.
    assert it not in busy.b.app.state.answers._open


def test_what_is_asked_is_checked_once_and_the_same_again(three):
    for name, q in book(three.a).items():
        clean = q.clean(ASKED[name])
        assert q.clean(json.loads(json.dumps(clean))) == clean, name


def test_a_question_that_makes_no_sense(three):
    for name, body in (("traffic", {"client_ip": "x"}), ("logs", {"view": "?"}),
                       ("usage-table", {"hours": 5}),
                       ("groups-open", {"hours": 6, "group": ["x"]}),
                       ("game", {"group": 5}), ("side", {"what": "x"})):
        once(three.a, name, body, 400)
        said = there(three, do="ask", q=name, role="operator", user="admin",
                     body=body, list=three.a.state.groups.mark, disputed={})
        assert said["refused"]["code"] in ("asked", "question"), (name, said)
    once(three.a, "nothing", {}, 404)


# --------------------------------------------------------------------------
# how the pair is: the line on the first page
# --------------------------------------------------------------------------


def the_pair(side) -> dict:
    return side.client.get("/api/both").json()


def heard(two) -> dict:
    """After the question for its version, if there is one, has come back."""
    both = two.a.app.state.both
    both._look_at, was = 0.0, both.other.heard
    got = the_pair(two.a)
    until = time.monotonic() + 20
    while got["looking"] and both.other.heard is was:
        assert time.monotonic() < until
        time.sleep(0.01)
    return got


@pytest.mark.parametrize("raised, why", (
    (ConnectionRefusedError(111, "Connection refused"), "Connection refused"),
    (urllib.error.URLError(OSError(113, "No route to host")),
     "No route to host"),
    (ConnectionResetError(104, "Connection reset by peer"),
     "Connection reset by peer"),
    (TimeoutError(), "did not answer in 8 s")))
def test_why_it_is_missing_does_not_say_where_it_is(busy, monkeypatch, raised,
                                                    why):
    """Every account reads that line, a viewer too."""
    class Opener:
        def open(self, *_a, **_k):
            raise raised
    monkeypatch.setattr(peerapi.urllib.request, "build_opener",
                        lambda *_a: Opener())
    with pytest.raises(peerapi.PeerError) as got:
        peerapi._urllib("POST", "http://192.0.2.9:8099/api/peer/v1/both", {},
                        b"", 8)
    assert "192.0.2.9" in str(got.value)        # for the logs of the service
    said = busy.a.app.state.both.other._why(got.value, 0.0, 8.0).msg
    assert said["en"] == f"It cannot be reached: {why}"
    assert why in said["fa"] and "192.0.2.9" not in said["fa"]


@pytest.mark.parametrize("what", (
    "the answer from {url} (HTTP 429) is not signed", "{url} said nothing",
    "no certificate for '{host}' at {host}:8099"))
def test_whatever_went_wrong_does_not_say_where_it_is(busy, what):
    link = peerapi.link_of(busy.a.cfg)
    exc = PeerError(what.format(url=link.url(""), host=link.host))
    said = busy.a.app.state.both.other._why(exc, 0.0, 8.0).msg
    for text in (said["en"], said["fa"]):
        assert link.host not in text and str(link.port) not in text
    assert said["en"].startswith("It cannot be reached: ")


def test_an_answer_that_nobody_signed_names_no_address(busy, monkeypatch):
    """As from something in between, or a dashboard that is too busy."""
    link = peerapi.link_of(busy.a.cfg)
    monkeypatch.setattr(peerapi, "transport",
                        lambda *a, **k: (429, {}, b"slow down"))
    got = whole(busy.a, "traffic", {"hours": 6}, "missing")["both"]
    assert "HTTP 429" in got["why"]["en"]
    assert link.host not in json.dumps(got)


def test_the_first_page_says_how_the_other_server_is(busy, line, monkeypatch):
    other = busy.a.app.state.both.other
    other.forget()
    monkeypatch.setattr(busy.a.state, "last_peer_test", lambda: None)
    assert heard(busy)["looking"]
    got = the_pair(busy.a)
    assert got["can"] and got["version"] == __version__
    assert got["how"]["ok_at"] and got["how"]["why"] is None
    assert not of_line(busy)                # its version, nothing else
    # It goes: that and since when is said, and stays the same when.
    line.off = True
    heard(busy)
    first = the_pair(busy.a)["how"]
    assert "cannot be reached" in first["why"]["en"] and first["since"]
    heard(busy)
    assert the_pair(busy.a)["how"]["since"] == first["since"]
    # It is back.
    line.off = False
    heard(busy)
    assert the_pair(busy.a)["how"]["why"] is None


def test_the_pair_is_looked_at_only_now_and_then(busy, monkeypatch):
    both = busy.a.app.state.both
    whole(busy.a, "groups-use", {"hours": 6})
    both._look_at = 0.0
    n = len(busy.net.sent)
    assert not the_pair(busy.a)["looking"]      # it has just answered
    monkeypatch.setattr(both.other, "ok_at", time.time() - desk.LOOKS_S - 1)
    assert heard(busy)["looking"]
    assert [the_pair(busy.a)["looking"] for _ in range(5)] == [False] * 5
    assert len(busy.net.sent) == n + 1


def test_the_last_word_about_the_other_server_counts(busy, line):
    """A question failed, and since then it answered another kind of one."""
    line.off = True
    assert own_and(busy, "missing")["code"] == "off"
    other = busy.a.app.state.both.other
    assert the_pair(busy.a)["how"]["why"]
    line.off = False
    other.learn()
    how = the_pair(busy.a)["how"]
    assert how["why"] is None and how["ok_at"] >= other.failed_at


def test_how_the_pair_is_goes_through_the_viewers_filter(busy, monkeypatch):
    at = busy.a.cfg.allow_ips[0]
    monkeypatch.setattr(busy.a.state, "last_peer_test", lambda: {
        "ok": False, "ts": time.time() + 5,
        "reason": M(f"refused, as {at} is not", f"{at} x")})
    assert at in json.dumps(the_pair(busy.a))
    sign_in(busy.a, "viewer")
    got = the_pair(busy.a)
    assert at not in json.dumps(got) and got["how"]["why"]


def test_a_server_that_keeps_nothing_the_same_says_how_it_is(busy,
                                                             monkeypatch):
    monkeypatch.setattr(busy.a.state, "same", None)
    how = the_pair(busy.a)["how"]
    assert how["parts"] == 0 and how["same"] is None


def test_a_week_does_not_use_up_what_may_be_asked_in_a_minute(busy):
    """Its pieces are small and ready together: they come together, and the
    next questions do not have to wait."""
    other = busy.a.app.state.both.other
    before = other.requests
    whole(busy.a, "usage-table", {"hours": 168})
    assert other.requests - before <= 10


def test_a_piece_is_not_kept_back_for_long():
    it = answer.Reading()
    it.put({"n": 1})
    began = time.monotonic()
    got = it.give(0, 5)
    assert (got["pieces"], got["done"]) == ([{"n": 1}], False)
    assert time.monotonic() - began < 2
    # What is ready soon after it goes with it, and the end is not waited on.
    more = threading.Timer(0.05, lambda: (it.put({"n": 2}), it.ends()))
    more.start()
    got = it.give(0, 5)
    more.join()
    assert (got["pieces"], got["done"]) == ([{"n": 1}, {"n": 2}], True)


# --------------------------------------------------------------------------
# 1.20.1
# --------------------------------------------------------------------------

def change(two, name: str, **said) -> None:
    for side in (two.a, two.b):
        book(side)[name] = dataclasses.replace(book(side)[name], **said)


def reads_there(two, name: str) -> list[float]:
    """When BRAVO reads its part of a question."""
    at, q = [], book(two.b)[name]

    def read(ctx, body):
        if ctx.cfg.display_name == "BRAVO":
            at.append(time.monotonic())
        return q.read(ctx, body)
    change(two, name, read=read)
    return at


def test_what_is_done_here_does_not_keep_the_part_from_there(busy):
    """Each thing that is done reads this server's part of it anew. The
    other's stayed the same for as long as that went on."""
    change(busy, "events", fresh=0.5)
    at = reads_there(busy, "events")
    until = time.monotonic() + 4
    while time.monotonic() < until:
        busy.a.state.store.audit("x", "logs:search", "applied", "y")
        whole(busy.a, "events")
        time.sleep(0.2)
    assert len(at) >= 3
    assert max(b - a for a, b in zip(at, at[1:], strict=False)) < 2


def test_a_new_pairing_shows_nothing_of_the_last_one(busy, monkeypatch):
    whole(busy.a, "groups-use", {"hours": 6})
    monkeypatch.setattr(busy.a.cfg, "peer_host", "192.0.2.77")
    other = busy.a.app.state.both.other
    once(busy.a, "groups-use", {"hours": 6})
    other._rights[("operator", "admin")] = (time.monotonic(), "operator")
    other._again, other.why = 0.0, None
    got = once(busy.a, "groups-use", {"hours": 6})
    assert got["both"]["state"] != "both"


def test_an_open_page_of_the_logs_is_written_down_once_a_day(busy):
    had = [s.state.store.audits for s in (busy.a, busy.b)]
    change(busy, "logs-now", fresh=0)
    for _ in range(3):
        whole(busy.a, "logs-now")
        time.sleep(1.1)
    assert [s.state.store.audits - n for s, n in
            zip((busy.a, busy.b), had, strict=True)] == [1, 1]
    # A search is written each time that it is made.
    for _ in range(2):
        whole(busy.a, "logs", LOG)
    assert busy.a.state.store.audits - had[0] == 3


@pytest.mark.parametrize("how", ("all of it", "the users"))
def test_a_history_there_that_cannot_be_read_is_not_nothing(
        busy, monkeypatch, how):
    """It was added as 0, and the sum said that it was of both."""
    own = busy.b.state.store
    if how == "all of it":
        real = sqlite3.connect

        def no(path, *a, **k):
            if str(busy.b.cfg.history_path) in str(path):
                raise sqlite3.OperationalError("disk I/O error")
            return real(path, *a, **k)
        monkeypatch.setattr(sqlite3, "connect", no)
        broken = real(":memory:")
        broken.row_factory = sqlite3.Row
        monkeypatch.setattr(own, "_rconn", broken)      # no such table
    else:
        def broken(*a, **k):
            raise Unreadable("disk I/O error")
            yield
        monkeypatch.setattr(own, "traffic_in", broken)
    got = whole(busy.a, "traffic", {"hours": 25}, "missing")
    assert got["both"]["code"] == "history" and not got["traffic"].get("by")
    assert got["traffic"]["series"]         # this server's part stays


def test_an_answer_that_is_too_long_is_this_question_alone(busy, monkeypatch):
    def read(ctx, body):
        return {"x": "ab" * 4_500_000
                if ctx.cfg.display_name == "BRAVO" else ""}
    both_get(busy, Question("huge", read, lambda c, b, p: {"n": len(p)}))
    got = whole(busy.a, "huge", {}, "missing")["both"]
    assert (got["code"], got["why"]) == ("much", answer.TOO_MUCH)
    other = busy.a.app.state.both.other
    assert not other.again_in() and not other._tries
    whole(busy.a, "feed", {"limit": 20})


def test_one_break_is_one_failure(busy, line):
    """The first page asks for six things at once. The other dashboard
    restarts, and it was left alone for five minutes."""
    other = busy.a.app.state.both.other
    whole(busy.a, "feed", {"limit": 20})
    line.off, line.wait = True, 0
    asks = [("first", {}), ("feed", {"limit": 21}), ("traffic", {"hours": 6}),
            ("side", {"what": "ping", "hours": 6}),
            ("side", {"what": "net", "hours": 6}),
            ("side", {"what": "status"})]
    at_once = threading.Barrier(len(asks))
    real = other._send

    def send(*a, **k):
        with contextlib.suppress(threading.BrokenBarrierError):
            at_once.wait(1)
        return real(*a, **k)
    other._send = send
    with concurrent.futures.ThreadPoolExecutor(6) as ex:
        list(ex.map(lambda q: whole(busy.a, *q, "missing"), asks))
    assert other._tries <= 2 and other.again_in() <= 15


def test_an_update_that_is_over_is_not_told_for_ever(busy, line, monkeypatch):
    other, answers = busy.a.app.state.both.other, busy.b.app.state.answers
    monkeypatch.setattr(answers, "_updating", (time.time() + 9e9, True))
    whole(busy.a, "feed", {"limit": 20})
    assert the_pair(busy.a)["how"]["updating"]
    # Nobody looks at both any more; its version is asked for now and then.
    monkeypatch.setattr(answers, "_updating", (time.time() + 9e9, False))
    other.learn()
    assert not the_pair(busy.a)["how"]["updating"]
    other.me["updating"] = True
    other._me_at = time.monotonic() - ask.UPDATING_S - 1
    line.off = True
    time.sleep(2.1)
    assert whole(busy.a, "feed", {"limit": 23}, "missing")["both"][
        "code"] == "off"


def test_a_clock_that_is_set_is_noticed_at_once(busy, monkeypatch):
    other, answers = busy.a.app.state.both.other, busy.b.app.state.answers
    for _ in range(4):
        other.rights("operator", "admin", fresh=True)
    assert other.ahead == 0
    real = answers.me

    def me():
        """Slower than the last ones: of those the quickest was believed."""
        time.sleep(0.2)
        return {**real(), "now": time.time() + 300}
    monkeypatch.setattr(answers, "me", me)
    other.rights("operator", "admin", fresh=True)
    assert other.ahead == 300


def test_five_long_ones_do_not_keep_the_short_ones_waiting(busy):
    """Nor are they given up because the right to ask could not be looked
    at again."""
    free = threading.Event()

    def read(ctx, body):
        while ctx.cfg.display_name == "BRAVO" and not free.is_set():
            ctx.turn.check()
            time.sleep(0.02)
        return {"n": body["n"]}
    both_get(busy, Question("slow", read, lambda c, b, parts: {
        "n": len(parts)}, lane=HEAVY, fresh=60))
    for n in range(5):
        once(busy.a, "slow", {"n": n})
    other = busy.a.app.state.both.other
    other._rights.clear()
    began = time.monotonic()
    whole(busy.a, "feed", {"limit": 24})
    assert time.monotonic() - began < 4
    free.set()
    for n in range(5):
        whole(busy.a, "slow", {"n": n})
