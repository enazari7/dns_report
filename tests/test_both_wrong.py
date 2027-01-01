"""Both servers in one view (1.20.0): what the other server, or a browser, may
get wrong; and what takes long. Whatever it is, this server's part stays."""

from __future__ import annotations

import base64
import concurrent.futures
import contextvars
import dataclasses
import json
import random
import threading
import time

import pytest

from pair import AT
from smartdns_dash import peerapi, sealed
from smartdns_dash.both import answer, ask, desk
from smartdns_dash.both.questions import HEAVY, LONG, Question, pieces_of
from test_both_line import ASKED, book, both_get, line  # noqa: F401
from twins import Traffic, fill, named, whole
from twins import ask as once

IP = "198.51.100.30"
LOG = {"view": "ip", "ip": IP, "range": "7d"}


def anew(two) -> None:
    both = two.a.app.state.both
    both.other.forget()
    both._readings.clear()
    both._joined.clear()


def says(two, monkeypatch, change) -> None:
    """What BRAVO answers, changed before it goes over the line."""
    monkeypatch.setattr(ask.Bucket, "take", lambda self: 0)
    monkeypatch.setattr(peerapi.Limiter, "allow", lambda *a: True)
    answers = two.b.app.state.answers
    real = type(answers).hear
    monkeypatch.setattr(answers, "hear", lambda *a: change(
        json.loads(json.dumps(real(answers, *a), default=list))))


def of_pieces(change):
    return lambda got: {**got, "pieces": [change(p) for p in got["pieces"]]
                        } if got.get("pieces") else got


def end(two, q: str, body: dict) -> dict:
    """As whole(), whatever comes of it."""
    got, until = once(two.a, q, body, press=True), time.monotonic() + 20
    while got["both"]["state"] == "coming":
        assert time.monotonic() < until, got["both"]
        got = once(two.a, q, got["both"]["q"], wait=True, press=True)
    return got


def as_number(n):
    return lambda p: json.loads(json.dumps(p), parse_int=lambda _: n,
                                parse_float=lambda _: n)


@pytest.mark.parametrize("wrong", (
    lambda p: {}, lambda p: dict(list(p.items())[1:]), as_number("x"),
    as_number(10**30), as_number(float("nan")), as_number(float("inf"))),
    ids=("empty", "a field gone", "texts", "huge", "nan", "infinity"))
def test_an_answer_that_is_wrong_leaves_this_servers_part(
        busy, monkeypatch, wrong):
    # What cannot be read does not say which question to end over there: it
    # ends by itself, and here not after 12 seconds each time.
    monkeypatch.setattr(answer, "GONE_S", 3)
    says(busy, monkeypatch, of_pieces(wrong))
    for q, body in ASKED.items():
        anew(busy)
        got = end(busy, q, body)["both"]
        if got["state"] == "both":      # nothing that was read is wrong in it
            assert wrong({"a": 1, "b": 2}) != {}, q
        else:
            # What is no JSON is refused with the line it came by.
            assert got["state"] == "missing" and got["own"], q
            assert got["code"] in ("failed", "sealed"), q
        assert busy.a.client.get("/api/both").status_code == 200


@pytest.mark.parametrize("wrong", (
    {"now": float("inf")}, {"now": 1e308}, {"now": 10**400}, {"now": -5},
    {"version": [1]}, {"list": [1]}), ids=str)
def test_what_it_says_of_itself_is_checked(busy, monkeypatch, wrong):
    says(busy, monkeypatch, lambda got: {**got, "me": {**got["me"], **wrong}})
    assert end(busy, "traffic", ASKED["traffic"])["both"]["own"]
    assert busy.a.app.state.both.other.ahead == 0
    assert busy.a.client.get("/api/both").status_code == 200


@pytest.mark.parametrize("wrong", (
    {"progress": [float("nan"), 1]}, {"progress": ["\ud800", 1]},
    {"progress": 5}, {"refused": 5},
    {"refused": {"code": [1], "why": {"en": 1, "fa": None}}}), ids=str)
def test_how_far_it_is_is_checked(busy, monkeypatch, wrong):
    says(busy, monkeypatch, lambda got: {
        **got, **wrong, "done": False, "pieces": []} if "id" in got else got)
    got = end(busy, "traffic", ASKED["traffic"])["both"]
    assert got["state"] == "missing" and got["own"]


def test_an_hour_that_is_none_ends(busy, monkeypatch):
    def none(p):
        for h in p.get("hours", ()):
            h[0] = str(h[0])
        return p
    says(busy, monkeypatch, of_pieces(none))
    got = end(busy, "usage-what-if", {"per": "hour", "limit": 40})["both"]
    assert (got["state"], got["code"]) == ("missing", "failed")


def test_an_answer_without_an_end_is_given_up(busy, monkeypatch):
    def more(got):
        if "id" not in got:
            return got
        return {**got, "done": False, "progress": None, "pieces": [
            {"x": base64.b64encode(random.randbytes(40_000)).decode()}]}
    real = busy.b.app.state.answers._given
    monkeypatch.setattr(busy.b.app.state.answers, "_given", lambda it, first,
                        wait: {**real(it, 0, wait), "first": first})
    says(busy, monkeypatch, more)
    monkeypatch.setattr(ask, "MOST_KEPT", 400_000)
    got = end(busy, "traffic", ASKED["traffic"])["both"]
    assert (got["state"], got["code"], got["own"]) == ("missing", "late", True)
    # Nor one that takes for ever.
    monkeypatch.setattr(ask, "MOST_KEPT", 10**9)
    monkeypatch.setattr(ask, "MOST_S", dict.fromkeys(ask.MOST_S, 1))
    monkeypatch.setattr(ask, "QUEUE_S", 0)
    anew(busy)
    began = time.monotonic()
    assert end(busy, "traffic", ASKED["traffic"])["both"]["code"] == "late"
    assert time.monotonic() - began < 8


@pytest.mark.parametrize("wrong", (
    float("inf"), 10**30, -10**30, 10**400), ids=("inf", "1e30", "-", "1e400"))
def test_whatever_is_asked_gets_an_answer(busy, wrong):
    """On the side that is asked, too."""
    said = {"role": "operator", "user": "admin"}
    now, hear = int(time.time()), busy.b.app.state.answers.hear
    of_names = {**said, "do": "names", "t0": 0, "t1": now, "upto": now}
    asked = {**said, "do": "ask", "q": "traffic", "body": {"hours": 6},
             "sees": True, "by_user": True, "disputed": {}, "ahead": 0,
             "list": busy.a.state.groups.mark}
    for k in ("t0", "t1", "upto"):
        assert hear({**of_names, k: wrong}, "ALPHA")["both"]
    assert hear({**asked, "ahead": wrong}, "ALPHA")["both"]
    assert hear({**asked, "disputed": {IP: [[wrong, None, "x"]]}},
                "ALPHA")["both"]
    got = hear(asked, "ALPHA")
    assert "refused" in hear({"do": "more", "id": got["id"], "next": (
        float("inf") if wrong == 10**30 else "x")}, "ALPHA")


@pytest.mark.parametrize("q,body", (
    ("traffic", {"hours": 10**400}), ("user-traffic", {"hours": 10**400}),
    ("feed", {"limit": 10**400}), ("client", {
        "client_ip": IP, "limit": 10**400}), ("events", {"limit": 10**400}),
    ("names-find", {"user": "x", "days": 10**400}),
    ("side", {"what": "ping", "hours": [6]}),
    ("side", {"what": "net", "hours": {"a": 1}}),
    ("logs", {**LOG, "view": "complaint", "at": 10**30, "window": 900}),
    ("logs", {**LOG, "t0": 1, "t1": 10**30}),
    ("logs", {**LOG, "ahead": 10**400})),
    ids=lambda x: x if isinstance(x, str) else "")
def test_a_browser_cannot_ask_for_an_error(busy, q, body):
    r = busy.a.client.post(f"/api/both/{q}", headers={
        **busy.a.h, "content-type": "application/json"},
        content=json.dumps({"q": body}))
    assert r.status_code in (200, 400), r.text


def test_a_question_that_comes_packed_is_not_unpacked(busy, monkeypatch):
    """A few kilobytes could be hundreds of megabytes."""
    real = sealed._End.say
    monkeypatch.setattr(sealed._End, "say",
                        lambda self, what, pack=False: real(self, what, True))
    one = sealed.Line()
    with pytest.raises((sealed.NotSealed, peerapi.Refused)):
        one.ask(peerapi.link_of(busy.a.cfg),
                {"what": "both", "do": "x", "x": [[]] * 9000}, 5)


# --------------------------------------------------------------------------
# what takes long
# --------------------------------------------------------------------------

def slow(two, name: str, fresh: float, here: float, there: float) -> dict:
    """{name: how often it was read}."""
    runs = {"ALPHA": 0, "BRAVO": 0}
    for side, secs in ((two.a, here), (two.b, there)):
        q = book(side)[name]

        def read(ctx, body, q=q, secs=secs):
            runs[ctx.cfg.display_name] += 1
            until = time.monotonic() + secs
            while time.monotonic() < until:
                ctx.turn.check()
                time.sleep(.02)
            yield from pieces_of(q.read(ctx, body))
        book(side)[name] = dataclasses.replace(q, fresh=fresh, read=read)
    return runs


@pytest.mark.parametrize("here,there,apart", (
    (.8, 2.2, False), (2.2, .8, False), (1.4, .7, True)))
def test_a_part_does_not_get_old_while_the_other_one_is_read(
        busy, monkeypatch, here, there, apart):
    """Or a long search of both would never end."""
    for k in ("LONG_WAITS_S", "OWN_S", "FIRST_S"):
        monkeypatch.setattr(desk, k, .2)
    if apart:
        named(busy.b, [(ip, "other" + u, a, b) for ip, u, a, b in busy.spans],
              busy.now)
    runs = slow(busy, "logs", .5, here, there)
    got, had = once(busy.a, "logs", LOG), False
    until = time.monotonic() + 15
    while got["both"]["state"] == "coming":
        assert time.monotonic() < until, runs
        got = once(busy.a, "logs", got["both"]["q"], wait=True)
        assert got["both"]["own"] or not had or apart
        had = had or got["both"]["own"]
    assert got["both"]["state"] == "both"
    assert runs == {"ALPHA": 1 + apart, "BRAVO": 1}
    # After that it does.
    time.sleep(1.2)
    once(busy.a, "logs", LOG)
    assert runs["ALPHA"] > 1 + apart


def test_a_file_waits_for_this_servers_part(busy, monkeypatch):
    monkeypatch.setattr(desk, "LONG_WAITS_S", .2)
    want = busy.a.client.post("/api/activity/export", headers=busy.a.h,
                              json=LOG).text.splitlines()

    def off(*a, **k):
        raise peerapi.PeerError("connection refused")
    monkeypatch.setattr(peerapi, "transport", off)
    slow(busy, "logs-export", 60, 1, 0)
    r = busy.a.client.post("/api/both/logs-export/file", headers=busy.a.h,
                           json={"q": LOG})
    assert len(r.text.splitlines()) >= len(want) > 5


def test_a_search_that_is_done_anew_is_written_down_again(busy):
    slow(busy, "logs", .3, 0, 0)

    def n(side):
        return sum(e["action"] == "logs:search"
                   for e in side.state.store.audit_log(limit=500))
    q = whole(busy.a, "logs", LOG)["both"]["q"]
    here, there = n(busy.a), n(busy.b)
    for pause in (.4, 1.5, .4):         # old, and perhaps still there
        time.sleep(pause)
        # As the page asks again for what it shows.
        while once(busy.a, "logs", q, wait=True)["both"]["state"] == "coming":
            pass
    assert (n(busy.a) - here, n(busy.b) - there) == (3, 3)


def test_cancel_does_not_wait_for_the_page_that_waits(busy, wait_for):
    ended = {}

    def read(ctx, body):
        try:
            while True:
                ctx.turn.check()
                time.sleep(.02)
        finally:
            ended[ctx.cfg.display_name] = time.monotonic()
        yield {}
    both_get(busy, Question("x", read, lambda c, b, p: {}, lane=HEAVY))
    once(busy.a, "x")
    # Another tab of the same person waits for it, too.
    told: list[dict] = []
    t = threading.Thread(target=lambda: told.append(
        once(busy.a, "x", {}, 503, wait=True)))
    t.start()
    assert wait_for(lambda: any(
        r.waiting for r in busy.a.app.state.both._readings.values()))
    began = time.monotonic()
    r = busy.a.client.post("/api/both/x/stop", headers=busy.a.h,
                           json={"q": {}}).json()
    assert r["stopped"] == 2
    t.join()
    assert "cancelled" in told[0]["detail"]["en"]
    assert wait_for(lambda: len(ended) == 2)
    assert max(ended.values()) - began < 5


def test_searches_that_wait_leave_room_for_a_short_question(
        busy, monkeypatch):
    monkeypatch.setattr(desk, "LOOKED_AT_S", 600)       # somebody looks on
    def long(ctx, body):
        while True:
            ctx.turn.check()
            time.sleep(.02)
        yield {}
    both_get(busy, Question("l", long, lambda c, b, p: {}, lane=LONG))
    both_get(busy, Question("s", lambda ctx, body: {"a": 1},
                            lambda c, b, p: {}, lane=HEAVY))
    for i in range(6):
        once(busy.a, "l", {"n": i})
    assert whole(busy.a, "s")["both"]["own"]
    for i in range(6):
        busy.a.client.post("/api/both/l/stop", headers=busy.a.h,
                           json={"q": {"n": i}})


def test_a_search_gives_its_line_to_what_waits(wait_for):
    """It asks for its next piece at once: whoever waited for a line got one
    by luck, or not at all while the searches went on."""
    lines, came = ask.SlowLines(2), []
    assert lines.take(True, 0) and lines.take(True, 0)
    t = threading.Thread(target=lambda: came.append(lines.take(False, 10)))
    t.start()
    assert wait_for(lambda: lines.waiting, 5)
    lines.give()
    assert not lines.take(True, 0)              # the other one's turn
    t.join(5)
    assert came == [True]
    lines.give()
    assert lines.take(True, 0) and not lines.take(True, 0)


def test_nothing_old_is_kept_until_somebody_asks(busy, wait_for, monkeypatch):
    monkeypatch.setattr(answer, "GONE_S", 1)
    slow(busy, "logs", .2, 0, 0)
    whole(busy.a, "logs", LOG)
    both, there = busy.a.app.state.both, busy.b.app.state.answers
    assert both._readings and there._open
    assert wait_for(lambda: not both._readings and not both._joined
                    and not there._open, 8)


# --------------------------------------------------------------------------
# rows, users and clocks
# --------------------------------------------------------------------------

@pytest.mark.parametrize("first,then", ((3, 2), (2, 3)))
def test_each_row_is_on_one_page_whatever_the_clock_seems_to_be(
        three, monkeypatch, first, then):
    began, its = three.now - 3000, Traffic()
    its.conns = [(began + i, IP, "a.racer.example.com", 1000 + i, 0, 1.0, 0)
                 for i in range(900)]
    fill(three.b, its)
    fill(three.a, Traffic())
    ahead = [first]
    monkeypatch.setattr(ask.Other, "ahead", property(lambda self: ahead[0]))
    got = whole(three.a, "logs", {"view": "rows", "ip": IP, "range": "7d",
                                  "filters": {"kind": "conn"}})
    ahead[0] = then
    more = whole(three.a, "logs", {**got["both"]["q"], **got["next"]})
    rows = [r["down"] for r in got["rows"] + more["rows"]]
    assert len(rows) == len(set(rows)) == got["total"] == 900


def test_a_long_question_says_nothing_of_the_clock(three, monkeypatch):
    """It is steadily less than a second ahead."""
    monkeypatch.setattr(time, "time", lambda real=time.time: real() + (
        .8 if AT.get() == "b" else 0))
    submit = concurrent.futures.ThreadPoolExecutor.submit
    monkeypatch.setattr(
        concurrent.futures.ThreadPoolExecutor, "submit",
        lambda self, f, *a, **k: submit(
            self, contextvars.copy_context().run, f, *a, **k))
    slow(three, "logs", 30, 0, .7)
    other, seen = three.a.app.state.both.other, set()
    for i in range(4):
        whole(three.a, "logs", {**LOG, "ip": f"198.51.100.{i + 10}"})
        seen.add(other.ahead)
        other._rights.clear()           # it is asked again
        three.a.app.state.both._readings.clear()
    assert len(seen) == 1
    assert all(took < .6 for took, *_ in other._samples)


def test_two_users_with_the_same_part_of_a_name_are_not_added_up(three):
    other, t = "198.51.100.31", three.now - 1800
    for side, who, ip in ((three.a, "ali1", IP), (three.b, "ali2", other)):
        its = Traffic()
        its.conns = [(t + i, ip, "a.racer.example.com", 100, 0, 1.0, 0)
                     for i in range(3)]
        fill(side, its)
        named(side, [(ip, who, three.now - 86400, None)], three.now)
    ask_ = {"user": "ali", "range": "7d"}
    got = whole(three.a, "logs", {**ask_, "view": "user"})
    assert (got["user"], got["total"]) == ("ali1", 3)
    assert other not in json.dumps(got)
    assert any("another user" in n["en"] for n in got["notes"])
    got = whole(three.a, "logs", {**ask_, "view": "complaint", "at": t,
                                  "window": 900})
    assert (got["user"], got["ips"]) == ("ali1", [IP])
    assert any("another user" in n["en"] for n in got["notes"])
    r = three.a.client.post("/api/both/logs-export/file", headers=three.a.h,
                            json={"q": {**ask_, "view": "user"}})
    assert other not in r.text and "another user" in r.text and IP in r.text
