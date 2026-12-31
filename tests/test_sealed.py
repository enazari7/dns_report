"""What two paired dashboards say that nobody else may read (sealed.py)."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import time

import pytest

from pair import audit, pair
from smartdns_dash import peerapi, sealed

SECRET = "0f" * 32
WORD = "a-made-up-password-hash"


@pytest.fixture
def line(monkeypatch):
    """A line between an asker and a desk, and everything that went over it."""
    desk, seen = sealed.Desk(), []
    heard = []

    def answer(said: dict) -> dict:
        heard.append(said)
        return {"back": WORD[::-1]}

    def steady(link, name, payload, timeout=None):
        assert name == sealed.NAME
        seen.append(json.loads(json.dumps(payload)))
        got = desk.answer("pair", payload, answer)
        seen.append(got)
        return got
    monkeypatch.setattr(peerapi, "steady", steady)
    link = peerapi.Link("192.0.2.2", 9443, "http", SECRET, 5)
    return desk, link, seen, heard, steady


def test_it_arrives_and_nobody_else_can_read_it(line):
    _, link, seen, heard, _ = line
    assert sealed.ask(link, {"say": WORD}) == {"back": WORD[::-1]}
    assert heard == [{"say": WORD}]
    assert len(seen) == 4
    for body in seen:
        raw = base64.b64decode(body["data"])
        assert raw[0] in (20, 22, 23)           # records of TLS
        for word in (WORD, WORD[::-1], SECRET):
            assert word.encode() not in raw
            assert word not in json.dumps(body)


def test_a_whole_list_of_accounts_goes_through(line):
    _, link, _, heard, _ = line
    much = {"things": ["x" * 1000] * 2000}
    sealed.ask(link, much)
    assert heard == [much]
    with pytest.raises(sealed.NotSealed):
        sealed.ask(link, {"things": "x" * (sealed.MOST + 1)})


def test_somebody_in_the_middle_with_another_certificate_hears_nothing(
        line, monkeypatch):
    """The signed answer names the certificate; TLS shows another one."""
    _, link, _, heard, steady = line

    def other(link, name, payload, timeout=None):
        got = steady(link, name, payload, timeout)
        return {**got, "pin": "0" * 64} if "pin" in got else got
    monkeypatch.setattr(peerapi, "steady", other)
    with pytest.raises(sealed.NotSealed) as exc:
        sealed.ask(link, {"say": WORD})
    assert heard == [] and WORD not in str(exc.value)


@pytest.mark.parametrize("spoil", [
    lambda b: {**b, "data": b["data"][:-8]},
    lambda b: {**b, "data": "not base64!"},
    lambda b: {**b, "data": base64.b64encode(b"\x17\x03\x03\x00\x05hello"
                                             ).decode()},
    lambda b: {**b, "id": "0" * 32},
    lambda b: {**b, "data": 5},
    lambda b: {"id": b.get("id")}])
def test_a_spoiled_second_flight_is_refused(line, monkeypatch, spoil):
    _, link, _, heard, steady = line

    def bad(link, name, payload, timeout=None):
        return steady(link, name, spoil(payload) if "id" in payload
                      else payload, timeout)
    monkeypatch.setattr(peerapi, "steady", bad)
    with pytest.raises(sealed.NotSealed):
        sealed.ask(link, {"say": WORD})
    assert heard == []


def test_a_connection_is_used_once_by_the_one_that_began_it(line):
    desk, link, seen, heard, _ = line
    sealed.ask(link, {"say": WORD})
    assert not desk._open, "nothing of it is kept"
    with pytest.raises(sealed.NotSealed):       # the same flight again
        desk.answer("pair", seen[2], lambda said: said)
    end = sealed._End(sealed._client(), server=False)
    end.shake()
    first = desk.answer("pair", {"data": sealed._b64(end.goes())}, dict)
    # Right in everything but whose it is.
    assert end.shake(sealed._raw(first["data"]))
    with pytest.raises(sealed.NotSealed):
        desk.answer("somebody else", {
            "id": first["id"], "data": sealed._b64(end.say({"say": WORD}))},
            lambda said: heard.append(said) or {})
    assert len(heard) == 1


def test_what_was_begun_and_left_does_not_pile_up(line, monkeypatch):
    desk, _, _, _, _ = line

    def begin() -> str:
        end = sealed._End(sealed._client(), server=False)
        end.shake()
        return desk.answer("pair", {"data": sealed._b64(end.goes())},
                           dict)["id"]
    ids = [begin() for _ in range(sealed.AT_ONCE + 3)]
    assert list(desk._open) == ids[-sealed.AT_ONCE:]
    later = time.monotonic() + sealed.KEEP_S + 1
    monkeypatch.setattr(sealed.time, "monotonic", lambda: later)
    begin()
    assert len(desk._open) == 1


def test_without_openssl_nothing_is_sent_and_it_says_why(line, monkeypatch):
    _, link, _, heard, _ = line
    monkeypatch.setattr(sealed.shutil, "which", lambda name: None)
    with pytest.raises(sealed.NotSealed) as exc:
        sealed.ask(link, {"say": WORD})
    assert exc.value.msg == sealed.NO_OPENSSL and heard == []


def test_the_key_is_gone_from_the_disk_at_once(monkeypatch, tmp_path):
    made = []
    real = subprocess.run

    def run(args, **kw):
        folder = os.path.dirname(args[args.index("-keyout") + 1])
        made.append((folder, os.stat(folder).st_mode & 0o777))
        return real(args, **kw)
    monkeypatch.setattr(sealed.subprocess, "run", run)
    monkeypatch.setattr(sealed.tempfile, "tempdir", str(tmp_path))
    sealed._certificate()
    assert [mode for _, mode in made] == [0o700]
    assert os.listdir(tmp_path) == []


def test_over_the_signed_api_of_two_dashboards(two, monkeypatch):
    pair(two)
    link = peerapi.link_of(two.a.cfg)
    monkeypatch.setattr(two.b.state.same, "hear", lambda said: {"got": said})
    assert sealed.ask(link, {"say": WORD}) == {"got": {"say": WORD}}
    # Without the signature: nothing, whatever the body is.
    r = two.b.client.post(peerapi.PREFIX + "sealed", json={"data": ""},
                          headers={"x-test-from": "192.0.2.1"})
    assert r.status_code == 401
    # With it, and no TLS in it: refused, and written down.
    with pytest.raises(peerapi.Refused):
        peerapi.call(link, "POST", "sealed", {
            "data": base64.b64encode(b"GET / HTTP/1.0\r\n\r\n").decode()})
    assert any(e["action"] == "peer-api:sealed" and e["outcome"] == "refused"
               for e in audit(two.b))


@pytest.mark.parametrize("apart", [300, -300])
def test_clocks_that_differ_are_no_reason(two, monkeypatch, apart):
    pair(two)
    link = peerapi.link_of(two.a.cfg)
    monkeypatch.setattr(two.b.state.same, "hear", lambda said: {"got": said})
    real = peerapi.sign

    def sign(*a, now=None, **kw):           # ALPHA's clock is wrong
        return real(*a, now=(now or time.time()) + apart, **kw)
    monkeypatch.setattr(peerapi, "sign", sign)
    assert sealed.ask(link, {"say": WORD}) == {"got": {"say": WORD}}
    assert abs(peerapi.apart(link) + apart) <= 1
    two.net.sent.clear()                    # it is known from now on
    sealed.ask(link, {"say": WORD})
    assert len(two.net.sent) == 2
    monkeypatch.setattr(peerapi, "sign", real)      # and repaired
    sealed.ask(link, {"say": WORD})
    assert peerapi.apart(link) == 0


def test_nobody_else_can_say_that_the_clocks_differ(two, monkeypatch):
    """An answer without the pairing's signature: whoever sends it could make
    this server sign for a time to come."""
    pair(two)
    link = peerapi.link_of(two.a.cfg)
    monkeypatch.setattr(peerapi, "transport", lambda *a: (
        401, {}, json.dumps({"code": "clock", "skew": 86400,
                             "detail": {"en": "x", "fa": "x"}}).encode()))
    with pytest.raises(peerapi.Refused):
        peerapi.steady(link, "same", {})
    assert peerapi.apart(link) == 0


# -- one that stays open between questions (1.20.0) ------------------------

def test_one_that_stays_is_opened_once(line):
    _, link, seen, heard, _ = line
    kept = sealed.Line()
    for n in range(3):
        assert kept.ask(link, {"n": n}) == {"back": WORD[::-1]}
    assert heard == [{"n": 0}, {"n": 1}, {"n": 2}]
    # Two requests for the first question, one for each that follows.
    assert len(seen) == 2 * 4
    for body in seen:
        assert WORD[::-1].encode() not in base64.b64decode(body["data"])


@pytest.mark.parametrize("why", ("restart", "quiet over there", "quiet here"))
def test_one_that_is_gone_is_opened_again(line, monkeypatch, why):
    desk, link, seen, heard, _ = line
    kept = sealed.Line()
    kept.ask(link, {"n": 0})
    now = time.monotonic()
    if why == "restart":
        desk._open.clear()
    else:
        late = sealed.STAYS_S + 1 if why == "quiet over there" else (
            sealed.STAYS_S - 14)
        monkeypatch.setattr(sealed.time, "monotonic", lambda: now + late)
    said_no = []
    if why == "quiet over there":
        # As if this side had not noticed how long it was.
        kept._open = (*kept._open[:3], now + late)

    def refused(link, name, payload, timeout=None, ask=peerapi.steady):
        """As it comes back over the signed API."""
        try:
            return ask(link, name, payload, timeout)
        except sealed.Gone as exc:
            said_no.append(exc)
            raise peerapi.Refused(400, "sealed", exc.msg, {}) from None
    monkeypatch.setattr(peerapi, "steady", refused)
    assert kept.ask(link, {"n": 1}) == {"back": WORD[::-1]}
    assert heard[-1] == {"n": 1} and len(heard) == 2
    assert len(said_no) == (why != "quiet here")


def test_those_that_stay_do_not_push_out_one_that_begins(line, monkeypatch):
    """And there are never more than so many of either kind."""
    desk, link, _, heard, _ = line
    lines = [sealed.Line() for _ in range(sealed.STAY + 3)]
    for one in lines:
        one.ask(link, {"n": 1})
    assert len(desk._open) == sealed.STAY
    assert all(end.stays for *_, end in desk._open.values())
    sealed.ask(link, {"n": 2})
    assert len(desk._open) == sealed.STAY and heard[-1] == {"n": 2}


def test_what_is_packed_does_not_grow_without_a_limit(line, monkeypatch):
    """A few bytes that unpack to more than the memory are refused before
    they are unpacked."""
    desk, link, _, _, _ = line
    monkeypatch.setattr(sealed, "MOST_PLAIN", 100_000)
    kept, most = sealed.Line(), []
    real = sealed.zlib.decompressobj

    class Seen:
        def __init__(self):
            self.it = real()

        def decompress(self, data, limit):
            got = self.it.decompress(data, limit)
            most.append(len(got))
            return got

        @property
        def eof(self):
            return self.it.eof
    monkeypatch.setattr(sealed.zlib, "decompressobj", Seen)
    fine = {"x": "a" * 90_000}
    monkeypatch.setattr(peerapi, "steady", lambda link, name, payload, t=None:
                        desk.answer("pair", payload, lambda said: fine))
    assert kept.ask(link, {}) == fine
    fine["x"] *= 10
    with pytest.raises(sealed.NotSealed):
        sealed.Line().ask(link, {})
    assert most == [90_008, 100_000]


def test_only_one_that_can_read_it_gets_it_packed(line, monkeypatch):
    """1.19.0 does not say that it stays, and gets plain JSON."""
    desk, link, seen, _, _ = line
    long = {"x": "a" * 50_000}

    def answer(link, name, payload, timeout=None):
        got = desk.answer("pair", payload, lambda said: long)
        seen.append(got)
        return got
    monkeypatch.setattr(peerapi, "steady", answer)
    assert sealed.ask(link, {}) == long
    assert len(seen[-1]["data"]) > 50_000
    assert sealed.Line().ask(link, {}) == long
    assert len(seen[-1]["data"]) < 5_000
