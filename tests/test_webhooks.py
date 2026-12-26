"""The signed webhook (webhooks.py) and what an outgoing request may be
pointed at (outbound.py)."""

from __future__ import annotations

import hashlib
import hmac
import json
import pathlib
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from smartdns_dash import outbound, settings, systems, webhooks
from smartdns_dash.store import Store

T0 = 1_785_000_000.0


class Receiver:
    """Another system: keeps what it gets, answers what it is told to."""

    def __init__(self):
        self.got, self.answer, self.headers = [], 200, {}
        self.drip = 0.0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.got.append((dict(self.headers), body))
                self.send_response(outer.answer)
                for k, v in outer.headers.items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    for _ in range(int(outer.drip and 100)):
                        self.wfile.write(b"x")
                        self.wfile.flush()
                        time.sleep(outer.drip)
                except OSError:
                    pass

            def log_message(self, *_a):
                pass
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        self.url = f"http://127.0.0.1:{self.port}/hook?key=in-the-url"
        threading.Thread(target=self.server.serve_forever,
                         kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    @property
    def events(self):
        out = [json.loads(b) for _h, b in self.got]
        return [e for e in out if e["event"] != "heartbeat"]

    @property
    def told(self):
        return [(e["event"], e["alert"]["fingerprint"]) for e in self.events]


@pytest.fixture
def receiver():
    r = Receiver()
    yield r
    r.close()


@pytest.fixture
def loopback_ok(monkeypatch):
    """The receiver of a test is on this machine, which is refused."""
    real = outbound.why_not
    monkeypatch.setattr(outbound, "why_not", lambda addr, https, own: (
        "" if addr == "127.0.0.1" else real(addr, https, own)))


@pytest.fixture
def hook(cfg, receiver, loopback_ok):
    store = Store(cfg.history_path)
    h = webhooks.Webhook(cfg, store)
    h.secret = h.set(receiver.url, "", "admin")
    yield h
    store.close()


def note(h, now):
    h.note(h.store.open_events(), h.store.event_of, now)


def down(h, name, now, severity="critical"):
    h.store.open_event(f"service:{name}:down", "service", severity, name,
                       {"en": f"{name} is down", "fa": "x"}, now=now)


def up(h, name, now):
    h.store.close_event(f"service:{name}:down", now=now)


# --------------------------------------------------------------------------
# what is told
# --------------------------------------------------------------------------

def test_a_problem_is_told_when_it_begins_gets_worse_and_ends(hook, receiver):
    down(hook, "x", T0, "warning")
    for i in range(3):              # each poll sees it; it is told once
        note(hook, T0 + i)
        hook.step(T0 + i)
    down(hook, "x", T0 + 10)
    note(hook, T0 + 10)
    hook.step(T0 + 10)
    up(hook, "x", T0 + 20)
    note(hook, T0 + 20)
    hook.step(T0 + 20)
    got = receiver.events
    assert [e["event"] for e in got] == [
        "alert.opened", "alert.escalated", "alert.resolved"]
    assert len({e["alert"]["id"] for e in got}) == 1
    assert len({e["id"] for e in got}) == 3
    assert [e["alert"]["severity"] for e in got[:2]] == ["warning",
                                                         "critical"]
    assert got[0]["alert"]["resolved_at"] is None
    assert got[2]["alert"]["resolved_at"] == webhooks.iso(T0 + 20)
    assert got[0]["alert"]["detail"] == "x is down"


def test_the_signature_is_what_the_guide_says(hook, receiver):
    hook.test()
    headers, body = receiver.got[0]

    def genuine(secret, headers, body):
        sent = headers.get("X-SmartDNS-Timestamp", "0")
        if not sent.isdigit() or abs(time.time() - int(sent)) > 300:
            return False
        mine = "v1=" + hmac.new(secret.encode(), sent.encode() + b"." + body,
                                hashlib.sha256).hexdigest()
        return hmac.compare_digest(mine, headers["X-SmartDNS-Signature"])
    assert genuine(hook.secret, headers, body)
    assert not genuine(hook.secret, headers, body + b" ")
    assert not genuine("another", headers, body)
    assert headers["X-SmartDNS-Delivery"] == json.loads(body)["id"]
    # The sample of the guide is this one.
    guide = (pathlib.Path(__file__).parents[1] / "docs/API-v1.md"
             ).read_text(encoding="utf-8")
    assert 'sent.encode() + b"." + body' in guide
    new = hook.new_secret()
    hook.test()
    assert genuine(new, *receiver.got[1])
    assert not genuine(hook.secret, *receiver.got[1])


def test_what_is_open_when_it_is_set_is_told(hook, receiver):
    down(hook, "x", T0)
    note(hook, T0)
    hook.step(T0)
    # Another address begins anew, and gets nothing that waited for the old.
    hook.set(receiver.url, "", "admin")
    note(hook, T0 + 5)
    hook.step(T0 + 5)
    assert receiver.told == [("alert.opened", "service:x:down")] * 2


def test_what_nobody_has_to_act_on_is_not_told(hook, receiver):
    for name in ("peer:not-compared", webhooks.FAILING):
        hook.store.open_event(name, "peer", "warning", "x", {"en": "x"},
                              now=T0)
    note(hook, T0)
    hook.step(T0)
    assert receiver.events == []


# --------------------------------------------------------------------------
# until it is received
# --------------------------------------------------------------------------

def test_the_end_of_a_problem_never_comes_before_its_beginning(
        hook, receiver):
    receiver.answer = 503
    down(hook, "x", T0)
    note(hook, T0)
    hook.step(T0)
    up(hook, "x", T0 + 1)
    down(hook, "y", T0 + 1)
    note(hook, T0 + 1)
    hook.step(T0 + 15)
    receiver.answer = 200
    receiver.got.clear()
    for i in range(5):
        hook.step(T0 + 100 + i)
    assert [t for t in receiver.told if t[1] == "service:x:down"] == [
        ("alert.opened", "service:x:down"),
        ("alert.resolved", "service:x:down")]
    assert ("alert.opened", "service:y:down") in receiver.told
    assert hook.view()["waiting"] == 0


def test_the_waits_get_longer_and_after_a_day_it_is_given_up(
        hook, receiver, capsys):
    receiver.answer = 400
    down(hook, "x", T0)
    note(hook, T0)
    tries, now = [], T0
    while now < T0 + 90000:
        n = len(receiver.got)
        hook.step(now)
        if any(json.loads(b)["event"] != "heartbeat"
               for _h, b in receiver.got[n:]):
            tries.append(round(now - T0))
        now += 10
    assert tries[:7] == [0, 10, 40, 100, 400, 1300, 4900]
    assert tries[-1] <= 86400 and 25 <= len(tries) <= 31
    assert len({e["id"] for e in receiver.events}) == 1
    assert hook.view()["waiting"] == 0
    assert "24 hours" in capsys.readouterr().out
    # It is still there, and nobody has heard of it: told anew.
    receiver.answer = 200
    receiver.got.clear()
    for t in (90000, 90010):
        note(hook, T0 + t)
        hook.step(T0 + t)
    assert receiver.told == [("alert.opened", "service:x:down")]


def test_no_end_comes_of_what_nobody_heard_the_beginning_of(hook, receiver):
    receiver.answer = 200
    down(hook, "known", T0 - 10)
    note(hook, T0 - 10)
    hook.step(T0 - 10)
    receiver.got.clear()
    receiver.answer = 400
    down(hook, "x", T0)
    note(hook, T0)
    hook.step(T0)
    for name in ("x", "known"):
        up(hook, name, T0 + 80000)
    note(hook, T0 + 80000)
    hook.step(T0 + 86500)           # the beginning of x is given up
    receiver.answer = 200
    receiver.got.clear()
    for t in (90200, 90210):
        note(hook, T0 + t)
        hook.step(T0 + t)
    assert receiver.told == [("alert.resolved", "service:known:down")]


def test_one_more_part_of_a_problem_is_told(hook, receiver):
    def parts(*keys, t):
        hook.store.open_event("p", "x", "warning", "p", {"en": "", "fa": ""},
                              now=t, parts=[{"key": k, "severity": "warning",
                                             "detail": {"en": k, "fa": k}}
                                            for k in keys])
        note(hook, t)
        hook.step(t)
        return [e for e, _ in receiver.told]
    assert parts("a", t=T0) == ["alert.opened"]
    assert parts("a", t=T0 + 10) == ["alert.opened"]
    assert parts("a", "b", t=T0 + 20) == ["alert.opened", "alert.escalated"]
    assert parts("a", "b", t=T0 + 30) == ["alert.opened", "alert.escalated"]
    assert parts("b", t=T0 + 40) == ["alert.opened", "alert.escalated"]


def test_worse_and_better_again_while_nobody_was_told_is_no_news(
        hook, receiver):
    """During planned work nothing is noted (1.10.3)."""
    def found(now, *keys):
        hook.store.open_event(
            "health:exit", "health", "warning", "exit", {"en": "x", "fa": "x"},
            now=now, parts=[{"key": k, "severity": "warning", "detail": {}}
                            for k in keys])
    T = 1000.0
    found(T, "a")
    note(hook, T)
    hook.step(T)
    found(T + 10, "a", "b")
    found(T + 20, "a")
    note(hook, T + 30)
    hook.step(T + 30)
    assert receiver.told == [("alert.opened", "health:exit")]
    found(T + 40, "a", "c")
    held = hook.store.open_events()
    hook.note(held, hook.store.event_of, T + 41, hold=lambda _ev: True)
    hook.step(T + 41)
    assert len(receiver.told) == 1
    note(hook, T + 50)
    hook.step(T + 50)
    assert receiver.told[1:] == [("alert.escalated", "health:exit")]


def test_notes_that_cannot_be_read_at_the_start_are_not_lost(
        cfg, hook, receiver, monkeypatch):
    down(hook, "x", T0)
    down(hook, "y", T0)
    note(hook, T0)
    hook.step(T0)
    for name in ("x", "y"):
        up(hook, name, T0 + 5)
    receiver.got.clear()
    again = webhooks.Webhook(cfg, hook.store)
    path = hook.store.path
    monkeypatch.setattr(hook.store, "path", path + ".busy")
    note(again, T0 + 10)
    again.step(T0 + 10)
    assert again.failing() is None and again.view()["waiting"] is None
    # It says that it is alive, and nothing else.
    assert [json.loads(b)["event"] for _h, b in receiver.got] == ["heartbeat"]
    again.step(T0 + 11)
    assert len(receiver.got) == 1
    receiver.got.clear()
    monkeypatch.setattr(hook.store, "path", path)
    note(again, T0 + 20)
    again.step(T0 + 20)
    assert sorted(receiver.told) == [("alert.resolved", "service:x:down"),
                                     ("alert.resolved", "service:y:down")]
    # Not for ever: then it begins anew, and at least says that it is alive.
    again = webhooks.Webhook(cfg, hook.store)
    monkeypatch.setattr(hook.store, "path", path + ".busy")
    monkeypatch.setattr(webhooks, "UNREAD_S", 0)
    receiver.got.clear()
    again.step(T0 + 30)
    assert len(receiver.got) == 1


def test_a_failed_read_ends_nothing_and_loses_no_end(hook, receiver):
    down(hook, "x", T0)
    note(hook, T0)
    hook.step(T0)
    ev, = hook.store.open_events()
    # Neither the list nor the event could be read; then only the list.
    hook.note([], lambda *_a: None, T0 + 5)
    hook.note([], lambda *_a: ev, T0 + 10)
    hook.step(T0 + 10)
    assert receiver.told == [("alert.opened", "service:x:down")]
    up(hook, "x", T0 + 20)
    note(hook, T0 + 20)
    hook.step(T0 + 20)
    assert receiver.told[1:] == [("alert.resolved", "service:x:down")]
    # One that is really gone is not looked for for ever.
    down(hook, "y", T0 + 30)
    note(hook, T0 + 30)
    for t in (40, 4000):
        hook.note([], lambda *_a: None, T0 + t)
    assert hook._state["told"] == {}


def test_when_it_is_back_nothing_waits_out_its_hour(hook, receiver):
    receiver.answer = 503
    down(hook, "x", T0)
    note(hook, T0)
    for t in (0, 11, 45, 110, 420, 1330):
        hook.step(T0 + t)
    receiver.answer = 200
    receiver.got.clear()
    hook.step(T0 + 1660)            # the heartbeat of that time
    assert receiver.told == [("alert.opened", "service:x:down")]
    assert hook.view()["failed"] is None


@pytest.mark.parametrize("restarted", [False, True])
@pytest.mark.parametrize("answer", [401, 503])
def test_nor_after_a_wrong_secret_or_a_restart(hook, receiver, cfg, answer,
                                               restarted):
    receiver.answer = answer
    down(hook, "x", T0)
    note(hook, T0)
    for t in (0, 11, 45, 110, 420, 1330):
        hook.step(T0 + t)
    if restarted:
        hook = webhooks.Webhook(cfg, hook.store)
    receiver.answer = 200
    receiver.got.clear()
    for t in (1660, 1661):          # the heartbeat of that time
        hook.step(T0 + t)
    assert receiver.told == [("alert.opened", "service:x:down")]


def test_nothing_goes_to_an_address_that_was_just_removed(hook, receiver):
    for name in "xyz":
        down(hook, name, T0)
    note(hook, T0)
    real = hook._post

    def post(to, body):
        why = real(to, body)
        hook.remove()
        return why
    hook._post = post
    hook.step(T0)
    assert len(receiver.got) == 1


def test_a_restart_forgets_nothing_and_repeats_nothing(hook, receiver, cfg):
    down(hook, "x", T0)
    note(hook, T0)
    hook.step(T0)
    receiver.answer = 503
    down(hook, "y", T0 + 1)
    note(hook, T0 + 1)
    hook.step(T0 + 1)
    waiting = receiver.events[-1]["id"]
    receiver.answer = 200
    receiver.got.clear()
    up(hook, "x", T0 + 5)           # while the service was away
    again = webhooks.Webhook(cfg, hook.store)
    note(again, T0 + 30)
    again.step(T0 + 30)
    assert sorted(receiver.told) == [("alert.opened", "service:y:down"),
                                     ("alert.resolved", "service:x:down")]
    assert waiting in [e["id"] for e in receiver.events]


def test_a_full_disk_is_told_all_the_same(hook, receiver, monkeypatch):
    monkeypatch.setattr(hook.store, "set_meta", lambda *a: False)
    down(hook, "disk", T0)
    note(hook, T0)
    hook.step(T0)
    note(hook, T0 + 5)
    hook.step(T0 + 5)
    assert receiver.told == [("alert.opened", "service:disk:down")]
    # And is written down when that works again.
    monkeypatch.undo()
    note(hook, T0 + 10)
    assert json.loads(hook.store.get_meta(webhooks.KEY))["told"]


def test_a_heartbeat_every_five_minutes(hook, receiver):
    def beats():
        return sum(json.loads(b)["event"] == "heartbeat"
                   for _h, b in receiver.got)
    for t in range(0, 1201, 20):
        if hook.due(T0 + t):
            hook.step(T0 + t)
    assert beats() == 5
    # The clock was put back a day: not silence until that time comes again.
    hook.step(T0 - 86400)
    assert beats() == 6
    # One that is not received is not sent again: the next one comes.
    receiver.answer = 503
    for t in range(1500, 1800, 20):
        hook.step(T0 + t)
    assert beats() == 7 and hook.view()["waiting"] == 0


@pytest.mark.parametrize("back", [600, 1800, 3000, 3500])
def test_a_clock_put_back_by_less_than_an_hour_delays_nothing(
        hook, receiver, back):
    def beats():
        return sum(json.loads(b)["event"] == "heartbeat"
                   for _h, b in receiver.got)
    hook.step(T0)
    assert beats() == 1
    hook.step(T0 + 290)
    assert beats() == 1
    # The clock is put back; the next one is not later than ever.
    assert hook.due(T0 - back)
    hook.step(T0 - back)
    assert beats() == 2
    hook.step(T0 - back + 290)
    assert beats() == 2
    hook.step(T0 - back + 300)
    assert beats() == 3
    # The same for a message that waits for its second try. (Refused, but
    # somebody is there: it does not go just because they are back.)
    now = T0 + 5000
    hook.step(now)
    assert beats() == 4
    receiver.answer = 400
    down(hook, "x", now)
    note(hook, now)
    hook.step(now)
    assert hook.view()["waiting"] == 1
    tried = len(receiver.got)
    hook.step(now + 5)                  # it waits, as always
    receiver.answer = 200
    assert len(receiver.got) == tried
    hook.step(now - back)
    assert hook.view()["waiting"] == 0


def test_so_many_wait_and_no_more(hook, receiver):
    receiver.answer = 503
    for i in range(webhooks.MOST + 20):
        down(hook, f"s{i}", T0)
    note(hook, T0)
    assert hook.view()["waiting"] == webhooks.MOST
    before = len(receiver.got)
    hook.step(T0)                   # nobody there: one try, not all of them
    assert len(receiver.got) == before + 1
    # Those that there was no room for are not lost: they come after.
    up(hook, "s3", T0 + 20)
    receiver.answer = 200
    receiver.got.clear()
    for i in range(20):
        note(hook, T0 + 30 + i)
        assert hook.view()["waiting"] <= webhooks.MOST
        hook.step(T0 + 30 + i)
    opened = [f for e, f in receiver.told if e == "alert.opened"]
    assert len(opened) == len(set(opened)) >= webhooks.MOST + 19
    assert receiver.told.index(("alert.opened", "service:s3:down")) < (
        receiver.told.index(("alert.resolved", "service:s3:down"))
    ) if "service:s3:down" in opened else True


def test_one_that_was_dropped_while_it_was_sent_does_no_harm(hook, receiver):
    down(hook, "x", T0)
    note(hook, T0)
    real = hook._post

    def post(to, body):
        hook._state["out"].clear()
        return real(to, body)
    hook._post = post
    hook.step(T0)
    assert hook.view()["last_ok"] == T0


@pytest.mark.parametrize("off", ["history_enabled", "alerts_enabled"])
def test_it_is_not_set_where_it_would_tell_of_nothing(
        cfg, receiver, loopback_ok, monkeypatch, off):
    h = webhooks.Webhook(cfg)
    h.set(receiver.url, "", "admin")
    assert h.view()["blind"] is None
    # Switched off later: that is said where it is looked at.
    monkeypatch.setattr(cfg, off, False)
    assert "switched off" in h.view()["blind"]["en"]
    with pytest.raises(settings.SettingsError) as e:
        h.set(receiver.url, "", "admin")
    assert "switched off" in e.value.msg["en"]


def test_an_event_says_that_nothing_is_received(hook, receiver):
    from smartdns_dash import alerts
    receiver.answer = 503
    down(hook, "x", T0)
    note(hook, T0)
    hook.step(T0)
    assert hook.failing(T0 + 800) is None
    trouble = hook.failing(T0 + 1000)
    f, = alerts.rule_webhook(trouble)
    assert (f.fingerprint, f.severity) == (webhooks.FAILING, "warning")
    # Read-only accounts see it: it does not say where.
    assert "127.0.0.1" not in json.dumps([f.subject, f.detail, f.short])
    receiver.answer = 200
    for i in range(3):
        hook.step(T0 + 1100 + i)
    assert hook.failing(T0 + 5000) is None


def test_one_that_is_always_refused_stays_trouble(hook, receiver):
    """Heartbeats are received, this one never: it is not all well."""
    receiver.answer = 400
    down(hook, "x", T0)
    note(hook, T0)
    hook.step(T0)
    receiver.answer = 200
    with hook._lock:
        hook._went(hook._state, None, None, False, T0 + 1)    # a heartbeat
    assert hook.failing(T0 + 1000)


# --------------------------------------------------------------------------
# where it may go
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "", "central.example.com", "ftp://central.example.com/",
    "https://user:pw@central.example.com/", "https://x.example/#a",
    "https://x.example:0/", "https://x.example:99999/", "https://",
    "https://x.example/a b", "https://x.example/\r\nHost: y",
    "http://127.0.0.1/", "https://127.0.0.1/", "https://[::1]/",
    "https://0.0.0.0/", "https://169.254.169.254/", "https://[fe80::1]/",
    "https://224.0.0.1/", "https://[::ffff:127.0.0.1]/",
    "http://203.0.113.9/", "http://192.0.2.9/",
    "https://x.example/" + "a" * 600])
def test_an_address_that_is_not_asked(cfg, url):
    with pytest.raises(outbound.Refused):
        webhooks.Webhook(cfg).set(url, "", "admin")
    assert webhooks.Webhook(cfg).current() is None


@pytest.mark.parametrize("url", [
    "https://central.example.com/hook?key=1", "https://203.0.113.9:8443/",
    "http://10.1.2.3/hook", "http://192.168.1.5:9000/", "http://[fd00::5]/"])
def test_an_address_that_may_be_asked(url):
    assert outbound.check_url(f" {url} ") == url


def test_this_servers_own_address_is_not_asked(monkeypatch):
    monkeypatch.setattr(outbound.addresses, "local_addresses",
                        lambda: ["10.0.0.5"])
    with pytest.raises(outbound.Refused):
        outbound.check_url("http://10.0.0.5:9443/")


@pytest.mark.parametrize("found, url", [
    ("127.0.0.1", "https://x.example/"), ("169.254.1.1", "https://x.example/"),
    ("203.0.113.9", "http://x.example/")])
def test_a_name_is_judged_by_the_address_it_has(monkeypatch, found, url):
    asked = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: asked.append(
        a) or [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (found, a[1]))])
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (
        pytest.fail("it was connected to")))
    with pytest.raises(outbound.Refused):
        outbound.ask("GET", url)
    assert len(asked) == 1


def test_the_address_that_was_judged_is_the_one_that_is_asked(
        monkeypatch, receiver, loopback_ok):
    """The name is not looked up a second time, where it could be another."""
    real, seen = socket.create_connection, []
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, **k: seen
                        .append(host) or [(socket.AF_INET, socket.SOCK_STREAM,
                                           6, "", ("127.0.0.1", port))])

    def connect(address, *a, **k):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        assert address[0] == "127.0.0.1"
        s.settimeout(5)
        s.connect(address)
        return s
    assert real
    monkeypatch.setattr(socket, "create_connection", connect)
    got = outbound.ask("POST", f"http://x.example:{receiver.port}/a?b=1", {},
                       b"{}")
    assert got.status == 200 and seen == ["x.example"]
    assert receiver.got[0][0]["Host"] == f"x.example:{receiver.port}"


def test_a_redirect_is_not_followed(hook, receiver):
    receiver.answer = 302
    receiver.headers = {"Location": receiver.url + "&again"}
    with pytest.raises(settings.SettingsError) as e:
        hook.test()
    assert "302" in e.value.msg["en"] and len(receiver.got) == 1


def test_a_slow_answer_has_one_limit_for_all_of_it(
        hook, receiver, monkeypatch):
    monkeypatch.setattr(webhooks, "TIMEOUT_S", 0.4)
    receiver.drip = 0.1             # never silent, and never done
    t = time.monotonic()
    with pytest.raises(outbound.Failed) as e:
        hook.test()
    assert time.monotonic() - t < 2 and "within" in e.value.msg["en"]


def test_all_addresses_of_a_name_have_one_limit_together(monkeypatch):
    clock, given = [100.0], []
    monkeypatch.setattr(outbound.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, port, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"203.0.113.{i}", port))
        for i in range(1, 9)])

    def connect(address, timeout):
        given.append(timeout)
        clock[0] += min(timeout, 2)
        raise TimeoutError("timed out")
    monkeypatch.setattr(socket, "create_connection", connect)
    with pytest.raises(outbound.Failed):
        outbound.ask("GET", "https://x.example/", timeout=5)
    assert given == [5, 3, 1]


def test_looking_up_the_name_has_that_limit_too(monkeypatch):
    """The DNS server that this one asks may be itself, and down."""
    go = threading.Event()
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *_a, **_k: go.wait(20) and [])
    t = time.monotonic()
    try:
        with pytest.raises(outbound.Failed) as e:
            outbound.ask("GET", "https://x.example/", timeout=0.3)
        assert time.monotonic() - t < 5 and e.value.down
        assert "not found in time" in e.value.msg["en"]
    finally:
        go.set()


def test_nobody_there(hook, receiver):
    receiver.close()
    with pytest.raises(outbound.Failed) as e:
        hook.test()
    assert e.value.down and "does not answer" in e.value.msg["en"]


# --------------------------------------------------------------------------
# the page and the command
# --------------------------------------------------------------------------

def test_an_admin_sets_tries_and_removes_it_on_the_page(
        client, receiver, loopback_ok):
    def do(what, **body):
        return client.post(f"/api/settings/webhook/{what}", json=body,
                           headers=client.h)
    assert client.get("/api/settings/webhook").json()["set"] is False
    assert do("test").status_code == 400
    r = do("set", url=receiver.url)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    assert len(secret) >= 40
    later = client.get("/api/settings/webhook")
    assert later.json()["url"] == receiver.url and secret not in later.text
    assert do("test").json()["ok"] is True
    assert receiver.events[-1]["event"] == "test"
    assert do("secret").json()["secret"] != secret
    assert do("remove").json()["set"] is False
    # Not the secret, nor the part of the address that may be one.
    text = client.get("/api/audit").text
    assert f"127.0.0.1:{receiver.port}" in text
    assert secret not in text and "in-the-url" not in text
    assert all(f"webhook:{w}" in text
               for w in ("set", "test", "secret", "remove"))


def test_the_webhook_is_for_admins_only(viewer_client):
    assert viewer_client.get("/api/settings/webhook").status_code == 403


def test_the_running_service_tells_what_goes_wrong(
        client, receiver, loopback_ok, wait_for):
    """From the poll to the other system, with nothing pretended between."""
    r = client.post("/api/settings/webhook/set", json={"url": receiver.url},
                    headers=client.h)
    assert r.status_code == 200
    dash = client.app.state.dash
    dash._alerts_once(dash._status_once())
    assert dash.store.open_events()
    assert wait_for(lambda: receiver.events)
    assert receiver.events[0]["event"] == "alert.opened"


def test_the_command_does_the_same(deployment, cfg, capsys, receiver,
                                   loopback_ok):
    from smartdns_dash import __main__ as main

    def run(*args):
        code = main.main(["--config", str(deployment.config), "api",
                          "webhook", *args])
        out = capsys.readouterr()
        return code, out.out, out.err
    assert run("show")[:2] == (0, "  no webhook\n")
    code, out, _ = run("set", receiver.url)
    secret, = re.findall(r"^[\w-]{40,}$", out, re.M)
    assert code == 0
    assert systems.kept(cfg.path).get()["webhook"]["secret"] == secret
    assert run("test")[0] == 0 and receiver.events
    code, out, _ = run("show")
    assert code == 0 and receiver.url in out and secret not in out
    assert run("secret")[0] == 0
    assert run("set", "http://203.0.113.9/")[0] == 2
    assert run("remove")[0] == 0 and run("remove")[0] == 2
    store = Store(cfg.history_path)
    text = json.dumps(store.audit_log(50))
    store.close()
    assert secret not in text and "in-the-url" not in text
