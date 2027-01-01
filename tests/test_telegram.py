"""Alerts by Telegram: the grades (alertkinds.py), when somebody is told
(alertrules.py), the words (alerttext.py) and the way there (telegram.py),
together, against a made-up Telegram on this machine.

Time is made up as well: `World.go()` lets it pass, with a look at what is
wrong every 15 seconds, as the service has it, and sends what is due.
"""

from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import zoneinfo
from types import SimpleNamespace

import pytest

from smartdns_dash import (
    alertkinds,
    alertrules,
    alerttext,
    checks,
    outbound,
    systems,
    telegram,
)
from smartdns_dash.settings import SettingsError
from smartdns_dash.store import Store

TEHRAN = zoneinfo.ZoneInfo("Asia/Tehran")
GROUP = "-1001111111111"
# 14:00 there.
T0 = dt.datetime(2026, 8, 3, 14, 0, tzinfo=TEHRAN).timestamp()


def at(text: str, day: int = 0) -> float:
    h, m = map(int, text.split(":"))
    return dt.datetime(2026, 8, 3 + day, h, m, tzinfo=TEHRAN).timestamp()


class World:
    def __init__(self, cfg, api, begin=T0, store=None, **set_):
        self.cfg, self.api, self.now = cfg, api, begin
        cfg.name = "DNS-01"
        self.store = store or Store(cfg.history_path)
        self.tg = telegram.Telegram(cfg, self.store)
        if set_ or not self.tg.current():
            self.tg.set("admin", **{"token": api.token, "chat": GROUP,
                                    **set_})
        self.open: dict[str, dict] = {}
        self.hold = lambda ev: False
        api.clock = lambda: self.now

    def again(self):
        """The service is started again."""
        self.tg.stop()
        self.tg.line.close()
        w = World.__new__(World)
        w.__dict__.update(self.__dict__)
        w.tg = telegram.Telegram(self.cfg, self.store)
        w.tg.tunnel, w.tg.agreed = self.tg.tunnel, self.tg.agreed
        return w

    def down(self, fp="service:sniproxy:down", severity="critical",
             subject="sniproxy", parts=(), seen=""):
        self.open[fp] = {"severity": severity, "subject": subject,
                         "parts": [{"grade": 0, "detail": {"en": "", "fa": ""},
                                    "short": {"en": "", "fa": ""}, **p}
                                   for p in parts], "seen": seen}

    def up(self, fp="service:sniproxy:down"):
        del self.open[fp]

    def look(self):
        for fp, e in self.open.items():
            self.store.open_event(
                fp, fp.split(":")[0], e["severity"], e["subject"],
                {"en": "x", "fa": "x"}, now=self.now, parts=e["parts"],
                seen=e["seen"])
        for ev in self.store.open_events():
            if ev["fingerprint"] not in self.open:
                self.store.close_event(ev["fingerprint"], now=self.now)
        self.tg.note(self.store.open_events(), {}, self.store.event_of,
                     self.now, hold=self.hold)

    def go(self, minutes: float = 0):
        """At least one look and one try."""
        end = self.now + minutes * 60
        while True:
            self.look()
            for _ in range(15):
                if self.tg.due(self.now):
                    self.tg.step(self.now)
                if self.now >= end:
                    return self
                self.now += 1

    @property
    def texts(self):
        return self.api.texts


@pytest.fixture
def world(cfg, telegram_api):
    worlds = []

    def make(**kw):
        worlds.append(World(cfg, telegram_api, **kw))
        return worlds[-1]
    yield make
    for w in worlds:
        w.tg.line.close()
        w.store.close()


# --------------------------------------------------------------------------
# one message
# --------------------------------------------------------------------------

def test_what_is_critical_is_told_at_once_and_aloud(world, telegram_api):
    w = world()
    w.go(1).down()
    w.go()
    assert w.texts == ["🔴 DNS-01 · Critical\nsniproxy is not running\n"
                       "since 14:01 (Tehran)\n#DNS_01"]
    m, = telegram_api.sent
    assert not m["silent"] and m["topic"] is None and m["chat"] == GROUP


def test_every_line_of_a_persian_message_runs_from_the_right(
        world, telegram_api):
    w = world()
    w.tg.set_how({"lang": "fa"})
    w.down()
    w.go()
    *lines, tag = telegram_api.sent[0]["text"].splitlines()
    assert all(line.startswith("\u200f") for line in lines)
    assert tag == "#DNS_01"


def test_in_persian(world):
    w = world()
    w.tg.set_how({"lang": "fa"})
    w.down()
    w.go()
    assert w.texts == [
        "🔴 \u2068DNS-01\u2069 · بحرانی\n"
        "\u2068sniproxy\u2069 در حال اجرا نیست\n"
        "از \u2068۱۴:۰۰\u2069 (تهران)\n#DNS_01"]


def test_when_it_is_over_the_same_message_says_so(world, telegram_api):
    w = world()
    w.down()
    w.go(15).up()
    w.go(1)
    first, reply = telegram_api.sent
    assert w.texts[0] == ("✅ DNS-01 · Over\nsniproxy is not running\n"
                          "from 14:00 to 14:15 (Tehran), 15 minutes\n#DNS_01")
    # An edit makes no sound, and nobody sees it who does not look there.
    assert w.texts[1] == ("✅ DNS-01 · Over after 15 minutes\n"
                          "sniproxy is not running\n#DNS_01")
    assert reply["silent"] and reply["reply"] == first["id"]


def test_a_warning_waits_three_minutes_and_is_silent(world, telegram_api):
    w = world()
    w.down("dnsdist:console", "warning", "dnsdist")
    w.go(2.5)
    assert not w.texts
    w.go(1)
    assert w.texts[0].startswith("🟠 DNS-01 · Warning\n")
    assert telegram_api.sent[0]["silent"]
    w.up("dnsdist:console")
    w.go(1)
    # Its end is an edit, and nothing else.
    assert len(w.texts) == 1 and w.texts[0].startswith("✅")
    w.down("webhook:failing", "warning", "webhook")
    w.go(2)
    w.up("webhook:failing")
    w.go(10)
    assert len(w.texts) == 1        # a short one is not news


def test_a_note_and_never_are_not_told(world):
    w = world()
    w.down("domains:invalid", "info", "domains.txt")
    w.tg.set_how({"grades": {"service_down": 0}})
    w.down()
    w.go(30)
    assert not w.texts
    # The history has them all the same.
    assert len(w.store.open_events()) == 2


def test_the_grade_that_an_admin_has_chosen_counts(world, telegram_api):
    w = world()
    w.tg.set_how({"grades": {"service_down": 2, "console": 3}})
    w.down()
    w.down("dnsdist:console", "warning", "dnsdist")
    w.go()
    assert ["🔴" in t for t in w.texts] == [True]
    w.go(4)
    assert w.texts[1].startswith("🟠") and telegram_api.sent[1]["silent"]
    # The default is not kept as a choice.
    w.tg.set_how({"grades": {"service_down": 3, "console": None}})
    assert w.tg.how()["grades"] == {}


def test_when_it_gets_worse_it_is_told_anew(world, telegram_api):
    w = world()
    disk = {"key": "disk:/", "severity": "warning"}
    w.down("health:server", "warning", "disk", [disk])
    w.go(5)
    w.down("health:server", "critical", "disk",
           [{**disk, "severity": "critical"}])
    w.go(1)
    old, new = telegram_api.sent
    assert "See the newer message." in old["text"]
    assert new["text"].startswith("🔴") and not new["silent"]
    assert new["reply"] == old["id"]
    w.up("health:server")
    w.go(1)
    assert "✅" in new["text"] and "➡️" in old["text"]


def test_two_problems_of_one_check_are_two(world):
    w = world()
    w.down("health:server", "warning", "disk", [
        {"key": "disk:/", "severity": "warning"},
        {"key": "load", "severity": "warning"}])
    w.go(4)
    assert len(w.texts) == 2
    w.down("health:server", "warning", "disk", [
        {"key": "load", "severity": "warning"}])
    w.go(1)
    assert sorted(t[0] for t in w.texts) == ["✅", "🟠"]


def test_the_time_is_in_the_zone_that_was_chosen(world):
    w = world()
    w.down()
    w.tg.set_how({"zone": "Europe/Berlin", "link": "https://dns.example.com"})
    w.go()
    assert w.texts[0].splitlines()[2:] == [
        "since 12:30 (Berlin)", "https://dns.example.com", "#DNS_01"]


def test_another_day_is_named(world):
    w = world(begin=at("23:58"))
    w.down()
    w.go(10).up()
    w.go(1)
    assert "from 23:58 to 2026-08-04 00:08 (Tehran)" in w.texts[0]


@pytest.mark.parametrize("name, tag", [
    ("DNS-01", "#DNS_01"), ("dns 1.example", "#dns_1_example"),
    ("سرور ۱", "#سرور_۱"), ("01", "#server_01"), ("--", "#server_1"),
    ("a#b @c", "#a_b_c")])
def test_the_tag(name, tag):
    assert alerttext.tag(name) == tag


# --------------------------------------------------------------------------
# what may stand in it
# --------------------------------------------------------------------------

NASTY = ("<b>x</b> [a](tg://user?id=1) @someone #tag \u202eevil\u2066 "
         "+98 900 000 00 00 ۰۹۰۰۰۰۰۰۰۰۰ 198.51.100.77 2001:db8::77 "
         "12345678:" "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\nline two\u200b")
FINE_FOR_ALL = "a-user-name"


def _every_kind():
    """(kind, event) for each of them, as the store would give it."""
    def ev(fp, severity="warning", key="", subject=NASTY, seen=""):
        return {"fingerprint": fp, "severity": severity, "subject": subject,
                "started_at": T0, "acked_at": None, "observed": seen,
                "detail_en": NASTY + FINE_FOR_ALL,
                "detail_fa": NASTY + FINE_FOR_ALL,
                "parts": [{"key": key, "severity": severity, "name": {
                    "en": NASTY, "fa": NASTY}, "detail": {
                    "en": FINE_FOR_ALL, "fa": FINE_FOR_ALL}, "short": {
                        "en": NASTY, "fa": NASTY}}] if key else []}
    out = {}
    for fp, kind in alertkinds._EVENTS.items():
        out[kind] = ev(fp)
    for how, kind in alertkinds._SERVICE.items():
        out[kind] = ev(f"service:{NASTY}:{how}")
    out["service_down"] = ev(f"service:{NASTY}:down", "critical")
    out["service_mute"] = ev(f"service:{NASTY}:down", "critical",
                             seen="mute active/running 1")
    for check, parts in alertkinds._PARTS.items():
        for key, kind in parts.items():
            out[kind] = ev(f"health:{check}", key=f"{key or 'x'}:{NASTY}")
    for fp, severity, key, kind in (
            ("health:dns", "critical", "x", "dns_dead"),
            ("health:dns", "warning", "x", "dns_some"),
            ("health:dns", "critical", "spoof", "dns_spoof"),
            ("health:dns", "warning", "spoof", "dns_test_name"),
            ("health:services", "warning", "dnsdist_restart",
             "dnsdist_restart"),
            ("health:services", "info", "dnsdist_restart", "list_restart"),
            ("health:timers", "critical", NASTY, "timer_provider"),
            ("health:timers", "warning", NASTY, "timer"),
            ("health:ping", "critical", NASTY, "ping_bad"),
            ("health:ping", "warning", NASTY, "ping_high"),
            ("health:server", "critical", f"disk:{NASTY}", "full"),
            ("health:kernel:unknown", "info", "unknown", "not_known"),
            ("games:red", "critical", NASTY, "game_pinned"),
            ("games:red", "warning", NASTY, "game_red"),
            (f"stale:{NASTY}", "warning", "", "old_config"),
            ("tls:certificate", "warning", "certificate", "certificate"),
            (f"api:{NASTY}", "warning", "x", "tokens"),
            (f"something:{NASTY}", "warning", "", "other")):
        out[kind] = ev(fp, severity, key)
    return out


def test_every_kind_is_reached():
    """So that the next test leaves none out."""
    assert set(_every_kind()) == set(alertkinds.KINDS)


def test_no_event_of_the_program_is_without_a_kind():
    """Each fingerprint that stands in the code, and each health check."""
    here = pathlib.Path(alertkinds.__file__).parent
    found = set()
    for p in here.glob("*.py"):
        found |= set(re.findall(
            r'(?:fingerprint=|Finding\(\s*)f?"([a-z]+:[^"]*)"',
            p.read_text(encoding="utf-8")))
    assert {"net:tunnel", "dnsdist:dns", "usage:unusual"} <= found
    found |= {f"health:{c.id}" for c in checks.CHECKS}
    wrong = {f for f in found if alertkinds.kind_of(
        f.replace("{", "").replace("}", "")) == "other"
        and not f.startswith("health:{")}       # each check, just above
    # Information, never a problem: it opens no event.
    assert wrong <= {"health:references"}


@pytest.mark.parametrize("kind", alertkinds.KINDS)
@pytest.mark.parametrize("lang", ["en", "fa"])
@pytest.mark.parametrize("over", [False, True])
def test_no_message_says_who_or_where(kind, lang, over):
    """For each kind of event, with hostile text wherever a name can be."""
    ev = _every_kind()[kind]
    said = dict.fromkeys(alertkinds.KINDS, 3)
    alert, = alertkinds.alerts_of([ev], said, {
        ev["fingerprint"]: {"en": NASTY, "fa": NASTY}})
    assert alert.kind == kind
    rules = alertrules.Rules(alertrules.new())
    how = {"delay_s": 0, "quiet": {"on": False}, "zone": "Asia/Tehran"}
    rules.look([alert], how, T0 + 60)
    if over:
        rules.look([], how, T0 + 120)
    m = next(iter(rules.st["msgs"].values()))
    text = alerttext.text_of(m, alerttext.Who(NASTY, lang))
    body, _, tag = text.rpartition("\n")
    for bad in (FINE_FOR_ALL, "198.51", "db8", "900", "۹۰۰", "AbCdEf", "@",
                "<", ">", "#", "tg://", "\u202e", "\u2066", "\u200b"):
        assert bad not in body, bad
    assert re.fullmatch(r"#\w+", tag) and len(text.splitlines()) <= 5
    assert body.count("\u2068") == body.count("\u2069")
    assert len(text) < 500


def test_what_is_fine_stays():
    for text in ("sniproxy-extra.service", "Call of Duty", "کلش آو کلنز",
                 "می‌شود", "203 ms", "until 2027-01-15", "443", "v1.18.0",
                 "eu.example.com", "3 of 40"):
        assert alertkinds.clean(text) == text


@pytest.mark.parametrize("text", [
    "10.0.0.5", "at 1.2.3.4", "::1", "fe80::1", "0900 000 00 00",
    "۰۹۰۰۰۰۰۰۰۰۰", "1234567:" + "A" * 35, "sd1_0a1b2c3d_" + "x" * 30])
def test_what_looks_like_an_address_a_number_or_a_secret(text):
    said = alertkinds.clean(text)
    assert "…" in said and not set(said) & set("23456789x۹")


def test_the_tunnel_is_one_alert():
    """The hourly look at the exit address finds the same, later."""
    parts = [{"key": k, "severity": "warning", "grade": 0,
              "detail": {"en": "", "fa": ""}, "short": {"en": "", "fa": ""}}
             for k in ("tunnel", "changed")]
    exit_ = {"fingerprint": "health:exit", "severity": "warning",
             "subject": "exit", "started_at": T0, "parts": parts}
    way = {"fingerprint": "net:tunnel", "severity": "critical",
           "subject": "tunnel", "started_at": T0, "parts": []}
    assert [a.key for a in alertkinds.alerts_of([exit_], {})] == [
        "health:exit/tunnel", "health:exit/changed"]
    assert [a.key for a in alertkinds.alerts_of([exit_, way], {})] == [
        "health:exit/changed", "net:tunnel"]


def test_the_grades_that_were_asked_for():
    """The three grades of the request, by the kinds that they are."""
    of = {k: v.grade for k, v in alertkinds.KINDS.items()}
    assert all(of[k] == 3 for k in (
        "service_down", "service_mute", "dns_dead", "games_all",
        "game_pinned", "tunnel", "neighbour_down", "neighbour_way"))
    assert all(of[k] == 2 for k in (
        "failures", "ping_bad", "game_test", "game_red", "unusual", "disk"))
    assert of["list_restart"] == of["ping_high"] == 1
    assert {k.group for k in alertkinds.KINDS.values()} == set(
        alertkinds.GROUPS)


# --------------------------------------------------------------------------
# not a nuisance
# --------------------------------------------------------------------------

def many(w, n, severity="critical", first=0):
    for i in range(first, first + n):
        w.down(f"service:unit-{i}:down", severity, f"unit-{i}")


def test_more_than_four_at_once_are_one_message(world, telegram_api):
    w = world()
    many(w, 5)
    w.go()
    m, = telegram_api.sent
    assert m["text"].splitlines()[0] == "🔴 DNS-01 · 5 problems"
    assert "🔴 unit-3 is not running (14:00)" in m["text"]
    many(w, 3, first=5)
    w.go(0.5)
    assert len(telegram_api.sent) == 1 and "8 problems" in m["text"]
    for i in range(7):
        w.up(f"service:unit-{i}:down")
    w.go(2)
    assert m["text"].count("✅") == 7 and m["text"].startswith("🔴")
    w.up("service:unit-7:down")
    w.go(2)
    assert m["text"].startswith("✅ DNS-01 · Over")


def test_four_are_four(world):
    w = world()
    many(w, 4)
    w.go()
    assert len(w.texts) == 4


def test_a_critical_one_is_heard_though_a_silent_list_is_there(
        world, telegram_api):
    w = world()
    w.down("health:unbound", "warning", "unbound", [
        {"key": f"k{i}", "severity": "warning"} for i in range(6)])
    w.go(3.2)
    assert [m["silent"] for m in telegram_api.sent] == [True]
    w.down()
    w.go(0.3)
    assert [m["silent"] for m in telegram_api.sent] == [True, False]


def test_a_very_long_list_fits(world, telegram_api):
    w = world()
    many(w, 190)
    w.go()
    m, = telegram_api.sent
    assert "and 165 more" in m["text"] and len(m["text"]) < 4096


def test_reminders_every_half_hour_three_times(world, telegram_api):
    w = world()
    w.down()
    w.go(200)
    assert len(w.texts) == 4
    first, *rest = telegram_api.sent
    assert [round((m["at"] - T0) / 60) for m in rest] == [30, 60, 90]
    assert all(not m["silent"] and m["reply"] == first["id"]
               and "still not over" in m["text"] for m in rest)


def test_none_for_a_warning_or_once_somebody_has_seen_it(world):
    w = world()
    w.down("dnsdist:console", "warning", "dnsdist")
    w.down()
    w.go(5)
    w.store.ack_event(next(e["id"] for e in w.store.open_events()
                           if e["fingerprint"] == "service:sniproxy:down"))
    w.go(120)
    assert len(w.texts) == 2


def test_quiet_hours_over_midnight(world, telegram_api):
    w = world(begin=at("22:50"))
    w.tg.set_how({"quiet": {"on": True, "from": "23:00", "to": "07:00"}})
    w.go(15)
    w.down("dnsdist:console", "warning", "dnsdist")
    w.down("health:unbound", "warning", "unbound",
           [{"key": "x", "severity": "warning"}])
    w.down("webhook:failing", "warning", "webhook")
    w.go(60)
    assert not w.texts
    # Critical is told at any hour.
    w.down()
    w.go(1).up()
    w.go(1)
    assert len(w.texts) == 2
    w.up("webhook:failing")
    w.go((at("06:59", 1) - w.now) / 60)
    assert len(w.texts) == 2
    w.go(2)
    summary = telegram_api.sent[-1]
    assert len(w.texts) == 3 and summary["silent"]
    assert "Still wrong after the quiet hours:" in summary["text"]
    assert "console" in summary["text"] and "unbound" in summary["text"]
    assert "webhook" not in summary["text"]


def test_the_quiet_hours_are_of_the_zone(world):
    """Changed in the middle of them: 23:30 in Tehran is 22:00 in Berlin."""
    w = world(begin=at("23:30"))
    w.tg.set_how({"quiet": {"on": True, "from": "23:00", "to": "07:00"}})
    w.down("dnsdist:console", "warning", "dnsdist")
    w.go(10)
    assert not w.texts
    w.tg.set_how({"zone": "Europe/Berlin"})
    w.go(1)
    assert len(w.texts) == 1 and "(Berlin)" in w.texts[0]


@pytest.mark.parametrize("when, quiet", [
    ("22:59", False), ("23:00", True), ("03:00", True), ("06:59", True),
    ("07:00", False)])
def test_their_limits(when, quiet):
    q = {"on": True, "from": "23:00", "to": "07:00"}
    assert alertrules.quiet_now(q, "Asia/Tehran", at(when)) is quiet
    q = {"on": True, "from": "07:00", "to": "23:00"}
    assert alertrules.quiet_now(q, "Asia/Tehran", at(when)) is not quiet


@pytest.mark.parametrize("when, quiet", [
    ("23:14", False), ("23:15", True), ("06:44", True), ("06:45", False)])
def test_their_limits_to_the_minute(when, quiet):
    q = {"on": True, "from": "23:15", "to": "06:45"}
    assert alertrules.quiet_now(q, "Asia/Tehran", at(when)) is quiet


def test_not_more_than_two_hundred_wait():
    rules = alertrules.Rules(alertrules.new())
    how = {"delay_s": 0, "quiet": {"on": False}, "zone": "Asia/Tehran"}
    here = []
    for n in range(alertrules.MOST + 30):
        what = {"en": f"unit{n}", "fa": f"unit{n}"}
        here.append(alertkinds.Alert(f"service:unit{n}:down", "service_down",
                                     "services", 3, what, T0 + 61 * n))
        rules.look(here, how, T0 + 61 * n, away=True)
    assert len(rules.st["msgs"]) == alertrules.MOST


def test_what_comes_and_goes_is_one_message(world, telegram_api):
    w = world()
    for _ in range(6):
        w.down()
        w.go(3).up()
        w.go(3)
    first = telegram_api.sent[0]
    assert "comes and goes: 6 times since 14:00" in first["text"]
    # Aloud: the first two times. The third is only counted.
    assert sum(not m["silent"] for m in telegram_api.sent) == 2
    assert first["text"].startswith("🔴")      # it may come again
    w.go(10)
    assert first["text"].startswith("✅") and "6 times" in first["text"]
    assert len(telegram_api.sent) <= 5


def test_a_short_warning_is_told_when_it_comes_a_third_time(world):
    w = world()
    for i in range(3):
        w.down("dnsdist:console", "warning", "dnsdist")
        w.go(1)
        assert len(w.texts) == (i == 2)
        w.up("dnsdist:console")
        w.go(5)
    assert "3 times since 14:00" in w.texts[0]


def test_after_an_hour_it_is_another_one(world):
    w = world()
    w.down()
    w.go(2).up()
    w.go(70)
    w.down()
    w.go(1)
    assert w.texts[0].startswith("✅") and w.texts[-1].startswith("🔴")
    assert "times" not in w.texts[-1]


def test_nothing_is_told_that_planned_work_holds(world):
    w = world()
    w.hold = lambda ev: True
    w.down()
    w.go(5)
    assert not w.texts
    w.hold = lambda ev: False
    w.go(1)
    assert len(w.texts) == 1


def test_a_restart_tells_nothing_twice(world, telegram_api):
    w = world()
    w.down()
    w.down("dnsdist:console", "warning", "dnsdist")
    w.go(5)
    w = w.again()
    w.go(5)
    assert len(w.texts) == 2
    w.up()
    w.go(1)
    w = w.again()
    w.go(5)
    assert len(w.texts) == 3 and w.texts[0].startswith("✅")
    assert not w.tg.line._conn or w.tg.line.close() is None


# --------------------------------------------------------------------------
# where it goes
# --------------------------------------------------------------------------

def test_which_place_wins():
    rec = {"chat": "-1", "topic": 2, "critical": 9, "kinds": {
        "games": {"chat": "", "topic": 4}, "usage": {"chat": "-5",
                                                     "topic": 0}}}
    place = telegram.place_of
    assert place(rec, 3, "games") == ("-1", 9)     # all that is critical
    assert place(rec, 2, "games") == ("-1", 4)     # its own
    assert place(rec, 2, "usage") == ("-5", 0)     # its own group
    assert place(rec, 2, "server") == ("-1", 2)    # the default topic
    rec.update(topic=0, critical=0)
    assert place(rec, 3, "games") == ("-1", 4)
    assert place(rec, 3, "server") == ("-1", 0)


def test_kinds_go_to_their_topics(world, telegram_api):
    w = world(topic="2", kinds={"services": {"topic": "3"}}, critical="۹")
    w.down("dnsdist:console", "warning", "dnsdist")
    w.down("webhook:failing", "warning", "webhook")
    w.down()
    w.go(4)
    assert [m["topic"] for m in telegram_api.sent] == [9, 3, 2]


def test_a_topic_that_is_gone(world, telegram_api):
    w = world(topic="77")
    w.down()
    w.go(1)
    assert [m["topic"] for m in telegram_api.sent] == [None]
    assert w.tg.health()["gone"] == 1
    # Not asked for again each time.
    asked = len(telegram_api.asked)
    w.down("service:unbound:down", subject="unbound")
    w.go(1)
    assert len(telegram_api.asked) == asked + 1
    # It is there again, and the test has shown it.
    telegram_api.groups[GROUP]["topics"].add(77)
    assert w.tg.test()[0]["ok"]
    assert w.tg.health()["gone"] == 0


def test_the_group_has_another_id_now(world, telegram_api):
    telegram_api.groups[GROUP]["moved"] = "-1002222222222"
    w = world()
    w.down()
    w.go(1)
    h = w.tg.health()
    assert h["moved"] == {GROUP: "-1002222222222"} and h["waiting"] == 1
    assert w.tg.current()["chat"] == GROUP          # an admin does it
    telegram_api.groups["-1002222222222"] = {"topics": set()}
    w.tg.set("admin", chat="-1002222222222")
    w.go(1)
    assert len(w.texts) == 1 and not w.tg.health()["moved"]


@pytest.mark.parametrize("group, token, why", [
    ({"kicked": True}, None, "chat"), ({"mute": True}, None, "write"),
    (None, None, "chat"), ({}, "987654321:" + "wrong" * 7, "token"),
    ({"topics": set()}, None, "topic")])
def test_the_test_says_what_is_wrong(world, telegram_api, group, token, why):
    w = world(topic="5", **({"token": token} if token else {}))
    if group is None:
        telegram_api.groups.clear()
    else:
        telegram_api.groups[GROUP].update(group)
    row, = w.tg.test()
    assert not row["ok"] and row["why"] == telegram.WHY[why]


def test_the_test_writes_to_every_place(world, telegram_api):
    telegram_api.groups["-1003"] = {"topics": set()}
    w = world(topic="2", critical="9", kinds={
        "games": {"topic": "4"}, "usage": {"topic": "4"},
        "server": {"topic": "66"}, "network": {"chat": "-1003"}})
    rows = w.tg.test()
    assert [(r["chat"], r["topic"], r["ok"]) for r in rows] == [
        (GROUP, 2, True), (GROUP, 9, True), ("-1003", 0, True),
        (GROUP, 4, True), (GROUP, 66, False)]
    assert "For: Games, Unusual use" in w.texts[3]
    assert "For: everything critical" in w.texts[1]


# --------------------------------------------------------------------------
# when Telegram says no, or nothing
# --------------------------------------------------------------------------

@pytest.mark.parametrize("no", [
    (401, "Unauthorized"), (403, "Forbidden: bot is not a member"),
    (400, "Bad Request: chat not found")])
def test_refused_waits_and_is_tried_again_ever_later(world, telegram_api,
                                                     no):
    w = world()
    telegram_api.next = [no] * 100
    w.down()
    w.go(60)
    assert 3 <= len(telegram_api.asked) <= 6
    assert w.tg.health()["waiting"] >= 1 and w.tg.health()["refused"]
    telegram_api.next = []
    w.tg.set("admin", on=True)                  # somebody looks at it
    w.go(1)
    assert w.texts[0].startswith("🔴") and w.tg.health()["why"] is None


def test_too_many_requests(world, telegram_api):
    w = world()
    telegram_api.next = [(429, "Too Many Requests: retry after 40",
                          {"retry_after": 40})]
    w.down()
    w.go(0.6)
    assert not w.texts and len(telegram_api.asked) == 1
    w.go(0.5)
    assert len(w.texts) == 1 and len(telegram_api.asked) == 2


@pytest.mark.parametrize("bad", [500, "cut"])
def test_an_error_or_a_cut_line_is_tried_again(world, telegram_api, bad):
    w = world()
    telegram_api.next = [bad]
    w.down()
    w.go(1)
    # "cut": it had arrived, and nobody can know. Lost would be worse.
    assert len(w.texts) == (2 if bad == "cut" else 1)
    assert w.tg.health()["since"] is None


def test_an_answer_that_comes_too_late_makes_no_second_message(
        world, telegram_api, monkeypatch):
    monkeypatch.setattr(telegram, "ANSWER_S", 0.3)
    w = world()
    telegram_api.next = ["late"]
    w.down()
    w.go(5)
    assert len(w.texts) == 1
    # Which one it is is not known, so its end is a message of its own.
    w.up()
    w.go(1)
    assert len(w.texts) == 2 and w.texts[1].startswith("✅")


def test_no_answer_and_then_nobody_for_long(world, telegram_api, monkeypatch):
    """Whether it arrived cannot be told: then it is said again."""
    monkeypatch.setattr(telegram, "ANSWER_S", 0.3)
    w = world()
    telegram_api.next = ["late"]
    w.down()
    w.go()
    telegram_api.up = False
    w.go(10)
    telegram_api.up = True
    w.go(11)
    assert len(w.texts) == 2


def test_a_stop_in_the_middle_of_a_message(world, telegram_api, monkeypatch):
    """It was on its way: it counts as sent, also for the next start."""
    w = world()
    w.down()
    w.look()

    def dies(token, method, body, sent=lambda: None):
        sent()
        raise SystemExit
    with monkeypatch.context() as m:
        m.setattr(w.tg.line, "call", dies)
        with pytest.raises(SystemExit):
            w.tg.step(w.now)
    w = w.again()
    w.go(5)
    assert not w.texts
    w.up()
    w.go(1)
    assert [t[0] for t in w.texts] == ["✅"]


def test_a_message_that_was_deleted_is_written_again(world, telegram_api):
    w = world()
    w.down()
    w.go(1)
    telegram_api.sent[0]["deleted"] = True
    w.up()
    w.go(1)
    assert telegram_api.sent[-1]["text"].startswith("✅")
    assert any("from 14:00 to 14:01" in m["text"]
               for m in telegram_api.sent[1:])


def test_a_connection_that_was_closed_meanwhile_is_no_trouble(
        world, telegram_api):
    w = world()
    w.down()
    w.go()
    w.tg.line._conn.sock.shutdown(2)
    w.down("service:unbound:down", subject="unbound")
    w.go()
    assert len(w.texts) == 2 and w.tg.health()["since"] is None


# --------------------------------------------------------------------------
# an outage
# --------------------------------------------------------------------------

def outage(w, minutes, **more):
    """The tunnel is down, and the dashboard knows it."""
    w.api.up = False
    begin = w.now
    w.tg.tunnel = lambda since, now: (begin, None if not w.api.up else end[0])
    end = [None]
    w.down("net:tunnel", subject="tunnel")
    w.go(minutes)
    w.api.up, end[0] = True, w.now
    w.up("net:tunnel")
    w.tg.hurry()


def test_twenty_minutes_with_thirty_events_are_one_message(
        world, telegram_api):
    w = world()
    w.go(5)
    w.api.up = False
    begin = w.now
    w.tg.tunnel = lambda since, now: (begin, None)
    w.down("net:tunnel", subject="tunnel")
    for i in range(30):
        w.down(f"service:unit-{i}:down", subject=f"unit-{i}")
        w.go(0.5)
        if i % 3:
            w.up(f"service:unit-{i}:down")
    w.go(5)
    assert not w.texts
    assert w.tg.health()["waiting"] and w.tg.health()["why"]
    w.up("net:tunnel")
    w.api.up, end = True, w.now
    w.tg.tunnel = lambda since, now: (begin, end)
    w.go(11)
    assert len(w.texts) == 1, w.texts
    text = w.texts[0]
    assert text.startswith("🔴 DNS-01 · Open again\nThe tunnel was down:\n"
                           "from 14:05 to 14:25 (Tehran), 20 minutes\n"
                           "Still open:\n")
    assert text.count("🔴 unit-") == 10 and text.count("· unit-") == 10
    assert "and 10 more" in text and not telegram_api.sent[0]["silent"]
    # What is still open there is edited like in any other message.
    for i in range(0, 30, 3):
        w.up(f"service:unit-{i}:down")
    w.go(2)
    assert text != w.texts[0] and w.texts[0].startswith("✅")
    assert "What was open:" in w.texts[0]


def test_the_growing_pauses(world, telegram_api):
    w = world()
    tried = []
    real = w.tg._lost
    w.tg._lost = lambda st, why, now: (tried.append(now), real(st, why, now))
    outage(w, 60)
    assert 8 <= len(tried) <= 12
    assert tried[-1] - tried[-2] <= 602 and tried[1] - tried[0] <= 12


def test_a_restart_in_the_middle(world, telegram_api):
    w = world()
    w.go(1).down("dnsdist:console", "warning", "dnsdist")
    w.go(5)
    begin = w.now
    w.api.up = False
    w.tg.tunnel = lambda since, now: (begin, None if not w.api.up else w.end)
    w.down("net:tunnel", subject="tunnel")
    w.down()
    w.go(10)
    w = w.again()
    w.down("service:unbound:down", subject="unbound")
    w.go(10)
    w.up("net:tunnel")
    w.up()
    w.end, w.api.up = w.now, True
    w.go(11)
    assert len(w.texts) == 2
    assert "from 14:06 to 14:26" in w.texts[1]
    assert "🔴 unbound" in w.texts[1] and "· sniproxy" in w.texts[1]
    assert "console" not in w.texts[1]          # that was told before


def test_only_telegram_was_down(world, telegram_api):
    w = world()
    telegram_api.up = False
    w.down()
    w.down("service:unbound:down", subject="unbound")
    w.go(10)
    telegram_api.up = True
    w.go(10)
    assert len(w.texts) == 1
    assert "Telegram could not be reached:" in w.texts[0]
    telegram_api.up = False
    w.down("service:dnsdist:down", subject="dnsdist")
    w.go(5)
    telegram_api.up = True
    w.go(10)
    # One that waited is just sent.
    assert len(w.texts) == 2 and w.texts[1].startswith("🔴 DNS-01 · Crit")


def test_a_day_later_it_is_not_news(world):
    w = world()
    w.api.up = False
    w.down()
    w.go(1).up()
    w.go(1)
    w.now += 86400
    w.go(1)
    assert w.tg.health()["waiting"] == 0


def test_a_tunnel_that_comes_and_goes_is_counted(world, telegram_api):
    w = world()
    for _ in range(5):
        outage(w, 3)
        w.go(6)
    assert len(w.texts) == 2
    assert "comes and goes: 5 times since 14:00, the last time from" in (
        w.texts[1])


def test_what_is_critical_is_heard_also_when_the_tunnel_flaps(
        world, telegram_api):
    w = world()
    for _ in range(4):
        outage(w, 3)
        w.go(6)
    assert len(w.texts) == 2
    w.down()                            # first looked at in the outage
    outage(w, 3)
    w.go(1)
    assert len(w.texts) == 3 and "sniproxy" in w.texts[2]
    assert not telegram_api.sent[2]["silent"]


def test_what_may_be_left_over_from_it_is_told_only_if_it_stays(
        world, telegram_api):
    w = world()
    w.go(1).api.up = False
    w.down("health:sniproxy", "critical", "sniproxy")
    w.down("service:unbound:down", subject="unbound")
    w.go(5)
    assert w.tg.health()["waiting"] == 2
    w.hold = lambda ev: ev["fingerprint"] == "health:sniproxy"
    begin, end = w.now - 300, w.now + 600
    w.tg.tunnel = lambda since, now: (begin, end)
    w.go(10).api.up = True
    w.tg.hurry()
    w.go(1)
    text, = w.texts
    assert "unbound" in text and "destinations" not in text.lower()
    assert "sniproxy" not in text
    w.hold = lambda ev: False
    w.go(5)
    assert len(w.texts) == 2


def test_the_neighbour_has_told_it(world, telegram_api):
    w = world()
    w.tg.agreed = lambda begin, end, last: {"told": True, "also": ""}
    outage(w, 10)
    w.go(5)
    assert not w.texts
    # What else is open is this server's to tell.
    w.now += 7200
    w.go(1).down()
    outage(w, 10)
    w.go(5)
    assert len(w.texts) >= 1 and "tunnel" not in w.texts[-1]


def test_it_waits_for_the_neighbour_but_not_for_ever(world):
    w = world()
    asked = []

    def agreed(begin, end, last):
        asked.append(last)
        return {"told": False, "also": "DNS-02"} if last else None
    w.tg.agreed = agreed
    outage(w, 5)
    w.go(12)
    assert asked[-1] and 10 <= len(asked) <= 17
    assert "The tunnel was down, for DNS-02 as well:" in w.texts[0]


# --------------------------------------------------------------------------
# several dashboards, one group
# --------------------------------------------------------------------------

def test_four_dashboards_write_into_one_group(cfg, telegram_api, tmp_path):
    """Telegram takes about twenty a minute, from all of them together."""
    telegram_api.a_minute = 20
    worlds = []
    for i in range(4):
        w = World(cfg, telegram_api, store=Store(str(tmp_path / f"{i}.db")))
        worlds.append(w)
        for n in range(4):
            w.down(f"service:unit-{n}:down", subject=f"unit-{n}")
    now = [T0]
    telegram_api.clock = lambda: now[0]
    for second in range(600):
        for w in worlds:
            w.now = now[0]
            if second == 120:
                w.open.clear()
            if second % 15 == 0:
                w.look()
            if w.tg.due(now[0]):
                w.tg.step(now[0])
        now[0] += 1
    # 16 that something is wrong, 16 edits that it is over, 16 replies.
    assert len(telegram_api.sent) == 32
    assert all(m["text"].startswith("✅") for m in telegram_api.sent)
    refused = len(telegram_api.asked) - 48
    assert refused <= 4
    for w in worlds:
        w.tg.line.close()
        w.store.close()


def test_only_these_three_are_ever_called(world, telegram_api):
    w = world()
    w.down()
    w.go(1)
    outage(w, 5)
    w.go(3).up()
    w.go(5)
    w.tg.test()
    assert {m for m, _ in telegram_api.asked} == {
        "getMe", "sendMessage", "editMessageText"}
    src = pathlib.Path(telegram.__file__).read_text(encoding="utf-8")
    called = set(re.findall(r'"((?:get|set|send|edit|delete)[A-Z]\w+)"', src))
    assert called == {"getMe", "sendMessage", "editMessageText"}


def test_nothing_happens_and_nothing_is_asked(world, telegram_api):
    w = world()
    w.go(120)
    assert not telegram_api.asked


# --------------------------------------------------------------------------
# what is set, and what was set before
# --------------------------------------------------------------------------

def test_what_cannot_be_set(world):
    w = world()
    for bad in ({"token": "x"}, {"token": f"{'1' * 9}:short"},
                {"chat": "group"}, {"chat": "t.me/x"}, {"topic": "a"},
                {"topic": "-1"}, {"kinds": {"else": {"topic": "1"}}},
                {"kinds": {"games": {"chat": "x"}}}):
        with pytest.raises(SettingsError) as e:
            w.tg.set("admin", **bad)
        assert w.api.token not in str(e.value.msg)
    for bad in ({"lang": "de"}, {"zone": "Mars/One"}, {"zone": "../etc"},
                {"link": "ftp://x"}, {"link": "https://a:b@c"},
                {"quiet": {"on": True, "from": "24:00"}},
                {"quiet": {"on": True, "from": "07:00", "to": "07:00"}},
                {"grades": {"service_down": 4}}, {"grades": {"no": 1}}):
        with pytest.raises(SettingsError):
            w.tg.set_how(bad)
    # The general topic is not named to Telegram: it knows no number 1.
    assert w.tg.set("admin", topic="1")["topic"] == 0


def test_another_group_is_told_what_is_open(world, telegram_api):
    telegram_api.groups["-1004"] = {"topics": set()}
    w = world()
    w.down()
    w.go(1)
    w.tg.set("admin", chat="-1004")
    w.go(1)
    assert [m["chat"] for m in telegram_api.sent] == [GROUP, "-1004"]


def test_the_old_keys_are_taken_over_once(cfg, telegram_api):
    cfg.alerts_telegram_token, cfg.alerts_telegram_chat = (
        telegram_api.token, GROUP)
    store = Store(cfg.history_path)
    tg = telegram.Telegram(cfg, store)
    assert tg.take_over() and not tg.take_over()
    rec = tg.current()
    assert rec["on"] and rec["chat"] == GROUP and rec["topic"] == 0
    # What the version before has told is not told again; its end is.
    w = World(cfg, telegram_api, store=store)
    w.down()
    w.down("dnsdist:console", "warning", "dnsdist")
    w.store.open_event("service:sniproxy:down", "service", "critical",
                       "sniproxy", {}, now=T0 - 600)
    w.store.mark_notified(w.store.open_events()[0]["id"])
    w.go(5)
    assert len(w.texts) == 1 and "console" in w.texts[0]
    w.up()
    w.go(1)
    assert len(w.texts) == 2
    assert w.texts[1].startswith("✅ DNS-01 · Over\nsniproxy is not running")
    # Removed here is removed, though the keys are still there.
    w.tg.remove()
    assert not telegram.Telegram(cfg, store).take_over()
    store.close()


def test_only_critical_was_told_before(cfg):
    cfg.alerts_telegram_token = "123456789:" + "old_token_" * 4
    cfg.alerts_telegram_chat, cfg.alerts_min_severity = GROUP, "critical"
    tg = telegram.Telegram(cfg)
    assert tg.take_over()
    grades = tg.how()["grades"]
    assert grades["failures"] == 1 and "service_down" not in grades


def test_nothing_is_taken_over_from_nonsense(cfg):
    for token, chat in (("", GROUP), ("x", GROUP), ("1" * 40, "")):
        cfg.alerts_telegram_token, cfg.alerts_telegram_chat = token, chat
        assert not telegram.Telegram(cfg).take_over()


def test_an_older_version_keeps_what_it_does_not_know(world, cfg):
    w = world()
    w.tg.set_how({"zone": "Europe/Berlin"})
    raw = json.loads(pathlib.Path(systems.path_of(cfg.path)).read_text(
        encoding="utf-8"))
    assert {"telegram", "alerting", "neighbour"} <= set(raw)
    # 1.17.1: its empty() has none of them, and it writes what it has read.
    from smartdns_dash.keptfile import KeptFile
    old = KeptFile(systems.path_of(cfg.path), lambda: {
        "tokens": [], "webhook": None, "references": [], "names": None})
    with old.changing() as d:
        d["references"] = []
    again = telegram.Telegram(cfg)
    assert again.current()["chat"] == GROUP
    assert again.how()["zone"] == "Europe/Berlin"


def test_without_a_history_it_says_that_it_would_be_blind(cfg):
    cfg.history_enabled = False
    with pytest.raises(SettingsError) as e:
        telegram.Telegram(cfg).set("admin", token="123456789:" + "ab_" * 12,
                                   chat=GROUP)
    assert "history" in e.value.msg["en"]


# --------------------------------------------------------------------------
# the token
# --------------------------------------------------------------------------

def test_the_token_is_nowhere(world, telegram_api, capfd, monkeypatch):
    monkeypatch.setattr(telegram, "ANSWER_S", 0.3)
    w = world(topic="77")
    secret = telegram_api.token.partition(":")[2]
    said = []
    for how in ([500], ["cut"], ["late"], [(401, f"no {secret}")], [],
                [(400, f"Bad Request: {secret}")]):
        telegram_api.next = list(how)
        w.down(f"service:u{len(said)}:down", subject=f"u{len(said)}")
        w.go(2)
        said.append(json.dumps([w.tg.view(), w.tg.health()]))
        telegram_api.next = list(how)
        said.append(json.dumps(w.tg.test()))
        w.tg.set("admin", on=True)
    telegram_api.up = False
    w.go(1)
    said.append(json.dumps(w.tg.test()))
    out = capfd.readouterr()
    for text in (*said, out.out, out.err, str(w.store.get_meta(
            telegram.KEY))):
        assert secret not in text
    assert out.out.count("telegram:") >= 3


# --------------------------------------------------------------------------
# what it costs the tunnel
# --------------------------------------------------------------------------

def test_a_day_with_very_many_warnings_stays_cheap(world, telegram_api):
    """A new connection is the dear part. After a number of them warnings
    go together; what is critical does not wait, and takes them along."""
    w, opened = world(), []
    real = w.tg.line.connect

    def connect():
        opened.append(w.now)
        return real()
    w.tg.line.connect = connect

    def let(minutes):
        """World.go(), and the line knows of the time that passes."""
        for _ in range(minutes):
            w.go(1)
            w.tg.line._used -= 60
            w.tg.line.idle()
    for n in range(30):
        fp = f"service:unit{n}:unknown"
        w.down(fp, "warning", f"unit{n}")
        let(6)
        w.up(fp)
        let(6)
    assert telegram.LINES <= len(opened) <= telegram.LINES + 4
    late = opened[telegram.LINES:]
    assert all(b - a >= telegram.TOGETHER_S
               for a, b in zip(late, late[1:], strict=False))
    w.down("service:unitx:unknown", "warning", "unitx")
    let(5)
    assert not any("unitx" in t for t in w.texts)
    assert "once an hour" in w.tg.health()["why"]["en"]
    w.down()
    w.go()
    assert any(t.startswith("🔴") and "sniproxy" in t for t in w.texts)
    assert any("unitx" in t for t in w.texts), "it goes along"
    let(70)
    assert not [t for t in w.texts if "🟠" in t and "unitx" not in t]
    # The next day it is as before.
    w.now += 86400
    w.down("service:unity:unknown", "warning", "unity")
    let(5)
    assert any("unity" in t for t in w.texts)


# --------------------------------------------------------------------------
# the encrypted line
# --------------------------------------------------------------------------

@pytest.fixture
def encrypted(telegram_api, tmp_path, monkeypatch):
    """The made-up Telegram with a certificate; `trust` is the one that the
    dashboard believes. What goes over the line is in `raw`."""
    def pair(name):
        key, crt = tmp_path / f"{name}.key", tmp_path / f"{name}.crt"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(crt), "-days", "2", "-subj",
             "/CN=made-up", "-addext",
             f"subjectAltName=DNS:{telegram.API_HOST}"],
            check=True, capture_output=True)
        return crt, key
    crt, key = pair("own")
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(crt, key)
    out = SimpleNamespace(raw=[], resumed=[], other=pair("other")[0],
                          trust=crt)
    real = telegram.Line.connect

    def connect(line):
        """Through a relay that keeps what passes."""
        far = real(line)
        near, mine = socket.socketpair()

        def pump(a, b):
            try:
                while data := a.recv(65536):
                    out.raw.append(data)
                    b.sendall(data)
            except OSError:
                pass
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        for a, b in ((mine, far), (far, mine)):
            threading.Thread(target=pump, args=(a, b), daemon=True).start()
        return near

    def wrap(line, sock):
        line._ctx = line._ctx or ssl.create_default_context(
            cafile=str(out.trust))
        tls = line._ctx.wrap_socket(sock, server_hostname=telegram.API_HOST,
                                    session=line._session)
        out.resumed.append(tls.session_reused)
        return tls
    monkeypatch.setattr(telegram.Line, "connect", connect)
    monkeypatch.setattr(telegram.Line, "wrap", wrap)
    handler = telegram_api.server.RequestHandlerClass
    plain = handler.setup

    def setup(self):
        self.request = server.wrap_socket(self.request, server_side=True)
        plain(self)
    monkeypatch.setattr(handler, "setup", setup)
    return out


@pytest.mark.skipif(shutil.which("openssl") is None,
                    reason="openssl is not installed")
def test_the_token_goes_over_an_encrypted_line_only(
        world, telegram_api, encrypted):
    w = world()
    for n in range(4):
        w.down(f"service:unit{n}:down", subject=f"unit{n}")
        w.go(3)
        w.tg.line.close()
    assert len(telegram_api.sent) == 4
    raw = b"".join(encrypted.raw)
    assert telegram_api.token.encode() not in raw and b"unit" not in raw
    # The certificates come once: a later line resumes the first one.
    assert encrypted.resumed == [False, True, True, True]
    assert len(raw) < 4 * 6000


@pytest.mark.skipif(shutil.which("openssl") is None,
                    reason="openssl is not installed")
def test_somebody_else_on_the_way_gets_nothing(
        world, telegram_api, encrypted):
    encrypted.trust = encrypted.other
    w = world()
    w.down()
    w.go(2)
    assert telegram_api.asked == []
    assert "certificate" in w.tg.health()["why"]["en"]


def test_a_test_of_the_group_before_says_nothing_of_the_one_of_now(
        world, telegram_api, monkeypatch):
    """Another admin, or the other server, sets another group while a test
    waits for its answer."""
    other = "-1002222222222"
    telegram_api.groups[other] = {"topics": set()}
    w = world()
    w.down()
    w.go(0.2)
    real, done = telegram.Line.call, []

    def call(self, token, method, body, *a, **k):
        if self is w.tg.line or done:
            return real(self, token, method, body, *a, **k)
        done.append(1)
        w.tg.set("other", chat=other)
        w.go(0.5)
        raise telegram.NotSent(telegram.NOBODY)
    monkeypatch.setattr(telegram.Line, "call", call)
    w.tg.test()
    w.go(0.5)
    w.up()
    w.go(0.5)
    there = [m for m in telegram_api.sent if m["chat"] == other]
    assert done and len(there) == 2
    assert there[0]["edits"] == 1, "what was told there is changed there"


# --------------------------------------------------------------------------
# nothing critical is lost (1.20.1)
# --------------------------------------------------------------------------

BACK_S = 3.5 * 3600             # the clock of the board in local time


def test_what_it_answers_was_deleted_in_another_topic(world, telegram_api):
    """Telegram's `allow_sending_without_reply` counts for the same topic
    only. So no answer goes into another one."""
    w = world(critical=2, topic=3)
    disk = {"key": "disk:/", "severity": "warning"}
    w.down("health:server", "warning", "disk", [disk])
    w.go(5)
    w.down("health:server", "critical", "disk",
           [{**disk, "severity": "critical"}])
    w.go(5)
    assert [m["topic"] for m in telegram_api.sent] == [3, 2]
    assert not [b for _, b in telegram_api.asked if "reply_parameters" in b]


def test_an_answer_that_is_refused_goes_without_what_it_answers(
        world, telegram_api):
    w = world()
    w.down()
    w.go(1)
    real = telegram_api.does

    def does(path, body, how):
        if "reply_parameters" in body:
            return telegram_api.no(
                400, "Bad Request: message to be replied not found")
        return real(path, body, how)
    telegram_api.does = does
    w.up()
    w.go(5)
    assert len(telegram_api.sent) == 2
    assert telegram_api.sent[1]["text"].startswith("✅")


@pytest.mark.parametrize("before", ["warning", "list", "busy", "kicked"])
def test_a_clock_that_is_set_back_silences_nothing(
        world, telegram_api, before):
    w = world()
    if before == "warning":
        w.down("dnsdist:console", "warning", "dnsdist")
        w.go(1)
    elif before == "list":
        many(w, 5)
        w.go(2)
    elif before == "busy":
        telegram_api.next = [(429, "Too Many Requests: retry after 5",
                              {"retry_after": 5})]
        w.down()
        w.go()
    else:
        telegram_api.groups[GROUP]["kicked"] = True
        w.down()
        w.go(0.2)
        del telegram_api.groups[GROUP]["kicked"]
    n = len(telegram_api.sent)
    w.now -= BACK_S
    if before == "kicked":
        w = w.again()
    if before == "list":
        # That list takes it for some minutes more, and not for hours.
        w.go(alertrules.FLOOD_S / 60 + 1)
        w.down()
    w.go(6)
    assert [m for m in telegram_api.sent[n:]
            if before == "warning" or not m["silent"]]


def test_a_new_token_or_group_gets_what_still_waits(world, telegram_api):
    """The bot was revoked; meanwhile a service was down and came back."""
    for what in ("token", "chat"):
        w = world()
        new = "-1002222222222"
        telegram_api.groups[new] = {"topics": set()}
        if what == "token":
            telegram_api.token = "99999:" + "A" * 35
        else:
            telegram_api.groups[GROUP]["moved"] = new
        w.down()
        w.go(10)
        w.up()
        w.go(30)
        assert not [t for t in w.texts if "sniproxy" in t]
        w.tg.set("admin", **({"token": telegram_api.token}
                             if what == "token" else {"chat": new}))
        w.go(10)
        assert len([t for t in w.texts if "sniproxy" in t]) == 1, what
        telegram_api.sent.clear()


def test_a_warning_that_ends_while_it_is_sent_is_ended(
        world, telegram_api, monkeypatch):
    w = world()
    w.down("dnsdist:console", "warning", "dnsdist")
    w.go(2.9)
    real = w.tg.line.call

    def call(token, method, body, sent=lambda: None, **kw):
        def first():
            sent()
            if "dnsdist:console" in w.open:
                w.up("dnsdist:console")
                w.look()
        return real(token, method, body, first, **kw)
    monkeypatch.setattr(w.tg.line, "call", call)
    w.go(10)
    assert w.texts[0].startswith("✅")


def test_a_stop_sends_nothing_twice(world, telegram_api):
    w = world()
    w.down()
    w.go()
    w.down("service:unbound:down", subject="unbound")
    w.look()
    telegram_api.next = ["late", ""]
    sending = threading.Thread(target=w.tg.step, args=(w.now,))
    sending.start()
    time.sleep(0.4)
    w.tg.stop()
    sending.join()
    assert len(w.texts) == 2


def test_a_stop_while_nobody_answers_is_not_a_message_sent(
        world, telegram_api, monkeypatch):
    w = world()
    w.down("service:unbound:down", subject="unbound")
    w.go()
    w.down()
    w.look()

    def call(token, method, body, sent=lambda: None, once=False):
        sent()
        w.tg.stopping = True
        raise telegram.NotSent(telegram.NOBODY)
    monkeypatch.setattr(w.tg.line, "call", call)
    w.tg.step(w.now)
    w = w.again()
    w.go(25)
    assert [t for t in w.texts if "sniproxy" in t]


def test_it_waits_as_long_as_telegram_says(world, telegram_api):
    w = world()
    telegram_api.next = [(429, "Too Many Requests: retry after 7200",
                          {"retry_after": 7200})] * 50
    w.down()
    w.go(10)
    assert len(telegram_api.asked) == 1


def test_what_is_critical_does_not_wait_behind_edits(world, telegram_api):
    w = world()
    kinds = ["dnsdist:console", "dnsdist:dns", "webhook:failing",
             "identity:clone"]
    for fp in kinds:
        w.down(fp, "warning", "x")
    w.go(4)
    for fp in kinds:
        w.up(fp)
    w.go(0.1)
    for fp in kinds:
        w.down(fp, "warning", "x")
        w.go(0.05)
    began = w.now
    w.down()
    while not any("sniproxy" in t for t in w.texts) and w.now < began + 90:
        w.go(0.02)
    assert w.now - began < 20


def test_half_a_character_stops_nothing(world, telegram_api):
    w = world()
    w.down("log:x", "warning", "a\udcffb")
    w.go(4)
    w.down()
    w.go(2)
    assert [t for t in w.texts if "sniproxy" in t]


def test_an_answer_that_was_cut_off_is_a_yes(world, telegram_api, monkeypatch):
    w = world()
    w.down()
    w.look()
    real = w.tg.line.call
    monkeypatch.setattr(w.tg.line, "call",
                        lambda *a, **kw: (real(*a, **kw)[0], {}))
    w.tg.step(w.now)
    monkeypatch.undo()
    w.go(5)
    assert len(w.texts) == 1 and not w.tg._state["failed"]


def test_a_long_list_is_cut_to_what_telegram_takes():
    name = {"en": "😀" * 60, "fa": "😀" * 60}
    now = at("23:50")
    events = [{"fingerprint": "games:red", "severity": "critical",
               "subject": "", "started_at": now, "parts": [
                   {"key": f"g{i}", "severity": "critical", "name": name,
                    "short": {}} for i in range(60)]}]
    state = alertrules.new()
    alertrules.Rules(state).look(
        alertkinds.alerts_of(events, {}),
        {"delay_s": 180, "quiet": {"on": False}, "zone": "Asia/Tehran"}, now)
    m = next(iter(state["msgs"].values()))
    for lang in ("en", "fa"):
        who = alerttext.Who("DNS-01", lang)
        text = alerttext.text_of(m, who)
        assert len(text.encode("utf-16-le")) // 2 <= 4096
        assert text.endswith(alerttext.tag("DNS-01"))


def test_an_address_that_swallows_everything_leaves_time_for_the_next(
        monkeypatch):
    """IPv6 that is set up, and goes nowhere."""
    monkeypatch.setattr(outbound, "_look_up",
                        lambda *a: ["2001:db8::1", "198.51.100.7"])
    monkeypatch.setattr(outbound, "_own", set)

    def connect(addr, timeout):
        if ":" in addr[0]:
            time.sleep(timeout)
            raise TimeoutError("timed out")
        return addr[0]
    monkeypatch.setattr(outbound.socket, "create_connection", connect)
    monkeypatch.setattr(telegram, "CONNECT_S", 0.4)
    assert telegram.Line().connect() == "198.51.100.7"
