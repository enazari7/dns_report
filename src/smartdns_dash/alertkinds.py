"""Every kind of event that this program can open: which grade it has, where it
belongs, and how a message names it.

An event of the history (alerts.py) keeps its severity whatever is said here.
The grade is for whoever is told by a message:

    3  critical   told at once, with sound: users are cut off
    2  warning    told without sound, when it has lasted a while
    1  note       only in the history
    0  never      an admin has said so

One event of a health check may hold several problems. Here each of them is
an alert of its own: a full disk and a busy processor are two.

The words of a message are all from here. What an event says in full is not
among them: it may quote a line of a log. What is put into them, a name of a
service, a game or a target, goes through clean().
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from . import i18n
from .i18n import M, Msg

NEVER, NOTE, WARNING, CRITICAL = range(4)
GRADES = (NEVER, NOTE, WARNING, CRITICAL)
GRADE_NAMES = {CRITICAL: M("Critical", "بحرانی"),
               WARNING: M("Warning", "هشدار"),
               NOTE: M("History only", "فقط تاریخچه"),
               NEVER: M("Never", "هیچ‌وقت")}

# The order of the page, and of the list in docs/ALERTS.md.
GROUPS: dict[str, Msg] = {
    "services": M("Services", "سرویس‌ها"),
    "network": M("Network and tunnel", "شبکه و تونل"),
    "games": M("Games", "بازی‌ها"),
    "usage": M("Unusual use", "استفادهٔ غیرعادی"),
    "server": M("The server itself", "خود سرور"),
    "dashboard": M("The dashboard and the rest", "داشبورد و بقیه")}


@dataclass(frozen=True)
class Kind:
    id: str
    group: str
    grade: int
    name: Msg                   # in the list of the settings
    # In a message: {s} is what it is about, {w} the few words of the rule.
    line: Msg


def _kind(kid: str, group: str, grade: int, en: str, fa: str,
          line_en: str = "", line_fa: str = "") -> Kind:
    return Kind(kid, group, grade, M(en, fa), M(line_en or en, line_fa or fa))


KINDS: dict[str, Kind] = {k.id: k for k in (
    # -- services --------------------------------------------------------
    _kind("service_down", "services", CRITICAL,
          "A service is not running", "یک سرویس در حال اجرا نیست",
          "{s} is not running", "{s} در حال اجرا نیست"),
    _kind("service_mute", "services", CRITICAL,
          "A service runs and does not answer",
          "یک سرویس در حال اجراست و جواب نمی‌دهد",
          "{s} does not answer", "{s} جواب نمی‌دهد"),
    _kind("dns_dead", "services", CRITICAL,
          "DNS answers no new name", "DNS به هیچ نام تازه‌ای جواب نمی‌دهد"),
    _kind("dns_spoof", "services", CRITICAL,
          "Names of the list go past the proxy",
          "نام‌های لیست از پروکسی رد نمی‌شوند"),
    _kind("dns_some", "services", WARNING,
          "DNS answers only some new names",
          "DNS فقط به بعضی از نام‌های تازه جواب می‌دهد"),
    _kind("dns_query", "services", WARNING,
          "A DNS query of this server got no answer",
          "پرس‌وجوی DNS خود این سرور بی‌جواب ماند"),
    _kind("dns_test_name", "services", WARNING,
          "The test name of the DNS check is not on the list",
          "نام آزمایش بررسی DNS در لیست نیست"),
    _kind("service_unknown", "services", WARNING,
          "It is not known whether a service runs",
          "معلوم نیست یک سرویس در حال اجراست یا نه",
          "It is not known whether {s} runs",
          "معلوم نیست {s} در حال اجراست یا نه"),
    _kind("service_by_hand", "services", WARNING,
          "A service was started by hand", "یک سرویس دستی اجرا شده",
          "{s} was started by hand", "{s} دستی اجرا شده"),
    _kind("service_restarts", "services", WARNING,
          "A service restarts again and again",
          "یک سرویس پشت سر هم ری‌استارت می‌شود",
          "{s}: {w}", "{s}: {w}"),
    _kind("dnsdist_restart", "services", WARNING,
          "dnsdist was restarted, and nobody here did it",
          "dnsdist ری‌استارت شد و کار کسی اینجا نبود"),
    _kind("list_restart", "services", NOTE,
          "A restart after a change of the list",
          "ری‌استارت پس از تغییر لیست"),
    _kind("old_config", "services", WARNING,
          "A service runs with an old config",
          "یک سرویس با کانفیگ قدیمی کار می‌کند",
          "{s} runs with an old config", "{s} با کانفیگ قدیمی کار می‌کند"),
    _kind("console", "services", WARNING,
          "The console of dnsdist does not answer",
          "کنسول dnsdist جواب نمی‌دهد"),
    _kind("psn", "services", WARNING,
          "A name that should go directly does not",
          "نامی که باید مستقیم برود مستقیم نمی‌رود"),
    _kind("relay", "services", WARNING,
          "The relay rules are not right", "قانون‌های relay درست نیستند",
          "Relay rules: {w}", "قانون‌های relay: {w}"),
    _kind("timer_provider", "services", CRITICAL,
          "The timer is on that keeps restarting DNS",
          "تایمری روشن است که مدام DNS را ری‌استارت می‌کند",
          "The timer {s} is on and keeps restarting DNS",
          "تایمر {s} روشن است و مدام DNS را ری‌استارت می‌کند"),
    _kind("timer", "services", WARNING,
          "A timer that is not allowed is on", "تایمر غیرمجاز روشن است",
          "The timer {s} is on and not allowed",
          "تایمر {s} روشن است و مجاز نیست"),
    _kind("unbound_config", "services", WARNING,
          "unbound is not set as it should be",
          "تنظیم unbound آن‌طور که باید نیست", "unbound: {w}", "unbound: {w}"),
    _kind("unbound_slow", "services", WARNING,
          "unbound answers late or its queue fills up",
          "unbound دیر جواب می‌دهد یا صفش پر می‌شود"),
    _kind("servfail", "services", WARNING,
          "Many names cannot be resolved", "نام‌های زیادی پیدا نمی‌شوند"),
    _kind("log_warnings", "services", WARNING,
          "The DNS services repeat a warning",
          "سرویس‌های DNS یک هشدار را تکرار می‌کنند"),
    # -- network ---------------------------------------------------------
    _kind("tunnel", "network", CRITICAL,
          "The tunnel is down", "تونل قطع است"),
    _kind("neighbour_down", "network", CRITICAL,
          "The neighbour does not answer", "سرور همسایه جواب نمی‌دهد",
          "{s} does not answer", "{s} جواب نمی‌دهد"),
    _kind("neighbour_way", "network", CRITICAL,
          "The way out of the neighbour is down",
          "راه خروج سرور همسایه قطع است",
          "The way out of {s} is down (told by {s})",
          "راه خروج {s} قطع است (به گفتهٔ {s})"),
    _kind("failures", "network", WARNING,
          "Many connections fail", "اتصال‌های زیادی ناموفق‌اند",
          "Many connections fail: {w}", "اتصال‌های زیادی ناموفق‌اند: {w}"),
    _kind("ping_bad", "network", WARNING,
          "Bad ping: over the red limit, or no answer",
          "پینگ بد: بالاتر از حد قرمز، یا بی‌جواب",
          "Ping, {w}", "پینگ، {w}"),
    _kind("ping_high", "network", NOTE,
          "The ping is a little high", "پینگ کمی بالاست",
          "Ping, {w}", "پینگ، {w}"),
    _kind("destinations", "network", WARNING,
          "Many destinations refuse or do not answer",
          "مقصدهای زیادی رد می‌کنند یا جواب نمی‌دهند",
          "Many destinations do not answer: {w}",
          "مقصدهای زیادی جواب نمی‌دهند: {w}"),
    _kind("exit_changed", "network", WARNING,
          "The exit address has changed", "آدرس خروجی عوض شد"),
    # -- games -----------------------------------------------------------
    _kind("games_all", "games", CRITICAL,
          "All tests of the games fail", "همهٔ آزمایش‌های بازی ناموفق‌اند"),
    _kind("game_pinned", "games", CRITICAL,
          "A pinned game is red", "یک بازی سنجاق‌شده قرمز است",
          "{s} is red: many connections fail",
          "{s} قرمز است: اتصال‌های زیادی ناموفق‌اند"),
    _kind("game_red", "games", WARNING,
          "A game that is not pinned is red",
          "یک بازی سنجاق‌نشده قرمز است",
          "{s} is red: many connections fail",
          "{s} قرمز است: اتصال‌های زیادی ناموفق‌اند"),
    _kind("game_test", "games", WARNING,
          "The test of one game fails", "آزمایش یک بازی ناموفق است",
          "{w}", "{w}"),
    # -- unusual use -----------------------------------------------------
    _kind("unusual", "usage", WARNING,
          "Unusual use", "استفادهٔ غیرعادی",
          "Unusual use: {w}", "استفادهٔ غیرعادی: {w}"),
    # -- the server ------------------------------------------------------
    _kind("full", "server", CRITICAL,
          "Disk, memory or connection table almost full (97%)",
          "دیسک، حافظه یا جدول اتصال‌ها تقریباً پر (۹۷٪)",
          "Almost full: {w}", "تقریباً پر: {w}"),
    _kind("disk", "server", WARNING,
          "A disk is filling up", "دیسک دارد پر می‌شود",
          "Filling up: {w}", "در حال پر شدن: {w}"),
    _kind("busy", "server", WARNING,
          "Processor, memory or connection table over the limit",
          "پردازنده، حافظه یا جدول اتصال‌ها بالاتر از حد",
          "Over the limit: {w}", "بالاتر از حد: {w}"),
    _kind("kernel", "server", WARNING,
          "The kernel was short of memory or connections",
          "کرنل حافظه یا جای اتصال کم آورد",
          "The kernel: {w}", "کرنل: {w}"),
    _kind("log_growth", "server", WARNING,
          "The logs grow fast", "لاگ‌ها تند بزرگ می‌شوند",
          "The logs grow fast: {w}", "لاگ‌ها تند بزرگ می‌شوند: {w}"),
    _kind("log_unreadable", "server", WARNING,
          "A log cannot be read", "یک لاگ خوانده نمی‌شود",
          "A log cannot be read: {s}", "یک لاگ خوانده نمی‌شود: {s}"),
    _kind("recorder", "server", WARNING,
          "The activity log does not record",
          "لاگ فعالیت چیزی ثبت نمی‌کند"),
    _kind("recorder_near", "server", WARNING,
          "The activity log needs a look", "لاگ فعالیت نیاز به توجه دارد"),
    _kind("clock", "server", WARNING,
          "A clock is wrong", "یک ساعت درست نیست"),
    _kind("address", "server", WARNING,
          "The public address is not this server's",
          "آدرس عمومی مال این سرور نیست"),
    _kind("clone", "server", WARNING,
          "This server looks like a copy of another one",
          "این سرور کپی سرور دیگری به نظر می‌رسد"),
    # -- the dashboard and the rest --------------------------------------
    _kind("list_unreadable", "dashboard", WARNING,
          "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود"),
    _kind("list_lines", "dashboard", NOTE,
          "Lines of the list are not valid", "خط‌هایی از لیست نامعتبرند"),
    _kind("lists_differ", "dashboard", WARNING,
          "The lists of the two servers differ",
          "لیست دو سرور یکسان نیست"),
    _kind("not_compared", "dashboard", NOTE,
          "The two lists could not be compared",
          "دو لیست مقایسه نشدند"),
    _kind("status", "dashboard", WARNING,
          "The state of this server cannot be read",
          "وضعیت این سرور خوانده نمی‌شود"),
    _kind("dashboard_busy", "dashboard", WARNING,
          "The dashboard is near its own limits",
          "داشبورد نزدیک حد خودش است"),
    _kind("certificate", "dashboard", WARNING,
          "The certificate of the dashboard ends",
          "گواهی داشبورد تمام می‌شود",
          "The certificate of the dashboard: {w}", "گواهی داشبورد: {w}"),
    _kind("tokens", "dashboard", WARNING,
          "An API token ends", "یک توکن API تمام می‌شود",
          "An API token: {w}", "یک توکن API: {w}"),
    _kind("webhook", "dashboard", WARNING,
          "The webhook is not received", "وب‌هوک دریافت نمی‌شود"),
    _kind("telegram", "dashboard", NOTE,
          "Telegram refuses the messages, or a topic is gone",
          "تلگرام پیام‌ها را رد می‌کند، یا یک تاپیک نیست"),
    _kind("names", "dashboard", WARNING,
          "The names of the users do not come",
          "نام کاربرها نمی‌آید"),
    _kind("not_known", "dashboard", NOTE,
          "A health check could not find out",
          "یک بررسی سلامت نتوانست چیزی بفهمد"),
    _kind("other", "dashboard", WARNING,
          "Anything else", "هر چیز دیگر", "{s}", "{s}"),
)}

# Fingerprints that are one thing, whatever is after the name of a unit.
_EVENTS = {
    "dnsdist:dns": "dns_query", "dnsdist:console": "console",
    "traffic:problem_rate": "failures", "peer:diverged": "lists_differ",
    "peer:not-compared": "not_compared", "usage:unusual": "unusual",
    "webhook:failing": "webhook", "domains:unreadable": "list_unreadable",
    "domains:invalid": "list_lines", "identity:public_ip": "address",
    "identity:clone": "clone", "dashboard:status": "status",
    "activity:capture": "recorder", "activity:collector": "recorder",
    "activity:capped": "recorder", "activity:disk": "recorder_near",
    "net:tunnel": "tunnel", "neighbour:down": "neighbour_down",
    "neighbour:way": "neighbour_way"}
_SERVICE = {"unknown": "service_unknown", "unmanaged": "service_by_hand",
            "restarts": "service_restarts"}
# The problems of a health check: by the whole key, or what is before its
# colon; "" for all the others of that check.
_PARTS: dict[str, dict[str, str]] = {
    "psn": {"": "psn"}, "relay": {"": "relay"},
    "unbound": {"": "unbound_config"}, "unbound_stats": {"": "unbound_slow"},
    "exit": {"tunnel": "tunnel", "": "exit_changed"},
    "sniproxy": {"log": "log_unreadable", "": "destinations"},
    "server": {"disk": "disk", "fills": "disk", "": "busy"},
    "dashboard": {"": "dashboard_busy"}, "kernel": {"": "kernel"},
    "logs": {"": "log_growth"}, "telegram": {"": "telegram"},
    "warnings": {"servfail": "servfail", "": "log_warnings"},
    "names": {"clock": "clock", "": "names"},
    "games": {"all": "games_all", "": "game_test"},
    "activity": {"clock": "clock", "capture": "recorder",
                 "stopped": "recorder", "capped": "recorder",
                 "disk_full": "recorder", "late": "recorder",
                 "": "recorder_near"}}


def kind_of(fingerprint: str, severity: str = "warning", key: str = "",
            seen: str = "") -> str:
    """The id of the kind. `key`: of the part of a health check. `seen`:
    what the rule looked at (alerts.Finding.seen)."""
    if fingerprint in _EVENTS:
        return _EVENTS[fingerprint]
    first, _, rest = fingerprint.partition(":")
    if first == "service":
        how = rest.rpartition(":")[2]
        if how == "down":
            return "service_mute" if seen.startswith("mute") else (
                "service_down")
        return _SERVICE.get(how, "other")
    if first == "games":
        return "game_pinned" if severity == "critical" else "game_red"
    simple = {"stale": "old_config", "log": "log_unreadable",
              "tls": "certificate", "api": "tokens"}
    if first in simple:
        return simple[first]
    if first != "health":
        return "other"
    check, _, more = rest.partition(":")
    if more == "unknown":
        return "not_known"
    bad = severity == "critical"
    if check == "services":
        return "service_down" if key != "dnsdist_restart" else (
            "list_restart" if severity == "info" else "dnsdist_restart")
    if check == "dns":
        if key == "spoof":
            return "dns_spoof" if bad else "dns_test_name"
        return "dns_dead" if bad else "dns_some"
    if check == "timers":
        return "timer_provider" if bad else "timer"
    if check == "ping":
        return "ping_bad" if bad else "ping_high"
    if check == "server" and bad:
        return "full"
    parts = _PARTS.get(check)
    if not parts:
        return "other"
    return parts.get(key) or parts.get(key.partition(":")[0]) or parts[""]


# ---------------------------------------------------------------------------
# what may stand in a message
# ---------------------------------------------------------------------------

LONGEST = 60
# Nothing that turns the direction of the text or hides in it. Not the
# non-joiner: Persian words are written with it.
_HIDDEN = re.compile("[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b\u200d\u200e\u200f"
                     "\u2028-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\ufff9-"
                     "\ufffb\U000e0000-\U000e007f]+")
_SECRET = re.compile(r"\b\d{5,}:[\w-]{20,}|\b\w{2,6}_[0-9a-f]{8}_[\w-]{20,}"
                     r"|[A-Za-z0-9_-]{40,}")
_V4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
_V6 = re.compile(r"(?<![\w:])(?=(?:[0-9a-fA-F]*:){2})[0-9a-fA-F:]{3,}"
                 r"(?:\.\d+){0,3}(?![\w:])")
# A phone number, however it is written; \d has the Persian digits too.
_PHONE = re.compile(r"[+(]?\d(?:[ ()./-]{0,2}\d){7,}")
_SAME = str.maketrans({"@": "＠", "#": "＃", "/": "∕", "<": "‹", ">": "›"})
_DAY = re.compile(r"\d{4}-\d\d-\d\d")


def clean(text: object, longest: int = LONGEST) -> str:
    """Something that was typed or read somewhere, for a message: one line,
    without what Telegram would make a link to a person or a command of, and
    without anything that looks like an address, a phone number or a
    secret."""
    s = " ".join(_HIDDEN.sub(" ", str(text or "")).split())
    out, at = [], 0
    for a, b in sorted(m.span() for how in (_SECRET, _V4, _V6, _PHONE)
                       for m in how.finditer(s)):
        if a < at or _DAY.fullmatch(s[a:b]):
            at = max(at, b) if a < at else at
            continue
        out += [s[at:a], "…"]
        at = b
    s = ("".join(out) + s[at:]).translate(_SAME).strip()
    return s if len(s) <= longest else s[:longest - 1].rstrip() + "…"


def isolated(text: str) -> str:
    """Inside a Persian sentence: kept in its own order."""
    return f"\u2068{text}\u2069" if text else ""


# ---------------------------------------------------------------------------
# from the events of the history to alerts
# ---------------------------------------------------------------------------

@dataclass
class Alert:
    """One thing that is wrong now."""
    key: str                    # names it, over restarts too
    kind: str
    group: str
    grade: int
    what: Msg                   # one line, ready for a message
    since: float
    acked: bool = False         # an admin has seen it, and said so
    event: str = ""             # the fingerprint of the event


def _says(kind: Kind, subject: str | Msg, short: Msg) -> Msg:
    out = {}
    for lang in i18n.LANGS:
        s = clean(subject[lang] if isinstance(subject, dict) else subject)
        w = clean(short.get(lang) or short.get("en") or "")
        # The few words of a rule are a sentence of ours; what is in them
        # keeps its own order.
        out[lang] = kind.line[lang].replace("{s}", isolated(s) if lang == "fa"
                                            else s).replace(
            "{w}", isolated(w) if lang == "fa" else w).strip(" :،,")
    return out


def _subject(check: str, key: str, subject: str) -> str:
    """What a part of a health check is about."""
    if check in ("services", "timers"):
        return key
    if check == "sniproxy":
        return key.partition(":")[2] or subject
    return subject


def grade_of(kind: str, said: Mapping[str, int]) -> int:
    """`said`: what an admin has chosen, by kind."""
    got = said.get(kind)
    return got if got in GRADES else KINDS[kind].grade


def alerts_of(events: Iterable[dict], said: Mapping[str, int],
              short: Mapping[str, Msg] | None = None) -> list[Alert]:
    """What is open, one for each thing that is wrong. `short`: the few
    words of a rule, by fingerprint; an event does not keep them."""
    short = short or {}
    out: dict[str, Alert] = {}
    for e in events:
        fp = e["fingerprint"]
        check = fp.split(":")[1] if fp.startswith("health:") else ""
        rows = e.get("parts") or []
        if not rows or fp.startswith(("tls:", "api:")):
            words = (rows[0].get("short") if rows else None) or short.get(fp)
            rows = [{"key": "", "severity": e["severity"],
                     "short": words or {}}]
        for p in rows:
            kid = kind_of(fp, p["severity"], p["key"],
                          e.get("observed") or "")
            k = KINDS[kid]
            subject = (p.get("name") or p["key"] if fp.startswith("games:")
                       else _subject(check, p["key"], e["subject"]))
            # The recorder is watched by two: what it says of itself, and the
            # health check.
            name = "activity" if kid.startswith("recorder") else (
                f"{fp}/{p['key']}" if p["key"] else fp)
            a = Alert(name, kid, k.group, grade_of(kid, said),
                      _says(k, subject, p.get("short") or {}),
                      e["started_at"], bool(e.get("acked_at")), fp)
            was = out.get(name)
            if was is None or a.grade > was.grade:
                out[name] = a
            if was:
                out[name].since = min(was.since, a.since)
    # The hourly look at the exit address says the same later.
    if "net:tunnel" in out:
        out.pop("health:exit/tunnel", None)
    return list(out.values())
