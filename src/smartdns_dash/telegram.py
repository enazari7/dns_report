"""Sending messages about alerts to a Telegram group.

What is wrong is in alertkinds.py, when somebody is told in alertrules.py and
the words in alerttext.py. Here is only the way: the bot, the places, the
order, and what happens when Telegram says no or cannot be reached.

Only sendMessage, editMessageText and getMe are ever called, and
createForumTopic when an admin asks for the topics to be made. Several
dashboards share one bot: whoever asked Telegram for updates, or set a
webhook there, would take them away from the others.

The way to Telegram is the tunnel that the users' traffic takes. So there is
one connection at a time, kept for a moment and resumed later; nothing is
asked for while nothing happens; and while nobody answers, one small request
is tried after ever longer pauses. All of it runs in a thread of its own:
neither the pollers nor the pages wait for it.

The token is in the path of every request. It is in no error, log, page or
list of processes: what this module raises has only words of its own.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import json
import random
import re
import secrets
import socket
import ssl
import threading
import time
import zoneinfo
from collections.abc import Callable
from typing import Any

from . import __version__, i18n, oplock, outbound, systems
from .alertkinds import (
    CRITICAL,
    GRADES,
    GROUPS,
    KINDS,
    WARNING,
    alerts_of,
    grade_of,
)
from .alertrules import OLD_S, Rules, new
from .alerttext import Who, samples, text_of, trial
from .config import Config
from .i18n import M, Msg, ltr
from .settings import SettingsError
from .store import Store, Unreadable

KEY = "telegram"                # in the history's meta table
API_HOST, API_PORT = "api.telegram.org", 443
CONNECT_S, ANSWER_S = 10, 30
KEEP_S = 70                     # a connection waits so long for another call
MOST_ANSWER = 65536
WAITS = (10, 30, 60, 120, 300, 600)     # between two tries
REFUSED_WAITS = (60, 300, 900, 3600)
BLIP_S = 60                     # see Telegram._opened
AGREE_S = 150                   # so long the neighbour is asked who tells
AT_ONCE = 10                    # calls in one go
# About twenty a minute go into one group, for all that write there. Four
# dashboards do not know of each other: each takes its quarter.
A_MINUTE = 5
# A megabyte a day is what this may cost the tunnel. The dear part is a new
# connection: up to 14 KB, half of it when it resumes an earlier one, against
# 2.5 KB for a message on one that is open. After so many in a day, what is
# not critical goes together once an hour, or along with something critical.
LINES, RESUMED, TOGETHER_S = 20, 0.5, 3600
UNREAD_S = 600
DAY_S = 86400
LATE_S = 900                    # not reached for so long: said in Health

_TOKEN = re.compile(r"\d{5,20}:[A-Za-z0-9_-]{30,80}")
_CHAT = re.compile(r"-?\d{3,20}|@[A-Za-z][A-Za-z0-9_]{3,31}")


class NotSent(Exception):
    """It has not arrived: nobody was there, or the line was cut."""

    def __init__(self, why: Msg):
        super().__init__(why["en"])
        self.why = why


class Maybe(NotSent):
    """It was sent, and no answer came in time."""


# ---------------------------------------------------------------------------
# the line
# ---------------------------------------------------------------------------

class Line:
    """One connection to Telegram, for one thread. The next call within
    KEEP_S takes the same one, and a later one resumes its session: a new
    one costs five times as much as a message."""

    def __init__(self) -> None:
        self._ctx: ssl.SSLContext | None = None
        self._session: Any = None
        self._conn: http.client.HTTPConnection | None = None
        self._used = 0.0
        self.ended = False                  # cut off: nothing a second time
        self.opened: list[float] = []       # what each new one has cost

    def context(self) -> ssl.SSLContext:
        return ssl.create_default_context()

    def connect(self) -> socket.socket:
        return outbound._connect(API_HOST, API_PORT, True,
                                 time.monotonic() + CONNECT_S)

    def wrap(self, sock: socket.socket) -> socket.socket:
        self._ctx = self._ctx or self.context()
        return self._ctx.wrap_socket(sock, server_hostname=API_HOST,
                                     session=self._session)

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn:
            with contextlib.suppress(OSError):
                conn.close()

    def cut(self) -> None:
        """From another thread: whoever waits on it does not any more."""
        self.ended = True
        conn = self._conn
        if conn and conn.sock:
            with contextlib.suppress(OSError):
                conn.sock.shutdown(socket.SHUT_RDWR)

    def idle(self) -> None:
        if self._conn and time.monotonic() - self._used > KEEP_S:
            self.close()

    def is_open(self) -> bool:
        return self._conn is not None

    def _open(self) -> bool:
        """Is it one that was used before?"""
        self.idle()
        if self._conn:
            return True
        try:
            sock = self.connect()
        except SettingsError as exc:
            raise NotSent(exc.msg) from None
        try:
            sock.settimeout(CONNECT_S)
            tls = self.wrap(sock)
        except ssl.SSLCertVerificationError:
            sock.close()
            raise NotSent(M(
                "Somebody on the way shows another certificate than "
                "Telegram's. Nothing was sent.",
                "کسی در مسیر گواهی دیگری به‌جای گواهی تلگرام نشان می‌دهد. چیزی "
                "فرستاده نشد.")) from None
        except (OSError, ValueError):
            sock.close()
            raise NotSent(NOBODY) from None
        self.opened.append(
            RESUMED if getattr(tls, "session_reused", False) else 1)
        conn = http.client.HTTPConnection(API_HOST, API_PORT)
        conn.auto_open = 0          # no second connection by itself
        conn.sock = tls
        self._conn = conn
        return False

    def call(self, token: str, method: str, body: dict,
             sent: Callable[[], None] = lambda: None, once: bool = False
             ) -> tuple[int, dict]:
        """(status, what it said). Raises NotSent or Maybe. `sent()` is
        called just before the request goes out. `once`: what may not be done
        a second time."""
        raw = json.dumps(body, ensure_ascii=False,
                         separators=(",", ":")).encode()
        while True:
            again = self._open()
            conn, late = self._conn, threading.Event()

            def give_up(sock=conn.sock, late=late) -> None:
                late.set()
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)
            timer = threading.Timer(ANSWER_S, give_up)
            timer.daemon = True
            timer.start()
            out = False
            try:
                conn.sock.settimeout(ANSWER_S)
                sent()
                conn.request("POST", f"/bot{token}/{method}", raw, {
                    "Host": API_HOST, "Content-Type": "application/json",
                    "User-Agent": f"smartdns-dashboard/{__version__}"})
                out = True
                res = conn.getresponse()
                got = res.read(MOST_ANSWER)
                if late.is_set():
                    raise TimeoutError
                self._used = time.monotonic()
                self._session = getattr(conn.sock, "session", None) or (
                    self._session)
                if res.will_close or not res.isclosed():
                    self.close()
                break
            except (OSError, http.client.HTTPException, ValueError) as exc:
                self.close()
                if out and (once or self.ended or late.is_set()
                            or isinstance(exc, TimeoutError)):
                    raise Maybe(M(
                        "Telegram did not answer in time.",
                        "تلگرام به‌موقع جواب نداد.")) from None
                if again and not late.is_set() and not self.ended:
                    continue        # it had been closed while nothing was sent
                raise NotSent(NOBODY) from None
            finally:
                timer.cancel()
        try:
            said = json.loads(got)
        except ValueError:
            said = {}
        return res.status, said if isinstance(said, dict) else {}


NOBODY = M("Telegram cannot be reached.", "تلگرام در دسترس نیست.")


# ---------------------------------------------------------------------------
# what Telegram says no with
# ---------------------------------------------------------------------------

WHY = {
    "token": M("Telegram does not know this bot token. Copy it again from "
               "@BotFather.",
               "تلگرام این توکن ربات را نمی‌شناسد. دوباره از ‎@BotFather کپی‌اش "
               "کن."),
    "chat": M("The bot is not in this group, or the group ID is wrong. Add "
              "the bot to the group; the ID of a group begins with -100.",
              "ربات در این گروه نیست، یا شناسهٔ گروه اشتباه است. ربات را به گروه "
              "اضافه کن؛ شناسهٔ گروه با ‎-100 شروع می‌شود."),
    "write": M("The bot may not write there. Allow it to send messages, or "
               "make it an admin of the group.",
               "ربات اجازهٔ نوشتن در آنجا ندارد. اجازهٔ ارسال پیام به آن بده، یا "
               "مدیر گروهش کن."),
    "topic": M("There is no such topic, or it is closed. The number is in "
               "the link of a message of that topic, between the group and "
               "the message.",
               "چنین تاپیکی نیست، یا بسته شده است. شماره‌اش در لینک یکی از "
               "پیام‌های همان تاپیک است، بین گروه و پیام."),
    "moved": M("The group has become a supergroup, and has another ID now.",
               "گروه به سوپرگروه تبدیل شده و حالا شناسهٔ دیگری دارد."),
    "busy": M("Telegram asks to wait: too many messages went into this "
              "group.",
              "تلگرام می‌گوید صبر کن: پیام‌های زیادی به این گروه رفته است."),
    "together": M("There were many messages today. To keep the traffic small, "
                  "warnings go together once an hour; what is critical goes "
                  "at once.",
                  "امروز پیام زیاد بوده است. برای کم ماندن ترافیک، هشدارها ساعتی "
                  "یک‌بار با هم می‌روند؛ بحرانی همان لحظه می‌رود."),
    "other": M("Telegram refused the message.", "تلگرام پیام را رد کرد.")}

# The same for a topic that it was to make.
NO_TOPIC = {
    "manage": M("The bot may not make topics. Make it an admin of the group "
                "and allow it to manage topics.",
                "ربات اجازهٔ ساختن تاپیک ندارد. مدیر گروهش کن و اجازهٔ مدیریت "
                "تاپیک‌ها را به آن بده."),
    "forum": M("This group has no topics. Switch on Topics in the settings "
               "of the group in Telegram.",
               "این گروه تاپیک ندارد. در تنظیمات گروه در تلگرام، «تاپیک‌ها» را "
               "روشن کن."),
    "maybe": M("Telegram did not answer in time. It may have made this topic "
               "all the same: look into the group, and if it is there, paste "
               "the link of a message in it.",
               "تلگرام به‌موقع جواب نداد. شاید این تاپیک را ساخته باشد: گروه "
               "را ببین و اگر هست، لینک یکی از پیام‌هایش را اینجا بگذار."),
    "other": M("Telegram did not make the topic.",
               "تلگرام تاپیک را نساخت.")}


def no_topic(status: int, said: dict) -> Msg:
    text = str(said.get("description") or "").lower()
    if "forum" in text:
        return NO_TOPIC["forum"]
    if "rights" in text or "admin" in text:
        return NO_TOPIC["manage"]
    return NO_TOPIC["other"] if (no := refusal(status, said)) in (
        "other", "topic", "same", "edit") else WHY[no]


def refusal(status: int, said: dict) -> str:
    """Which of WHY it is; "edit" if that message cannot be edited, "same"
    if there was nothing to change."""
    text = str(said.get("description") or "").lower()
    if status == 429:
        return "busy"
    if (said.get("parameters") or {}).get("migrate_to_chat_id"):
        return "moved"
    if "not modified" in text:
        return "same"
    if "message to edit" in text or "can't be edited" in text \
            or "message_id_invalid" in text:
        return "edit"
    if status in (401, 404):
        return "token"
    if "thread" in text or "topic" in text:
        return "topic"
    if "rights" in text or "write_forbidden" in text or "restricted" in text:
        return "write"
    if status == 403 or "chat not found" in text or "chat_id" in text \
            or "peer_id_invalid" in text:
        return "chat"
    return "other"


# ---------------------------------------------------------------------------
# what is set
# ---------------------------------------------------------------------------

def _no(en: str, fa: str) -> SettingsError:
    return SettingsError(en, fa)


def check_token(raw: str) -> str:
    token = (raw or "").strip()
    if not _TOKEN.fullmatch(token):
        raise _no("That is not a bot token. It looks like 12345678:AbC… and "
                  "comes from @BotFather.",
                  "این توکن ربات نیست. شبیه ‎12345678:AbC…‎ است و از "
                  "‎@BotFather می‌آید.")
    return token


def check_chat(raw: object, empty: bool = False) -> str:
    chat = str(raw or "").strip()
    if not chat and empty:
        return ""
    if not _CHAT.fullmatch(chat):
        raise _no("A group ID is a number that begins with -100.",
                  "شناسهٔ گروه عددی است که با ‎-100 شروع می‌شود.")
    return chat


def check_topic(raw: object) -> int:
    """0: none. The general topic of a group is not named to Telegram."""
    text = str(raw or "").strip().translate(i18n_digits)
    if not text:
        return 0
    if not re.fullmatch(r"\d{1,10}", text):
        raise _no("A topic ID is a number.", "شناسهٔ تاپیک یک عدد است.")
    return 0 if int(text) == 1 else int(text)


i18n_digits = str.maketrans("۰۱۲۳۴۵۶۷۸۹", "0123456789")


def is_zone(zone: str) -> bool:
    try:
        zoneinfo.ZoneInfo(zone)
        return True
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        return zone == "Asia/Tehran"    # alerttext.py knows it by heart


def check_how(how: dict, new: dict) -> dict:
    """What is told when, with what an admin has just said."""
    out = json.loads(json.dumps(how))
    new = {k: v for k, v in new.items() if v is not None}
    if not all(isinstance(new.get(k, {}), dict) for k in ("quiet", "grades")):
        raise _no("That request is not usable.",
                  "این درخواست قابل استفاده نیست.")
    if "lang" in new:
        if new["lang"] not in ("", *i18n.LANGS):
            raise _no("The language is fa or en.", "زبان fa است یا en.")
        out["lang"] = new["lang"]
    if "zone" in new:
        zone = str(new["zone"]).strip()
        if not is_zone(zone):
            raise _no("That is not a time zone, as Asia/Tehran is one.",
                      "این منطقهٔ زمانی نیست؛ مثال: ‎Asia/Tehran")
        out["zone"] = zone
    if "link" in new:
        link = str(new["link"]).strip()
        if link and not (len(link) <= 200 and re.fullmatch(
                r"https?://[A-Za-z0-9.\-\[\]:]+(?:/[!-~]*)?", link)
                and "@" not in link):
            raise _no("That is not an address like https://dns.example.com.",
                      "این آدرسی مثل ‎https://dns.example.com نیست.")
        out["link"] = link
    if "quiet" in new:
        q = {**out["quiet"], **{k: v for k, v in new["quiet"].items()
                                if k in ("on", "from", "to")}}
        if not (isinstance(q["on"], bool) and all(
                isinstance(q[k], str) and systems.TIME.fullmatch(q[k])
                for k in ("from", "to"))):
            raise _no("The times are written like 23:00.",
                      "ساعت‌ها مثل ۲۳:۰۰ نوشته می‌شوند.")
        if q["on"] and q["from"] == q["to"]:
            raise _no("The quiet hours end when they begin.",
                      "پایان ساعت‌های آرام همان شروعشان است.")
        out["quiet"] = q
    for kid, grade in new.get("grades", {}).items():
        if kid not in KINDS or grade is not None and (
                type(grade) is not int or grade not in GRADES):
            raise _no("There is no such kind of event, or no such grade.",
                      "چنین نوع رویداد یا چنین درجه‌ای وجود ندارد.")
        if grade is None or grade == KINDS[kid].grade:
            out["grades"].pop(kid, None)
        else:
            out["grades"][kid] = grade
    return out


def changed(was: dict, now: dict) -> str:
    """For the audit log."""
    out = [f"{k}: {now[k] or '-'}" for k in ("lang", "zone", "link")
           if was[k] != now[k]]
    q = now["quiet"]
    if was["quiet"] != q:
        out.append(f"quiet: {q['from']}-{q['to']}" if q["on"]
                   else "quiet: off")
    for kid in sorted(was["grades"].keys() | now["grades"].keys()):
        a, b = (grade_of(kid, x["grades"]) for x in (was, now))
        if a != b:
            out.append(f"{kid}: {a} -> {b}")
    return ", ".join(out)


def place_of(rec: dict, grade: int, group: str) -> tuple[str, int]:
    """(group, topic) for a message. The topic of everything critical wins,
    then what is set for its kind, then the topic of all the others."""
    if grade >= CRITICAL and rec["critical"]:
        return rec["chat"], rec["critical"]
    own = rec["kinds"].get(group)
    if own and (own["chat"] or own["topic"]):
        return own["chat"] or rec["chat"], own["topic"]
    return rec["chat"], rec["topic"]


def places(rec: dict) -> dict[tuple[str, int], dict]:
    """Every place that is set: {default, critical, groups}, in the order of
    the page."""
    out: dict[tuple[str, int], dict] = {}

    def at(where: tuple[str, int]) -> dict:
        return out.setdefault(where, {"default": False, "critical": False,
                                      "groups": []})
    at((rec["chat"], rec["topic"]))["default"] = True
    if rec["critical"]:
        at((rec["chat"], rec["critical"]))["critical"] = True
    for g in GROUPS:
        own = rec["kinds"].get(g)
        if own and (own["chat"] or own["topic"]):
            at(place_of(rec, 0, g))["groups"].append(g)
    return out


# What a row of the topics' table is for, besides the groups of kinds.
ROWS = ("critical", "default", *GROUPS)
CRITICAL_TOPIC = M("Critical", "بحرانی")


def place_of_row(rec: dict, row: str) -> tuple[str, int]:
    """Where what this row is for goes, as it is set."""
    if row == "critical":
        return rec["chat"], rec["critical"] or rec["topic"]
    return place_of(rec, 0, row)


def without_topic(rec: dict) -> list[str]:
    """The rows that have no topic of their own. What belongs to no row then
    needs none: the default one is left as it is."""
    return ([] if rec["critical"] else ["critical"]) + [
        g for g in GROUPS if not any((rec["kinds"].get(g) or {}).values())]


def _where(place: tuple[str, int]) -> str:
    return f"{place[0]}/{place[1]}"


class _NotYet(Exception):
    """What is known of it cannot be read just now."""


# ---------------------------------------------------------------------------
# the channel
# ---------------------------------------------------------------------------

class Telegram:
    def __init__(self, cfg: Config, store: Store | None = None):
        self.cfg, self.store = cfg, store
        self.file = systems.kept(cfg.path)
        self.line = Line()
        self._lock = threading.RLock()
        self._sending = threading.Lock()
        self._state: dict | None = None
        self._kept = ""             # as it is on the disk
        self._unread = 0.0
        self._next = 0.0            # nothing is tried before this
        # By group: from when to when it said to wait.
        self._holds: dict[str, tuple[float, float]] = {}
        self._lately: dict[str, list[float]] = {}   # calls, by group
        # Nothing was to be sent when it was like this.
        self._still: tuple | None = None
        self._changes = 0
        self._together = False      # something waits for the next hour
        self.stopping = False
        # From state.py: when the tunnel was down since then, as (begin, end),
        # and what the neighbour says of the same time (neighbour.py).
        self.tunnel: Callable[[float, float], tuple | None] = (
            lambda since, now: None)
        self.agreed: Callable[[float, float, bool], dict | None] = (
            lambda begin, end, last: {"told": False, "also": ""})

    # -- what is set -----------------------------------------------------
    def current(self) -> dict | None:
        return self.file.get()["telegram"]

    def how(self) -> dict:
        return self.file.get()["alerting"]

    def on(self) -> bool:
        rec = self.current()
        return bool(rec and rec["on"])

    def who(self) -> Who:
        how = self.how()
        return Who(self.cfg.display_name, how["lang"] or self.cfg.language,
                   how["zone"], how["link"])

    def set(self, by: str, *, token: str | None = None,
            chat: object = None, topic: object = None,
            critical: object = None, kinds: dict | None = None,
            on: bool | None = None, how: dict | None = None) -> dict:
        """What is not given stays. Another bot or another group: what is
        open now is told anew there. `how`: set_how in the same write, so
        that either all of it is kept or nothing."""
        with self.file.changing() as d:
            if how:
                d["alerting"] = check_how(d["alerting"], how)
            was = d["telegram"]
            rec = json.loads(json.dumps(was)) if was else {
                "id": "", "on": True, "token": "", "chat": "", "topic": 0,
                "critical": 0, "kinds": {}, "by": by,
                "created": int(time.time())}
            if token:
                rec["token"] = check_token(token)
            if chat is not None:
                rec["chat"] = check_chat(chat)
            if topic is not None:
                rec["topic"] = check_topic(topic)
            if critical is not None:
                rec["critical"] = check_topic(critical)
            for g, own in (kinds or {}).items():
                if g not in GROUPS or not isinstance(own, dict):
                    raise _no("There is no such kind of alerts.",
                              "چنین نوعی از هشدار وجود ندارد.")
                rec["kinds"][g] = {
                    "chat": check_chat(own.get("chat"), empty=True),
                    "topic": check_topic(own.get("topic"))}
                if not any(rec["kinds"][g].values()):
                    del rec["kinds"][g]
            if on is not None:
                rec["on"] = on
            if not rec["token"]:
                raise _no("The bot token is missing.", "توکن ربات لازم است.")
            if not rec["chat"]:
                raise _no("The group ID is missing.", "شناسهٔ گروه لازم است.")
            if rec["on"] and (not was or not was["on"]) and (
                    why := self.blind()):
                raise SettingsError(why["en"], why["fa"])
            if not was or any(was[k] != rec[k] for k in ("token", "chat")):
                rec["id"] = secrets.token_hex(4)
                rec.pop("taken", None)
            d["telegram"] = rec
            d.pop("telegram_off", None)     # (sameparts.Bot) said anew
        self.changed()
        return rec

    def changed(self) -> None:
        """What was refused is tried again at once."""
        with self._lock:
            self._next = 0.0
            self._changes += 1
            if self._state:
                self._state.update(refused={}, gone={}, moved={})

    def set_how(self, new_how: dict) -> dict:
        with self.file.changing() as d:
            d["alerting"] = check_how(d["alerting"], new_how)
            return d["alerting"]

    def remove(self) -> None:
        with self.file.changing() as d:
            if not d["telegram"]:
                raise _none()
            d["telegram"] = None

    def take_over(self) -> bool:
        """The two keys that config.ini had before 1.18.0, once: they stay
        there, for a way back, and are not read again."""
        token, chat = (self.cfg.alerts_telegram_token.strip(),
                       self.cfg.alerts_telegram_chat.strip())
        if not (token and chat):
            return False
        mark = hashlib.sha256(f"{token} {chat}".encode()).hexdigest()
        d = self.file.get()
        if d.get("telegram_taken") == mark or d["telegram"]:
            return False
        if not (_TOKEN.fullmatch(token) and _CHAT.fullmatch(chat)):
            return False
        with self.file.changing() as d:
            d["telegram_taken"] = mark
            d["telegram"] = {
                "id": secrets.token_hex(4), "on": True, "token": token,
                "chat": chat, "topic": 0, "critical": 0, "kinds": {},
                "by": "config.ini", "created": int(time.time()),
                "taken": True}
            if self.cfg.alerts_min_severity == "critical":
                # Only that was sent until now.
                d["alerting"]["grades"].update(
                    {k.id: 1 for k in KINDS.values() if k.grade == 2
                     and k.id not in d["alerting"]["grades"]})
        return True

    def blind(self) -> Msg | None:
        """Why it would tell of nothing."""
        if not self.cfg.history_enabled:
            return M("The history is switched off ([history] enabled in "
                     "config.ini): this server remembers no problems, so "
                     "there would be none to tell.",
                     "تاریخچه خاموش است (enabled در بخش [history] فایل "
                     "config.ini): این سرور هیچ مشکلی را به یاد نمی‌آورد، پس "
                     "چیزی برای خبر دادن نیست.")
        if not self.cfg.alerts_enabled:
            return M("Alerts are switched off ([alerts] enabled in "
                     "config.ini): no new problem would be told.",
                     "هشدارها خاموش‌اند (enabled در بخش [alerts] فایل "
                     "config.ini): از هیچ مشکل تازه‌ای خبر داده نمی‌شود.")
        return None

    # -- what is known ----------------------------------------------------
    def _load(self, rec: dict, now: float | None = None) -> dict:
        """Called with the lock."""
        if self._state is None:
            self._kept = self._read() or ""
            try:
                st = json.loads(self._kept or "null")
                st["rules"]["things"], st["rules"]["msgs"]  # noqa: B018
                self._state = st
                for m in st["rules"]["msgs"].values():
                    if m.pop("trying", None) and not m.get("sent"):
                        # The dashboard was stopped in the middle of it. If
                        # nobody answered then, see _gather.
                        if st.get("since"):
                            m["maybe"] = st["since"]
                        else:
                            m["sent"] = {"maybe": True, "text": ""}
            except (ValueError, TypeError, KeyError, AttributeError):
                self._state = None
        if not self._state or self._state["for"] != rec["id"]:
            # Another bot or group. What waits still waits.
            left = (Rules.unsaid(self._state["rules"], now or time.time())
                    if self._state else new())
            self._state = {"for": rec["id"], "rules": left, "last_ok": None,
                           "failed": None, "since": None, "tries": 0,
                           "refused": {}, "gone": {}, "moved": {}}
            self._next = 0.0
        return self._state

    def _read(self) -> str | None:
        if not self.store or not self.store.enabled:
            return None
        try:
            with self.store.reading() as read:
                got = read("SELECT value FROM meta WHERE key = ?", (KEY,))
            return got[0]["value"] if got else None
        except Unreadable:
            self._unread = self._unread or time.monotonic()
            if time.monotonic() - self._unread < UNREAD_S:
                raise _NotYet from None
            return None

    def _save(self) -> None:
        """Called with the lock. What cannot be written stays in memory."""
        text = json.dumps(self._state, ensure_ascii=False,
                          separators=(",", ":"))
        if text != self._kept:
            self._changes += 1
            if self.store and self.store.set_meta(KEY, text):
                self._kept = text

    # -- after every look at what is wrong ----------------------------------
    def note(self, events: list[dict], short: dict[str, Msg],
             event_of: Callable[[str, float], dict | None],
             now: float | None = None,
             hold: Callable[[dict], bool] = lambda _ev: False) -> None:
        rec = self.current()
        if not rec or not rec["on"]:
            return
        now, how = now or time.time(), self.how()
        by = {e["fingerprint"]: e for e in events}
        alerts = alerts_of(events, how["grades"], short)
        with self._lock:
            try:
                st = self._load(rec, now)
            except _NotYet:
                return
            rules = Rules(st["rules"])
            things = st["rules"]["things"]

            def ended(key: str) -> float | None:
                ev = event_of(key.partition("/")[0], things[key]["since"])
                return ev and ev["resolved_at"]
            rules.look(
                alerts, {"delay_s": self.cfg.alerts_warn_after * 60,
                         "quiet": how["quiet"], "zone": how["zone"]}, now,
                held=lambda a: hold(by[a.event]), ended=ended,
                told_before=(lambda a: bool(by[a.event].get("notified_at")))
                if rec.get("taken") else None, away=bool(st["since"]))
            self._save()

    def told_at(self, key: str) -> float | None:
        """Since when is this wrong, if a message about it has gone out?"""
        with self._lock:
            st = (self._state or {}).get("rules") or new()
            t = st["things"].get(key) or {}
            sent = (st["msgs"].get(t.get("msg") or "") or {}).get("sent")
            return t["since"] if sent else None

    def gap_told(self) -> list[float] | None:
        """The last time without a way out that a message has told of for
        the neighbour as well."""
        with self._lock:
            msgs = ((self._state or {}).get("rules") or new())["msgs"]
            return max(([m["begin"], m["end"]] for m in msgs.values()
                        if m["type"] == "gap" and m["also"]
                        and m.get("sent")), default=None)

    def tells(self, kind: str) -> bool:
        """Would it send a message about this kind now?"""
        how = self.how()["grades"]
        return self.on() and not self.blind() and not (
            self._state and self._state["refused"]
        ) and grade_of(kind, how) >= WARNING

    def hurry(self) -> None:
        """The way out is open again, as far as others can see."""
        if self._state and self._state["since"]:
            self._next = 0.0

    # -- sending -----------------------------------------------------------
    def due(self, now: float | None = None) -> bool:
        """Asked every second, by nobody who may wait."""
        rec = self.current()
        if not rec or not rec["on"] or self.stopping:
            return False
        now, st = now or time.time(), self._state
        if st is None or st["for"] != rec["id"]:
            return False            # note() begins it
        if now < self._next and self._next - now <= WAITS[-1]:
            return False
        if st["since"]:
            return True
        self.line.idle()
        like = (self.file.stamp(), self._changes)
        if self._still == like:
            return False
        with self._lock:
            job, waits = self._pick(rec, st, now)
            self._still = None if job or waits else like
            return job is not None

    def _pick(self, rec: dict, st: dict, now: float
              ) -> tuple[tuple | None, bool]:
        """The next call: (id of the message, its text, place or None for an
        edit), or None; and does one wait for its time? Called with the
        lock."""
        who, msgs, waits = self.who(), st["rules"]["msgs"], False
        dear, self._together = self._dear(st, now), False
        order = sorted(msgs.items(), key=lambda km: (
            bool(km[1].get("sent")), -km[1]["grade"], int(km[0])))
        for mid, m in order:
            sent, text = m.get("sent"), None
            if dear and m["grade"] < CRITICAL:
                waits = self._together = True
                continue
            if sent:
                if sent.get("dropped"):
                    m["same"] = True
                    continue
                text = text_of(m, who)
                m["same"] = _sha(text) == sent["text"]
                if m["same"]:
                    continue
                if m["type"] in ("end", "again", "still"):
                    m["same"] = True        # these say what was, once
                    continue
                if sent.get("maybe"):
                    # It may be there, and nobody knows which it is.
                    if any(i["is"] != "over" for i in m["items"]):
                        continue
                    m.update(sent=None, after=True, sound=False)
                    sent = None
            place = (tuple(sent["place"]) if sent else self._place(
                rec, st, m))
            if self._waits(st, place, now, m["grade"] >= CRITICAL):
                waits = True
                continue
            return (mid, text or text_of(m, who),
                    None if sent else place), waits
        return None, waits

    def _paid(self, st: dict, now: float) -> None:
        """Called with the lock, after each call."""
        cost, self.line.opened = self.line.opened, []
        st.setdefault("lines", []).extend([now, c] for c in cost)

    def _dear(self, st: dict, now: float) -> bool:
        """Is a new connection too much for what is not critical?"""
        st["lines"] = lines = [x for x in st.get("lines", ())
                               if now - DAY_S < x[0] <= now]
        return (not self.line.is_open() and sum(c for _, c in lines) >= LINES
                and now - lines[-1][0] < TOGETHER_S)

    def _place(self, rec: dict, st: dict, m: dict) -> tuple[str, int]:
        place = place_of(rec, m["grade"], m["group"])
        # A topic that was deleted: into the group, without one.
        return (place[0], 0) if _where(place) in st["gone"] else place

    def _waits(self, st: dict, place: tuple[str, int], now: float,
               critical: bool = True) -> bool:
        """A wait that began later than now is from before the clock was set
        back: it is over."""
        no = st["refused"].get(_where(place))
        if no and no.get("at", now) <= now < no["next"]:
            return True
        chat = str(place[0])
        begin, end = self._holds.get(chat, (0, 0))
        if begin <= now < end:
            return True
        lately = self._lately[chat] = [
            t for t in self._lately.get(chat, ()) if now - 60 < t <= now]
        # One of them is kept for what may not wait.
        return len(lately) >= A_MINUTE - (not critical)

    def step(self, now: float | None = None) -> None:
        """Send what is due, one after the other."""
        with self._sending:
            for _ in range(AT_ONCE):
                if not self._one(now or time.time()):
                    break
            self.line.idle()

    def _one(self, now: float) -> bool:
        rec = self.current()
        if self.stopping or not rec or not rec["on"]:
            return False
        with self._lock:
            try:
                st = self._load(rec, now)
            except _NotYet:
                return False
            if now < self._next and self._next - now <= WAITS[-1]:
                return False
            away = st["since"]
            job = None if away else self._pick(rec, st, now)[0]
            if not away and job is None:
                return False
        if away:
            return self._probe(rec, st, now)
        mid, text, place = job
        m = st["rules"]["msgs"].get(mid)
        if m is None:
            return True

        def sent() -> None:
            with self._lock:
                m["trying"] = now
                self._save()
        body: dict = {"text": text, "link_preview_options": {
            "is_disabled": True}}
        if place:
            chat = place[0]
            method = "sendMessage"
            body.update(chat_id=_id(chat),
                        disable_notification=not m["sound"])
            if place[1]:
                body["message_thread_id"] = place[1]
            to = (st["rules"]["msgs"].get(m.get("reply") or "") or {}).get(
                "sent") or {}
            # In another topic Telegram refuses it if that one was deleted.
            if to.get("id") and tuple(to["place"]) == tuple(place):
                body["reply_parameters"] = {
                    "message_id": to["id"],
                    "allow_sending_without_reply": True}
        else:
            chat = m["sent"]["place"][0]
            method = "editMessageText"
            body.update(chat_id=_id(chat), message_id=m["sent"]["id"])
        self._lately.setdefault(chat, []).append(now)
        try:
            status, said = self.line.call(rec["token"], method, body,
                                          sent if place else lambda: None)
        except NotSent as exc:
            with self._lock:
                self._paid(st, now)
                if isinstance(exc, Maybe) and place:
                    m["maybe"] = now
                if not (self.stopping and isinstance(exc, Maybe)):
                    m.pop("trying", None)
                self._lost(st, exc.why, now)
                self._save()
            return False
        with self._lock:
            self._paid(st, now)
            m.pop("trying", None)
            if "reply_parameters" in body and 400 <= status < 429 and (
                    refusal(status, said) == "other"):
                # Without it, it may go; what it answered is above it anyway.
                m.pop("reply", None)
                self._save()
                return True
            go_on = self._answer(rec, st, m, place, text, status, said, now)
            self._save()
        return go_on

    def _answer(self, rec: dict, st: dict, m: dict,
                place: tuple[str, int] | None, text: str, status: int,
                said: dict, now: float) -> bool:
        """Called with the lock. True: the next one may go."""
        if status >= 500:
            self._lost(st, M(f"Telegram answers with an error of its own "
                             f"({status}).",
                             f"تلگرام با خطای خودش جواب می‌دهد "
                             f"({i18n.fa(status)})."), now)
            return False
        where = place or tuple(m["sent"]["place"])
        # An answer that was cut off on the way is a yes as well.
        if 200 <= status < 300 and (said.get("ok") or not said):
            if place:
                m["sent"] = {"place": list(place), "text": _sha(text), "id": (
                    said.get("result") or {}).get("message_id")}
                if not m["sent"]["id"]:
                    m["sent"]["maybe"] = True
            else:
                m["sent"]["text"] = _sha(text)
            m["same"] = True
            st.update(last_ok=now)
            st["refused"].pop(_where(where), None)
            if not st["refused"]:
                st["failed"] = None
            return True
        no = refusal(status, said)
        if no == "busy":
            wait = (said.get("parameters") or {}).get("retry_after")
            wait = (min(wait, DAY_S) if type(wait) is int and wait > 0
                    else 30)
            # The other dashboards were told the same.
            self._holds[str(where[0])] = (
                now, now + wait + random.uniform(0.5, 5))
            return True
        if no == "same":
            m["sent"]["text"] = _sha(text)
            return True
        if no == "edit" and not place:
            m.update(sent=None, after=True, sound=False)
            return True
        if no == "topic" and place and place[1]:
            st["gone"][_where(place)] = now
            print("telegram: a topic is gone; its messages go to the group "
                  "without one", flush=True)
            return True
        if no == "other":
            # Tried again it would be refused again.
            print(f"telegram: a message was refused ({status})", flush=True)
            m["sent"] = {"dropped": True, "text": "", "place": list(where)}
            st["failed"] = {"at": now, "why": WHY[no]}
            return True
        if no == "moved":
            to = str(said["parameters"]["migrate_to_chat_id"])
            st["moved"][str(where[0])] = to if re.fullmatch(
                r"-?\d{3,20}", to) else ""
        st["failed"] = {"at": now, "why": WHY[no]}
        old = st["refused"].get(_where(where))
        tries = old["tries"] + 1 if old else 0
        if not old:
            print(f"telegram: {WHY[no]['en']}", flush=True)
        st["refused"][_where(where)] = {
            "no": no, "tries": tries, "at": now,
            "next": now + REFUSED_WAITS[min(tries, len(REFUSED_WAITS) - 1)]}
        if no == "token":           # the same for every place
            self._next = st["refused"][_where(where)]["next"]
            return False
        return True

    # -- nobody is there ---------------------------------------------------
    def _lost(self, st: dict, why: Msg, now: float) -> None:
        """Called with the lock."""
        if not st["since"]:
            st.update(since=now, tries=0)
            print(f"telegram: {why['en']}", flush=True)
        st["failed"] = {"at": now, "why": why}
        self._next = now + WAITS[min(st["tries"], len(WAITS) - 1)]
        st["tries"] += 1

    def _probe(self, rec: dict, st: dict, now: float) -> bool:
        """One small question, until there is an answer."""
        try:
            status, said = self.line.call(rec["token"], "getMe", {})
        except NotSent as exc:
            with self._lock:
                self._paid(st, now)
                self._lost(st, exc.why, now)
                self._save()
            return False
        with self._lock:
            self._paid(st, now)
        if status >= 500:
            with self._lock:
                self._lost(st, NOBODY, now)
                self._save()
            return False
        return self._opened(st, now)

    def _opened(self, st: dict, now: float) -> bool:
        """Telegram can be reached again. The neighbour is asked without the
        lock: it may be asking this server at the same moment."""
        since = st["since"] = min(st["since"], now)
        down, tunnel = self.tunnel(since, now), 0
        begin, end, told = since, now, {"told": False, "also": ""}
        if down:
            begin, end = min(down[0], since), down[1] or now
            tunnel = grade_of("tunnel", self.how()["grades"]) or 1
            asked = st["asked"] = min(st.get("asked", now), now)
            got = self.agreed(begin, end, now - asked >= AGREE_S)
            if got is None:
                self._next = now + WAITS[0]
                return False
            told = got
        with self._lock:
            self._gather(st, since, begin, end, now, tunnel, told)
            self._save()
        return True

    def _gather(self, st: dict, since: float, begin: float, end: float,
                now: float, tunnel: int, told: dict) -> None:
        """Called with the lock."""
        # No answer came, and yet the way was open right after it: then what
        # was sent has arrived. After a longer time it has not, or it says
        # nothing any more: it goes into the message about that time.
        for m in st["rules"]["msgs"].values():
            if m.pop("maybe", None) and not m.get("sent") \
                    and 0 <= now - since <= BLIP_S:
                m["sent"] = {"maybe": True, "text": ""}
        st.pop("asked", None)
        Rules(st["rules"]).gather(begin, end, now, tunnel, told["told"],
                                  told["also"])
        st.update(since=None, tries=0, failed=None)
        self._next = 0.0
        print("telegram: reached again", flush=True)

    # -- asked by somebody ---------------------------------------------------
    def topics(self, rows: list[str], save: Callable[[dict], None],
               held: Callable[[], Any] = contextlib.nullcontext
               ) -> list[dict]:
        """Make a topic for each of these rows that has none: [{row, name,
        ok, topic, why}]. Each one is kept (`save`) before the next is made,
        so none is ever made twice. `with held():` around both: raises if it
        could not be kept now."""
        rec = self.current()
        if not rec:
            raise _none()
        lang, line, out = self.who().lang, type(self.line)(), []
        try:
            for row in rows:
                if not self._topic(row, lang, line, save, held, out):
                    break
        finally:
            line.close()
        return out

    def _topic(self, row: str, lang: str, line: Any, save: Callable,
               held: Callable[[], Any], out: list[dict]) -> bool:
        """One of them. False: the next one would not work either."""
        name = (CRITICAL_TOPIC if row == "critical" else GROUPS[row])[lang]
        one = {"row": row, "name": name, "ok": False, "topic": 0, "why": None}
        try:
            with held():
                rec = self.current()
                if not rec or row not in without_topic(rec):
                    return True         # it has got one meanwhile
                status, said = line.call(
                    rec["token"], "createForumTopic",
                    {"chat_id": _id(rec["chat"]), "name": name}, once=True)
                made = (said.get("result") or {}).get("message_thread_id")
                if 200 <= status < 300 and isinstance(made, int):
                    one["topic"] = made
                    save({"critical": made} if row == "critical" else
                         {"kinds": {row: {"chat": "", "topic": made}}})
                    one["ok"] = True
                else:
                    one["why"] = no_topic(status, said)
        except Maybe:
            one["why"] = NO_TOPIC["maybe"]
        except NotSent as exc:
            one["why"] = exc.why
        except (SettingsError, oplock.Busy) as exc:
            if one["topic"]:
                one["why"] = M(
                    f"Telegram has made it, number {one['topic']}, and it "
                    f"could not be kept here: {exc.msg['en']} Type the "
                    "number in.",
                    f"تلگرام آن را ساخت، شمارهٔ {ltr(one['topic'])}، ولی اینجا "
                    f"ذخیره نشد: {exc.msg['fa']} شماره را خودت وارد کن.")
            elif not out:
                raise                   # nothing was done at all
            else:
                one["why"] = exc.msg
        out.append(one)
        return one["ok"]

    def test(self, only: str = "") -> list[dict]:
        """One message to every place that is set, or to that of the row
        `only`: [{groups, default, critical, ok, why}]. By whoever asks, on a
        line of its own."""
        rec = self.current()
        if not rec:
            raise _none()
        if only and only not in ROWS:
            raise _no("There is no such kind of alerts.",
                      "چنین نوعی از هشدار وجود ندارد.")
        to = {place_of_row(rec, only)} if only else places(rec).keys()
        line, who, out, wrong = type(self.line)(), self.who(), [], None
        until = time.monotonic() + 60
        try:
            for place, what in places(rec).items():
                if place not in to:
                    continue
                row = {**what, "chat": place[0], "topic": place[1],
                       "ok": False, "why": wrong, "moved": ""}
                out.append(row)
                if wrong:
                    continue
                if time.monotonic() > until:
                    row["why"] = NOBODY
                    continue
                body = {"chat_id": _id(place[0]), "text": trial(
                    who, [GROUPS[g] for g in what["groups"]],
                    what["default"], what["critical"], time.time()),
                    "link_preview_options": {"is_disabled": True}}
                if place[1]:
                    body["message_thread_id"] = place[1]
                try:
                    status, said = line.call(rec["token"], "sendMessage",
                                             body)
                except NotSent as exc:
                    row["why"] = wrong = exc.why
                    continue
                row["ok"] = 200 <= status < 300 and bool(said.get("ok"))
                if row["ok"]:
                    self._works(rec, place)
                    continue
                no = refusal(status, said) if status < 500 else ""
                row["why"] = WHY.get(no) or (NOBODY if not no
                                             else WHY["other"])
                if no == "moved":
                    row["moved"] = str(
                        said["parameters"]["migrate_to_chat_id"])
                if no == "token":
                    wrong = row["why"]
        finally:
            line.close()
        self._tested(rec, out)
        return out

    def _tested(self, rec: dict, rows: list[dict]) -> None:
        """How the last test went, for the row of each topic."""
        with self._lock, contextlib.suppress(_NotYet):
            if not self._of_now(rec):
                return
            st = self._load(rec)
            was = st.get("tests") or {}
            now = {_where(p) for p in places(rec)}
            st["tests"] = {k: v for k, v in was.items() if k in now} | {
                _where((r["chat"], r["topic"])): {
                    "at": time.time(), "ok": r["ok"], "why": r["why"]}
                for r in rows}
            self._save()

    def _of_now(self, rec: dict) -> bool:
        """Is it the bot and the group of now? A test takes a while."""
        return (self.current() or {}).get("id") == rec["id"]

    def _works(self, rec: dict, place: tuple[str, int]) -> None:
        with self._lock, contextlib.suppress(_NotYet):
            if not self._of_now(rec):
                return
            st = self._load(rec)
            st["gone"].pop(_where(place), None)
            st["refused"].pop(_where(place), None)
            st["last_ok"] = time.time()
            if not st["refused"] and not st["since"]:
                st["failed"] = None
            self._save()

    def view(self) -> dict:
        """For admins; never the token. The state is the running service's,
        or, from a command, what that has written down."""
        rec, how = self.current(), self.how()
        out: dict = {
            "set": bool(rec), "how": how,
            "lang": how["lang"] or self.cfg.language,
            "delay_min": self.cfg.alerts_warn_after,
            "groups": [{"id": g, "name": GROUPS[g], "kinds": [
                {"id": k.id, "name": k.name, "default": k.grade,
                 "grade": grade_of(k.id, how["grades"])}
                for k in KINDS.values() if k.group == g]} for g in GROUPS]}
        if not rec:
            return out
        out.update({k: rec[k] for k in ("on", "chat", "topic", "critical",
                                        "kinds", "by", "created")},
                   blind=self.blind(), **self.health(rec))
        tests: dict = {}
        with self._lock, contextlib.suppress(_NotYet):
            tests = dict(self._load(rec).get("tests") or {})
        out["rows"] = [{"id": r, "chat": p[0], "topic": p[1],
                        "test": tests.get(_where(p))}
                       for r in ROWS for p in [place_of_row(rec, r)]]
        out["missing"] = [{"id": r, "name": CRITICAL_TOPIC if r == "critical"
                           else GROUPS[r]} for r in without_topic(rec)]
        return out

    def preview(self, new_how: dict) -> list[str]:
        """Two messages as they would look with these settings, which are
        not kept."""
        how = check_how(self.how(), new_how)
        return samples(Who(self.cfg.display_name,
                           how["lang"] or self.cfg.language, how["zone"],
                           how["link"]), time.time())

    def health(self, rec: dict | None = None) -> dict:
        """How it goes: no ID of a group but in `moved` and `where`, which
        are for admins."""
        rec = rec or self.current()
        nothing = {"last_ok": None, "waiting": None, "why": None,
                   "since": None, "gone": 0, "moved": {}, "where": []}
        if not rec:
            return nothing
        with self._lock:
            try:
                st = self._load(rec)
            except _NotYet:
                return nothing
            waiting = [m for m in st["rules"]["msgs"].values()
                       if not m.get("sent")]
            why = (st["failed"] or {}).get("why")
            if waiting and not why and any(
                    a <= time.time() < b for a, b in self._holds.values()):
                why = WHY["busy"]
            if waiting and not why and self._together:
                why = WHY["together"]
            return {"last_ok": st["last_ok"], "waiting": len(waiting),
                    "why": why, "since": st["since"],
                    "gone": len(st["gone"]), "moved": dict(st["moved"]),
                    "refused": sorted({r["no"] for r in
                                       st["refused"].values()}),
                    "where": sorted(st["gone"])}

    def stop(self) -> None:
        """What is on its way is not waited for. It counts as sent if the way
        is open right after the next start (_gather)."""
        self.stopping = True
        self.line.cut()


def _id(chat: str) -> int | str:
    return chat if chat.startswith("@") else int(chat)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _none() -> SettingsError:
    return SettingsError("Telegram is not set up.", "تلگرام تنظیم نشده است.")


__all__ = ["OLD_S", "Line", "Maybe", "NotSent", "Telegram"]
