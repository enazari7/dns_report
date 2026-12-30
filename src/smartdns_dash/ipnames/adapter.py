"""`ip-assignments-v1`: the API of a system that manages the users.

All of it is GET, below `/api/ip-assignments/`, with `Authorization: Bearer`,
and all times are UTC:

    health     its clock, and how far back it knows
    changes    ?since=<cursor>&limit=, what began or ended since; from 0 on
               it is everything that is still kept there
    current    ?page=&per_page=, every assignment that is open now

Only this module knows that. Another system would get another class with the
same four methods, and a name in KINDS.

An answer is taken as it was agreed or not at all: no field is guessed, and a
row that does not fit is left out and counted. What a wrong answer had
instead is told by the names of its fields, never by their values.
"""

from __future__ import annotations

import email.utils
import ipaddress
import json
import re
import time
import unicodedata
import urllib.parse
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .. import i18n, outbound
from ..i18n import M
from ..settings import SettingsError

TIMEOUT_S = 15
MOST_BYTES = 4 * 2 ** 20            # of one answer: 5000 rows are about 1 MB
MOST_ROWS = 5000                    # that may be asked for at once
MOST_NAME = 200                     # letters of a user name
FEW_ROWS = 3                        # that are wrong, and no other shape
FIELDS = ("ip", "username", "start", "end")
# May be there. The number of the subscription tells two assignments apart
# that are the same otherwise, the display name is what else the user is
# called, and `user_id` is not used.
EXTRA = ("subscription_id", "display_name", "user_id")
_TIME = re.compile(r"(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.\d{1,9})?"
                   r"(Z|[+-]\d\d:\d\d)")
_YEARS = (946684800, 4102444800)        # 2000 to 2100


class Trouble(SettingsError):
    """`kind`: token, denied, cursor, shape, answer or down."""

    def __init__(self, kind: str, en: str, fa: str):
        super().__init__(en, fa)
        self.kind = kind


@dataclass(frozen=True)
class Row:
    ip: str
    user: str
    start: int
    end: int | None
    ref: int = 0        # which assignment, where the other system numbers them
    shown: str = ""     # what else the user is called, if anything


@dataclass
class Health:
    fields: list[str]                   # the names of all it has
    ahead: float | None = None          # its clock, in seconds
    days: int | None = None             # it keeps
    oldest: int | None = None           # that it knows


@dataclass
class Page:
    rows: list[Row]
    skipped: int = 0                    # rows that did not fit
    lacking: int = 0                    # of those, without one of FIELDS
    cursor: str = ""                    # changes: for the next time
    more: bool | None = False           # current: None if it does not say
    total: int = 0                      # current: of all pages together
    missing: Counter = field(default_factory=Counter)
    strange: Counter = field(default_factory=Counter)


def visible(text: str) -> str:
    """Marks that nobody sees, or that turn the text around, are written out:
    two users whose names look the same must not. Persian needs its
    zero-width non-joiner."""
    return "".join(
        c if c == "\u200c" or unicodedata.category(c)[0] != "C"
        and c not in "\u2028\u2029" else f"\\u{ord(c):04x}" for c in text)


def _seconds(value: object) -> int | None:
    """A time with its zone, as seconds; None if it is anything else."""
    m = _TIME.fullmatch(value) if isinstance(value, str) else None
    if not m:
        return None
    try:
        at = datetime.fromisoformat(
            f"{m[1]}T{m[2]}{'+00:00' if m[3] == 'Z' else m[3]}").timestamp()
    except (ValueError, OverflowError):
        return None
    return int(at) if _YEARS[0] <= at < _YEARS[1] else None


def _ip(value: object) -> str:
    try:
        ip = ipaddress.ip_address(value) if isinstance(value, str) else None
    except ValueError:
        return ""
    if ip is None or getattr(ip, "scope_id", None):
        return ""
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _row(item: object, page: Page) -> None:
    """Into the page, or why it does not fit."""
    if not isinstance(item, dict):
        page.missing.update(FIELDS)
        page.skipped += 1
        page.lacking += 1
        return
    page.strange.update(_word(k) for k in item if k not in FIELDS + EXTRA)
    wrong = [k for k in FIELDS if k not in item]
    page.lacking += bool(wrong)
    ip, user = _ip(item.get("ip")), item.get("username")
    start, end = _seconds(item.get("start")), item.get("end")
    until = None if end is None else _seconds(end)
    if start is not None and until == start - 1:
        # It ends in the second before the next one, and was over in its own
        # first second.
        until = start
    ref = item.get("subscription_id") or 0
    if not ip:
        wrong.append("ip")
    if not (isinstance(user, str) and 0 < len(user.strip()) <= MOST_NAME):
        wrong.append("username")
    if start is None:
        wrong.append("start")
    if end is not None and (until is None
                            or start is not None and until < start):
        wrong.append("end")
    if not isinstance(ref, int) or isinstance(ref, bool) or not (
            0 <= ref < 2 ** 63):
        wrong.append("subscription_id")
    also = item.get("display_name")
    also = visible(also.strip())[:MOST_NAME] if isinstance(also, str) else ""
    if wrong:
        page.missing.update(set(wrong))
        page.skipped += 1
        return
    page.rows.append(Row(ip, visible(user.strip()), start, until,
                         ref, also))


def _word(text: object) -> str:
    """A name of a field, as somebody else wrote it."""
    return visible(str(text))[:40]


def _shape(missing: Iterable[str], strange: Iterable[str], where: str
           ) -> Trouble:
    no = ", ".join(sorted(set(missing)))
    there = ", ".join(sorted(set(strange))[:20])
    return Trouble(
        "shape",
        f"The answer to `{where}` is not of the shape that was agreed. "
        f"Missing, or not as agreed: {no}."
        + (f" There instead: {there}." if there else ""),
        f"جواب {i18n.ltr(where)} به شکلی که قرار بود نیست. نیست یا جور دیگری "
        f"است: {i18n.ltr(no)}."
        + (f" به‌جایش هست: {i18n.ltr(there)}." if there else ""))


class IpAssignmentsV1:
    PATH = "/api/ip-assignments/"

    def __init__(self, url: str, token: str, pin: str = "",
                 ask: Callable | None = None):
        self.url, self.token, self.pin = url.rstrip("/"), token, pin
        self._ask = ask or outbound.ask

    # -- asking --------------------------------------------------------
    def _get(self, what: str, **params: object
             ) -> tuple[object, outbound.Answer]:
        """The JSON of an answer. The token goes into the header and nowhere
        else."""
        url = self.url + self.PATH + what
        if params:
            url += "?" + urllib.parse.urlencode(params)
        try:
            got = self._ask("GET", url, {
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json"}, pin=self.pin,
                timeout=TIMEOUT_S, most=MOST_BYTES)
        except outbound.Failed as exc:
            raise Trouble("down", exc.msg["en"], exc.msg["fa"]) from None
        if got.status != 200:
            raise self._refusal(what, got, "since" in params)
        if len(got.body) > MOST_BYTES:
            raise Trouble(
                "answer", f"The answer to `{what}` is longer than "
                f"{MOST_BYTES >> 20} MB and was not read.",
                f"جواب {i18n.ltr(what)} بیشتر از {i18n.fa(MOST_BYTES >> 20)} "
                "مگابایت است و خوانده نشد.")
        try:
            return json.loads(got.body), got
        except (ValueError, RecursionError):
            raise Trouble(
                "answer", f"The answer to `{what}` is not JSON. Is the base "
                "address right?", f"جواب {i18n.ltr(what)} از نوع JSON نیست. "
                "آدرس پایه درست است؟") from None

    def _refusal(self, what: str, got: outbound.Answer, since: bool
                 ) -> Trouble:
        said = self._own_words(got.body)
        en = f' It says: "{said}"' if said else ""
        fa = f" می‌گوید: «{i18n.ltr(said)}»" if said else ""
        if got.status == 403:
            return Trouble(
                "denied", f"The other system does not let this server in "
                f"({got.status}).{en} The address with which this server "
                "reaches it has to be on its list of allowed ones. That can "
                "be a private address; the other system's own log shows "
                "which one it is. And its API has to be switched on.",
                f"آن سیستم این سرور را راه نمی‌دهد ({i18n.fa(got.status)})."
                f"{fa} آدرسی که این سرور با آن به آنجا می‌رسد باید در فهرست "
                "مجازهای آن باشد. این آدرس می‌تواند خصوصی باشد؛ لاگ خود آن "
                "سیستم نشانش می‌دهد. API آن هم باید روشن باشد.")
        if got.status == 401:
            return Trouble(
                "token", f"The other system does not take this token "
                f"({got.status}).{en} If it says that no token is set up, "
                "make one there first. Otherwise this one is wrong or was "
                "revoked: type in the right one.",
                f"آن سیستم این توکن را نمی‌پذیرد ({i18n.fa(got.status)}).{fa} "
                "اگر می‌گوید توکنی تنظیم نشده، اول آنجا یکی بساز. وگرنه این "
                "توکن اشتباه یا باطل است: درستش را وارد کن.")
        if since and got.status in (400, 404, 409, 410, 412, 416, 422):
            return Trouble("cursor", f"It does not know this cursor any more "
                           f"({got.status}).{en}", "این نشانگر را دیگر "
                           f"نمی‌شناسد ({i18n.fa(got.status)}).{fa}")
        if 300 <= got.status < 400:
            return Trouble(
                "answer", f"It sends us to another address ({got.status}), "
                "and that is not followed. Type in the address that it "
                "answers on itself.",
                f"ما را به آدرس دیگری می‌فرستد ({i18n.fa(got.status)}) که دنبال "
                "نمی‌شود. آدرسی را وارد کن که خودش روی آن جواب می‌دهد.")
        return Trouble(
            "answer", f"It answered `{what}` with an error ({got.status})."
            f"{en}" + (" Is the base address right?"
                       if got.status == 404 else ""),
            f"به {i18n.ltr(what)} با خطا جواب داد ({i18n.fa(got.status)}).{fa}"
            + (" آدرس پایه درست است؟" if got.status == 404 else ""))

    def _own_words(self, body: bytes) -> str:
        """Its own `error`: a text from outside, that might even repeat what
        we sent."""
        try:
            said = json.loads(body[:65536])["error"]
        except (ValueError, KeyError, TypeError, IndexError, RecursionError):
            return ""
        if not isinstance(said, str):
            return ""
        return visible(said.replace(self.token, "***").strip())[:200]

    @staticmethod
    def _page(said: object, what: str, need: dict[str, type | tuple],
              going: bool = False) -> Page:
        """`going`: rows of this shape have been taken before. Then one with
        a value that is none is left out, though it came alone; else it would
        come again and again, and nothing after it."""
        page = Page([])
        if not isinstance(said, dict):
            raise _shape(need, (), what)
        wrong = [k for k, kind in need.items() if k not in said
                 or not isinstance(said[k], kind)
                 or kind is not bool and isinstance(said[k], bool)]
        if wrong:
            raise _shape(wrong, (_word(k) for k in said if k not in need),
                         what)
        if len(said["items"]) > MOST_ROWS:
            raise Trouble("answer", f"More than {MOST_ROWS} rows in one "
                          "answer.", f"بیشتر از {i18n.fa(MOST_ROWS)} ردیف در "
                          "یک جواب.")
        for item in said["items"]:
            _row(item, page)
        if page.skipped and not page.rows and (
                not going or page.lacking or page.skipped > FEW_ROWS):
            raise _shape(page.missing, page.strange, what)
        return page

    # -- what the rest of the program asks for -------------------------
    def changes(self, cursor: str = "", since: float | None = None,
                limit: int = 1000) -> Page:
        """What began or ended after `cursor`, or, without one, `since` a
        time; without either all that the other system still has. (Without
        `since` it would tell the last 30 days only.)"""
        said, _ = self._get("changes", limit=limit, since=cursor or (
            "0" if since is None else time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(since))))
        page = self._page(said, "changes", {
            "items": list, "next_cursor": (str, int, type(None)),
            "has_more": bool}, going=bool(cursor))
        page.cursor = str(said["next_cursor"] if said["next_cursor"]
                          is not None else "").strip()
        page.more = said["has_more"]
        if (len(page.cursor) > 200 or (not page.cursor and said["items"])
                or not page.cursor.isascii()
                or not page.cursor.isprintable()):
            raise _shape(["next_cursor"], (), "changes")
        if page.more and page.cursor in ("", cursor):
            raise Trouble("answer", "It says that there is more, and gives "
                          "the same cursor again.", "می‌گوید باز هم هست، ولی "
                          "همان نشانگر قبلی را می‌دهد.")
        return page

    def current(self, page: int, per_page: int = MOST_ROWS) -> Page:
        """One page of what is open now; pages count from 1."""
        said, _ = self._get("current", page=page, per_page=per_page)
        got = self._page(said, "current", {"items": list, "total": int})
        got.total = said["total"]
        more = said.get("has_more")
        got.more = more if isinstance(more, bool) else None
        return got

    def health(self) -> Health:
        """Only its own time matters. Without one it is the time that HTTP
        has in an answer, which may be that of something in between."""
        began = time.time()
        said, got = self._get("health")
        ended = time.time()
        if not isinstance(said, dict):
            return Health([], self._ahead(self._date(got), began, ended))
        there = _seconds(said.get("server_time_utc"))
        days = said.get("retention_days")
        return Health(
            [_word(k) for k in said][:20],
            self._ahead(self._date(got) if there is None else there,
                        began, ended),
            days if type(days) is int and 0 < days < 36500 else None,
            _seconds(said.get("oldest_record_utc")))

    @staticmethod
    def _ahead(there: float | None, began: float, ended: float
               ) -> float | None:
        """Its seconds are cut off: half of one on average."""
        return None if there is None else there + 0.5 - (began + ended) / 2

    @staticmethod
    def _date(got: outbound.Answer) -> float | None:
        try:
            date = email.utils.parsedate_to_datetime(
                got.headers.get("date", ""))
            # In HTTP it is always UTC, also where it does not say so.
            return (date if date.tzinfo else
                    date.replace(tzinfo=timezone.utc)).timestamp()
        except (ValueError, TypeError, IndexError, OverflowError):
            return None

    def test(self) -> list[dict]:
        """One step after the other: {what, ok, said}. The first that fails
        is the last."""
        steps: list[dict] = []

        def say(what: str, ok: bool, said: i18n.Msg) -> None:
            steps.append({"what": what, "ok": ok, "said": said})
        try:
            h = self.health()
            en, fa = "It answers.", "جواب می‌دهد."
            if h.days:
                en += f" It keeps {h.days} days."
                fa += f" {i18n.fa(h.days)} روز را نگه می‌دارد."
            if h.oldest:
                when = i18n.at(h.oldest, "%Y-%m-%d %H:%M")
                en += f" Its oldest row is of {when['en']}."
                fa += f" قدیمی‌ترین ردیفش از {when['fa']} است."
            if not (h.days or h.oldest):
                there = ", ".join(h.fields) or "-"
                en += f" Its fields: {there}."
                fa += f" فیلدهایش: {i18n.ltr(there)}."
            say("health", True, M(en, fa))
            if h.ahead is None:
                say("clock", True, M(
                    "Its clock is not known: the answer has no time.",
                    "ساعتش معلوم نیست: جواب زمان ندارد."))
            else:
                n = round(abs(h.ahead))
                say("clock", n <= MOST_APART_S, M(
                    f"The two clocks are {n} seconds apart.",
                    f"دو ساعت {i18n.fa(n)} ثانیه با هم فرق دارند."))
            for what, page in (("changes", self.changes(limit=100)),
                               ("current", self.current(1, 100))):
                en = f"{len(page.rows)} rows as agreed."
                fa = f"{i18n.fa(len(page.rows))} ردیف درست."
                if page.skipped:
                    no = ", ".join(sorted(page.missing))
                    en += f" {page.skipped} do not fit: {no}."
                    fa += (f" {i18n.fa(page.skipped)} ردیف جور نیست: "
                           f"{i18n.ltr(no)}.")
                if page.strange:
                    more = ", ".join(sorted(page.strange)[:20])
                    en += f" Fields that are not used: {more}."
                    fa += f" فیلدهای بی‌استفاده: {i18n.ltr(more)}."
                say(what, not page.skipped, M(en, fa))
        except Trouble as exc:
            say(exc.kind, False, exc.msg)
        return steps


# So many seconds between the clocks, and names are wrong around a change.
MOST_APART_S = 60
KINDS = {"ip-assignments-v1": IpAssignmentsV1}
KIND = "ip-assignments-v1"
