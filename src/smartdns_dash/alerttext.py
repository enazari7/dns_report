"""The words of a message about alerts, in one language: plain text, for any
way of sending it.

    🔴 DNS-01 · Critical
    sniproxy is not running
    since 14:05 (Tehran)
    #DNS_01

The first line begins with this server's name and the last one is a tag made
of it: several servers may write to one group. What a message says does not
change by itself while time goes by; if it did, it would have to be sent
again and again.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass

from . import i18n
from .alertkinds import CRITICAL, KINDS, clean, isolated
from .alertrules import OFTEN, zone_of
from .i18n import M

MOST_LINES, MOST_PAST = 25, 10
MOST_TEXT = 4096                # Telegram's own, for one message
RED, AMBER, OVER, NEXT = "🔴", "🟠", "✅", "➡️"

CRITICAL_, WARNING_, OVER_ = (M("Critical", "بحرانی"), M("Warning", "هشدار"),
                              M("Over", "برطرف شد"))
_CITY = {"Tehran": "تهران", "Istanbul": "استانبول", "Dubai": "دبی",
         "Baghdad": "بغداد", "Kabul": "کابل", "Berlin": "برلین",
         "London": "لندن", "Paris": "پاریس", "Amsterdam": "آمستردام",
         "Helsinki": "هلسینکی", "UTC": "UTC"}


@dataclass(frozen=True)
class Who:
    """Whose messages these are, and for whom."""
    name: str
    lang: str = "en"
    zone: str = "Asia/Tehran"
    link: str = ""


def tag(name: str) -> str:
    """#DNS_01: one word for Telegram, whatever the name is."""
    word = re.sub(r"[^\w]+", "_", clean(name, 40)).strip("_")
    return "#" + (word if re.search(r"[^\W\d_]", word)
                  else f"server_{word or 1}")


class _Words:
    def __init__(self, who: Who, sent_at: float):
        self.who, self.fa = who, who.lang == "fa"
        self.zone = zone_of(who.zone)
        self.day = self._here(sent_at).date()
        city = who.zone.rpartition("/")[2].replace("_", " ")
        self.city = _CITY.get(city, city) if self.fa else city

    def _here(self, ts: float) -> dt.datetime:
        return dt.datetime.fromtimestamp(ts, self.zone)

    def say(self, en: str, fa: str) -> str:
        return fa if self.fa else en

    def at(self, ts: float) -> str:
        """14:05; with its day, if that is not the day of the message."""
        t = self._here(ts)
        text = t.strftime("%H:%M" if t.date() == self.day
                          else "%Y-%m-%d %H:%M")
        return isolated(i18n.fa(text)) if self.fa else text

    def zoned(self, text: str) -> str:
        return f"{text} ({self.city})"

    def span(self, a: float, b: float) -> str:
        return self.say(f"from {self.at(a)} to {self.at(b)}",
                        f"از {self.at(a)} تا {self.at(b)}")

    def long(self, secs: float) -> str:
        if secs < 60:
            return self.say("under a minute", "کمتر از یک دقیقه")
        return i18n.pick(i18n.lasted(secs), self.who.lang)

    def n(self, n: int) -> str:
        return i18n.fa(n) if self.fa else str(n)

    def often(self, item: dict) -> str:
        return self.say(
            f"comes and goes: {item['times']} times since "
            f"{self.at(item['first'])}",
            f"می‌آید و می‌رود: {self.n(item['times'])} بار از "
            f"{self.at(item['first'])}")

    def grade(self, grade: int) -> tuple[str, str]:
        return ((RED, self.say(**_kw(CRITICAL_))) if grade >= CRITICAL
                else (AMBER, self.say(**_kw(WARNING_))))


def _kw(msg: i18n.Msg) -> dict:
    return {"en": msg["en"], "fa": msg["fa"]}


def _alone(w: _Words, i: dict) -> tuple[str, str, list[str]]:
    """(icon, a word for the head, the lines) of a message about one."""
    what, lang = i["what"][w.who.lang], w.who.lang
    icon, word = w.grade(i["grade"])
    if i["is"] == "over":
        lines = [what, w.zoned(w.span(i["since"] if i["times"] < OFTEN
                                      else i["first"], i["ended"]))]
        if i["times"] >= OFTEN:
            lines.append(w.often(i))
        else:
            lines[1] += w.say(", ", "، ") + w.long(i["ended"] - i["since"])
        return OVER, OVER_[lang], lines
    if i["is"] == "worse":
        return NEXT, w.say("Has changed", "تغییر کرد"), [
            what, w.say("See the newer message.", "پیام تازه‌تر را ببین.")]
    lines = [what, w.zoned(w.say(f"since {w.at(i['since'])}",
                                 f"از {w.at(i['since'])}"))]
    if i["times"] >= OFTEN:
        lines[1] = w.zoned(w.often(i))
    elif i["times"] > 1:
        lines[1] += w.say(f", {i['times']} times within an hour",
                          f"، {w.n(i['times'])} بار در یک ساعت")
    return icon, word, lines


def _line(w: _Words, i: dict) -> str:
    """One of a list."""
    icon = {"over": OVER, "worse": NEXT}.get(i["is"]) or w.grade(
        i["grade"])[0]
    when = (w.span(i["since"], i["ended"]) if i["is"] == "over"
            else w.often(i) if i["times"] >= OFTEN else w.at(i["since"]))
    return f"{icon} {i['what'][w.who.lang]} ({when})"


def _list(w: _Words, items: list[dict]) -> list[str]:
    lines = [_line(w, i) for i in items[:MOST_LINES]]
    if (more := len(items) - MOST_LINES) > 0:
        lines.append(w.say(f"and {more} more", f"و {w.n(more)} مورد دیگر"))
    return lines


def _gap(w: _Words, m: dict) -> tuple[str, str, list[str]]:
    """After a time in which nothing could be sent."""
    items, lines = m["items"], []
    left = [i for i in items if i["is"] not in ("over", "worse")]
    often = len(m["outages"]) >= OFTEN
    if m["cause"] != "told":
        when = f"{w.zoned(w.span(m['begin'], m['end']))}" + w.say(
            ", ", "، ") + w.long(m["end"] - m["begin"])
        if often:
            n, first, last = (len(m["outages"]), m["outages"][0],
                              m["outages"][-1])
            when = w.zoned(w.say(
                f"comes and goes: {n} times since {w.at(first[0])}, the "
                f"last time {w.span(*last)}",
                f"می‌آید و می‌رود: {w.n(n)} بار از {w.at(first[0])}، آخرین بار "
                f"{w.span(*last)}"))
        also = isolated(clean(m["also"])) if w.fa else clean(m["also"])
        lines.append((w.say("The tunnel was down", "تونل قطع بود")
                      if m["cause"] == "tunnel" else
                      w.say("Telegram could not be reached",
                            "تلگرام در دسترس نبود"))
                     + (w.say(f", for {also} as well", f"، برای {also} هم")
                        if also else "") + ":")
        lines.append(when)
    if items:
        lines.append(w.say("Still open:", "هنوز باز است:") if left else
                     w.say("What was open:", "آنچه باز بود:"))
        lines += _list(w, items)
    if past := m["past"]:
        lines.append(w.say("Over by now:", "تا حالا برطرف شده:"))
        lines += [f"· {p['what'][w.who.lang]} ({w.at(p['since'])})"
                  for p in past[:MOST_PAST]]
        if (more := len(past) - MOST_PAST) > 0:
            lines.append(w.say(f"and {more} more",
                               f"و {w.n(more)} مورد دیگر"))
    if left:
        icon, word = w.grade(max(i["grade"] for i in left))
        return icon, w.say("Open again", "دوباره وصل شد")\
            if m["cause"] != "told" else word, lines
    return OVER, OVER_[w.who.lang], lines


def _several(w: _Words, m: dict) -> tuple[str, str, list[str]]:
    items = m["items"]
    left = [i for i in items if i["is"] not in ("over", "worse")]
    n = len(items)
    count = w.say(f"{n} problems", f"{w.n(n)} مشکل")
    icon = w.grade(max(i["grade"] for i in left))[0] if left else OVER
    if m["type"] == "summary":
        head = [w.say("Still wrong after the quiet hours:",
                      "پس از ساعت‌های آرام هنوز هست:")]
    elif m["type"] == "still":
        head = [w.say("Still not over:", "هنوز برطرف نشده:")]
    else:
        head = []
    return icon, count if left else OVER_[w.who.lang], head + _list(w, items)


def text_of(m: dict, who: Who) -> str:
    """What this message (alertrules.py) says now."""
    w = _Words(who, m["at"])
    items = m["items"]
    if m["type"] == "gap":
        icon, word, lines = _gap(w, m)
    elif len(items) != 1:
        icon, word, lines = _several(w, m)
    else:
        i = items[0]
        icon, word, lines = _alone(w, i)
        if m["type"] == "end":
            word += w.say(" after ", " پس از ") + w.long(
                i["ended"] - (i["since"] if i["times"] < OFTEN
                              else i["first"]))
            lines = lines[:1]
        elif m["type"] == "still":
            word += w.say(", still not over", "، هنوز برطرف نشده")
        elif m["type"] == "again":
            word += w.say(", again", "، دوباره")
    return _whole(w, icon, word, lines)


def _whole(w: _Words, icon: str, word: str, lines: list[str]) -> str:
    name = clean(w.who.name, 40)
    out = [f"{icon} {isolated(name) if w.fa else name} · {word}", *lines]
    # A line that begins with a Latin name would run left to right.
    out = [(i18n.RLM if w.fa else "") + line for line in out]
    end = [*([w.who.link] if w.who.link else []), tag(w.who.name)]
    # Longer, and Telegram refuses it. It counts as UTF-16 does.
    if _long([*out, *end]) > MOST_TEXT:
        while len(out) > 1 and _long([*out, "…", *end]) > MOST_TEXT:
            out.pop()
        out.append("…")
    # Half a character, from a name in a file, cannot be sent at all.
    return "\n".join([*out, *end]).encode("utf-8", "replace").decode()


def _long(lines: list[str]) -> int:
    return len("\n".join(lines).encode("utf-16-le", "replace")) // 2


def trial(who: Who, groups: list[i18n.Msg], default: bool, critical: bool,
          now: float) -> str:
    """What "Send a test message" writes to one place."""
    w = _Words(who, now)
    goes = [g[who.lang] for g in groups]
    if critical:
        goes.insert(0, w.say("everything critical", "همهٔ موارد بحرانی"))
    if default and not goes:
        goes.append(w.say("everything", "همه چیز"))
    return _whole(w, "✔️", w.say("Test", "آزمایش"), [
        w.say("Messages arrive here.", "پیام‌ها به اینجا می‌رسند."),
        w.say("For: ", "برای: ") + w.say(", ", "، ").join(goes),
        w.zoned(w.at(now))])


def samples(who: Who, now: float) -> list[str]:
    """For the settings: something critical, and the same when it is over."""
    kind = KINDS["tunnel"]
    item = {"key": "", "what": kind.name, "grade": CRITICAL,
            "group": kind.group, "since": now - 480, "ended": None,
            "times": 1, "first": now - 480, "is": "on"}
    m = {"type": "one", "at": now, "sound": True, "items": [item],
         "grade": CRITICAL, "group": kind.group}
    over = {**item, "is": "over", "ended": now - 60}
    return [text_of(m, who), text_of({**m, "items": [over]}, who)]
