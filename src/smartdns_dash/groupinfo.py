"""What the admins say about the groups of the domain list.

It is kept in choices.json, never in the domain list:

    kinds       {group: "game" | "download" | "other"}: the three that are
                always there, where 1.16.0 kept them
    own_kinds   {id: {en, fa, colour, by, at}}: kinds that an admin added
    groups      {group: {kind?, pin?, platforms?, en?, fa?, by, at}}: only
                what was said; `kind` is one of own_kinds
    parts       {name: {part, by, at}}: a name that is a download, or play,
                whatever its numbers say (parts.py)

A dashboard before 1.17.0 keeps the last three and does not look at them, so
nothing of it may go under `kinds`: it would refuse the whole file.

What is said of a group that is not on the list stays in the file, for a
change of the list that is taken back, and is shown nowhere.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
import secrets
import time
import unicodedata
from collections.abc import Callable, Collection, Iterable

from . import i18n, parts
from .i18n import M
from .keptfile import KeptFile
from .settings import SettingsError
from .sources import domains as dom

FIXED = ("game", "download", "other")
PLATFORMS = ("playstation", "xbox", "pc", "mobile", "nintendo")
COLOURS = 8                     # style.css: .kd-1 to .kd-8
MOST_KINDS = 12
MOST_PARTS = 500
NAME_MOST = 40
# To choose from, not there by themselves. The same on every server, so that
# a file of one means the same on another.
OFFERED = {
    "streaming": ("Streaming", "پخش آنلاین", 4),
    "browser": ("Browser and search", "مرورگر و جست‌وجو", 3),
    "system": ("Operating system", "سیستم‌عامل", 5),
    "chat": ("Chat and social", "گفت‌وگو و شبکهٔ اجتماعی", 6),
    "work": ("Work tools", "ابزار کار", 7),
    "ads": ("Ads and analytics", "تبلیغات و آمار", 8),
    "ai": ("AI tools", "ابزار هوش مصنوعی", 2),
}
OWN_ID = re.compile("own-[0-9a-f]{8}")
# So the page calls the three; a kind of one's own may not be called so, too.
_TAKEN = {"games", "game", "downloads", "downloads and updates", "other",
          "something else", "not said yet", "بازی‌ها", "بازی",
          "دانلود و به‌روزرسانی", "چیز دیگر", "هنوز مشخص نشده"}

FORMAT = "dns-report-groups"
FIELDS = ("kind", "pin", "platforms", "en", "fa")


class Refused(SettingsError):
    """In both languages, for the page."""


class Changed(Refused):
    """It is not any more what somebody has looked at."""


def empty() -> dict:
    return {"kinds": {}, "own_kinds": {}, "groups": {}, "parts": {}}


def _said(it: dict) -> bool:
    return isinstance(it["by"], str) and isinstance(it["at"], int | float)


def _is_name(text: object, least: int = 0) -> bool:
    """Nothing in it that nobody sees or that turns the text around, but the
    zero-width non-joiner, which Persian needs."""
    return isinstance(text, str) and least <= len(text) <= NAME_MOST \
        and text == text.strip() and all(
            c == "\u200c" or unicodedata.category(c)[0] != "C"
            and c not in "\u2028\u2029" for c in text)


def _is_colour(n: object) -> bool:
    return type(n) is int and 1 <= n <= COLOURS


def _is_host(name: object) -> bool:
    if not isinstance(name, str) or not dom.valid_hostname(name):
        return False
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return True
    return False


def check(data: dict) -> None:
    """ValueError if it is not what this module writes."""
    own = data["own_kinds"]
    if not (isinstance(data["kinds"], dict)
            and all(k in FIXED for k in data["kinds"].values())):
        raise ValueError("a kind of group in it is not one")
    if len(own) > MOST_KINDS:
        raise ValueError("there are too many kinds of groups in it")
    for key, it in own.items():
        if key in FIXED or not (_is_name(it["en"], 1) and _is_name(it["fa"], 1)
                                and _is_colour(it["colour"]) and _said(it)):
            raise ValueError("a kind of group in it is not one")
    for it in data["groups"].values():
        if not (_said(it) and isinstance(it.get("kind", ""), str)
                and it.get("pin", True) is True
                and _is_name(it.get("en", "")) and _is_name(it.get("fa", ""))
                and isinstance(it.get("platforms", []), list)
                and all(p in PLATFORMS for p in it.get("platforms", []))):
            raise ValueError("what is said of a group in it is not that")
    for name, it in data["parts"].items():
        if not (_is_host(name) and it["part"] in parts.PARTS and _said(it)):
            raise ValueError("a name that is a download, or play, is not one")


def _shows(text: str) -> bool:
    """Not only letters of no width. Asked of what comes in, and not of what
    is kept: a file that was good yesterday stays good."""
    return bool(text.replace("\u200c", "").strip())


def _fold(text: str) -> str:
    """Two names that look the same are the same: without the letter of no
    width, and with the two that an Arabic keyboard writes another way."""
    return text.casefold().replace("\u200c", "").replace(
        "\u064a", "\u06cc").replace("\u0643", "\u06a9")


def _name(text: str, what: tuple[str, str]) -> str:
    text = " ".join(text.split())
    if not _is_name(text) or text and not _shows(text):
        raise Refused(f"{what[0]}: at most {NAME_MOST} characters, all of "
                      "them visible.",
                      f"{what[1]}: حداکثر {i18n.fa(NAME_MOST)} حرف، و همه "
                      "دیدنی.")
    return text


_EN = ("The English name", "نام انگلیسی")
_FA = ("The Persian name", "نام فارسی")


# --------------------------------------------------------------------------
# one group, in the data of the file
# --------------------------------------------------------------------------

def of(d: dict, group: str) -> dict:
    """All of FIELDS. The kind of a group that has none, or one that was
    removed, is ""."""
    it = d["groups"].get(group, {})
    own = it.get("kind", "")
    return {"kind": d["kinds"].get(group)
            or (own if own in d["own_kinds"] else ""),
            "pin": it.get("pin", False),
            "platforms": [p for p in PLATFORMS
                          if p in it.get("platforms", ())],
            "en": it.get("en", ""), "fa": it.get("fa", "")}


_NOTHING = {"kind": "", "pin": False, "platforms": [], "en": "", "fa": ""}


def _put(d: dict, group: str, now: dict, by: str, at: float) -> None:
    if now["kind"] in FIXED:
        d["kinds"][group] = now["kind"]
    else:
        d["kinds"].pop(group, None)
    it = {k: now[k] for k in FIELDS if now[k] and not (
        k == "kind" and now[k] in FIXED)}
    if it:
        if "platforms" in it:
            it["platforms"] = [p for p in PLATFORMS if p in it["platforms"]]
        d["groups"][group] = {**it, "by": by, "at": at}
    else:
        d["groups"].pop(group, None)


def lines(was: dict, now: dict, groups: Iterable[str]) -> list[str]:
    """What is different, as the audit log shows it: "- " before, "+ "
    after. Both are the data of the file."""
    out: list[str] = []

    def say(what: str, a: str, b: str) -> None:
        if a != b:
            out.extend([f"- {what}: {a or '-'}", f"+ {what}: {b or '-'}"])

    def kind(d: dict, key: str) -> str:
        it = d["own_kinds"].get(key)
        return it["en"] if it else key
    for key in sorted({*was["own_kinds"], *now["own_kinds"]}):
        a, b = was["own_kinds"].get(key), now["own_kinds"].get(key)
        say(f"kind {key}", *(it and f"{it['en']} / {it['fa']} / colour "
                             f"{it['colour']}" or "" for it in (a, b)))
    for g in sorted(groups):
        a, b = of(was, g), of(now, g)
        say(f"{g}, kind", kind(was, a["kind"]), kind(now, b["kind"]))
        say(f"{g}, important", *("yes" if x["pin"] else "" for x in (a, b)))
        say(f"{g}, platforms", *(", ".join(x["platforms"]) for x in (a, b)))
        say(f"{g}, name", *(" / ".join(filter(None, (x["en"], x["fa"])))
                            for x in (a, b)))
    for n in sorted({*was["parts"], *now["parts"]}):
        say(n, *((d["parts"].get(n) or {"part": ""})["part"]
                 for d in (was, now)))
    return out


# --------------------------------------------------------------------------
# the file that goes from one server to the others
# --------------------------------------------------------------------------

BAD_FILE = M("This is not a file that was exported here: nothing was "
             "changed.", "این فایلی نیست که از اینجا گرفته شده باشد: چیزی "
             "عوض نشد.")


def exported(d: dict, groups: Collection[str],
             listed: Callable[[str], str | None]) -> dict:
    """All that was said, of what is on the list now. No user, no address,
    not who said it. A group of which nothing was said is in it, too: on the
    other server nothing is said of it then either."""
    return {
        "format": FORMAT, "version": 1,
        "kinds": [{"id": key, **{k: it[k] for k in ("en", "fa", "colour")}}
                  for key, it in sorted(d["own_kinds"].items())],
        "groups": {g: of(d, g) for g in sorted(groups)},
        "names": {n: it["part"] for n, it in sorted(d["parts"].items())
                  if listed(n) is not None}}


def read_file(text: str) -> dict:
    """What such a file says; Refused if it is none."""
    def need(ok: bool) -> None:
        if not ok:
            raise ValueError
    try:
        got = json.loads(text)
        need(isinstance(got, dict) and got.get("format") == FORMAT)
        if got.get("version") != 1:
            raise Refused("The file is of a newer version of the dashboard: "
                          "update this server first.",
                          "فایل از نسخهٔ تازه‌تری از داشبورد است: اول این "
                          "سرور را به‌روز کن.")
        kinds, groups, names = got["kinds"], got["groups"], got["names"]
        need(isinstance(kinds, list) and isinstance(groups, dict)
             and isinstance(names, dict) and len(kinds) <= MOST_KINDS
             and len(names) <= MOST_PARTS)
        for k in kinds:
            need(isinstance(k["id"], str)
                 and (k["id"] in OFFERED or bool(OWN_ID.fullmatch(k["id"])))
                 and _is_name(k["en"], 1) and _shows(k["en"])
                 and _is_name(k["fa"], 1) and _shows(k["fa"])
                 and _is_colour(k["colour"]))
        ids = [k["id"] for k in kinds]
        need(len(set(ids)) == len(ids))
        for g, it in groups.items():
            need(bool(dom.GROUP_NAME_RE.fullmatch(g))
                 and it["kind"] in ("", *FIXED, *ids)
                 and isinstance(it["pin"], bool)
                 and isinstance(it["platforms"], list)
                 and all(p in PLATFORMS for p in it["platforms"])
                 and _is_name(it["en"]) and _is_name(it["fa"]))
        for n, part in names.items():
            need(_is_host(n) and n == dom.normalize(n)
                 and part in parts.PARTS)
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        if isinstance(exc, Refused):
            raise
        raise Refused(BAD_FILE["en"], BAD_FILE["fa"]) from None
    return {"kinds": kinds, "groups": groups, "names": names}


def _take(d: dict, got: dict, groups: Collection[str],
          listed: Callable[[str], str | None], by: str, at: float) -> dict:
    """Into the data; returns what was left out of it."""
    # First which one here each of them is: the one with its id, else one of
    # its name that is none of the file's others. Then all of them at once,
    # so that two may change their names with each other.
    here = {k["id"]: k["id"] for k in got["kinds"]}
    for k in got["kinds"]:
        if k["id"] not in d["own_kinds"]:
            here[k["id"]] = next(
                (i for i, it in d["own_kinds"].items()
                 if i not in here and i not in here.values()
                 and _alike(it, k)), k["id"])
    for k in got["kinds"]:
        _set_kind(d, here[k["id"]], k["en"], k["fa"], k["colour"], by, at)
    for key in here.values():
        _fits(d, key)
    for g, it in got["groups"].items():
        if g in groups:
            now = {k: it[k] for k in FIELDS}
            now["kind"] = here.get(now["kind"], now["kind"])
            now["platforms"] = [p for p in PLATFORMS if p in now["platforms"]]
            if of(d, g) != now:
                _put(d, g, now, by, at)
    for n, part in got["names"].items():
        if listed(n) is not None and (
                d["parts"].get(n) or {"part": ""})["part"] != part:
            _put_part(d, n, part, listed, by, at)
    return {"groups": sorted(g for g in got["groups"] if g not in groups),
            "names": sorted(n for n in got["names"] if listed(n) is None)}


def _alike(a: dict, b: dict) -> bool:
    return any(_fold(a[x]) == _fold(b[x]) for x in ("en", "fa"))


def _put_kind(d: dict, key: str, en: str, fa: str, colour: int, by: str,
              at: float) -> None:
    _set_kind(d, key, en, fa, colour, by, at)
    _fits(d, key)


def _set_kind(d: dict, key: str, en: str, fa: str, colour: int, by: str,
              at: float) -> None:
    was = d["own_kinds"].get(key)
    if not was or (was["en"], was["fa"], was["colour"]) != (en, fa, colour):
        d["own_kinds"][key] = {"en": en, "fa": fa, "colour": colour,
                               "by": by, "at": at}


def _fits(d: dict, key: str) -> None:
    """Beside the others that are there. Before anything is written."""
    mine = d["own_kinds"][key]
    for other, it in d["own_kinds"].items():
        if other != key and _alike(it, mine):
            raise Refused(f"There is a kind {it['en']} already. Give one of "
                          "the two another name first.",
                          f"نوع «{it['fa']}» از قبل هست. اول نام یکی از این "
                          "دو را عوض کن.")
    if {_fold(mine["en"]), _fold(mine["fa"])} & {_fold(x) for x in _TAKEN}:
        raise Refused("One of the three kinds that are always there is "
                      "called so.",
                      "یکی از سه نوع همیشگی همین نام را دارد.")
    if len(d["own_kinds"]) > MOST_KINDS:
        raise Refused(f"There are {MOST_KINDS} kinds of your own already, "
                      "which is the most.",
                      f"{i18n.fa(MOST_KINDS)} نوع اضافه هست که بیشترین "
                      "تعداد است.")


def _put_part(d: dict, name: str, part: str,
              listed: Callable[[str], str | None], by: str, at: float
              ) -> None:
    if name not in d["parts"] and len(d["parts"]) >= MOST_PARTS:
        # What is on no list any more is shown nowhere: it goes first.
        for n in [n for n in d["parts"] if listed(n) is None]:
            del d["parts"][n]
        if len(d["parts"]) >= MOST_PARTS:
            raise Refused(f"{MOST_PARTS} names are put into a part already, "
                          "which is the most.",
                          "بیشترین تعداد ممکن نام ثبت است.")
    d["parts"][name] = {"part": part, "by": by, "at": at}


# --------------------------------------------------------------------------

class GroupInfo:
    """On the file of choices.py. Reading costs one os.stat() while nothing
    changes. What changes something returns (the data before, after) for the
    audit log."""

    def __init__(self, file: KeptFile):
        self.file = file

    def said(self, groups: Collection[str]) -> dict:
        """Of the groups that are on the list."""
        d = self.file.get()
        out = {g: of(d, g) for g in {*d["kinds"], *d["groups"]}
               if g in groups}
        return {
            "kinds": [{"id": k, "en": it["en"], "fa": it["fa"],
                       "colour": it["colour"]}
                      for k, it in sorted(d["own_kinds"].items(),
                                          key=lambda e: e[1]["en"].casefold())
                      ],
            "groups": {g: it for g, it in sorted(out.items())
                       if it != _NOTHING}}

    def kinds(self) -> dict[str, str]:
        d = self.file.get()
        own = {g: it["kind"] for g, it in d["groups"].items()
               if it.get("kind") in d["own_kinds"]}
        return {**own, **d["kinds"]}

    def pinned(self) -> set[str]:
        """The groups that are important."""
        return {g for g, it in self.file.get()["groups"].items()
                if it.get("pin")}

    def called(self, group: str) -> dict:
        """What an admin calls it: {en, fa}; the group itself where nobody
        has said."""
        it = of(self.file.get(), group)
        return {"en": it["en"] or group, "fa": it["fa"] or it["en"] or group}

    def parts(self) -> dict[str, dict]:
        """{name: {"part", "by", "at"}}. Not to be changed by the caller."""
        return self.file.get()["parts"]

    def offered(self) -> list[dict]:
        """Kinds to add with one click; those that are there are left out."""
        own = self.file.get()["own_kinds"]
        return [{"id": k, "en": en, "fa": fa, "colour": colour}
                for k, (en, fa, colour) in OFFERED.items() if k not in own
                and not any(_alike(it, {"en": en, "fa": fa})
                            for it in own.values())]

    def say(self, groups: Collection[str], by: str, *,
            kind: str | None = None, pin: bool | None = None,
            platforms: Collection[str] | None = None,
            add: Collection[str] = (), drop: Collection[str] = (),
            en: str | None = None, fa: str | None = None
            ) -> tuple[dict, dict]:
        """None: it stays as it is. kind "": not said any more."""
        for p in (*(platforms or ()), *add, *drop):
            if p not in PLATFORMS:
                raise Refused("There is no such platform.",
                              "چنین پلتفرمی نیست.")
        if en is not None:
            en = _name(en, _EN)
        if fa is not None:
            fa = _name(fa, _FA)
        with self.file.changing() as d:
            was, at = copy.deepcopy(d), time.time()
            if kind and kind not in FIXED and kind not in d["own_kinds"]:
                raise Refused("There is no such kind of group.",
                              "چنین نوعی از گروه نیست.")
            for g in groups:
                now = of(d, g)
                old = dict(now)
                now.update({k: v for k, v in (("kind", kind), ("pin", pin),
                                              ("en", en), ("fa", fa))
                            if v is not None})
                have = set(now["platforms"] if platforms is None
                           else platforms) | set(add)
                now["platforms"] = [p for p in PLATFORMS
                                    if p in have - set(drop)]
                if now != old:
                    _put(d, g, now, by, at)
            after = copy.deepcopy(d)
        return was, after

    def keep_kind(self, key: str | None, en: str, fa: str, colour: int,
                  by: str) -> tuple[str, dict, dict]:
        """A new one (no `key`, or one of OFFERED), or another name or colour
        for one that is there."""
        en, fa = _name(en, _EN), _name(fa, _FA)
        if not en or not fa:
            raise Refused("A kind needs a name in both languages.",
                          "هر نوع در هر دو زبان نام لازم دارد.")
        if not _is_colour(colour):
            raise Refused("There is no such colour.", "چنین رنگی نیست.")
        with self.file.changing() as d:
            was = copy.deepcopy(d)
            if key and key not in d["own_kinds"] and key not in OFFERED:
                raise Refused("There is no such kind of group.",
                              "چنین نوعی از گروه نیست.")
            key = key or "own-" + secrets.token_hex(4)
            _put_kind(d, key, en, fa, colour, by, time.time())
            after = copy.deepcopy(d)
        return key, was, after

    def drop_kind(self, key: str) -> tuple[list[str], dict, dict]:
        """The groups of it are "not said yet" again; which these were."""
        with self.file.changing() as d:
            was = copy.deepcopy(d)
            if d["own_kinds"].pop(key, None) is None:
                raise Refused("There is no such kind of group.",
                              "چنین نوعی از گروه نیست.")
            gone = []
            for g, it in list(d["groups"].items()):
                if it.get("kind") != key:
                    continue
                del it["kind"]
                gone.append(g)
                if not any(it.get(k) for k in FIELDS):
                    del d["groups"][g]
            after = copy.deepcopy(d)
        return gone, was, after

    def put_name(self, name: str, part: str, by: str,
                 listed: Callable[[str], str | None]) -> str:
        """`part` "": as its numbers say, again."""
        name = dom.normalize(name)
        if not _is_host(name):
            raise Refused("That is not a name.", "این یک نام نیست.")
        if part and part not in parts.PARTS:
            raise Refused("There is no such part.", "چنین بخشی نیست.")
        with self.file.changing() as d:
            if part:
                _put_part(d, name, part, listed, by, time.time())
            elif d["parts"].pop(name, None) is None:
                raise Refused("Nobody has put this name into a part.",
                              "کسی این نام را در بخشی نگذاشته است.")
        return name

    def moved(self, moves: list[tuple[str, str, bool]]) -> None:
        """Groups that were renamed, or put into another one: (was, to, was
        `to` not on the list before). A new name takes all of it over. A
        group that was there keeps what was said of it; its kind and its
        platforms are the other one's where nobody had said them, and it is
        important if one of the two was. What was said of the old name stays
        in the file, for a change that is taken back."""
        d = self.file.get()
        if not any(g in d["kinds"] or g in d["groups"]
                   for was, to, _ in moves for g in (was, to)):
            return
        with self.file.changing() as d:
            before = {was: (of(d, was), d["groups"].get(was) or {})
                      for was, _, _ in moves}
            into: dict[str, list[str]] = {}
            for was, to, _ in moves:
                into.setdefault(to, []).append(was)
            for was, to, fresh in moves:
                old, said = before[was]
                if fresh and into[to] == [was]:
                    now = old
                else:
                    # Of a name from before nothing holds.
                    now = dict(_NOTHING) if fresh and into[to][0] == was \
                        else of(d, to)
                    now = {**now, "kind": now["kind"] or old["kind"],
                           "platforms": now["platforms"] or old["platforms"],
                           "pin": now["pin"] or old["pin"]}
                _put(d, to, now, said.get("by", ""),
                     said.get("at", time.time()))

    # -- one file for all servers --------------------------------------
    def export(self, groups: Collection[str],
               listed: Callable[[str], str | None]) -> dict:
        return exported(self.file.sure(), groups, listed)

    def _seen(self, text: str, of_list: str) -> str:
        """Another one if the file, what is kept here or the domain list is
        another one: `of_list` is that of the list."""
        return hashlib.sha256("\n".join(
            (self.file.stamp(), of_list, text)).encode()).hexdigest()[:32]

    def preview(self, text: str, groups: Collection[str],
                listed: Callable[[str], str | None], of_list: str = "",
                ) -> dict:
        """What an import would change; nothing is kept."""
        got, d = read_file(text), self.file.sure()
        now = copy.deepcopy(d)
        left = _take(now, got, groups, listed, "", 0)
        return {"stamp": self._seen(text, of_list), "left_out": left,
                **_told(d, now, groups)}

    def would(self, text: str, groups: Collection[str],
              listed: Callable[[str], str | None]) -> list[str]:
        """The same as lines, for the terminal."""
        d = self.file.sure()
        now = copy.deepcopy(d)
        _take(now, read_file(text), groups, listed, "", 0)
        return lines(d, now, groups)

    def take(self, text: str, stamp: str, groups: Collection[str],
             listed: Callable[[str], str | None], by: str, of_list: str = "",
             ) -> tuple[dict, dict, dict]:
        """`stamp`: the preview's. If anything was changed since, somebody
        has seen another list of changes than what would come."""
        got = read_file(text)
        with self.file.changing() as d:
            if self._seen(text, of_list) != stamp:
                raise Changed("Something was changed since you looked at it. "
                              "Look again at what would change.",
                              "از وقتی نگاه کردی چیزی عوض شده است. دوباره "
                              "ببین چه عوض می‌شود.")
            was = copy.deepcopy(d)
            left = _take(d, got, groups, listed, by, time.time())
            after = copy.deepcopy(d)
        return left, was, after


def _told(was: dict, now: dict, groups: Collection[str]) -> dict:
    """The changes, for the page: each with both sides."""
    def kinds(d: dict) -> dict:
        return {k: {x: it[x] for x in ("en", "fa", "colour")}
                for k, it in d["own_kinds"].items()}

    def names(d: dict) -> dict:
        return {n: it["part"] for n, it in d["parts"].items()}
    out = {}
    for what, a, b in (
            ("kinds", kinds(was), kinds(now)),
            ("groups", *({g: of(d, g) for g in groups} for d in (was, now))),
            ("names", names(was), names(now))):
        out[what] = [{"id": k, "was": a.get(k), "now": b.get(k)}
                     for k in sorted({*a, *b}) if a.get(k) != b.get(k)]
    return out
