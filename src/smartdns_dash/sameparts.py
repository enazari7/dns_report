"""The parts of the settings that two paired servers may have the same
(same.py), each as single things: one group, one account, one limit.

A part reads what is there as {key: value} and writes such values back
through the file that they live in. A value is plain JSON, and says nothing
that is this server's own: who sits in [auth], in which place a test stands,
whether Telegram is switched on here.

What is written is looked at first, thing by thing: it comes from another
server. What cannot be taken stays as it is here, with the reason.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import secrets
import time
from collections.abc import Callable
from typing import Any

from . import (
    alertkinds,
    gametests,
    groupinfo,
    i18n,
    outbound,
    parts,
    settings,
    telegram,
    users,
)
from . import config as configmod
from .i18n import M, Msg, fa, ltr
from .keptfile import KeptFile
from .sources import domains as dom

NOT_VALID = M("The other server's value is not one that this server takes.",
              "مقداری که سرور دیگر دارد اینجا پذیرفته نمی‌شود.")
FULL = M("There is no room for more of them here.",
         "اینجا جای بیشتری برای این‌ها نیست.")
ELSE = "\0"         # what a write leaves alone: it was changed meanwhile
STAYS = users.LAST_ADMIN    # and this one goes back to the other server

# key -> (value or None, by, at)
Changes = dict[str, tuple[Any, str, float]]


def digest(value: Any) -> str | None:
    """None for what is not there."""
    return None if value is None else hashlib.sha256(json.dumps(
        value, sort_keys=True, ensure_ascii=False,
        separators=(",", ":")).encode()).hexdigest()[:32]


class Impossible(settings.SettingsError):
    """What was chosen cannot be: nothing is changed."""


class Part:
    """`files`: whose `rev` says whether an older file was put back."""
    id = ""
    title: Msg = M("", "")
    files: tuple[KeptFile, ...] = ()

    def stamp(self) -> object:
        """Another one when something may be different. Cheap."""
        return tuple(f.stamp() for f in self.files)

    def read(self) -> dict[str, Any]:
        """Raises Unreadable where nobody can say."""
        raise NotImplementedError

    def write(self, changes: Changes, seen: dict[str, str | None]
              ) -> dict[str, Msg | str]:
        """`seen`: the digest of what each was when it was read; what is
        something else by now is left alone (ELSE). Returns why, for each
        that was not written."""
        raise NotImplementedError

    def together(self, here: dict, there: dict) -> dict:
        """Both put together. What both have stays as it is here."""
        return {**there, **here}

    def must_be(self, values: dict) -> None:
        """Raises Impossible if neither server could have all of it."""

    def knows(self, key: str) -> bool:
        """Is that something this version has? The other server's may be a
        newer one."""
        return True

    def name(self, key: str) -> Msg:
        return M(key, key)

    def tell(self, key: str, value: Any) -> Msg:
        """A value in a few words. No secret."""
        return M(str(value), str(value))


class _InFile(Part):
    """Things in one KeptFile. `get` and `put` are about its data."""
    # Of no use one without the other.
    ONE: tuple[str, ...] = ()

    def __init__(self, file: KeptFile):
        self.file, self.files = file, (file,)

    def get(self, d: dict) -> dict[str, Any]:
        raise NotImplementedError

    def put(self, d: dict, key: str, value: Any, by: str, at: float) -> None:
        raise NotImplementedError

    def order(self, key: str) -> int:
        return 0

    def read(self) -> dict[str, Any]:
        return self.get(self.file.sure())

    def write(self, changes: Changes, seen: dict[str, str | None]
              ) -> dict[str, Msg | str]:
        left: dict[str, Msg | str] = {}
        # What goes makes room for what comes.
        keys = sorted(changes, key=lambda k: (changes[k][0] is not None,
                                              self.order(k), k))
        with self.file.changing() as d:
            now = self.get(d)
            for k in keys:
                if digest(now.get(k)) != seen.get(k):
                    left[k] = ELSE

            def take(into: dict, key: str) -> bool:
                try:
                    self.put(into, key, *changes[key])
                    return True
                except (ValueError, TypeError, KeyError, AttributeError,
                        settings.SettingsError):
                    return False
            new = copy.deepcopy(d)
            fine = all(take(new, k) for k in keys if k not in left)
            if not (fine and self._good(new)):
                # One of them: which?
                new = copy.deepcopy(d)
                one = [k for k in keys if k in self.ONE and k not in left]
                units = [one] * bool(one) + [
                    [k] for k in keys if k not in left and k not in one]
                while units:
                    some = units.pop(0)
                    trial = copy.deepcopy(new)
                    if all(take(trial, k) for k in some) and (
                            self._good(trial)):
                        new = trial
                    elif len(some) > 1:
                        units[:0] = [[k] for k in some]
                    else:
                        left[some[0]] = NOT_VALID
            d.clear()
            d.update(new)
        return left

    def _good(self, d: dict) -> bool:
        try:
            self.file.check(d)
            return True
        except (ValueError, TypeError, KeyError, AttributeError):
            return False


def _need(ok: object) -> None:
    if not ok:
        raise ValueError


def _yes(on: bool) -> Msg:
    return M("yes", "بله") if on else M("no", "نه")


# --------------------------------------------------------------------------
# the groups
# --------------------------------------------------------------------------

class Groups(_InFile):
    id = "groups"
    title = M("Groups", "گروه‌ها")

    def order(self, key: str) -> int:
        return 0 if key.startswith("kind/") else 1

    def get(self, d: dict) -> dict[str, Any]:
        out: dict[str, Any] = {
            f"kind/{k}": {x: it[x] for x in ("en", "fa", "colour")}
            for k, it in d["own_kinds"].items()}
        for g in {*d["kinds"], *d["groups"]}:
            said = {k: v for k, v in groupinfo.of(d, g).items() if v}
            if said:
                out[f"group/{g}"] = said
        out.update({f"name/{n}": it["part"] for n, it in d["parts"].items()})
        return out

    def put(self, d: dict, key: str, value: Any, by: str, at: float) -> None:
        what, _, name = key.partition("/")
        if what == "kind":
            _need(name in groupinfo.OFFERED
                  or groupinfo.OWN_ID.fullmatch(name))
            if value is None:
                d["own_kinds"].pop(name, None)
            else:
                d["own_kinds"][name] = {
                    **{x: value[x] for x in ("en", "fa", "colour")},
                    "by": by, "at": at}
        elif what == "group":
            _need(dom.GROUP_NAME_RE.fullmatch(name))
            said = {**groupinfo._NOTHING, **(value or {})}
            _need(set(said) == set(groupinfo.FIELDS)
                  and isinstance(said["pin"], bool)
                  and isinstance(said["platforms"], list)
                  and (not said["kind"] or said["kind"] in groupinfo.FIXED
                       or said["kind"] in d["own_kinds"]))
            groupinfo._put(d, name, said, by, at)
        else:
            _need(what == "name")
            if value is None:
                d["parts"].pop(name, None)
            else:
                _need(value in parts.PARTS and (
                    name in d["parts"]
                    or len(d["parts"]) < groupinfo.MOST_PARTS))
                d["parts"][name] = {"part": value, "by": by, "at": at}

    def together(self, here: dict, there: dict) -> dict:
        """A kind of our own has another id on each server: two with the same
        name are one. What a group lacks here it gets from there."""
        def called(kinds: dict) -> dict[str, str]:
            return {x: k for k, v in kinds.items() if k.startswith("kind/")
                    for x in (groupinfo._fold(v["en"]),
                              groupinfo._fold(v["fa"]))}
        mine, one = called(here), {}
        for k, v in there.items():
            if k.startswith("kind/") and k not in here:
                for x in (v["en"], v["fa"]):
                    if like := mine.get(groupinfo._fold(x)):
                        one[k.partition("/")[2]] = like.partition("/")[2]
        out = {}
        for k, v in there.items():
            if k.startswith("group/"):
                v = {**v, **({"kind": one[v["kind"]]}
                             if v.get("kind") in one else {}),
                     **here.get(k, {})}
            elif k in here or k.partition("/")[2] in one:
                continue
            out[k] = v
        return {**here, **out}

    def must_be(self, values: dict) -> None:
        kinds = sum(k.startswith("kind/") for k in values)
        names = sum(k.startswith("name/") for k in values)
        if kinds > groupinfo.MOST_KINDS or names > groupinfo.MOST_PARTS:
            raise Impossible(
                f"That would be {kinds} kinds and {names} names; at most "
                f"{groupinfo.MOST_KINDS} and {groupinfo.MOST_PARTS} fit.",
                f"این می‌شود {fa(kinds)} نوع و {fa(names)} نام؛ جا فقط برای "
                f"{fa(groupinfo.MOST_KINDS)} و {fa(groupinfo.MOST_PARTS)} "
                "هست.")

    def name(self, key: str) -> Msg:
        what, _, name = key.partition("/")
        return {"kind": M(f"kind {name}", f"نوع {ltr(name)}"),
                "group": M(f"group {name}", f"گروه {ltr(name)}"),
                "name": M(name, ltr(name))}.get(what, M(key, ltr(key)))

    def tell(self, key: str, value: Any) -> Msg:
        what, _, _ = key.partition("/")
        if what == "kind":
            return M(f"{value['en']} / {value['fa']}, colour "
                     f"{value['colour']}",
                     f"{value['fa']} / {ltr(value['en'])}، رنگ "
                     f"{fa(value['colour'])}")
        if what == "name":
            return {"download": M("a download", "دانلود"),
                    "play": M("play", "بازی")}.get(
                value, M(str(value), str(value)))
        out = [value.get("kind"), M("important", "مهم")
               if value.get("pin") else None,
               ", ".join(value.get("platforms", [])),
               value.get("en"), value.get("fa")]
        said = [x for x in out if x]
        return M(", ".join(i18n.pick(x) for x in said),
                 "، ".join(x["fa"] if isinstance(x, dict) else ltr(x)
                           for x in said))


# --------------------------------------------------------------------------
# the accounts
# --------------------------------------------------------------------------

class Accounts(Part):
    """Whoever may sign in, wherever each server keeps them: up to three sit
    in [auth] of config.ini, which users.py decides for itself on each."""
    id = "accounts"
    title = M("Accounts", "حساب‌ها")

    def __init__(self, people: users.Users, choices):
        self.people, self.choices = people, choices
        self.files = (people.file, choices.file)

    def stamp(self) -> object:
        return super().stamp(), tuple(self.people._slots().values())

    def must_be(self, values: dict) -> None:
        if not any(k.startswith("user/") and v["role"] == "operator"
                   and not v["off"] for k, v in values.items()):
            raise Impossible(
                "Without an active admin nobody could change anything any "
                "more. Choose otherwise for the accounts.",
                "بدون یک مدیر فعال دیگر کسی نمی‌تواند چیزی را عوض کند. برای "
                "حساب‌ها چیز دیگری انتخاب کن.")

    def read(self) -> dict[str, Any]:
        self.people.file.sure()
        return {**{f"user/{n}": {"role": u["role"], "hash": u["hash"],
                                 "off": u["disabled"]}
                   for n, u in self.people.all().items()},
                "export": self.choices.file.sure()["support_export"]}

    def write(self, changes: Changes, seen: dict[str, str | None]
              ) -> dict[str, Msg | str]:
        left: dict[str, Msg | str] = {}
        whom: dict[str, tuple[dict | None, float]] = {}
        for key, (value, _by, at) in changes.items():
            if key == "export":
                if not isinstance(value, bool):
                    left[key] = NOT_VALID
                elif digest(self.choices.support_export()) != seen.get(key):
                    left[key] = ELSE
                else:
                    self.choices.let_support_export(value)
                continue
            name = key.partition("/")[2]
            if value is not None and not (
                    _is_user(name) and isinstance(value, dict)
                    and value.get("role") in users.ROLES
                    and isinstance(value.get("off"), bool)
                    and _HASH.fullmatch(str(value.get("hash")))):
                left[key] = NOT_VALID
            else:
                whom[name] = (value, at)
        if whom:
            def still(name: str, u: dict | None) -> bool:
                return seen.get(f"user/{name}") == digest(u and {
                    "role": u["role"], "hash": u["hash"],
                    "off": u["disabled"]})
            left.update({f"user/{n}": ELSE if why is None else why
                         for n, why in self.people.take(whom, still).items()})
        return left

    def name(self, key: str) -> Msg:
        if key == "export":
            return M("support may export the log",
                     "پشتیبانی می‌تواند از گزارش خروجی بگیرد")
        name = key.partition("/")[2]
        return M(f"user {name}", f"کاربر {ltr(name)}")

    def tell(self, key: str, value: Any) -> Msg:
        if key == "export":
            return _yes(value)
        role = users.SAID[value["role"]]
        if value["off"]:
            return M(f"{role['en']}, switched off", f"{role['fa']}، خاموش")
        return role


# scrypt with its salt, as auth.hash_password writes it, or an older kind:
# one line that can stand in config.ini.
_HASH = re.compile(r"[A-Za-z0-9$+/=.,:_-]{20,400}")


def _is_user(name: str) -> bool:
    """Also one that was typed into [auth] by hand, before users.NAME."""
    return (0 < len(name) <= 64 and name.isprintable()
            and name == name.strip() and not set(name) & set("/:\\"))


# --------------------------------------------------------------------------
# what the admins have decided
# --------------------------------------------------------------------------

class Decisions(_InFile):
    id = "decisions"
    title = M("Decisions", "تصمیم‌ها")
    WHERE = {"hidden": "hidden", "not-missing": "not_missing",
             "known": "known"}

    def get(self, d: dict) -> dict[str, Any]:
        return {f"{what}/{n}": True for what, where in self.WHERE.items()
                for n in d[where]}

    def put(self, d: dict, key: str, value: Any, by: str, at: float) -> None:
        what, _, name = key.partition("/")
        d = d[self.WHERE[what]]
        if value is None:
            d.pop(name, None)
        else:
            _need(value is True)
            d[name] = {"by": by, "at": at}

    def name(self, key: str) -> Msg:
        what, _, name = key.partition("/")
        return {"hidden": M(f"{name}, hidden destination",
                            f"{ltr(name)}، مقصد پنهان"),
                "not-missing": M(f"{name}, not missing",
                                 f"{ltr(name)}، جا نمانده"),
                "known": M(f"{name}, its use is known",
                           f"{ltr(name)}، مصرفش شناخته است")}.get(
                               what, M(key, ltr(key)))

    def tell(self, key: str, value: Any) -> Msg:
        return M("yes", "بله")


# --------------------------------------------------------------------------
# the tests of the games
# --------------------------------------------------------------------------

class Tests(_InFile):
    id = "tests"
    title = M("Game tests", "آزمایش بازی‌ها")

    def must_be(self, values: dict) -> None:
        if len(values) > gametests.MOST:
            raise Impossible(
                f"That would be {len(values)} game tests; at most "
                f"{gametests.MOST} fit.",
                f"این می‌شود {fa(len(values))} آزمایش بازی؛ جا فقط برای "
                f"{fa(gametests.MOST)} تا هست.")

    @staticmethod
    def _key(it: dict) -> str:
        return f"{it['name']}|{it['port']}|{it['kind']}"

    def get(self, d: dict) -> dict[str, Any]:
        return {self._key(it): {"label": it["label"], "group": it["group"]}
                for it in d["tests"].values()}

    def put(self, d: dict, key: str, value: Any, by: str, at: float) -> None:
        tests = d["tests"]
        mine = next((i for i, it in tests.items() if self._key(it) == key),
                    None)
        if value is None:
            tests.pop(mine, None)
            return
        name, port, kind = key.split("|")
        _need(isinstance(value["label"], str)
              and isinstance(value["group"], str)
              and not gametests.why_not(value["label"], name, int(port),
                                        kind))
        if mine is None:
            free = set(range(gametests.MOST)) - {
                it["slot"] for it in tests.values()}
            _need(free)
            mine = secrets.token_hex(4)
            tests[mine] = {"slot": min(free), "name": name,
                           "port": int(port), "kind": kind, "by": by,
                           "at": at}
        tests[mine].update(label=value["label"], group=value["group"])

    def name(self, key: str) -> Msg:
        name, port, _ = (*key.split("|"), "", "")[:3]
        return M(f"{name}:{port}", ltr(f"{name}:{port}"))

    def tell(self, key: str, value: Any) -> Msg:
        return M(value["label"], value["label"])


# --------------------------------------------------------------------------
# Telegram
# --------------------------------------------------------------------------

class Bot(_InFile):
    """Whether it is switched on stays each server's own, and so does the
    address of its page in a message."""
    ONE = ("bot", "group")
    id = "telegram"
    title = M("Telegram", "تلگرام")

    def __init__(self, tg: telegram.Telegram):
        super().__init__(tg.file)
        self.tg = tg

    def together(self, here: dict, there: dict) -> dict:
        """The bot and the group of one of the two, never a mixture: a topic
        has its number in one group only."""
        ours = {k for k in there if k.partition("/")[0] in ("bot", "group",
                                                            "topic")}
        if "bot" in here and here["group"]["chat"] != there.get(
                "group", {}).get("chat"):
            there = {k: v for k, v in there.items() if k not in ours}
        out = {**there, **here}
        for key, plain in (("quiet", False), ("lang", "")):
            if plain in (here[key], here[key]["on"]
                         if key == "quiet" else None) and key in there:
                out[key] = there[key]       # nothing was said here
        return out

    def order(self, key: str) -> int:
        return ("bot", "group").index(key) if key in ("bot", "group") else 2

    def get(self, d: dict) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if tg := d["telegram"]:
            out = {"bot": {"token": tg["token"]},
                   "group": {k: tg[k] for k in ("chat", "topic", "critical")},
                   **{f"topic/{g}": {k: at[k] for k in ("chat", "topic")}
                      for g, at in tg["kinds"].items()}}
        how = d["alerting"]
        return {**out, "quiet": {**how["quiet"], "zone": how["zone"]},
                "lang": how["lang"],
                **{f"grade/{k}": v for k, v in how["grades"].items()}}

    def put(self, d: dict, key: str, value: Any, by: str, at: float) -> None:
        what, _, name = key.partition("/")
        how = d["alerting"]
        if what == "quiet":
            _need(value["zone"] == how["zone"]
                  or telegram.is_zone(value["zone"]))
            how["quiet"] = {k: value[k] for k in ("on", "from", "to")}
            how["zone"] = value["zone"]
        elif what == "lang":
            _need(value in ("", "en", "fa"))
            how["lang"] = value
        elif what == "grade":
            _need(name in alertkinds.KINDS)
            if value is None:
                how["grades"].pop(name, None)
            else:
                _need(type(value) is int and value in alertkinds.GRADES)
                how["grades"][name] = value
        elif value is None and what in ("bot", "group"):
            # One is nothing without the other. That it was switched off
            # here holds for the next one as well.
            if d["telegram"] and not d["telegram"]["on"]:
                d["telegram_off"] = True
            d["telegram"] = None
        elif value is None:
            if d["telegram"]:
                d["telegram"]["kinds"].pop(name, None)
        else:
            self._set(d, what, name, value, by)

    def _set(self, d: dict, what: str, name: str, value: dict, by: str
             ) -> None:
        old = d["telegram"]
        tg = d["telegram"] = old or {
            "id": "", "on": not (d.get("telegram_off") or self.tg.blind()),
            "token": "", "chat": "",
            "topic": 0, "critical": 0, "kinds": {}, "by": by,
            "created": int(time.time())}
        was = (tg["token"], tg["chat"])
        if what == "bot":
            tg["token"] = telegram.check_token(value["token"])
        elif what == "group":
            tg.update(chat=telegram.check_chat(value["chat"]),
                      topic=telegram.check_topic(value["topic"]),
                      critical=telegram.check_topic(value["critical"]))
        else:
            _need(what == "topic" and name in alertkinds.GROUPS)
            tg["kinds"][name] = {
                "chat": telegram.check_chat(value["chat"], empty=True),
                "topic": telegram.check_topic(value["topic"])}
        if (tg["token"], tg["chat"]) != was:
            tg["id"] = secrets.token_hex(4)     # what is open is told there
            tg.pop("taken", None)

    def _good(self, d: dict) -> bool:
        tg = d["telegram"]
        return super()._good(d) and (
            not tg or bool(tg["token"] and tg["chat"]))

    def name(self, key: str) -> Msg:
        what, _, name = key.partition("/")
        if what == "grade" and name in alertkinds.KINDS:
            k = alertkinds.KINDS[name].name
            return M(f"grade: {k['en']}", f"درجه: {k['fa']}")
        if what == "topic" and name in alertkinds.GROUPS:
            g = alertkinds.GROUPS[name]
            return M(f"topic: {g['en']}", f"تاپیک: {g['fa']}")
        return {"bot": M("the bot", "ربات"),
                "group": M("the group and its topics", "گروه و تاپیک‌ها"),
                "quiet": M("quiet hours", "ساعت سکوت"),
                "lang": M("language", "زبان")}.get(what, M(key, key))

    def tell(self, key: str, value: Any) -> Msg:
        what, _, _ = key.partition("/")
        if what == "bot":
            # Its number, which is public; never the token.
            who = str(value["token"]).partition(":")[0]
            return M(f"bot {who}", f"ربات {ltr(who)}")
        if what in ("group", "topic"):
            said = " / ".join(str(value[k]) for k in (
                "chat", "topic", "critical") if value.get(k))
            return M(said or "-", ltr(said or "-"))
        if what == "quiet":
            if not value["on"]:
                return M("off", "خاموش")
            said = f"{value['from']}-{value['to']} {value['zone']}"
            return M(said, ltr(said))
        if what == "grade":
            return alertkinds.GRADE_NAMES[value]
        return {"en": M("English", "انگلیسی"), "fa": M("Persian", "فارسی")
                }.get(value, M("as on the page", "مثل صفحه"))


# --------------------------------------------------------------------------
# the system that the user names come from
# --------------------------------------------------------------------------

class System(_InFile):
    id = "system"
    title = M("User system", "سیستم کاربران")
    SWITCHES = {"on": M("switched on", "روشن"),
                "viewers": M("viewers see the names",
                             "کاربران فقط‌مشاهده نام‌ها را می‌بینند"),
                "first": M("users in place of addresses",
                           "کاربر به‌جای آدرس")}

    def order(self, key: str) -> int:
        return key != "source"

    def together(self, here: dict, there: dict) -> dict:
        return here or there

    def get(self, d: dict) -> dict[str, Any]:
        it = d["names"]
        return {} if not it else {
            "source": {k: it[k] for k in ("url", "pin", "token", "kind")},
            **{k: it.get(k, False) for k in self.SWITCHES}}

    def put(self, d: dict, key: str, value: Any, by: str, at: float) -> None:
        if key != "source":
            _need(key in self.SWITCHES)
            if value is not None:
                d["names"][key] = value
            return
        if value is None:
            d["names"] = None
            return
        old = d["names"] or {}
        _need(set(value) == {"url", "pin", "token", "kind"}
              and value["url"] == outbound.check_url(value["url"])
              and value["token"].isprintable())
        same = old.get("url") == value["url"]
        d["names"] = {
            **value, "id": old["id"] if same else secrets.token_hex(4),
            "on": old.get("on", True), "viewers": old.get("viewers", False),
            "first": old.get("first", False), "by": by,
            "created": int(time.time())}

    def name(self, key: str) -> Msg:
        return self.SWITCHES.get(key) or M("address and token",
                                           "آدرس و توکن")

    def tell(self, key: str, value: Any) -> Msg:
        if key == "source":
            host = outbound.host_of(value["url"])
            return M(host, ltr(host))
        return _yes(value)


# --------------------------------------------------------------------------
# the limits of config.ini
# --------------------------------------------------------------------------

def _limit(section: str, en: str, fa_: str, *keys: str) -> tuple:
    return M(en, fa_), section, keys


# Those that only fit together are one: days that are searched fast are never
# more than the days that are kept.
LIMITS: dict[str, tuple[Msg, str, tuple[str, ...]]] = {
    "log-days": _limit("activity", "activity log: days searched fast, days "
                       "kept", "گزارش فعالیت: روزهای جست‌وجوی سریع، روزهای "
                       "نگه‌داری", "hot_days", "keep_days"),
    "log-size": _limit("activity", "activity log: GB, percent of the disk, "
                       "disk full at, then", "گزارش فعالیت: گیگابایت، درصد "
                       "دیسک، دیسک پر از، بعد", "max_gb", "max_share",
                       "max_disk_percent", "at_limit"),
    "unusual": _limit("unusual", "unusual use", "مصرف غیرعادی",
                      "enabled", "minutes", "end_share", "look_from",
                      "flood", "flood_times", "nx_share", "nx_names",
                      "long_names", "long_length", "txt", "any",
                      "large_bytes", "large_times"),
    "games-colour": _limit("overview", "colour of a game: connections, "
                           "users", "رنگ یک بازی: اتصال، کاربر",
                           "games_least", "games_clients"),
    "failing": _limit("overview", "destinations that fail: attempts, users",
                      "مقصدهای ناموفق: تلاش، کاربر",
                      "failing_least", "failing_clients"),
    "download": _limit("groups", "a download from, play up to (MB)",
                       "دانلود از، بازی تا (مگابایت)",
                       "download_mb", "play_mb"),
    "failure-rate": _limit("alerts", "failure rate: warns at, ends at",
                           "نرخ خطا: هشدار از، پایان در",
                           "problem_threshold", "problem_ends"),
    "failure-least": _limit("alerts", "failure rate: users, names",
                            "نرخ خطا: کاربر، نام",
                            "problem_clients", "problem_names"),
    "warn-after": _limit("alerts", "minutes before a warning",
                         "دقیقه تا هشدار", "warn_after"),
    "restarts": _limit("alerts", "restarts in an hour",
                       "راه‌اندازی دوباره در ساعت", "restarts_per_hour"),
}
_ATTR = {("alerts", "restarts_per_hour"): "alerts_restarts"}


def _said(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return f"{value:g}" if isinstance(value, float) else str(value)


def limits_of(cfg) -> dict[str, dict[str, str]]:
    def one(section: str, key: str) -> str:
        if section == "unusual":
            return _said(getattr(cfg.unusual, key))
        return _said(getattr(cfg, _ATTR.get((section, key),
                                            f"{section}_{key}")))
    return {i: {k: one(section, k) for k in keys}
            for i, (_, section, keys) in LIMITS.items()}


class Later(settings.SettingsError):
    """Not now: something else is changing the settings."""

    def __init__(self) -> None:
        super().__init__(
            "Something else is being changed on this server now, or its "
            "dashboard is about to start again. Try again in a moment.",
            "الان چیز دیگری روی این سرور در حال تغییر است، یا داشبوردش دارد "
            "دوباره شروع می‌شود. کمی بعد دوباره امتحان کن.")


class Limits(Part):
    """What runs, not what stands in a file that nobody has loaded yet. A
    change makes the dashboard start again with it (a few seconds; DNS has
    nothing to do with it)."""
    id = "limits"
    title = M("Limits", "حدها")

    def __init__(self, cfg, change: Callable[[list, str], str],
                 busy: Callable[[], bool],
                 deletes: Callable[[dict], int]):
        self.cfg, self._change, self._busy = cfg, change, busy
        self._deletes = deletes
        # Written, and this process still runs with the old ones: what it
        # has is no change that anybody made.
        self.waits = False

    def stamp(self) -> object:
        return self.waits

    def read(self) -> dict[str, Any]:
        if self.waits:
            raise Later
        return limits_of(self.cfg)

    def write(self, changes: Changes, seen: dict[str, str | None]
              ) -> dict[str, Msg | str]:
        now, left, take = self.read(), {}, {}
        for key, (value, _by, _at) in changes.items():
            if key not in LIMITS or not (
                    isinstance(value, dict)
                    and set(value) == set(LIMITS[key][2])
                    and all(isinstance(v, str) and len(v) < 40
                            for v in value.values())):
                left[key] = NOT_VALID
            elif digest(now[key]) != seen.get(key):
                left[key] = ELSE
            elif why := self._why_not({key: value}):
                left[key] = why
            else:
                take[key] = value
        if not take:
            return left
        if self._busy():
            raise Later
        self._change([(LIMITS[k][1], x, v) for k, value in take.items()
                      for x, v in value.items() if now[k][x] != v],
                     next(iter(changes.values()))[1])
        self.waits = True
        return left

    def _why_not(self, values: dict) -> Msg | None:
        changes = [(LIMITS[k][1], x, v) for k, value in values.items()
                   for x, v in value.items()]
        try:
            new = settings.would_be(self.cfg.path, changes)
        except (settings.SettingsError, configmod.ConfigError, OSError):
            return NOT_VALID
        if limits_of(new) != {**limits_of(new), **values}:
            return NOT_VALID
        if {"log-days", "log-size"} & values.keys() and (
                days := self._deletes(new)):
            return M(f"This would delete {days} days of the activity log "
                     "here at once. Set it in the Logs of this server, or "
                     "leave this limit out.",
                     f"این کار {fa(days)} روز از گزارش فعالیت اینجا را یک‌جا "
                     "پاک می‌کند. آن را در «گزارش‌ها»ی همین سرور تنظیم کن، یا "
                     "این حد را کنار بگذار.")
        return None

    def knows(self, key: str) -> bool:
        return key in LIMITS

    def name(self, key: str) -> Msg:
        return LIMITS[key][0] if key in LIMITS else M(key, ltr(key))

    def tell(self, key: str, value: Any) -> Msg:
        if key == "unusual":
            base = {f: _said(getattr(configmod.Limits(), f)) for f in value}
            own = ", ".join(f"{k} {v}" for k, v in value.items()
                            if base[k] != v)
            return M(own, ltr(own)) if own else M("the defaults",
                                                  "پیش‌فرض‌ها")
        said = " / ".join(value.values())
        return M(said, ltr(said))


def config_sha(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return ""


def put_back_by_hand(path: str, before: float) -> bool:
    """Is config.ini one that was there before: a copy of settings.py's, or
    with a time from before `before`? What the dashboard itself has written
    last is none."""
    now = config_sha(path)
    if not now or now == settings.wrote_last(path):
        return False
    try:
        if os.stat(path).st_mtime < before:
            return True
    except OSError:
        return False
    return any(config_sha(b) == now for b in settings.backups(path))
