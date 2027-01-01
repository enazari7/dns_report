"""What the admins have chosen in the panel and what no service needs to know.

choices.json, beside config.ini and root's alone:

* the destinations that always fail, which nobody here can repair: left out of
  "Destinations that fail", of the failure rate and of its warning, with who
  said so and when. It is about the panel only. The domain list is not
  touched, and the proxy goes on trying them;
* whether the role support may take a CSV out of the Logs;
* the addresses whose unusual use is known, and fine;
* what the groups of the domain list are: their kind, name, platforms and
  which are important, and names that are a download or play (groupinfo.py);
* the names that were suggested for the list and do not belong there;
* which games are tested through this server (gametests.py);
* what was offered after the pairing and is not wanted.

A change counts at once, in this process and in every other one. A dashboard
before 1.15.0 does not read the file, and leaves it where it is; 1.15.0 keeps
what it does not know of it.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import time

from . import gametests, groupinfo, i18n
from .keptfile import KeptFile
from .sources import domains as dom

MOST = 200                      # names: more is not "a few that always fail"
MOST_NOT = 2000                 # names that are not missing
KINDS = groupinfo.FIXED
OFFERS = ("neighbour", "alerts")
Refused = groupinfo.Refused


def path_of(config_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(config_path)),
                        "choices.json")


def _empty() -> dict:
    return {"version": 1, "hidden": {}, "support_export": True,
            "known": {}, "not_missing": {}, "tests": {}, "declined": {},
            **groupinfo.empty()}


def _said(it: dict) -> bool:
    """Who, and when."""
    return isinstance(it["by"], str) and isinstance(it["at"], int | float)


def _check(data: dict) -> None:
    if not (isinstance(data["hidden"], dict)
            and isinstance(data["support_export"], bool)):
        raise ValueError("not what this file says")
    for name, it in data["hidden"].items():
        if not (dom.valid_hostname(name) and _said(it)):
            raise ValueError("a hidden destination in it is not one")
    for ip, it in data["known"].items():
        if str(ipaddress.ip_address(ip)) != ip or not _said(it):
            raise ValueError("a known address in it is not one")
    for name, it in data["not_missing"].items():
        if not (dom.valid_hostname(name) and _said(it)):
            raise ValueError("a name in it that is not missing is not one")
    for it in data["tests"].values():
        if gametests.why_not(it["label"], it["name"], it["port"],
                             it["kind"]) or not (
                _said(it) and isinstance(it["group"], str)
                and it["slot"] in range(gametests.MOST)):
            raise ValueError("a test of a game in it is not one")
    if not all(what in OFFERS and _said(it)
               for what, it in data["declined"].items()):
        raise ValueError("an offer in it that is declined is not one")
    groupinfo.check(data)


def _an_address(text: str) -> str:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        raise Refused("That is not an IP address.",
                      "این یک آدرس آی‌پی نیست.") from None


class Choices:
    """One per process. Each look costs one os.stat() while nothing
    changes."""

    def __init__(self, config_path: str):
        self.file = KeptFile(path_of(config_path), _empty, _check)
        self.about = groupinfo.GroupInfo(self.file)

    def hidden(self) -> dict[str, dict]:
        """{name: {"by", "at"}}. Not to be changed by the caller."""
        return self.file.get()["hidden"]

    def hide(self, name: str, by: str) -> str:
        """Returns the name as it is kept."""
        name = dom.normalize(name)
        if not dom.valid_hostname(name):
            raise Refused("That is not a name of a destination.",
                          "این نام یک مقصد نیست.")
        with self.file.changing() as d:
            if name in d["hidden"]:
                raise Refused(f"{name} is hidden already.",
                              f"{name} از قبل پنهان است.")
            if len(d["hidden"]) >= MOST:
                raise Refused(f"{MOST} are hidden already, which is the "
                              "most.", "بیشترین تعداد ممکن پنهان است.")
            d["hidden"][name] = {"by": by, "at": time.time()}
        return name

    def show(self, name: str) -> str:
        name = dom.normalize(name)
        with self.file.changing() as d:
            if d["hidden"].pop(name, None) is None:
                raise Refused("It is not hidden.", "پنهان نیست.")
        return name

    # -- unusual use that is known (unusual_api.py) ------------------------
    def known(self) -> dict[str, dict]:
        """{address: {"by", "at"}}. Not to be changed by the caller."""
        return self.file.get()["known"]

    def know(self, ip: str, by: str) -> str:
        ip = _an_address(ip)
        with self.file.changing() as d:
            if ip not in d["known"] and len(d["known"]) >= MOST:
                raise Refused(f"{MOST} addresses are known already, which "
                              "is the most.",
                              "بیشترین تعداد ممکن آدرس شناخته‌شده ثبت است.")
            d["known"][ip] = {"by": by, "at": time.time()}
        return ip

    def unknow(self, ip: str, _by: str = "") -> str:
        ip = _an_address(ip)
        with self.file.changing() as d:
            if d["known"].pop(ip, None) is None:
                raise Refused("It is not on that list.",
                              "در آن لیست نیست.")
        return ip

    # -- the kinds of groups ------------------------------------------------
    def kinds(self) -> dict[str, str]:
        """{group: one of KINDS, or the id of a kind that an admin added}, of
        those that an admin has said it of."""
        return self.about.kinds()

    def set_kind(self, group: str, kind: str | None, by: str = "") -> None:
        """None: not said any more."""
        self.about.say([group], by, kind=kind or "")

    # -- names that are not missing from the list (missing.py) --------------
    def not_missing(self) -> dict[str, dict]:
        """{name: {"by", "at"}}. Not to be changed by the caller."""
        return self.file.get()["not_missing"]

    def not_this(self, name: str, by: str) -> str:
        name = dom.normalize(name)
        if not dom.valid_hostname(name):
            raise Refused("That is not a name.", "این یک نام نیست.")
        with self.file.changing() as d:
            if name not in d["not_missing"] and \
                    len(d["not_missing"]) >= MOST_NOT:
                raise Refused(f"{MOST_NOT} names are kept already, which is "
                              "the most.", "بیشترین تعداد ممکن ثبت است.")
            d["not_missing"][name] = {"by": by, "at": time.time()}
        return name

    def maybe_this(self, name: str, _by: str = "") -> str:
        name = dom.normalize(name)
        with self.file.changing() as d:
            if d["not_missing"].pop(name, None) is None:
                raise Refused("It is not on that list.", "در آن لیست نیست.")
        return name

    # -- the tests of the games (gametests.py) ------------------------------
    def tests(self) -> list[gametests.Test]:
        """In the order in which they were made."""
        got = sorted(self.file.get()["tests"].items(),
                     key=lambda e: (e[1]["at"], e[0]))
        return [gametests.Test(i, it["slot"], it["label"], it["name"],
                               it["port"], it["kind"], it["group"])
                for i, it in got]

    def add_test(self, label: str, name: str, port: int, kind: str,
                 group: str, by: str) -> gametests.Test:
        """`group`: the one that the name is in now."""
        label, name = " ".join(label.split()), dom.normalize(name)
        why = gametests.why_not(label, name, port, kind)
        if why:
            raise Refused(why["en"], why["fa"])
        with self.file.changing() as d:
            now = d["tests"].values()
            if len(now) >= gametests.MOST:
                raise Refused(f"There are {gametests.MOST} tests already, "
                              "which is the most.",
                              f"{i18n.fa(gametests.MOST)} آزمایش هست که "
                              "بیشترین تعداد است.")
            if any((x["name"], x["port"], x["kind"]) == (name, port, kind)
                   for x in now):
                raise Refused("That is tested already.",
                              "همین حالا آزمایش می‌شود.")
            slot = min(set(range(gametests.MOST)) - {x["slot"] for x in now})
            key = secrets.token_hex(4)
            d["tests"][key] = {
                "slot": slot, "label": label, "name": name, "port": port,
                "kind": kind, "group": group, "by": by, "at": time.time()}
        return gametests.Test(key, slot, label, name, port, kind, group)

    def drop_test(self, key: str) -> gametests.Test:
        with self.file.changing() as d:
            it = d["tests"].pop(key, None)
            if it is None:
                raise Refused("There is no such test.",
                              "چنین آزمایشی نیست.")
        return gametests.Test(key, it["slot"], it["label"], it["name"],
                              it["port"], it["kind"], it["group"])

    def declined(self, what: str, since: float = 0) -> bool:
        """Did somebody say no to it, after `since`?"""
        it = self.file.get()["declined"].get(what)
        return it is not None and it["at"] >= since

    def decline(self, what: str, by: str) -> str:
        if what not in OFFERS:
            raise Refused("Nothing of that name is offered.",
                          "چنین پیشنهادی نیست.")
        with self.file.changing() as d:
            d["declined"][what] = {"by": by, "at": time.time()}
        return what

    def support_export(self) -> bool:
        return self.file.get()["support_export"]

    def let_support_export(self, on: bool) -> None:
        with self.file.changing() as d:
            d["support_export"] = on
