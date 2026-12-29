"""What the admins have chosen in the panel and what no service needs to know.

choices.json, beside config.ini and root's alone:

* the destinations that always fail, which nobody here can repair: left out of
  "Destinations that fail", of the failure rate and of its warning, with who
  said so and when. It is about the panel only. The domain list is not
  touched, and the proxy goes on trying them;
* whether the role support may take a CSV out of the Logs.

A change counts at once, in this process and in every other one. A dashboard
before 1.15.0 does not read the file, and leaves it where it is.
"""

from __future__ import annotations

import os
import time

from .keptfile import KeptFile
from .settings import SettingsError
from .sources import domains as dom

MOST = 200                      # names: more is not "a few that always fail"


class Refused(SettingsError):
    """In both languages, for the page."""


def path_of(config_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(config_path)),
                        "choices.json")


def _empty() -> dict:
    return {"version": 1, "hidden": {}, "support_export": True}


def _check(data: dict) -> None:
    if not (isinstance(data["hidden"], dict)
            and isinstance(data["support_export"], bool)):
        raise ValueError("not what this file says")
    for name, it in data["hidden"].items():
        if not (dom.valid_hostname(name) and isinstance(it["by"], str)
                and isinstance(it["at"], int | float)):
            raise ValueError("a hidden destination in it is not one")


class Choices:
    """One per process. Each look costs one os.stat() while nothing
    changes."""

    def __init__(self, config_path: str):
        self.file = KeptFile(path_of(config_path), _empty, _check)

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

    def support_export(self) -> bool:
        return self.file.get()["support_export"]

    def let_support_export(self, on: bool) -> None:
        with self.file.changing() as d:
            d["support_export"] = on
