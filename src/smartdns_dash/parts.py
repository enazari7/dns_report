"""Playing and downloading, told apart inside a group.

One group of the domain list holds both: the servers that a game talks to and
those that its updates come from. What the history has of a name, its
connections and its data, says which of the two it is, most of the time:

    from [groups] download_mb per connection on    a download
    under [groups] play_mb                         playing, signing in, the
                                                   pages of the shop
    in between                                     by its name: "cdn", "dl",
                                                   "patch" and the like are
                                                   downloads; else not clear

Counted is what came from the destination, and only connections that worked.
It is an estimate. It is unsure

* where no connection worked;
* between the two limits, where nothing in the name helps;
* where a game sends its play through one connection that stays open for
  hours: that carries as much as a download. How long a connection was open is
  not in the history;
* with a handful of connections: one download that was broken off at once
  looks like play.

An admin can say what a name is (groupinfo.py); that goes before all of it.
"""

from __future__ import annotations

import re

DOWNLOAD, PLAY, UNSURE = "download", "play", ""
PARTS = (DOWNLOAD, PLAY)
MIB = 1024 * 1024

WORDS = ("cdn", "dl", "download", "downloads", "content", "asset", "assets",
         "static", "patch", "patches", "update", "updates")
_WORD = re.compile(r"(?:^|[.-])(?:" + "|".join(WORDS) + r")\d*(?=[.-])")


def part(name: str, worked: int, down: int, download_mb: float,
         play_mb: float) -> tuple[str, bool]:
    """(what it is, was it the name that decided)."""
    if worked <= 0:
        return UNSURE, False
    each = down / worked / MIB
    if each >= download_mb:
        return DOWNLOAD, False
    if each < play_mb:
        return PLAY, False
    if _WORD.search(name):
        return DOWNLOAD, True
    return UNSURE, False
