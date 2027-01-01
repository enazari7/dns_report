"""A question of a page: what each server reads for it, and how the parts of
all of them become the answer that the page knows.

`read` runs on every server, on the one whose page it is as well as on the
other, with the rights that the account has there. What it gives is JSON: one
piece, or several for what is long. `join` runs where the page is, and gets a
list of parts: of one server, of two, or later of more. With this server's
part alone it gives what the page shows for this server.

The numbers of the parts are of the same kind as what the dashboard adds up
for one server (what has been read, before it is shown), so the sum is made by
the same code as ever.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..games import Groups
from ..i18n import M, Msg
from ..ipnames.source import Names
from ..reads import Reads
from .lane import Turn

if TYPE_CHECKING:
    from ..state import AppState

QUICK, HEAVY, LONG = "quick", "heavy", "long"
MOST_S = {QUICK: 20, HEAVY: 60, LONG: 600}
PAGES = frozenset({"operator", "support", "viewer"})
LOGS = frozenset({"operator", "support", "logs"})
ALL = PAGES | LOGS


class NotAnswered(Exception):
    """A part that cannot be had, and why, for the page. `asked`: what was
    asked is wrong, and it is no fault of the server's."""

    def __init__(self, code: str, msg: Msg):
        super().__init__(msg["en"])
        self.code, self.msg = code, msg


@dataclass
class Ctx:
    """Who asks, and what the server that reads has."""
    state: AppState
    reads: Reads
    role: str
    user: str                       # the account's name
    by_user: bool                   # users are counted, and not addresses
    names: Names                    # agree.py: with what the other one says
    groups: Groups                  # the list of the server with the page
    now: float
    turn: Turn
    here: bool = True               # it is the server with the page
    ahead: float = 0                # this clock, against that server's
    progress: Callable[[int, int], None] = lambda done, of: None
    # viewer.py's filter: what the role sees of a text.
    shown: Callable[[str, Any], Any] = lambda kind, data: data

    @property
    def cfg(self):
        return self.state.cfg

    @property
    def stop(self) -> Callable[[], bool]:
        return self.turn.stop


@dataclass
class Part:
    """What one server has read."""
    name: str
    here: bool
    pieces: list
    ahead: float = 0                # its clock, against the page's server
    by_user: bool = True            # it says the names of users to this role
    unpack: Callable[[Any], dict] = lambda piece: piece

    def each(self) -> Iterator[dict]:
        for piece in self.pieces:
            yield self.unpack(piece)

    @property
    def data(self) -> dict:
        return self.unpack(self.pieces[0])

    def shift(self, step: int = 1) -> int:
        """What is to be taken from its times to have them by the clock of
        this server, in whole steps of `step` seconds."""
        return math.floor(self.ahead / step + 0.5) * step


def _never(body: dict) -> bool:
    return False


def _same(body: dict) -> dict:
    return body


@dataclass(frozen=True)
class Question:
    name: str
    read: Callable[[Ctx, dict], dict | Iterable[dict]]
    join: Callable[[Ctx, dict, list[Part]], dict]
    lane: str | Callable[[dict], str] = QUICK
    who: frozenset[str] = PAGES
    fresh: float = 5                # so long an answer is as good as new
    # What the page sent, checked (HTTPException, BadQuery, BadArgument).
    clean: Callable[[dict], dict] = _same
    # Only asked of the other server when somebody presses for it.
    dear: Callable[[dict], bool] = _never
    # The time that names are wanted of: (from, to), or None.
    times: Callable[[Ctx, dict], tuple[int, int] | None] = (
        lambda ctx, body: None)
    # For the audit log of both: (action, what). None: it is not written.
    says: Callable[[Ctx, dict], tuple[str, str]] | None = None
    # The page asks again by itself: written once a day for each sign-in.
    daily: bool = False
    # viewer.py's name for the texts in it, if who may come in can be there.
    seen: str = ""
    # It comes as a file: (its name, its text a bit at a time).
    file: Callable[[Ctx, dict, list[Part], list[str]],
                   tuple[str, Iterator[str]]] | None = None
    # It has more than one page: its `q` with `ahead` is for the next one.
    pages: bool = False
    # Something can be done about what it shows, on this server's page: then
    # it is read again.
    acts: bool = False
    # What a role may not have of it although it is in `who`.
    may: Callable[[Ctx], Msg | None] = lambda ctx: None

    def lane_of(self, body: dict) -> str:
        return self.lane if isinstance(self.lane, str) else self.lane(body)


@dataclass
class Book:
    """The questions that there are."""
    all: dict[str, Question] = field(default_factory=dict)

    def add(self, *questions: Question) -> None:
        for q in questions:
            assert q.name not in self.all, q.name
            self.all[q.name] = q


def pieces_of(got: dict | Iterable[dict]) -> Iterator[dict]:
    if isinstance(got, dict):
        yield got
    else:
        yield from got


_SEES = {"viewer": {"pages"}, "logs": {"logs"}, "support": {"pages", "logs"},
         "operator": {"pages", "logs", "all"}}


def lesser(one: str, other: str) -> str | None:
    """The role that may see what both may. None: nothing."""
    both = _SEES.get(one, set()) & _SEES.get(other, set())
    return next((r for r, sees in _SEES.items() if sees == both), None)


NO_HISTORY = M("Its history cannot be read at the moment.",
               "تاریخچه‌اش الان خوانده نمی‌شود.")
NOT_WHOLE = M("Its answer did not arrive whole.", "جوابش کامل نرسید.")
BUSY = M("It has too much to do already. It is asked again in a moment.",
         "همین حالا کار زیادی دارد. چند لحظهٔ دیگر دوباره پرسیده می‌شود.")
