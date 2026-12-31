"""Adding up, for the questions of every page."""

from __future__ import annotations

from collections.abc import Callable, Hashable, Iterable, Sequence
from typing import Any

from fastapi import HTTPException

from ..i18n import M
from .questions import Ctx, Part


def number(value: object, usual: float, least: float, most: float) -> float:
    """Of a body: a number in these limits, or the usual one."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return usual
    if value != value:
        return usual
    return float(max(least, min(value, most)))      # an int of any length


def text(value: object, most: int = 253) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise HTTPException(400, M("What is asked for has to be a text.",
                                   "آنچه پرسیده می‌شود باید متن باشد."))
    return value.strip()[:most]


def one_of(value: object, allowed: Iterable, usual: Any) -> Any:
    if value is None:
        return usual
    if isinstance(value, bool) or value not in tuple(allowed):
        raise HTTPException(400, M("No such window or order.",
                                   "چنین بازه یا ترتیبی نیست."))
    return value


def server(p: Part) -> dict:
    return {"server": p.name, "here": p.here}


def added(parts: Sequence[dict], keys: Iterable[str]) -> dict:
    return {k: sum(p.get(k) or 0 for p in parts) for k in keys}


class Rows:
    """Rows of the parts with the same key, added up; and what each server
    has of a row that is shown (`by`), where there is more than one part."""

    def __init__(self, parts: list[Part], keys: tuple[str, ...]):
        self.parts, self.keys = parts, keys
        self.all: dict[Hashable, dict] = {}
        self._each: list[dict[Hashable, dict]] = [{} for _ in parts]

    def add(self, i: int, key: Hashable, row: dict) -> dict:
        """`row` of part i. The sum so far, to put more into."""
        its = self._each[i].get(key)
        if its is None:
            self._each[i][key] = {k: row.get(k) or 0 for k in self.keys}
        else:
            for k in self.keys:
                its[k] += row.get(k) or 0
        got = self.all.get(key)
        if got is None:
            got = self.all[key] = {**row, **{k: row.get(k) or 0
                                             for k in self.keys}}
        else:
            for k in self.keys:
                got[k] += row.get(k) or 0
        return got

    def by(self, key: Hashable) -> dict:
        """{"by": [...]}, or nothing for a single part."""
        if len(self.parts) < 2:
            return {}
        none = dict.fromkeys(self.keys, 0)
        return {"by": [{**server(p), **self._each[i].get(key, none)}
                       for i, p in enumerate(self.parts)]}


def pauses(parts: list[Part], of: Callable[[dict], list] = lambda d: d["down"]
           ) -> list:
    """When a server measured nothing: the sum lacks its half then."""
    out = []
    for p in parts:
        s = p.shift()
        for a, b, *more in of(p.data):
            out.append([a - s, b - s, *more, *(
                [p.name] if len(parts) > 1 else [])])
    return sorted(out, key=lambda e: (e[0], e[1]))


def latest(values: Iterable[float | None]) -> float | None:
    got = [v for v in values if v is not None]
    return max(got) if got else None


def named(ctx: Ctx, rows: list[dict]) -> list[dict]:
    """What else the users in the rows are called."""
    called = ctx.names.table.called(r["user"] for r in rows if "user" in r) \
        if ctx.by_user else {}
    for r in rows:
        if r.get("user") in called:
            r["shown"] = called[r["user"]]
    return rows
