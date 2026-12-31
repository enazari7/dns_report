"""Random changes on two servers that have the same accounts and groups: lines
that are cut before the question arrives or before its answer does, changes in
the middle of a talk, an update that holds the lock, starts of the dashboard.

At the end both have the same and have nothing more to say. No password, role
or switch that only one of the two has set is lost, and nobody who was removed
is there again. The seeds are those with which a missing rule of same.py
shows, some of them one in hundreds.
"""

from __future__ import annotations

import random
import time

import pytest

from smartdns_dash import oplock, peerapi
from smartdns_dash.sources import peer as peermod
from test_same import again, beat, both, by_hand, restart, tick, values

__all__ = ["both", "by_hand"]           # fixtures

NAMES = ("anna", "ben", "cleo")


class Run:
    def __init__(self, two, seed: int, busy: float):
        self.two, self.rnd, self.busy = two, random.Random(seed), busy
        self.net, self.cut, self.act, self.n = two.net, "", None, 0
        self.gone: set[str] = set()
        self.want: dict[str, dict] = {n: {} for n in NAMES}

    def line(self, method, url, *rest):
        if self.cut == "before":
            raise peermod.PeerError("the line is cut")
        got = self.net(method, url, *rest)
        self.n += 1
        if self.act and url.endswith("/sealed"):
            self.act, which = None, self.act
            self.change(which)
        if self.cut == "after" or self.cut == "second" and self.n % 2 == 0:
            raise peermod.PeerError("the line is cut")
        return got

    def change(self, which: str) -> None:
        """A sets passwords only, and B the rest: so it is known what has to
        come out."""
        rnd, side = self.rnd, getattr(self.two, which)
        time.sleep(0.003)
        if rnd.random() < 0.3:
            side.choices.set_kind(f"group-{rnd.randrange(3)}", rnd.choice(
                ("game", "download", "other")), "x")
            return
        name, what = rnd.choice(NAMES), rnd.random()
        if name not in side.people.all():
            return
        user, want = side.people.all()[name], self.want[name]
        if what < 0.08:
            side.people.do("remove", name)
            self.gone.add(name)
        elif which == "a":
            side.people.do("password", name, f"password {rnd.random():.12f}")
            want["hash"] = side.people.all()[name]["hash"]
        elif what < 0.5:
            want["role"] = "operator" if user["role"] == "viewer" else "viewer"
            side.people.do("role", name, role=want["role"])
        else:
            want["disabled"] = not user["disabled"]
            side.people.do("disable" if want["disabled"] else "enable", name)

    def step(self) -> None:
        rnd = self.rnd
        what, which = rnd.random(), rnd.choice("ab")
        side = getattr(self.two, which)
        if what < 0.45:
            self.change(which)
        elif what < 0.9:
            self.cut = rnd.choice(("", "", "before", "after", "second"))
            self.act = rnd.choice("ab") if rnd.random() < 0.3 else None
            side.same._next = 0
            if rnd.random() < self.busy:
                with oplock.held("update"):
                    beat(side)
            else:
                beat(side)
            self.act = None
        else:
            restart(side)


@pytest.mark.parametrize("seed,busy", [
    (3, 0.15), (82, 0.5), (127, 0.5), (50, 0.8), (137, 0.8), (404, 0.8),
    (515, 0.8)])
def test_nothing_is_lost_and_nobody_comes_back(both, monkeypatch, seed, busy):
    for name in NAMES:
        both.a.people.do("add", name, "a long enough password", "operator")
    tick(both, "accounts", "groups", how="here")
    run = Run(both, seed, busy)
    monkeypatch.setattr(peerapi, "transport", run.line)
    for _ in range(45):
        run.step()
    run.cut = ""
    again(both.a, both.b, both.a, both.b, both.a, both.b)
    for part in ("accounts", "groups"):
        assert values(both.a, part) == values(both.b, part)
    for side in (both.a, both.b):
        d, people = side.same.data(), side.people.all()
        assert not side.same._new(d) and not side.same._missing(d)
        assert set(people) & set(NAMES) == set(NAMES) - run.gone
        for name in set(NAMES) - run.gone:
            assert {k: people[name][k] for k in run.want[name]} == \
                run.want[name], name
