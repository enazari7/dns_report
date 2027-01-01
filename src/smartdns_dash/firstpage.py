"""What the first page and the menu say of now, beside health.py's verdicts:
the four numbers, the games, the destinations that fail and the state of the
user names.

It comes with /api/overview, which every open page asks every ten seconds, so
it needs no request of its own. Nothing here runs while no page is open, and
what several pages ask within a few seconds is worked out once. All of it is
read from what the dashboard has already: no command is started, and neither
dnsdist nor unbound is asked.
"""

from __future__ import annotations

import collections
import time
from collections.abc import Callable, Collection
from typing import TYPE_CHECKING

from . import checks, games, shortcache
from .health import WINDOW_MINUTES

if TYPE_CHECKING:
    from .state import AppState

KEPT_S = 6
OWNERS_S = 60           # who has which address is read again after so long
PEAKS_S = 300
HOUR_S = 3600
NEAR_S = 240            # "an hour ago" may be off by so much
MOST_FAILING = 8


class FirstPage:
    """One per process. `view` blocks: from a thread."""

    def __init__(self, state: AppState):
        self.state = state
        self._views = shortcache.Recent(KEPT_S)
        self._owners = shortcache.Recent(OWNERS_S)
        self._peaks = shortcache.Recent(PEAKS_S)
        # What was said while a page was open, once a minute for an hour:
        # (when, what, how many). Only to say how it has changed since.
        self._said: collections.deque[tuple[float, str, float]] = (
            collections.deque(maxlen=400))

    def clear(self) -> None:
        """Somebody hid a destination: not after a few seconds."""
        self._views.clear()

    def view(self, role: str) -> dict:
        state = self.state
        users = (state.names.seen_by(role)
                 and state.names.brief().get("first", False))
        return self._views.get(users, lambda: self._make(users))

    def _by(self, now: float, users: bool) -> tuple[Callable, int, int]:
        """(who an address is, how many users, how many addresses)."""
        owners, have, addresses = self._owners.get(
            "owners", lambda: self._who(now))
        return (lambda ip: owners.get(ip, ip)) if users else str, have, (
            addresses)

    def _tiles(self, now: float, by: Callable[[str], str]) -> list[dict]:
        state, cfg = self.state, self.state.cfg
        return games.tiles(
            state.names_in(WINDOW_MINUTES), state.groups, state.window,
            state.choices.hidden(), by, cfg.overview_games_least,
            cfg.alerts_problem_threshold, now, state.choices.kinds(),
            cfg.overview_games_clients)

    def red_tiles(self, now: float, red: Collection[str] = ()
                  ) -> list[dict]:
        """Those that are red on an admin's first page, also while nobody
        looks at it (redgames.py). Who the clients are makes a tile less red
        and never more: as long as no group fails often enough, that is not
        read at all. `red`: those that were red at the last look; with fewer
        connections than a tile needs they stay that, as long as as many of
        them fail: then nobody tries any more, and it is not over."""
        state, cfg = self.state, self.state.cfg
        if not red and not any(conns and conns >= cfg.overview_games_least
                   and problems / conns >= cfg.alerts_problem_threshold
                   for conns, problems in games.sums(
                       state.names_in(WINDOW_MINUTES), state.groups,
                       state.choices.hidden()).values()):
            return []
        names = state.names
        users = (names.seen_by("operator")
                 and names.brief().get("first", False))
        return [t for t in self._tiles(now, self._by(now, users)[0])
                if t["level"] == "few" and t["group"] in red
                and t["problems"] / t["conns"] >= cfg.alerts_problem_threshold
                or t["level"] == "bad"
                # A start that knows only a part of the failures takes them
                # for many clients': good enough for a colour, and not to
                # wake somebody.
                and t["failed_users"] >= cfg.overview_games_clients]

    def _make(self, users: bool) -> dict:
        now = time.time()
        state, cfg = self.state, self.state.cfg
        by, have, addresses = self._by(now, users)
        return {
            "now": {
                "users": self._active(now, by, users, have, addresses),
                "conns": self._conns(),
                "dns": self._dns(now),
                "net": self._net()},
            "games": {
                "tiles": self._tiles(now, by),
                "least": cfg.overview_games_least,
                "clients": cfg.overview_games_clients,
                "groups": state.groups.count(), "by_user": users,
                # Another one: what the admins say of the groups has changed.
                "said": state.said_version(),
                # After a start: who was here before is not known.
                "since": state.window.groups_since,
                "tests": self.tests()},
            "names": self._names(now)}

    def tests(self) -> list[dict]:
        state = self.state
        return [{k: t[k] for k in (
            "group", "label", "state", "failed", "since", "ms")}
            for t in state.tests.view(state.groups.listed)
            ] if state.choices.tests() else []

    def lately(self, now: float) -> tuple[bool, set[str], dict | None,
                                          dict | None]:
        """For the page of both servers (both/): (does the activity log say
        who asks, the addresses of now, the DNS and the network cards)."""
        heard, ips = self._here(now)
        return heard is not None, ips, self._dns(now), self._net()

    def _who(self, now: float) -> tuple[dict[str, str], int, int]:
        state = self.state
        if not state.names.on():
            return {}, 0, 0
        return state.names.table.now(int(now) - WINDOW_MINUTES * 60 - 300)

    # -- the four numbers ------------------------------------------------
    def _change(self, now: float, what: str, n: float) -> float | None:
        """Against what a page was told an hour ago. None: none was open."""
        before = [(abs(now - HOUR_S - at), v) for at, k, v in self._said
                  if k == what]
        last = max((at for at, k, _ in self._said if k == what), default=0)
        if abs(now - last) >= 60:
            self._said.append((now, what, n))
        near = min(before, default=(NEAR_S, 0))
        return n - near[1] if near[0] < NEAR_S else None

    def _here(self, now: float) -> tuple[dict | None, set[str]]:
        lately = self.state.lately
        lately.ask()
        heard = lately.read(now)
        ips = self.state.window.active(now)
        if heard:
            ips |= set(heard["ips"])
        return heard, ips

    def _active(self, now: float, by, users: bool, have: int, addresses: int
                ) -> dict:
        heard, ips = self._here(now)
        n = len({by(ip) for ip in ips})
        what = "users" if users else "addresses"
        return {"n": n, "what": what, "dns": heard is not None,
                "of": (have if users else addresses) or None,
                "change": self._change(now, what, n)}

    def _conns(self) -> dict:
        state = self.state
        rate = state.rate(WINDOW_MINUTES)
        was = state.store.problem_rate(
            WINDOW_MINUTES, tuple(state.choices.hidden()), HOUR_S)["conns"]
        return {"n": rate["conns"], "failed": rate["problems"],
                "change": rate["conns"] - was if was else None}

    def _dns(self, now: float) -> dict | None:
        """The answers that the activity log recorded; without it the
        questions that reached unbound, from what the health check has
        counted. And the share that unbound had in its cache."""
        looks = self._looks(now)
        heard = self.state.lately.read(now)
        cached = None
        if looks:
            old, new = looks
            asked = new["queries"] - old["queries"]
            if asked > 0 and None not in (old.get("cachemiss"),
                                          new.get("cachemiss")):
                cached = max(0.0, min(1.0, 1 - (
                    new["cachemiss"] - old["cachemiss"]) / asked))
        if heard and heard["seconds"] > 0:
            n, source = heard["answers"] * 60 / heard["seconds"], "answers"
        elif looks:
            n, source = asked * 60 / (new["at"] - old["at"]), "unbound"
        else:
            return None
        return {"n": round(n), "of": source, "cached": cached,
                "change": self._change(now, "dns:" + source, round(n))}

    def _looks(self, now: float) -> tuple[dict, dict] | None:
        """The last two of the check "unbound", if they are of now."""
        got = self.state.health.results.get("unbound") or {}
        looks = (got.get("data") or {}).get("looks") or []
        if len(looks) < 2 or now - looks[-1]["at"] > 3 * max(
                300, 60 * self.state.cfg.health_fast_minutes):
            return None
        old, new = looks[-2:]
        return (old, new) if checks.same_run(old, new) else None

    def _net(self) -> dict | None:
        """Of the network cards (resources.network): the larger direction,
        in bytes a second."""
        state = self.state
        row = state.sampler.recent[-1] if state.sampler.recent else None
        if not row or time.time() - row["ts"] > 180:
            return None
        peaks = self._peaks.get("peaks", lambda: state.store.sample_peaks(
            time.time() - 7 * 86400) if state.store.enabled else {})
        now = max(row["net_rx"] or 0, row["net_tx"] or 0)
        return {"n": now, "peak": max(now, *(
            (peaks.get(f) or {}).get("value") or 0
            for f in ("net_rx", "net_tx")))}

    def _names(self, now: float) -> dict | None:
        """For the components: how old what is known of the users is."""
        names = self.state.names
        if not names.on():
            return None
        how = names.brief(now)
        return {k: how[k] for k in ("ok", "old", "loading")}
