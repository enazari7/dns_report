"""What looks like abuse, or like a broken device: seen, said, and left alone.

In the recorder's writer thread, once a minute, over the answers that it is
about to write. Every address costs one addition; the names are looked at only
of an address that is over [unusual] look_from already. Nobody is blocked or
slowed down, and nothing outside this file is told.

    flood    far more answers a minute than the others get
    nx       masses of names that do not exist, under one domain
    tunnel   many long, different names under one domain, or masses of TXT
             and NULL questions: how data is carried in the DNS
    large    ANY, or the same large answer again and again: questions that
             serve to be answered with much

One begins when it was over its limit for `minutes` minutes, with none in
between under the lower limit, `end_share` of the first. It ends when it was
under the lower one for as long. So a console that starts a game, which asks
much for a minute or two, never begins one, and a flood that wavers is one.

unusual.json has what is so now, and what has ended in the last days, for the
dashboard. It is what the recorder goes on with after a restart.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, fields

from ..sources.suggest import registered

FILE = "unusual.json"
KINDS = ("flood", "nx", "tunnel", "large")
KEPT_S = 7 * 86400              # what has ended
MOST = 200                      # that go on, and that have ended
FRESH_S = 300                   # the dashboard believes "now" for so long
NXDOMAIN, TXT, NULL, ANY = 3, 16, 10, 255
# So many different names under one domain are counted; more is only "more".
MOST_NAMES = 5000


@dataclass(frozen=True)
class Limits:
    """[unusual] of the config. A minute's numbers, of one address."""
    enabled: bool = True
    minutes: int = 5            # so long, before it is one
    end_share: float = 50       # percent of the limit, under which it ends
    look_from: int = 60         # answers a minute, from which names are read
    flood: int = 600
    flood_times: float = 10     # as many times what 95 of 100 stay under
    nx_share: float = 50        # percent of its answers
    nx_names: int = 50          # different ones under one domain
    long_names: int = 30        # different ones under one domain
    long_length: int = 40       # letters before the domain
    txt: int = 100
    any: int = 20
    large_bytes: int = 1000
    large_times: int = 60       # the same one


# What each may be: from, to.
BOUNDS = {"minutes": (2, 60), "end_share": (10, 90), "look_from": (10, 10**6),
          "flood": (60, 10**7), "flood_times": (2, 1000),
          "nx_share": (10, 100), "nx_names": (10, 10**5),
          "long_names": (10, 10**5), "long_length": (20, 200),
          "txt": (10, 10**6), "any": (5, 10**6), "large_bytes": (512, 65535),
          "large_times": (10, 10**6)}


def problem(lim: Limits) -> str:
    """What is wrong with them, or ""."""
    for f in fields(lim):
        if f.name in BOUNDS:
            least, most = BOUNDS[f.name]
            if not least <= getattr(lim, f.name) <= most:
                return f"{f.name} must be {least} to {most}."
    return ""


def usual(rates: Iterable[float]) -> float:
    """What 95 of 100 addresses stay at or under. 0 with fewer than 20 of
    them: the one that floods may be a part of so few."""
    order = sorted(rates)
    return order[-(-len(order) * 95 // 100) - 1] if len(order) >= 20 else 0.0


def names_of(answers: Counter, per: float, lim: Limits) -> dict[str, dict]:
    """{kind: evidence} of one address, from its answers {(name, minute,
    type, flags): how many}; `per`: to a minute. The number that is judged is
    `rate`, and `limit` what it is judged by."""
    n = nx = txt = 0
    gone: dict[str, set[str]] = defaultdict(set)
    long_: dict[str, set[str]] = defaultdict(set)
    for (name, _minute, qtype, flags), k in answers.items():
        n += k
        if qtype in (TXT, NULL):
            txt += k
        bad = flags & 0x0F == NXDOMAIN
        if bad:
            nx += k
        if not bad and len(name) <= lim.long_length:
            continue
        root = registered(name) or name.rpartition(".")[2]
        if bad and len(gone[root]) < MOST_NAMES:
            gone[root].add(name)
        if (len(name) - len(root) - 1 >= lim.long_length
                and len(long_[root]) < MOST_NAMES):
            long_[root].add(name)
    out = {}
    if gone:
        root, names = max(gone.items(), key=lambda e: (len(e[1]), e[0]))
        out["nx"] = {"rate": len(names) * per, "limit": lim.nx_names,
                     "domain": root, "share": round(100 * nx / n, 1),
                     "asked": round(nx * per)}
    root, names = max(long_.items(), key=lambda e: (len(e[1]), e[0]),
                      default=("", set()))
    if names and len(names) / lim.long_names >= txt / lim.txt:
        out["tunnel"] = {"rate": len(names) * per, "limit": lim.long_names,
                         "domain": root, "what": "names"}
    elif txt:
        out["tunnel"] = {"rate": txt * per, "limit": lim.txt, "what": "txt"}
    return out


class Odd:
    """ANY, and the answers that are large, of each address: seen as they
    come, by the thread that reads the packets. Of a minute at most."""
    MOST = 20_000

    def __init__(self, lim: Limits):
        self.from_bytes = lim.large_bytes if lim.enabled else 1 << 30
        self._lock = threading.Lock()
        self._seen: dict[tuple[str, str], list[int]] = {}

    def note(self, ip: str, name: str, qtype: int, size: int) -> None:
        key = (ip, "" if qtype == ANY else name)
        with self._lock:
            got = self._seen.get(key)
            if got:
                got[0] += 1
                got[1] = max(got[1], size)
            elif len(self._seen) < self.MOST:
                self._seen[key] = [1, size]

    def take(self) -> dict[tuple[str, str], list[int]]:
        with self._lock:
            got, self._seen = self._seen, {}
        return got


class Watcher:
    """In the recorder. `minute()` is told each minute's answers."""

    def __init__(self, base: str, lim: Limits, now: float):
        self.path = os.path.join(base, FILE)
        self.lim = lim
        self.on: dict[tuple[str, str], dict] = {}
        self.ended: list[dict] = []
        # {(address, kind): how many minutes over its limit so far, and what
        # it was in each}, of those that are none yet.
        self._near: dict[tuple[str, str], dict] = {}
        self._last = now
        self._wait: list[dict[tuple[int, str], Counter]] = []
        self._odd = Odd(lim)
        self.note = self._odd.note if lim.enabled else lambda *_: None
        self.from_bytes = self._odd.from_bytes
        self._said: tuple | None = None
        self._go_on(now)

    def _go_on(self, now: float) -> None:
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError,
                                 AttributeError):
            with open(self.path, encoding="utf-8") as fh:
                got = json.load(fh)
            for e in got["on"]:
                # While nobody recorded, nobody knows how it went on.
                if e["kind"] in KINDS and 0 <= now - e["last"] < 900:
                    self.on[str(e["ip"]), e["kind"]] = {**e, "under": 0}
                else:
                    self.ended.append({**e, "ended": e["last"]})
            self.ended += got["ended"]

    def minute(self, dns: dict[tuple[int, str], Counter], now: float
               ) -> None:
        """`dns`: {(hour, address): answers} since the last time."""
        lim = self.lim
        if not lim.enabled:
            if self.on or self._said is None:
                self.on.clear()
                self._write(now)
            return
        self._wait.append(dns)
        if 0 <= now - self._last < 45:
            return                      # written in between: not a minute yet
        per = 60 / max(60.0, min(now - self._last, 3600.0))
        self._last = now
        waited, self._wait = self._wait, []
        of: dict[str, list[Counter]] = {}
        rate: dict[str, float] = {}
        for one in waited:
            for (_hour, ip), answers in one.items():
                of.setdefault(ip, []).append(answers)
                rate[ip] = rate.get(ip, 0) + answers.total() * per
        most = usual(rate.values())
        flood = max(lim.flood, lim.flood_times * most)
        followed = {ip for ip, _ in (*self.on, *self._near)}
        odd: dict[str, dict] = {}
        for (ip, name), (k, size) in self._odd.take().items():
            e = {"rate": k * per, "size": size, **(
                {"limit": lim.large_times, "what": "same", "domain": name}
                if name else {"limit": lim.any, "what": "any"})}
            if ip not in odd or (e["rate"] / e["limit"]
                                 > odd[ip]["rate"] / odd[ip]["limit"]):
                odd[ip] = e
        now_so: dict[tuple[str, str], dict] = {}
        for ip, r in rate.items():
            e = odd.get(ip)
            if e and (e["rate"] >= e["limit"] or ip in followed):
                now_so[ip, "large"] = {**e, "queries": round(r)}
            if r < lim.look_from and ip not in followed:
                continue
            found = {"flood": {"rate": r, "limit": flood,
                               "others": round(most, 1)},
                     **names_of(sum(of[ip][1:], of[ip][0]), per, lim)}
            for kind, e in found.items():
                e["queries"] = round(r)
                now_so[ip, kind] = e
        for key in {*now_so, *self.on, *self._near}:
            self._judge(key, now_so.get(key), now)
        self._write(now)

    def _judge(self, key: tuple[str, str], e: dict | None, now: float
               ) -> None:
        lim, it = self.lim, self.on.get(key)
        limit = e["limit"] if e else 1
        share = e["rate"] / limit if e else 0.0
        nx = key[1] == "nx" and e is not None
        over = share >= 1 and not (nx and e["share"] < lim.nx_share)
        low = share < lim.end_share / 100 or bool(
            nx and e["share"] < lim.nx_share * lim.end_share / 100)
        if it is None:
            near = self._near.get(key)
            if low or (near is None and not over):
                self._near.pop(key, None)
                return
            near = near or {"since": now - 60, "over": 0, "most": None}
            near["over"] += over
            near["most"] = _more(near["most"], e)
            if near["over"] < lim.minutes:
                self._near[key] = near
                return
            self._near.pop(key, None)
            if len(self.on) < MOST:
                self.on[key] = {"ip": key[0], "kind": key[1],
                                "since": round(near["since"]), "last": now,
                                "now": e, "most": near["most"], "under": 0}
            return
        if not low:
            it.update(last=now, now=e, most=_more(it["most"], e), under=0)
            return
        it["under"] += 1
        it["now"] = e
        if it["under"] >= lim.minutes:
            del self.on[key]
            self.ended.insert(0, {k: it[k] for k in (
                "ip", "kind", "since", "last", "most")} | {
                "ended": it["last"]})

    def _write(self, now: float) -> None:
        self.ended = [e for e in self.ended if now - e["ended"] < KEPT_S
                      ][:MOST]
        if not self.on and self._said == ([], self.ended):
            # Nothing, as before: that it is still so says its time alone.
            with contextlib.suppress(OSError):
                os.utime(self.path)
                return
        said = [{k: v for k, v in it.items() if k != "under"}
                for it in self.on.values()]
        with open(self.path + ".tmp", "w", encoding="utf-8") as fh:
            os.chmod(self.path + ".tmp", 0o600)
            json.dump({"v": 1, "on": said, "ended": self.ended}, fh)
        os.replace(self.path + ".tmp", self.path)
        self._said = (said, list(self.ended))


def _more(a: dict | None, b: dict | None) -> dict | None:
    return b if a is None or b is not None and b["rate"] > a["rate"] else a


class Reader:
    """In the dashboard: one os.stat() while nothing changes."""

    def __init__(self, base: str):
        self.path = os.path.join(base, FILE)
        self._got: tuple[tuple, dict] | None = None

    def read(self) -> dict:
        """{"at": when the recorder looked last, or None; "on", "ended"}."""
        try:
            st = os.stat(self.path)
            stamp = (st.st_ino, st.st_size, st.st_ctime_ns)
            if self._got is None or self._got[0] != stamp:
                with open(self.path, encoding="utf-8") as fh:
                    got = json.load(fh)
                for e in (*got["on"], *got["ended"]):
                    if not (isinstance(e["ip"], str) and e["kind"] in KINDS
                            and e["since"] <= e["last"] + 120
                            and isinstance(e["most"]["rate"], int | float)):
                        raise ValueError("not an entry")
                self._got = (stamp, {"on": got["on"], "ended": got["ended"]})
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return {"at": None, "on": [], "ended": []}
        return {"at": st.st_mtime, **self._got[1]}

    @staticmethod
    def fresh(at: float, now: float) -> bool:
        """Does it still say what is so now?"""
        return -FRESH_S < now - at < FRESH_S
