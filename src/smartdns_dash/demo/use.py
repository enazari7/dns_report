"""What the pages of 1.16.0 show in the demo: how much each one asks, what
looks unusual, the kinds of the groups, tests of the games and names that may
be missing. All of it is made up, as everything here."""

from __future__ import annotations

import json
import os
import random
import time

from .world import DIRECT, client_ip

FLOOD, SCAN, HIDDEN, KNOWN = 13, 17, 21, 24     # addresses, by number
FLOOD_MINUTES = 25
TESTS = [       # label, name, port, kind, group; milliseconds of each step
    ("Fortnite login", "account-public-service-prod.ol.epicgames.com", 443,
     "tls", "fortnite", (2, 1, 96)),
    ("CODM match", "west-tdm.codmwest.com", 443, "tls", "codm", (2, 1, 141)),
    ("Clash", "gs.clashofclans.com", 9339, "tcp", "clash", (2, 1, 118)),
    ("PlayStation sign-in", "auth.api.sonyentertainmentnetwork.com", 443,
     "tls", "playstation", (2, 1, 87)),
]

GROUPS = [      # kind, important, platforms, a name for people
    ("fortnite", "game", True, ["playstation", "xbox", "pc"], "Fortnite",
     "فورتنایت"),
    ("codm", "game", False, ["mobile"], "Call of Duty: Mobile",
     "کالاف دیوتی موبایل"),
    ("clash", "game", False, ["mobile"], "Clash of Clans", "کلش آو کلنز"),
    ("roblox", "game", True, ["pc", "mobile"], "Roblox", "روبلاکس"),
    ("steam", "game", False, ["pc"], "Steam", "استیم"),
    ("playstation", "download", False, ["playstation"], "PlayStation Network",
     "شبکهٔ پلی‌استیشن"),
]


def seed_queries(w, hosts: list[str], people: int, now: int,
                 days: int = 3, seed: int = 16) -> int:
    """A console that starts asks for forty names in a minute, a phone for a
    few; one address floods, one asked for names that do not exist."""
    rng, n = random.Random(seed), 0

    def ask(t: int, ip: str, name: str, kind: int = 1, rcode: int = 0,
            ours: bool = False) -> None:
        nonlocal n
        if t < now:
            w.add_dns(t, ip, name, kind, rcode, ours)
            n += 1
    for hour in range((now // 3600 - days * 24) * 3600, now, 3600):
        for i in range(people):
            awake = time.localtime(hour).tm_hour >= 11 or i % 7 == 0
            if not awake or rng.random() > .75 - .012 * i:
                continue
            ip = client_ip(i)
            for _ in range(rng.choice((0, 1, 1, 2))):       # it starts a game
                start = hour + 60 * rng.randrange(60)
                for _ in range(int(rng.gauss(46 - .5 * i, 12))):
                    ask(start + rng.randrange(60), ip, rng.choice(hosts),
                        rng.choice((1, 28)), 0, True)
            for _ in range(rng.randrange(10, 50)):
                ask(hour + rng.randrange(3600), ip, rng.choice(DIRECT), 1,
                    rng.choices((0, 3, 2), (92, 7, 1))[0])
        w.flush()
    for minute in range(FLOOD_MINUTES):
        t = now - 60 * (minute + 1)
        for _ in range(rng.randrange(640, 760)):
            ask(t + rng.randrange(60), client_ip(FLOOD), "www.example.org")
    w.flush()
    for minute in range(20):
        for _ in range(110):
            ask(now - 86400 + 60 * minute + rng.randrange(60),
                client_ip(SCAN), f"{rng.getrandbits(40):x}.example.net", 1, 3)
    w.flush()
    return n


def write_unusual(base: str, started: float) -> None:
    """What the recorder would have written by now."""
    def entry(i: int, kind: str, since: float, last: float, most: dict,
              **more) -> dict:
        return {"ip": client_ip(i), "kind": kind, "since": int(since),
                "last": int(last), "most": most, **more}
    now, day = time.time(), started - 86400
    flood = {"rate": 758, "limit": 600, "others": 11.4}
    hidden = {"rate": 41, "limit": 30, "domain": "t.example.net",
              "what": "names"}
    known = {"rate": 22, "limit": 20, "what": "any", "queries": 31}
    got = {"v": 1, "on": [
        entry(FLOOD, "flood", started - 60 * FLOOD_MINUTES, now, flood,
              now={**flood, "rate": 702}),
        entry(HIDDEN, "tunnel", started - 5400, now, hidden,
              now={**hidden, "rate": 35}),
        entry(KNOWN, "large", started - 7200, now, known, now=known)],
        "ended": [entry(SCAN, "nx", day, day + 1200, {
            "rate": 110, "limit": 50, "domain": "example.net", "share": 97,
            "asked": 110}, ended=int(day + 1500))]}
    path = os.path.join(base, "unusual.json")
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(got, fh)
    os.replace(path + ".tmp", path)


def seed_choices(cfg, store, by: str, trouble: bool) -> None:
    from ..choices import Choices
    choices = Choices(cfg.path)
    about = choices.about
    about.keep_kind("chat", "Chat and social", "گپ و شبکه‌های اجتماعی", 4, by)
    for group, kind, pin, platforms, en, fa in GROUPS:
        about.say([group], by, kind=kind, pin=pin, platforms=platforms,
                  en=en, fa=fa)
    about.put_name("sg.msdkfaas.com", "play", by, lambda name: "codm")
    choices.know(client_ip(KNOWN), by)
    rng, now = random.Random(7), int(time.time())
    for label, name, port, kind, group, ms in TESTS:
        test = choices.add_test(label, name, port, kind, group, by)
        for ts in range(now - 2 * 86400, now, 300):
            got = answer(test, ms, ts, rng, trouble and ts > now - 1500)
            store.add_game_test(test.id, ts, 3 if got.failed else 0,
                                got.dns, got.proxy, got.far)


def answer(test, ms: tuple, ts: float, rng: random.Random, down: bool):
    """One run of a test. One of them fails since this morning."""
    from ..gametests import Got
    from ..i18n import M
    dns, proxy, far = (m * rng.uniform(.8, 1.3) for m in ms)
    if down or test.group == "clash" and ts > time.time() - 4 * 3600:
        return Got(ts, "far", dns, proxy, None, reached=False,
                   why=M("no answer in 5 seconds", "در ۵ ثانیه جواب نداد"))
    return Got(ts, "", dns, proxy, far, reached=True)


def demo_test(self, test):
    """Stands in for gametests.Runner.once: nothing leaves this machine."""
    ms = next((x[5] for x in TESTS if x[1] == test.name), (2, 1, 110))
    return answer(test, ms, time.time(), random.Random(),
                  os.path.exists(os.path.join(os.path.dirname(
                      self.cfg.path), "run/trouble")))


def seed_missing(cfg, names) -> None:
    """The look of last night."""
    from .. import missing, names_api
    from ..sources import domains as dom
    got = missing.look(cfg.activity_dir, time.time(), dom.parse(cfg.domains),
                       names_api.whom_or_none(names))
    for i, r in enumerate(got["names"]):
        r["address"] = i % 5 != 4
    missing.keep(cfg.activity_dir, got)
