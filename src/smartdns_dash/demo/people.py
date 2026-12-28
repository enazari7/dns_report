"""A made-up panel that says who has which address: the demo's stand-in for
the system that manages the users. No name here is anybody's, and the address
belongs to nobody (example.com).
"""

from __future__ import annotations

import json
import random
import time
import urllib.parse
from collections.abc import Iterator
from email.utils import formatdate

PANEL = "https://panel.example.com"
_FIRST = ("falcon", "nova", "pixel", "saffron", "comet", "mango", "tiger",
          "echo", "ستاره", "طوفان", "لاله", "orbit", "maple", "zigzag")
_CALLED = ("Corner shop", "مغازهٔ سر کوچه", None, "Blue house", "کافه پلاک ۷",
           "Office 2", None, "طبقهٔ دوم", "Book club", None)
DAY = 86400


def _names() -> Iterator[str]:
    n = 0
    while True:
        n += 1
        yield f"{_FIRST[n % len(_FIRST)]}-{100 + n * 37 % 900}"


class Panel:
    """Its answers. Made once, when the demo starts."""

    def __init__(self, now: float | None = None):
        from .world import CLIENTS, COMPLAINT_IP, client_ip
        now = int(now or time.time())
        rng, names = random.Random(11), _names()
        self.rows: list[dict] = []
        people: list[str] = []

        def give(ip: str, start: float, end: float | None,
                 user: str = "") -> str:
            """To that one, to one who has had an address before, or to
            somebody new."""
            if not user and people and rng.random() < 0.35:
                user = rng.choice(people)
            if not user:
                user = next(names)
            if user not in people:
                people.append(user)
            who, n = people.index(user), 101 + len(self.rows)
            self.rows.append({"ip": ip, "username": user,
                              "display_name": _CALLED[who % len(_CALLED)],
                              "user_id": 100 + who, "subscription_id": 400 + n,
                              "start": int(start),
                              "end": None if end is None else int(end)})
            return user
        moved = ""
        for i, ip in enumerate(CLIENTS):
            if i == 5:
                continue                        # nobody's, as far as is known
            t = now - 14 * DAY
            while True:
                until = t + rng.uniform(1, 9) * DAY
                if until > now - 2 * DAY:
                    break
                give(ip, t, until)
                t = until + rng.choice((0, 0, 600, 7200))
            if i == 1:                          # another user, 25 minutes ago
                moved = give(ip, t, now - 1500)
                give(ip, now - 1500, None)
            elif i == 6:                        # and that one is here now
                give(ip, t, now - 1560)
                give(ip, now - 1500, None, moved)
            elif i == 3:                        # two at once
                give(ip, t, None)
                give(ip, now - 5 * 3600, None)
            elif i == COMPLAINT_IP:             # in the middle of the trouble
                give(ip, t, now - 1980)
                give(ip, now - 1920, None)
            elif i % 3 == 1:                    # registers again and again
                who = give(ip, t, now - 20 * 3600)
                for h, gap in ((20, 23), (13, 6), (7, 190), (3, 41)):
                    after = {20: 13, 13: 7, 7: 3}.get(h)
                    give(ip, now - h * 3600 + gap,
                         after and now - after * 3600, who)
            else:
                give(ip, t, None)
        for i in range(len(CLIENTS), len(CLIENTS) + 40):
            give(client_ip(i), now - rng.uniform(1, 12) * DAY, None)

    def answer(self, url: str) -> tuple[int, dict, bytes]:
        """(status, headers, body)"""
        at = urllib.parse.urlsplit(url)
        ask = dict(urllib.parse.parse_qsl(at.query))
        what = at.path.rsplit("/", 1)[-1]
        if what == "health":
            body: dict = {
                "status": "ok", "server_time_utc": _iso(time.time()),
                "active_assignments": sum(r["end"] is None
                                          for r in self.rows),
                "total_records": len(self.rows),
                "latest_cursor": str(len(self.rows)),
                "oldest_record_utc": _iso(min(r["start"] for r in self.rows)),
                "retention_days": 180}
        elif what == "changes":
            since, limit = ask.get("since", ""), int(ask.get("limit", 1000))
            # A cursor is a number; a time, as after a lost one: from the
            # beginning, which is only more than what was asked for.
            first = int(since) if since.isdigit() else 0
            got = self.rows[first:first + limit]
            body = {"items": [_said(r) for r in got],
                    "next_cursor": str(first + len(got)),
                    "has_more": first + len(got) < len(self.rows)}
        else:
            now = [r for r in self.rows if r["end"] is None]
            page, per = int(ask.get("page", 1)), int(ask.get("per_page", 5000))
            body = {"items": [_said(r) for r in now[(page - 1) * per:
                                                    page * per]],
                    "total": len(now), "page": page, "per_page": per,
                    "total_pages": -(-len(now) // per),
                    "has_more": page * per < len(now)}
        return 200, {"date": formatdate(usegmt=True)}, json.dumps(
            body).encode()


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _said(r: dict) -> dict:
    return {**r, "start": _iso(r["start"]),
            "end": None if r["end"] is None else _iso(r["end"])}
