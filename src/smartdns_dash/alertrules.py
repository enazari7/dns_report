"""When somebody is told by a message, and in how many messages.

This knows alerts (alertkinds.py) and messages, and neither words
(alerttext.py) nor how a message travels (telegram.py): another way of
sending asks the same questions of the same class.

A message here says what somebody should read *now*. Whoever sends it compares
that with what was sent last, and sends, edits or leaves it. So whatever
happens while nothing can be sent, or while the dashboard restarts, there is
never a row of old messages to catch up on.

    a warning       after it has lasted a while (`delay_s`), without sound
    critical        at once, with sound, and again while it lasts
    many at once    one message that lists them
    comes and goes  one message, with how often
    quiet hours     warnings wait, and come as one message afterwards
"""

from __future__ import annotations

import datetime as dt
import zoneinfo
from collections.abc import Callable, Iterable

from .alertkinds import CRITICAL, WARNING, Alert

FLOOD, FLOOD_S = 4, 60          # more new ones in so long are one message
REMIND_S, REMIND_TIMES = 1800, 3
AGAIN_S = 3600                  # what comes back within it is the same
OFTEN = 3                       # so often in AGAIN_S: it comes and goes
SETTLED_S = 600                 # and is over when it has stayed away so long
MOST = 200                      # messages that wait
OLD_S = 86400                   # what could not be sent for so long is dropped
TEHRAN = dt.timezone(dt.timedelta(hours=3, minutes=30))


def zone_of(name: str) -> dt.tzinfo:
    """A server without the time zones of the system still knows this one."""
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        return TEHRAN if name == "Asia/Tehran" else dt.timezone.utc


def _minutes(text: str) -> int:
    h, _, m = text.partition(":")
    return int(h) * 60 + int(m)


def quiet_now(quiet: dict, zone: str, now: float) -> bool:
    """`quiet`: {on, from, to}, as "23:00" and "07:00" in that zone; over
    midnight, too."""
    if not quiet.get("on"):
        return False
    a, b = _minutes(quiet["from"]), _minutes(quiet["to"])
    here = dt.datetime.fromtimestamp(now, zone_of(zone))
    at = here.hour * 60 + here.minute
    return a <= at < b if a <= b else at >= a or at < b


def new() -> dict:
    return {"things": {}, "msgs": {}, "next": 1, "looked": None}


class Rules:
    """Over a dict (`new()`) that whoever holds it keeps on the disk.

    Whoever sends a message notes that in its `sent`; with an `id` in it, if
    what was sent can be changed later."""

    def __init__(self, state: dict):
        self.st = state

    # -- what is wrong now ----------------------------------------------
    def look(self, alerts: Iterable[Alert], how: dict, now: float,
             held: Callable[[Alert], bool] = lambda _a: False,
             ended: Callable[[str], float | None] = lambda _k: None,
             told_before: Callable[[Alert], bool] | None = None,
             away: bool = False) -> None:
        """After every look at what is wrong. `how`: {delay_s, quiet, zone}.
        `held(alert)`: not to be told yet. `ended(key)`: when it was over, if
        that is known better than now. `told_before(alert)`: only at the very
        first look, what another way has told already. `away`: nothing can be
        sent now."""
        st, here = self.st, {a.key: a for a in alerts}
        if (st["looked"] or 0) > now:
            self._clock_back(now)
        first, last = st["looked"] is None, st["looked"] or 0
        for key, a in here.items():
            t = st["things"].get(key)
            if t is None:
                # A new problem of an event that is older began now.
                since = a.since if first or a.since > last - 1 else now
                t = st["things"][key] = {
                    "on": False, "starts": [], "msg": None, "told": 0,
                    "at": 0, "reminded": 0, "ended": None, "night": False}
                self._starts(t, min(since, now))
                if first and told_before and told_before(a):
                    t.update(told=a.grade, msg="")
            elif not t["on"]:
                self._starts(t, min(now, max(a.since, t["ended"] or 0)))
                self._back(key, t, a, now)
            t.update(kind=a.kind, group=a.group, grade=a.grade,
                     acked=a.acked, held=held(a))
            if t["told"] < a.grade or "what" not in t:
                t["what"] = a.what
        for key in [k for k, t in st["things"].items() if t["on"]
                    and k not in here]:
            at = ended(key)
            t = st["things"][key]
            self._over(key, t, now if at is None or not
                       t["since"] <= at <= now else at, now)
        self._settle(now)
        self._tell(how, now, away)
        if not away:
            self._remind(now)
        self._forget(now, away)
        st["looked"] = now

    def _clock_back(self, now: float) -> None:
        """The clock was set back: what lies ahead of it now has just been.
        Else every wait would last as long as the jump."""
        for t in self.st["things"].values():
            for k in ("since", "ended", "at"):
                if t[k]:
                    t[k] = min(t[k], now)
            t["starts"] = [min(s, now) for s in t["starts"]]
        for m in self.st["msgs"].values():
            m["at"] = min(m["at"], now)

    @staticmethod
    def unsaid(old: dict, now: float) -> dict:
        """For another bot or group: what was critical, is over, and was never
        sent. What is still wrong is told anew there by itself."""
        rules = Rules(new())
        for mid in sorted(old["msgs"], key=int):
            m = old["msgs"][mid]
            them = [i for i in m["items"] if i["grade"] >= CRITICAL
                    and i["is"] in ("over", "often")]
            if (them and not m.get("sent") and now - m["at"] < OLD_S
                    and m["type"] in ("one", "list")):
                rules._new("one" if len(them) == 1 else "list",
                           [{**i, "is": "over"} for i in them], now, False,
                           after=True)
        return rules.st

    @staticmethod
    def _starts(t: dict, since: float) -> None:
        t.update(on=True, since=since, ended=None, starts=[
            s for s in t["starts"] if s > since - AGAIN_S] + [since])

    # -- the messages ------------------------------------------------------
    def _new(self, kind: str, items: list[dict], now: float, sound: bool,
             **more) -> str:
        mid = str(self.st["next"])
        self.st["next"] += 1
        groups = {i["group"] for i in items}
        self.st["msgs"][mid] = {
            "type": kind, "at": now, "sound": sound, "items": items,
            "grade": max((i["grade"] for i in items), default=WARNING),
            "group": groups.pop() if len(groups) == 1 else "", **more}
        return mid

    @staticmethod
    def _item(key: str, t: dict) -> dict:
        return {"key": key, "what": t["what"], "grade": t["grade"],
                "group": t["group"], "since": t["since"], "ended": None,
                "times": len(t["starts"]), "first": t["starts"][0],
                "is": "on"}

    def _shown(self, key: str, t: dict) -> dict | None:
        """The line of this in its message."""
        m = self.st["msgs"].get(t["msg"] or "")
        return next((i for i in m["items"] if i["key"] == key), None
                    ) if m else None

    def _over(self, key: str, t: dict, at: float, now: float) -> None:
        t.update(on=False, ended=at, night=False)
        item = self._shown(key, t)
        if item:
            item["ended"] = at
            if len(t["starts"]) >= OFTEN:
                item["is"] = "often"        # see _settle
                return
            item["is"] = "over"
            self._say_over(key, t, item, now)
        elif t["told"] and t["msg"] == "":
            # Told by the version before: there is no message to edit.
            t["msg"] = self._new("one", [{
                **self._item(key, t), "ended": at, "is": "over"}], now, False,
                after=True)

    def _say_over(self, key: str, t: dict, item: dict, now: float) -> None:
        """An edit makes no sound and may be far up: what was critical gets a
        short answer below it."""
        sent = self.st["msgs"][t["msg"]].get("sent") or {}
        if item["grade"] >= CRITICAL and sent.get("id"):
            self._new("end", [dict(item)], now, False, reply=t["msg"])

    def _back(self, key: str, t: dict, a: Alert, now: float) -> None:
        """It was over, and is there again within the hour."""
        item = self._shown(key, t)
        if not item:
            t.update(told=0, msg=None)
            return
        n, t["what"] = len(t["starts"]), a.what
        item.update({"is": "on", "what": a.what, "ended": None,
                     "since": t["since"], "times": n,
                     "first": t["starts"][0]})
        t["at"] = now
        # Once more aloud; what comes back a third time is only counted.
        if item["grade"] >= CRITICAL and n < OFTEN:
            self._new("again", [dict(item)], now, True, reply=t["msg"])

    def _settle(self, now: float) -> None:
        for key, t in self.st["things"].items():
            if t["on"] or now - (t["ended"] or 0) < SETTLED_S:
                continue
            item = self._shown(key, t)
            if item and item["is"] == "often":
                item["is"] = "over"
                self._say_over(key, t, item, now)

    def _waiting(self) -> list[str]:
        return [k for k, m in self.st["msgs"].items() if not m.get("sent")]

    def _tell(self, how: dict, now: float, away: bool) -> None:
        quiet = quiet_now(how["quiet"], how["zone"], now)
        fresh, night = [], []
        for key, t in self.st["things"].items():
            if not t["on"] or t["grade"] < WARNING or t["held"] \
                    or t["told"] >= t["grade"]:
                continue
            if t["grade"] < CRITICAL:
                if now - t["since"] < how["delay_s"] \
                        and len(t["starts"]) < OFTEN:
                    continue
                if quiet:
                    t["night"] = True
                    continue
            (night if t["night"] and t["grade"] < CRITICAL
             else fresh).append((key, t))
        room = MOST - len(self._waiting())
        fresh, night = fresh[:max(0, room)], night[:max(0, room)]
        if len(night) == 1:
            fresh, night = fresh + night, []
        if night:
            self._put(night, "summary", now)
        if not fresh:
            return
        fresh.sort(key=lambda kt: (-kt[1]["grade"], kt[1]["since"]))
        lately = [m for m in self.st["msgs"].values()
                  if m["type"] in ("one", "list") and now - m["at"] < FLOOD_S
                  and not m.get("after")]
        if sum(len(m["items"]) for m in lately) + len(fresh) <= FLOOD:
            for one in fresh:
                self._put([one], "one", now)
            return
        # A list that is there already takes them, but for what must be
        # heard: an edit makes no sound.
        lists = {k: m for k, m in self.st["msgs"].items()
                 if m["type"] == "list" and now - m["at"] < FLOOD_S}
        rest = []
        for key, t in fresh:
            into = next((k for k, m in lists.items() if k != t["msg"] and (
                m["sound"] or t["grade"] < CRITICAL)), None)
            if into is None:
                rest.append((key, t))
                continue
            m = lists[into]
            self._leave(key, t)
            m["items"].append(self._item(key, t))
            if m["group"] != t["group"]:
                m["group"] = ""
            t.update(msg=into, told=t["grade"], at=now)
        if rest:
            self._put(rest, "list", now)

    def _leave(self, key: str, t: dict) -> str | None:
        """It got worse and is told anew: what its first message says."""
        item, was = self._shown(key, t), t["msg"]
        if not item:
            return None
        item["is"] = "worse"
        return was

    def _put(self, them: list[tuple[str, dict]], kind: str, now: float
             ) -> None:
        reply = [self._leave(key, t) for key, t in them]
        mid = self._new(kind, [self._item(key, t) for key, t in them], now,
                        any(t["grade"] >= CRITICAL for _, t in them))
        if len(reply) == 1 and reply[0]:
            self.st["msgs"][mid]["reply"] = reply[0]
        for _, t in them:
            t.update(msg=mid, told=t["grade"], at=now, night=False)

    def _remind(self, now: float) -> None:
        due = [(k, t) for k, t in self.st["things"].items()
               if t["on"] and t["told"] >= CRITICAL <= t["grade"]
               and not t["acked"] and not t["held"]
               and t["reminded"] < REMIND_TIMES
               and now - max(t["at"], t["since"]) >= REMIND_S
               and (self.st["msgs"].get(t["msg"] or "") or {}).get(
                   "sent", t["msg"] == "")]
        if not due:
            return
        self._new("still", [self._item(k, t) for k, t in due], now, True,
                  **({"reply": due[0][1]["msg"]} if len(due) == 1
                     and due[0][1]["msg"] else {}))
        for _, t in due:
            t.update(at=now, reminded=t["reminded"] + 1)

    def _forget(self, now: float, away: bool) -> None:
        st = self.st
        for key in [k for k, t in st["things"].items() if not t["on"]
                    and now - (t["ended"] or 0) > AGAIN_S]:
            del st["things"][key]
        used = {t["msg"] for t in st["things"].values()}
        for mid, m in list(st["msgs"].items()):
            if m.get("sent"):
                # Until what it says last was sent as well.
                if mid not in used and now - m["at"] > AGAIN_S and (
                        m.get("same") or now - m["at"] > OLD_S):
                    del st["msgs"][mid]
                continue
            if m.get("trying"):
                continue            # it may be there: then it is edited
            # Warnings that nobody has heard of, and that are over; or a
            # reminder of something that is.
            nothing = not away and not m.get("after") and (
                m["type"] in ("one", "list", "summary") and all(
                    i["is"] == "over" and i["grade"] < CRITICAL
                    for i in m["items"])
                or m["type"] in ("again", "still") and not any(
                    st["things"].get(i["key"], {}).get("on")
                    for i in m["items"]))
            if nothing or now - m["at"] > OLD_S:
                self._drop(mid)

    def _drop(self, mid: str) -> None:
        """It was never sent. What of it is still wrong is told anew."""
        self.st["msgs"].pop(mid)
        for t in self.st["things"].values():
            if t["msg"] == mid:
                t.update(msg=None, told=0)

    # -- after a time in which nothing could be sent ------------------------
    def gather(self, begin: float, end: float, now: float,
               tunnel: int = 0, told: bool = False, also: str = "") -> None:
        """All that waits becomes one message: from when to when nothing could
        be sent, what of it is still wrong, and what is over by now.
        `tunnel`: the grade of that itself, if it was the tunnel; 0 if only
        this way was closed. `told`: the neighbour has told of it. `also`: the
        neighbour, if it had the same."""
        st = self.st
        ids = self._waiting()
        if not tunnel and len(ids) < 2:
            return
        way = st["things"].get("net:tunnel") if tunnel else None
        if way:
            way.update(told=max(way["told"], tunnel), at=now)
        still, past = {}, {}
        for mid in ids:
            m = st["msgs"].pop(mid)
            for i in m["items"]:
                if i["key"] == "net:tunnel" or i["is"] == "worse" or (
                        also and i["key"] == "neighbour:way"):
                    continue
                t = st["things"].get(i["key"])
                if t and t["on"] and t["held"]:
                    # Perhaps only left over from it: told if it stays.
                    if t["msg"] in ids:
                        t["told"] = 0
                elif t and t["on"]:
                    if t["msg"] not in ids:
                        self._leave(i["key"], t)
                    still[i["key"]] = self._item(i["key"], t)
                elif i["grade"] >= WARNING:
                    past[i["key"]] = {k: i[k] for k in (
                        "what", "grade", "since")}
        for t in st["things"].values():
            if t["msg"] in ids:
                t.update(msg=None)
        for key in still:
            past.pop(key, None)
        items = list(still.values())
        say = not told and (not tunnel or tunnel >= WARNING)
        if not (say or items or past):
            return
        if say and tunnel and self._once_more(begin, end, now, items, past):
            return
        mid = self._new("gap", items, now, any(
            i["grade"] >= CRITICAL for i in items) or (
                say and tunnel >= CRITICAL),
            begin=begin, end=end,
            cause="told" if not say else "tunnel" if tunnel else "way",
            past=list(past.values())[:50], also=also,
            outages=[[begin, end]] if say else [])
        m = st["msgs"][mid]
        m["grade"] = max(m["grade"], tunnel if say else 0)
        m["group"] = "network" if say and not items else m["group"]
        for key in still:
            st["things"][key].update(msg=mid, at=now)

    def _once_more(self, begin: float, end: float, now: float,
                   items: list[dict], past: dict) -> bool:
        """The tunnel comes and goes: from the third time within the hour on
        that is counted in the last message about it."""
        if any(i["grade"] >= CRITICAL for i in items):
            return False            # to be heard
        before = [m for m in self.st["msgs"].values() if m["type"] == "gap"
                  and m["cause"] == "tunnel" and m.get("sent")]
        m = max(before, key=lambda m: m["end"], default=None)
        lately = [o for m in before for o in m["outages"]
                  if o[1] > now - AGAIN_S]
        if not m or len(lately) < OFTEN - 1 or m["end"] < now - AGAIN_S:
            return False
        lately = sorted({tuple(o) for o in lately})
        m.update(outages=[*map(list, lately), [begin, end]], end=end)
        there = {i["key"]: i for i in m["items"]}
        for i in items:
            there.pop(i["key"], None)
            self.st["things"][i["key"]].update(
                msg=self._id_of(m), at=now)
        m["items"] = [*there.values(), *items]
        m["past"] = [*m["past"], *past.values()][-50:]
        return True

    def _id_of(self, m: dict) -> str:
        return next(k for k, v in self.st["msgs"].items() if v is m)
