"""Reference servers: other servers that run this dashboard, whose domain list
this one's is compared with.

Reading only, in both directions: nothing is copied, and a difference is
information, not a problem of this server's clients. The list is asked for
over /api/v1/domains with a token of theirs that may read it and nothing else.
Where each one is and its token are in systems.json (systems.py); how the last
comparison went is a small value in the history database.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import secrets
import threading
import time
from collections.abc import Callable

from . import i18n, outbound, systems
from .config import Config
from .i18n import M, Msg
from .settings import SettingsError
from .sources import domains as dom
from .sources import peer as peermod
from .store import Store
from .viewer import MARK

KEY = "references"              # in the history's meta table
MOST = 20
MOST_BYTES = 8 * 2 ** 20
TIMEOUT_S = 20
LINES = 200                     # of the same names with other lines, shown
# By itself once a night, at a time of its own that is another each day:
# somewhere from 1 to 5 o'clock, this server's time.
NIGHT = (3600, 5 * 3600)
LATE_S = 3 * 86400              # so long without one is said


def _unknown() -> SettingsError:
    return SettingsError("There is no such reference server.",
                         "چنین سرور مرجعی نیست.")


def fetch(ref: dict) -> str:
    """Its list as it is. Raises SettingsError."""
    url = ref["url"].rstrip("/") + "/api/v1/domains"
    got = outbound.ask("GET", url, {"Authorization": f"Bearer {ref['token']}",
                                    "Accept": "application/json"},
                       pin=ref["pin"], timeout=TIMEOUT_S, most=MOST_BYTES)
    try:
        if len(got.body) > MOST_BYTES:
            raise ValueError("too long")
        said = json.loads(got.body)
        if not isinstance(said, dict):
            raise ValueError("no object")
        if got.status == 200:
            if not isinstance(said["text"], str):
                raise ValueError("no text")
            return said["text"]
        code, text = str(said.get("code", "")), str(said.get("message", ""))
    except (ValueError, KeyError, RecursionError):
        code = text = ""
    en, fa = {
        "token": ("It does not take this token: wrong, revoked or expired.",
                  "این توکن را نمی‌پذیرد: اشتباه، باطل یا منقضی است."),
        "address": ("It does not take this token from this server. There, "
                    "this server's address has to be in the token's list, "
                    "and the token must not have expired.",
                    "این توکن را از این سرور نمی‌پذیرد. آنجا آدرس این سرور باید "
                    "در فهرست توکن باشد و توکن منقضی نشده باشد."),
        "https": ("It takes a token over https only.",
                  "توکن را فقط با https می‌پذیرد."),
        "scope": ("This token may not read the domain list: it needs the "
                  "scope domains:read.",
                  "این توکن اجازهٔ خواندن لیست دامنه‌ها را ندارد: دسترسی "
                  "domains:read لازم است."),
        "rate": ("It has too much to do just now. Try again in a minute.",
                 "الان سرش شلوغ است. یک دقیقهٔ دیگر امتحان کن."),
        "busy": ("It has too much to do just now. Try again in a minute.",
                 "الان سرش شلوغ است. یک دقیقهٔ دیگر امتحان کن."),
    }.get(code, (
        f"There is no dashboard of version 1.10.0 or newer there (it "
        f"answered {got.status}).",
        f"آنجا داشبوردی با نسخهٔ 1.10.0 یا جدیدتر نیست (جواب داد "
        f"{got.status})."))
    if code in ("address", "token") and text:
        said_by_it = i18n.plain(text)["en"][:200]
        en, fa = f"{en} ({said_by_it})", f"{fa} ({i18n.ltr(said_by_it)})"
    raise SettingsError(en, fa)


def _same_line(here: str, there: str) -> bool:
    """`there` may have MARK where that server withholds something of a
    comment (viewer.py): what stands there is not known, and no difference."""
    first, *parts = there.split(MARK)
    if not parts:
        return here == there
    *middle, last = parts
    if not here.startswith(first):
        return False
    at = len(first)
    for part in middle:
        found = here.find(part, at)
        if found < 0:
            return False
        at = found + len(part)
    return len(here) - len(last) >= at and here.endswith(last)


def compare(cfg: Config, text: str, their_name: str) -> dict:
    """As Compare servers does, and also the names that both have, on a line
    with something else on it."""
    out = peermod.compare(cfg.domains, text, cfg.display_name, their_name)
    here, there = ({e.suffix: (e.raw.strip(), e.group) for e in pf.entries}
                   for pf in (dom.parse(cfg.domains),
                              dom.parse_bytes(dom.to_bytes(text))))
    other = [{"name": n, "here": here[n][0], "there": there[n][0],
              "group_here": here[n][1], "group_there": there[n][1]}
             for n in sorted(here.keys() & there.keys())
             if here[n][1] != there[n][1]
             or not _same_line(here[n][0], there[n][0])]
    a, b = len(out["only_mine"]), len(out["only_theirs"])
    if out["same_file"]:
        out["message"] = M("The two lists are the same file.",
                           "دو لیست یک فایل یکسان هستند.")
    elif not a and not b and not other and MARK in text:
        out["message"] = M(
            "The same names. The reference withholds something in a comment, "
            "so whether the two files are the same is not known.",
            "نام‌ها یکسان‌اند. مرجع چیزی را در یک توضیح نشان نمی‌دهد، پس معلوم "
            "نیست دو فایل کاملاً یکی هستند یا نه.")
    elif not a and not b:
        out["message"] = M(
            "The same names. Only comments, groups or the order of the lines "
            "are not the same.",
            "نام‌ها یکسان‌اند. فقط توضیح‌ها، گروه‌ها یا ترتیب خط‌ها فرق دارد.")
    else:
        out["message"] = M(
            f"Names only here: {a}; only on the reference: {b}. This is for "
            "information: it does not affect the clients of this server.",
            f"نام فقط اینجا: {i18n.fa(a)}؛ فقط روی مرجع: {i18n.fa(b)}. این برای "
            "اطلاع است: روی کلاینت‌های این سرور اثری ندارد.")
    return {**out, "other_lines": other[:LINES], "other_count": len(other)}


class References:
    def __init__(self, cfg: Config, store: Store | None = None):
        self.cfg, self.store = cfg, store
        self.file = systems.kept(cfg.path)
        self._lock = threading.Lock()       # one comparison at a time
        # id -> the night it was asked in, also when that cannot be written.
        self._asked: dict[str, str] = {}

    def all(self) -> list[dict]:
        return self.file.get()["references"]

    def get(self, key: str) -> dict:
        """By its id or its name."""
        for r in self.all():
            if key in (r["id"], r["name"]):
                return r
        raise _unknown()

    # -- changes, by an admin --------------------------------------------
    def add(self, name: str, url: str, token: str, pin: str = "",
            by: str = "", held: Callable[[], contextlib.
                                         AbstractContextManager]
            = contextlib.nullcontext) -> dict:
        """Asked once before it is kept: a mistake shows now. The result of
        that comparison. `held()` is around the change alone: nobody waits
        while the other server is asked."""
        name = systems.check_name(name)
        ref = {"id": secrets.token_hex(4), "name": name,
               "url": outbound.check_url(url).rstrip("/"),
               "pin": outbound.check_pin(pin), "token": (token or "").strip(),
               "auto": True, "by": by, "created": int(time.time())}
        if "?" in ref["url"]:
            raise SettingsError("Only the address of the dashboard, as "
                                "https://192.0.2.10:9443",
                                "فقط آدرس داشبورد، مثل https://192.0.2.10:9443")
        if not systems.is_token(ref["token"]):
            raise SettingsError(
                "That is not a token of a dashboard: it begins with sd1_ and "
                "is made there, with the scope domains:read.",
                "این توکن یک داشبورد نیست: با sd1_ شروع می‌شود و آنجا با "
                "دسترسی domains:read ساخته می‌شود.")
        self._room(self.all(), name)
        diff = compare(self.cfg, fetch(ref), name)
        with held(), self.file.changing() as d:
            self._room(d["references"], name)
            d["references"].append(ref)
        self._remember(ref, diff=diff)
        return {**diff, "id": ref["id"]}

    @staticmethod
    def _room(there: list[dict], name: str) -> None:
        if any(r["name"] == name for r in there):
            raise SettingsError(f"There is a reference server {name} already.",
                                f"سرور مرجعی به نام {name} از قبل هست.")
        if len(there) >= MOST:
            raise SettingsError(f"At most {MOST} reference servers.",
                                f"حداکثر {i18n.fa(MOST)} سرور مرجع.")

    def remove(self, key: str) -> dict:
        ref = self.get(key)
        with self.file.changing() as d:
            d["references"] = [r for r in d["references"]
                               if r["id"] != ref["id"]]
        self._remember(ref, gone=True)
        return ref

    def set_auto(self, key: str, on: bool) -> dict:
        ref = self.get(key)
        with self.file.changing() as d:
            for r in d["references"]:
                if r["id"] == ref["id"]:
                    r["auto"] = bool(on)
        return ref

    # -- comparing ---------------------------------------------------------
    def diff(self, key: str, day: str = "") -> dict:
        """Now. `day`: the one that nobody asked for."""
        ref = self.get(key)
        with self._lock:
            if day:
                self._asked[ref["id"]] = day
            try:
                got = compare(self.cfg, fetch(ref), ref["name"])
            except peermod.PeerError as exc:        # our own list
                raise SettingsError(str(exc)) from None
            except SettingsError as exc:
                self._remember(ref, why=exc.msg, day=day)
                raise
            self._remember(ref, diff=got, day=day)
            return {**got, "id": ref["id"]}

    def _results(self) -> dict:
        try:
            got = json.loads((self.store and self.store.get_meta(KEY))
                             or "{}")
            return got if isinstance(got, dict) else {}
        except ValueError:
            return {}

    def _remember(self, ref: dict, diff: dict | None = None,
                  why: Msg | None = None, day: str = "",
                  gone: bool = False) -> None:
        if not self.store:
            return
        # Of those that a command removed nothing stays either.
        there = {x["id"] for x in self.all()} | {ref["id"]}
        got = {k: v for k, v in self._results().items() if k in there}
        r = got.pop(ref["id"], {})
        if day:
            r["day"] = day
        if diff:
            r.update(ts=time.time(), in_sync=diff["in_sync"],
                     same_file=diff["same_file"],
                     only_here=len(diff["only_mine"]),
                     only_there=len(diff["only_theirs"]),
                     other_lines=diff["other_count"], failed=None)
        elif why:
            r["failed"] = {"ts": time.time(), "why": why}
        if not gone:
            got[ref["id"]] = r
        self.store.set_meta(KEY, json.dumps(got, ensure_ascii=False))

    def view(self, admin: bool) -> list[dict]:
        """Where they are is for admins."""
        got = self._results()
        return [{"id": r["id"], "name": r["name"], "auto": r["auto"],
                 "last": self._last(got.get(r["id"]) or {}, admin),
                 **({k: r[k] for k in ("url", "pin", "by", "created")}
                    if admin else {})} for r in self.all()]

    @staticmethod
    def _last(r: dict, admin: bool) -> dict:
        r = {k: v for k, v in r.items() if k != "day"}
        if r.get("failed") and not admin:
            r["failed"] = {"ts": r["failed"]["ts"]}
        return r

    # -- by itself -----------------------------------------------------------
    @staticmethod
    def _at(ref: dict, day: str) -> int:
        n = int(hashlib.sha256(
            f"{ref['id']}{ref['token']}{day}".encode()).hexdigest(), 16)
        return NIGHT[0] + n % (NIGHT[1] - NIGHT[0])

    def due(self, now: float | None = None) -> list[tuple[dict, str]]:
        """Those whose time of this night has come, and the day it is of."""
        refs = [r for r in self.all() if r["auto"]]
        if not refs:
            return []
        t = time.localtime(now)
        day, at = time.strftime("%Y-%m-%d", t), (
            t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec)
        # Away in the night: tomorrow, not in the middle of the day.
        if not NIGHT[0] <= at < NIGHT[1] + 3600:
            return []
        done = self._results()
        return [(r, day) for r in refs if at >= self._at(r, day)
                and day not in ((done.get(r["id"]) or {}).get("day"),
                                self._asked.get(r["id"]))]

    def nightly(self, now: float | None = None) -> None:
        for ref, day in self.due(now):
            try:
                self.diff(ref["id"], day)
            except SettingsError as exc:
                print(f"reference server {ref['name']}: {exc.msg['en']}",
                      flush=True)

    def said(self, now: float | None = None) -> list[tuple[str, Msg]]:
        """(name, how it went the last time), for the Health place."""
        now = now or time.time()
        out = []
        for r in self.view(admin=False):
            last = r["last"]
            if not last.get("ts"):
                text = M("not compared yet", "هنوز مقایسه نشده")
            elif r["auto"] and now - last["ts"] > LATE_S:
                n = int((now - last["ts"]) // 86400)
                text = M(f"not compared for {n} days",
                         f"{i18n.fa(n)} روز است مقایسه نشده")
            elif last["same_file"] or (last["in_sync"]
                                       and not last["other_lines"]):
                text = M("the same names", "نام‌ها یکسان")
            elif last["in_sync"]:
                n = last["other_lines"]
                text = M(f"the same names, {n} of them on another line",
                         f"نام‌ها یکسان، {i18n.fa(n)} تا با خط متفاوت")
            else:
                a, b = last["only_here"], last["only_there"]
                text = M(f"names only here: {a}, only there: {b}",
                         f"نام فقط اینجا: {i18n.fa(a)}، فقط آنجا: {i18n.fa(b)}")
            out.append((r["name"], text))
        return out
