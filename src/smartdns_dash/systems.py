"""API tokens: who may ask this server over /api/v1, and with what.

systems.json, beside config.ini and root's alone, keeps the API tokens (only
their SHA-256), the signed webhook (webhooks.py), the reference servers
(references.py), the system that the user names come from (ipnames/), the
Telegram bot (telegram.py), when it is told what (alertrules.py) and the
neighbour (neighbour.py). A dashboard before 1.10.0 does not read it, and an
older one leaves alone what it does not know.

A token is `sd1_<id>_<secret>`: shown once, when it is made. It opens what
its scopes say, from the addresses it was made for, until it expires or is
revoked, and nothing else of the dashboard. It is no session, and a session
is no token.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
from collections.abc import Callable

from . import expose, users
from .config import Config
from .keptfile import KeptFile
from .settings import SettingsError

SCOPES = ("monitor", "alerts", "traffic", "logs", "domains:read")
DAYS, MAX_DAYS = 365, 3650
MOST = 50                       # tokens, or anything else a list here holds
NAME = users.NAME
NAME_KINDS = ("ip-assignments-v1",)     # ipnames/adapter.py has them
TIME = re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d")
_TOKEN = re.compile(r"sd1_([0-9a-f]{8})_([A-Za-z0-9_-]{43})")
# How often the time a token was last used is written down.
USED_EVERY_S = 300
USED = "api_tokens_used"        # its key in the history's meta table
# So long before a token expires that is said; and so long after, whoever still
# sends it is told that it has, and does not find a closed door.
SOON_S, HEARD_S = 14 * 86400, 30 * 86400


class Refused(SettingsError):
    """In both languages, for the page and the command."""


def path_of(config_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(config_path)),
                        "systems.json")


def is_token(text: str) -> bool:
    """Does it look like one? Ours or another dashboard's."""
    return _TOKEN.fullmatch(text) is not None


def _check(data: dict) -> None:
    if not (isinstance(data["tokens"], list)
            and isinstance(data["references"], list)
            and isinstance(data["webhook"], dict | None)):
        raise ValueError("not what this file says")
    for t in data["tokens"]:
        if not (re.fullmatch("[0-9a-f]{8}", t["id"])
                and re.fullmatch("[0-9a-f]{64}", t["sha256"])
                and NAME.fullmatch(t["name"])):
            raise ValueError("a token is damaged")
        float(t["expires"])
        [ipaddress.ip_network(a) for a in t["from"]]
        [str(s) for s in t["scopes"]]
    for r in data["references"]:
        if not (NAME.fullmatch(r["name"]) and isinstance(r["auto"], bool)
                and all(isinstance(r[k], str)
                        for k in ("id", "url", "pin", "token"))):
            raise ValueError("a reference server is damaged")
    hook = data["webhook"]
    if hook and not all(isinstance(hook[k], str)
                        for k in ("id", "url", "pin", "secret")):
        raise ValueError("the webhook is damaged")
    names = data["names"]
    if names is not None and not (
            all(isinstance(names[k], str)
                for k in ("id", "url", "pin", "token"))
            and names["kind"] in NAME_KINDS
            and isinstance(names["on"], bool)
            and isinstance(names["viewers"], bool)
            and isinstance(names.get("first", False), bool)     # since 1.14.0
            and isinstance(names["created"], int)):
        raise ValueError("the system of the user names is damaged")
    _check_alerting(data["alerting"])
    tg = data["telegram"]
    if tg is not None and not (
            all(isinstance(tg[k], str) for k in ("id", "token", "chat", "by"))
            and all(isinstance(tg[k], int) for k in (
                "topic", "critical", "created"))
            and isinstance(tg["on"], bool)
            and all(isinstance(p["chat"], str) and isinstance(p["topic"], int)
                    for p in tg["kinds"].values())):
        raise ValueError("the Telegram bot is damaged")
    near = data["neighbour"]
    if near is not None and not (
            isinstance(near["host"], str) and isinstance(near["port"], int)
            and isinstance(near["name"], str)):
        raise ValueError("the neighbour is damaged")


def _check_alerting(how: dict) -> None:
    quiet = how["quiet"]
    if not (isinstance(quiet["on"], bool)
            and all(TIME.fullmatch(quiet[k]) for k in ("from", "to"))
            and all(isinstance(how[k], str) for k in ("zone", "lang", "link"))
            and all(isinstance(k, str) and type(v) is int and 0 <= v <= 3
                    for k, v in how["grades"].items())):
        raise ValueError("what is told when is damaged")


def alerting() -> dict:
    """What is told when, until an admin says something else."""
    return {"grades": {}, "quiet": {"on": False, "from": "23:00",
                                    "to": "07:00"},
            "zone": "Asia/Tehran", "lang": "", "link": ""}


def kept(config_path: str) -> KeptFile:
    return KeptFile(path_of(config_path), lambda: {
        "tokens": [], "webhook": None, "references": [], "names": None,
        "alerting": alerting(), "telegram": None, "neighbour": None},
        _check)


def bot_token(config_path: str) -> str:
    """To leave it out of what is written anywhere."""
    return (kept(config_path).get()["telegram"] or {}).get("token", "")


def forget(config_path: str) -> bool:
    """This server is another one now (reconfigure --new-identity): the
    tokens and the secrets are the original's. Was there anything?"""
    try:
        os.remove(path_of(config_path))
    except FileNotFoundError:
        return False
    return True


def check_name(name: str) -> str:
    name = (name or "").strip()
    if not NAME.fullmatch(name):
        raise Refused(
            "The name has 1 to 64 letters, digits and . _ @ - and begins with "
            "a letter or a digit.",
            "نام ۱ تا ۶۴ حرف لاتین، رقم و . _ @ - دارد و با حرف یا رقم شروع "
            "می‌شود.")
    return name


def _until(days: int) -> int:
    if type(days) is not int or not 1 <= days <= MAX_DAYS:
        raise Refused(f"A token is good for 1 to {MAX_DAYS} days.",
                      "اعتبار توکن بین ۱ و ۳۶۵۰ روز است.")
    return int(time.time() + days * 86400)


def _named(data: dict, name: str) -> dict:
    row = next((t for t in data["tokens"] if t["name"] == name), None)
    if row is None:
        raise Refused("There is no such token.", "چنین توکنی وجود ندارد.")
    return row


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _covers(entry: str, ip: ipaddress._BaseAddress) -> bool:
    net = ipaddress.ip_network(entry)
    return ip.version == net.version and ip in net


class Tokens:
    def __init__(self, cfg: Config, file: KeptFile | None = None):
        self.cfg = cfg
        self.file = file or kept(cfg.path)
        # id -> [when, from where]; and what of it is written down.
        self.used: dict[str, list] = {}
        self._written: dict[str, float] = {}
        self._lock = threading.Lock()

    # -- asking --------------------------------------------------------
    def live(self, now: float | None = None) -> list[dict]:
        now = time.time() if now is None else now
        return [t for t in self.file.get()["tokens"] if t["expires"] > now]

    def known_address(self, addr: str) -> bool:
        """Is it on the list of any token that works, or did until lately?"""
        return any(self.allowed(t, addr)
                   for t in self.live(time.time() - HEARD_S))

    @staticmethod
    def allowed(token: dict, addr: str) -> bool:
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return False
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return any(_covers(a, ip) for a in token["from"])

    def known(self, sent: str) -> dict | None:
        """The token that this is, also when it has expired."""
        m = _TOKEN.fullmatch(sent)
        if not m:
            return None
        mine = digest(sent)
        return next((t for t in self.file.get()["tokens"] if t["id"] == m[1]
                     and hmac.compare_digest(t["sha256"], mine)), None)

    def find(self, sent: str) -> dict | None:
        """The token that this is, if it still works."""
        t = self.known(sent)
        return t if t and t["expires"] > time.time() else None

    def ending(self, now: float | None = None) -> list[dict]:
        """Those that expire soon (one for a few days: in the last quarter of
        them), and those that have, until they are extended or revoked."""
        now = time.time() if now is None else now
        return [t for t in self.file.get()["tokens"] if t["expires"] - now
                < min(SOON_S, (t["expires"] - t.get(
                    "extended", t.get("created", 0))) / 4)]

    def sources(self) -> list[str]:
        """Every address that a working token may come from."""
        return sorted({a for t in self.live() for a in t["from"]})

    def private(self) -> set[str]:
        """Who the other systems are and where: no other one is told."""
        d = self.file.get()
        tg, near = d["telegram"], d["neighbour"]
        return {w for t in d["tokens"] for w in (t["name"], *t["from"])} | {
            host for r in (*d["references"], d["webhook"], d["names"]) if r
            and (host := urllib.parse.urlsplit(r["url"]).hostname)} | (
            {tg["token"], tg["chat"]} if tg else set()) | (
            {near["host"]} if near else set())

    # -- changing ------------------------------------------------------
    def add(self, name: str, scopes: list[str], sources: str,
            days: int = DAYS, by: str = "") -> tuple[str, dict]:
        """(the token, for this once; its record)."""
        name = check_name(name)
        if not scopes or any(s not in SCOPES for s in scopes):
            raise Refused(
                f"Choose at least one scope of: {', '.join(SCOPES)}.",
                "دست‌کم یک دسترسی انتخاب کن: "
                f"\u2066{', '.join(SCOPES)}\u2069")
        until = _until(days)
        try:
            allow = expose.parse_addresses(sources, self.cfg.behind_proxy)
        except expose.TooWide as exc:
            raise Refused(
                f"{exc.item} is no restriction at all: name the addresses "
                "that the system connects from.",
                f"\u2066{exc.item}\u2069 عملاً محدودیت نیست: آدرس‌هایی را بنویس "
                "که آن سیستم از آن‌ها وصل می‌شود.") from None
        except expose.ExposeError as exc:
            raise Refused(exc.msg["en"], exc.msg["fa"]) from None
        if not allow:
            raise Refused(
                "A token needs the addresses it may come from.",
                "توکن بدون آدرس‌های مجاز ساخته نمی‌شود: از کجا وصل می‌شود؟")
        tid = secrets.token_hex(4)
        token = f"sd1_{tid}_{secrets.token_urlsafe(32)}"
        row = {"id": tid, "name": name, "sha256": digest(token),
               "scopes": [s for s in SCOPES if s in scopes], "from": allow,
               "created": int(time.time()), "expires": until, "by": by}
        with self.file.changing() as data:
            if any(t["name"] == name for t in data["tokens"]):
                raise Refused(
                    f"There is a token {name} already. Revoke it first, or "
                    "give this one another name.",
                    f"توکنی به نام \u2066{name}\u2069 هست. اول آن را باطل کن یا "
                    "نام دیگری بگذار.")
            if len(data["tokens"]) >= MOST:
                raise Refused(f"There are {MOST} tokens already.",
                              "تعداد توکن‌ها به حداکثر رسیده.")
            data["tokens"].append(row)
        return token, row

    def extend(self, name: str, days: int = DAYS) -> dict:
        """The same token, good for `days` from now, also one that has
        expired. The other system notices nothing."""
        until = _until(days)
        with self.file.changing() as data:
            row = _named(data, name)
            row.update(expires=until, extended=int(time.time()))
        return dict(row)

    def revoke(self, name: str) -> dict:
        with self.file.changing() as data:
            row = _named(data, name)
            data["tokens"].remove(row)
        return row

    # -- when each was last used ---------------------------------------
    def note_use(self, token: dict, addr: str) -> bool:
        """True: it is time to write it down (`write_used`)."""
        now = time.time()
        with self._lock:
            self.used[token["id"]] = [now, addr]
            due = now - self._written.get(token["id"], 0) >= USED_EVERY_S
            if due:
                self._written[token["id"]] = now
        return due

    def write_used(self, store) -> None:
        there = {t["id"] for t in self.file.get()["tokens"]}
        with self._lock:
            new = dict(self.used)
        was = _read_used(store.get_meta)
        store.set_meta(USED, json.dumps(
            {k: v for k, v in {**was, **new}.items() if k in there}))

    def view(self, get_meta: Callable[[str], str | None]) -> list[dict]:
        """For the page and `api token list`: never the hash."""
        now = time.time()
        used = {**_read_used(get_meta), **self.used}
        return [{**{k: t[k] for k in ("id", "name", "scopes", "from",
                                      "created", "expires", "by")},
                 "expired": t["expires"] <= now,
                 "last_used": (used.get(t["id"]) or [None])[0],
                 "last_from": (used.get(t["id"]) or [None, None])[1]}
                for t in self.file.get()["tokens"]]


def _read_used(get_meta: Callable[[str], str | None]) -> dict:
    try:
        got = json.loads(get_meta(USED) or "{}")
        return {k: [float(v[0]), str(v[1])] for k, v in got.items()}
    except (ValueError, TypeError, AttributeError, IndexError):
        return {}


def said(row: dict) -> str:
    """A token's record in a line, for the audit log."""
    until = time.strftime("%Y-%m-%d", time.localtime(row["expires"]))
    return (f"scopes {', '.join(row['scopes'])}; from "
            f"{', '.join(row['from'])}; until {until}")
