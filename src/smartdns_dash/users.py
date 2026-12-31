"""Who may sign in to the dashboard, and as what.

Any number of users, each with a name, a password and one role: "operator"
(called admin on the page), "support" (sees what a viewer sees, the user names
and the activity log, and changes nothing), "viewer" (sees, changes nothing)
or "logs" (the activity log and nothing else).

Where they are kept:

* [auth] of config.ini keeps up to three of them, as it always has: one
  operator, one viewer, one logs account. A dashboard of 1.9.x finds them
  there, so going back to one works.
* users.json beside it keeps everybody else, and everybody who is disabled:
  a disabled user in [auth] could sign in again after going back. Those with
  the role support (since 1.15.0) are in a list of their own there: a
  dashboard before it takes a file with a role that it does not know for a
  damaged one, and leaves a list alone that it does not know. After going
  back they cannot sign in; after the next update they can again.

A user is in one of the two, never in both. A change that touches both files
is written down in users.json first ("moving"), so that one that was cut off
in the middle is finished by the next look at it.

A session carries a mark made from the name, the password's hash and the
user's `epoch`, a number that changes with the role and with disabling. So
all sessions of a user end with any of these. Without an epoch the mark is the
one 1.9.x makes: nobody is signed out by the update.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import threading
import time
from collections.abc import Callable

from . import auth, config, i18n, identity, settings
from .i18n import M
from .keptfile import KeptFile
from .settings import SettingsError

ROLES = ("operator", "support", "viewer", "logs")
# role -> its keys in [auth]
IN_AUTH = {"operator": ("username", "password_hash"),
           "viewer": ("viewer_username", "viewer_password_hash"),
           "logs": ("logs_username", "logs_password_hash")}
# No "/" and no ":": the audit log's other actors ("cli/root", "peer:NAME",
# "api:NAME") can never be a user's name.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")
# What the page and the command line call the roles.
SAID = {"operator": M("admin", "مدیر"), "support": M("support", "پشتیبانی"),
        "viewer": M("viewer", "فقط مشاهده"),
        "logs": M("logs", "گزارش فعالیت")}
ALIASES = {"admin": "operator"}
# These two roles read who asked for what.
MIN_LOGS_PASSWORD = 12
READS_THE_LOG = ("logs", "support")
# These see what a viewer sees (viewer.py), and change nothing.
READ_ONLY = ("viewer", "support")


class Refused(SettingsError):
    """A change that is not made. `code` is for programs and tests."""

    def __init__(self, code: str, en: str, fa: str):
        super().__init__(en, fa)
        self.code = code


def path_of(config_path: str) -> str:
    return os.path.join(os.path.dirname(config_path) or ".", "users.json")


def role_of(text: str) -> str:
    """The role somebody typed, or "" for none of them."""
    role = ALIASES.get(str(text).strip().lower(), str(text).strip().lower())
    return role if role in ROLES else ""


def _empty() -> dict:
    # moving: a change of [auth] that has begun: {before, after}.
    # wrote: how config.ini changed with it, [[SHA-256 before, after], ...].
    return {"version": 1, "users": [], "support": [], "epochs": {},
            "moving": None, "wrote": []}


def _check(data: dict) -> None:
    for key, roles in (("users", tuple(IN_AUTH)), ("support", ("support",))):
        names = set()
        for u in data[key]:
            if not (isinstance(u["name"], str) and u["name"]
                    and isinstance(u["hash"], str) and u["role"] in roles
                    and isinstance(u["disabled"], bool)
                    and isinstance(u["epoch"], int)
                    and isinstance(u["created"], int | float)):
                raise ValueError("a user in it is not one")
            if u["name"] in names:
                raise ValueError("a user is in it twice")
            names.add(u["name"])
    if not (isinstance(data["epochs"], dict)
            and all(isinstance(n, int) for n in data["epochs"].values())
            and isinstance(data["wrote"], list)
            and isinstance(data["moving"], dict | None)):
        raise ValueError("what goes with the users is not what it should be")


def _user(name: str, hashed: str, role: str, epoch: int = 0,
          disabled: bool = False, created: float = 0.0) -> dict:
    return {"name": name, "hash": hashed, "role": role, "epoch": epoch,
            "disabled": disabled, "created": created}


class Users:
    """One per process, for one config. Every process that changes something
    changes the files, and every other one sees that with its next look."""

    # How many changes of config.ini a running service can catch up with.
    WROTE_KEPT = 50

    def __init__(self, cfg):
        self.cfg = cfg
        self.file = KeptFile(path_of(cfg.path), _empty, _check)
        # Called with the name of a user whose sessions have just ended, from
        # whichever thread saw it. It must not block.
        self.ended: Callable[[str], None] = lambda name: None
        # Held around a change of config.ini, by the service.
        self.guard: contextlib.AbstractContextManager = (
            contextlib.nullcontext())
        self._lock = threading.RLock()
        self._made: tuple[dict | None, dict, dict[str, dict]] = (None, {}, {})

    # -- who there is --------------------------------------------------
    def _slots(self) -> dict[str, tuple[str, str]]:
        return {role: (getattr(self.cfg, name), getattr(self.cfg, hashed))
                for role, (name, hashed) in IN_AUTH.items()
                if getattr(self.cfg, name)}

    def all(self) -> dict[str, dict]:
        """name -> user, those of [auth] first. Not to be changed by the
        caller. Costs one os.stat() while nothing changes."""
        data = self.file.get()
        seen, slots, got = self._made
        if data is seen and slots == self._slots():
            return got
        with self._lock:
            seen, _, before = self._made
            if data is not seen:
                self._catch_up(data)
            slots = self._slots()
            got = self._together(data, slots)
            self._made = (data, slots, got)
        if seen is not None:
            for name, was in before.items():
                now = got.get(name)
                if now is None or any(now[k] != was[k] for k in (
                        "hash", "role", "epoch", "disabled")):
                    self.ended(name)
        return got

    def _catch_up(self, data: dict) -> None:
        """[auth] as config.ini has it now, after a change by a command. The
        rest of config.ini waits for a restart, as always: only if nothing
        but changes of users lies between the file that was loaded and the
        one that is there now, nothing waits. One that was put back by hand
        is one that was there before, so its followers are not enough."""
        if not data["wrote"]:
            return
        led_to = {self.cfg.file_sha256}
        for before, after in data["wrote"]:
            if before in led_to:
                led_to.add(after)
        try:
            now = _sha(self.cfg.path)
        except OSError:
            now = ""
        if now in led_to:
            self.cfg.file_sha256 = now
        self._read_auth()

    def _read_auth(self) -> None:
        try:
            new = config.load(self.cfg.path)
        except (config.ConfigError, OSError):
            return                      # as it was; a write would refuse too
        self._take(new)

    def _take(self, new) -> None:
        for keys in IN_AUTH.values():
            for key in keys:
                setattr(self.cfg, key, getattr(new, key))

    @staticmethod
    def _together(data: dict, slots: dict) -> dict[str, dict]:
        moving = data["moving"]
        if moving and _as_pairs(slots) == moving["before"]:
            # Cut off between the two files: [auth] is as it should be.
            slots = {r: tuple(v) for r, v in moving["after"].items()}
        epochs = data["epochs"]
        got = {name: _user(name, hashed, role, epochs.get(name, 0))
               for role, (name, hashed) in slots.items()}
        # Whoever is in both was put into [auth] by hand or by 1.9.x since:
        # but a user who was disabled here stays so.
        for u in data["users"]:
            if u["name"] not in got or u["disabled"]:
                got[u["name"]] = {**u}
        # Under the name of one of these, an older version has made another
        # user since: that one counts.
        for u in data["support"]:
            got.setdefault(u["name"], {**u})
        return got

    def finish(self) -> None:
        """At the start: the rest of a change that was cut off."""
        if self.file.get()["moving"]:
            with self.file.changing() as data:
                self._finish(data)

    def _finish(self, data: dict) -> None:
        moving = data["moving"]
        self._read_auth()
        if moving and _as_pairs(self._slots()) == moving["before"]:
            self._to_auth(data, {r: tuple(v)
                                 for r, v in moving["after"].items()})
        data["moving"] = None

    def find(self, name: str) -> dict | None:
        """In the same time whoever it is, and whether there is one."""
        got = None
        for n, u in self.all().items():
            if auth.same_text(name, n):
                got = u
        return got

    def names(self, role: str) -> frozenset[str]:
        return frozenset(n for n, u in self.all().items()
                         if u["role"] == role)

    def view(self) -> list[dict]:
        """For the page and the command line: no hash."""
        return [{k: u[k] for k in ("name", "role", "disabled", "created")}
                for u in self.all().values()]

    # -- sessions ------------------------------------------------------
    def mark(self, user: dict) -> str:
        # The epoch is a number and follows a "$": no hash looks like that.
        epoch = f"${user['epoch']}" if user["epoch"] else ""
        return auth.account_mark(self.cfg.secret_key, user["name"],
                                 user["hash"] + epoch)

    def session(self, sess: dict | None) -> dict | None:
        """The session as it counts now, or None: the user is gone or
        disabled, or has another password or role than when it began. The
        role is the user's, whatever the cookie says."""
        user = self.all().get((sess or {}).get("u") or "")
        if (not user or user["disabled"] or sess.get("r") != user["role"]
                or not auth.same_text(str(sess.get("m") or ""),
                                      self.mark(user))):
            return None
        return sess

    # -- changes -------------------------------------------------------
    def do(self, what: str, name: str, password: str = "",
           role: str = "") -> str:
        """One change, by its name; for the page and the command line. Says
        what was done, for the audit log."""
        over = "the user's sessions have ended"
        if what == "add":
            self.add(name, password, role)
            return f"new user, role {SAID[_role(role)]['en']}"
        if what == "password":
            self.set_password(name, password)
            return f"a new password; {over}"
        if what == "role":
            was = self.set_role(name, role, password)
            return (f"role {SAID[was['role']]['en']} -> "
                    f"{SAID[_role(role)]['en']}"
                    f"{', a new password' if password else ''}; {over}")
        if what == "remove":
            was = self.remove(name)
            return f"removed (role {SAID[was['role']]['en']}); {over}"
        self.set_disabled(name, {"disable": True, "enable": False}[what])
        return f"disabled; {over}" if what == "disable" else "enabled again"

    def add(self, name: str, password: str, role: str) -> dict:
        name = name.strip()
        role = _role(role)
        if not NAME.fullmatch(name):
            raise Refused("name", "A user name has 1 to 64 letters, digits "
                          "and . _ @ - and begins with a letter or a digit.",
                          "نام کاربر ۱ تا ۶۴ حرف لاتین، رقم و . _ @ - دارد و "
                          "با حرف یا رقم شروع می‌شود.")
        _password(password, role)
        hashed = auth.hash_password(password)       # slow: before the lock

        def do(users: dict) -> None:
            # "Admin" beside "admin" would only be mistaken for it.
            if any(n.casefold() == name.casefold() for n in users):
                raise Refused("taken", f"There is a user {name} already.",
                              f"کاربر {name} از قبل هست.")
            users[name] = _user(name, hashed, role, created=time.time())
        return self._change(do, name)

    def remove(self, name: str) -> dict:
        return self._change(lambda users: users.pop(name), name)

    def set_disabled(self, name: str, disabled: bool) -> dict:
        def do(users: dict) -> None:
            u = users[name]
            if u["disabled"] == disabled:
                raise Refused("same", f"{name} is already "
                              + ("disabled." if disabled else "active."),
                              f"{name} از قبل "
                              + ("غیرفعال است." if disabled else "فعال است."))
            u.update(disabled=disabled, epoch=_next(u))
        return self._change(do, name)

    def set_role(self, name: str, role: str, password: str = "") -> dict:
        """With a new password where the role asks for a longer one: how long
        the one of now is, nobody knows."""
        role = _role(role)
        hashed = ""
        if password or least(role) > identity.MIN_PASSWORD:
            _password(password, role)
            hashed = auth.hash_password(password)

        def do(users: dict) -> None:
            u = users[name]
            if u["role"] == role:
                raise Refused("same", f"{name} has this role already.",
                              f"{name} از قبل همین نقش را دارد.")
            u.update(role=role, epoch=_next(u), hash=hashed or u["hash"])
        return self._change(do, name)

    def set_password(self, name: str, password: str) -> dict:
        now = self.all().get(name)
        if now:
            _password(password, now["role"])
        hashed = auth.hash_password(password)

        def do(users: dict) -> None:
            _password(password, users[name]["role"])
            users[name]["hash"] = hashed
        return self._change(do, name)

    def forget_others(self) -> list[str]:
        """For a new identity: only [auth] is left. Whose names went."""
        gone = [u["name"] for key in ("users", "support")
                for u in self.file.get()[key]]
        for p in (self.file.path, self.file.path + ".lock"):
            if os.path.exists(p):
                os.unlink(p)
        return gone

    def _change(self, do: Callable[[dict], object], name: str) -> dict:
        """Change `name` with do(users). What it was, or, for a new one, is.
        """
        with self.file.changing() as data:
            self._finish(data)
            slots = self._slots()
            users = {n: {**u}
                     for n, u in self._together(data, slots).items()}
            # A copy: do() changes the one in `users`.
            was = {**users[name]} if name in users else None
            try:
                do(users)
            except KeyError:
                raise Refused("nobody", f"There is no user {name}.",
                              f"کاربری به نام {name} نیست.") from None
            if not _admins(users):
                raise Refused(
                    "last", f"{name} is the last active admin: without one "
                    "nobody could change anything here any more. Make "
                    "another admin first.",
                    f"{name} آخرین مدیر فعال است: بدون مدیر دیگر کسی "
                    "نمی‌تواند اینجا چیزی را عوض کند. اول یک مدیر دیگر بساز.")
            self._keep(data, slots, users)
        self.all()                      # tells whose sessions have ended
        return was or users[name]

    def take(self, changes: dict[str, tuple[dict | None, float]],
             still: Callable[[str, dict | None], bool]
             ) -> dict[str, i18n.Msg | None]:
        """What the other server of the pair says (same.py), all at once:
        name -> ({role, hash, off}, or None for one who was removed there;
        when). `still(name, user)`: is that one as it was when it was looked
        at? Returns whom it left as they are: None if not `still`, else why.
        There is always an admin left who can sign in: the change that would
        take away the last one is not made here."""
        left: dict[str, i18n.Msg | None] = {}
        with self.file.changing() as data:
            self._finish(data)
            slots = self._slots()
            users = {n: {**u}
                     for n, u in self._together(data, slots).items()}
            before = {n: {**u} for n, u in users.items()}
            for name, (new, at) in changes.items():
                now = users.get(name)
                if not still(name, now):
                    left[name] = None
                elif new is None:
                    users.pop(name, None)
                else:
                    u = now or _user(name, "", "", created=at)
                    if (u["role"], u["disabled"]) != (new["role"],
                                                      new["off"]):
                        u["epoch"] = _next(u)
                    u.update(role=new["role"], hash=new["hash"],
                             disabled=new["off"])
                    users[name] = u
            if not _admins(users) and (was := _admins(before)):
                last = min(was, key=lambda u: u["created"])
                users[last["name"]] = last
                left[last["name"]] = LAST_ADMIN
            if users != before:
                self._keep(data, slots, users)
        self.all()
        return left

    def _keep(self, data: dict, slots: dict, users: dict[str, dict]) -> None:
        """Both files, in the middle of `changing`."""
        old = {**data}
        after = _places(users, slots)
        rest = [u for n, u in users.items()
                if (n, u["hash"]) not in after.values()]
        data["users"] = [u for u in rest if u["role"] != "support"]
        data["support"] = [u for u in rest if u["role"] == "support"]
        data["epochs"] = {n: users[n]["epoch"]
                          for n, _ in after.values()
                          if users[n]["epoch"]}
        if after != slots:
            data["moving"] = {"before": _as_pairs(slots),
                              "after": _as_pairs(after)}
            self.file.put(data)
            try:
                self._to_auth(data, after)
            except BaseException:
                self.file.put(old)
                raise
            data["moving"] = None

    def _to_auth(self, data: dict, after: dict[str, tuple[str, str]]) -> None:
        """Make [auth] say this. Only the keys that change."""
        now = self._slots()
        with self.guard:
            before = _sha(self.cfg.path)
            new, _ = settings.write(self.cfg.path, [
                ("auth", key, value)
                for role, keys in IN_AUTH.items()
                if now.get(role) != after.get(role)
                for key, value in zip(keys, after.get(role, ("", "")),
                                      strict=True)])
            data["wrote"] = [*data["wrote"], [before, new.file_sha256]][
                -self.WROTE_KEPT:]
            if self.cfg.file_sha256 == before:
                self.cfg.file_sha256 = new.file_sha256
            self._take(new)


LAST_ADMIN = M("It is the last active admin here, so it stays.",
               "آخرین مدیر فعال اینجاست، پس می‌ماند.")


def _admins(users: dict[str, dict]) -> list[dict]:
    """Who can sign in and change something."""
    return [u for u in users.values()
            if u["role"] == "operator" and not u["disabled"]]


def _sha(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _as_pairs(slots: dict) -> dict:
    """As JSON gives it back."""
    return {role: list(v) for role, v in slots.items()}


def _next(user: dict) -> int:
    """Never one that was: also not after the clock was set back."""
    return max(int(user["epoch"]) + 1, int(time.time() * 1000))


def _places(users: dict[str, dict], slots: dict) -> dict:
    """Who is in [auth] after a change: whoever is there stays while they are
    active and have the role; else the one who was made first."""
    out = {}
    for role in IN_AUTH:
        fit = [u for u in users.values()
               if u["role"] == role and not u["disabled"]]
        here = [u for u in fit if u["name"] == slots.get(role, ("",))[0]]
        first = here or sorted(fit, key=lambda u: u["created"])
        if first:
            out[role] = (first[0]["name"], first[0]["hash"])
    return out


def _role(text: str) -> str:
    if role := role_of(text):
        return role
    raise Refused("role", "The role is admin, support, viewer or logs.",
                  "نقش مدیر، پشتیبانی، فقط مشاهده یا گزارش فعالیت است.")


def least(role: str) -> int:
    """How long a password of this role is at least."""
    return (MIN_LOGS_PASSWORD if role in READS_THE_LOG
            else identity.MIN_PASSWORD)


def _password(password: str, role: str) -> None:
    short = least(role)
    if problem := identity.password_problem(password, short):
        raise Refused("password", f"The password {problem}.",
                      f"گذرواژه پذیرفته نشد: دست‌کم {i18n.fa(short)} نویسه "
                      "می‌خواهد.")
