"""Password hashing, signed session cookies, and login throttling.

Stdlib only: scrypt from hashlib, HMAC-signed cookie. No JWT library, nothing
to keep patched.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import threading
import time
from collections import defaultdict

# scrypt parameters. n=16384 keeps a login under ~100ms on a modest VM.
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
# Longer than any password anybody types, and checked before scrypt: its
# work grows with the length of what it is given.
MAX_PASSWORD = 1024


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N,
                        r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_DKLEN)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    if len(password) > MAX_PASSWORD:
        return False
    try:
        scheme, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n),
                            r=int(r), p=int(p), dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def cookie_name(secret_key: str, https: bool = True) -> str:
    """The session cookie's name, different for every server.

    A browser keeps cookies per host and ignores the port, so two dashboards
    opened through two tunnels are the same host to it.

    And different for HTTP and HTTPS: a browser neither sends a Secure cookie
    over plain HTTP nor lets that replace it. With one name, whoever had logged
    in over HTTPS could not log in over HTTP until that cookie expired.
    """
    tag = hmac.new(secret_key.encode(), b"cookie-name", hashlib.sha256)
    return f"smartdns_dash_{tag.hexdigest()[:12]}" + ("" if https else "_http")


def account_mark(secret_key: str, username: str, password_hash: str) -> str:
    """Changes with the user name and with the password. A session carries
    the one it began with, and ends when it is no longer the account's."""
    return _b64u(hmac.new(
        secret_key.encode(), f"account:{username}:{password_hash}".encode(),
        hashlib.sha256).digest()[:12])


def make_token(secret_key: str, username: str, hours: int,
               role: str = "operator", mark: str = "") -> str:
    """Signed session token.

    The role travels inside the signed payload rather than being looked up per
    request, so a viewer cannot become an operator by editing a cookie - the
    signature covers it. `mark` is the account_mark() of the login.
    """
    payload = {
        "u": username,
        "r": role,
        "m": mark,
        "exp": int(time.time()) + hours * 3600,
        "jti": secrets.token_hex(8),
    }
    body = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret_key.encode(), body.encode(), hashlib.sha256).digest()
    return f"{body}.{_b64u(sig)}"


def read_token(secret_key: str, token: str | None) -> dict | None:
    if not token or "." not in token:
        return None
    body, _, sig = token.partition(".")
    expected = hmac.new(secret_key.encode(), body.encode(), hashlib.sha256).digest()
    try:
        given = _unb64u(sig)
    except Exception:
        return None
    if not hmac.compare_digest(expected, given):
        return None
    try:
        payload = json.loads(_unb64u(body))
    except Exception:
        return None
    if not isinstance(payload, dict) or payload.get("exp", 0) < time.time():
        return None
    return payload


def source_of(addr: str) -> str:
    """Whom a failed login is counted for: an IPv4 address, or the /64 of an
    IPv6 one (one machine usually has a whole /64 to pick from)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return addr[:100]
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


class LoginThrottle:
    """Failed logins, counted by where they come from and by account.

    By source (see source_of): `max_attempts` failures in `window_s` lock
    that source out for `lockout_s`. Any login that works from there starts
    this count again.

    By source and name: as many failures for one name lock that name out
    from that source, for as long. Only a login to that same account starts
    this count again, so that one account's password is no way to go on
    guessing another's. A name that is no account is counted in the same
    way, and so cannot be told from one that is.

    By account: `account_max` failures for one account in `window_s`, from
    anywhere, and that account is checked at most once every
    `account_lock_s` - except from a source that has signed in to it before
    (within `known_s`; after a restart only as far back as the audit log
    goes, see remember()). Somebody with many addresses is slowed down to a
    guess a minute, and still cannot keep the operator out from where they
    usually sign in.

    Many people can be one source (an SSH tunnel, a proxy that is not
    trusted). Guessing one account from there locks the others out no more
    than the first count does.

    Bounded: what is older than the window goes, and never more than `most`
    sources are kept, nor names from them.

    `now` is time.monotonic(): setting the clock makes no lockout longer or
    shorter.
    """

    def __init__(self, max_attempts: int = 5, window_s: int = 900,
                 lockout_s: int = 900, account_max: int = 20,
                 account_lock_s: int = 60, known_s: int = 30 * 86400,
                 most: int = 10000):
        self.max_attempts = max_attempts
        self.window_s = window_s
        self.lockout_s = lockout_s
        self.account_max = max(account_max, max_attempts)
        self.account_lock_s = account_lock_s
        self.known_s = known_s
        self.most = most
        self._fails: dict[str, list] = defaultdict(list)
        # (source, account or digest of a name that is none) -> failures
        self._named: dict[tuple, list] = defaultdict(list)
        self._salt = secrets.token_bytes(16)
        self._accounts: dict[str, list] = defaultdict(list)
        self._known: dict[tuple, float] = {}
        self._swept = float("-inf")

    def _name(self, ip: str, account: str | None,
              name: str | None) -> tuple | None:
        """Whom a failure from `ip` is for. People do type a password into
        the name field, so what is no account's name is kept as a digest."""
        if account:
            return source_of(ip), account
        if name is None:
            return None
        return source_of(ip), hmac.new(
            self._salt, name.encode("utf-8", "replace"),
            hashlib.sha256).digest()[:16]

    def _recent(self, fails: dict, key: str | tuple, keep: int,
                now: float) -> list:
        got = [t for t in fails.get(key, ()) if t > now - self.window_s]
        if got:
            fails[key] = got[-keep:]
        else:
            fails.pop(key, None)
        return got[-keep:]

    def _sweep(self, now: float) -> None:
        """Everything old goes; then, if there are still too many, the
        sources whose last failure is oldest."""
        if (max(len(self._fails), len(self._named)) <= self.most
                and now - self._swept < 60):
            return
        self._swept = now
        gone = now - max(self.window_s, self.lockout_s)

        def lately(fails: dict) -> dict:
            left = defaultdict(list, {
                k: v for k, v in fails.items() if v and v[-1] > gone})
            for k in sorted(left, key=lambda k: left[k][-1])[
                    :max(0, len(left) - self.most)]:
                del left[k]
            return left
        self._fails, self._named = lately(self._fails), lately(self._named)
        self._accounts = defaultdict(list, {
            k: v for k, v in self._accounts.items() if v and v[-1] > gone})
        self._known = {k: t for k, t in self._known.items()
                       if t > now - self.known_s}
        if len(self._known) > self.most:
            newest = sorted(self._known, key=self._known.get)[-self.most:]
            self._known = {k: self._known[k] for k in newest}

    def known(self, ip: str, account: str | None) -> bool:
        return bool(account) and (account, source_of(ip)) in self._known

    def locked_for(self, ip: str, account: str | None = None,
                   now: float | None = None,
                   name: str | None = None) -> float:
        """Seconds remaining in a lockout, or 0. `account`: the account the
        name typed belongs to, if any; `name`: what was typed."""
        now = time.monotonic() if now is None else now
        wait = 0.0
        for fails, key in ((self._fails, source_of(ip)),
                           (self._named, self._name(ip, account, name))):
            got = (self._recent(fails, key, self.max_attempts, now)
                   if key else [])
            if len(got) >= self.max_attempts:
                wait = max(wait, got[-1] + self.lockout_s - now)
        if account and not self.known(ip, account):
            got = self._recent(self._accounts, account, self.account_max, now)
            if len(got) >= self.account_max:
                wait = max(wait, got[-1] + self.account_lock_s - now)
        return max(0.0, wait)

    def record_failure(self, ip: str, account: str | None = None,
                       now: float | None = None,
                       name: str | None = None) -> None:
        now = time.monotonic() if now is None else now
        self._sweep(now)
        for fails, key in ((self._fails, source_of(ip)),
                           (self._named, self._name(ip, account, name))):
            if key:
                self._recent(fails, key, self.max_attempts, now)
                fails[key].append(now)
        if account:
            self._recent(self._accounts, account, self.account_max, now)
            self._accounts[account].append(now)

    def succeeded(self, ip: str, account: str,
                  now: float | None = None) -> None:
        """A login that worked: its source starts again from nothing for
        this account, and is no longer slowed down for it. What failed for
        another account from there stays counted for that one."""
        now = time.monotonic() if now is None else now
        self.reset(ip)
        self._named.pop((source_of(ip), account), None)
        self._known[(account, source_of(ip))] = now
        self._sweep(now)

    def remember(self, ip: str, account: str, ago: float) -> None:
        """A login that worked `ago` seconds before now, in a process before
        this one: only that the source is known."""
        if ago < self.known_s:
            at = time.monotonic() - max(0.0, ago)
            key = (account, source_of(ip))
            self._known[key] = max(at, self._known.get(key, at))

    def reset(self, ip: str) -> None:
        self._fails.pop(source_of(ip), None)


class Revoked:
    """Sessions that were signed out: refused until they would have expired
    anyway. Kept in a small file too, so that a restart does not bring one
    back; never more than `most` (the ones that expire first go)."""

    def __init__(self, path: str | None, most: int = 10000):
        self.path, self.most = path, most
        self._until: dict[str, float] = {}
        self._lock = threading.Lock()
        if path:
            try:
                with open(path, encoding="utf-8") as fh:
                    got = json.load(fh)
                now = time.time()
                self._until = {str(k): float(v) for k, v in got.items()
                               if float(v) > now} if isinstance(got,
                                                                dict) else {}
            except (OSError, ValueError, TypeError, AttributeError):
                self._until = {}

    def __contains__(self, jti) -> bool:
        until = self._until.get(jti) if jti else None
        return until is not None and until > time.time()

    def add(self, jti: str, until: float) -> None:
        """Blocking (it writes the file): from a thread."""
        with self._lock:
            now = time.time()
            self._until = {k: t for k, t in self._until.items() if t > now}
            self._until[jti] = float(until)
            while len(self._until) > self.most:
                del self._until[min(self._until, key=self._until.get)]
            if not self.path:
                return
            tmp = self.path + ".tmp"
            try:
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                             0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(self._until, fh)
                os.replace(tmp, self.path)
            except OSError as exc:
                print(f"could not keep the signed-out sessions in "
                      f"{self.path}: {exc}", flush=True)


class OncePer:
    """At most one of a kind in `seconds`: for audit rows of refusals that
    anybody can cause again and again. `first(key)` says whether this one is
    to be written down. By time.monotonic(): a clock that is set back does
    not silence it."""

    def __init__(self, seconds: float = 60, most: int = 10000):
        self.seconds = seconds
        self.most = most
        self._last: dict = {}

    def first(self, key, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        if now - self._last.get(key, float("-inf")) < self.seconds:
            return False
        if len(self._last) >= self.most:
            # Never more than `most` keys held: the old ones go first.
            self._last = {k: t for k, t in self._last.items()
                          if now - t < self.seconds}
            if len(self._last) >= self.most:
                return False
        self._last[key] = now
        return True


def constant_time_user_check(given: str, expected: str) -> bool:
    return same_text(given, expected)


def same_text(given: str, expected: str) -> bool:
    """compare_digest takes text only if it is ASCII, and `given` is
    whatever somebody sent."""
    return hmac.compare_digest(given.encode("utf-8", "surrogatepass"),
                               expected.encode("utf-8", "surrogatepass"))


def new_secret_key() -> str:
    return secrets.token_hex(32)


def secure_cookie_kwargs(https: bool, path: str = "/") -> dict:
    """Cookie flags.

    `secure` is set when the connection the browser sees is HTTPS - either we
    terminate TLS ourselves or a trusted proxy does. Setting it on a plain-HTTP
    deployment would make the browser drop the cookie and login would fail
    silently, which is why it is not simply always on.
    """
    return {
        "httponly": True,
        "samesite": "lax",
        "secure": bool(https),
        "path": path or "/",
    }


def csrf_token(secret_key: str, session_jti: str) -> str:
    """CSRF token bound to the session, for state-changing POSTs."""
    return _b64u(hmac.new(secret_key.encode(), ("csrf:" + session_jti).encode(),
                          hashlib.sha256).digest())


def check_csrf(secret_key: str, session_jti: str, given: str | None) -> bool:
    if not given:
        return False
    return same_text(given, csrf_token(secret_key, session_jti))


__all__ = [
    "cookie_name", "account_mark", "hash_password", "verify_password",
    "make_token", "read_token", "LoginThrottle", "OncePer", "Revoked",
    "source_of",
    "constant_time_user_check", "same_text",
    "new_secret_key", "secure_cookie_kwargs", "csrf_token", "check_csrf",
]
