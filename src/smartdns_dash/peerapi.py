"""The signed API between the two dashboards of a pair.

Up to 1.5 the diff, the version check and "apply to both" ran over SSH, with a
key that is root on the other server. From 1.6.0 the two dashboards talk to
each other on the port they already listen on, in the process that already
runs, under a prefix of their own (PREFIX). That prefix knows no session and
no CSRF token: only a signature made with the secret the two share. Nothing
else accepts a signature.

Every request carries, in headers:

* `X-Peer-Key`: which secret (a hash of it, never the secret);
* `X-Peer-Time`: the time, in seconds;
* `X-Peer-Nonce`: 128 random bits, used once;
* `X-Peer-Signature`: HMAC-SHA256 with the shared secret over the method, the
  path, the time, the nonce and the SHA-256 of the body.

A request more than WINDOW_S from this server's clock is refused (and says
so: the clocks differ), and so is a nonce seen before. The answer is signed
as well, bound to the request's nonce, so that what comes back is known to be
the other server's.

The secret is made by one of the two (an "offer", shown once, valid for
OFFER_S) and typed into the other, which then says hello with it. Both keep it
in config.ini, which is root's alone.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass

from . import __version__, auth
from .i18n import M, Msg, fa
from .sources.peer import PeerError, version_tuple

PREFIX = "/api/peer/v1/"
# Seconds between the two clocks that are still the same time.
WINDOW_S = 60
# How long an offer to pair can be taken up.
OFFER_S = 15 * 60
# The other server must run this for the API; SSH needs peer.MIN_VERSION.
MIN_VERSION = "1.6.0"
# Making the two files identical needs the receiving side's guards (never
# empty, a big cut only when confirmed) and its event call: 1.7.0. Older
# versions would take the file with fewer checks.
SYNC_MIN_VERSION = "1.7.0"

# From here on a list with the same active names is only written there. One
# before it restarts its services with every write.
SAME_NAMES_VERSION = "1.11.0"


def restarts_always(test: dict) -> bool:
    """`test`: of the other server, as test() below or peer.test gives it.
    Over SSH the script comes from here."""
    return test.get("method") != "ssh" and version_tuple(
        str(test.get("version") or "")) < version_tuple(SAME_NAMES_VERSION)
# Requests from one address in RATE_PER_S seconds.
RATE = 120
RATE_PER_S = 60
# A whole list, base64, and then some: only `apply` carries one.
MAX_BODY = 16 * 1024 * 1024
# Every other call is a few short fields.
SMALL_BODY = 16 * 1024
# Bodies over SMALL_BODY held at the same moment, whoever sends them. One is
# written at a time; the second is there to be told so.
LARGE_AT_ONCE = 2
# A body that has not arrived whole after this many seconds is given up. Its
# time (WINDOW_S) would hardly be accepted any more.
BODY_S = 60

H_KEY = "X-Peer-Key"
H_TIME = "X-Peer-Time"
H_NONCE = "X-Peer-Nonce"
H_SIG = "X-Peer-Signature"
HEADERS = (H_KEY, H_TIME, H_NONCE, H_SIG)

_HEX64 = re.compile(r"[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32}")
_TIME = re.compile(r"-?[0-9]{1,15}")


def new_secret() -> str:
    """256 random bits, as 64 hex digits."""
    return secrets.token_hex(32)


def valid_secret(secret: str) -> bool:
    return bool(_HEX64.fullmatch(secret or ""))


def key_id(secret: str) -> str:
    """Names the secret without giving it away."""
    return hashlib.sha256(b"smartdns-peer-key\n"
                          + secret.encode()).hexdigest()[:16]


def _sha(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _mac(secret: str, *parts: str) -> str:
    return hmac.new(bytes.fromhex(secret), "\n".join(parts).encode(),
                    hashlib.sha256).hexdigest()


def signature(secret: str, method: str, path: str, ts: str, nonce: str,
              body: bytes) -> str:
    return _mac(secret, "smartdns-peer-v1", method.upper(), path, ts, nonce,
                _sha(body))


def answer_signature(secret: str, nonce: str, status: int,
                     body: bytes) -> str:
    return _mac(secret, "smartdns-peer-v1-answer", nonce, str(status),
                _sha(body))


def sign(secret: str, method: str, path: str, body: bytes = b"",
         now: float | None = None, nonce: str | None = None) -> dict:
    """The headers of one request."""
    ts = str(int(time.time() if now is None else now))
    nonce = nonce or secrets.token_hex(16)
    return {H_KEY: key_id(secret), H_TIME: ts, H_NONCE: nonce,
            H_SIG: signature(secret, method, path, ts, nonce, body)}


# ----------------------------------------------------------------------
# the receiving side
# ----------------------------------------------------------------------

@dataclass
class Caller:
    """Who may call: the paired server, or whoever took up the offer."""
    secret: str
    name: str
    addr: str | None        # None: any address (an offer)
    kind: str               # "paired" or "offer"


class Refusal(Exception):
    def __init__(self, status: int, code: str, msg: Msg,
                 caller: Caller | None = None, skew: int | None = None):
        super().__init__(msg["en"])
        self.status, self.code, self.msg = status, code, msg
        self.caller, self.skew = caller, skew


UNSIGNED = M("This address is only for the other server of the pair, and "
             "the request was not signed.",
             "این آدرس فقط برای سرور دیگرِ این جفت است و درخواست امضا نشده "
             "بود.")
UNKNOWN = M("This server is not paired with the caller, or the pairing was "
            "removed here. Pair the two servers again (Settings > The other "
            "server).",
            "این سرور با فرستنده جفت نیست، یا جفت‌شدن این‌جا برداشته شده است. "
            "دو سرور را دوباره جفت کن (تنظیمات > سرور دیگر).")
WRONG_ADDR = M("The request is signed with the pairing's secret, but did not "
               "come from the paired server's address.",
               "درخواست با رمز این جفت امضا شده، ولی از آدرس سرور جفت‌شده "
               "نیامده است.")
BAD_SIG = M("The signature is wrong: the secret is not the one this server "
            "has, or the request was changed on the way.",
            "امضا درست نیست: یا رمز با رمزِ این سرور یکی نیست، یا درخواست در "
            "راه تغییر کرده است.")
REPLAYED = M("This request was received before. It is not run twice.",
             "این درخواست قبلاً رسیده بود و دوباره اجرا نمی‌شود.")
TOO_MANY = M("Too many requests from this address. Wait a minute.",
             "درخواست‌های زیادی از این آدرس آمده است. یک دقیقه صبر کن.")
RECEIVING = M("This server is receiving other changes already. Try again in "
              "a minute.",
              "این سرور همین حالا تغییرهای دیگری را دریافت می‌کند. یک دقیقهٔ "
              "دیگر دوباره امتحان کن.")
TOO_SLOW = M(f"The request did not arrive whole within {BODY_S} seconds.",
             f"درخواست در {fa(BODY_S)} ثانیه کامل نرسید.")


REFUSED_UNSIGNED = M(
    "it gave no reason that this server can check.",
    "دلیلی نداد که این سرور بتواند وارسی کند.")
CLOCKS = M("the clocks of the two servers differ. Set both to the right time "
           "(timedatectl set-ntp true) and try again.",
           "ساعت دو سرور با هم فرق دارد. ساعت هر دو را درست کن (timedatectl "
           "set-ntp true) و دوباره امتحان کن.")


def clocks_differ(skew: int) -> Msg:
    return M(f"The clocks of the two servers differ by {skew} seconds (at "
             f"most {WINDOW_S} are allowed). Set both to the right time "
             "(timedatectl set-ntp true) and try again.",
             f"ساعت دو سرور {fa(skew)} ثانیه با هم فرق دارد (حداکثر {fa(WINDOW_S)} "
             "ثانیه مجاز است). ساعت هر دو را درست کن (timedatectl set-ntp "
             "true) و دوباره امتحان کن.")


class Gate:
    """Checks the signature of a request, and remembers the nonces it has
    seen for as long as their time could still be accepted."""

    def __init__(self, window: int | None = None,
                 max_nonces: int = 100_000):
        self.window = WINDOW_S if window is None else window
        self.max_nonces = max_nonces
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def look(self, callers: list[Caller], addr: str, headers,
             now: float | None = None) -> tuple[Caller, dict]:
        """Everything that can be said without the body: (who it claims to
        be, the four headers), or Refusal. So that a body is read only from
        somebody who could be a caller; whether they are one, check() says.
        `headers` is anything with .get()."""
        now = time.time() if now is None else now
        got = {h: (headers.get(h) or "").strip() for h in HEADERS}
        if (not all(got.values()) or not _TIME.fullmatch(got[H_TIME])
                or not _NONCE.fullmatch(got[H_NONCE])
                or not _HEX64.fullmatch(got[H_SIG])):
            raise Refusal(401, "unsigned", UNSIGNED)
        caller = next((c for c in callers
                       if auth.same_text(got[H_KEY], key_id(c.secret))),
                      None)
        if caller is None:
            raise Refusal(403, "unknown", UNKNOWN)
        if caller.addr is not None and not same_address(caller.addr, addr):
            raise Refusal(403, "address", WRONG_ADDR, caller)
        skew = int(now) - int(got[H_TIME])
        if abs(skew) > self.window:
            raise Refusal(401, "clock", clocks_differ(abs(skew)), caller,
                          skew)
        return caller, got

    def check(self, callers: list[Caller], addr: str, method: str,
              path: str, headers, body: bytes,
              now: float | None = None) -> Caller:
        """The caller, or Refusal."""
        now = time.time() if now is None else now
        caller, got = self.look(callers, addr, headers, now)
        want = signature(caller.secret, method, path, got[H_TIME],
                         got[H_NONCE], body)
        if not hmac.compare_digest(want, got[H_SIG]):
            raise Refusal(401, "signature", BAD_SIG, caller)
        with self._lock:
            self._forget(now)
            if got[H_NONCE] in self._seen:
                raise Refusal(401, "replay", REPLAYED, caller)
            if len(self._seen) >= self.max_nonces:
                raise Refusal(429, "busy", TOO_MANY, caller)
            # Long enough for either clock to have accepted it.
            self._seen[got[H_NONCE]] = now + 2 * self.window + 1
        return caller

    def _forget(self, now: float) -> None:
        for n in [n for n, until in self._seen.items() if until < now]:
            del self._seen[n]


class Limiter:
    """At most `rate` requests from one address in `per` seconds, by
    time.monotonic(): a clock that is set back keeps nobody out."""

    def __init__(self, rate: int | None = None, per: float | None = None):
        self.rate = RATE if rate is None else rate
        self.per = RATE_PER_S if per is None else per
        self._hits: dict[str, deque] = {}
        self._lock = threading.Lock()

    def allow(self, addr: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            for a in [a for a, q in self._hits.items()
                      if not q or q[-1] < now - self.per]:
                del self._hits[a]
            q = self._hits.setdefault(addr, deque())
            while q and q[0] < now - self.per:
                q.popleft()
            if len(q) >= self.rate:
                return False
            q.append(now)
            return True


def same_address(a: str, b: str) -> bool:
    try:
        x, y = ipaddress.ip_address(a), ipaddress.ip_address(b)
    except ValueError:
        return a == b
    # An IPv4 address may arrive as ::ffff:a.b.c.d on a dual-stack socket.
    x = getattr(x, "ipv4_mapped", None) or x
    y = getattr(y, "ipv4_mapped", None) or y
    return x == y


# ----------------------------------------------------------------------
# the offer: a secret waiting for the other server's hello
# ----------------------------------------------------------------------

def offer_path(config_path: str) -> str:
    return config_path + ".peer-offer"


def make_offer(config_path: str, by: str,
               now: float | None = None) -> dict:
    """A new secret, kept for OFFER_S next to config.ini, root's alone. It
    replaces an earlier offer. Returns {secret, until}."""
    now = time.time() if now is None else now
    offer = {"secret": new_secret(), "until": now + OFFER_S, "by": by,
             "made": now}
    path = offer_path(config_path)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(offer, fh)
        os.chmod(path + ".tmp", 0o600)
        os.replace(path + ".tmp", path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path + ".tmp")
        raise
    return {"secret": offer["secret"], "until": offer["until"]}


def read_offer(config_path: str, now: float | None = None) -> dict | None:
    """The offer, while it can be taken up."""
    now = time.time() if now is None else now
    try:
        with open(offer_path(config_path), encoding="utf-8") as fh:
            offer = json.load(fh)
        until = float(offer["until"])
        secret = str(offer["secret"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not valid_secret(secret) or not now <= until <= now + OFFER_S + 1:
        return None
    return {"secret": secret, "until": until, "by": str(offer.get("by", ""))}


def drop_offer(config_path: str) -> bool:
    try:
        os.unlink(offer_path(config_path))
        return True
    except FileNotFoundError:
        return False


# ----------------------------------------------------------------------
# what the config says about the pairing
# ----------------------------------------------------------------------

# The keys a pairing writes, and that unpairing clears.
PAIR_KEYS = ("port", "scheme", "api_secret", "remote_hostname",
             "remote_public_ip", "paired_at", "added_allow")


def paired(cfg) -> bool:
    return bool(cfg.peer_enabled and cfg.peer_host and cfg.peer_port
                and valid_secret(cfg.peer_api_secret))


def method(cfg) -> str:
    """How this server reaches the other one: api, ssh or none."""
    if paired(cfg):
        return "api"
    return "ssh" if cfg.peer_enabled and cfg.peer_host else "none"


def pair_changes(cfg, host: str, port: int, name: str, secret: str,
                 scheme: str, hostname: str, public_ip: str,
                 now: float | None = None) -> tuple[list, list]:
    """The settings a pairing writes: (plain, secret). The other server goes
    on the allow-list if there is one (an empty one lets everybody in, and
    one with only the peer on it would lock everybody else out), and the
    firewall follows the allow-list."""
    import dataclasses

    from . import config as configmod
    before = list(cfg.allow_ips)
    old = cfg.peer_added_allow
    # Paired before, from another address: what that pairing added goes.
    allow = [a for a in before if not (old and old != host
                                       and a.strip() == old)]
    added = old if old == host else ""
    if before and not (allow and configmod.allowed_client(
            dataclasses.replace(cfg, allow_ips=allow), host)):
        allow.append(host)
        added = host
    now = time.time() if now is None else now
    plain = [("peer", "enabled", "true"), ("peer", "host", host),
             ("peer", "api_port", str(port)), ("peer", "name", name),
             ("peer", "api_scheme", scheme),
             ("peer", "remote_hostname", hostname),
             ("peer", "remote_public_ip", public_ip),
             ("peer", "paired_at", str(int(now))),
             ("peer", "added_allow", added)]
    if allow != before:
        plain.insert(0, ("server", "allow_ips", ", ".join(allow)))
    return plain, [("peer", "api_secret", secret)]


def unpair_changes(cfg) -> tuple[list, list]:
    """What unpairing writes: (plain, secret). The address that pairing put
    on the allow-list goes again; one that was there before stays. If it was
    the only one, this machine takes its place: an empty list lets everybody
    in."""
    plain = [("peer", k, "") for k in PAIR_KEYS
             if k not in ("api_secret", "scheme", "port")]
    plain += [("peer", "api_port", "0"), ("peer", "api_scheme", "http")]
    if cfg.peer_added_allow:
        allow = [a for a in cfg.allow_ips
                 if a.strip() != cfg.peer_added_allow]
        if allow != list(cfg.allow_ips):
            plain.insert(0, ("server", "allow_ips",
                             ", ".join(allow) or "127.0.0.1"))
    return plain, [("peer", "api_secret", "")]


def callers(cfg) -> list[Caller]:
    """Who may call now: the paired server, from its address."""
    if not paired(cfg):
        return []
    return [Caller(cfg.peer_api_secret, cfg.peer_name, cfg.peer_host,
                   "paired")]


def valid_name(name: str) -> bool:
    return (1 <= len(name) <= 60
            and all(c.isprintable() for c in name)
            and name == name.strip())


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def me(cfg) -> dict:
    """What this server says about itself to the other one."""
    return {"name": cfg.display_name, "hostname": socket.gethostname(),
            "public_ip": cfg.spoof_ip or "", "version": __version__,
            "role": cfg.health_role, "port": cfg.port,
            "https": cfg.serving_https}


# ----------------------------------------------------------------------
# the calling side
# ----------------------------------------------------------------------

class NotTls(PeerError):
    """The other server answered, but not in TLS: it serves plain HTTP."""


@dataclass
class Link:
    host: str
    port: int
    scheme: str
    secret: str
    timeout: int = 8

    def url(self, path: str) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}{path}"


def link_of(cfg) -> Link | None:
    if not paired(cfg):
        return None
    return Link(cfg.peer_host, cfg.peer_port, cfg.peer_scheme,
                cfg.peer_api_secret, cfg.peer_ssh_timeout)


def _urllib(method: str, url: str, headers: dict, body: bytes | None,
            timeout: float) -> tuple[int, dict, bytes]:
    """One request. (status, headers in lower case, body)."""
    req = urllib.request.Request(url, data=body, method=method,
                                 headers=headers)
    ctx = None
    if url.startswith("https:"):
        # The other server's certificate is mostly its own, made by
        # make-cert. The signature, not the certificate, says who answers;
        # TLS keeps the list from being read on the way.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return (resp.status, {k.lower(): v for k, v in resp.headers.items()},
                    resp.read(MAX_BODY + 1))
    except urllib.error.HTTPError as exc:
        data = exc.read(MAX_BODY + 1) if exc.fp else b""
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, data
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLError) and url.startswith("https:"):
            raise NotTls(str(reason)) from None
        raise PeerError(f"cannot reach {url.split('/api/')[0]}: "
                        f"{reason}") from None
    except (http.client.HTTPException, ConnectionError) as exc:
        if url.startswith("https:"):
            raise NotTls(str(exc)) from None
        raise PeerError(f"the connection to {url.split('/api/')[0]} broke: "
                        f"{exc}") from None
    except TimeoutError:
        raise PeerError(f"{url.split('/api/')[0]} did not answer in "
                        f"{int(timeout)} s") from None
    except OSError as exc:
        raise PeerError(f"cannot reach {url.split('/api/')[0]}: "
                        f"{exc}") from None


# What sends a request; a test puts one here that goes to an app in-process.
transport: Callable[..., tuple[int, dict, bytes]] = _urllib


class Refused(PeerError):
    """The other server said no. `msg` is its message, `code` its reason."""

    # Signed with the pairing's secret, for this very request.
    signed = False

    def __init__(self, status: int, code: str, msg: Msg, data: dict):
        super().__init__(msg["en"])
        self.status, self.code, self.msg, self.data = status, code, msg, data


class NoSuchCall(PeerError):
    """There is no such call there: an older version, or no dashboard."""


def call(link: Link, method: str, name: str, payload: dict | None = None,
         timeout: float | None = None, ahead: float = 0) -> dict:
    """Ask the other server; its signed answer, or PeerError. `ahead`: how
    much further its clock is."""
    path = PREFIX + name
    body = (json.dumps(payload).encode() if payload is not None else b"")
    hdrs = sign(link.secret, method, path, body,
                **({"now": time.time() + ahead} if ahead else {}))
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
    status, rh, data = transport(method, link.url(path), hdrs,
                                 body if method != "GET" else None,
                                 timeout or link.timeout)
    if len(data) > MAX_BODY:
        raise PeerError("the other server's answer is too large")
    want = answer_signature(link.secret, hdrs[H_NONCE], status, data)
    signed = auth.same_text(rh.get(H_SIG.lower(), ""), want)
    try:
        answer = json.loads(data or b"{}")
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        answer = {}
    if status == 200 and signed:
        return answer
    detail = answer.get("detail")
    msg = (detail if isinstance(detail, dict) and "en" in detail
           and "fa" in detail else None)
    if not signed:
        # Not the other server's answer, or not to this request: nothing in
        # it is believed, the reason included.
        if status == 404:
            raise NoSuchCall(f"{link.url('')} has no peer API: it runs a "
                             f"version older than {MIN_VERSION}, or it is "
                             "not a dashboard")
        if status == 403 and b"allow-list" in data[:300]:
            raise Refused(403, "allow-list", M(
                "the other server does not let this address in: it is not "
                "on its allow-list. Was it unpaired there? Then unpair here "
                "too and pair the two again.",
                "سرور دیگر این آدرس را راه نمی‌دهد: در فهرست مجاز آن نیست. "
                "آیا آن‌جا جفت‌شدن برداشته شده؟ پس این‌جا هم بردار و دو سرور "
                "را دوباره جفت کن."), {})
        if status in (401, 403) and isinstance(detail, dict):
            # Its reason, in words of this server's own: the text of an
            # answer nobody signed is not shown.
            code = str(answer.get("code") or "")
            why = UNSIGNED_REASONS.get(code, REFUSED_UNSIGNED)
            raise Refused(status, code,
                          M(f"the other server refused: {why['en']}",
                            f"سرور دیگر نپذیرفت: {why['fa']}"), answer)
        raise PeerError(f"the answer from {link.url('')} (HTTP {status}) is "
                        "not signed with this pairing's secret")
    no = Refused(status, str(answer.get("code") or ""),
                 msg or M(f"the other server answered HTTP {status}",
                          f"سرور دیگر با HTTP {status} جواب داد"), answer)
    no.signed = True
    raise no


# How much further the other server's clock is, by the pairing. Only what the
# other server has signed is believed.
_ahead: dict[tuple[str, int, str], int] = {}


def _whose(link: Link) -> tuple[str, int, str]:
    return link.host, link.port, link.secret


def apart(link: Link) -> int:
    """By how many seconds the two clocks differ, if by more than a signed
    request may be old; else 0."""
    return _ahead.get(_whose(link), 0)


def steady(link: Link, name: str, payload: dict,
           timeout: float | None = None) -> dict:
    """call(), also with clocks that differ by more than WINDOW_S: the
    request then has the time of the other server, which is what that one
    checks it by. It has said so in an answer signed for this request, and a
    request that was seen before is refused there as ever."""
    try:
        got = call(link, "POST", name, payload, timeout,
                   apart(link))
    except Refused as exc:
        skew = exc.data.get("skew")
        if (exc.code != "clock" or not exc.signed
                or type(skew) is not int):
            raise
        ahead = apart(link) + skew
        got = call(link, "POST", name, payload, timeout, ahead)
        _ahead[_whose(link)] = ahead if abs(ahead) > WINDOW_S else 0
    return got


# The reasons a refusal may give without a signature, by its code: what
# this page says for each is its own.
UNSIGNED_REASONS = {"unsigned": UNSIGNED, "unknown": UNKNOWN,
                    "address": WRONG_ADDR, "signature": BAD_SIG,
                    "replay": REPLAYED, "clock": CLOCKS}


def hello(host: str, port: int, secret: str, mine: dict,
          timeout: int = 8) -> tuple[str, dict]:
    """Take up the other server's offer. (scheme, what it says about
    itself). HTTPS if it serves it."""
    for scheme in ("https", "http"):
        link = Link(host, port, scheme, secret, timeout)
        try:
            return scheme, call(link, "POST", "hello", mine)
        except NotTls:
            continue
    raise PeerError(f"{host}:{port} speaks neither HTTPS nor HTTP")


def fetch(link: Link) -> tuple[bytes, str]:
    """The other server's list as it is on disk, and its SHA-256."""
    got = call(link, "GET", "domains")
    try:
        raw = base64.b64decode(got["content"], validate=True)
    except (KeyError, TypeError, ValueError):
        raise PeerError("the other server's list did not arrive whole") \
            from None
    if _sha(raw) != got.get("sha256"):
        raise PeerError("the other server's list did not arrive whole")
    return raw, got["sha256"]


def test(link: Link) -> dict:
    """{ok, ssh, method, version, reason}, as peer.test says it for SSH."""
    def result(version: str | None, reason: Msg | None,
               info: dict | None = None) -> dict:
        return {"ok": reason is None, "ssh": False, "method": "api",
                "version": version, "reason": reason,
                "identity": info or None}
    try:
        got = call(link, "GET", "version")
    except Refused as exc:
        return result(None, exc.msg)
    except PeerError as exc:
        return result(None, M(f"The other server could not be asked: {exc}",
                              f"از سرور دیگر نشد پرسید: {exc}"))
    version = str(got.get("version") or "")
    info = {k: str(got.get(k) or "") for k in
            ("name", "hostname", "public_ip", "role")}
    if version_tuple(version) < version_tuple(MIN_VERSION):
        return result(version or None, M(
            f"The other server runs version {version or '?'}; the signed API "
            f"needs {MIN_VERSION} or newer there.",
            f"سرور دیگر نسخهٔ {version or '?'} را اجرا می‌کند؛ API امضاشده "
            f"آن‌جا به نسخهٔ {MIN_VERSION} یا جدیدتر نیاز دارد."), info)
    return result(version, None, info)


def sync_refusal(link: Link) -> Msg | None:
    """Why the two files cannot be made identical with this other server,
    or None when they can."""
    try:
        got = call(link, "GET", "version")
    except Refused as exc:
        return exc.msg
    except PeerError as exc:
        return M(f"The other server could not be asked: {exc}",
                 f"از سرور دیگر نشد پرسید: {exc}")
    version = str(got.get("version") or "")
    if version_tuple(version) < version_tuple(SYNC_MIN_VERSION):
        return M(
            f"Nothing was changed. The other server runs version "
            f"{version or '?'}; making the two files identical needs "
            f"{SYNC_MIN_VERSION} or newer on both. Update it first.",
            f"چیزی تغییر نکرد. سرور دیگر نسخهٔ {version or '?'} را اجرا "
            f"می‌کند؛ یکسان کردن دو فایل روی هر دو سرور نسخهٔ "
            f"{SYNC_MIN_VERSION} یا جدیدتر می‌خواهد. اول آن را به‌روز کن.")
    return None


def apply(link: Link, content: str, old_sha256: str, action: str,
          target: str, by: str, timeout: float,
          shrink: bool = False) -> dict:
    """"Apply to both", the other server's half. The answer of
    peer.apply_remote: {ok, host, steps, backup, error, raw, state,
    differs}; `state` is the list the other server has now: changed,
    unchanged, or unknown when no answer came."""
    from .sources import domains as dom
    data = dom.to_bytes(content)
    out = {"ok": False, "host": link.host, "steps": [], "backup": None,
           "error": None, "raw": "", "state": "unknown", "differs": False}
    try:
        got = call(link, "POST", "apply", {
            "content": base64.b64encode(data).decode(),
            "sha256": _sha(data), "expected_sha256": old_sha256,
            "action": action, "target": target, "by": by,
            "shrink": shrink}, timeout=timeout)
    except Refused as exc:
        # Refused before anything was written, or it says what it did.
        d = exc.data
        out.update({"error": exc.msg, "raw": exc.msg["en"],
                    "state": d.get("state") or "unchanged",
                    "differs": bool(d.get("differs")),
                    "steps": d.get("steps") or [],
                    "backup": d.get("backup")})
        if exc.status in (401, 403, 429):
            out["state"] = "unchanged"
        return out
    except PeerError as exc:
        out.update({"error": str(exc), "raw": str(exc)})
        return out
    out.update({k: got.get(k) for k in ("ok", "steps", "backup", "state",
                                        "differs")})
    out["ok"] = bool(got.get("ok"))
    out["differs"] = bool(got.get("differs"))
    out["state"] = got.get("state") or "unknown"
    out["rolled_back"] = bool(got.get("rolled_back"))
    out["names_same"] = bool(got.get("names_same"))
    err = got.get("error")
    out["error"] = (err if isinstance(err, dict) and "en" in err
                    else str(err) if err else None)
    out["raw"] = json.dumps(got.get("steps") or [])[-4000:]
    return out


# Things one server tells the other happened, for its audit log. A fixed set:
# no free text from the other side lands in the log as a kind.
EVENTS = ("synced-from-me",)

# Ports the dashboard never takes: the DNS stack's and SSH.
STACK_PORTS = frozenset({22, 53, 80, 443, 5199, 8083, 9100})


def tell(link: Link, kind: str, detail: dict | None = None) -> dict:
    """Tell the other server something it records: one of EVENTS."""
    if kind not in EVENTS:
        raise ValueError(kind)
    return call(link, "POST", "event", {"kind": kind, **(detail or {})})


def moved(link: Link, port: int, scheme: str) -> dict:
    """This dashboard now answers on another port or scheme."""
    return call(link, "POST", "moved", {"port": port, "scheme": scheme})


def usable_move(port: object, scheme: object) -> bool:
    return (isinstance(port, int) and not isinstance(port, bool)
            and 1 <= port <= 65535 and port not in STACK_PORTS
            and scheme in ("http", "https"))

