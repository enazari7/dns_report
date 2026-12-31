"""What two paired dashboards say to each other that nobody else may read.

The signed peer API (peerapi.py) says who asks and that nothing was changed
on the way, but on plain HTTP its bodies can be read. Password hashes and
tokens go through here: TLS 1.3 of Python's own `ssl`, in memory
(ssl.MemoryBIO), whose records are the bodies of two ordinary signed POSTs:

    1. -> the first flight       <- the second, and the certificate's SHA-256
    2. -> the last, and what is  <- the answer, in the same connection
       asked

A connection may stay open for more questions (Line), each of them one POST:
only so many requests a minute are taken from one address.

There is no port for it, no proxy, no certificate to look after and no
cryptography of our own. Who is at the other end is known twice: each flight
is in a body that is signed with the secret of the pairing (typed in by a
person when the two were paired, never sent), and the certificate that TLS
sees is the one that the signed answer names. The keys of a connection are
made for it alone: whoever records the line and learns the pairing's secret
later cannot read it either.

The certificate lives as long as the process: its key is on the disk for the
moment that `ssl` takes to read it, in a folder of root's own.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import zlib
from collections.abc import Callable

from . import peerapi
from .i18n import M
from .settings import SettingsError
from .sources.peer import PeerError

NAME = "sealed"                 # the call of the peer API
MOST = 4 * 1024 * 1024          # of what is said, in one direction
MOST_BODY = MOST * 3 // 2       # the same as base64 in JSON
KEEP_S = 30                     # between the first and the second request
AT_ONCE = 4                     # connections that have begun
STAYS_S = 90                    # one that stays, between two questions
STAY = 6                        # so many of them
MOST_PLAIN = 8 * 1024 * 1024    # of what came packed
MIN_VERSION = "1.19.0"

NO_OPENSSL = M(
    "openssl is missing on this server, so what is secret cannot be sent "
    "unreadably: apt install openssl",
    "برنامهٔ openssl روی این سرور نیست، پس چیزهای محرمانه را نمی‌شود ناخوانا "
    "فرستاد: apt install openssl")


class NotSealed(SettingsError):
    """There is no connection that nobody else could read. Nothing was
    sent."""


class Gone(NotSealed):
    """That connection is open here no more: a restart, or it was quiet for
    long. No attack, and nothing to write down."""


def _broken(why: object = "") -> NotSealed:
    # Never more than the kind of error: its text may quote what was said.
    return NotSealed(
        f"The protected connection to the other server failed ({why}). "
        "Nothing was sent.",
        f"اتصال محافظت‌شده به سرور دیگر برقرار نشد ({why}). چیزی فرستاده "
        "نشد.")


def _certificate() -> tuple[ssl.SSLContext, str]:
    """A context for the answering side, and its certificate's SHA-256."""
    if shutil.which("openssl") is None:
        raise NotSealed(NO_OPENSSL["en"], NO_OPENSSL["fa"])
    folder = tempfile.mkdtemp(prefix="smartdns-sealed-")    # 0700
    cert, key = (os.path.join(folder, n) for n in ("cert.pem", "key.pem"))
    try:
        made = subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:P-256", "-nodes", "-days", "3650",
             "-keyout", key, "-out", cert, "-subj", "/CN=paired dashboard"],
            capture_output=True, timeout=30)
        if made.returncode:
            raise _broken("openssl made no certificate")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.num_tickets = 0             # nothing is ever resumed
        ctx.load_cert_chain(cert, key)
        with open(cert, encoding="ascii") as fh:
            der = ssl.PEM_cert_to_DER_cert(fh.read())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise _broken(type(exc).__name__) from None
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    return ctx, hashlib.sha256(der).hexdigest()


def _client() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE     # it is compared with the signed one
    return ctx


def _no_number(text: str) -> float:
    raise ValueError(text)


def _number(text: str) -> float:
    """One that could be said again: Python reads 1e999 as infinity."""
    n = float(text)
    return n if math.isfinite(n) else _no_number(text)


class _End:
    """One end of a TLS connection without a socket."""

    def __init__(self, ctx: ssl.SSLContext, server: bool):
        self._in, self._out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self._in, self._out, server_side=server)
        self.stays = False              # it has answered, and stays open

    def shake(self, came: bytes = b"") -> bool:
        """Is the handshake over?"""
        self._in.write(came)
        try:
            self.tls.do_handshake()
            return True
        except ssl.SSLWantReadError:
            return False

    def goes(self) -> bytes:
        return self._out.read()

    def say(self, what: dict, pack: bool = False) -> bytes:
        """`pack`: what is long goes packed, to one that has said that it
        can read that."""
        data = json.dumps(what, ensure_ascii=False,
                          separators=(",", ":")).encode()
        mark = b""
        if pack and len(data) > 1000:
            data, mark = zlib.compress(data, 3), b"z"
        if len(data) > MOST:
            raise _broken("too much at once")
        # Its length first: a part of it is never taken for all of it.
        self.tls.write(mark + b"%d\n" % len(data) + data)
        return self.goes()

    def hear(self, came: bytes, packed: bool = False) -> dict:
        """`packed`: it has been told that it may pack it."""
        self._in.write(came)
        got = bytearray()
        while len(got) <= MOST + 32:
            try:
                part = self.tls.read(65536)
            except ssl.SSLWantReadError:
                break
            if not part:
                break
            got += part
        size, _, data = bytes(got).partition(b"\n")
        whole = size.removeprefix(b"z") == b"%d" % len(data)
        if whole and size[:1] == b"z":
            if not packed:
                raise ValueError
            once = zlib.decompressobj()
            data = once.decompress(data, MOST_PLAIN)
            whole = once.eof
        said = json.loads(data, parse_constant=_no_number,
                          parse_float=_number) if whole else None
        if whole and b"\\u" in data:     # maybe half of a character
            json.dumps(said, ensure_ascii=False).encode()
        if not isinstance(said, dict):
            raise ValueError
        return said


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _raw(text: object) -> bytes:
    if not isinstance(text, str):
        raise ValueError
    return base64.b64decode(text, validate=True)


# What can go wrong in what the other side sent.
_BAD = (ValueError, KeyError, TypeError, binascii.Error, ssl.SSLError,
        RecursionError, zlib.error)


class Desk:
    """The answering side: one per dashboard. In a thread."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._made: tuple[ssl.SSLContext, str] | None = None
        self._open: dict[str, tuple[float, str, _End]] = {}

    def answer(self, who: str, body: dict,
               ask: Callable[[dict], dict]) -> dict:
        """The body of a signed answer. `who`: the pairing, by its secret's
        name; a connection belongs to the one that began it."""
        try:
            if "id" not in body:
                return self._begin(who, _raw(body["data"]))
            with self._lock:
                self._forget()
                if str(body["id"]) not in self._open:
                    raise Gone("The connection is not open any more.",
                               "این اتصال دیگر باز نیست.")
                _at, whose, end = self._open.pop(str(body["id"]))
            if whose != who:
                raise ValueError
            came = _raw(body["data"])
            # The client's last flight and what it asks come together.
            if not end.stays:
                if not end.shake(came):
                    raise ValueError
                came = b""
            said = end.hear(came)
        except _BAD as exc:
            raise _broken(type(exc).__name__) from None
        stay = said.pop("stay", None) is True
        back = _b64(end.say(ask(said), pack=stay))
        if stay:
            end.stays = True
            with self._lock:
                self._keep(str(body["id"]), who, end, STAY)
        return {"data": back}

    def _begin(self, who: str, came: bytes) -> dict:
        with self._lock:
            if self._made is None:
                self._made = _certificate()
            ctx, pin = self._made
        end = _End(ctx, server=True)
        end.shake(came)
        key = secrets.token_hex(16)
        with self._lock:
            self._forget()
            self._keep(key, who, end, AT_ONCE)
        return {"id": key, "pin": pin, "data": _b64(end.goes())}

    def _keep(self, key: str, who: str, end: _End, most: int) -> None:
        """Beside at most `most` of its kind: the oldest makes room."""
        its = [k for k, (*_, e) in self._open.items()
               if e.stays == end.stays]
        for k in sorted(its, key=lambda k: self._open[k][0]
                        )[:max(0, len(its) - most + 1)]:
            del self._open[k]
        self._open[key] = (time.monotonic(), who, end)

    def _forget(self) -> None:
        now = time.monotonic()
        for k in [k for k, (t, _, end) in self._open.items()
                  if now - t > (STAYS_S if end.stays else KEEP_S)]:
            del self._open[k]


_context: ssl.SSLContext | None = None


def ask(link: peerapi.Link, what: dict, timeout: float | None = None
        ) -> dict:
    """Ask the other server something that nobody else may read, nor its
    answer. PeerError, peerapi.Refused or NotSealed if that did not work.
    Clocks that differ are no reason (peerapi.steady)."""
    return _first(link, what, timeout)[0]


def _first(link: peerapi.Link, what: dict, timeout: float | None
           ) -> tuple[dict, str, _End]:
    """(the answer, the connection's name, this end of it)."""
    global _context
    _context = _context or _client()
    end = _End(_context, server=False)
    end.shake()
    try:
        first = peerapi.steady(link, NAME, {"data": _b64(end.goes())},
                               timeout)
        if not end.shake(_raw(first["data"])):
            raise ValueError
        seen = hashlib.sha256(end.tls.getpeercert(True) or b"").hexdigest()
        if seen != first["pin"]:
            raise ValueError
        second = peerapi.steady(link, NAME, {
            "id": str(first["id"]), "data": _b64(end.say(what))}, timeout)
        return end.hear(_raw(second["data"]), True), str(first["id"]), end
    except _BAD as exc:
        raise _broken(type(exc).__name__) from None


class Line:
    """The asking side of a connection that stays open between questions. One
    question at a time. The other end may let go of it whenever it wants
    (its restart, too): then there is a new one, and the question is asked
    again, so it has to be one that may be asked twice."""

    def __init__(self) -> None:
        self._open: tuple[peerapi.Link, str, _End, float] | None = None

    def ask(self, link: peerapi.Link, what: dict,
            timeout: float | None = None) -> dict:
        """As ask(), of a server from 1.20.0 on."""
        what = {**what, "stay": True}
        was, self._open = self._open, None
        if was and was[0] == link and (
                time.monotonic() - was[3] < STAYS_S - 15):
            _, key, end, _ = was
            try:
                got = end.hear(_raw(peerapi.steady(link, NAME, {
                    "id": key, "data": _b64(end.say(what))}, timeout)["data"]),
                    True)
                self._open = link, key, end, time.monotonic()
                return got
            except peerapi.Refused as exc:
                if exc.code != "sealed":
                    raise
            except _BAD:
                pass
        got, key, end = _first(link, what, timeout)
        self._open = link, key, end, time.monotonic()
        return got


__all__ = ["Desk", "Line", "NotSealed", "PeerError", "ask"]
