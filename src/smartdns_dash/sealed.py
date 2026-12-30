"""What two paired dashboards say to each other that nobody else may read.

The signed peer API (peerapi.py) says who asks and that nothing was changed
on the way, but on plain HTTP its bodies can be read. Password hashes and
tokens go through here: TLS 1.3 of Python's own `ssl`, in memory
(ssl.MemoryBIO), whose records are the bodies of two ordinary signed POSTs:

    1. -> the first flight       <- the second, and the certificate's SHA-256
    2. -> the last, and what is  <- the answer, in the same connection
       asked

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
import os
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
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
MIN_VERSION = "1.19.0"

NO_OPENSSL = M(
    "openssl is missing on this server, so what is secret cannot be sent "
    "unreadably: apt install openssl",
    "برنامهٔ openssl روی این سرور نیست، پس چیزهای محرمانه را نمی‌شود ناخوانا "
    "فرستاد: apt install openssl")


class NotSealed(SettingsError):
    """There is no connection that nobody else could read. Nothing was
    sent."""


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


class _End:
    """One end of a TLS connection without a socket."""

    def __init__(self, ctx: ssl.SSLContext, server: bool):
        self._in, self._out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self._in, self._out, server_side=server)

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

    def say(self, what: dict) -> bytes:
        data = json.dumps(what, ensure_ascii=False).encode()
        if len(data) > MOST:
            raise _broken("too much at once")
        # Its length first: a part of it is never taken for all of it.
        self.tls.write(b"%d\n" % len(data) + data)
        return self.goes()

    def hear(self, came: bytes) -> dict:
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
        said = json.loads(data) if size == b"%d" % len(data) else None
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
        RecursionError)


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
                began, whose, end = self._open.pop(str(body["id"]))
            if whose != who:
                raise ValueError
            # The client's last flight and what it asks come together.
            if not end.shake(_raw(body["data"])):
                raise ValueError
            said = end.hear(b"")
        except _BAD as exc:
            raise _broken(type(exc).__name__) from None
        return {"data": _b64(end.say(ask(said)))}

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
            while len(self._open) >= AT_ONCE:
                del self._open[min(self._open, key=lambda k:
                                   self._open[k][0])]
            self._open[key] = (time.monotonic(), who, end)
        return {"id": key, "pin": pin, "data": _b64(end.goes())}

    def _forget(self) -> None:
        now = time.monotonic()
        for k in [k for k, (t, *_) in self._open.items()
                  if now - t > KEEP_S]:
            del self._open[k]


_context: ssl.SSLContext | None = None


def ask(link: peerapi.Link, what: dict, timeout: float | None = None
        ) -> dict:
    """Ask the other server something that nobody else may read, nor its
    answer. PeerError, peerapi.Refused or NotSealed if that did not work.
    Clocks that differ are no reason (peerapi.steady)."""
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
        return end.hear(_raw(second["data"]))
    except _BAD as exc:
        raise _broken(type(exc).__name__) from None


__all__ = ["Desk", "NotSealed", "PeerError", "ask"]
