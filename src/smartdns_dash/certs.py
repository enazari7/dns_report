"""How long the dashboard's own certificate is valid.

Read from the file itself (DER, RFC 5280): the standard library has no public
way to look at a certificate that is not somebody else's, and a program for it
is not on every server.

uvicorn reads the files once, at the start. So one that was renewed since is
not the one that browsers and other systems get, and that is said too.
"""

from __future__ import annotations

import calendar
import os
import re
import ssl
import time

SOON_S = 14 * 86400
_PEM = re.compile("-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
                  re.S)


def first_der(path: str) -> bytes:
    """The server's own certificate: the first one of the file. ValueError
    if there is none, OSError if it cannot be read."""
    with open(path, encoding="ascii", errors="replace") as fh:
        pem = _PEM.search(fh.read(1 << 20))
    if not pem:
        raise ValueError("no certificate in this file")
    return ssl.PEM_cert_to_DER_cert(pem.group())


def _next(der: bytes, at: int) -> tuple[int, int, int]:
    """(tag, where its content begins, where it ends)."""
    tag, n, at = der[at], der[at + 1], at + 2
    if n & 0x80:
        size = n & 0x7f
        if not 1 <= size <= 4:
            raise ValueError("not DER")
        n, at = int.from_bytes(der[at:at + size], "big"), at + size
    if at + n > len(der):
        raise ValueError("cut short")
    return tag, at, at + n


def _time(tag: int, text: bytes) -> int:
    """UTCTime (two digits of the year) or GeneralizedTime, always in UTC."""
    s = text.decode("ascii")
    if tag == 0x17:
        s = ("20" if int(s[:2]) < 50 else "19") + s
    elif tag != 0x18:
        raise ValueError("no time")
    return calendar.timegm(time.strptime(s, "%Y%m%d%H%M%SZ"))


def valid(der: bytes) -> tuple[int, int]:
    """(from, until). ValueError if this is no certificate."""
    try:
        _, at, _ = _next(der, 0)                # Certificate
        _, at, _ = _next(der, at)               # its signed part
        tag, _, end = _next(der, at)
        if tag == 0xa0:                         # version
            at = end
        for _ in range(3):                      # serial, algorithm, issuer
            _, _, at = _next(der, at)
        _, at, _ = _next(der, at)               # validity
        tag, start, end = _next(der, at)
        since = _time(tag, der[start:end])
        tag, start, end = _next(der, end)
        return since, _time(tag, der[start:end])
    except IndexError:
        raise ValueError("cut short") from None


class Served:
    """The certificate that this process shows, and what is in its file."""

    def __init__(self, cfg):
        self.cfg = cfg
        self._seen: tuple = ()
        self._file: tuple[int, int] | None = None
        self.shown = self.in_file()

    def in_file(self) -> tuple[int, int] | None:
        """None: no https here, or not readable, which stops the next start
        and is said by `doctor`."""
        if not self.cfg.serving_https:
            return None
        try:
            st = os.stat(self.cfg.tls_cert)
            seen = (self.cfg.tls_cert, st.st_mtime_ns, st.st_ino, st.st_size)
            if seen != self._seen:
                self._file = valid(first_der(self.cfg.tls_cert))
                self._seen = seen
        except (OSError, ValueError):
            self._seen, self._file = (), None
        return self._file

    def ending(self, now: float | None = None) -> dict | None:
        """{until, over, renewed} from 14 days before its end; a short-lived
        one from the last quarter of its life."""
        now = now or time.time()
        if not self.shown:
            return None
        since, until = self.shown
        if until - now > min(SOON_S, (until - since) / 4):
            return None
        there = self.in_file()
        return {"until": until, "over": until <= now,
                "renewed": bool(there and there[1] > until)}
