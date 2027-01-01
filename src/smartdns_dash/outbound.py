"""Asking an address that an admin has typed in: another system's webhook, a
reference server.

The service runs as root inside the network, so what it may be pointed at is
limited: https, or http to a private address; never this machine itself. The
name is looked up once and the address that was judged is the one connected
to. A redirect is an answer like any other and is not followed; a proxy of the
environment is not used. The whole call has one time limit, however slowly the
other side answers.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import queue
import re
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass

from . import __version__, addresses, i18n
from .settings import SettingsError

PRIVATE = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "fc00::/7"))
MOST_URL = 500


class Failed(SettingsError):
    """No answer. `down`: the other side was not reached at all."""
    down = True


class Refused(Failed):
    """An address that is not asked, whatever it would answer."""
    down = False


@dataclass
class Answer:
    status: int
    headers: dict[str, str]
    body: bytes


def _ip(addr: str):
    ip = ipaddress.ip_address(addr.split("%")[0])
    return getattr(ip, "ipv4_mapped", None) or ip


def private(addr: str) -> bool:
    """In a LAN or a tunnel: nobody on the internet is on the way there."""
    try:
        ip = _ip(addr)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in PRIVATE)


def _own() -> set[str]:
    return {*addresses.local_addresses(), *addresses.local_addresses_v6()}


def why_not(addr: str, https: bool, own: set[str]) -> str:
    """Why this address is not asked, or ""."""
    ip = _ip(addr)
    if (ip.is_loopback or ip.is_unspecified or ip.is_link_local
            or ip.is_multicast or str(ip) in own):
        return "self"
    return "" if https or private(addr) else "http"


_WHY = {
    "self": ("is this server itself, or not an address of another machine.",
             "خود همین سرور است، یا آدرس دستگاه دیگری نیست."),
    "http": ("is not a private address, and over http anybody on the way "
             "could read it. Use https.",
             "آدرس خصوصی نیست، و با http هر کسی در مسیر می‌تواند آن را بخواند. "
             "از https استفاده کن.")}


def check_url(raw: str) -> str:
    """The URL as it is kept, or Refused. Nothing is looked up."""
    url = (raw or "").strip()
    try:
        u = urllib.parse.urlsplit(url)
        host, port = u.hostname or "", u.port
        ok = (u.scheme in ("http", "https") and host and port != 0
              and len(url) <= MOST_URL and "@" not in u.netloc
              and not u.fragment
              and re.fullmatch(r"[!-~]+", url) is not None)
    except ValueError:
        ok = False
    if not ok:
        raise Refused(
            "That is not an address like https://central.example.com/hook "
            "(no user name or password in it).",
            "این آدرسی مثل https://central.example.com/hook نیست (نام کاربری "
            "یا رمز در آن نباشد).")
    try:
        if why := why_not(host, u.scheme == "https", _own()):
            raise _refused(host, why)
    except ValueError:
        pass                        # a name: judged when it is looked up
    return url


def _refused(what: str, why: str) -> Refused:
    en, fa = _WHY[why]
    return Refused(f"{what} {en}", f"{what} {fa}")


def check_pin(raw: str) -> str:
    """The SHA-256 of a certificate, as any program prints it."""
    pin = re.sub(r"[:\s]", "", raw or "").lower()
    if pin and not re.fullmatch("[0-9a-f]{64}", pin):
        raise Refused(
            "A fingerprint is the SHA-256 of the certificate: 64 letters and "
            "digits.",
            "اثر انگشت همان SHA-256 گواهی است: ۶۴ حرف و رقم.")
    return pin


def host_of(url: str) -> str:
    """For the audit log and the journal: the rest may hold a secret."""
    u = urllib.parse.urlsplit(url)
    return u.netloc


def _look_up(host: str, port: int, until: float) -> list[str]:
    """Its addresses. The system's own look-up knows no limit (it may wait
    half a minute for a DNS server that is gone), so it is left behind."""
    got: queue.SimpleQueue = queue.SimpleQueue()

    def work() -> None:
        try:
            got.put([i[4][0] for i in socket.getaddrinfo(
                host, port, type=socket.SOCK_STREAM)])
        except (OSError, UnicodeError) as exc:
            got.put(exc)
    threading.Thread(target=work, name="look-up", daemon=True).start()
    try:
        found = got.get(timeout=max(0.1, until - time.monotonic()))
    except queue.Empty:
        raise Failed(
            f"The name {host} was not found in time: the DNS server that this "
            "server asks does not answer. An IP address in the place of the "
            "name needs none.",
            f"نام {host} به‌موقع پیدا نشد: سرور DNS که این سرور از آن می‌پرسد "
            "جواب نمی‌دهد. اگر به‌جای نام آدرس IP بگذاری به آن نیازی نیست."
        ) from None
    if isinstance(found, Exception):
        raise found
    return found


def _connect(host: str, port: int, https: bool, until: float
             ) -> socket.socket:
    """`until`: of time.monotonic(), for all of its addresses together."""
    try:
        found = _look_up(host, port, until)
    except (OSError, UnicodeError):
        raise Failed(f"The name {host} is not found.",
                     f"نام {host} پیدا نشد.") from None
    own, why, last = _own(), "", None
    them = list(dict.fromkeys(found))
    for n, addr in enumerate(them):
        if no := why_not(addr, https, own):
            why = why or no
            continue
        try:
            if (left := until - time.monotonic()) <= 0:
                raise TimeoutError("timed out")
            if ":" in addr and any("." in a for a in them[n + 1:]):
                left /= 2       # IPv6 may be set up, and go nowhere
            return socket.create_connection((addr, port), left)
        except OSError as exc:
            last = exc
    if last is None:
        raise _refused(host, why or "self")
    raise Failed(f"{host} port {port} does not answer: {last}",
                 f"{host} پورت {port} جواب نمی‌دهد: {last}")


def _tls(sock: socket.socket, host: str, pin: str) -> ssl.SSLSocket:
    ctx = ssl.create_default_context()
    if pin:                         # this certificate, whoever signed it
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    out = ctx.wrap_socket(sock, server_hostname=host)
    if pin and hashlib.sha256(
            out.getpeercert(True) or b"").hexdigest() != pin:
        out.close()
        raise Failed(
            f"{host} shows another certificate than the one with the "
            "fingerprint that was given. Nothing was sent.",
            f"{host} گواهی دیگری نشان می‌دهد، نه آن که اثر انگشتش داده شده. "
            "چیزی فرستاده نشد.")
    return out


def ask(method: str, url: str, headers: dict[str, str] | None = None,
        body: bytes | None = None, pin: str = "", timeout: float = 5,
        most: int = 1024) -> Answer:
    """One request. Raises Failed. An answer longer than `most` is cut."""
    u = urllib.parse.urlsplit(check_url(url))
    https, host = u.scheme == "https", u.hostname or ""
    port = u.port or (443 if https else 80)
    until = time.monotonic() + timeout
    sock = _connect(host, port, https, until)
    # A read has a limit of its own; this is the one of them all.
    late = threading.Event()

    def give_up() -> None:
        late.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    timer = threading.Timer(max(0.1, until - time.monotonic()), give_up)
    timer.daemon = True
    timer.start()
    # No second connection by itself: that one would not be judged.
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    conn.auto_open = 0
    try:
        conn.sock = sock = _tls(sock, host, pin) if https else sock
        conn.request(method, (u.path or "/") + (
            f"?{u.query}" if u.query else ""), body, {
                "Host": u.netloc, "User-Agent":
                f"smartdns-dashboard/{__version__}", "Connection": "close",
                **(headers or {})})
        res = conn.getresponse()
        got = Answer(res.status, {k.lower(): v for k, v in
                                  res.getheaders()}, res.read(most + 1))
        if late.is_set():
            raise TimeoutError
        return got
    except ssl.SSLCertVerificationError as exc:
        raise Failed(
            f"The certificate of {host} is not one that this server trusts "
            f"({exc.verify_message}). If it is the server's own certificate, "
            "give its SHA-256 fingerprint.",
            f"گواهی {host} از نظر این سرور معتبر نیست ({exc.verify_message}). "
            "اگر گواهی خود آن سرور است، اثر انگشت SHA-256 آن را بده."
        ) from None
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if late.is_set() or isinstance(exc, TimeoutError):
            raise Failed(f"{host} did not answer within {timeout:g} seconds.",
                         f"{host} در {i18n.fa(f'{timeout:g}')} ثانیه جواب نداد.") from None
        said = str(exc) or type(exc).__name__
        raise Failed(f"The connection to {host} failed: {said}",
                     f"ارتباط با {host} قطع شد: {said}") from None
    finally:
        timer.cancel()
        conn.close()
        sock.close()
