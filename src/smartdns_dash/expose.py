"""Where the dashboard listens, and who may connect.

One implementation, used by `reconfigure`, by the Settings panel and by the
installer. Plain HTTP on this machine only is the default; another address, a
list of who may connect, a trusted proxy and a certificate are each optional.

What is refused is what cannot work or would hurt the server: an address this
machine does not have, a port of the DNS stack, a typo in a list. The login,
its throttle and the cookie are the app's own and are not touched here.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess

from . import preflight, settings
from .config import LOOPBACK as THIS_MACHINE
from .config import Config, local_addresses
from .i18n import M, Msg
from .identity import UNIT
from .settings import Change

# What in [server] decides who can reach the dashboard, and how.
KEYS = ("bind", "port", "exposed", "allow_ips", "behind_proxy",
        "forwarded_allow_ips", "tls_cert", "tls_key")
LOOPBACK = "127.0.0.1"
EVERYWHERE = "0.0.0.0"
# An allow-list of half the internet is not an allow-list. Wide enough for
# 10.0.0.0/8, far too narrow for 0.0.0.0/0 or the /1 pair that equals it.
WIDEST_PREFIX = {4: 8, 6: 16}


class ExposeError(Exception):
    """Refused. The message is for the operator; nothing was changed.

    `msg` is for the Settings panel: in both languages, and without the
    command-line options.
    """

    def __init__(self, en: str, msg: Msg | None = None):
        super().__init__(en)
        self.msg: Msg = msg or M(en, en)


class TooWide(ExposeError):
    """`item` names nearly everybody."""

    def __init__(self, item: str, en: str, msg: Msg | None = None):
        super().__init__(en, msg)
        self.item = item


# ----------------------------------------------------------------------
# each value on its own
# ----------------------------------------------------------------------

def check_listen(addr: str) -> str:
    """Everywhere, loopback, or an address one of the interfaces has."""
    addr = addr.strip()
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        raise ExposeError(
            f"--listen: {addr!r} is not an IP address (IPv4). One address, or "
            "0.0.0.0 for all of them",
            M(f"{addr} is not an IP address (IPv4).",
              f"{addr} آدرس IP (IPv4) نیست.")) from None
    mine = local_addresses()
    if ip.is_unspecified or ip.is_loopback or addr in mine:
        return addr
    raise ExposeError(
        f"--listen: this machine has no address {addr}. It has "
        f"{', '.join(mine) or 'none'}. Is the VPN up?",
        M(f"This machine has no address {addr}. It has {', '.join(mine)}.",
          f"این ماشین آدرس {addr} را ندارد. آدرس‌هایش: {'، '.join(mine)}."))


def parse_allow_ips(raw: str, behind_proxy: bool = False) -> list[str]:
    """The dashboard's allow-list. Empty means everybody. Otherwise loopback
    is always in it: the list applies to every request, so without that a
    changed home address would lock the operator out of the SSH tunnel too.
    """
    out = parse_addresses(raw, behind_proxy)
    covered = any(ipaddress.ip_address(LOOPBACK) in ipaddress.ip_network(a)
                  for a in out)
    return out if covered or not out else [*out, LOOPBACK]


def parse_addresses(raw: str, behind_proxy: bool = False) -> list[str]:
    """Validate a list of addresses/CIDRs. Raises rather than skipping a typo:
    a silently dropped entry is a lockout or a hole, depending on the typo."""
    out: list[str] = []
    for item in re.split(r"[,\s]+", raw):
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ExposeError(
                f"--allow-ips: {item!r} is not an IP address or a CIDR range",
                M(f"{item} is not an IP address or a CIDR range.",
                  f"{item} آدرس IP یا محدودهٔ CIDR نیست.")) from None
        if net.version == 6 and not behind_proxy:
            raise ExposeError(
                f"--allow-ips: {item} is IPv6, but the dashboard listens on "
                "IPv4 only",
                M(f"{item} is IPv6, but the dashboard listens on IPv4 only.",
                  f"{item} یک آدرس IPv6 است، ولی داشبورد فقط روی IPv4 گوش "
                  "می‌دهد."))
        if net.prefixlen < WIDEST_PREFIX[net.version]:
            raise TooWide(
                item, f"--allow-ips: {item} is no restriction at all. Leave the "
                "list empty to let everybody reach the login page",
                M(f"{item} is no restriction at all. Leave the list empty to "
                  "let everybody reach the login page.",
                  f"{item} عملاً محدودیت نیست. اگر همه باید به صفحهٔ ورود "
                  "برسند، لیست را خالی بگذار."))
        text = (str(net.network_address) if net.prefixlen == net.max_prefixlen
                else str(net))
        if text not in out:
            out.append(text)
    return out


def check_proxy(raw: str) -> str:
    """The proxy's address. Nothing wider: whoever is in it can claim to be
    any client. Empty or `off` means there is none."""
    items = [x for x in re.split(r"[,\s]+", raw) if x]
    if items == ["off"]:
        return ""
    for item in items:
        try:
            ipaddress.ip_address(item)
        except ValueError:
            raise ExposeError(
                f"--trusted-proxy: {item!r} is not an IP address. Give the "
                "one the proxy connects from",
                M(f"Trusted proxy: {item} is not an IP address.",
                  f"پروکسی مورد اعتماد: {item} آدرس IP نیست.")) from None
    return ",".join(items)


def check_tls(raw: str) -> tuple[str, str]:
    """`CERT,KEY`, or `off`. The server would fail to start on a bad pair, so
    find out now."""
    if raw.strip() in ("", "off"):
        return "", ""
    cert, _, key = (x.strip() for x in raw.partition(","))
    if not key:
        raise ExposeError("--tls needs two files, CERT,KEY, or `off`. To make "
                          "them: smartdns-dashboard make-cert --write-config")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    except (OSError, ssl.SSLError) as exc:
        raise ExposeError(f"--tls: the certificate {cert} with key {key} "
                          f"cannot be used: {exc}") from None
    return os.path.abspath(cert), os.path.abspath(key)


# ----------------------------------------------------------------------
# all of it together
# ----------------------------------------------------------------------

def own_pid() -> int:
    """The running service, so its own listener is not mistaken for somebody
    else's when the port stays the same. 0 also if systemctl does not say,
    asked three times."""
    from .sources import sysinfo
    for _ in range(3):
        st = sysinfo.service_status(UNIT)
        if st["pid"] or st["active_state"] != "unknown":
            break
    return st["pid"]


def plan(cfg: Config, listen: str | None = None, port: int | None = None,
         allow_ips: str | None = None, trusted_proxy: str | None = None,
         tls: str | None = None, service_pid: int = 0
         ) -> tuple[list[Change], list[str]]:
    """The config edits that make it so, and warnings about the port. None
    leaves a value as it is. Raises ExposeError to refuse; writes nothing."""
    want: dict[str, str] = {}
    notes: list[str] = []
    bind, port = cfg.bind[0], cfg.port if port is None else port
    if listen not in (None, bind):
        want["bind"] = bind = check_listen(listen)
    if want or port != cfg.port:
        want["port"] = str(port)
        verdict = preflight.check_port(port, bind, ignore_pid=service_pid)
        if verdict["fatal"]:
            raise ExposeError(verdict["fatal"], M(
                verdict["fatal"], "این پورت قابل استفاده نیست: "
                + verdict["fatal"]))
        notes = verdict["warnings"]
    proxy = cfg.forwarded_allow_ips if cfg.behind_proxy else ""
    if trusted_proxy is not None and trusted_proxy != proxy:
        proxy = check_proxy(trusted_proxy)
        want["behind_proxy"] = "true" if proxy else "false"
        want["forwarded_allow_ips"] = proxy or LOOPBACK
    if allow_ips is not None:
        want["allow_ips"] = ", ".join(parse_allow_ips(allow_ips, bool(proxy)))
    if tls is not None:
        want["tls_cert"], want["tls_key"] = check_tls(tls)
    # What a hand-edited config has to say before it loads (config._validate).
    outside = bind not in THIS_MACHINE
    if "bind" in want or (outside and not proxy):
        want["exposed"] = "true" if outside else "false"
    return [("server", k, v) for k, v in want.items()
            if v != settings.current(cfg, "server", k)], notes


# ----------------------------------------------------------------------
# certificate
# ----------------------------------------------------------------------

def make_cert(cfg: Config, cert: str, key: str, days: int = 3650,
              cn: str | None = None) -> list[str]:
    """Write a self-signed pair. Returns the names it is valid for."""
    if shutil.which("openssl") is None:
        raise ExposeError("openssl not found (apt install openssl)")
    for path in {os.path.dirname(cert), os.path.dirname(key)}:
        os.makedirs(path, mode=0o700, exist_ok=True)
    cn = cn or socket.gethostname() or UNIT
    # SANs so browsers do not additionally complain about the name.
    sans = ["DNS:" + cn, "IP:" + LOOPBACK]
    sans += ["IP:" + a for a in [*local_addresses(), *cfg.bind_ips()]]
    if cfg.spoof_ip:
        sans.append("IP:" + cfg.spoof_ip)
    sans = list(dict.fromkeys(sans))
    proc = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-days", str(days), "-keyout", key, "-out", cert,
         "-subj", f"/CN={cn}",
         "-addext", "subjectAltName=" + ",".join(sans)],
        capture_output=True, text=True)
    if proc.returncode != 0:
        raise ExposeError("openssl could not create a certificate:\n"
                          + (proc.stdout or "") + (proc.stderr or ""))
    os.chmod(key, 0o600)
    os.chmod(cert, 0o644)
    return sans
