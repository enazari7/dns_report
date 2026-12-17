"""Opening the dashboard to the outside without a reverse proxy, and closing it.

One implementation, used by `reconfigure --expose` and, through it, by the
installer. The dashboard runs as root, so "reachable from outside" is only ever
set up as a whole: a safe port, HTTPS, and a list of who may connect. If any of
those is missing this refuses and changes nothing.

The login, its throttle and the Secure cookie are the app's own and are not
touched here.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import ssl
import subprocess

from . import preflight
from .config import Config, local_addresses
from .i18n import M, Msg
from .identity import UNIT

LOOPBACK = "127.0.0.1"
# An allow-list of half the internet is not an allow-list. Wide enough for
# 10.0.0.0/8, far too narrow for 0.0.0.0/0 or the /1 pair that equals it.
WIDEST_PREFIX = 8

Change = tuple[str, str, str]           # (section, key, value)

BEHIND_PROXY = M(
    "This server is set up for a reverse proxy (behind_proxy = true). Who can "
    "reach it from outside is decided there.",
    "این سرور پشت یک reverse proxy تنظیم شده (behind_proxy = true). این‌که چه "
    "کسی از بیرون به آن برسد، همان‌جا تعیین می‌شود.")


class ExposeError(Exception):
    """Refused. The message is for the operator; nothing was changed.

    `msg` is for the Settings panel: in both languages, and without the
    command-line options.
    """

    def __init__(self, en: str, msg: Msg | None = None):
        super().__init__(en)
        self.msg: Msg = msg or M(en, en)


# ----------------------------------------------------------------------
# who may connect
# ----------------------------------------------------------------------

def parse_allow_ips(raw: str | None) -> list[str]:
    """Validate a list of addresses/CIDRs. Raises rather than skipping a typo:
    a silently dropped entry is a lockout or a hole, depending on the typo."""
    items = [x for x in re.split(r"[,\s]+", raw or "") if x]
    if not items:
        raise ExposeError(
            "--expose needs --allow-ips. This app runs as root; a password "
            "alone must not be all that stands between it and the internet.\n"
            "  Give the addresses you connect from, e.g. "
            "--allow-ips 203.0.113.0/24,198.51.100.7",
            M("List the addresses you connect from first. A password alone "
              "must not be all that stands between this app and the internet.",
              "اول آدرس‌هایی را که از آن‌ها وصل می‌شوی وارد کن. رمز نباید تنها "
              "مانع بین این برنامه و اینترنت باشد."))
    out: list[str] = []
    for item in items:
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            raise ExposeError(
                f"--allow-ips: {item!r} is not an IP address or a CIDR range",
                M(f"{item} is not an IP address or a CIDR range.",
                  f"{item} آدرس IP یا محدوده‌ی CIDR نیست.")) from None
        if net.version != 4:
            raise ExposeError(
                f"--allow-ips: {item} is IPv6, but the dashboard listens on "
                "IPv4 only",
                M(f"{item} is IPv6, but the dashboard listens on IPv4 only.",
                  f"{item} یک آدرس IPv6 است، ولی داشبورد فقط روی IPv4 گوش "
                  "می‌دهد."))
        if net.prefixlen < WIDEST_PREFIX:
            raise ExposeError(
                f"--allow-ips: {item} covers {net.num_addresses:,} addresses. "
                "That is no restriction at all; list the networks you really "
                "connect from",
                M(f"{item} covers {net.num_addresses:,} addresses. That is no "
                  "restriction at all; list the networks you really connect "
                  "from.",
                  f"{item} شامل {net.num_addresses:,} آدرس است. این عملاً "
                  "محدودیت نیست؛ شبکه‌هایی را بنویس که واقعاً از آن‌ها وصل "
                  "می‌شوی."))
        text = str(net.network_address) if net.prefixlen == 32 else str(net)
        if text not in out:
            out.append(text)
    return out


def with_loopback(allow: list[str]) -> list[str]:
    """Keep the SSH tunnel working. The allow-list applies to every request,
    so without this a changed home address would lock the operator out of both
    ways in. Reaching loopback already takes a login on this machine."""
    covered = any(ipaddress.ip_address(LOOPBACK)
                  in ipaddress.ip_network(a, strict=False) for a in allow)
    return allow if covered else [*allow, LOOPBACK]


# ----------------------------------------------------------------------
# certificate
# ----------------------------------------------------------------------

def default_cert_paths(cfg: Config) -> tuple[str, str]:
    """Next to the config file, which is root-only."""
    d = os.path.dirname(os.path.abspath(cfg.path))
    return os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")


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


def _check_cert(cert: str, key: str) -> None:
    """The server would fail to start on a bad pair, so find out now."""
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(cert, key)
    except (OSError, ssl.SSLError) as exc:
        raise ExposeError(f"the certificate {cert} with key {key} cannot be "
                          f"used: {exc}") from None


# ----------------------------------------------------------------------
# on and off
# ----------------------------------------------------------------------

def own_pid() -> int:
    """The running service, so its own listener is not mistaken for somebody
    else's when the port stays the same."""
    from .sources import sysinfo
    return sysinfo.service_status(UNIT)["pid"]


def turn_on(cfg: Config, port: int, allow_ips: str | None,
            service_pid: int = 0,
            preview: bool = False) -> tuple[list[Change], list[Msg | str]]:
    """Returns (config changes, notes). Raises ExposeError to refuse.

    Creates the certificate if one is needed; otherwise touches nothing. A
    preview does not even do that.
    """
    allow = with_loopback(parse_allow_ips(allow_ips))
    if cfg.behind_proxy:
        raise ExposeError(
            "this server is set up for a reverse proxy (behind_proxy = true). "
            "--expose is for a server without one: pick one way in.\n"
            "  To switch, first run: reconfigure --behind-proxy false",
            BEHIND_PROXY)
    verdict = preflight.check_port(port, "0.0.0.0", ignore_pid=service_pid)
    if verdict["fatal"]:
        raise ExposeError(verdict["fatal"], M(
            verdict["fatal"], "این پورت قابل استفاده نیست: "
            + verdict["fatal"]))
    notes: list[Msg | str] = list(verdict["warnings"])

    cert, key = cfg.tls_cert, cfg.tls_key
    if not cfg.serving_https:
        cert, key = default_cert_paths(cfg)
        if os.path.exists(cert) and os.path.exists(key):
            notes.append(M(f"using the existing certificate {cert}",
                           f"از گواهی موجود {cert} استفاده می‌شود"))
        elif os.path.exists(cert) or os.path.exists(key):
            raise ExposeError(f"only one of {cert} and {key} exists; restore "
                              "the other or remove it")
        elif preview:
            notes.append(M("a self-signed certificate will be created; the "
                           "browser will warn about it once",
                           "یک گواهی self-signed ساخته می‌شود؛ مرورگر یک بار "
                           "درباره‌اش هشدار می‌دهد"))
        else:
            make_cert(cfg, cert, key)
            notes.append(f"created a self-signed certificate {cert}; the "
                         "browser will warn about it once")
    if not preview or os.path.exists(cert):
        _check_cert(cert, key)
    return [
        ("server", "bind", "0.0.0.0"),
        ("server", "port", str(port)),
        ("server", "exposed", "true"),
        ("server", "allow_ips", ", ".join(allow)),
        ("server", "tls_cert", cert),
        ("server", "tls_key", key),
    ], notes


def turn_off(cfg: Config) -> tuple[list[Change], list[Msg | str]]:
    """Back to loopback and the SSH tunnel. The port stays as it is."""
    if cfg.behind_proxy:
        raise ExposeError("this server is set up for a reverse proxy "
                          "(behind_proxy = true), which --expose does not "
                          "manage. Nothing to turn off.", BEHIND_PROXY)
    changes = [("server", "bind", LOOPBACK), ("server", "exposed", "false")]
    notes: list[Msg | str] = []
    if cfg.allow_ips:
        # Kept, so that a later hand edit of `bind` is not wide open.
        changes.append(("server", "allow_ips",
                        ", ".join(with_loopback(cfg.allow_ips))))
    if (cfg.tls_cert, cfg.tls_key) == default_cert_paths(cfg):
        changes += [("server", "tls_cert", ""), ("server", "tls_key", "")]
        notes.append(M("plain http again, inside the SSH tunnel. The "
                       "certificate files stay for next time",
                       "دوباره http ساده، داخل تونل SSH. فایل‌های گواهی برای "
                       "دفعه‌ی بعد می‌مانند"))
    return changes, notes


def reminder(cfg: Config) -> str:
    """What is left to do outside this machine."""
    public = cfg.spoof_ip or "<public-ip>"
    admins = [a for a in cfg.allow_ips if a != LOOPBACK]
    lists = "\n".join(
        f"    /ip firewall address-list add list=DashAdmins address={a}"
        for a in admins)
    return f"""\
The router still has to let it through. On the MikroTik, port {cfg.port} needs a
DNAT rule and a filter rule, limited to the same addresses:

{lists}
    /ip firewall nat add chain=dstnat action=dst-nat protocol=tcp \\
        dst-address={public} dst-port={cfg.port} src-address-list=DashAdmins \\
        to-addresses={cfg.resolved_local_ip} to-ports={cfg.port} comment="smartdns dashboard"
    /ip firewall filter add chain=forward action=accept protocol=tcp \\
        dst-address={cfg.resolved_local_ip} dst-port={cfg.port} \\
        src-address-list=DashAdmins comment="dashboard allow"

The accept rule must sit above any drop rule. Then open:
    https://{public}:{cfg.port}{cfg.root_path}/"""
