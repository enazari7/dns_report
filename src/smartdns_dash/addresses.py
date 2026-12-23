"""Which addresses are this server's: the public one and its own.

On a DNAT topology the public address lives on the router, so no interface here
carries it. Two files on the server name it: smartdns.env, which the operator
maintains, and dnsdist.conf, which a generator wrote from it at some point. On
a cloned VM the second can still carry the first machine's address, so the env
file is asked first and a disagreement is reported rather than hidden.

Stdlib only: the installer imports this with the system Python.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
from dataclasses import dataclass, field

from .i18n import M, Msg

# The addresses dnsdist and sniproxy listen on, set next to the public one.
BIND_IPS_VAR = "SMARTDNS_BIND_IPS"

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_KNOWN_RESOLVERS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
                    "9.9.9.9", "149.112.112.112", "208.67.222.222"}
# Never reachable from the internet. `is_private` is not used for this: it
# also covers the documentation ranges, which labs and examples rely on.
_BEHIND_NAT = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "169.254.0.0/16")]


# ----------------------------------------------------------------------
# this machine's own addresses
# ----------------------------------------------------------------------

def local_addresses() -> list[str]:
    """Global-scope IPv4 addresses on this host, most-likely-primary first."""
    out: list[str] = []
    try:
        proc = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "scope", "global"],
            capture_output=True, text=True, timeout=5)
        for line in (proc.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 4:
                addr = parts[3].split("/")[0]
                if addr and addr not in out:
                    out.append(addr)
    except (OSError, subprocess.SubprocessError):
        pass
    if not out:
        # Fallback that needs no external command and sends no packets.
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("192.0.2.1", 9))  # TEST-NET-1, never routed
            out.append(s.getsockname()[0])
            s.close()
        except OSError:
            pass
    return out


def is_local(ip: str) -> bool:
    """Is this address one of this machine's, now? No process and no packet:
    only to an address of its own does the kernel go from that very one."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((ip, 9))
            return s.getsockname()[0] == ip
    except OSError:
        return False


def local_addresses_v6(path: str = "/proc/net/if_inet6") -> list[str]:
    """This host's IPv6 addresses other than loopback, link-local ones too.
    Read from a file of the kernel's: no process. [] without IPv6."""
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            words = [line.split()[0] for line in fh if line.strip()]
        found = [ipaddress.IPv6Address(int(w, 16)) for w in words]
    except (OSError, ValueError):
        return []
    return list(dict.fromkeys(str(ip) for ip in found if not ip.is_loopback))


def parse_bind_ips(raw: str | None) -> list[str]:
    """The concrete IPv4 addresses in SMARTDNS_BIND_IPS.

    Separators, quotes, brackets and a trailing :port are all tolerated.
    Wildcards and loopback are dropped: they are not an address anybody else
    can use to reach this server.
    """
    out: list[str] = []
    for item in re.split(r"[\s,;|]+", raw or ""):
        text = re.sub(r":\d+$", "", item.strip("\"'()[]{}"))
        ip = _ipv4(text)
        if ip and not (ip.is_loopback or ip.is_unspecified or ip.is_multicast) \
                and text not in out:
            out.append(text)
    return out


def _ipv4(text: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(text)
    except ValueError:
        return None


# ----------------------------------------------------------------------
# dnsdist.conf
# ----------------------------------------------------------------------

@dataclass
class DnsdistScan:
    """What dnsdist.conf says about the address listed names resolve to."""
    ip: str = ""
    how: str = ""                                   # spoof | inferred | ""
    targets: list[str] = field(default_factory=list)
    reads_env: bool = False         # takes the address from the environment
    includes: bool = False          # pulls in other files we do not read
    mentioned: set[str] = field(default_factory=set)    # every address in it


_LUA_COMMENT = re.compile(
    r"""--\[(=*)\[.*?\]\1\]                       # --[[ block ]]
      | --[^\n]*                                  # -- line
      | ("(?:\\.|[^"\\\n])*" | '(?:\\.|[^'\\\n])*')   # a string: keep it
    """, re.S | re.X)


def scan_dnsdist(path: str, env_var: str = "",
                 own: set[str] | None = None) -> DnsdistScan:
    """Read the spoof target out of the dnsdist config. Never executes it.

    Comments are removed first: a generator or an operator often leaves the
    previous address behind in one, and it must not be taken for the live one.
    """
    own = own or set()
    scan = DnsdistScan()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return scan
    text = _LUA_COMMENT.sub(lambda m: m.group(2) or " ", text)
    scan.mentioned = set(_IPV4.findall(text))
    scan.includes = bool(re.search(
        r"\b(?:dofile|loadfile|require|includeDirectory)\b", text))
    scan.reads_env = bool(env_var and re.search(
        r"getenv\s*\(\s*[\"']" + re.escape(env_var) + r"[\"']", text))

    # An explicit spoof directive is authoritative: whatever the generator
    # wrote there IS the answer, so only obviously-impossible addresses are
    # rejected. Being fussy here would break lab and documentation ranges.
    for m in re.finditer(r"[Ss]poof\w*\s*(?=\()", text):
        args = _with_variables(_call_args(text, m.end()), text)
        for addr in _IPV4.findall(args):
            if _explicit_ok(addr, own) and addr not in scan.targets:
                scan.targets.append(addr)
    if scan.targets:
        scan.ip, scan.how = scan.targets[0], "spoof"
        return scan
    if scan.reads_env:
        return scan

    # Fall back to any address that is neither loopback, nor an upstream
    # resolver, nor one of our own interfaces.
    counts: dict[str, int] = {}
    for addr in _IPV4.findall(text):
        if _usable_public(addr, own):
            counts[addr] = counts.get(addr, 0) + 1
    if counts:
        scan.ip = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        scan.how = "inferred"
    return scan


def _call_args(text: str, start: int) -> str:
    """The text between the parenthesis at `start` and its partner."""
    depth = 0
    for i in range(start, min(len(text), start + 4000)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    return ""


def _with_variables(args: str, text: str) -> str:
    """`args` plus what any variable named in it was assigned, so that
    `local ip = "..."` followed by SpoofAction(ip) is understood."""
    bare = re.sub(r"\"[^\"]*\"|'[^']*'", " ", args)
    found = [args]
    for name in dict.fromkeys(re.findall(r"[A-Za-z_]\w*", bare)):
        found += re.findall(
            rf"^\s*(?:local\s+)?{re.escape(name)}\s*=(?!=)(.*)$", text, re.M)
    return "\n".join(found)


def _explicit_ok(addr: str, own: set[str]) -> bool:
    """Accept an address named in a spoof directive unless it is meaningless
    there: loopback, unspecified, multicast, or one of our own interfaces
    (which would mean the client never leaves this host)."""
    ip = _ipv4(addr)
    # RFC1918 is legitimate on a purely internal deployment, so only addresses
    # that could never be a spoof target are rejected.
    return (ip is not None and addr not in own
            and not (ip.is_loopback or ip.is_unspecified or ip.is_multicast))


def _usable_public(addr: str, own: set[str]) -> bool:
    ip = _ipv4(addr)
    if ip is None or addr in _KNOWN_RESOLVERS or addr in own:
        return False
    return not (ip.is_loopback or ip.is_private or ip.is_multicast
                or ip.is_unspecified or ip.is_reserved or ip.is_link_local)


# ----------------------------------------------------------------------
# the public address
# ----------------------------------------------------------------------

@dataclass
class PublicIP:
    ip: str = ""
    source: str = "unknown"
    # Every address that was found, in the order they are trusted:
    # {"source", "ip", "used", "note"}.
    candidates: list[dict] = field(default_factory=list)
    # Things to fix that do not stop anything from working.
    notes: list[Msg] = field(default_factory=list)
    # The one of them about a `public_ip` that contradicts smartdns.env.
    pinned: Msg | None = None
    # dnsdist is configured to send clients somewhere else.
    mismatch: Msg | None = None


def resolve_public_ip(configured: str, env_path: str, env: dict[str, str],
                      env_var: str, dnsdist_conf: str,
                      interfaces: list[str]) -> PublicIP:
    """config, then smartdns.env, then dnsdist.conf, then the interfaces.

    A step that yields nothing falls through to the next; none of them can
    raise. Messages name variables and files, never what the env file holds
    other than the address itself. They give a file's name without its path:
    a leading slash ends up on the wrong side in a Persian sentence.
    """
    out = PublicIP()

    def candidate(ip: str, source: str, note: str = "", usable=True) -> None:
        used = usable and not out.ip
        if used:
            out.ip, out.source = ip, source
        out.candidates.append({"source": source, "ip": ip, "used": used,
                               "note": note})

    configured = (configured or "").strip()
    pinned = configured if configured.lower() not in ("", "auto") else ""
    if pinned:
        candidate(pinned, "config")

    env_name = os.path.basename(env_path) or "smartdns.env"
    env_ip = ""
    if env_var:
        raw = env.get(env_var, "").strip()
        ip = _ipv4(raw)
        if ip and not (ip.is_loopback or ip.is_unspecified
                       or ip.is_multicast):
            env_ip = raw
            candidate(env_ip, f"{env_name} ({env_var})")
        elif not pinned:
            out.notes.append(_env_problem(env_name, env_var, env))

    scan = scan_dnsdist(dnsdist_conf, env_var, set(interfaces))
    if scan.ip:
        candidate(scan.ip, f"{dnsdist_conf} ({scan.how})")

    for addr in interfaces:
        ip = _ipv4(addr)
        private = ip is None or any(ip in net for net in _BEHIND_NAT)
        candidate(addr, "interface", usable=not private,
                  note="private: not reachable from outside" if private else "")

    if env_ip and pinned and pinned != env_ip:
        out.pinned = M(
            f"[server] public_ip is pinned to {pinned}, but {env_var} in "
            f"{env_name} is {env_ip}. If this server was cloned or moved, set "
            "public_ip = auto.",
            f"مقدار [server] public_ip روی {pinned} ثابت شده، ولی {env_var} در "
            f"{env_name} برابر {env_ip} است. اگر این سرور کلون یا جابه‌جا شده، "
            "public_ip = auto بگذار.")
        out.notes.append(out.pinned)
    if env_ip and _disagrees(scan, env_ip):
        out.mismatch = _mismatch(env_ip, env_var, scan,
                                 os.path.basename(dnsdist_conf))
    return out


def _disagrees(scan: DnsdistScan, env_ip: str) -> bool:
    if scan.how == "spoof":
        return env_ip not in scan.targets
    # An inferred address is a guess, so it only counts when nothing suggests
    # that the right one is in use.
    return (scan.how == "inferred" and env_ip not in scan.mentioned
            and not scan.includes)


def _env_problem(path: str, var: str, env: dict[str, str]) -> Msg:
    if not env:
        return M(f"{path} cannot be read or is empty, so {var} is unknown and "
                 "the public address is taken from elsewhere.",
                 f"فایل {path} خوانده نمی‌شود یا خالی است، پس {var} معلوم نیست و "
                 "آدرس عمومی از جای دیگری گرفته می‌شود.")
    if var not in env:
        return M(f"{var} is not set in {path}; the public address is taken "
                 "from elsewhere.",
                 f"متغیر {var} در {path} تنظیم نشده؛ آدرس عمومی از جای دیگری "
                 "گرفته می‌شود.")
    return M(f"{var} in {path} is not a usable IPv4 address; the public "
             "address is taken from elsewhere.",
             f"مقدار {var} در {path} یک آدرس IPv4 قابل استفاده نیست؛ آدرس عمومی "
             "از جای دیگری گرفته می‌شود.")


def _mismatch(env_ip: str, var: str, scan: DnsdistScan, conf: str) -> Msg:
    if scan.how == "spoof":
        return M(
            f"{conf} sends clients to {scan.ip}, but {var} is {env_ip}. "
            "dnsdist may still be answering with another server's address. "
            "Regenerate the dnsdist config and restart dnsdist.",
            f"فایل {conf} کلاینت‌ها را به {scan.ip} می‌فرستد، ولی {var} برابر "
            f"{env_ip} است. شاید dnsdist هنوز آدرس یک سرور دیگر را جواب "
            "می‌دهد. کانفیگ dnsdist را بازتولید و dnsdist را ری‌استارت کن.")
    return M(
        f"{conf} mentions {scan.ip} and never {env_ip}, which is what {var} "
        "says. If that is the address clients are sent to, dnsdist is still "
        "using an old one.",
        f"در {conf} آدرس {scan.ip} آمده و خبری از {env_ip}، یعنی مقدار {var}، "
        "نیست. اگر کلاینت‌ها به آن آدرس فرستاده می‌شوند، dnsdist هنوز آدرس "
        "قدیمی را به کار می‌برد.")
