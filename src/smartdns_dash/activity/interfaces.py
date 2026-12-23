"""Which network interfaces carry our DNS answers.

Found, not assumed: from the addresses dnsdist actually answers on, the
sockets listening on UDP port 53 (/proc/net/udp and udp6), or, when none is
there to see (dnsdist is stopped), the ones smartdns.env says it listens on
(SMARTDNS_BIND_IPS). Each address leads to the interface that carries it; a
wildcard to every interface that has an address of that kind (0.0.0.0:
IPv4; ::, any), loopback aside. `[activity] interfaces` in the config file overrides all of it: for a
server whose answers leave by another interface than the one holding the
address (policy routing, two NICs).

What leaves by the interface of a VLAN or a macvlan leaves by the one it is
on as well, and by the one that one is on. When several of them are found,
`above` tells the capture how to know the answers of the others, which are
read there. Interfaces named in the config are taken as they are.

Read-only: it reads /proc and runs `ip -o addr show` and `ip link show`,
nothing else.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
from dataclasses import dataclass, field, replace

DNS_PORT = 53
WILDCARD = {"0.0.0.0", "::"}
UDP_TABLES = ("/proc/net/udp", "/proc/net/udp6")

FROM_CONFIG = "config"
FROM_SOCKETS = "sockets"
FROM_ENV = "env"


# The packets of an interface as the one under it sends them: from this
# Ethernet address ("": any), with these VLAN ids, the outermost first.
Way = tuple[str, tuple[int, ...]]


@dataclass
class Choice:
    """Where to capture, and why there."""
    interfaces: list[str] = field(default_factory=list)
    source: str = ""                    # config | sockets | env
    addresses: list[str] = field(default_factory=list)
    unmatched: list[str] = field(default_factory=list)
    error: str = ""
    # {interface: {another one on it: how what it sends is known there}}.
    above: dict[str, dict[str, Way]] = field(default_factory=dict)
    # Those that are not captured on for now: why (collector.open_capture).
    missing: dict[str, str] = field(default_factory=dict)

    def matched(self) -> list[str]:
        """The addresses that are recorded."""
        return [a for a in self.addresses if a not in self.unmatched]

    def why(self) -> str:
        if self.source == FROM_CONFIG:
            return "set in [activity] interfaces"
        what = ("the addresses dnsdist listens on" if self.source ==
                FROM_SOCKETS else "SMARTDNS_BIND_IPS")
        return (f"found from {what}: {', '.join(self.matched())}"
                + (f"; on no interface now: {', '.join(self.unmatched)}"
                   if self.unmatched else ""))

    def as_dict(self) -> dict:
        return {"interfaces": self.interfaces, "source": self.source,
                "addresses": self.addresses, "unmatched": self.unmatched}


def _loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr.split("%")[0]).is_loopback
    except ValueError:
        return False


def _decode(hexaddr: str) -> str:
    """An address as /proc/net/udp writes it: 32-bit words in the host's
    byte order."""
    raw = bytes.fromhex(hexaddr)
    if sys.byteorder == "little":
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return str(ipaddress.ip_address(raw))


def parse_udp_table(text: str, port: int = DNS_PORT) -> list[str]:
    """The local addresses of the sockets bound to `port` in one
    /proc/net/udp{,6} table."""
    out = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 2 or ":" not in parts[1]:
            continue
        addr, _, p = parts[1].rpartition(":")
        try:
            if int(p, 16) != port:
                continue
            out.append(_decode(addr))
        except ValueError:
            continue
    return out


def listening(port: int = DNS_PORT, tables=UDP_TABLES) -> list[str]:
    """Every address something answers UDP `port` on, loopback included."""
    out: list[str] = []
    for path in tables:
        try:
            with open(path, encoding="ascii", errors="replace") as fh:
                out += parse_udp_table(fh.read(), port)
        except OSError:
            continue
    return sorted(set(out), key=out.index)


def parse_ip_addr(text: str) -> dict[str, list[str]]:
    """`ip -o addr show` as {interface: [address, ...]}. Secondary addresses
    are lines of their own; "veth0@if4" is the interface veth0."""
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[2] not in ("inet", "inet6"):
            continue
        name = parts[1].rstrip(":").split("@")[0]
        out.setdefault(name, []).append(parts[3].split("/")[0])
    return out


@dataclass(frozen=True)
class Link:
    kind: str = ""              # vlan | macvlan | another word of the kernel's
    under: str = ""             # the interface it is on
    vlan: int = 0
    mac: str = ""
    up: bool = False


def parse_links(text: str) -> dict[str, Link]:
    """`ip -d -j link show`."""
    out = {}
    try:
        for e in json.loads(text):
            info = e.get("linkinfo") or {}
            out[e["ifname"]] = Link(
                info.get("info_kind") or "", e.get("link") or "",
                int((info.get("info_data") or {}).get("id") or 0),
                e.get("address") or "", "UP" in (e.get("flags") or []))
    except (ValueError, TypeError, KeyError, AttributeError):
        return {}
    return out


def links() -> dict[str, Link]:
    """Empty when `ip` does not say: then nothing is known to be on
    another one."""
    try:
        got = subprocess.run(["ip", "-d", "-j", "link", "show"],
                             capture_output=True, text=True, timeout=10,
                             check=False)
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_links(got.stdout) if got.returncode == 0 else {}


def ways(names: list[str], have: dict[str, Link]
         ) -> dict[str, dict[str, Way]]:
    """Of `names`, those that are on another one of them, however many are
    in between. A macvlan has an Ethernet address of its own (but one that
    took over that of the interface under it cannot be told from it)."""
    out: dict[str, dict[str, Way]] = {}
    for name in names:
        at, ids, other = name, (), False
        for _ in range(8):              # the kernel's own bound
            link = have.get(at)
            if link is None or link.under not in have \
                    or link.kind not in ("vlan", "macvlan"):
                break
            if link.kind == "vlan":
                ids = (link.vlan, *ids)
            else:
                other = True
            at = link.under
            mac = have[name].mac if other else ""
            if at in names and (ids or mac and mac != have[at].mac):
                out.setdefault(at, {})[name] = (
                    mac if mac != have[at].mac else "", ids)
    return out


def interface_addresses() -> dict[str, list[str]]:
    try:
        got = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True,
                             text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"could not list the interfaces' addresses "
                           f"(ip -o addr show: {exc})") from None
    if got.returncode:
        raise RuntimeError("could not list the interfaces' addresses "
                           f"(ip -o addr show: {got.stderr.strip()[:200]})")
    return parse_ip_addr(got.stdout)


def choose(override: list[str], listening_on: list[str], bind_ips: list[str],
           ifaddrs: dict[str, list[str]]) -> Choice:
    """The decision, without looking at the machine (the tests call it)."""
    if override:
        return Choice(list(override), FROM_CONFIG)
    addrs = [a for a in listening_on if not _loopback(a)]
    source = FROM_SOCKETS
    if not addrs:
        addrs = [a for a in bind_ips if a and not _loopback(a)]
        source = FROM_ENV
    if not addrs:
        return Choice(error=(
            "nothing but loopback answers DNS on this server (no socket on "
            "UDP port 53 outside 127.0.0.0/8 and ::1, and SMARTDNS_BIND_IPS "
            "is empty), so there is no interface to record; name it in "
            "[activity] interfaces"))
    holders: dict[str, str] = {}
    for name, have in ifaddrs.items():
        for a in have:
            holders.setdefault(a, name)
    # An address on lo that is not 127.x (a local resolver's) is loopback too.
    addrs = [a for a in addrs if holders.get(a) != "lo"]
    if not addrs:
        return Choice(source=source, error=(
            "nothing but loopback answers DNS on this server, so there is "
            "no interface to record; name it in [activity] interfaces"))
    chosen: list[str] = []
    unmatched: list[str] = []
    for a in addrs:
        if a in WILDCARD:
            # 0.0.0.0 answers IPv4 only; :: both, where IPv6 sockets also
            # take IPv4 (the Linux default).
            found = [n for n, have in ifaddrs.items()
                     if n != "lo" and any(
                         not _loopback(x) and (a == "::" or ":" not in x)
                         for x in have)]
        else:
            found = [holders[a]] if a in holders else []
        if not found:
            unmatched.append(a)
        chosen += [n for n in found if n not in chosen and n != "lo"]
    if not chosen:
        return Choice([], source, addrs, unmatched, error=(
            f"no interface of this server carries the addresses dnsdist "
            f"answers on ({', '.join(addrs)}); name the interface in "
            "[activity] interfaces"))
    return Choice(chosen, source, addrs, unmatched)


def find(cfg) -> Choice:
    """Where to capture on this machine, now."""
    if cfg.activity_interfaces:
        return choose(cfg.activity_interfaces, [], [], {})
    try:
        ifaddrs = interface_addresses()
    except RuntimeError as exc:
        return Choice(error=str(exc))
    found = choose([], listening(), cfg.bind_ips(), ifaddrs)
    # Nothing is on another one where there is only one.
    return replace(found, above=ways(found.interfaces, links())) \
        if len(found.interfaces) > 1 else found


def is_there(cfg) -> bool:
    """Whether one of the interfaces to capture on is there, and up."""
    choice = find(cfg)
    have = links()
    return not choice.error and any(
        n in have and have[n].up for n in choice.interfaces)
