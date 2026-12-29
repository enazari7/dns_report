"""Our DNS answers, read off the network interface: passive, read-only.

Why the answers, and only those: one answer carries the client (its
destination), the question (name and type), the rcode and what was answered,
so the queries need not be seen at all. Nothing in dnsdist, unbound or
sniproxy is touched or configured, and nothing binds to a port: an AF_PACKET
socket reads copies of packets that are leaving the machine anyway.

One socket per interface, bound to it by name: the interfaces that carry
the addresses dnsdist answers on (interfaces.py finds them). The kernel does
the filtering (a classic BPF program, below): only outgoing UDP packets from
port 53, not on loopback, reach this process. dnsdist talking to unbound on
127.0.0.1 is left out. The packets
arrive through a TPACKET_V3 ring shared with the kernel, a block of many
packets at a time, without a system call per packet. Measured at about 0.25%
of a core per 1,000 queries a second.

Not seen: DNS over TCP, and a query that got no answer.

An interface may go down and come up again, or be deleted and made again
under the same name (a VLAN, a bond, a tunnel). The first is an error on the
socket, which has to be taken from it, and then goes on by itself. The second
is another interface to the kernel: the old socket hears nothing any more.
`follow` opens a new one, and leaves the others alone.

Every packet is hostile input: anybody can send us a query, and our answer
repeats its question. The parser bounds every offset, follows no
compression pointer in the question (there is none in a well-formed one),
and keeps at most 255 bytes of a name.
"""

from __future__ import annotations

import ctypes
import mmap
import select
import socket
import struct
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass

# -- the kernel's side -----------------------------------------------------

SOL_PACKET = 263
PACKET_RX_RING = 5
PACKET_STATISTICS = 6
PACKET_VERSION = 10
TPACKET_V3 = 2
SO_ATTACH_FILTER = 26
ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
TP_STATUS_USER = 1

# Ancillary loads of classic BPF.
SKF_AD_OFF = -0x1000
SKF_AD_PKTTYPE = 4
SKF_AD_IFINDEX = 8
SKF_AD_VLAN_TAG = 44
SKF_AD_VLAN_TAG_PRESENT = 48
SKF_LL_OFF = -0x200000      # from the start of the Ethernet header
ETH_P_VLAN = (0x8100, 0x88A8)

# Opcodes.
LD_W_ABS = 0x20
LD_H_ABS = 0x28
LD_B_ABS = 0x30
LD_H_IND = 0x48
LDX_B_MSH = 0xB1
ALU_AND_K = 0x54
JEQ_K = 0x15
JSET_K = 0x45
RET_K = 0x06

SNAP = 512                  # the question is at the start of the answer
BLOCK = 1 << 18             # 256 KB blocks
BLOCKS = 16                 # 4 MB in all
FRAME = 2048
# A block is handed over when it is full, or after this at the latest. So the
# ring holds BLOCKS of these: 8 s of answers at any rate that does not fill a
# block sooner (under some 2,000 a second). The reader waits longer than this
# for nothing, so an answer is read half a second after it came at the latest.
RETIRE_MS = 500


def _u32(n: int) -> int:
    return n & 0xFFFFFFFF


def _of_another(n: int, mac: str, ids: tuple[int, ...]) -> list:
    """Drops what another interface sent through this one: from the
    Ethernet address `mac`, if there is one, and with the VLAN `ids`, the
    outermost first; more tags may follow. The outermost tag is beside the
    packet, or, where the card cannot insert it, in its Ethernet header like
    the others. `n` makes the labels its own."""
    out, over = [], f"over{n}"
    if mac:
        raw = bytes.fromhex(mac.replace(":", ""))
        out += [(LD_W_ABS, _u32(SKF_LL_OFF + 6)),
                (JEQ_K, int.from_bytes(raw[:4], "big"), None, over),
                (LD_H_ABS, _u32(SKF_LL_OFF + 10)),
                (JEQ_K, int.from_bytes(raw[4:], "big"), None, over)]

    def inline(ids: tuple[int, ...], where: str) -> list:
        got = []
        for i, vlan in enumerate(ids):
            is_tag = f"{where}{n}.{i}"
            got += [(LD_H_ABS, _u32(SKF_LL_OFF + 12 + 4 * i)),
                    (JEQ_K, ETH_P_VLAN[0], is_tag, None),
                    (JEQ_K, ETH_P_VLAN[1], None, over),
                    is_tag,
                    (LD_H_ABS, _u32(SKF_LL_OFF + 14 + 4 * i)),
                    (ALU_AND_K, 0xFFF),
                    (JEQ_K, vlan, None, over)]
        return [*got, (RET_K, 0)]
    if not ids:
        return [*out, (RET_K, 0), over]
    return [*out,
            (LD_W_ABS, _u32(SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT)),
            (JEQ_K, 0, f"none{n}", None),
            (LD_W_ABS, _u32(SKF_AD_OFF + SKF_AD_VLAN_TAG)),
            (ALU_AND_K, 0xFFF),
            (JEQ_K, ids[0], None, over),
            *inline(ids[1:], "beside"),
            f"none{n}",
            *inline(ids, "inline"),
            over]


def bpf_program(loopback_index: int,
                others: tuple[tuple[str, tuple[int, ...]], ...] = ()
                ) -> list[tuple[int, int, int, int]]:
    """Outgoing UDP from port 53, IPv4 or IPv6, not on loopback. The packet
    as a SOCK_DGRAM socket sees it: starting at the IP header. IPv4
    fragments after the first are left out (they carry no UDP header).

    What leaves by the interface of a VLAN or a macvlan leaves by the one
    under it as well. `others`: how to know what was sent by those that have
    a capture of their own (interfaces.Way), so that an answer is not counted
    twice; what is tagged otherwise is kept."""
    return _assemble([
        *(x for n, (mac, ids) in enumerate(others)
          for x in _of_another(n, mac, ids)),
        (LD_W_ABS, _u32(SKF_AD_OFF + SKF_AD_PKTTYPE)),
        (JEQ_K, PACKET_OUTGOING, None, "drop"),
        (LD_W_ABS, _u32(SKF_AD_OFF + SKF_AD_IFINDEX)),
        (JEQ_K, loopback_index, "drop", None),
        (LD_B_ABS, 0),
        (ALU_AND_K, 0xF0),
        (JEQ_K, 0x40, "v4", None),
        (JEQ_K, 0x60, "v6", "drop"),
        "v4",
        (LD_B_ABS, 9),                          # protocol
        (JEQ_K, 17, None, "drop"),
        (LD_H_ABS, 6),                          # flags, fragment offset
        (JSET_K, 0x1FFF, "drop", None),
        (LDX_B_MSH, 0),                         # X = header length
        (LD_H_IND, 0),                          # source port
        (JEQ_K, 53, "accept", "drop"),
        "v6",
        (LD_B_ABS, 6),                          # next header
        (JEQ_K, 17, None, "drop"),
        (LD_H_ABS, 40),                         # source port
        (JEQ_K, 53, "accept", "drop"),
        "accept",
        (RET_K, SNAP),
        "drop",
        (RET_K, 0),
    ])


def _assemble(src: list) -> list[tuple[int, int, int, int]]:
    """Labels to offsets. A jump names its targets: a label, or None for
    the next instruction."""
    labels, at = {}, 0
    for item in src:
        if isinstance(item, str):
            labels[item] = at
        else:
            at += 1
    out: list[tuple[int, int, int, int]] = []
    for item in src:
        if isinstance(item, str):
            continue
        code, k, *jumps = item
        if code in (JEQ_K, JSET_K):
            here = len(out) + 1
            jt, jf = (0 if j is None else labels[j] - here for j in jumps)
            if not (0 <= jt < 256 and 0 <= jf < 256):
                raise ValueError("a BPF jump goes backwards or too far")
            out.append((code, jt, jf, k))
        else:
            out.append((code, 0, 0, k))
    return out


def run_bpf(prog: list[tuple[int, int, int, int]], packet: bytes,
            pkttype: int, ifindex: int, tag: int | None = None,
            ether: bytes = b"") -> int:
    """An interpreter of the few instructions above, for the tests: what
    the kernel would keep of `packet` (0: dropped). `tag`: its VLAN tag
    beside it; `ether`: its Ethernet header, with the tags in it."""
    beside = {
        SKF_AD_PKTTYPE: pkttype, SKF_AD_IFINDEX: ifindex,
        SKF_AD_VLAN_TAG: tag or 0, SKF_AD_VLAN_TAG_PRESENT: int(
            tag is not None)}
    beside = {_u32(SKF_AD_OFF + k): v for k, v in beside.items()}
    a = x = 0
    pc = 0
    while True:
        code, jt, jf, k = prog[pc]
        pc += 1
        if code == LD_W_ABS:
            if k in beside:
                a = beside[k]
            elif k >= _u32(SKF_LL_OFF):
                a = struct.unpack_from(">I", ether + packet,
                                       k - _u32(SKF_LL_OFF))[0]
            else:
                if k + 4 > len(packet):
                    return 0
                a = struct.unpack_from(">I", packet, k)[0]
        elif code == LD_H_ABS and k >= _u32(SKF_LL_OFF):
            a = struct.unpack_from(">H", ether + packet,
                                   k - _u32(SKF_LL_OFF))[0]
        elif code == LD_H_ABS:
            if k + 2 > len(packet):
                return 0
            a = struct.unpack_from(">H", packet, k)[0]
        elif code == LD_B_ABS:
            if k + 1 > len(packet):
                return 0
            a = packet[k]
        elif code == LD_H_IND:
            if x + k + 2 > len(packet):
                return 0
            a = struct.unpack_from(">H", packet, x + k)[0]
        elif code == LDX_B_MSH:
            if k + 1 > len(packet):
                return 0
            x = (packet[k] & 0xF) * 4
        elif code == ALU_AND_K:
            a &= k
        elif code == JEQ_K:
            pc += jt if a == k else jf
        elif code == JSET_K:
            pc += jt if a & k else jf
        elif code == RET_K:
            return k
        else:
            raise ValueError(f"opcode {code:#x}")


# -- one answer --------------------------------------------------------------

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
          16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS",
          255: "ANY"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
          4: "NOTIMP", 5: "REFUSED"}


@dataclass
class Answer:
    client: str          # where the answer went
    name: str            # the question, lower case, without the last dot
    qtype: int
    rcode: int
    ours: bool           # one of our addresses is in the answer
    size: int = 0        # bytes, also of what the ring did not keep


def parse_answer(pkt: bytes | memoryview, ours: frozenset[bytes]) -> Answer | None:
    """One outgoing DNS answer, starting at its IP header. None for anything
    that is not one, or not whole enough to read the question."""
    n = len(pkt)
    if n < 28:
        return None
    version = pkt[0] >> 4
    if version == 4:
        ihl = (pkt[0] & 0xF) * 4
        if ihl < 20 or pkt[9] != 17:
            return None
        client = socket.inet_ntop(socket.AF_INET, bytes(pkt[16:20]))
        d = ihl + 8
    elif version == 6:
        if n < 48 or pkt[6] != 17:
            return None
        client = socket.inet_ntop(socket.AF_INET6, bytes(pkt[24:40]))
        d = 48
    else:
        return None
    if d + 12 > n:
        return None
    flags = pkt[d + 2]
    if not flags & 0x80:                      # a query, not an answer
        return None
    if (pkt[d + 4] << 8 | pkt[d + 5]) != 1:  # exactly one question
        return None
    rcode = pkt[d + 3] & 0x0F
    labels: list[bytes] = []
    at, total = d + 12, 0
    while True:
        if at >= n:
            return None
        ln = pkt[at]
        if ln == 0:
            at += 1
            break
        if ln & 0xC0 or at + 1 + ln > n:      # no pointer in a question
            return None
        total += ln + 1
        if total > 255:
            return None
        labels.append(bytes(pkt[at + 1:at + 1 + ln]))
        at += 1 + ln
    if at + 4 > n:
        return None
    qtype = pkt[at] << 8 | pkt[at + 1]
    name = ".".join(escape_label(lb) for lb in labels)
    rest = bytes(pkt[at + 4:])
    return Answer(client, name, qtype, rcode,
                  any(o in rest for o in ours) if ours else False,
                  # The UDP header says how long it is, with itself.
                  (pkt[d - 4] << 8 | pkt[d - 3]) - 8)


# -- names -------------------------------------------------------------------

# What a hostname is made of. Anything else in a label a client sent - a tab,
# a newline, a comma, "=", a dot inside a label, a byte over 127 - is written
# as DNS writes it, \DDD, so that a name can never break a line of the
# archive or a cell of an export, and two different names stay different.
_SAFE = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-_*")


def escape_label(label: bytes) -> str:
    return "".join(chr(c) if c in _SAFE else f"\\{c:03d}"
                   for c in label.lower())


def safe_name(name: str) -> str:
    """A name from a text source (the SNI in an access log), made as safe as
    one read from a packet."""
    return ".".join(escape_label(p.encode("utf-8", "surrogateescape"))
                    for p in name.split("."))[:1024]


# -- the ring ----------------------------------------------------------------

def walk_block(ring: bytes | mmap.mmap | memoryview, base: int
               ) -> Iterator[tuple[int, memoryview]]:
    """(second, packet) for every packet in the TPACKET_V3 block at `base`;
    the packet starts at its IP header (a SOCK_DGRAM socket)."""
    num, first = struct.unpack_from("II", ring, base + 12)
    view = memoryview(ring)
    at = base + first
    for _ in range(num):
        nxt, sec, _nsec, snap, _len, _status, _mac, net = struct.unpack_from(
            "IIIIIIHH", ring, at)
        yield sec, view[at + net:at + net + snap]
        if not nxt:
            break
        at += nxt


class CaptureError(Exception):
    """The capture could not be opened: the message says on which interface
    and why, in the operating system's words."""

    where = None        # the interfaces.Choice it was opened with, if any
    away = False        # there is no such interface now, and that is all


def index_of(interface: str) -> int:
    """The kernel's number of an interface; 0: there is none."""
    try:
        return socket.if_nametoindex(interface)
    except OSError:
        return 0


# So many interfaces at once: each has a ring of 4 MB, and the service is
# allowed 512 MB in all. A wildcard address may lead to any number of them.
CARDS_MAX = 16
TOO_MANY = f"at most {CARDS_MAX} are recorded at the same time"


class _Ring:
    """One interface: its socket and the ring it shares with the kernel."""

    def __init__(self, interface: str, prog: list[tuple[int, int, int, int]]):
        # Which card the name is of, looked up before the bind: one that is
        # replaced in between is then seen to be another.
        self.index = index_of(interface)
        # Protocol 0: the socket receives nothing until it is bound, so not a
        # packet of another interface reaches the ring in between.
        s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
        try:
            # The filter before anything can arrive: attached before the
            # ring and before the bind.
            self.sock = s
            self.filter(prog)
            s.setsockopt(SOL_PACKET, PACKET_VERSION, TPACKET_V3)
            s.setsockopt(SOL_PACKET, PACKET_RX_RING, struct.pack(
                "IIIIIII", BLOCK, BLOCKS, FRAME, BLOCK * BLOCKS // FRAME,
                RETIRE_MS, 0, 0))
            self.ring = mmap.mmap(s.fileno(), BLOCK * BLOCKS)
            try:
                # By name: Python looks the name up (SIOCGIFINDEX) before it
                # binds, so an empty name is ENODEV, never "every interface".
                s.bind((interface, ETH_P_ALL))
            except BaseException:
                self.ring.close()
                raise
        except BaseException:
            s.close()
            raise
        self.interface = interface
        self.block = 0

    def filter(self, prog: list[tuple[int, int, int, int]]) -> None:
        """What the kernel keeps; also in place of the one before."""
        insns = ctypes.create_string_buffer(
            b"".join(struct.pack("HBBI", *i) for i in prog))
        self.sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack(
            "HL", len(prog), ctypes.addressof(insns)))
        self.prog = prog

    def is_there(self) -> bool:
        """Whether the name is still of the card this is bound to."""
        return self.index != 0 and index_of(self.interface) == self.index

    def close(self) -> None:
        try:
            self.ring.close()
        finally:
            self.sock.close()


class Capture:
    """One socket and ring per interface. Needs root (CAP_NET_RAW). `read`
    hands every answer of the blocks that are ready to
    `sink(second, Answer)`. Opening any of the interfaces fails: nothing is
    left open, and CaptureError says which one and why.

    `above`: {interface: {another one on it: how its packets are known}}, of
    those whose answers are to be read there alone (interfaces.Choice)."""

    def __init__(self, ours: frozenset[bytes], interfaces: list[str],
                 loopback: str = "lo",
                 above: dict[str, dict[str, tuple]] | None = None):
        if not interfaces:
            raise CaptureError("no interface to open the network capture on")
        self.ours = ours
        self.interfaces = list(interfaces)
        self._lo = index_of(loopback) or 1
        self.rings: list[_Ring] = []
        for name in self.interfaces:
            try:
                self.rings.append(_Ring(name, self._prog(
                    name, above, self.interfaces)))
            except OSError as exc:
                self.close()
                raise CaptureError(
                    f"cannot open the network capture on {name}: {exc}"
                ) from None
        self._poll = select.poll()
        for r in self.rings:
            self._poll.register(r.sock, select.POLLIN)
        self.packets = 0
        self.unreadable = 0
        # What the kernel counted for a socket that was closed since.
        self._gone = [0, 0]

    def _prog(self, name: str, above: dict[str, dict[str, tuple]] | None,
              open_on: list[str]) -> list[tuple[int, int, int, int]]:
        on = (above or {}).get(name, {})
        return bpf_program(self._lo, tuple(sorted(
            {way for other, way in on.items() if other in open_on})))

    def _drain(self, r: _Ring, sink: Callable[[int, Answer], None]) -> int:
        got = 0
        while True:
            base = r.block * BLOCK
            if not struct.unpack_from("I", r.ring, base + 8)[0] \
                    & TP_STATUS_USER:
                return got
            for sec, pkt in walk_block(r.ring, base):
                self.packets += 1
                a = parse_answer(pkt, self.ours)
                if a is None:
                    self.unreadable += 1
                else:
                    sink(sec, a)
                    got += 1
            struct.pack_into("I", r.ring, base + 8, 0)     # back to kernel
            r.block = (r.block + 1) % BLOCKS

    def read(self, sink: Callable[[int, Answer], None],
             wait_ms: int = 500) -> int:
        """Everything that is ready; waits up to `wait_ms` if nothing is.
        Returns, also with no traffic at all, after `wait_ms` at the most;
        after twice that when an interface goes down."""
        got = sum(self._drain(r, sink) for r in self.rings)
        if got:
            return got
        errors = [fd for fd, what in self._poll.poll(wait_ms)
                  if what & ~select.POLLIN]
        got = sum(self._drain(r, sink) for r in self.rings)
        if errors:
            # The interface went down, or away. Until the error is taken,
            # `poll` does not wait any more, for any of them.
            for r in self.rings:
                if r.sock.fileno() in errors:
                    r.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if not got:
                # Whatever it is: never round and round without a pause.
                time.sleep(wait_ms / 1000)
        return got

    def follow(self, interfaces: list[str],
               above: dict[str, dict[str, tuple]] | None,
               sink: Callable[[int, Answer], None]
               ) -> tuple[list[str], list[str], dict[str, str]]:
        """Capture on `interfaces` from now on. A socket whose card is still
        the same one stays as it is: nothing of it is lost or read twice.
        Returns (the cards that were replaced or are gone, those opened now,
        {those that cannot be opened: why}); never raises for a card."""
        stale = []
        for r in list(self.rings):
            there = r.is_there()
            if there and r.interface in interfaces:
                continue
            if not there:
                stale.append(r.interface)
            self._drain(r, sink)
            self._drop(r)
        opened, failed = [], {}
        have = {r.interface for r in self.rings}
        for name in interfaces:
            if name in have:
                continue
            if len(self.rings) >= CARDS_MAX:
                failed[name] = TOO_MANY
                continue
            try:
                r = _Ring(name, self._prog(name, None, []))
            except OSError as exc:
                failed[name] = str(exc)
                continue
            self.rings.append(r)
            self._poll.register(r.sock, select.POLLIN)
            opened.append(name)
        self.interfaces = [r.interface for r in self.rings]
        for r in self.rings:
            prog = self._prog(r.interface, above, self.interfaces)
            if prog != r.prog:
                try:
                    r.filter(prog)
                except OSError:
                    pass            # as it was; the next look tries again
        return stale, opened, failed

    def _drop(self, r: _Ring) -> None:
        """Close one of several; what the kernel counted for it stays."""
        try:
            seen, drops = self._count(r)
            self._gone[0] += seen
            self._gone[1] += drops
        except OSError:
            pass
        self._poll.unregister(r.sock)
        self.rings.remove(r)
        r.close()

    @staticmethod
    def _count(r: _Ring) -> tuple[int, int]:
        seen, drops, _ = struct.unpack("III", r.sock.getsockopt(
            SOL_PACKET, PACKET_STATISTICS, 12))
        return seen, drops

    def stats(self) -> dict:
        """The kernel's count since the last call: seen and dropped."""
        (seen, drops), self._gone = self._gone, [0, 0]
        for r in self.rings:
            a, b = self._count(r)
            seen += a
            drops += b
        return {"kernel_packets": seen, "kernel_drops": drops}

    def close(self) -> None:
        rings, self.rings = self.rings, []
        for r in rings:
            r.close()


def our_addresses(addresses: list[str]) -> frozenset[bytes]:
    """The answer bytes that mean "proxied": our addresses, packed."""
    out = set()
    for a in addresses:
        a = a.strip()
        for fam in (socket.AF_INET, socket.AF_INET6):
            try:
                out.add(socket.inet_pton(fam, a))
                break
            except OSError:
                continue
    return frozenset(out)
