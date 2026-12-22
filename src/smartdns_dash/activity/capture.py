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


def bpf_program(loopback_index: int) -> list[tuple[int, int, int, int]]:
    """Outgoing UDP from port 53, IPv4 or IPv6, not on loopback. The packet
    as a SOCK_DGRAM socket sees it: starting at the IP header. IPv4
    fragments after the first are left out (they carry no UDP header)."""
    return _assemble([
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
            pkttype: int, ifindex: int) -> int:
    """An interpreter of the few instructions above, for the tests: what
    the kernel would keep of `packet` (0: dropped)."""
    a = x = 0
    pc = 0
    while True:
        code, jt, jf, k = prog[pc]
        pc += 1
        if code == LD_W_ABS:
            if k == _u32(SKF_AD_OFF + SKF_AD_PKTTYPE):
                a = pkttype
            elif k == _u32(SKF_AD_OFF + SKF_AD_IFINDEX):
                a = ifindex
            else:
                if k + 4 > len(packet):
                    return 0
                a = struct.unpack_from(">I", packet, k)[0]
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
                  any(o in rest for o in ours) if ours else False)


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


class _Ring:
    """One interface: its socket and the ring it shares with the kernel."""

    def __init__(self, interface: str, prog: ctypes.Array, count: int):
        # Protocol 0: the socket receives nothing until it is bound, so not a
        # packet of another interface reaches the ring in between.
        s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
        try:
            # The filter before anything can arrive: attached before the
            # ring and before the bind.
            s.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack(
                "HL", count, ctypes.addressof(prog)))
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
        self.sock = s
        self.block = 0

    def close(self) -> None:
        try:
            self.ring.close()
        finally:
            self.sock.close()


class Capture:
    """One socket and ring per interface. Needs root (CAP_NET_RAW). `read`
    hands every answer of the blocks that are ready to
    `sink(second, Answer)`. Opening any of the interfaces fails: nothing is
    left open, and CaptureError says which one and why."""

    def __init__(self, ours: frozenset[bytes], interfaces: list[str],
                 loopback: str = "lo"):
        if not interfaces:
            raise CaptureError("no interface to open the network capture on")
        self.ours = ours
        self.interfaces = list(interfaces)
        try:
            lo = socket.if_nametoindex(loopback)
        except OSError:
            lo = 1
        prog = bpf_program(lo)
        insns = b"".join(struct.pack("HBBI", *i) for i in prog)
        self._prog = ctypes.create_string_buffer(insns)
        self.rings: list[_Ring] = []
        for name in self.interfaces:
            try:
                self.rings.append(_Ring(name, self._prog, len(prog)))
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
        Returns, also with no traffic at all, after `wait_ms` at the most."""
        got = sum(self._drain(r, sink) for r in self.rings)
        if got:
            return got
        self._poll.poll(wait_ms)
        return sum(self._drain(r, sink) for r in self.rings)

    def stats(self) -> dict:
        """The kernel's count since the last call: seen and dropped."""
        seen = drops = 0
        for r in self.rings:
            a, b, _ = struct.unpack("III", r.sock.getsockopt(
                SOL_PACKET, PACKET_STATISTICS, 12))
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
