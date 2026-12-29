"""sniproxy access-log parsing and rotation-safe tailing.

Reference line (from the project brief):

    2026-08-02 15:17:14 198.51.100.20:39460 -> 192.0.2.46:443 -> \
203.0.113.156:443 [sg.msdkfaas.com] 4363/4363 bytes tx 1628/1628 bytes rx \
0.751 seconds

Two things about this format that bite:

* The origin can be the literal string ``NONE`` when sniproxy could not
  resolve or connect. That is a routing failure and the UI flags it.
* The SNI can be empty (``[]``) when the client sent none. sniproxy cannot
  route those, so they are flagged too.

Byte direction: per the brief, ``tx`` is origin -> client and ``rx`` is
client -> origin. This module keeps the raw field names and exposes them as
``bytes_tx`` / ``bytes_rx`` plus the explicit aliases ``from_origin`` /
``to_origin`` so the UI never has to guess. If ``ss -ti`` ever proves the
opposite, flip ``TX_IS_FROM_ORIGIN`` below and nothing else changes.
"""

from __future__ import annotations

import collections
import contextlib
import errno
import gzip
import hashlib
import os
import re
import secrets
import stat
import time
import zlib
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime

TX_IS_FROM_ORIGIN = True

# Where the dashboard's own tests of the games come from (gametests.py): an
# address that only this machine can use, and that nothing else does. Their
# lines are nobody's traffic and are dropped as they are read.
TEST_CLIENT = "127.71.84.1"
# A proxy that listens on [::] writes it in the IPv6 form.
TEST_CLIENTS = frozenset((TEST_CLIENT, "::ffff:" + TEST_CLIENT))
# {port it came from: did the proxy connect to the destination?}
tested: collections.OrderedDict[int, bool] = collections.OrderedDict()


def _of_a_test(rec: dict) -> bool:
    if rec.get("client_ip") not in TEST_CLIENTS:
        return False
    tested[rec["client_port"]] = not rec["origin_failed"]
    while len(tested) > 50:
        with contextlib.suppress(KeyError):
            tested.popitem(last=False)
    return True

# The byte fields appear as "4363/4363" (written/total). Accept a bare number
# too, in case a build emits only one value.
_NUM = r"(?:\d+(?:/\d+)?)"

LINE_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<client>\S+)\s+->\s+"
    r"(?P<listener>\S+)\s+->\s+"
    r"(?P<origin>\S+)\s+"
    r"\[(?P<sni>[^\]]*)\]\s+"
    r"(?P<tx>" + _NUM + r")\s+bytes\s+tx\s+"
    r"(?P<rx>" + _NUM + r")\s+bytes\s+rx\s+"
    r"(?P<dur>[\d.]+)\s+seconds\s*$"
)


def _split_hostport(s: str) -> tuple[str, int | None]:
    """Split ``ip:port``. Handles bracketed IPv6 and the literal NONE."""
    if not s or s.upper() == "NONE":
        return ("NONE", None)
    if s.startswith("["):
        host, _, rest = s.partition("]")
        host = host[1:]
        port = rest.lstrip(":")
        return (host, int(port) if port.isdigit() else None)
    host, _, port = s.rpartition(":")
    if not host:  # no colon at all
        return (s, None)
    return (host, int(port) if port.isdigit() else None)


def _both_nums(field: str) -> tuple[int, int]:
    parts = field.split("/", 1)
    a = int(parts[0]) if parts[0].isdigit() else 0
    b = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else a
    return a, b


def parse_line(line: str, source: str = "") -> dict | None:
    """Parse one access-log line. Returns None for anything unrecognised."""
    line = line.strip()
    if not line:
        return None
    m = LINE_RE.match(line)
    if not m:
        return None
    g = m.groupdict()

    client_ip, client_port = _split_hostport(g["client"])
    listener_ip, listener_port = _split_hostport(g["listener"])
    origin_ip, origin_port = _split_hostport(g["origin"])

    tx_a, tx_b = _both_nums(g["tx"])
    rx_a, rx_b = _both_nums(g["rx"])

    # sniproxy writes local time without a zone. Treat it as local time.
    try:
        naive = datetime.strptime(g["date"] + " " + g["time"], "%Y-%m-%d %H:%M:%S")
        ts = naive.timestamp()
    except ValueError:
        ts = time.time()

    sni = g["sni"].strip().lower().rstrip(".")
    origin_failed = origin_ip == "NONE"

    rec = {
        "source": source,
        "ts": ts,
        "time": g["time"],
        "date": g["date"],
        "client_ip": client_ip,
        "client_port": client_port,
        "listener_ip": listener_ip,
        "listener_port": listener_port,
        "origin_ip": origin_ip,
        "origin_port": origin_port,
        "sni": sni,
        "bytes_tx": tx_a,
        "bytes_tx_total": tx_b,
        "bytes_rx": rx_a,
        "bytes_rx_total": rx_b,
        "duration": float(g["dur"]),
        "origin_failed": origin_failed,
        "no_sni": sni == "",
        "truncated": (tx_a != tx_b) or (rx_a != rx_b),
        "raw": line,
    }
    # Explicit direction aliases so the UI is never ambiguous.
    if TX_IS_FROM_ORIGIN:
        rec["from_origin"] = tx_a
        rec["to_origin"] = rx_a
    else:
        rec["from_origin"] = rx_a
        rec["to_origin"] = tx_a
    # Browsers open connections in advance, and some they never use: no name
    # came and not a byte. The line has two numbers each way, what went on and
    # what came in; a client that sent something without a name has only the
    # second. Such a line comes when the connection ends, which is hours later
    # where the device is gone and the kernel finds that out.
    rec["unused"] = rec["no_sni"] and not (tx_a or tx_b or rx_a or rx_b)
    rec["problem"] = (origin_failed or rec["no_sni"]) and not rec["unused"]
    return rec


MAX_LINE = 8192
HEAD_BYTES = 256
# The last bytes before a position are remembered too (their hash). After a
# power cut a log may come back shorter than it was read, and grow over it.
TAIL_BYTES = 128
# So many zeroes at the beginning are looked past, no more.
ZEROES_MAX = 4 << 20
# A copy of a truncated log that logrotate has compressed already is read
# for its last lines, up to this size.
GZ_MAX_BYTES = 8 << 20
# How far back a log that was cut short is looked through for a clock that
# was behind: some minutes of a busy one.
CLOCK_LOOK = 4 << 20
# How much of what was written while nobody read is read afterwards, of each
# log: at most so many hours up to its last line, and so many bytes.
BACK_MAX_S = 86400
BACK_MAX_BYTES = 1 << 30
# A file nobody has seen yet is newer than what was read if its first line
# is not older than the last one read, by more than this.
BACK_SLACK_S = 60
# What logrotate adds to a name: .1, -20261223, -2026122314. Not .gz.
_ROTATED = re.compile(r"[.-][0-9][0-9._-]*")
# So many files beside a log are looked at, the newest; and they are known by
# their heads, with some that went since.
BESIDE_MAX = 64
KNOWN_KEPT = 80


def _digest(head: bytes) -> str:
    return hashlib.blake2b(head, digest_size=8).hexdigest() if head else ""


def _line_end(fd: int, size: int) -> int:
    """Where the last whole line in the first `size` bytes ends."""
    lo = max(0, size - MAX_LINE)
    i = os.pread(fd, size - lo, lo).rfind(b"\n")
    return lo + i + 1 if i >= 0 else size if lo else 0


def _ts_from(fd: int, at: int, to: int,
             parse: Callable[..., dict | None] = parse_line
             ) -> tuple[float | None, int]:
    """The time of the first whole line from `at` on that is one, and where
    it begins; what is before a line, zeroes or the rest of another, may be
    taken for its beginning. Not far on: only over zeroes."""
    last = min(to, at + ZEROES_MAX)
    while at < last:
        data = os.pread(fd, min(8 * MAX_LINE, to - at), at)
        if not data:
            break
        if b"\n" not in data:
            # Zeroes, and a line may begin behind the last of them.
            at += data.rfind(b"\0") + 1 or len(data)
            continue
        for line in data.split(b"\n")[:-1]:
            rec = _parsed(parse, line.replace(b"\0", b"").decode(
                "utf-8", "replace"))
            if rec:
                return rec["ts"], at
            at += len(line) + 1
        break
    return None, at


def _head_of(fd: int) -> bytes:
    """The first bytes of a file, without the zeroes a power cut may leave
    in it."""
    head = os.pread(fd, HEAD_BYTES, 0)
    if b"\0" in head:
        head, at = b"", 0
        while len(head) < HEAD_BYTES and at < ZEROES_MAX and (
                more := os.pread(fd, 1 << 16, at)):
            head += more.replace(b"\0", b"")
            at += len(more)
    return head[:HEAD_BYTES]


def _tail(fd: int, at: int) -> bytes:
    lo = max(0, at - TAIL_BYTES)
    return os.pread(fd, at - lo, lo)


def _seek_time(fd: int, lo: int, hi: int, first: float,
               parse: Callable[..., dict | None] = parse_line) -> int:
    """Where, from `lo` on, the first line begins that is not older than
    `first`; `hi` if there is none."""
    start, end = lo, hi
    while hi - lo > 4 * MAX_LINE:
        mid = (lo + hi) // 2
        ts, _ = _ts_from(fd, mid, end, parse)
        lo, hi = (mid, hi) if ts and ts < first else (lo, mid)
    at = lo
    if at > start:                      # in the middle of a line
        at += os.pread(fd, MAX_LINE, at).find(b"\n") + 1
    while at < end:
        ts, begin = _ts_from(fd, at, end, parse)
        if ts is None:                  # nothing readable for a good while
            at += 8 * MAX_LINE
        elif ts >= first:
            return begin
        else:
            # Always on: a line may be longer than that, with zeroes in it.
            step = os.pread(fd, MAX_LINE, begin).find(b"\n") + 1
            at = begin + (step or MAX_LINE)
    return end


def _known_by(head: bytes) -> dict:
    """What a file is known by. The beginning of a first line, not finished
    yet, says nothing: every log begins like that."""
    if b"\n" not in head and len(head) < HEAD_BYTES:
        return {"n": 0, "h": ""}
    return {"n": len(head), "h": _digest(head)}


def _first_line(head: bytes) -> str:
    """The first line alone, for a file that was cut short in its head."""
    line, end, _ = head.partition(b"\n")
    return _digest(line) if end else ""


def _begins_like(mark: dict, fd: int) -> bool:
    head = _head_of(fd)
    return bool(mark["n"]) and (
        _digest(head[:mark["n"]]) == mark["h"]
        or bool(mark.get("f")) and _first_line(head) == mark["f"])


def _head(fd: int) -> dict:
    return _known_by(_head_of(fd))


def _new_id(fd: int) -> str:
    """A name for a file, for good, also after a restart: its inode may be
    used again, and the hash of its head grows with the file."""
    return f"{os.fstat(fd).st_ino:x}.{secrets.token_hex(4)}"


_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s")


def _parsed(parse: Callable[..., dict | None], line: str, **kw
            ) -> dict | None:
    """The record of a line, also when it follows one that was cut off in
    the middle, as by a power cut: the last that begins in it."""
    rec = parse(line, **kw)
    if rec is None or " " in rec.get("sni", ""):
        at = [m.start() for m in _STAMP.finditer(line)]
        if at and at[-1] > 0:
            rec = parse(line[at[-1]:], **kw)
    return rec


class _Held:
    """A file descriptor that is closed with its owner: a thread may still
    read from it when the dashboard stops."""
    fd = -1

    def close(self) -> None:
        fd, self.fd = self.fd, -1
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)

    __del__ = close


class _File(_Held):
    """One log file held open, read up to `pos`; `buf` is the last line, not
    finished yet."""

    def __init__(self, fd: int, at: int = 0, name: str = ""):
        self.fd = fd
        st = os.fstat(fd)
        self.ino = (st.st_dev, st.st_ino)
        self.id = name or _new_id(fd)
        self.head = b""
        self.seek(at)
        self.grow()

    def seek(self, at: int) -> None:
        """Read on from there. `tail` is what is before the next line."""
        self.pos, self.buf, self.tail = at, b"", _tail(self.fd, at)

    def grow(self) -> None:
        """The fingerprint, as long as the file is short."""
        if len(self.head) < HEAD_BYTES:
            self.head = _head_of(self.fd)

    def same_head(self) -> bool:
        if self.pos and not self.head:          # nothing but zeroes so far
            return os.pread(self.fd, 1, 0) == b"\0"
        now = _head_of(self.fd)
        n = min(len(self.head), len(now))
        return now[:n] == self.head[:n]

    def read(self) -> bytes:
        """What is there after `pos`, which stays where it is."""
        out, at = [], self.pos
        while chunk := os.pread(self.fd, 1 << 20, at):
            out.append(chunk)
            at += len(chunk)
        return b"".join(out)

    def mark(self) -> dict:
        """Where it is read to, by whole lines."""
        return {"id": self.id, "ino": self.ino[1], **_known_by(self.head),
                "f": _first_line(self.head),
                "at": self.pos - len(self.buf), "t": _digest(self.tail)}


class _Piece(_Held):
    """A stretch of a log file, by whole lines, that is still to be read."""

    def __init__(self, fd: int, mark: dict, at: int, to: int, parse=parse_line):
        self.fd = fd
        self.at, self.to, self.tail = at, to, _tail(fd, at)
        self.id, self.ino = mark["id"], os.fstat(fd).st_ino
        # By the head it was found by, not by what is there now: the file
        # may be truncated at any moment.
        self.n, self.hash = mark.get("n") or 0, mark.get("h") or ""
        self.first = mark.get("f") or ""
        if not self.n:
            head = _head_of(fd)
            self.n, self.hash = len(head), _digest(head)
            self.first = _first_line(head)
        ts, begin = _ts_from(fd, at, to, parse)
        # Nothing in it is a line: zeroes. Its file could not be told from
        # the one that comes in its place.
        self.ts, self.empty = ts or 0.0, ts is None and begin >= to

    def mark(self) -> dict:
        return {"id": self.id, "ino": self.ino, "n": self.n, "h": self.hash,
                "f": self.first, "at": self.at, "to": self.to, "t": _digest(self.tail)}

    def read(self, limit: int) -> bytes | None:
        """The next whole lines, about `limit` bytes; None: the file is not
        what it was any more (truncated in place)."""
        data = os.pread(self.fd, min(max(limit, 2 * MAX_LINE),
                                     self.to - self.at), self.at)
        # After the read: if its head is still there, so was what was read.
        if not data or self.n and not _begins_like(self.mark(), self.fd):
            return None
        if self.at + len(data) < self.to:
            # A line longer than all this is corruption, not a record; but
            # one may begin after the zeroes of a power cut.
            data = data[:data.rfind(b"\n") + 1] \
                or data[:data.rfind(b"\0") + 1] or data
        self.at += len(data)
        self.tail = (self.tail + data)[-TAIL_BYTES:]
        return data


def _without(xs: list, ys: list) -> list[tuple[int, int | None]]:
    """The stretches `xs` of a file, less the stretches `ys` ((from, to); to
    None: up to its end)."""
    out = []
    end = float("inf")
    for lo, hi in xs:
        top = end if hi is None else hi
        for a, b in sorted(ys, key=lambda y: y[0]):
            if a >= top or lo >= top:
                break
            if a > lo:
                out.append((lo, a))
            lo = max(lo, end if b is None else b)
        if lo < top:
            out.append((lo, hi))
    return out


def _todo(state: dict, label: str) -> dict[str, tuple[dict, list]]:
    """What a state says is still to be read of one log: {file id: (its
    mark, [(from, to), ...])}."""
    out: dict[str, tuple[dict, list]] = {}
    for m in (state.get("back") or {}).get(label) or []:
        out.setdefault(m["id"], (m, []))[1].append((m["at"], m["to"]))
    for m in ((state.get("live") or {}).get(label) or {}).get("files") or []:
        got = out.get(m["id"])
        out[m["id"]] = (m, [*(got[1] if got else []), (m["at"], None)])
    return out


def read_between(old: dict, new: dict) -> dict[str, list[dict]]:
    """What was read from one state to a later one, as {log: [marks with
    from ("at") and to]}. A file only the later one names is newer than the
    earlier one; one only the earlier one names was read to its end."""
    out: dict[str, list[dict]] = {}
    for label in old.get("live") or {}:
        a, b = _todo(old, label), _todo(new, label)
        for name in [*a, *(n for n in b if n not in a)]:
            mark, xs = a.get(name) or (b[name][0], [(0, None)])
            # The longer head tells the file better.
            if name in b and b[name][0]["n"] > mark["n"]:
                mark = b[name][0]
            for lo, hi in _without(xs, b[name][1] if name in b else []):
                m = {**mark, "at": lo, "to": hi}
                if lo != mark["at"]:
                    m.pop("t", None)            # that is of another place
                out.setdefault(label, []).append(m)
    return out


class Tailer:
    """Rotation-safe incremental reader for one file.

    logrotate can replace a log in three ways, and all three have to be
    survived without either re-reading everything or stalling silently:

    * **rename + create** - the inode changes, so (st_dev, st_ino) catches it.
    * **copytruncate, shrinking** - the file is truncated to 0 and regrows;
      the size drops below our read position, which catches it.
    * **copytruncate, same size** - size and inode both look unchanged. Size
      comparison alone misses this, so we also fingerprint the first bytes of
      the file: if the head changed, it is not the same log any more. What was
      written before the truncation and not read yet is in logrotate's copy
      beside it, found by the same head.

    Partial trailing lines are buffered until the newline arrives, so a record
    read mid-write is never parsed as a truncated line.

    After a rename the writer goes on writing to the old file until it is
    told to reopen (logrotate's postrotate), seconds or minutes later. The
    old file stays open and is read too, until it has been quiet for
    OLD_QUIET_S (or OLD_MAX_S at the most): those lines are not lost.

    Note the ``from_end`` semantics: with the default True, content already in
    the file when the tailer first opens it is deliberately skipped - this is a
    live feed, not a backfill. Use ``tail_last()`` for history, and
    ``MultiTailer.resume()`` to go on where a run before this one stopped.
    """

    HEAD_BYTES = HEAD_BYTES
    OLD_QUIET_S = 60
    OLD_MAX_S = 900

    def __init__(self, path: str, label: str = "", from_end: bool = True,
                 max_line: int = MAX_LINE,
                 parse: Callable[..., dict | None] = parse_line):
        self.path = path
        self.parse = parse
        self.label = label or os.path.basename(path)
        self.from_end = from_end
        self.max_line = max_line
        self._cur: _File | None = None
        # The last file, after an error in reading it: to go on in it.
        self._again: _File | None = None
        self.error: str | None = None
        self.bytes_read = 0
        self.lines_seen = 0
        self.lines_unparsed = 0
        self.rotations = 0
        # When the last line read was written; before there is one, the last
        # line that was there, or now.
        self.last_ts: float | None = None
        # The file before a rename, still read: [file, when it last grew,
        # when it was renamed] (time.monotonic).
        self._old: list | None = None
        # The heads ({"n", "h"}) of the files beside it that were there
        # already, or that it was: none of them is a new one to a next run.
        self._known: list[dict] = []
        # The file was cut short (_find): lines up to this time are read.
        self.cut: float | None = None
        # What was lost as the log turned, while this read it: a few
        # {"from", "to", "why"}, for whoever says so.
        self.left: list[dict] = []
        self._looked = time.time()

    # -- internals -----------------------------------------------------
    def _open(self, seek_end: bool) -> None:
        """The file at the path: at its end, or its beginning."""
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC)
        except OSError as exc:
            self.error = f"{self.path}: {exc.strerror or exc}"
            if exc.errno == errno.ENOENT:
                self.from_end = False   # all that will be in it is new
            return
        f, was, self._again = _File(fd), self._again, None
        size = os.fstat(fd).st_size
        if was is not None:
            if was.ino == f.ino and size >= was.pos and \
                    f.head[:len(was.head)] == was.head:
                f.seek(was.pos - len(was.buf))
                f.id = was.id
        elif seek_end:
            f.seek(_line_end(fd, size))
        self._cur, self.error = f, None
        if self.last_ts is None:
            self.last_ts = self._last_before(fd, f.pos) or time.time()
            beside = self._beside()
            self._know([_head(x) for x in beside])
            _close_all(beside)

    def _is_known(self, head: bytes) -> bool:
        return any(len(head) >= k["n"] and _digest(head[:k["n"]]) == k["h"]
                   for k in self._known)

    def _know(self, heads: list[dict]) -> None:
        """`heads`: the oldest first. The newest stay the longest."""
        for h in heads:
            if h["n"]:
                self._known = [k for k in self._known if k != h] + [h]
        self._known = self._known[-KNOWN_KEPT:]

    def _last_before(self, fd: int, at: int) -> float | None:
        """When the last whole line before `at` was written."""
        lo = max(0, at - MAX_LINE)
        for line in reversed(os.pread(fd, at - lo, lo).split(b"\n")):
            rec = self.parse(line.decode("utf-8", "replace"))
            if rec and rec.get("ts"):
                return rec["ts"]
        return None                     # or its lines do not say when

    def _rotation(self) -> str | None:
        """"moved" (renamed: a new file at the path), "replaced" (the same
        file, its content gone), or None."""
        try:
            st = os.stat(self.path)
        except OSError:
            st = None
        f = self._cur
        if st is not None and f.ino != (st.st_dev, st.st_ino):
            return "moved"
        # Appending never rewrites bytes that are already there, so if those
        # changed, the content was replaced, not extended.
        if os.fstat(f.fd).st_size < f.pos or (f.pos and not f.same_head()):
            return "replaced"
        return None

    def _drain_old(self) -> list[dict]:
        """What was written to the file before the rename, since the last
        look; it is closed once it has been quiet long enough."""
        if self._old is None:
            return []
        f, grew, since = self._old
        now = time.monotonic()
        try:
            chunk = f.read()
        except OSError:
            chunk = b""
        out = self._take(f, chunk)
        if chunk:
            self._old[1] = grew = now
        if now - grew >= self.OLD_QUIET_S or now - since >= self.OLD_MAX_S:
            out += self._last_line(f)
            self._let_go()
        return out

    def _let_go(self) -> None:
        """The file before a rename is done with: read to its end, and not a
        new one to a next run. (Its head is noted now: it may have been
        empty when it was renamed.)"""
        f = self._old[0]
        self._know([_known_by(f.head)])
        f.close()
        self._old = None

    def _last_line(self, f: _File) -> list[dict]:
        """The end of a file nobody writes any more, without a line's end."""
        return self._records(f.buf + b"\n")[0] if f.buf.strip() else []

    def _records(self, data: bytes) -> tuple[list[dict], bytes]:
        """The records of the whole lines in `data`, and what is left."""
        cut = data.rfind(b"\n") + 1
        rest = data[cut:]  # incomplete trailing line
        rest = rest[rest.rfind(b"\0") + 1:]
        if len(rest) > self.max_line:
            # A line this long is corruption, not a record. Drop it.
            rest = b""
        out: list[dict] = []
        if b"\0" in data:
            # What a power cut leaves where the end of the file was.
            data = data[:cut].replace(b"\0", b"")
            cut = len(data)
        for line in data[:cut].decode("utf-8", "replace").split("\n"):
            if not line.strip():
                continue
            self.lines_seen += 1
            rec = _parsed(self.parse, line, source=self.label)
            if rec is None:
                self.lines_unparsed += 1
                continue
            if not _of_a_test(rec):
                out.append(rec)
        return out, rest

    def _take(self, f: _File, chunk: bytes) -> list[dict]:
        """`chunk`, read from the file's `pos` on, is used."""
        if not chunk:
            return []
        f.pos += len(chunk)
        f.grow()
        self.bytes_read += len(chunk)
        data = f.buf + chunk
        out, f.buf = self._records(data)
        f.tail = (f.tail + data[:len(data) - len(f.buf)])[-TAIL_BYTES:]
        if out:
            self.last_ts = out[-1].get("ts") or self.last_ts
        return out

    # -- public --------------------------------------------------------
    def read_new(self) -> list[dict]:
        """Return records appended since the last call."""
        out = self._drain_old()
        looked, self._looked = self._looked, time.time()
        try:
            if self._cur is None:
                self._open(seek_end=self.from_end)
                return out + (self._take(self._cur, self._cur.read())
                              if self._cur else [])
            f = self._cur
            chunk = f.read()
            # Looked at after the read: what was read is of the file it was
            # read from, unless that was replaced.
            how = self._rotation()
            if how != "replaced":
                out += self._take(f, chunk)
            if how is None:
                return out
            self.rotations += 1
            if how == "moved":
                # Still written to until the writer reopens: kept, and read.
                # A second rename while the first file is still kept: that
                # one is let go (it has been read up to now).
                if self._old is not None:
                    self._let_go()
                now = time.monotonic()
                self._old = [f, now, now]
            else:
                rest = self._rest_of_copy(f)
                if rest is None:
                    # Nobody knows what came between the last look and the
                    # truncation.
                    self.left = [*self.left[-7:], {
                        "from": looked, "to": time.time(), "why": "gone"}]
                out += rest or []
            self._know([_known_by(f.head)])
            self._cur = None
            self._open(seek_end=False)
            if how == "replaced":
                self._not_twice(f)
                f.close()
            if self._cur:
                out += self._take(self._cur, self._cur.read())
        except OSError as exc:
            self.error = str(exc)
            if self._cur is not None:
                self._again, self._cur = self._cur, None
                self._again.close()
        return out

    def _not_twice(self, was: _File) -> None:
        """The file at the path is shorter than it was. If it is the same
        one all the same (its end was cut, an older copy was put back), only
        what is newer in it is read."""
        f = self._cur
        if f and f.head and f.head == was.head[:len(f.head)]:
            size = os.fstat(f.fd).st_size
            f.seek(_seek_time(f.fd, 0, _line_end(f.fd, size),
                              (self.last_ts or 0) + 1, self.parse))

    def _rest_of_copy(self, f: _File) -> list[dict] | None:
        """Of a file that was copied and truncated: what was written to it
        before, and not read yet. None: no copy is found."""
        beside = self._beside()
        # A copy begins like it. If that was half a line, the last copy that
        # is not of an earlier file.
        got = [(os.fstat(x).st_mtime, x) for x in beside
               if f.head and os.fstat(x).st_size >= f.pos
               and _head_of(x)[:len(f.head)] == f.head
               and (_known_by(f.head)["n"]
                    or not self._is_known(_head_of(x)))]
        fd = max(got)[1] if got else None
        out: list[dict] | None = None
        if fd is None:
            rest = self._rest_of_gz(f)
            if rest is not None:
                out, end = self._records(f.buf + rest)
                if end.strip():
                    out += self._records(end + b"\n")[0]
        else:
            g = _File(os.dup(fd), f.pos, f.id)
            g.buf = f.buf
            out = self._take(g, g.read())
            out += self._last_line(g)
            g.close()
            # The copy's own: what was looked at may have been half a line.
            self._know([_head(fd)])
        _close_all(beside)
        return out

    def _packed(self) -> list[str]:
        """The compressed files beside it, the newest first."""
        folder, base = os.path.split(self.path)
        got = []
        for name, _ino in self._look():
            if name.endswith(".gz") and _ROTATED.fullmatch(name[:-3],
                                                           len(base)):
                path = os.path.join(folder, name)
                with contextlib.suppress(OSError):
                    got.append((os.stat(path).st_mtime, path))
        return [path for _, path in sorted(got, reverse=True)]

    def _packed_unread(self, since: float, heads: set[bytes]) -> bool:
        """Whether there is a compressed file that nobody has read, by its
        first line: turned and compressed while nothing ran. `heads`: of
        the files that are read."""
        for path in self._packed()[:16]:
            try:
                with gzip.open(path) as fh:
                    text = fh.read(MAX_LINE)
            except (OSError, EOFError, zlib.error):
                continue
            rec = self.parse(text.split(b"\n")[0].decode("utf-8", "replace"))
            head = text[:HEAD_BYTES]
            if rec and rec["ts"] >= since and head not in heads \
                    and not self._is_known(head):
                return True
        return False

    def _rest_of_gz(self, f: _File) -> bytes | None:
        """The same from a copy that is compressed already, if it is small:
        a big one is there uncompressed for as long as that takes."""
        for path in self._packed():
            try:
                if os.path.getsize(path) > GZ_MAX_BYTES:
                    continue
                with gzip.open(path) as fh:
                    head = fh.read(HEAD_BYTES)
                    if not f.head or head[:len(f.head)] != f.head or (
                            not _known_by(f.head)["n"]
                            and self._is_known(head)):
                        continue
                    fh.seek(f.pos)
                    if fh.tell() == f.pos:
                        self._know([_known_by(head)])
                        return fh.read()
            except (OSError, EOFError, zlib.error):
                continue
        return None

    def tail_last(self, n: int) -> list[dict]:
        """Read the last n parsable records without disturbing the follow
        position. Reads at most the final 2 MiB of the file."""
        out: list[dict] = []
        limit = 2 * 1024 * 1024
        try:
            size = os.path.getsize(self.path)
            window = min(size, limit)
            with open(self.path, "rb") as fh:
                fh.seek(size - window)
                blob = fh.read().decode("utf-8", errors="replace")
        except OSError:
            return out
        lines = blob.split("\n")
        if size > limit and lines:
            lines = lines[1:]  # first line is probably cut mid-record
        for line in reversed(lines):
            if len(out) >= n:
                break
            rec = parse_line(line, source=self.label)
            if rec and rec["client_ip"] not in TEST_CLIENTS:
                out.append(rec)
        out.reverse()
        return out

    def recent(self) -> Iterator[dict]:
        """The records of the final 2 MiB, one after the other, as cheaply
        as that goes. The first has "cut" if there were older ones."""
        limit = 2 * 1024 * 1024
        try:
            with open(self.path, "rb") as fh:
                cut = os.fstat(fh.fileno()).st_size > limit
                if cut:
                    fh.seek(-limit, os.SEEK_END)
                    fh.readline()           # probably cut mid-record
                for line in fh:
                    rec = parse_line(line.decode("utf-8", errors="replace"),
                                     source=self.label)
                    if rec and rec["client_ip"] not in TEST_CLIENTS:
                        yield {**rec, "cut": True} if cut else rec
                        cut = False
        except OSError:
            return

    def stats(self) -> dict:
        return {
            "path": self.path,
            "label": self.label,
            "error": self.error,
            "lines_seen": self.lines_seen,
            "lines_unparsed": self.lines_unparsed,
            "rotations": self.rotations,
            "open": self._cur is not None,
        }

    # -- going on where a run before stopped ---------------------------
    def mark(self) -> dict:
        """Where this log is read to: the file before a rename, while it is
        still read, and the one at the path."""
        files = [f.mark() for f in (self._old[0] if self._old else None,
                                    self._cur or self._again) if f]
        return {"path": self.path, "ts": self.last_ts, "files": files,
                "known": self._known}

    def _beside(self) -> list[int]:
        """The files logrotate has made of this one, open: its name with a
        number or a date after it, the oldest first. Not compressed ones."""
        folder, name = os.path.split(self.path)
        out: list[int] = []
        found = []
        try:
            for n in os.listdir(folder or "."):
                if n.startswith(name) and _ROTATED.fullmatch(n, len(name)):
                    path = os.path.join(folder, n)
                    with contextlib.suppress(OSError):
                        found.append((os.lstat(path).st_mtime, path))
        except OSError:
            return out
        for _, path in sorted(found)[-BESIDE_MAX:]:
            try:
                if stat.S_ISREG(os.lstat(path).st_mode):
                    out.append(os.open(path, os.O_RDONLY | os.O_CLOEXEC))
            except OSError:
                continue
        return out

    @staticmethod
    def _find(mark: dict, fds: list[int]) -> tuple[int | None, bool]:
        """The file of a mark: its head is the same, it is at least as long
        as it was, and has before the mark's place what it had. The one with
        its inode first, then the longest.

        Without one, a file with its head or its inode, and True: it was cut
        short, as by a power cut (what the mark says was on the disk before
        the log was), or truncated, and has grown again. Where the mark is,
        there is something else now."""
        got = []
        for fd in fds:
            st = os.fstat(fd)
            here = st.st_ino == mark["ino"]
            # (Without a head it was empty then.)
            same = _begins_like(mark, fd) if mark["n"] else here
            whole = same and st.st_size >= mark["at"] and (
                "t" not in mark
                or _digest(_tail(fd, mark["at"])) == mark["t"])
            if whole or same or here:
                got.append((0 if whole else 1 if same else 2, not here,
                            -st.st_size, fd))
        if not got:
            return None, False
        how, *_, fd = min(got)
        return fd, how > 0

    def pieces(self, marks: list[dict]) -> tuple[list[_Piece], bool]:
        """The stretches `marks` say, open to be read, and whether all were
        found. "to" None: up to the file's last whole line now."""
        out, whole = [], True
        fds = self._beside()
        try:
            fds.insert(0, os.open(self.path, os.O_RDONLY | os.O_CLOEXEC))
        except OSError:
            pass
        for m in marks:
            fd, cut = self._find(m, fds)
            if fd is None or cut:
                whole = False
                continue
            size = os.fstat(fd).st_size
            to = _line_end(fd, size) if m["to"] is None else min(m["to"],
                                                                 size)
            if m["at"] < to:
                out.append(_Piece(os.dup(fd), m, m["at"], to, self.parse))
        _close_all(fds)
        return out, whole

    def resume(self, was: dict | None, back: list[dict]
               ) -> tuple[list[_Piece], list[dict] | None]:
        """Open the log at its end, and say what lies between `was` (a
        mark() of a run before) and there: the stretches to be read, oldest
        first, and what of it cannot be read or is too much ([{"from", "to",
        "why"}]). None instead of the latter: `was` says nothing of this
        file, and nothing before its end is read."""
        for again in range(5):
            before, known = self._look(), self._known
            got, left = self._resume(was, back)
            f = self._cur
            if self._look() == before and (f is None or (
                    os.fstat(f.fd).st_size >= f.pos and f.same_head())):
                break
            # The logs turned just now, in the middle of this.
            if again < 4:
                for x in [*got, *([f] if f else []),
                          *([self._old[0]] if self._old else [])]:
                    x.close()
                self._cur = self._old = self.last_ts = None
                self._known = known
                time.sleep(0.05)
        return got, left

    def _look(self) -> list[tuple[str, int]]:
        """The log and the files beside it: names and inodes."""
        folder, name = os.path.split(self.path)
        try:
            with os.scandir(folder or ".") as it:
                return sorted((e.name, e.inode()) for e in it
                              if e.name.startswith(name))
        except OSError:
            return []

    def _resume(self, was: dict | None, back: list[dict]
                ) -> tuple[list[_Piece], list[dict] | None]:
        if not was or was.get("path") != self.path:
            self._open(seek_end=self.from_end)
            return [], None
        since = self.last_ts = float(was.get("ts") or 0)
        self._known = list(was.get("known") or [])
        got, whole = self.pieces(back)
        fds = self._beside()
        self._open(seek_end=True)
        cur = self._cur
        if cur:
            fds.insert(0, cur.fd)
        used: list[int] = []
        self.cut, older = None, False
        behind: list[dict] = []
        follow = None               # the newest file that is not at the path

        def upto_end(fd: int, m: dict, end: int | None = None) -> None:
            nonlocal follow
            if end is None:
                end = cur.pos if cur and fd == cur.fd else _line_end(
                    fd, os.fstat(fd).st_size)
            if m["at"] < end:
                got.append(_Piece(os.dup(fd), m, m["at"], end, self.parse))
            if cur and fd == cur.fd:
                cur.id = m["id"]
            else:
                follow = (fd, end, m["id"])
        for m in was.get("files") or []:
            fd, cut = self._find(m, [x for x in fds if x not in used])
            if fd is None:
                whole = False
                continue
            used.append(fd)
            upto = None
            if cut:
                size = os.fstat(fd).st_size
                end = _line_end(fd, size)
                first, name = _ts_from(fd, 0, end, self.parse)[0], m["id"]
                other = bool(m["n"]) and not _begins_like(m, fd)
                if other:
                    # Not even the beginning is the same: truncated, or
                    # another file in its inode.
                    whole = False
                    name = cur.id if cur and fd == cur.fd else _new_id(fd)
                at = 0
                if first is not None and (not other or first < since):
                    # Of the same time, though: what is newer than the last
                    # line that was read.
                    older = older or other
                    self.cut = since
                    at = _seek_time(fd, 0, end, since + 1, self.parse)
                    if not other and (back := self._clock_back(fd, at)):
                        behind = [{"from": back, "to": since,
                                   "why": "clock"}]
                    last = _parsed(self.parse, os.pread(
                        fd, size - end, end).replace(b"\0", b"").decode(
                        "utf-8", "replace"))
                    if last and last["ts"] <= since:
                        # Only the end of its last line is gone.
                        upto = size
                        if at == end:
                            at = size
                        if cur and fd == cur.fd:
                            cur.seek(size)
                m = {"id": name, "ino": m["ino"], "at": at}
            upto_end(fd, m, upto)
        # Files nobody has read a line of, by their first line.
        heads = {_head_of(fd) for fd in used}
        fresh = []
        for fd in fds:
            if fd in used:
                continue
            head = _head_of(fd)
            size = os.fstat(fd).st_size
            first = _ts_from(fd, 0, size, self.parse)[0]
            here = bool(cur) and fd == cur.fd
            if head and head in heads:
                continue                        # a copy of one of those
            if first is None and not here:
                continue                        # not a log
            if first is not None and (first < since - BACK_SLACK_S
                                      or self._is_known(head)):
                older = older or here           # put in its place
                continue
            heads.add(head)
            fresh.append((here, first or 0.0, fd))
        for _here, _first, fd in sorted(fresh):
            name = cur.id if cur and fd == cur.fd else _new_id(fd)
            upto_end(fd, {"id": name, "ino": os.fstat(fd).st_ino, "at": 0})
        if follow and time.time() - os.fstat(follow[0]).st_mtime \
                < self.OLD_MAX_S:
            # Renamed a moment ago: the proxy may still write to it.
            now = time.monotonic()
            self._old = [_File(os.dup(follow[0]), *follow[1:]), now, now]
        self._know([_head(fd) for fd in fds if not (cur and fd == cur.fd)])
        _close_all([fd for fd in fds if not (cur and fd == cur.fd)])
        left = behind
        if whole and self._packed_unread(since, heads):
            whole = False
        if not whole or older:
            left.append({"from": since, "why": "older" if older else "gone",
                         "to": got and not older and got[0].ts
                         or time.time()})
        self.last_ts = (cur and self._last_before(cur.fd, cur.pos)) or (
            got and self._last_before(got[-1].fd, got[-1].to)) or since
        got, cut = self._bounded(got)
        if cut:
            left.append({"from": since, "to": cut, "why": "long"})
        return got, left

    def _clock_back(self, fd: int, at: int) -> float | None:
        """In a log that was cut short: lines before `at`, and so not newer
        than the last one that was read, that all the same came after it. The
        clock was behind when the server started again, and was set later.
        The time of the first of them, if the lines show it: there the time
        goes back."""
        lo = max(0, at - CLOCK_LOOK)
        last = back = None
        for line in os.pread(fd, at - lo, lo).split(b"\n"):
            rec = _parsed(self.parse, line.replace(b"\0", b"").decode(
                "utf-8", "replace"))
            if rec:
                if last is not None and rec["ts"] < last - 1:
                    back = rec["ts"]
                last = rec["ts"]
        return back

    def _bounded(self, pieces: list[_Piece]) -> tuple[list[_Piece], float]:
        """`pieces` without what is over the bounds, the oldest first, and
        from when on they are then read (0: nothing was left out). By the
        log's own times: a clock that is wrong now does not matter."""
        last = max((self._last_before(p.fd, p.to) or 0.0 for p in pieces),
                   default=0.0)
        room, first = BACK_MAX_BYTES, last - BACK_MAX_S
        out: list[_Piece] = []
        cut = False
        for p in reversed(pieces):
            if room <= 0 or cut:
                p.close()
                cut = True
                continue
            at = p.at
            if p.to - at > room:
                at = p.to - room
            # (0: no line in it can be read, so none of it is too old.)
            if 0 < p.ts < first or at > p.at:
                # Where the first line begins that is not too old. (In the
                # middle of a line, that one is none.)
                at = _seek_time(p.fd, at, p.to, first, self.parse)
                if at > p.at:
                    cut = True
                    p.at, p.tail = at, _tail(p.fd, at)
                    p.ts = _ts_from(p.fd, p.at, p.to, self.parse)[0] or last
            room -= p.to - p.at
            if p.at < p.to:
                out.insert(0, p)
            else:
                p.close()
        return out, (out[0].ts if out else last) if cut else 0.0


def _close_all(fds: list[int]) -> None:
    for fd in fds:
        with contextlib.suppress(OSError):
            os.close(fd)


class MultiTailer:
    """Tails several access logs and merges them in timestamp order.

    With `resume()` it also goes on where a run before it stopped: what the
    logs got meanwhile is read with `read_back()`, a little at a time,
    beside `read_new()`, so that what comes now does not wait for it.
    `state()` says what is read, and what is not; whoever keeps the rows
    keeps it with them, in one step, and gives it to the next run."""

    def __init__(self, files: dict[str, str], from_end: bool = True):
        self.tailers = [Tailer(path, label=label, from_end=from_end)
                        for label, path in files.items()]
        self._back: dict[str, list[_Piece]] = {}
        # What was not read back, and will not be: resume().
        self.left: list[dict] = []

    def read_new(self) -> list[dict]:
        recs: list[dict] = []
        for t in self.tailers:
            recs.extend(t.read_new())
        recs.sort(key=lambda r: r["ts"])
        return recs

    def backfill(self, n: int) -> list[dict]:
        recs: list[dict] = []
        for t in self.tailers:
            recs.extend(t.tail_last(n))
        recs.sort(key=lambda r: r["ts"])
        return recs[-n:] if n else recs

    def stats(self) -> list[dict]:
        return [t.stats() for t in self.tailers]

    # -- going on where a run before stopped ---------------------------
    def live_state(self) -> dict:
        return {t.label: t.mark() for t in self.tailers}

    def back_state(self) -> dict:
        return {k: [p.mark() for p in ps] for k, ps in self._back.items()
                if ps}

    def state(self) -> dict:
        return {"live": self.live_state(), "back": self.back_state()}

    def resume(self, state: dict | None) -> bool:
        """Open the logs at their ends, with what is between `state` and
        there to be read back. What of it is left out is in `left`, as
        [{"log", "from", "to", "why"}] ("long": over the bounds; "gone": its
        file is compressed or deleted; "older": the file at the path is an
        older one). False: of at least one log `state` says nothing."""
        known = True
        for t in self.tailers:
            pieces, lost = t.resume(
                ((state or {}).get("live") or {}).get(t.label),
                ((state or {}).get("back") or {}).get(t.label) or [])
            self._add(t.label, pieces)
            known = known and lost is not None
            self.left += [{"log": t.label, **e} for e in lost or []]
        return known

    def _add(self, label: str, pieces: list[_Piece]) -> None:
        """More to read back; stretches of a file that meet become one."""
        by_file: dict[str, list[_Piece]] = {}
        for p in [*pieces, *self._back.get(label, [])]:
            if p.empty:
                p.close()
                continue
            by_file.setdefault(p.id, []).append(p)
        out = []
        for ps in by_file.values():
            ps.sort(key=lambda p: p.at)
            kept = ps[0]
            out.append(kept)
            for p in ps[1:]:
                if p.at <= kept.to:
                    kept.to = max(kept.to, p.to)
                    p.close()
                else:
                    out.append(p)
                    kept = p
        self._back[label] = out

    def read_again(self, marks: dict[str, list[dict]]) -> bool:
        """These stretches (read_between) are to be read back once more:
        whoever read them could not keep them. False: some are gone."""
        whole = True
        for t in self.tailers:
            pieces, found = t.pieces(marks.get(t.label) or [])
            self._add(t.label, pieces)
            whole = whole and found
        return whole

    def rows_of(self, marks: dict[str, list[dict]]) -> list[dict]:
        """The records in these stretches, at once."""
        other = MultiTailer({t.label: t.path for t in self.tailers})
        other.read_again(marks)
        cut = {t.label: t.cut for t in self.tailers if t.cut is not None}
        out: list[dict] = []
        while other.behind:
            # Of a file that was cut short, what is newer is read back
            # already (Tailer.resume).
            out += [r for r in other.read_back(1 << 20)
                    if r["ts"] <= cut.get(r["source"], r["ts"])]
        return out

    def live_left(self) -> list[dict]:
        """What was lost as a log turned, since the last call."""
        out = [{"log": t.label, **e} for t in self.tailers for e in t.left]
        for t in self.tailers:
            t.left = []
        return out

    @property
    def behind(self) -> int:
        """Bytes still to be read back."""
        return sum(p.to - p.at for ps in list(self._back.values())
                   for p in list(ps))

    def back_ts(self) -> float | None:
        """Everything before this time is read; None: nothing is left."""
        # Copies: another thread may be reading them.
        return min((ps[0].ts for ps in map(list, list(self._back.values()))
                    if ps), default=None)

    def read_back(self, limit: int = 1 << 18) -> list[dict]:
        """The next records of what is to be read back, of about `limit`
        bytes: of the log that is furthest behind."""
        todo = [t for t in self.tailers if self._back.get(t.label)]
        if not todo:
            return []
        t = min(todo, key=lambda t: self._back[t.label][0].ts)
        pieces = self._back[t.label]
        p = pieces[0]
        try:
            data = p.read(limit)
        except OSError:
            data = None
        if data is None:
            # Truncated in place meanwhile: the copy beside it has the rest.
            pieces.pop(0)
            rest, found = t.pieces([p.mark()])
            if rest and os.fstat(rest[0].fd).st_ino == p.ino:
                # The same file, which could not be read: not for ever.
                rest, found = [], False
            p.close()
            pieces[:0] = rest
            if not found:
                self.left.append({"log": t.label, "from": p.ts,
                                  "to": time.time(), "why": "gone"})
            return []
        out = t._records(data if data.endswith(b"\n") else data + b"\n")[0]
        t.bytes_read += len(data)
        if out:
            p.ts = out[-1]["ts"]
        if p.at >= p.to:
            pieces.pop(0)
            p.close()
        return out


def selftest(paths: Iterable[str]) -> int:
    """Parse the sample line, then a real tail of each given file."""
    sample = ("2026-08-02 15:17:14 198.51.100.20:39460 -> 192.0.2.46:443 -> "
              "203.0.113.156:443 [sg.msdkfaas.com] 4363/4363 bytes tx "
              "1628/1628 bytes rx 0.751 seconds")
    rec = parse_line(sample, source="sample")
    print("--- reference line ---")
    if not rec:
        print("FAIL: reference line did not parse")
        return 1
    for k in ("client_ip", "listener_ip", "origin_ip", "origin_port", "sni",
              "bytes_tx", "bytes_rx", "from_origin", "to_origin", "duration"):
        print(f"  {k:14} = {rec[k]!r}")

    print("\n--- edge cases ---")
    for label, line in [
        ("origin NONE", "2026-08-02 15:17:14 1.2.3.4:1 -> 192.0.2.46:443 -> "
                        "NONE [x.example.com] 0/0 bytes tx 517/517 bytes rx "
                        "0.004 seconds"),
        ("empty SNI", "2026-08-02 15:17:14 1.2.3.4:1 -> 192.0.2.46:443 -> "
                      "NONE [] 0/0 bytes tx 0/0 bytes rx 0.001 seconds"),
        ("http log", "2026-08-02 15:17:14 1.2.3.4:1 -> 192.0.2.46:80 -> "
                     "5.6.7.8:80 [api.example.com] 120/120 bytes tx 90/90 "
                     "bytes rx 0.030 seconds"),
    ]:
        r = parse_line(line, source="edge")
        status = "ok" if r else "FAIL"
        extra = ""
        if r:
            extra = (f"origin={r['origin_ip']} sni={r['sni']!r} "
                     f"problem={r['problem']} unused={r['unused']}")
        print(f"  {label:12} {status:5} {extra}")

    rc = 0
    for p in paths:
        print(f"\n--- {p} ---")
        t = Tailer(p, from_end=False)
        recs = t.tail_last(5)
        if t.error:
            print(f"  error: {t.error}")
            rc = 1
            continue
        if not recs:
            print("  no parsable records in the last 2 MiB "
                  "(empty log, or the format differs - send me 3 raw lines)")
            continue
        for r in recs:
            print(f"  {r['time']} {r['client_ip']:>15} -> {r['origin_ip']:>15} "
                  f"[{r['sni']}] tx={r['bytes_tx']} rx={r['bytes_rx']}")
    return rc
