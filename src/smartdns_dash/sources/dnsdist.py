"""dnsdist console wrapper: grepq, showServers.

The ring buffer is the single most useful data source in this system. The
question it answers is: *what did this client ask for that we are NOT
proxying?*

grepq emits two shapes of row:

    -407.8  198.51.100.20:60004                32951 west-tdm.codmwest.com. \
A   RD  Question
    -407.8  198.51.100.20:60004  8.8.4.4:53    32951 west-tdm.codmwest.com. \
A   41.7  RD  No Error. 4 answers

Column 3 is the upstream server. **If it is populated, the query went upstream
- meaning dnsdist did NOT spoof it, so the name is not proxied.** If it is
absent, dnsdist answered from its own rules or cache.

A single name normally produces both rows (the Question, then the response).
So "is it proxied" cannot be decided from one row: a name is *unproxied* if it
appears in at least one row with an upstream, and *proxied* only if it never
does.
"""

from __future__ import annotations

import os
import re
import secrets
import select
import shutil
import socket
import struct
import subprocess
import time
from collections.abc import Callable, Sequence

from .. import i18n
from ..i18n import M, Msg
from .domains import valid_hostname

IPPORT_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+\]|[0-9A-Fa-f:]+):\d{1,5}$")

# What a console key consists of: it is Base64.
KEY_RE = re.compile(r"[A-Za-z0-9+/=]+")

# Query types we care to distinguish. AAAA/HTTPS/SVCB are the ones dnsdist is
# supposed to be suppressing for proxied names.
SUPPRESSED_TYPES = {"AAAA", "HTTPS", "SVCB"}


# Where DNS is asked. Nowhere else than 53, except in the demo.
DNS_PORT = 53


class DnsdistError(Exception):
    """`msg`: the reason in both languages. What dnsdist itself said has
    only one."""

    def __init__(self, why: Msg | str):
        self.msg: Msg = i18n.plain(why) if isinstance(why, str) else why
        super().__init__(self.msg["en"])


class NoAnswer(DnsdistError):
    """The console client did not end, or could not be started, in time: a
    busy machine does that too. It says nothing about dnsdist."""


def _not_found(binary: str) -> Msg:
    return M(f"{binary} not found in PATH", f"{i18n.ltr(binary)} در PATH نیست")


class DnsdistConsole:
    def __init__(self, console: str, key_getter, timeout: int = 10,
                 binary: str = "dnsdist", run: Callable | None = None):
        self.console = console
        self._key_getter = key_getter
        self.timeout = timeout
        self.binary = binary
        self._run = run
        # The last problem() was only that nothing came in time.
        self.no_answer = False

    def available(self) -> Msg | None:
        """Return None if usable, else a human-readable reason."""
        if shutil.which(self.binary) is None:
            return _not_found(self.binary)
        if not self._key_getter():
            return M("console key not readable - check that the env file "
                     "exists and contains the key variable",
                     "کلید کنسول خوانده نمی‌شود؛ ببین فایل env هست و متغیر کلید "
                     "در آن هست یا نه")
        return None

    def problem(self) -> Msg | None:
        """None if the console answers, else the reason. Unlike `available`
        this really asks, so it costs a process."""
        self.no_answer = False
        reason = self.available()
        if reason:
            return reason
        try:
            self.run("showVersion()", timeout=3)
        except DnsdistError as exc:
            self.no_answer = isinstance(exc, NoAnswer)
            return exc.msg
        return None

    def run(self, lua: str, timeout: float | None = None) -> str:
        timeout = timeout or self.timeout
        key = self._key_getter()
        if not key:
            raise DnsdistError(M("dnsdist console key unavailable",
                                 "کلید کنسول dnsdist در دسترس نیست"))
        if not KEY_RE.fullmatch(key):
            raise DnsdistError(M("the dnsdist console key is not Base64",
                                 "کلید کنسول dnsdist به‌شکل Base64 نیست"))
        # The console client takes its key from the config it is given. That
        # is a pipe here: one line, read once, and nothing left on the disk.
        source, sink = os.pipe()
        try:
            with open(sink, "w", encoding="ascii") as fh:
                fh.write(f'setKey("{key}")\n')
            proc = (self._run or subprocess.run)(
                [self.binary, "-c", self.console,
                 "-C", f"/proc/self/fd/{source}", "-e", lua],
                capture_output=True, text=True, timeout=timeout,
                pass_fds=(source,))
        except FileNotFoundError:
            raise DnsdistError(_not_found(self.binary)) from None
        except subprocess.TimeoutExpired:
            raise NoAnswer(M(
                f"the console did not answer within {timeout:g} s",
                f"کنسول در {i18n.fa(f'{timeout:g}')} ثانیه جواب نداد"
            )) from None
        except OSError as exc:
            raise NoAnswer(i18n.failed_with(
                f"{self.binary} could not be started",
                f"{i18n.ltr(self.binary)} اجرا نشد",
                exc.strerror or exc)) from None
        finally:
            os.close(source)
        out = (proc.stdout or "")
        err = (proc.stderr or "").strip()
        if proc.returncode != 0:
            # Never echo the key back into an error message.
            raise DnsdistError(err or M(
                f"dnsdist exited {proc.returncode}",
                f"dnsdist با کد {i18n.fa(proc.returncode)} تمام شد"))
        if err and not out.strip():
            raise DnsdistError(err)
        return out

    # -- grepq ---------------------------------------------------------
    def grepq(self, needle: str, limit: int) -> list[dict]:
        needle = needle.replace('"', '').replace("\\", "")
        limit = max(1, min(int(limit), 20000))
        raw = self.run(f'grepq("{needle}", {limit})')
        return parse_grepq(raw)

    def show_servers(self) -> list[dict]:
        return parse_show_servers(self.run("showServers()"))


def parse_grepq(raw: str) -> list[dict]:
    """Parse grepq() output into structured rows.

    Positional, with two guards. From dnsdist 1.7 on, a protocol (`DoUDP`)
    follows the client. And the next field is the upstream only when it looks
    like ip:port. Otherwise it is the query id, a number, and everything
    shifts left by one.
    """
    rows: list[dict] = []
    now = time.time()
    for line in raw.splitlines():
        line = line.rstrip()
        if not line.strip():
            continue
        t = line.split()
        if len(t) < 4:
            continue
        try:
            offset = float(t[0])
        except ValueError:
            continue  # header or noise
        if not IPPORT_RE.match(t[1]):
            continue
        client = t[1]
        if not t[2].isdigit() and not IPPORT_RE.match(t[2]):
            del t[2]
            if len(t) < 3:
                continue

        if IPPORT_RE.match(t[2]):
            upstream: str | None = t[2]
            rest = t[3:]
        else:
            upstream = None
            rest = t[2:]

        if len(rest) < 3:
            continue
        qid = rest[0]
        name = rest[1].lower().rstrip(".")
        qtype = rest[2].upper()

        tail = " ".join(rest[3:])
        is_question = tail.endswith("Question")
        latency = None
        if not is_question and len(rest) > 3:
            try:
                latency = float(rest[3])
            except ValueError:
                latency = None

        rows.append({
            "offset": offset,          # negative seconds relative to now
            "ts": now + offset,
            "client": client,
            "client_ip": client.rsplit(":", 1)[0].strip("[]"),
            "upstream": upstream,
            "qid": qid,
            "name": name,
            "qtype": qtype,
            "latency_ms": latency,
            "is_question": is_question,
            "result": tail,
            "raw": line,
        })
    return rows


def parse_show_servers(raw: str) -> list[dict]:
    """showServers() is a fixed-width table; parse loosely by header names."""
    lines = [l for l in raw.splitlines() if l.strip()]
    if not lines:
        return []
    header = lines[0].split()
    if "Name" not in header and "Address" not in header:
        header = []
    out = []
    for line in lines[1:]:
        t = line.split()
        if len(t) < 3:
            continue
        row = {"raw": line}
        if header and len(t) >= len(header):
            row.update(dict(zip(header, t, strict=False)))
        else:
            row["Address"] = t[1] if len(t) > 1 else ""
            row["State"] = t[-1]
        out.append(row)
    return out


# ----------------------------------------------------------------------
def classify(rows: list[dict]) -> dict:
    """Split ring rows into proxied / unproxied name sets.

    unproxied: appeared at least once with an upstream server populated.
    proxied:   only ever answered locally.
    """
    upstream_names: dict[str, dict] = {}
    local_names: dict[str, dict] = {}
    all_seen: dict[str, dict] = {}

    for r in rows:
        name = r["name"]
        if not name:
            continue
        bucket = upstream_names if r["upstream"] else local_names
        entry = bucket.setdefault(name, {
            "name": name,
            "count": 0,
            "first_ts": r["ts"],
            "last_ts": r["ts"],
            "qtypes": set(),
            "upstreams": set(),
            "clients": set(),
        })
        entry["count"] += 1
        entry["first_ts"] = min(entry["first_ts"], r["ts"])
        entry["last_ts"] = max(entry["last_ts"], r["ts"])
        entry["qtypes"].add(r["qtype"])
        entry["clients"].add(r["client_ip"])
        if r["upstream"]:
            entry["upstreams"].add(r["upstream"])
        all_seen[name] = entry

    # A name that went upstream is unproxied, full stop - even if some of its
    # rows were answered locally (cache hits on a non-spoofed name).
    proxied = {n: e for n, e in local_names.items() if n not in upstream_names}
    return {
        "unproxied": _finish(upstream_names),
        "proxied": _finish(proxied),
        "total_rows": len(rows),
    }


def _finish(d: dict[str, dict]) -> list[dict]:
    out = []
    for e in d.values():
        out.append({
            "name": e["name"],
            "count": e["count"],
            "first_ts": e["first_ts"],
            "last_ts": e["last_ts"],
            "qtypes": sorted(e["qtypes"]),
            "upstreams": sorted(e["upstreams"]),
            "clients": sorted(e["clients"]),
        })
    out.sort(key=lambda x: (-x["count"], x["name"]))
    return out


class FirstSeenTracker:
    """Keeps the earliest observation of each name across polls.

    The ring buffer only holds the recent past, so a name's apparent
    first-seen time walks forward as older entries age out. This remembers the
    real one for the life of the process.
    """

    def __init__(self, cap: int = 20000):
        self._seen: dict[tuple[str, str], float] = {}
        self.cap = cap

    def note(self, client_ip: str, entries: list[dict]) -> None:
        for e in entries:
            key = (client_ip, e["name"])
            prev = self._seen.get(key)
            if prev is None or e["first_ts"] < prev:
                self._seen[key] = e["first_ts"]
        if len(self._seen) > self.cap:
            # Drop the oldest half rather than growing without bound.
            ordered = sorted(self._seen.items(), key=lambda kv: kv[1])
            for k, _ in ordered[: len(ordered) // 2]:
                self._seen.pop(k, None)

    def first_seen(self, client_ip: str, name: str, fallback: float) -> float:
        return self._seen.get((client_ip, name), fallback)

    def apply(self, client_ip: str, entries: list[dict]) -> list[dict]:
        self.note(client_ip, entries)
        for e in entries:
            e["first_seen"] = self.first_seen(client_ip, e["name"], e["first_ts"])
        return entries


# ----------------------------------------------------------------------
def answers(name: str, servers: list[str], port: int = 0,
            timeout: float = 1.5) -> bool:
    """Does a DNS server at any of these addresses answer at all?

    Every answer counts, also a refusal: the question is whether anybody is
    there.
    """
    return _first_answer(name, servers, port, timeout) is not None


def ask(name: str, servers: list[str], port: int = 0,
        timeout: float = 4.0) -> dict:
    """What do they say about the IPv4 address of a name?

    {"rcode": number or None if nobody answered, "addresses": [...]}
    """
    data = _first_answer(name, servers, port, timeout)
    if data is None:
        return {"rcode": None, "addresses": []}
    return {"rcode": data[3] & 15, "addresses": _a_records(data)}


def _a_records(data: bytes) -> list[str]:
    """The IPv4 addresses in the answer section of a DNS message."""

    def after_name(at: int) -> int:
        while data[at]:
            if data[at] >= 0xC0:            # the rest is somewhere else
                return at + 2
            at += 1 + data[at]
        return at + 1

    out = []
    try:
        questions, records = struct.unpack(">HH", data[4:8])
        at = 12
        for _ in range(questions):
            at = after_name(at) + 4
        for _ in range(records):
            at = after_name(at)
            rtype, _, _, size = struct.unpack(">HHIH", data[at:at + 10])
            at += 10
            if rtype == 1 and size == 4:
                out.append(socket.inet_ntoa(data[at:at + 4]))
            at += size
    except (IndexError, struct.error, OSError):
        pass                                # cut short: what there was
    return out


def _first_answer(name: str, servers: list[str], port: int,
                  timeout: float) -> bytes | None:
    """One small UDP query, repeated once because a single packet may get
    lost. No subprocess, so it is cheap enough for every status poll."""
    port = port or DNS_PORT
    qid = secrets.token_bytes(2)
    labels = b"".join(bytes([len(p)]) + p
                      for p in name.encode("ascii", "ignore").split(b"."))
    query = (qid + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0)
             + labels + b"\0" + struct.pack(">HH", 1, 1))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _ in range(2):
            for server in servers:
                try:
                    s.sendto(query, (server, port))
                except OSError:
                    pass
            deadline = time.monotonic() + timeout / 2
            while (left := deadline - time.monotonic()) > 0:
                if not select.select([s], [], [], left)[0]:
                    break
                try:
                    data, (peer, _) = s.recvfrom(4096)
                except OSError:
                    continue
                if (peer in servers and data[:2] == qid and len(data) >= 12
                        and data[2] & 0x80):
                    return data
    return None


def dig(name: str, server: str, qtype: str = "A",
        timeout: float = 4.0) -> dict:
    """Run dig against a specific resolver. Falls back gracefully if dig is
    not installed (apt install dnsutils).

    The name must be a host name: dig reads its arguments for options first.
    """
    def got(error: Msg | None, answers: Sequence[str] = ()) -> dict:
        return {"error": error, "answers": list(answers), "qtype": qtype,
                "server": server}

    if not valid_hostname(name):
        return got(M("not a host name", "نام میزبان نیست"))
    if shutil.which("dig") is None:
        return got(M("dig not installed (apt install dnsutils)",
                     "dig نصب نیست (\u2066apt install dnsutils\u2069)"))
    cmd = ["dig", "+time=2", "+tries=1", "+short", f"@{server}",
           "-q", name, "-t", qtype]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return got(M("dig timed out", "dig به‌موقع جواب نداد"))
    except OSError as exc:
        return got(i18n.failed_with("dig could not be started", "dig اجرا نشد",
                                    exc.strerror or exc))
    lines = [l.strip() for l in (proc.stdout or "").splitlines() if l.strip()]
    # That no server answered is a comment among the answers.
    said = (proc.stderr or "").strip() or "\n".join(
        l.lstrip("; ") for l in lines if l.startswith(";"))
    return got(i18n.plain(said) if said else None,
               [l for l in lines if not l.startswith(";")])


def selftest(console: str, key: str | None, client_ip: str | None,
             limit: int = 200) -> int:
    sample = (
        "-407.8  198.51.100.20:60004                   32951 "
        "west-tdm.codmwest.com.  A   RD  Question\n"
        "-407.8  198.51.100.20:60004   8.8.4.4:53      32951 "
        "west-tdm.codmwest.com.  A   41.7  RD  No Error. 4 answers\n"
        "-12.1   198.51.100.20:51110                   1044 "
        "sg.msdkfaas.com.  A   RD  Question\n"
    )
    print("--- reference grepq rows ---")
    rows = parse_grepq(sample)
    if len(rows) != 3:
        print(f"FAIL: expected 3 rows, parsed {len(rows)}")
        return 1
    for r in rows:
        print(f"  ts={r['offset']:>8} client={r['client_ip']:>15} "
              f"upstream={str(r['upstream']):>12} name={r['name']} "
              f"type={r['qtype']} question={r['is_question']}")
    c = classify(rows)
    print("  unproxied:", [e["name"] for e in c["unproxied"]])
    print("  proxied  :", [e["name"] for e in c["proxied"]])
    if [e["name"] for e in c["unproxied"]] != ["west-tdm.codmwest.com"]:
        print("FAIL: classification did not match the documented behaviour")
        return 1
    if [e["name"] for e in c["proxied"]] != ["sg.msdkfaas.com"]:
        print("FAIL: proxied set did not match")
        return 1

    if not key:
        print("\n(no console key available - skipping live check)")
        return 0
    console_obj = DnsdistConsole(console, lambda: key)
    print(f"\n--- live console {console} ---")
    try:
        servers = console_obj.show_servers()
        print(f"  showServers(): {len(servers)} rows")
        for s in servers[:5]:
            print("   ", s["raw"])
    except DnsdistError as exc:
        print(f"  FAIL showServers(): {exc}")
        return 1
    if client_ip:
        try:
            live = console_obj.grepq(client_ip, limit)
        except DnsdistError as exc:
            print(f"  FAIL grepq(): {exc}")
            return 1
        print(f"\n--- grepq({client_ip!r}, {limit}) -> {len(live)} rows ---")
        cl = classify(live)
        print(f"  unproxied names ({len(cl['unproxied'])}):")
        for e in cl["unproxied"][:25]:
            print(f"    {e['count']:>5}  {e['name']}")
        print(f"  proxied names ({len(cl['proxied'])}):")
        for e in cl["proxied"][:25]:
            print(f"    {e['count']:>5}  {e['name']}")
    return 0
