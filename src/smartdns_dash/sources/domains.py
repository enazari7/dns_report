"""The allow-list: parsing, suffix matching, and guarded mutation.

Every active line in /etc/smartdns/domains.txt is a **domain suffix**. It
matches the root and every subdomain: ``example.com`` matches
``a.b.example.com``. Listed names get their A record spoofed to this server's
public IP; AAAA/HTTPS/SVCB are suppressed; the client then connects on 80/443
and sniproxy reads the SNI to find the real destination.

There is no exclude syntax. To proxy ``a.example.com`` but not
``b.example.com`` you must list the exact FQDN and never the root.

Adding a line is not free. It means "send this through the UAE", and for
anything already reachable directly from Iran that is a regression. Two
failure modes are known to be unfixable by proxying:

  (a) protocols with no SNI and no Host header - the CODM downloader speaks a
      binary Tencent GCloud protocol on TCP 8080/8085/8013. Proxying it makes
      the game open but never download.
  (b) UDP services - sniproxy is TCP-only. Proxying ``*.west-gvoice.
      codmwest.com`` killed voice chat entirely.

So this module never adds anything on its own. It builds a *plan*, surfaces
every reason the plan might be wrong, and requires an explicit confirmation
token to act. Choosing what to add stays a human decision.
"""

from __future__ import annotations

import datetime
import difflib
import hashlib
import os
import re
import secrets
import shutil
import signal
import subprocess
import time
from collections.abc import Callable, Collection, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from functools import cached_property

from .. import i18n

# Group markers. domains.txt stays the single source of truth - a group is a
# comment convention inside it, not a second file that can drift out of sync.
#
#   # @group codm            <- everything below belongs to "codm"
#   west-tdm.codmwest.com
#   # @endgroup
#
#   sg.msdkfaas.com  # @group codm     <- or tag one line inline
#
# A line commented out by the dashboard keeps its marker, so disabling a group
# and re-enabling it round-trips.
GROUP_OPEN_RE = re.compile(r"^\s*#\s*@group\s+([A-Za-z0-9._\-]{1,40})\s*$")
GROUP_CLOSE_RE = re.compile(r"^\s*#\s*@endgroup\s*$")
GROUP_INLINE_RE = re.compile(r"@group\s+([A-Za-z0-9._\-]{1,40})")
GROUP_NAME_RE = re.compile(r"[a-z0-9._\-]{1,40}")

# What the dashboard writes when it comments a line out:
#
#   # DISABLED via dashboard 2026-08-03 22:49:22 - reason | original line
#
# The metadata and the original line are separated by "|", not ":", because the
# timestamp contains colons and so may the reason - a colon delimiter cannot be
# unambiguously undone. "|" is stripped from reasons on the way in, so it can
# only ever appear as the delimiter.
DISABLED_PREFIX = "# DISABLED via dashboard"
DISABLED_DELIM = " | "
DISABLED_RE = re.compile(r"^\s*#\s*DISABLED via dashboard[^|]*\|\s?(.*)$")

# Lines written by earlier versions used ":" as the delimiter. Greedy up to the
# last ": " so an existing file still round-trips instead of the entry looking
# permanently gone.
DISABLED_LEGACY_RE = re.compile(
    r"^\s*#\s*DISABLED via dashboard.*?: (?P<orig>[^:]*)$")


def _one_line(text: str) -> str:
    """Free text that stays on its line for every reader of the file.

    Python's `splitlines()` also ends a line at \\r, \\v, \\f, \\x1c-\\x1e,
    \\x85 and U+2028/9, so a comment with one of them would read as two lines
    to one program and as one to another. A space that is no plain space
    becomes one; anything else that does not print goes. Zero-width (non-)
    joiners stay: Persian is written with them.
    """
    return "".join(
        ch if ch.isprintable() or ch in "\u200c\u200d"
        else " " if ch.isspace() else ""
        for ch in text)


def _clean_reason(reason: str) -> str:
    """Free text safe to embed in a marker: one line, no '#', no '|'."""
    return (_one_line(reason).strip().replace("#", "")
            .replace("|", "/")[:120].strip())


def _undisable(line: str) -> str | None:
    """Recover the original line from a disabled one, or None."""
    m = DISABLED_RE.match(line)
    if m:
        return m.group(1)
    m = DISABLED_LEGACY_RE.match(line)
    if m:
        return m.group("orig")
    return None

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$")

# Two-label names under these are still effectively a registry suffix, so
# "shop.co.uk" is a root, not an FQDN. Not a full PSL - just the ones likely to
# show up here. A miss only costs an extra warning, never a wrong write.
MULTI_LABEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp",
    "com.cn", "net.cn", "org.cn", "com.br", "com.au", "net.au", "com.tr",
    "co.kr", "com.hk", "com.tw", "com.sg", "co.in", "co.ir", "ac.ir",
}


@dataclass
class Entry:
    lineno: int
    suffix: str            # normalized, lowercase, no trailing dot
    raw: str               # original line including any comment
    comment: str = ""
    group: str = ""        # from a @group marker, "" if ungrouped


@dataclass
class ParsedFile:
    path: str
    lines: list[str] = field(default_factory=list)   # raw, no trailing newline
    ends: list[str] = field(default_factory=list)    # ...which is in here
    closed: bool = True                 # the last line has its end too
    entries: list[Entry] = field(default_factory=list)
    duplicates: list[tuple[int, str]] = field(default_factory=list)
    invalid: list[tuple[int, str]] = field(default_factory=list)
    # Lines the dashboard has commented out. Tracked so a group can be
    # re-enabled, and so the UI can show what is switched off rather than gone.
    disabled: list[Entry] = field(default_factory=list)
    mtime: float = 0.0
    sha256: str = ""
    error: str | None = None

    @property
    def active(self) -> list[str]:
        return [e.suffix for e in self.entries]

    @cached_property
    def listed(self) -> frozenset[str]:
        """`active` for lookups. Only for a file that is parsed already."""
        return frozenset(self.active)

    def normalized(self) -> list[str]:
        """Sorted, deduped, lowercased - the canonical form for the
        two-server diff."""
        return sorted(set(self.active))

    def groups(self) -> list[dict]:
        """Every group present in the file, with counts.

        Disabled entries count too: a group that is entirely switched off must
        still be visible, or there is no way to switch it back on.
        """
        names = {e.group for e in self.entries if e.group}
        names |= {e.group for e in self.disabled if e.group}
        out = []
        for name in sorted(names):
            active = [e.suffix for e in self.entries if e.group == name]
            off = [e.suffix for e in self.disabled if e.group == name]
            out.append({
                "name": name,
                "active": sorted(active),
                "disabled": sorted(off),
                "active_count": len(active),
                "disabled_count": len(off),
                "state": ("on" if active and not off else
                          "off" if off and not active else "mixed"),
            })
        return out

    def group_entries(self, group: str) -> tuple[list[Entry], list[Entry]]:
        """(active, disabled) entries belonging to a group."""
        return ([e for e in self.entries if e.group == group],
                [e for e in self.disabled if e.group == group])

    def ungrouped_count(self) -> int:
        return len([e for e in self.entries if not e.group])

    def redundant(self) -> list[tuple[str, str]]:
        """(entry, covering_suffix) for entries already covered by a shorter
        suffix in the same file. Harmless but noisy."""
        pairs = [(s, _match_in(s.partition(".")[2], self.listed))
                 for s in sorted(self.listed)]
        return [(s, cover) for s, cover in pairs if cover]


def normalize(name: str) -> str:
    name = (name or "").strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    return name


def valid_hostname(name: str) -> bool:
    if not name or "." not in name:
        return False
    if len(name) > 253:
        return False
    return bool(HOSTNAME_RE.match(name))


def matches(host: str, suffix: str) -> bool:
    """A suffix matches its own root and every subdomain of it."""
    host = normalize(host)
    suffix = normalize(suffix)
    if not host or not suffix:
        return False
    return host == suffix or host.endswith("." + suffix)


def _match_in(host: str, suffixes: Collection[str]) -> str | None:
    """Return the most specific (longest) matching suffix, or None.

    Asks for the host and each of its parents, instead of comparing it with
    every suffix: this runs for every name on every poll.
    """
    name = normalize(host)
    while name:
        if name in suffixes:
            return name
        name = name.partition(".")[2]
    return None


def match_suffix(host: str, parsed: ParsedFile) -> str | None:
    return _match_in(host, parsed.listed)


def registrable_depth(name: str) -> int:
    """Labels beyond the registry suffix. 1 => a bare root like example.com."""
    labels = name.split(".")
    for tld in MULTI_LABEL_TLDS:
        if name.endswith("." + tld):
            return len(labels) - len(tld.split("."))
    return len(labels) - 1


def is_bare_root(name: str) -> bool:
    return registrable_depth(name) <= 1


def _readable(text: str) -> str:
    """For people: bytes that are not UTF-8 become a question mark."""
    return text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def parse(path: str) -> ParsedFile:
    pf = ParsedFile(path=path)
    try:
        with open(path, "rb") as fh:
            content = fh.read()
        pf.mtime = os.path.getmtime(path)
    except OSError as exc:
        pf.error = f"{path}: {exc.strerror or exc}"
        return pf
    return _parse_into(pf, content)


def parse_bytes(content: bytes, path: str = "") -> ParsedFile:
    """parse() of a list that is not on this disk: the other server's."""
    return _parse_into(ParsedFile(path=path), content)


def _parse_into(pf: ParsedFile, content: bytes) -> ParsedFile:
    pf.sha256 = hashlib.sha256(content).hexdigest()

    # Nothing is lost here, so that a change of one line changes one line.
    pf.lines = content.decode("utf-8", "surrogateescape").split("\n")
    pf.closed = pf.lines[-1] == ""
    if pf.closed:
        pf.lines.pop()
    pf.ends = ["\r\n" if line.endswith("\r") else "\n" for line in pf.lines]
    pf.lines = [line.removesuffix("\r") for line in pf.lines]

    seen: dict[str, int] = {}
    current_group = ""

    for i, raw in enumerate(map(_readable, pf.lines), start=1):
        # Group markers are comments, so they must be examined before the
        # comment stripping below throws them away.
        m = GROUP_OPEN_RE.match(raw)
        if m:
            current_group = m.group(1).lower()
            continue
        if GROUP_CLOSE_RE.match(raw):
            current_group = ""
            continue

        # A line the dashboard commented out. Recorded rather than ignored so
        # the UI can show it as switched off, and so a group round-trips.
        inner = _undisable(raw)
        if inner is not None:
            inner_code, inner_sep, inner_comment = inner.partition("#")
            suffix = normalize(inner_code.strip())
            if valid_hostname(suffix):
                grp = current_group
                if inner_sep:
                    gm = GROUP_INLINE_RE.search(inner_comment)
                    if gm:
                        grp = gm.group(1).lower()
                pf.disabled.append(Entry(
                    lineno=i, suffix=suffix, raw=raw,
                    comment=(inner_comment.strip() if inner_sep else ""),
                    group=grp))
            continue

        code, sep, comment = raw.partition("#")
        code = code.strip()
        if not code:
            continue
        suffix = normalize(code)
        if not valid_hostname(suffix):
            pf.invalid.append((i, raw))
            continue
        if suffix in seen:
            pf.duplicates.append((i, suffix))
            continue
        seen[suffix] = i

        group = current_group
        if sep:
            gm = GROUP_INLINE_RE.search(comment)
            if gm:
                group = gm.group(1).lower()
        pf.entries.append(Entry(lineno=i, suffix=suffix, raw=raw,
                                comment=(comment.strip() if sep else ""),
                                group=group))
    # "Remove duplicates" leaves commented-out copies behind. One of a name
    # that is listed is not a name that is switched off; and of several, only
    # the first counts, so that switching it on brings back one line.
    off: dict[str, Entry] = {}
    for e in pf.disabled:
        if e.suffix not in seen:
            off.setdefault(e.suffix, e)
    pf.disabled = list(off.values())
    return pf


def normalize_text(text: str) -> list[str]:
    """Normalize a pasted domains.txt into the canonical comparison form.
    Strip inline comments and whitespace, lowercase, sort, dedupe.

    Lines end at "\\n" only, as in `parse()`: the two must agree on what a
    line is, or the same file compares as different from itself."""
    out = set()
    for raw in text.split("\n"):
        code = raw.partition("#")[0].strip()
        if not code:
            continue
        s = normalize(code)
        if valid_hostname(s):
            out.add(s)
    return sorted(out)


# ----------------------------------------------------------------------
# Making one server's list identical to the other's
# ----------------------------------------------------------------------

# A sync that leaves the target with less than this share of its lines, or
# of its proxied names, needs a second typed confirmation.
SHRINK_RATIO = 0.5
SHRINK_WORD = i18n.SHRINK_CONFIRM


def _filled(content: bytes) -> list[bytes]:
    return [ln for ln in content.split(b"\n") if ln.strip()]


def _said(content: bytes) -> list[bytes]:
    """What a list says without its comments: each line that has something
    before the "#", as it is written, once and in order. Whatever the update
    script may read otherwise than the dashboard stays in: lines that are no
    name, the end of a Windows line, and a last line that does not end (the
    "|" here; a shell loop leaves that one out)."""
    said = (line.partition(b"#")[0].strip(b" \t")
            for line in (content + b"|").split(b"\n"))
    return list(dict.fromkeys(x for x in said if x not in (b"", b"|")))


def same_names(a: bytes, b: bytes) -> bool:
    """Are exactly the same names active in both, in the same order? Then
    going from one to the other changes nothing for any service."""
    return _said(a) == _said(b)


def sync_guard(source: bytes, target: bytes) -> dict:
    """Would writing `source` over `target` empty it, or cut it down a lot?

    `empty`: the source has no line with anything on it. Never written,
    whatever anybody confirms. `shrink`: it has less than SHRINK_RATIO of
    the target's lines, or of its proxied names."""
    src_lines, tgt_lines = len(_filled(source)), len(_filled(target))
    src_names = len(parse_bytes(source).listed)
    tgt_names = len(parse_bytes(target).listed)
    empty = src_lines == 0 and tgt_lines > 0
    shrink = not empty and (
        src_lines < tgt_lines * SHRINK_RATIO
        or src_names < tgt_names * SHRINK_RATIO)
    return {"empty": empty, "shrink": shrink,
            "source_lines": src_lines, "target_lines": tgt_lines,
            "source_names": src_names, "target_names": tgt_names}


def _line_name(line: str) -> str:
    """The name an active line proxies, or "" for a comment, a group
    marker, a disabled or a blank line."""
    code = _readable(line).partition("#")[0].strip()
    name = normalize(code) if code else ""
    return name if name and valid_hostname(name) else ""


def sync_changes(source: bytes, target: bytes) -> dict:
    """What making `target` identical to `source` does on the target.

    `start`/`stop`: names that start or stop being proxied there, decided
    by the same parser as the list (a disabled line that moves is no
    change; one that is switched on is). `lines`: the whole diff, each
    changed line marked `start`, `stop` or `text` (a comment, a group, a
    disabled line, the order: nothing that changes what is proxied)."""
    src, tgt = parse_bytes(source), parse_bytes(target)
    start = sorted(src.listed - tgt.listed)
    stop = sorted(tgt.listed - src.listed)
    s_start, s_stop = set(start), set(stop)
    old = [_readable(x) for x in tgt.lines]
    new = [_readable(x) for x in src.lines]
    lines: list[dict] = []
    other = 0
    for row in difflib.unified_diff(old, new, "the target now",
                                    "after the sync", n=2, lineterm=""):
        if row.startswith(("---", "+++")):
            continue
        sign, text = row[:1], row[1:]
        kind = ""
        if sign in "+-":
            name = _line_name(text)
            if sign == "+" and name in s_start:
                kind = "start"
            elif sign == "-" and name in s_stop:
                kind = "stop"
            else:
                kind = "text"
                other += 1
        lines.append({"sign": sign, "kind": kind, "text":
                      text if len(text) <= 400 else text[:400] + " ..."})
    diff = "\n".join(f"{x['sign']}{x['text']}" for x in lines)
    return {"start": start, "stop": stop, "other": other,
            "lines": lines[:5000], "cut": max(0, len(lines) - 5000),
            "diff": diff,
            "same": source == target, **sync_guard(source, target)}


# ----------------------------------------------------------------------
# Guarded mutation
# ----------------------------------------------------------------------

@dataclass
class Plan:
    token: str
    action: str                       # see _rebuild for the list
    target: str
    ok: bool
    # Each entry is an i18n message dict: {"en": ..., "fa": ...}
    blockers: list[dict] = field(default_factory=list)
    warnings: list[dict] = field(default_factory=list)
    notes: list[dict] = field(default_factory=list)
    diff: str = ""
    observed_subdomains: list[str] = field(default_factory=list)
    covered_by: str | None = None
    would_capture: list[str] = field(default_factory=list)
    created: float = field(default_factory=time.time)
    file_mtime: float = 0.0
    # Content hash at preview time. mtime alone is not enough: two writes in
    # the same timestamp tick (fast disks, coarse-mtime filesystems, tools that
    # preserve mtime) would look unchanged.
    file_sha256: str = ""
    # Exact file content the preview was generated from. Applied verbatim so
    # what you confirmed is byte-for-byte what gets written.
    rendered: str = ""
    # A whole-file sync (action "sync"): which way, the other server's file
    # hash at preview time, and whether it cuts the target down a lot.
    direction: str = ""
    peer_sha256: str = ""
    shrink: bool = False
    # The same names stay active, in the same order: then it is only written
    # (same_names). For the preview: a write looks at the two files again.
    names_same: bool = False
    # "Activate again": the services it restarts (sources/activation.py).
    units: list[str] = field(default_factory=list)
    # In a few words for the history, where the target does not say it.
    about: str = ""
    # An undo: the action it takes back.
    undoes: str = ""
    # Not to be applied to both servers.
    only_here: bool = False

    def to_dict(self) -> dict:
        return {
            "token": self.token, "action": self.action, "target": self.target,
            "ok": self.ok, "blockers": self.blockers,
            "warnings": self.warnings, "notes": self.notes, "diff": self.diff,
            "observed_subdomains": self.observed_subdomains,
            "covered_by": self.covered_by,
            "would_capture": self.would_capture,
            "names_same": self.names_same,
            "created": self.created,
        }


class PlanStore:
    """Short-lived plans. A plan is single-use and expires, so a stale browser
    tab cannot replay a write."""

    def __init__(self, ttl_s: int = 300):
        self.ttl_s = ttl_s
        self._plans: dict[str, Plan] = {}

    def put(self, plan: Plan) -> None:
        self._sweep()
        self._plans[plan.token] = plan

    def take(self, token: str) -> Plan | None:
        self._sweep()
        return self._plans.pop(token, None)

    def _sweep(self) -> None:
        cutoff = time.time() - self.ttl_s
        for k in [k for k, v in self._plans.items() if v.created < cutoff]:
            self._plans.pop(k, None)


def group_key(name: str) -> str:
    """A group's name as it is stored, from what somebody typed: the page
    shows "call-of-duty" as "call of duty", so both mean that one."""
    return re.sub(r"\s+", "-", (name or "").strip()).lower()


def _without_group(comment: str) -> tuple[str, str]:
    """(the comment without its group marker, the group it named)."""
    m = GROUP_INLINE_RE.search(comment)
    group = m.group(1).lower() if m else ""
    while GROUP_INLINE_RE.search(comment):
        comment = GROUP_INLINE_RE.sub("", comment)
    return " ".join(comment.split()), group


def change_notes(text: str, change: Callable[[str], str]) -> str:
    """The list with every free text in it as `change` has it: the comments,
    the reasons of switched-off lines, and what is no name. The names, their
    groups, the lines and what is switched off stay as they are."""
    out = []
    for line in text.split("\n"):
        if GROUP_OPEN_RE.match(line) or GROUP_CLOSE_RE.match(line):
            out.append(line)
            continue
        inner = _undisable(line)
        body = line if inner is None else inner
        head = line[:len(line) - len(body)]
        if head:
            keep = head.index(DISABLED_PREFIX.lstrip("# ")) + len(
                DISABLED_PREFIX.lstrip("# "))
            head = head[:keep] + change(head[keep:])
        code, sep, note = body.partition("#")
        if not valid_hostname(normalize(code.strip())):
            code = change(code)
        parts = re.split(f"({GROUP_INLINE_RE.pattern.replace('(', '(?:')})",
                         note)
        out.append(head + code + sep + "".join(
            p if i % 2 else change(p) for i, p in enumerate(parts)))
    return "\n".join(out)


def _into_group(pf: ParsedFile, line: str,
                group: str) -> tuple[int, list[str]]:
    """Where `line` goes to be in `group`, and the lines to put there: in its
    last block, after the last name there; beside its other lines where it
    has none and each is tagged by itself; else in a new block at the end.
    "" is no group."""
    lines = pf.lines
    block = spelled = ""
    after = tagged = 0
    for i, raw in enumerate(map(_readable, lines), start=1):
        if m := GROUP_OPEN_RE.match(raw):
            block = m.group(1).lower()
            if block == group:
                after = i
            continue
        if GROUP_CLOSE_RE.match(raw):
            block = ""
            continue
        inner = _undisable(raw)
        code, _, note = (raw if inner is None else inner).partition("#")
        if not valid_hostname(normalize(code.strip())):
            continue
        if block and block == group:
            after = i
        if (m := GROUP_INLINE_RE.search(note)) and m.group(1).lower() == group:
            tagged, spelled = i, m.group(1)
    if group and after:
        return after, [line]
    if group and tagged:
        return tagged, [f"{line} @group {spelled}"]
    if group:
        gap = [""] if lines and lines[-1].strip() else []
        return len(lines), [*gap, f"# @group {group}", line, "# @endgroup"]
    # A last block that nobody closed would take the name in.
    return len(lines), [*(["# @endgroup"] if block else []), line]


def _off_lines(pf: ParsedFile, name: str) -> list[int]:
    """The indices of the lines in which the dashboard has switched `name`
    off. What a hand has commented out is none."""
    out = []
    for i, raw in enumerate(map(_readable, pf.lines)):
        inner = _undisable(raw)
        if inner is not None and normalize(
                inner.partition("#")[0].strip()) == name:
            out.append(i)
    return out


def _grouped(pf: ParsedFile) -> tuple[list, list]:
    return ([(e.suffix, e.group) for e in pf.entries],
            [(e.suffix, e.group) for e in pf.disabled])


def build_add_plan(path: str, candidate: str,
                   observed_names: Sequence[str] = (),
                   comment: str = "", group: str = "") -> Plan:
    """Assemble everything a human needs to decide, and refuse outright when
    the write would be pointless or clearly wrong. `group`: where the name
    goes, one that the file has or a new one."""
    target = normalize(candidate)
    plan = Plan(token=secrets.token_urlsafe(18), action="add", target=target,
                ok=False)
    # A marker typed into the note names a group as well.
    comment, noted = _without_group(_one_line(comment).replace("#", ""))
    group = group_key(group) or noted

    if not target:
        plan.blockers.append(i18n.empty_domain())
        return plan
    if not valid_hostname(target):
        plan.blockers.append(i18n.invalid_hostname(target))
        return plan
    if group and not GROUP_NAME_RE.fullmatch(group):
        plan.blockers.append(i18n.bad_group_name(group))
        return plan

    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256

    # Guard 1: already covered.
    cover = match_suffix(target, pf)
    if cover:
        plan.covered_by = cover
        if cover == target:
            plan.blockers.append(i18n.already_listed(target))
        else:
            plan.blockers.append(i18n.already_covered(target, cover))
        return plan

    observed = sorted({normalize(n) for n in observed_names if normalize(n)})

    # Guard 2: bare root. This is the dangerous one - a root silently captures
    # every subdomain, including UDP and non-SNI services.
    subs = [n for n in observed if n != target and matches(n, target)]
    plan.observed_subdomains = subs
    if is_bare_root(target):
        plan.warnings.append(i18n.bare_root_warning(target, subs))
        plan.warnings.append(i18n.safer_alternative(target))

    # Guard 3: entries this new suffix would make redundant.
    captured = sorted(s for s in pf.active if s != target and matches(s, target))
    plan.would_capture = captured
    if captured:
        plan.warnings.append(i18n.subsumes(target, captured))

    # Informational notes.
    plan.notes.append(i18n.SNI_ONLY)
    plan.notes.append(i18n.OBSERVE_FIRST)
    plan.notes.append(i18n.MIRROR_PEER)

    if group:
        active, off = pf.group_entries(group)
        plan.notes.insert(0, i18n.add_to_group(
            target, group, sum(e.suffix != target for e in (*active, *off))))
    # Left behind, a switched-off line of this name would be the one that
    # counts as soon as the new one is switched off: in its group, not here.
    gone = _off_lines(pf, target)
    if gone:
        was = next((e.group for e in pf.disabled if e.suffix == target), "")
        plan.notes.insert(1 if group else 0, i18n.add_replaces(target, was))

    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"{target}  # added via dashboard {stamp}"
    if comment:
        line += f" - {comment[:120]}"
    at, new = _into_group(pf, line, group)
    # A new line ends like the one above it; the others keep their own end.
    rows = [(i, x) for i, x in enumerate(zip(pf.lines, pf.ends, strict=True))]
    end = pf.ends[at - 1] if at else "\n"
    rows[at:at] = [(-1, (x, end)) for x in new]
    kept = [x for i, x in rows if i not in gone]
    _render(plan, pf, [x for x, _ in kept], [e for _, e in kept])
    # The name is in the group it was asked for, and nothing else has moved.
    got = parse_bytes(to_bytes(plan.rendered))
    (before, off_before), (after, off_after) = _grouped(pf), _grouped(got)
    if (sorted(after) != sorted([*before, (target, group)])
            or off_after != [x for x in off_before if x[0] != target]):
        plan.diff = plan.rendered = ""
        plan.blockers.append(i18n.ADD_WOULD_MOVE)
        return plan
    plan.ok = True
    return plan


def _render(plan: Plan, pf: ParsedFile, new_lines: list[str],
            ends: list[str] | None = None) -> None:
    """The diff to confirm, and the file that will be written. `ends`: how
    the lines end, when some have come or gone."""
    plan.diff = _readable("".join(difflib.unified_diff(
        [line + "\n" for line in pf.lines],
        [line + "\n" for line in new_lines],
        fromfile=f"a{pf.path}", tofile=f"b{pf.path}", n=3)))
    plan.rendered = "".join(line + end for line, end in zip(
        new_lines, pf.ends if ends is None else ends, strict=True))
    was = "".join(x + end for x, end in zip(pf.lines, pf.ends, strict=True))
    plan.names_same = same_names(
        to_bytes(was if pf.closed else was.removesuffix("\n")),
        to_bytes(plan.rendered))


def to_bytes(rendered: str) -> bytes:
    return rendered.encode("utf-8", "surrogateescape")


def _copies(pf: ParsedFile, names: set[str]) -> list[int]:
    """Line numbers of every active line with one of these names. A name may
    be in the file more than once, and one copy left over keeps it proxied."""
    return sorted([e.lineno for e in pf.entries if e.suffix in names]
                  + [n for n, s in pf.duplicates if s in names])


def _still_covered(pf: ParsedFile, names: set[str]) -> list[tuple[str, str]]:
    """Which of these stay proxied once their own lines are gone."""
    rest = set(pf.active) - names
    pairs = [(n, _match_in(n, rest)) for n in sorted(names)]
    return [(n, c) for n, c in pairs if c]


def build_disable_plan(path: str, target: str, reason: str = "") -> Plan:
    """Comment a suffix out. This is the recovery path when a recent addition
    breaks something - faster and safer than deleting the line."""
    target = normalize(target)
    plan = Plan(token=secrets.token_urlsafe(18), action="disable",
                target=target, ok=False)
    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256

    hits = [e for e in pf.entries if e.suffix == target]
    if not hits:
        plan.blockers.append(
            i18n.not_active_entry(target, match_suffix(target, pf)))
        return plan

    new_lines = list(pf.lines)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    tag = f"{DISABLED_PREFIX} {stamp}"
    if reason.strip():
        tag += " - " + _clean_reason(reason)
    for n in _copies(pf, {target}):
        new_lines[n - 1] = f"{tag}{DISABLED_DELIM}{pf.lines[n - 1]}"
    covered = _still_covered(pf, {target})
    if covered:
        plan.warnings.append(i18n.still_covered(covered))

    _render(plan, pf, new_lines)
    plan.notes.append(i18n.DISABLE_NOTE)
    plan.ok = True
    return plan


# ----------------------------------------------------------------------
def build_enable_plan(path: str, target: str, reason: str = "") -> Plan:
    """Uncomment a line the dashboard previously disabled.

    The inverse of build_disable_plan, so a change made in a hurry during an
    outage can be undone in a hurry too.
    """
    target = normalize(target)
    plan = Plan(token=secrets.token_urlsafe(18), action="enable",
                target=target, ok=False)
    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256

    hits = [e for e in pf.disabled if e.suffix == target]
    if not hits:
        if any(e.suffix == target for e in pf.entries):
            plan.blockers.append(i18n.already_listed(target))
        else:
            plan.blockers.append(i18n.not_disabled(target))
        return plan

    new_lines = list(pf.lines)
    for e in hits:
        orig = _undisable(new_lines[e.lineno - 1])
        if orig is not None:
            new_lines[e.lineno - 1] = orig

    _render(plan, pf, new_lines)
    plan.notes.append(i18n.SNI_ONLY)
    plan.notes.append(i18n.MIRROR_PEER)
    plan.ok = True
    return plan


def build_group_plan(path: str, group: str, action: str,
                     reason: str = "") -> Plan:
    """Switch a whole group on or off in one guarded change.

    Groups exist because a game is several hostnames, and when one of them
    turns out to be the wrong thing to proxy you want to back out the whole
    set, not hunt for the lines. The write goes through exactly the same
    backup / diff / typed-confirmation / mandatory-restart path as a single
    domain.
    """
    group = (group or "").strip().lower()
    plan = Plan(token=secrets.token_urlsafe(18),
                action=f"group-{action}", target=group, ok=False)
    if action not in ("disable", "enable"):
        plan.blockers.append(i18n.M(f"Unknown group action {action!r}.",
                                    f"کار ناشناخته برای گروه: {i18n.ltr(repr(action))}."))
        return plan
    if not group:
        plan.blockers.append(i18n.no_group_named())
        return plan

    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256

    active, disabled = pf.group_entries(group)
    if not active and not disabled:
        plan.blockers.append(i18n.group_not_found(
            group, [g["name"] for g in pf.groups() if g["name"]]))
        return plan

    new_lines = list(pf.lines)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    touched: list[str] = []

    if action == "disable":
        if not active:
            plan.blockers.append(i18n.group_already_off(group))
            return plan
        tag = f"{DISABLED_PREFIX} {stamp}"
        if reason.strip():
            tag += " - " + _clean_reason(reason)
        touched = [e.suffix for e in active]
        for n in _copies(pf, set(touched)):
            new_lines[n - 1] = f"{tag}{DISABLED_DELIM}{pf.lines[n - 1]}"
        plan.warnings.append(i18n.group_disable_warning(group, len(touched)))
        covered = _still_covered(pf, set(touched))
        if covered:
            plan.warnings.append(i18n.still_covered(covered))
    else:
        if not disabled:
            plan.blockers.append(i18n.group_already_on(group))
            return plan
        for e in disabled:
            orig = _undisable(new_lines[e.lineno - 1])
            if orig is not None:
                new_lines[e.lineno - 1] = orig
                touched.append(e.suffix)
        plan.warnings.append(i18n.group_enable_warning(group, len(touched)))

    plan.would_capture = sorted(touched)
    _render(plan, pf, new_lines)
    plan.notes.append(i18n.MIRROR_PEER)
    plan.ok = bool(touched)
    if not plan.ok:
        plan.blockers.append(i18n.M("Nothing to change.",
                                    "چیزی برای تغییر نیست."))
    return plan


def _renamed(text: str, old: str, new: str) -> str:
    """`text` with each marker of the group `old` naming `new`."""
    def put(m: re.Match[str]) -> str:
        # Read as parse() does: 40 characters of a name count.
        mine = m.group(2)[:40].lower() == old
        return m.group(1) + (new if mine else m.group(2))
    # The first one counts, as for parse(); what follows is a note.
    return _MARKER_RE.sub(put, text, count=1)


_MARKER_RE = re.compile(r"(@group\s+)([A-Za-z0-9._\-]+)")


def build_rename_plan(path: str, group: str, name: str) -> Plan:
    """Give a group another name, in every marker of it: its blocks, the tags
    on single lines, and the lines that are switched off. A name that another
    group has makes one group of the two, which is said with both counts. No
    line changes its place and no name changes its group otherwise."""
    old, new = group_key(group), group_key(name)
    plan = Plan(token=secrets.token_urlsafe(18), action="group-rename",
                target=new, ok=False)
    if not old:
        plan.blockers.append(i18n.no_group_named())
        return plan
    if not GROUP_NAME_RE.fullmatch(new):
        plan.blockers.append(i18n.bad_group_name(new) if new
                             else i18n.RENAME_NO_NAME)
        return plan
    if old == new:
        plan.blockers.append(i18n.rename_same(new))
        return plan
    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256
    on, off = pf.group_entries(old)
    if not on and not off:
        plan.blockers.append(i18n.group_not_found(
            old, [g["name"] for g in pf.groups()]))
        return plan
    there_on, there_off = pf.group_entries(new)

    lines, notes = [], 0
    for line in pf.lines:
        inner = _undisable(line)
        body = line if inner is None else inner
        head = line[:len(line) - len(body)]
        code, sep, note = body.partition("#")
        # A note of somebody's own is no marker, whatever it mentions.
        if (code.strip() or GROUP_OPEN_RE.match(line)) and sep:
            line = head + code + sep + _renamed(note, old, new)
        elif inner is None and _renamed(note, old, new) != note:
            notes += 1
        lines.append(line)
    # Also a last line without an end stays one: else it would be news.
    _render(plan, pf, lines, pf.ends if pf.closed else [
        *pf.ends[:-1], pf.ends[-1].removesuffix("\n")])

    def moved(rows: list) -> list:
        return [(n, new if g == old else g) for n, g in rows]
    got = parse_bytes(to_bytes(plan.rendered))
    was = _grouped(pf)
    if (_grouped(got) != (moved(was[0]), moved(was[1]))
            or got.duplicates != pf.duplicates
            or [n for n, _ in got.invalid] != [n for n, _ in pf.invalid]
            or not plan.names_same):
        plan.diff = plan.rendered = ""
        plan.blockers.append(i18n.ADD_WOULD_MOVE)
        return plan
    plan.would_capture = sorted(e.suffix for e in (*on, *off))
    if there_on or there_off:
        plan.warnings.append(i18n.rename_merges(
            old, len(on), len(off), new, len(there_on), len(there_off)))
        plan.about = f"group {old} merged into {new}"
    else:
        plan.notes.append(i18n.rename_note(old, len(on), len(off), new))
        plan.about = f"group {old} renamed to {new}"
    if notes:
        plan.notes.append(i18n.rename_left(notes, old))
    plan.ok = True
    return plan


# What the operator types to confirm: there is no single name to repeat.
DEDUPE_TARGET = "remove-duplicates"


def build_dedupe_plan(path: str) -> Plan:
    """Comment out every repeated line and keep the first of each name.

    Commented out like a disabled entry rather than deleted, so nothing is
    lost and the diff shows exactly what goes. The names that are proxied do
    not change, which is checked here and not just assumed.
    """
    plan = Plan(token=secrets.token_urlsafe(18), action="dedupe",
                target=DEDUPE_TARGET, ok=False)
    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256
    if not pf.duplicates:
        plan.blockers.append(i18n.NO_DUPLICATES)
        return plan

    new_lines = list(pf.lines)
    tag = (f"{DISABLED_PREFIX} {time.strftime('%Y-%m-%d %H:%M:%S')}"
           " - duplicate")
    for lineno, _ in pf.duplicates:
        new_lines[lineno - 1] = (
            f"{tag}{DISABLED_DELIM}{pf.lines[lineno - 1]}")

    _render(plan, pf, new_lines)
    if normalize_text(plan.rendered) != pf.normalized():
        plan.blockers.append(i18n.M(
            "This would change which names are listed: not done.",
            "این کار نام‌های لیست را عوض می‌کرد: انجام نشد."))
        plan.diff = plan.rendered = ""
        return plan
    plan.notes.append(i18n.dedupe_note(len(pf.duplicates), len(pf.entries)))
    plan.ok = True
    return plan


REDUNDANT_TARGET = "disable-redundant"


def build_redundant_plan(path: str, names: Sequence[str]) -> Plan:
    """Comment out the chosen entries that a broader suffix covers anyway.

    Only those: a name that is not covered, or would not be once the others
    are gone, stops the whole plan, so nothing stops being proxied.
    """
    plan = Plan(token=secrets.token_urlsafe(18), action="redundant",
                target=REDUNDANT_TARGET, ok=False)
    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256
    chosen = {normalize(n) for n in names if isinstance(n, str)}
    if not chosen:
        plan.blockers.append(i18n.NOTHING_CHOSEN)
        return plan
    covers = dict(_still_covered(pf, chosen))
    left_out = sorted(chosen - (covers.keys() & pf.listed))
    if left_out:
        plan.blockers.append(i18n.not_redundant(left_out))
        return plan

    new_lines = list(pf.lines)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    for name, cover in covers.items():
        for n in _copies(pf, {name}):
            new_lines[n - 1] = (f"{DISABLED_PREFIX} {stamp} - covered by "
                                f"{cover}{DISABLED_DELIM}{pf.lines[n - 1]}")
    plan.would_capture = sorted(chosen)
    _render(plan, pf, new_lines)
    plan.notes.append(i18n.redundant_note(len(chosen)))
    plan.ok = True
    return plan


# What the operator types to take names out of their groups. With a space: no
# group can be called that.
NO_GROUP_TARGET = "no group"
_TAG_RE = re.compile(r"\s*@group\s+[A-Za-z0-9._\-]+")
# With the "#" of its own, if it has one that nothing else stands behind:
# "name  # a note  # @group codm".
_OWN_TAG_RE = re.compile(
    r"\s*#\s*@group\s+[A-Za-z0-9._\-]+(?=\s*(?:#|$))|" + _TAG_RE.pattern)


def _tagged(raw: str, group: str) -> str:
    """The line with its own marker naming `group`, or with none for "". The
    name, what the dashboard wrote before it and the rest of the comment stay
    as they are."""
    inner = _undisable(raw)
    line = raw if inner is None else inner
    before = raw[:len(raw) - len(line)]
    code, sep, note = line.partition("#")
    was, tag = note, _TAG_RE if group else _OWN_TAG_RE
    while tag.search(note):
        note = tag.sub("", note)
    if not group and was.lstrip().startswith("@group") \
            and note.lstrip().startswith("#"):
        note = note.lstrip()[1:]        # "name  # @group codm  # a note"
    if note == was and not group:
        return raw
    note = note.rstrip()
    if group:
        note += f" @group {group}"
    elif not note.strip():
        return before + code.rstrip()
    return before + (code if sep else code.rstrip() + "  ") + "#" + note


def _move(plan: Plan, pf: ParsedFile, names: set[str], group: str) -> bool:
    """Render the list with `names` in `group`, "" for none. Every line stays
    where it is: one that goes into a group gets its own marker, and around
    one that leaves its block the block is closed and opened again. All lines
    of a name go with it, switched-off ones and copies too: any of them may be
    the one that counts later. False if it cannot be done like that."""
    lines = [_readable(x) for x in pf.lines]
    new = list(pf.lines)
    before: dict[int, str] = {}         # a marker that comes before that line
    after: dict[int, str] = {}
    block, opened, last = "", "", -1    # `last`: one that has just left it
    for i, raw in enumerate(lines):
        if m := GROUP_OPEN_RE.match(raw):
            block, opened, last = m.group(1).lower(), pf.lines[i], -1
            continue
        if GROUP_CLOSE_RE.match(raw):
            block, last = "", -1
            continue
        inner = _undisable(raw)
        name = normalize(
            (raw if inner is None else inner).partition("#")[0].strip())
        if not valid_hostname(name):
            continue
        if name not in names:
            if last >= 0:
                after[last], last = opened, -1
            continue
        new[i] = _tagged(pf.lines[i], "" if block == group else group)
        if block and not group:
            if last < 0:
                before[i] = "# @endgroup"
            last = i
    rows: list[tuple[str, str]] = []
    for i, (line, end) in enumerate(zip(new, pf.ends, strict=True)):
        rows += [(x, end) for x in (before.get(i), line, after.get(i))
                 if x is not None]
    _render(plan, pf, [x for x, _ in rows], [e for _, e in rows])

    got = parse_bytes(to_bytes(plan.rendered))
    was, off = _grouped(pf)
    if (_grouped(got) == (
            [(n, group if n in names else g) for n, g in was],
            [(n, group if n in names else g) for n, g in off])
            and all([x for _, x in a] == [x for _, x in b] for a, b in (
                (got.duplicates, pf.duplicates),
                (got.invalid, pf.invalid)))):
        return True
    plan.diff = plan.rendered = ""
    plan.blockers.append(i18n.ADD_WOULD_MOVE)
    return False


def build_move_plan(path: str, names: Sequence[str],
                    group: str | None) -> Plan:
    """Put the chosen names, switched-off ones too, into a group that is
    there or a new one; or, with "", take them out of theirs. One preview,
    one write. No line changes its place and no other name its group."""
    key = group_key(group or "")
    plan = Plan(token=secrets.token_urlsafe(18), action="move",
                target=key or NO_GROUP_TARGET, ok=False)
    chosen = {normalize(n) for n in names if isinstance(n, str)} - {""}
    if group is None or not chosen:
        plan.blockers.append(i18n.NO_GROUP_CHOSEN if chosen
                             else i18n.NOTHING_CHOSEN)
        return plan
    if key and not GROUP_NAME_RE.fullmatch(key):
        plan.blockers.append(i18n.bad_group_name(key))
        return plan
    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256

    where = {e.suffix: e.group for e in (*pf.entries, *pf.disabled)}
    if gone := sorted(chosen - where.keys()):
        plan.blockers.append(i18n.not_in_the_list(gone))
        return plan
    moving = {n for n in chosen if where[n] != key}
    if not moving:
        plan.blockers.append(i18n.already_there(key))
        return plan
    if not _move(plan, pf, moving, key):
        return plan
    plan.would_capture = sorted(moving)
    plan.notes.append(i18n.move_note(
        len(moving), key, sum(g == key for g in where.values())))
    came: dict[str, int] = {}
    for n in moving:
        came[where[n]] = came.get(where[n], 0) + 1
    plan.notes.append(i18n.move_from(sorted(came.items())))
    if stay := len(chosen) - len(moving):
        plan.notes.append(i18n.move_stay(stay))
    plan.ok = True
    return plan


def build_tag_plan(path: str, target: str, group: str) -> Plan:
    """One name that is proxied, into a group or out of it: build_move_plan
    for programs that name the entry itself."""
    target = normalize(target)
    group = (group or "").strip().lower()
    plan = Plan(token=secrets.token_urlsafe(18), action="tag",
                target=target, ok=False)
    if group and not GROUP_NAME_RE.fullmatch(group):
        plan.blockers.append(i18n.bad_group_name(group))
        return plan

    pf = parse(path)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
        return plan
    plan.file_mtime = pf.mtime
    plan.file_sha256 = pf.sha256

    hits = [e for e in pf.entries if e.suffix == target]
    if not hits:
        plan.blockers.append(i18n.not_active_entry(
            target, match_suffix(target, pf)))
        return plan
    if hits[0].group == group:
        plan.blockers.append(i18n.already_there(group))
        return plan
    if _move(plan, pf, {target}, group):
        plan.notes.append(i18n.tag_note(target, group))
        plan.ok = True
    return plan


# systemd gives up by itself, normally after 90 s to stop a unit and another 90
# to start it, ExecStartPost scripts included. Its answer is the one to wait
# for: giving up first would report a restart as failed that still succeeds.
RESTART_TIMEOUT_S = 300


def backup(path: str, backup_dir: str, suffix: str = "") -> str:
    """A copy of the list, under its name only when it is whole and on the
    disk: half a backup must never look like one."""
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    base = os.path.basename(path)
    dest = os.path.join(backup_dir, f"{base}.{stamp}{suffix}")
    n = 0
    while os.path.exists(dest):
        n += 1
        dest = os.path.join(backup_dir, f"{base}.{stamp}.{n}{suffix}")
    # Its name does not begin like a backup's (see list_backups).
    tmp = _half_backup(path, backup_dir)
    try:
        shutil.copy2(path, tmp)
        with open(tmp, "rb") as fh:
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
    except BaseException:
        _drop(tmp)
        raise
    return dest


# A backup that somebody asked for says so in its name; its note is beside it,
# because the backup itself is the list to the byte.
MANUAL = ".manual"
MOST_NOTE = 200


def _note_file(backup_path: str) -> str:
    """Hidden: its name does not begin like a backup's."""
    folder, name = os.path.split(backup_path)
    return os.path.join(folder, f".{name}.note")


def _note_of(backup_path: str) -> str:
    try:
        with open(_note_file(backup_path), "rb") as fh:
            return _one_line(fh.read(4 * MOST_NOTE + 1).decode(
                "utf-8", "replace")).strip()[:MOST_NOTE]
    except OSError:
        return ""


def backup_by_hand(path: str, backup_dir: str, note: str = "") -> dict:
    """A backup that somebody asked for. Not while the list is written, by
    anybody: then it would be a copy of neither. Nothing is changed, and no
    other backup is touched."""
    note = _one_line(note).strip()[:MOST_NOTE]
    out: dict = {"ok": False, "name": "", "path": "", "note": note,
                 "error": None, "warning": None}
    with writing(path) as mine:
        if not mine:
            out["error"] = i18n.LIST_BEING_WRITTEN
            return out
        try:
            made = backup(path, backup_dir, MANUAL)
        except OSError as exc:
            out["error"] = i18n.backup_failed_now(exc)
            return out
    out.update(ok=True, path=made, name=os.path.basename(made))
    if note:
        try:
            _keep_note(_note_file(made), note)
        except OSError as exc:
            _drop(_note_file(made))         # half of it would say another thing
            out["note"] = ""
            out["warning"] = i18n.note_not_kept(exc)
    return out


def _keep_note(path: str, note: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(fd, "wb") as fh:
        fh.write(note.encode("utf-8", "replace"))


def active_names(path: str, group: str = "") -> tuple[ParsedFile, list[str]]:
    """The names that are proxied, in the order of the file: all, or those
    of one group."""
    pf = parse(path)
    return pf, [e.suffix for e in pf.entries if not group or e.group == group]


def _half_backup(path: str, backup_dir: str) -> str:
    return os.path.join(backup_dir, f".{os.path.basename(path)}.backup.tmp")


def _new_list(path: str) -> str:
    return os.path.realpath(path) + ".dash.tmp"


def _old_list(path: str) -> str:
    """A second name of the old list while a change runs: see _restore."""
    return os.path.realpath(path) + ".dash.old"


def _drop(tmp: str) -> None:
    with suppress(OSError):
        os.unlink(tmp)


def tidy(path: str, backup_dir: str) -> None:
    """What a write that was cut off (the power went) may have left beside
    the list. At the start; not while somebody writes."""
    left = [f for f in (_new_list(path), _old_list(path),
                        _half_backup(path, backup_dir)) if os.path.lexists(f)]
    if left:
        with writing(path) as mine:
            for tmp in left if mine else ():
                _drop(tmp)


# When a backup was made, as its name says it, in this server's time:
# `.20261220-161225` (backup() and REMOTE_APPLY; `.1` after it is the second
# one in that second), and by hand `.2026-11-23-1448`. Before or after it may
# be anything: `.before-sync.`, `.peer`, `.sync`.
_MADE = re.compile(r"(?<!\d)(20\d\d)(-?)(\d\d)\2(\d\d)[-_T]?(\d\d):?(\d\d)"
                   r"(?::?(\d\d))?(?!\d)(?:\.(\d{1,4})(?=\.|$))?")


def backup_made(name: str) -> tuple[float, int] | None:
    """(seconds, which one of that second) from a backup's name; None if it
    has no time, or none that exists."""
    for m in _MADE.finditer(name):
        y, _, mo, d, h, mi, sec, nth = m.groups()
        try:
            when = datetime.datetime(int(y), int(mo), int(d), int(h), int(mi),
                                     int(sec or 0))
            return when.timestamp(), int(nth or 0)
        except (ValueError, OverflowError):
            continue
    return None


def list_backups(backup_dir: str, base: str = "domains.txt") -> list[dict]:
    """The backups of the list, the last one made first. `at`: when it was
    made, by its name; `at_from` is `file` where the name does not say it
    and the file's own time stands in. `mtime`: that time, which is mostly
    when the list in it was last changed (backup() keeps it).

    A link that leads out of the folder is no backup."""
    folder = os.path.realpath(backup_dir)
    try:
        names = os.listdir(backup_dir)
    except OSError:
        return []
    out = []
    for n in names:
        if not n.startswith(base):
            continue
        full = os.path.join(backup_dir, n)
        try:
            st = os.stat(full)
        except OSError:
            continue
        if not os.path.isfile(full) or os.path.commonpath(
                [folder, os.path.realpath(full)]) != folder:
            continue
        made = backup_made(n[len(base):])
        out.append((made or (st.st_mtime, 0), n, {
            "name": n, "path": full, "mtime": st.st_mtime,
            "at": made[0] if made else st.st_mtime,
            "at_from": "name" if made else "file", "size": st.st_size,
            "manual": n.endswith(MANUAL),
            "note": _note_of(full) if n.endswith(MANUAL) else ""}))
    return [b for *_, b in sorted(out, key=lambda x: x[:2], reverse=True)]


def _for_diff(text: str) -> list[str]:
    """The lines, each with an end: a last one without would run into the
    next line of the diff. As diff and git say it."""
    lines = text.splitlines(True)
    if lines and not lines[-1].endswith(("\n", "\r")):
        lines[-1] += "\n\\ No newline at end of file\n"
    return lines


def diff_backup(backup_path: str, current_path: str) -> str:
    try:
        with open(backup_path, encoding="utf-8", errors="replace") as fh:
            old = _for_diff(fh.read())
        with open(current_path, encoding="utf-8", errors="replace") as fh:
            new = _for_diff(fh.read())
    except OSError as exc:
        return f"error: {exc}"
    return "".join(difflib.unified_diff(
        old, new, fromfile=os.path.basename(backup_path),
        tofile="current " + os.path.basename(current_path), n=3))


# What a plan written by apply_plan may be. A sync has a route of its own.
LOCAL_ACTIONS = ("add", "disable", "enable", "tag", "move",
                 "group-disable", "group-enable", "group-rename", "dedupe",
                 "redundant", "undo")


def not_applicable(plan: Plan, path: str) -> dict | None:
    """Why this plan must not be written to `path`, or None. Above all: the
    file changed since the plan was built."""
    if not plan.ok:
        return i18n.apply_blocked()
    if plan.action not in LOCAL_ACTIONS:
        return i18n.PLAN_OTHER_ROUTE
    return changed_since(plan, path)


def changed_since(plan: Plan, path: str) -> dict | None:
    """The file is not the one the preview was made from any more: why, or
    None."""
    try:
        current_mtime = os.path.getmtime(path)
    except OSError as exc:
        return i18n.failed_with(f"Cannot look at {path}",
                                f"{i18n.ltr(path)} دیده نمی‌شود", exc)
    if plan.file_mtime and abs(current_mtime - plan.file_mtime) > 0.001:
        return i18n.file_changed()
    if plan.file_sha256:
        try:
            with open(path, "rb") as fh:
                current_sha = hashlib.sha256(fh.read()).hexdigest()
        except OSError as exc:
            return i18n.failed_with(f"Cannot read {path}",
                                    f"{i18n.ltr(path)} خوانده نمی‌شود", exc)
        if current_sha != plan.file_sha256:
            return i18n.file_changed()
    return None


def apply_plan(plan: Plan, path: str, backup_dir: str,
               update_script: str, restart_units: Sequence[str],
               timeout: int = 120, table: str = "") -> dict:
    """Write, regenerate, restart. Never regenerate without restarting; and
    neither if the active names stay the same (_put_in_place).

    sniproxy reads its config only at startup. Regenerating without a restart
    leaves the stale routing table live in memory while the file on disk looks
    correct - a failure mode that cost an entire debugging session.

    `table`: the file the update script makes, for its time (keep_time).
    """
    result = {"ok": False, "steps": [], "backup": None, "error": None}
    with writing(path) as mine:
        if not mine:
            result["error"] = i18n.LIST_BEING_WRITTEN
            return result
        return _apply_locked(plan, path, backup_dir, update_script,
                             restart_units, timeout, result, table)


def _apply_locked(plan: Plan, path: str, backup_dir: str,
                  update_script: str, restart_units: Sequence[str],
                  timeout: int, result: dict, table: str) -> dict:
    def step(name, ok, detail=""):
        result["steps"].append({"name": name, "ok": bool(ok),
                                "detail": detail[-4000:]})

    result["error"] = not_applicable(plan, path)
    if result["error"]:
        return result

    try:
        bak = backup(path, backup_dir)
        result["backup"] = bak
        step("backup", True, bak)
    except OSError as exc:
        result["error"] = i18n.backup_failed(str(exc))
        step("backup", False, str(exc))
        return result

    # What the preview rendered, and not made again: the file is still the
    # one it was made from (not_applicable, above, looked at its hash).
    try:
        new_content = _rebuild(plan, path)
    except Exception as exc:  # noqa: BLE001 - surfaced to the user
        result["error"] = i18n.failed_with(
            "The new content of the file could not be made",
            "محتوای تازهٔ فایل ساخته نشد", exc)
        step("write", False, str(exc))
        return result
    return _put_in_place(to_bytes(new_content), path, bak,
                         update_script, restart_units, timeout, result,
                         plan.file_sha256, table)


def made_table(path: str) -> tuple[list[bytes], os.stat_result] | None:
    """What the update script has made: the names in it, and its times."""
    try:
        with open(path, "rb") as fh:
            return _said(fh.read()), os.fstat(fh.fileno())
    except OSError:
        return None


def keep_time(path: str, was: tuple | None) -> None:
    """The update script has written it once more: if it says the same as
    before (`was`, from made_table), it keeps its time. Who has read it has
    missed nothing, and would be called out of date (sysinfo.staleness)."""
    now = made_table(path) if was else None
    if now and was and now[0] == was[0]:
        with suppress(OSError):
            os.utime(path, ns=(was[1].st_atime_ns, was[1].st_mtime_ns))


def _put_in_place(content: bytes, path: str, bak: str, update_script: str,
                  restart_units: Sequence[str], timeout: int,
                  result: dict, expected: str, table: str = "") -> dict:
    """Write, regenerate, restart; `bak` goes back if that does not work, and
    the services with it (_roll_back). So wherever the change came from: made
    here, or on the other server; over SSH peer.REMOTE_APPLY does the same.

    With exactly the same active names in the file as before, whatever the
    change was called, it is only written: a restart of dnsdist costs its
    users a minute of wrong answers. The file then keeps its time, which
    stands for when the names in it last changed: the services have read them
    if they are younger than that, and have not if they are older
    (sysinfo.staleness), as before this write."""
    def step(name, ok, detail=""):
        result["steps"].append({"name": name, "ok": bool(ok),
                                "detail": detail[-4000:]})

    try:
        with open(path, "rb") as fh:
            before, like = fh.read(), os.fstat(fh.fileno())
        if expected and hashlib.sha256(before).hexdigest() != expected:
            # By hand, while the backup was made.
            result["error"] = i18n.file_changed()
            step("write", False, "the file changed just now")
            return result
        same = same_names(before, content)
        _drop(_old_list(path))
        with suppress(OSError):         # not on every kind of disk
            os.link(os.path.realpath(path), _old_list(path))
        _atomic_write(path, content, like if same else None)
        step("write", True, f"{len(content.splitlines())} lines")
        # As long as this stands on the disk: see lastchange.py.
        result["wrote"] = {"before": hashlib.sha256(before).hexdigest(),
                           "after": hashlib.sha256(content).hexdigest()}
    except OSError as exc:
        # The live list was not touched, so there is nothing to put back.
        result["error"] = i18n.failed_with(
            "Writing failed; the list is unchanged",
            "نوشتن شکست خورد؛ لیست تغییر نکرد", exc)
        step("write", False, str(exc))
        return result
    result["names_same"] = same
    if same:
        step("same-names", True, "nothing regenerated, nothing restarted")
        result["ok"] = True
        return result

    # Regenerate.
    made = made_table(table) if table else None
    rc, out = _run([update_script], timeout)
    step("update-script", rc == 0, out)
    if rc != 0:
        result["error"] = i18n.script_failed(update_script, rc)
        if (_restore(bak, path, result)
                and _run([update_script], timeout)[0] == 0):
            keep_time(table, made)
        if not unread(path):
            # The script may restart services itself. One that is down now is
            # down since this; those that run have read what they had to.
            _unread(path, True, ahead=-time.time())
        return _say_edit(result)

    # Restart - mandatory, not optional. Until all of them have it, the list
    # is one that somebody has yet to read.
    _unread(path, bool(restart_units))
    for unit in restart_units:
        rc, out = _run(["systemctl", "restart", unit], RESTART_TIMEOUT_S)
        step(f"restart {unit}", rc == 0, out)
        if rc != 0:
            _roll_back(bak, path, update_script, restart_units, unit,
                       timeout, result)
            return _say_edit(result)

    _unread(path, False)
    result["ok"] = True
    return result


def reached_services(result: dict) -> bool:
    """Has this write run the update script, which may restart services
    itself, or restarted one?"""
    return any(s["name"].startswith(("update-script", "restart "))
               for s in result.get("steps") or [])


def unread_path(path: str) -> str:
    """Beside the list while a restart with it is due. Its time is when that
    began: a unit that has run since before that has not read the list
    (state.py asks sysinfo.staleness). The list's own time cannot say it: a
    unit that was restarted has read it, and the next one may not have."""
    return lock_path(path).removesuffix("lock") + "unread"


def _unread(path: str, due: bool, units: Sequence[str] = (),
            ahead: float = 0, unmade: bool = False) -> None:
    """`units`: only these have yet to read it; none named, all of them.
    `ahead`: seconds from now, so that also who has just started counts as
    not having read it. `unmade`: the update script has yet to work with
    this list."""
    mark = unread_path(path)
    _drop(mark)
    if due:
        with suppress(OSError):
            with open(mark, "w", encoding="utf-8") as fh:
                fh.writelines(f"{u}\n" for u in (*units,
                                                 *([_UNMADE] * unmade)))
            if ahead:
                os.utime(mark, (time.time() + ahead,) * 2)


# In the mark, as no unit is called.
_UNMADE = "!update-script"


@dataclass
class Unread:
    """The mark that a restart is due: since when, and of which units
    (none named: of all). `unmade`: the update script failed then, so a
    restart alone is not enough."""
    at: float
    units: frozenset[str]
    unmade: bool = False

    def covers(self, unit: str) -> bool:
        return not self.units or unit in self.units


def unread(path: str) -> Unread | None:
    try:
        with open(unread_path(path), encoding="utf-8",
                  errors="replace") as fh:
            said = frozenset(fh.read().split())
            return Unread(os.fstat(fh.fileno()).st_mtime,
                          said - {_UNMADE}, _UNMADE in said)
    except OSError:
        return None


def apply_from_peer(content: bytes, expected_sha256: str, path: str,
                    backup_dir: str, update_script: str,
                    restart_units: Sequence[str],
                    timeout: int = 120, suffix: str = ".peer",
                    allow_shrink: bool = True, table: str = "") -> dict:
    """The other server's half of "apply to both", received through the
    peer API. The same path as a change made here: the list's write lock,
    a backup, the file checked against the hash the other server read,
    write, regenerate, restart, and the old list back if a restart fails.
    The other server writes its own list only if this one took the change, so
    the two stay the same.

    `state` is the list this server has afterwards: changed or unchanged.
    `differs`: refused because the file is not the one the other server
    read.

    A list is never emptied this way, and with `allow_shrink` False (a
    whole-file sync that nobody confirmed as a shrink) it is not cut to
    less than half either: see sync_guard."""
    result = {"ok": False, "steps": [], "backup": None, "error": None,
              "state": "unchanged", "differs": False}
    with writing(path) as mine:
        if not mine:
            result["error"] = i18n.LIST_BEING_WRITTEN
            return result
        try:
            with open(path, "rb") as fh:
                current = fh.read()
        except OSError as exc:
            result["error"] = i18n.failed_with(
                f"Cannot read {path}", f"{i18n.ltr(path)} خوانده نمی‌شود", exc)
            return result
        if hashlib.sha256(current).hexdigest() != expected_sha256:
            result["differs"] = True
            result["error"] = i18n.PEER_LIST_CHANGED
            return result
        guard = sync_guard(content, current)
        if guard["empty"] or (guard["shrink"] and not allow_shrink):
            result["error"] = (i18n.SYNC_EMPTY if guard["empty"]
                               else i18n.sync_shrink(guard))
            result["steps"].append({"name": "guard", "ok": False,
                                    "detail": result["error"]["en"]})
            return result
        if current == content:
            result.update(ok=True, state="unchanged")
            result["steps"].append({"name": "same", "ok": True,
                                    "detail": "already this list"})
            return result
        try:
            bak = backup(path, backup_dir, suffix)
            result["backup"] = bak
            result["steps"].append({"name": "backup", "ok": True,
                                    "detail": bak})
        except OSError as exc:
            result["error"] = i18n.backup_failed(str(exc))
            result["steps"].append({"name": "backup", "ok": False,
                                    "detail": str(exc)})
            return result
        _put_in_place(content, path, bak, update_script, restart_units,
                      timeout, result, expected_sha256, table)
        if result["ok"]:
            result["state"] = "changed"
            return result
        if result["error"] == i18n.file_changed():
            result.update(differs=True, error=i18n.PEER_LIST_CHANGED)
            return result
        if result.get("not_restored"):
            result["state"] = "changed"
    return result


def _roll_back(bak: str, path: str, update_script: str,
               restart_units: Sequence[str], failed: str, timeout: int,
               result: dict) -> None:
    """The restart of `failed` did not work after the new list was written:
    the old one goes back, is generated again and every unit restarted with
    it. Once: what does not work now is said, with which list is where, and
    left to a person.

    If the update script fails too, what it made is not to be trusted: then
    only `failed` is tried again, which may be down, and nothing that runs is
    stopped."""
    def step(name, ok, detail=""):
        result["steps"].append({"name": name, "ok": bool(ok),
                                "detail": detail[-4000:]})

    result["error"] = i18n.restart_failed(failed)
    if not _restore(bak, path, result):
        result["error"] = i18n.and_running(result["error"], restart_units,
                                           failed)
        return
    result["rolled_back"] = True
    rc, out = _run([update_script], timeout)
    made = rc == 0
    step("rollback update-script", made, out)
    _unread(path, True)                     # now for the old list
    again = {}
    for unit in restart_units if made else [failed]:
        rc, out = _run(["systemctl", "restart", unit], RESTART_TIMEOUT_S)
        step(f"rollback restart {unit}", rc == 0, out)
        again[unit] = rc == 0
    if made and all(again.values()):
        _unread(path, False)
    elif not made:
        # Nor has `failed` read a list that could be named.
        _unread(path, True, ahead=1)
    result["error"] = i18n.rolled_back(restart_units, failed, update_script,
                                       made, again)


def _rebuild(plan: Plan, path: str) -> str:
    """Return exactly the content the preview showed.

    apply_plan has already verified the file has not changed since the plan
    was built, so replaying the stored render is both safe and guarantees that
    what you confirmed in the diff is what lands on disk.
    """
    if not plan.rendered:
        raise ValueError("plan carries no rendered content - re-run preview")
    if plan.action not in LOCAL_ACTIONS:
        raise ValueError(f"unknown action {plan.action!r}")
    return plan.rendered


def lock_path(path: str) -> str:
    """The file both writers of the list lock: this dashboard, and the other
    server's when it applies a change here (peer.REMOTE_APPLY). Hidden, so
    that it is no backup even in a backup_dir that is the list's own."""
    real = os.path.realpath(path)
    return os.path.join(os.path.dirname(real),
                        "." + os.path.basename(real) + ".dash.lock")


@contextmanager
def writing(path: str) -> Iterator[bool]:
    """Hold the list's write lock for a whole change: write, regenerate,
    restart. Yields False if another writer has it; nobody waits for it."""
    try:
        import fcntl
    except ImportError:             # not Linux: nothing else writes there
        yield True
        _drop(_old_list(path))
        return
    try:
        fd = os.open(lock_path(path), os.O_WRONLY | os.O_CREAT, 0o600)
    except OSError:
        # The directory is not writable: then the list cannot be written
        # either, and that says so better.
        yield True
        return
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            _drop(_old_list(path))      # the change is over
            # Not only closed: see oplock.let_go.
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _atomic_write(path: str, content: bytes,
                  like: os.stat_result | None = None) -> None:
    """The file is the old one or the new one at every moment, never a part
    of either: the new content goes to a file beside it, which takes its
    place when it is whole and on the disk. If that fails, nothing has
    changed and nothing is left behind. `like`: whose times to take over."""
    # A symlink stays one: the file it points to is the one to replace.
    path = os.path.realpath(path)
    tmp = _new_list(path)
    st = None
    try:
        st = os.stat(path)
    except OSError:
        pass
    try:
        with open(tmp, "wb") as fh:
            fh.write(content)
            fh.flush()
            if st is not None:
                try:
                    os.chown(tmp, st.st_uid, st.st_gid)
                except (OSError, AttributeError):
                    pass
                os.chmod(tmp, st.st_mode & 0o7777)
            if like is not None:
                os.utime(tmp, ns=(like.st_atime_ns, like.st_mtime_ns))
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        _drop(tmp)
        raise


def _restore(bak: str, path: str, result: dict) -> bool:
    """The backup of just now goes back, with its time: the services run
    with that list, so it is not one they have yet to read. If it cannot,
    the list stays the new one, whole, and `error` says so.

    The old list itself still has a second name (_old_list), and taking its
    old one back needs no space: the disk is mostly full when this fails."""
    try:
        with open(bak, "rb") as fh:
            content = fh.read()
            like = os.fstat(fh.fileno())
        _keep_edit(bak, path, result)
        try:
            with open(_old_list(path), "rb") as fh:
                same = fh.read() == content
            if same:
                os.replace(_old_list(path), os.path.realpath(path))
        except OSError:
            same = False
        if not same:
            _atomic_write(path, content, like)
    except OSError as exc:
        result["steps"].append({"name": "restore-backup", "ok": False,
                                "detail": str(exc)})
        result["not_restored"] = True
        result["error"] = i18n.not_restored(result["error"], exc,
                                            os.path.basename(bak))
        return False
    result["steps"].append({"name": "restore-backup", "ok": True,
                            "detail": bak})
    result.pop("wrote", None)
    return True


def _keep_edit(bak: str, path: str, result: dict) -> None:
    """A change takes a minute, and somebody may have edited the list by hand
    meanwhile. The old list goes back all the same, for the services are down
    without it, but what they wrote is not lost."""
    after = (result.get("wrote") or {}).get("after")
    try:
        with open(path, "rb") as fh:
            if not after or hashlib.sha256(fh.read()).hexdigest() == after:
                return
        result["edited"] = ""
        result["edited"] = os.path.basename(
            backup(path, os.path.dirname(bak), ".edited"))
    except OSError:
        pass
    result["steps"].append({"name": "keep-edit", "ok": bool(
        result.get("edited")), "detail": result.get("edited", "")})


def _say_edit(result: dict) -> dict:
    if "edited" in result:
        result["error"] = i18n.edit_kept(result["error"], result["edited"])
    return result


RESTORE_ACTION = "restore"
DIFF_ROWS = 5000        # of a preview; how many more there are is said


def build_restore_plan(backup_path: str, path: str, name: str) -> Plan:
    """Putting a backup back, previewed like any other change: what it would
    change in the list as it is now, the list's hash and mtime to check at
    apply, and the backup's name to type. Refused if it would leave the list
    empty, or would change nothing."""
    plan = Plan(token=secrets.token_urlsafe(18), action=RESTORE_ACTION,
                target=name, ok=False)
    try:
        with open(backup_path, "rb") as fh:
            content = fh.read()
        mtime = os.path.getmtime(path)
        with open(path, "rb") as fh:
            current = fh.read()
    except OSError as exc:
        plan.blockers.append(i18n.failed_with(
            "The files cannot be read", "فایل‌ها خوانده نمی‌شوند", exc))
        return plan
    plan.file_mtime = mtime
    plan.file_sha256 = hashlib.sha256(current).hexdigest()
    plan.rendered = content.decode("utf-8", "surrogateescape")
    plan.names_same = same_names(current, content)
    rows = list(difflib.unified_diff(
        _for_diff(_readable(current.decode("utf-8", "surrogateescape"))),
        _for_diff(_readable(plan.rendered)),
        fromfile="the list now", tofile=name, n=2))
    plan.diff = "".join(rows[:DIFF_ROWS])
    guard = sync_guard(content, current)
    if content == current:
        plan.blockers.append(i18n.RESTORE_SAME)
    elif guard["empty"]:
        plan.blockers.append(i18n.RESTORE_EMPTY)
    else:
        plan.ok = True
        if guard["shrink"]:
            plan.warnings.append(i18n.restore_shrink(guard))
        if len(rows) > DIFF_ROWS:
            plan.warnings.append(i18n.diff_cut(len(rows) - DIFF_ROWS))
    return plan


def apply_restore_plan(plan: Plan, path: str, backup_dir: str,
                       update_script: str, restart_units: Sequence[str],
                       timeout: int = 120, table: str = "") -> dict:
    """Write what the preview showed, under the list's write lock, only if
    the list is still the one the preview was made from: a backup of it
    first, then regenerate and restart, as for every other change."""
    result = {"ok": False, "steps": [], "backup": None, "error": None}
    if plan.action != RESTORE_ACTION or not plan.ok:
        result["error"] = (i18n.PLAN_OTHER_ROUTE if plan.ok
                           else i18n.apply_blocked())
        return result
    with writing(path) as mine:
        if not mine:
            result["error"] = i18n.LIST_BEING_WRITTEN
            return result
        try:
            current_mtime = os.path.getmtime(path)
            with open(path, "rb") as fh:
                current = fh.read()
        except OSError as exc:
            result["error"] = i18n.failed_with(
                f"Cannot read {path}", f"{i18n.ltr(path)} خوانده نمی‌شود", exc)
            return result
        if (abs(current_mtime - plan.file_mtime) > 0.001
                or hashlib.sha256(current).hexdigest() != plan.file_sha256):
            result["error"] = i18n.file_changed()
            return result
        content = to_bytes(plan.rendered)
        if sync_guard(content, current)["empty"]:
            result["error"] = i18n.RESTORE_EMPTY
            return result
        try:
            pre = backup(path, backup_dir)
            result["backup"] = pre
            result["steps"].append({"name": "backup-current", "ok": True,
                                    "detail": pre})
        except OSError as exc:
            result["error"] = i18n.backup_failed(str(exc))
            result["steps"].append({"name": "backup-current", "ok": False,
                                    "detail": str(exc)})
            return result
        return _put_in_place(content, path, pre, update_script,
                             restart_units, timeout, result,
                             plan.file_sha256, table)


def _run(cmd: Sequence[str], timeout: int) -> tuple[int, str]:
    """What takes too long is ended with all that it has started: a child that
    went on would still write for the list that is not there any more."""
    try:
        with subprocess.Popen(
                list(cmd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, text=True, encoding="utf-8",
                errors="replace", start_new_session=True) as proc:
            try:
                out, err = proc.communicate(timeout=timeout)
            except BaseException:
                with suppress(OSError, AttributeError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.kill()
                raise
    except FileNotFoundError:
        return 127, f"{cmd[0]}: not found"
    except OSError as exc:              # not executable, no #! line, ...
        return 126, f"{cmd[0]}: {exc.strerror or exc}"
    except subprocess.TimeoutExpired:
        return 124, f"{cmd[0]}: timed out after {timeout}s"
    return proc.returncode, ((out or "") + (err or "")).strip()


def diff_lists(mine: Sequence[str], theirs: Sequence[str],
               my_name: str = "this", their_name: str = "peer") -> dict:
    a, b = set(mine), set(theirs)
    only_mine, only_theirs = sorted(a - b), sorted(b - a)
    return {
        "only_mine": only_mine,
        "only_theirs": only_theirs,
        "both": sorted(a & b),
        "my_name": my_name,
        "their_name": their_name,
        "in_sync": a == b,
        "message": (i18n.peer_in_sync() if a == b else
                    i18n.peer_diverged(len(only_mine), len(only_theirs),
                                       my_name, their_name)),
    }


def selftest(path: str) -> int:
    print("--- suffix matching ---")
    cases = [
        ("a.b.example.com", "example.com", True),
        ("example.com", "example.com", True),
        ("notexample.com", "example.com", False),
        ("example.com.evil.net", "example.com", False),
        ("west-gvoice.codmwest.com", "codmwest.com", True),
    ]
    bad = 0
    for host, suf, want in cases:
        got = matches(host, suf)
        flag = "ok " if got == want else "FAIL"
        if got != want:
            bad += 1
        print(f"  {flag} matches({host!r}, {suf!r}) = {got}")

    print("\n--- bare-root detection ---")
    for name, want in [("example.com", True), ("a.example.com", False),
                       ("shop.co.uk", True), ("a.shop.co.uk", False),
                       ("west-tdm.codmwest.com", False)]:
        got = is_bare_root(name)
        flag = "ok " if got == want else "FAIL"
        if got != want:
            bad += 1
        print(f"  {flag} is_bare_root({name!r}) = {got}")

    print(f"\n--- {path} ---")
    pf = parse(path)
    if pf.error:
        print(f"  error: {pf.error}")
        return 1
    print(f"  {len(pf.entries)} active entries, "
          f"{len(pf.duplicates)} duplicates, {len(pf.invalid)} invalid")
    for lineno, s in pf.duplicates[:10]:
        print(f"    duplicate line {lineno}: {s}")
    for lineno, raw in pf.invalid[:10]:
        print(f"    invalid  line {lineno}: {raw!r}")
    red = pf.redundant()
    if red:
        print(f"  {len(red)} redundant entries (already covered):")
        for s, cover in red[:10]:
            print(f"    {s}  <- covered by {cover}")
    print("  first 10 active:", pf.normalized()[:10])
    return 1 if bad else 0
