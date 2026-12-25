"""ufw rules for the dashboard's own port.

With ufw on, a port that nobody opened is closed, whatever the allow-list
says. So when who may connect changes, the rules follow: one rule for each
allowed address, or for the trusted proxy only, on the dashboard's port, and
one for each address that an API token may be used from.
The other server of a pair always gets one (PEER_COMMENT), for as long as it
is paired: it comes straight to this port, whoever else may, or whatever
proxy the people come through.

Only rules with one of the three comments are ever added or removed. ufw itself
is never turned on or off, its default policy is never changed, and any other
rule, also one for the same port that somebody added by hand, stays: where
there is one for an address already, ours is not added, because ufw would put
it in the place of theirs. Without ufw, or with it off, nothing is changed; if
iptables would still drop the port, or firewalld or nftables may, that is
said, with the command, and nothing more.

The rules follow from the config, so whatever brings an older config back
(the 2-minute revert) brings the older rules back too.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import shutil
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from .config import LOOPBACK, Config
from .i18n import M, Msg
from .systems import Tokens

COMMENT = "smartdns-dashboard"
# The rule of the paired server. A comment of its own says which one goes when
# the two are unpaired; versions before 1.9.7 leave it alone.
PEER_COMMENT = "smartdns-dashboard-peer"
# The rules for the addresses of API tokens, since 1.10.1: they go with the
# last token that names the address, whatever else stays.
TOKEN_COMMENT = "smartdns-dashboard-token"
TIMEOUT_S = 15

# [ 3] 9443/tcp                   ALLOW IN    192.0.2.5          # smartdns-dashboard
_RULE = re.compile(
    r"^\[\s*(?P<num>\d+)\]\s+(?P<to>\S.*?)\s+(?P<action>ALLOW|DENY|REJECT|"
    r"LIMIT)(?:\s+(?P<dir>IN|OUT|FWD))?\s+(?P<src>\S.*?)"
    r"(?:\s+#\s*(?P<comment>.*?))?\s*$")
_PORTS = re.compile(r"^(\d+(?::\d+)?(?:,\d+(?::\d+)?)*)$")
# Profiles of applications have names here, not ports. This one is common.
_PROFILES = {"OpenSSH": "22/tcp"}

YES, NO, MAYBE = "yes", "no", "maybe"
IN, OUT, UNSURE = "in", "out", "unsure"
EVERYBODY = "0.0.0.0/0"


@dataclass
class Rule:
    num: int
    source: str
    port: int | None                # if it is about exactly one
    proto: str
    ours: bool
    peer: bool = False              # ours, and for the paired server
    token: bool = False             # ours, and for a system with a token
    lets_in: bool = True            # ALLOW or LIMIT, for what comes in
    incoming: bool = True
    v6: bool = False                # holds for IPv6 only, else for IPv4 only
    # From, to. None: not known, as for the profile of an application.
    ports: list[tuple[int, int]] | None = None
    dest: str = ""                  # an address of this machine
    plain: bool = True              # asks for nothing that is not above
    text: str = ""


@dataclass
class Report:
    """What was found and done. `state`: active, inactive, missing or
    unknown (ufw did not answer)."""
    state: str = "unknown"
    rules: list[Rule] = field(default_factory=list)       # ours, after
    all: list[Rule] = field(default_factory=list)         # everybody's
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    warnings: list[Msg] = field(default_factory=list)

    def public(self) -> dict:
        return {"state": self.state,
                "rules": [{"source": r.source, "port": r.port,
                           "proto": r.proto} for r in self.rules],
                "added": self.added, "removed": self.removed,
                "failed": self.failed, "warnings": self.warnings}


# What runs ufw and iptables; a test puts a pretend one here.
_runner: Callable = subprocess.run


def _run(run: Callable | None,
         args: list[str]) -> subprocess.CompletedProcess:
    return (run or _runner)(args, capture_output=True, text=True,
                            timeout=TIMEOUT_S)


def _ends(text: str) -> tuple[str, str, str, bool]:
    """One side of a rule: (address, ports, proto, nothing else in it)."""
    text = re.sub(r"\s*\((v6|out|log|log-all)\)", "", text).strip()
    text, _, iface = text.partition(" on ")
    text = _PROFILES.get(text, text)
    addr = ports = proto = ""
    for word in text.split():
        head, slash, tail = word.rpartition("/")
        if slash and tail.isalpha():
            word, proto = head, tail
        if word == "Anywhere":
            continue
        if _PORTS.match(word):
            ports = word
            continue
        try:
            ipaddress.ip_network(word, strict=False)
            addr = word
        except ValueError:
            ports = "?"
    return addr, ports, proto, not iface


def parse(text: str) -> tuple[str, list[Rule]]:
    """`ufw status numbered`: its status and every rule in it, in the order
    in which ufw asks them."""
    state, rules = "unknown", []
    for line in text.splitlines():
        line = line.rstrip()
        if line.startswith("Status:"):
            state = line.split(":", 1)[1].strip().lower() or "unknown"
            continue
        m = _RULE.match(line)
        if not m:
            continue
        dest, port_s, proto, plain = _ends(m["to"])
        src, src_ports, src_proto, src_plain = _ends(m["src"])
        ports = ([(0, 65535)] if not port_s else None if port_s == "?" else
                 [(int(a), int(b or a)) for a, _, b in
                  (p.partition(":") for p in port_s.split(","))])
        comment = (m["comment"] or "").strip()
        incoming = m["dir"] in (None, "IN")
        rules.append(Rule(
            int(m["num"]), src or "Anywhere",
            int(port_s) if port_s.isdigit() else None,
            proto or src_proto or "any",
            comment in (COMMENT, PEER_COMMENT, TOKEN_COMMENT),
            comment == PEER_COMMENT, comment == TOKEN_COMMENT,
            m["action"] in ("ALLOW", "LIMIT") and incoming, incoming,
            "(v6)" in m["to"] + m["src"] or ":" in src + dest, ports, dest,
            plain and src_plain and not src_ports,
            " ".join(f"{m['to']} {m['action']} {m['src']}".split())))
    return state, rules


def _loopback(entry: str) -> bool:
    try:
        return ipaddress.ip_network(entry, strict=False).is_loopback
    except ValueError:
        return entry in LOOPBACK


def wanted(cfg: Config) -> list[str] | None:
    """The sources that should have a rule. None: nobody is named, so
    nothing is opened (and nothing that is open for this port is closed)."""
    if not cfg.is_public_bind:
        return []                       # nothing from outside reaches it
    if cfg.behind_proxy:
        proxies = [p.strip() for p in cfg.forwarded_allow_ips.split(",")
                   if p.strip()]
        if not proxies or "*" in proxies:
            return None                 # no address to open it for
        return sorted({p for p in proxies if not _loopback(p)})
    if not cfg.allow_ips:
        return None
    return sorted({e.strip() for e in cfg.allow_ips
                   if e.strip() and not _loopback(e.strip())})


def partner(cfg: Config) -> str | None:
    """The paired server's address, which gets a rule whatever wanted() says.
    None if there is no such server, or nothing from outside gets here."""
    from . import peerapi  # it is much more than this needs

    host = cfg.peer_host.strip()
    if (not cfg.is_public_bind or not peerapi.paired(cfg)
            or not peerapi.is_ip(host) or _loopback(host)):
        return None
    return host


def systems(cfg: Config) -> list[str]:
    """Where the API tokens may come from: each gets a rule too, whatever the
    allow-list says. Through a trusted proxy they come from the proxy."""
    if not cfg.is_public_bind or cfg.behind_proxy:
        return []
    return [a for a in Tokens(cfg).sources() if not _loopback(a)]


def _on_port(cfg: Config, r: Rule) -> bool:
    return r.port == cfg.port and r.proto in ("tcp", "any")


def _covers(rule: str, source: str) -> bool:
    """Does a rule from `rule` hold for everybody in `source`?"""
    return _within(source, rule) == YES


def _within(source: str, net: str) -> str:
    """Is everybody in `source` in `net`? MAYBE: some of them."""
    if net == "Anywhere":
        return YES
    try:
        a = ipaddress.ip_network(source, strict=False)
        b = ipaddress.ip_network(net, strict=False)
    except ValueError:
        return MAYBE
    if a.version != b.version:
        return NO
    return YES if a.subnet_of(b) else MAYBE if a.overlaps(b) else NO


def _all(*answers: str) -> str:
    return NO if NO in answers else MAYBE if MAYBE in answers else YES


def _to_us(cfg: Config, dest: str) -> str:
    """Does a rule for this address of the machine hold for the dashboard?"""
    if not dest:
        return YES
    each = {MAYBE if b in ("0.0.0.0", "::") else _within(b, dest)
            for b in cfg.bind if not _loopback(b)}
    return each.pop() if len(each) == 1 else MAYBE


def _in_ports(port: int, ports: list[tuple[int, int]] | None) -> str:
    if ports is None:
        return MAYBE
    return YES if any(a <= port <= b for a, b in ports) else NO


def _holds(cfg: Config, r: Rule, source: str) -> str:
    """Is this rule of ufw about `source` coming to the dashboard?"""
    if not r.incoming or r.proto not in ("tcp", "any") \
            or r.v6 != (":" in source):
        return NO
    return _all(_in_ports(cfg.port, r.ports), _to_us(cfg, r.dest),
                _within(source, r.source), YES if r.plain else MAYBE)


def _first(steps: Iterable[tuple[str, bool | None, Any]],
           last: bool) -> tuple[str, Any]:
    """What a list of rules says that is asked in order: the first one that
    holds decides, or else `last`. One before it that may hold, or holds for
    some, and says something else: UNSURE, with that rule. A rule is (does it
    hold, does it let in or None for not known, what it is)."""
    doubts: list[tuple[bool | None, Any]] = []
    for holds, opens, what in [*steps, (YES, last, None)]:
        if holds == NO:
            continue
        if holds == MAYBE or opens is None:
            doubts.append((opens, what))
            continue
        for doubt, which in doubts:
            if doubt is not opens:
                return UNSURE, which
        return (IN if opens else OUT), what
    return OUT, None


def verdict(cfg: Config, rules: list[Rule],
            source: str) -> tuple[str, Rule | None]:
    """Does ufw let `source` in to the dashboard's port? IN, OUT or UNSURE,
    and the rule that says so. None: no rule does, and ufw's own default is
    taken to be the usual one, which refuses."""
    return _first(((_holds(cfg, r, source), r.lets_in, r) for r in rules),
                  False)


def _named(cfg: Config) -> list[str]:
    """Everybody that wanted() names, the other systems, and the paired
    server."""
    named = list(dict.fromkeys([*(wanted(cfg) or ()), *systems(cfg)]))
    if (peer := partner(cfg)) and peer not in named:
        named.append(peer)
    return named


def judged(cfg: Config, rep: Report) -> list[tuple[str, str, Rule | None]]:
    """The verdict of ufw on everybody who should get in, whoever made the
    rules. Only what `ufw status` shows of them is known."""
    return [(s, *verdict(cfg, rep.all, s)) for s in _named(cfg)]


def missing(cfg: Config, rep: Report) -> list[str]:
    """The sources that should get in and that ufw does not let in."""
    return [s for s, v, _ in judged(cfg, rep) if v == OUT]


def strays(cfg: Config, rep: Report) -> list[Rule]:
    """Rules for "the other server" while this one is not paired: made by
    hand for a pairing to come, or left behind. They let somebody in."""
    if partner(cfg):
        return []
    return [r for r in rep.all if r.peer and _on_port(cfg, r) and not any(
        _same(r.source, s) for s in wanted(cfg) or ())]


def others_kept_out(cfg: Config, rep: Report) -> bool:
    """Does ufw open the port for nobody but those who may connect?"""
    return rep.state == "active" and not any(
        r.lets_in and r.proto in ("tcp", "any")
        and _in_ports(cfg.port, r.ports) != NO
        and not any(_covers(s, r.source) for s in _named(cfg))
        for r in rep.all)


def allow_command(source: str, port: int, comment: str = "") -> str:
    """The command that lets one address in to one port."""
    return (f"ufw allow from {source} to any port {port} proto tcp"
            + (f" comment {comment}" if comment else ""))


def comment_for(cfg: Config, source: str) -> str:
    """Whose rule the one of `source` is: of the first of these that asks for
    it, so that it stays as long as any of them does."""
    if any(_same(source, s) for s in wanted(cfg) or ()):
        return COMMENT
    if (peer := partner(cfg)) and _same(source, peer):
        return PEER_COMMENT
    if any(_same(source, s) for s in systems(cfg)):
        return TOKEN_COMMENT
    return COMMENT


def _same(a: str, b: str) -> bool:
    try:
        return (ipaddress.ip_network(a, strict=False)
                == ipaddress.ip_network(b, strict=False))
    except ValueError:
        return a == b


def status(run: Callable | None = None) -> Report:
    if shutil.which("ufw") is None:
        return Report("missing")
    try:
        proc = _run(run, ["ufw", "status", "numbered"])
    except (OSError, subprocess.TimeoutExpired):
        return Report("unknown")
    if proc.returncode:
        return Report("unknown")
    state, rules = parse(proc.stdout)
    return Report(state, [r for r in rules if r.ours], rules)


def open_command(cfg: Config) -> str:
    """What the operator can run to open the port to everyone. Without the
    comment: then it is theirs, and never taken away by the dashboard."""
    return f"ufw allow {cfg.port}/tcp"


def iptables_command(cfg: Config, sources: list[str] | None = None) -> str:
    """What opens the port in iptables: for those who may connect, and for
    everybody only if everybody may. Empty: nobody from outside may."""
    if wanted(cfg) is None:
        return f"iptables -I INPUT -p tcp --dport {cfg.port} -j ACCEPT"
    return "; ".join(
        f"{'ip6tables' if ':' in s else 'iptables'} -I INPUT -s {s} -p tcp "
        f"--dport {cfg.port} -j ACCEPT"
        for s in (_named(cfg) if sources is None else sources))


_TARGETS = {"ACCEPT": True, "DROP": False, "REJECT": False}
_GOES_ON = ("LOG", "NFLOG", "ULOG", "MARK", "CONNMARK", "TRACE")


def _iptables_rule(cfg: Config, words: list[str],
                   source: str) -> tuple[str, bool | None] | None:
    """One line of `iptables -S INPUT`: (does it hold for a new connection
    from `source` to the dashboard, does it let in). None: it decides nothing.
    What is not known here makes it a MAYBE."""
    answers, turned = [YES], False
    words = words[2:]
    while words:
        opt = words.pop(0)
        if opt == "!":
            turned = True
            continue
        if opt in ("-j", "-g"):
            target = words[0] if words else ""
            # ufw is off when this is read; its empty chains may be left.
            if target in _GOES_ON or target.startswith("ufw-"):
                return None
            return _all(*answers), _TARGETS.get(target)
        arg = words.pop(0) if words and not words[0].startswith("-") else ""
        if opt in ("-m", "--comment"):
            continue
        if opt == "-s":
            got = _within(source, arg)
        elif opt == "-d":
            got = _to_us(cfg, arg)
        elif opt == "-p":
            got = YES if arg in ("tcp", "all") else NO
        elif opt in ("--dport", "--dports", "--destination-ports"):
            got = _in_ports(cfg.port, [
                (int(a or 0), int((b or 65535) if colon else a))
                for a, colon, b in (p.partition(":") for p in arg.split(","))
            ]) if re.fullmatch(r"[\d:,]+", arg) else MAYBE
        elif opt in ("--state", "--ctstate"):
            got = YES if "NEW" in arg.split(",") else NO
        elif opt == "-i":
            got = NO if arg == "lo" else MAYBE
        else:
            got = MAYBE
        if turned:
            got, turned = {YES: NO, NO: YES}.get(got, MAYBE), False
        answers.append(got)
    return None                         # no target: it only counts


def iptables(cfg: Config, run: Callable | None = None
             ) -> tuple[str, list[str]]:
    """What INPUT in iptables does with the dashboard's port. Only read.
    "": nothing is filtered there. IN: who may connect gets in. OUT: some of
    them do not. UNSURE: it filters, and this cannot tell. With it the sources
    that are not known to get in."""
    if shutil.which("iptables") is None:
        return "", []
    named = _named(cfg)
    try:
        proc = _run(run, ["iptables", "-S", "INPUT"])
    except (OSError, subprocess.TimeoutExpired):
        return UNSURE, named
    if proc.returncode:
        return UNSURE, named
    lines, last = [], True
    for line in (proc.stdout or "").splitlines():
        try:
            words = shlex.split(line)
        except ValueError:
            words = line.split()
        if words[:2] == ["-P", "INPUT"]:
            last = words[2:] == ["ACCEPT"]
        elif words[:2] == ["-A", "INPUT"]:
            lines.append(words)

    def says(source: str) -> str:
        if ":" in source:
            return UNSURE               # ip6tables is not asked
        rules = [_iptables_rule(cfg, w, source) for w in lines]
        return _first(((*r, None) for r in rules if r), last)[0]
    everybody = says(EVERYBODY)
    if everybody == IN:
        return "", []
    if wanted(cfg) is None:
        return everybody, []
    got = {s: says(s) for s in named}
    shut = [s for s in named if got[s] != IN]
    return (OUT if OUT in got.values() else UNSURE if shut else IN), shut


# Where iptables keeps its rules in nftables: read through iptables.
_IPTABLES_TABLE = r"ip6? (filter|nat|mangle|raw|security)"


def other_firewalls(run: Callable | None = None) -> list[str]:
    """Those besides ufw and iptables that decide about what comes in:
    "firewalld", "nftables". Their rules are not read; that is said."""
    out = []

    def says(*args: str) -> str:
        if shutil.which(args[0]) is None:
            return ""
        try:
            return _run(run, list(args)).stdout or ""
        except (OSError, subprocess.TimeoutExpired):
            return ""
    if says("firewall-cmd", "--state").strip() == "running":
        out.append("firewalld")
    table = ""
    # Only the names of the chains, not the rules: those may be thousands.
    for line in says("nft", "list", "chains").splitlines():
        words = line.split()
        if words[:1] == ["table"]:
            table = " ".join(words[1:3])
        elif ("type filter hook input" in line and table != "inet firewalld"
              and not re.fullmatch(_IPTABLES_TABLE, table)):
            out.append("nftables")
            break
    return out


def _others_warning(cfg: Config, others: list[str]) -> Msg:
    names = " and ".join(others)
    cmd = ("firewall-cmd --permanent --add-port="
           f"{cfg.port}/tcp && firewall-cmd --reload"
           if "firewalld" in others else "nft list ruleset")
    return M(
        f"{names} decides on this server too about what comes in. Its rules "
        f"are not read or changed here: see to it that port {cfg.port} is "
        f"open for whoever may connect. {cmd}",
        f"\u2066{names}\u2069 هم روی این سرور دربارهٔ ورودی‌ها تصمیم می‌گیرد. "
        "قانون‌هایش این‌جا خوانده یا عوض نمی‌شود؛ خودت مطمئن شو پورت "
        f"{cfg.port} برای کسانی که باید وصل شوند باز است. \u2066{cmd}\u2069")


def without_ufw(cfg: Config, run: Callable | None = None) -> list[Msg]:
    """What keeps, or may keep, the dashboard's port shut where ufw does not
    decide. Only read."""
    out: list[Msg] = []
    if not cfg.is_public_bind:
        return out
    state, shut = iptables(cfg, run)
    if state == OUT:
        cmd = iptables_command(cfg, shut)
        out.append(M(
            f"iptables drops what is not allowed, and port "
            f"{cfg.port} is not: the dashboard cannot be reached "
            f"from outside. To open it: {cmd}",
            f"iptables هر چیزی را که اجازه ندارد رها می‌کند و پورت "
            f"{cfg.port} اجازه ندارد: داشبورد از بیرون در دسترس "
            f"نیست. برای باز کردنش: \u2066{cmd}\u2069"))
    if others := other_firewalls(run):
        out.append(_others_warning(cfg, others))
    return out


def sync(cfg: Config, run: Callable | None = None,
         was: str | None = None) -> Report:
    """Make our rules match the config. Adds first, then removes, so a
    change of port or address never leaves nobody able to connect. `was`: the
    paired server's address until now. Its rule goes when it is not paired any
    more. A rule for another server that is not paired either may have been
    made by hand for a pairing to come: it stays, and that is said."""
    rep = status(run)
    if rep.state != "active":
        if rep.state in ("missing", "inactive"):
            what = "not installed" if rep.state == "missing" else "off"
            rep.warnings.append(M(
                f"ufw is {what}: no firewall rule was added or removed.",
                f"ufw {'نصب نیست' if rep.state == 'missing' else 'خاموش است'}"
                ": هیچ قانون فایروالی اضافه یا حذف نشد."))
            rep.warnings += without_ufw(cfg, run)
        else:
            rep.warnings.append(M(
                "ufw did not answer, so its rules are not known and were "
                "not changed.",
                "ufw جواب نداد؛ قانون‌هایش معلوم نیست و تغییر داده نشد."))
        return rep
    want, peer = wanted(cfg), partner(cfg)
    if want is None:
        cmd = open_command(cfg)
        rep.warnings.append(M(
            (f"Only the paired server {peer} gets a rule. " if peer else "") +
            "Nobody is on the allow-list and there is no trusted proxy, so "
            f"ufw is not opened for everyone. To do that yourself: {cmd} "
            "(better: put the addresses that may connect on the allow-list). "
            "The dashboard's earlier rules for this port stay until then.",
            (f"فقط سرور جفت‌شده \u2066{peer}\u2069 قانون دارد. " if peer
             else "") +
            "کسی در فهرست مجاز نیست و پراکسی مورد اعتمادی هم نیست؛ پس ufw "
            f"برای همه باز نشد. اگر خودت می‌خواهی: \u2066{cmd}\u2069 (بهتر: "
            "آدرس‌هایی را که باید وصل شوند در فهرست مجاز بگذار). قانون‌های "
            "قبلی داشبورد برای این پورت تا آن موقع می‌مانند."))
    keep_port = want is None
    want = list(want or ())
    need = [(src, comment_for(cfg, src)) for src in _named(cfg)]
    others = [src for src, comment in need if comment == TOKEN_COMMENT]

    def right(r: Rule, comment: str) -> bool:
        """Is ours the one that `comment` asks for? One with the peer's
        does for an allowed address while the two are paired. The paired
        server's gets the peer's, which goes when unpaired; an address that is
        only allowed gets the plain one, which goes when it is taken off the
        list. Without a list the plain ones stay, and so does one for a token:
        it may be there for somebody who was on the list. One that was made by
        hand for a pairing to come does for a token too, and is left alone."""
        if comment == PEER_COMMENT:
            return r.peer
        if comment == TOKEN_COMMENT:
            return r.token or (keep_port and not r.peer) or (
                r.peer and not peer
                and not (was and _same(r.source, was)))
        return not r.token and (bool(peer) or not r.peer)
    for src, comment in need:
        there = [r for r in rep.all
                 if _on_port(cfg, r) and _same(r.source, src)]
        theirs = [r for r in there if not r.ours]
        if any(r.ours and right(r, comment) for r in there):
            continue
        if theirs:
            continue
        args = ["ufw", "allow", "from", src, "to", "any", "port",
                str(cfg.port), "proto", "tcp", "comment", comment]
        _do(run, args, f"from {src} port {cfg.port}", rep.added, rep.failed)

    def stale(r: Rule) -> bool:
        if r.port != cfg.port:
            return True
        # One with another comment has the right one in its place by now, if
        # ufw took it: nothing is taken away before.
        for sources, comment in ((want, COMMENT),
                                 ([peer] if peer else [], PEER_COMMENT),
                                 (others, TOKEN_COMMENT)):
            if any(_same(r.source, s) for s in sources):
                return not right(r, comment) and any(
                    x.ours and right(x, comment) and x.port == cfg.port
                    and _same(x.source, r.source) for x in rules)
        if r.peer and not peer and cfg.is_public_bind:
            return bool(was) and _same(r.source, was)
        return r.peer or r.token or not keep_port
    for _ in range(64):
        st, rules = _numbered(run)
        if st != "active":
            break
        old = next((r for r in rules if r.ours and stale(r)), None)
        if old is None:
            break
        if not _do(run, ["ufw", "--force", "delete", str(old.num)],
                   f"from {old.source} port {old.port}", rep.removed,
                   rep.failed):
            break
    after = status(run)
    rep.rules, rep.all = after.rules, after.all
    if after.state == "active":
        rep.warnings += _in_the_way(cfg, rep)
    return rep


def _in_the_way(cfg: Config, rep: Report) -> list[Msg]:
    """What somebody's own rules do to those who should get in, and who else
    a rule for "the other server" lets in. Only said."""
    out = []
    for src, says, r in judged(cfg, rep):
        if says == OUT and r:
            out.append(M(
                f"Rule {r.num} of ufw ({r.text}) keeps {src} away from port "
                f"{cfg.port}: ufw takes the first rule that fits. It is not "
                f"the dashboard's and was left as it is. To delete it: ufw "
                f"delete {r.num}",
                f"قانون {r.num} در ufw (\u2066{r.text}\u2069) جلوی "
                f"\u2066{src}\u2069 را برای پورت {cfg.port} می‌گیرد: ufw اولین "
                "قانونی را که بخورد اجرا می‌کند. مال داشبورد نیست و دست نخورد. "
                f"برای حذفش: \u2066ufw delete {r.num}\u2069"))
        elif says == UNSURE and r:
            out.append(M(
                f"Rule {r.num} of ufw ({r.text}) may keep {src}, or some of "
                f"it, away from port {cfg.port}. It was left as it is. To "
                "look: ufw status numbered",
                f"قانون {r.num} در ufw (\u2066{r.text}\u2069) شاید جلوی "
                f"\u2066{src}\u2069 یا بخشی از آن را برای پورت {cfg.port} "
                "بگیرد. دست نخورد. برای دیدن: \u2066ufw status numbered\u2069"))
    out += [M(
        f"Rule {r.num} of ufw lets {r.source} in to port {cfg.port} as the "
        "other server, and this server is not paired. Pair the two, or delete "
        f"it: ufw delete {r.num}",
        f"قانون {r.num} در ufw آدرس \u2066{r.source}\u2069 را به‌عنوان سرور دیگر "
        f"به پورت {cfg.port} راه می‌دهد، ولی این سرور جفت نشده است. دو سرور را "
        f"جفت کن، یا حذفش کن: \u2066ufw delete {r.num}\u2069")
        for r in strays(cfg, rep)]
    return out


def _numbered(run: Callable | None) -> tuple[str, list[Rule]]:
    try:
        proc = _run(run, ["ufw", "status", "numbered"])
    except (OSError, subprocess.TimeoutExpired):
        return "unknown", []
    return parse(proc.stdout) if not proc.returncode else ("unknown", [])


def _do(run: Callable | None, args: list[str], what: str, done: list[str],
        failed: list[str]) -> bool:
    try:
        proc = _run(run, args)
    except (OSError, subprocess.TimeoutExpired) as exc:
        failed.append(f"{what}: {exc}")
        return False
    if proc.returncode:
        failed.append(f"{what}: {(proc.stderr or proc.stdout).strip()}")
        return False
    done.append(what)
    return True


def urls(cfg: Config) -> list[dict]:
    """Where the dashboard should open from: this machine's address in the
    network, and the public one, which needs a port forward (DNAT) on the
    router in front of it."""
    scheme = "https" if cfg.serving_https else "http"
    if not cfg.is_public_bind:
        return [{"kind": "local", "url": f"{scheme}://127.0.0.1:{cfg.port}",
                 "note": M("Only on this machine, or through the proxy.",
                           "فقط روی همین ماشین، یا از راه پراکسی.")}]

    def url(host: str) -> str:
        return f"{scheme}://[{host}]:{cfg.port}" if ":" in host else (
            f"{scheme}://{host}:{cfg.port}")
    bound = cfg.bind[0]
    local = bound if bound not in ("0.0.0.0", "::") else cfg.resolved_local_ip
    out = []
    if local:
        out.append({"kind": "local", "url": url(local),
                    "note": M("From the local network.", "از شبکهٔ محلی.")})
    public = cfg.spoof_ip
    if public and public != local and bound in ("0.0.0.0", "::"):
        out.append({"kind": "public", "url": url(public), "note": M(
            "From outside: needs a port forward (DNAT) of this port to "
            f"{local or 'this server'} on the router (MikroTik).",
            "از بیرون: روی روتر (MikroTik) باید این پورت به "
            f"{local or 'این سرور'} فوروارد (DNAT) شود.")})
    return out
