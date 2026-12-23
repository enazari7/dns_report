"""ufw rules for the dashboard's own port.

With ufw on, a port that nobody opened is closed, whatever the allow-list
says. So when who may connect changes, the rules follow: one rule for each
allowed address, or for the trusted proxy only, on the dashboard's port.
The other server of a pair always gets one (PEER_COMMENT), for as long as it
is paired: it comes straight to this port, whoever else may, or whatever
proxy the people come through.

Only rules with one of the two comments are ever added or removed. ufw itself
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
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field

from .config import LOOPBACK, Config
from .i18n import M, Msg

COMMENT = "smartdns-dashboard"
# The rule of the paired server. A comment of its own says which one goes when
# the two are unpaired; versions before 1.9.7 leave it alone.
PEER_COMMENT = "smartdns-dashboard-peer"
TIMEOUT_S = 15

# [ 3] 9443/tcp                   ALLOW IN    192.0.2.5          # smartdns-dashboard
_RULE = re.compile(
    r"^\[\s*(?P<num>\d+)\]\s+(?P<to>\S+)(?:\s+\(v6\))?\s+(?P<action>ALLOW|DENY|"
    r"REJECT|LIMIT)(?:\s+(?P<dir>IN|OUT|FWD))?\s+(?P<src>\S+)"
    r"(?:\s+\(v6\))?"
    r"(?:\s+on\s+\S+)?(?:\s+#\s*(?P<comment>.*?))?\s*$")


@dataclass
class Rule:
    num: int
    source: str
    port: int | None
    proto: str
    ours: bool
    peer: bool = False              # ours, and for the paired server
    lets_in: bool = True            # ALLOW or LIMIT, for what comes in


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


def parse(text: str) -> tuple[str, list[Rule]]:
    """`ufw status numbered`: its status and every rule in it."""
    state, rules = "unknown", []
    for line in text.splitlines():
        line = line.rstrip()
        if line.startswith("Status:"):
            state = line.split(":", 1)[1].strip().lower() or "unknown"
            continue
        m = _RULE.match(line)
        if not m:
            continue
        to = m["to"]
        port_s, _, proto = to.partition("/")
        port = int(port_s) if port_s.isdigit() else None
        comment = (m["comment"] or "").strip()
        rules.append(Rule(int(m["num"]), m["src"], port, proto or "any",
                          comment in (COMMENT, PEER_COMMENT),
                          comment == PEER_COMMENT,
                          m["action"] in ("ALLOW", "LIMIT")
                          and m["dir"] in (None, "IN")))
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


def _on_port(cfg: Config, r: Rule) -> bool:
    return r.port == cfg.port and r.proto in ("tcp", "any")


def _covers(rule: str, source: str) -> bool:
    """Does a rule from `rule` hold for everybody in `source`?"""
    try:
        net = ipaddress.ip_network(source, strict=False)
        if rule == "Anywhere":
            return True
        return net.subnet_of(ipaddress.ip_network(rule, strict=False))
    except (ValueError, TypeError):         # TypeError: IPv4 and IPv6
        return False


def _named(cfg: Config) -> list[str]:
    """Everybody that wanted() names, and the paired server."""
    named = list(wanted(cfg) or ())
    if (peer := partner(cfg)) and peer not in named:
        named.append(peer)
    return named


def missing(cfg: Config, rep: Report) -> list[str]:
    """The sources that should get in and that no rule of ufw lets in,
    whoever made it. Only what `ufw status` shows of them is known."""
    return [s for s in _named(cfg) if not any(
        r.lets_in and _on_port(cfg, r) and _covers(r.source, s)
        for r in rep.all)]


def allow_command(source: str, port: int, comment: str = "") -> str:
    """The command that lets one address in to one port."""
    return (f"ufw allow from {source} to any port {port} proto tcp"
            + (f" comment {comment}" if comment else ""))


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


def iptables_command(cfg: Config) -> str:
    """What opens the port in iptables: for those who may connect, and for
    everybody only if everybody may. Empty: nobody from outside may."""
    if wanted(cfg) is None:
        return f"iptables -I INPUT -p tcp --dport {cfg.port} -j ACCEPT"
    return "; ".join(
        f"{'ip6tables' if ':' in s else 'iptables'} -I INPUT -s {s} -p tcp "
        f"--dport {cfg.port} -j ACCEPT" for s in _named(cfg))


_FINAL = ("ACCEPT", "DROP", "REJECT")
_GOES_ON = ("LOG", "NFLOG", "ULOG", "MARK", "CONNMARK", "TRACE")


def _has_port(words: list[str], port: int) -> bool | None:
    """Is a rule of `iptables -S` about this port? None: about any port."""
    for flag in ("--dport", "--dports", "--destination-ports"):
        if flag not in words[:-1]:
            continue
        at = words.index(flag)
        got = False
        for part in words[at + 1].split(","):
            low, _, high = part.partition(":")
            if low.isdigit():
                got = got or int(low) <= port <= (
                    int(high) if high.isdigit() else int(low))
        return got != (words[at - 1] == "!")
    return None


def _end_blocks(text: str, port: int) -> bool:
    """Does INPUT end, for this port, at a DROP or REJECT for everything? Its
    rules are read in order. One that asks for more (an address, an interface,
    a state) decides nothing here, and after a jump to a chain of somebody's
    own it is not known any more: then this does not claim it."""
    for line in text.splitlines():
        words = line.split()
        if words[:2] != ["-A", "INPUT"] or "-j" not in words[:-1]:
            continue
        at = words.index("-j")
        target, about = words[at + 1], _has_port(words, port)
        asks = [w for w in words[2:at] if w.startswith("-")
                and w not in ("-p", "-m", "--dport", "--dports",
                              "--destination-ports", "--comment")]
        proto = words[words.index("-p") + 1] if "-p" in words[:at] else "tcp"
        if about is False or proto not in ("tcp", "all"):
            continue
        if target not in _FINAL:
            if target not in _GOES_ON:
                return False
            continue
        if target == "ACCEPT":
            # Let in, or some are: who, is not judged.
            if about or not asks:
                return False
        elif not asks:
            return True
    return False


def _iptables_blocks(cfg: Config, run: Callable | None) -> bool:
    """Would iptables drop the port? Only read."""
    if shutil.which("iptables") is None:
        return False
    try:
        proc = _run(run, ["iptables", "-S", "INPUT"])
    except (OSError, subprocess.TimeoutExpired):
        return False
    text = proc.stdout or ""
    if not re.search(r"^-P INPUT (DROP|REJECT)", text, re.M):
        return _end_blocks(text, cfg.port)
    return not re.search(
        rf"^-A INPUT .*--dport {cfg.port}\b.*-j ACCEPT", text, re.M)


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
    if (cmd := iptables_command(cfg)) and _iptables_blocks(cfg, run):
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


def sync(cfg: Config, run: Callable | None = None) -> Report:
    """Make our rules match the config. Adds first, then removes, so a
    change of port or address never leaves nobody able to connect."""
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
    need = [(src, COMMENT) for src in want or ()]
    if peer and not any(_same(peer, src) for src in want or ()):
        need.append((peer, PEER_COMMENT))
    for src, comment in need:
        there = [r for r in rep.all
                 if _on_port(cfg, r) and _same(r.source, src)]
        theirs = [r for r in there if not r.ours]
        # Ours with the other comment does for an allowed address. For the
        # paired server it gets the peer's, which goes when unpaired.
        if any(r.ours and (r.peer or comment == COMMENT) for r in there):
            continue
        if theirs:
            if not any(r.lets_in for r in theirs):
                rep.warnings.append(M(
                    f"A rule of yours in ufw keeps {src} away from port "
                    f"{cfg.port}. It was left as it is.",
                    f"یک قانون خودت در ufw جلوی \u2066{src}\u2069 را برای پورت "
                    f"{cfg.port} می‌گیرد. دست نخورد."))
            continue
        args = ["ufw", "allow", "from", src, "to", "any", "port",
                str(cfg.port), "proto", "tcp", "comment", comment]
        _do(run, args, f"from {src} port {cfg.port}", rep.added, rep.failed)

    def stale(r: Rule) -> bool:
        if r.port != cfg.port:
            return True
        if any(_same(r.source, s) for s in want or ()):
            return False
        if peer and _same(r.source, peer):
            # The plain one has the peer's in its place by now, if ufw took
            # it: nothing is taken away before.
            return not r.peer and any(x.peer and _same(x.source, peer)
                                      and x.port == cfg.port for x in rules)
        return r.peer or not keep_port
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
    return rep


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
