"""ufw rules for the dashboard's own port.

With ufw on, a port that nobody opened is closed, whatever the allow-list
says. So when who may connect changes, the rules follow: one rule for each
allowed address, or for the trusted proxy only, on the dashboard's port.

Only rules with the comment COMMENT are ever added or removed. ufw itself is
never turned on or off, its default policy is never changed, and any other
rule, also one for the same port that somebody added by hand, stays. Without
ufw, or with it off, nothing is changed; if iptables would still drop the
port, that is said, with the command, and nothing more.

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
TIMEOUT_S = 15

# [ 3] 9443/tcp                   ALLOW IN    192.0.2.5          # smartdns-dashboard
_RULE = re.compile(
    r"^\[\s*(?P<num>\d+)\]\s+(?P<to>\S+)(?:\s+\(v6\))?\s+(?P<action>ALLOW|DENY|"
    r"REJECT|LIMIT)(?:\s+(?:IN|OUT|FWD))?\s+(?P<src>\S+)(?:\s+\(v6\))?"
    r"(?:\s+on\s+\S+)?(?:\s+#\s*(?P<comment>.*?))?\s*$")


@dataclass
class Rule:
    num: int
    source: str
    port: int | None
    proto: str
    ours: bool


@dataclass
class Report:
    """What was found and done. `state`: active, inactive, missing or
    unknown (ufw did not answer)."""
    state: str = "unknown"
    rules: list[Rule] = field(default_factory=list)       # ours, after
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
        rules.append(Rule(int(m["num"]), m["src"], port, proto or "any",
                          (m["comment"] or "").strip() == COMMENT))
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
    return Report(state, [r for r in rules if r.ours])


def open_command(cfg: Config) -> str:
    """What the operator can run to open the port to everyone. Without the
    comment: then it is theirs, and never taken away by the dashboard."""
    return f"ufw allow {cfg.port}/tcp"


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
        return False
    return not re.search(
        rf"^-A INPUT .*--dport {cfg.port}\b.*-j ACCEPT", text, re.M)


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
            if cfg.is_public_bind and _iptables_blocks(cfg, run):
                cmd = (f"iptables -I INPUT -p tcp --dport {cfg.port} "
                       "-j ACCEPT")
                rep.warnings.append(M(
                    f"iptables drops what is not allowed, and port "
                    f"{cfg.port} is not: the dashboard cannot be reached "
                    f"from outside. To open it: {cmd}",
                    f"iptables هر چیزی را که اجازه ندارد رها می‌کند و پورت "
                    f"{cfg.port} اجازه ندارد: داشبورد از بیرون در دسترس "
                    f"نیست. برای باز کردنش: \u2066{cmd}\u2069"))
        else:
            rep.warnings.append(M(
                "ufw did not answer, so its rules are not known and were "
                "not changed.",
                "ufw جواب نداد؛ قانون‌هایش معلوم نیست و تغییر داده نشد."))
        return rep
    want = wanted(cfg)
    if want is None:
        cmd = open_command(cfg)
        rep.warnings.append(M(
            "Nobody is on the allow-list and there is no trusted proxy, so "
            f"ufw is not opened for everyone. To do that yourself: {cmd} "
            "(better: put the addresses that may connect on the allow-list). "
            "The dashboard's earlier rules for this port stay until then.",
            "کسی در فهرست مجاز نیست و پراکسی مورد اعتمادی هم نیست؛ پس ufw "
            f"برای همه باز نشد. اگر خودت می‌خواهی: \u2066{cmd}\u2069 (بهتر: "
            "آدرس‌هایی را که باید وصل شوند در فهرست مجاز بگذار). قانون‌های "
            "قبلی داشبورد برای این پورت تا آن موقع می‌مانند."))
    have = rep.rules
    keep_port = want is None
    for src in want or ():
        if any(r.port == cfg.port and _same(r.source, src) for r in have):
            continue
        args = ["ufw", "allow", "from", src, "to", "any", "port",
                str(cfg.port), "proto", "tcp", "comment", COMMENT]
        _do(run, args, f"from {src} port {cfg.port}", rep.added, rep.failed)
    for _ in range(64):
        st, rules = _numbered(run)
        if st != "active":
            break
        stale = next((r for r in rules if r.ours and not (
            r.port == cfg.port and (keep_port or any(
                _same(r.source, s) for s in want or ())))), None)
        if stale is None:
            break
        if not _do(run, ["ufw", "--force", "delete", str(stale.num)],
                   f"from {stale.source} port {stale.port}", rep.removed,
                   rep.failed):
            break
    rep.rules = status(run).rules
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
