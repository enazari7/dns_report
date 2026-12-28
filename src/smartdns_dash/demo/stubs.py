"""Stand-ins for the external programs the dashboard runs.

`runner.py` puts one small shell wrapper per program in the demo's bin/
directory, and that directory first on the demo's PATH. Each wrapper lands
here with the program's name and its original arguments, so the app's real
command lines and real output parsers are exercised.

Output formats follow docs/DATA-FORMATS.md.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from collections import Counter


def _rows(root: str) -> list[dict]:
    """The query ring, oldest first."""
    from .world import RING_ROWS

    out = []
    try:
        with open(os.path.join(root, "run", "ring.jsonl"),
                  encoding="utf-8") as fh:
            for line in fh:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue       # a row still being written
    except OSError:
        pass
    return out[-RING_ROWS:]


def _option(args: list[str], flag: str) -> str:
    return args[args.index(flag) + 1] if flag in args[:-1] else ""


def dnsdist(root: str, args: list[str]) -> int:
    from ..config import read_env_file
    from .world import UPSTREAMS

    env = read_env_file(os.path.join(root, "etc", "smartdns.env"))
    try:
        with open(_option(args, "-C"), encoding="ascii") as fh:
            given = fh.read().strip()
    except OSError:
        given = ""
    if given != f'setKey("{env.get("SMARTDNS_DNSDIST_KEY")}")':
        print("demo dnsdist: the console key does not match", file=sys.stderr)
        return 1
    lua = _option(args, "-e").strip()
    now = time.time()

    m = re.fullmatch(r'grepq\("([^"]*)",\s*(\d+)\)', lua)
    if m:
        needle, limit = m.group(1).lower(), int(m.group(2))
        hits = [r for r in _rows(root)
                if needle == r["client"].rsplit(":", 1)[0]
                or needle in r["name"]]
        print("Time     Client                 Server           ID    Name"
              "   Type  Lat.   TC RD AA Rcode")
        for r in hits[-limit:]:
            answer = (f"{r['ms']}  RD  No Error. 1 answers"
                      if "upstream" in r else "RD  Question")
            print(f"{r['ts'] - now:<8.1f} {r['client']:<22} "
                  f"{r.get('upstream', ''):<16} {r['id']:<5} {r['name']}.  "
                  f"{r['qtype']}  {answer}")
        return 0

    if lua == "showServers()":
        counts = Counter(r["upstream"] for r in _rows(root) if "upstream" in r)
        print("#   Name         Address          State  Queries  Lat")
        for i, ip in enumerate(UPSTREAMS):
            print(f"{i:<3} resolver-{i + 1}   {ip}:53    up     "
                  f"{counts[ip + ':53']:<8} {18 + 5 * i}.4")
        return 0

    if lua == "showVersion()":
        print("dnsdist demo")
        return 0

    print(f"demo dnsdist: not simulated: {lua}", file=sys.stderr)
    return 1


def _trouble(root: str) -> bool:
    return os.path.exists(os.path.join(root, "run", "trouble"))


TIMERS = {"udp-relay": True, "stun-mode": True, "stun-relay": True,
          "bnet-split": True, "dns-cache-warm": False}


def systemctl(root: str, args: list[str]) -> int:
    """Answers only about the demo, and never reaches the real systemctl."""
    timers = {**TIMERS, "provider-downloads": _trouble(root)}
    if args[:1] == ["is-active"]:               # the pretend update
        try:
            with open(os.path.join(root, "run", "update.pid"),
                      encoding="ascii") as fh:
                os.kill(int(fh.read()), 0)
            return 0
        except (OSError, ValueError):
            return 3
    if args[:2] == ["list-unit-files", "--type=timer"]:
        for name, on in timers.items():
            print(f"{name}.timer {'enabled' if on else 'disabled'} enabled")
        return 0
    if not args or args[0] != "show":
        print(f"demo systemctl: refusing {' '.join(args)}", file=sys.stderr)
        return 1
    def note(name: str) -> str:
        try:
            with open(os.path.join(root, "run", name),
                      encoding="ascii") as fh:
                return fh.read().strip() or "0"
        except OSError:
            return "0"

    blocks = []
    for unit in args[1:args.index("-p")] if "-p" in args else []:
        stopped = "0"
        if unit.endswith(".timer"):
            up = timers.get(unit.removesuffix(".timer"), False)
            pid = "0"
        elif unit == "sniproxy":
            pid, stopped = note("sniproxy.pid"), note("sniproxy.stopped")
            up = pid != "0"
        else:
            up = unit in ("dnsdist", "unbound")
            pid = "1" if up else "0"
        known = up or unit == "sniproxy" or unit.endswith(".timer")
        props = {"ActiveState": "active" if up else "inactive",
                 "SubState": "running" if up else "dead", "MainPID": pid,
                 "LoadState": "loaded" if known else "not-found",
                 "UnitFileState": "enabled" if up else "disabled",
                 "NRestarts": "0", "Result": "success", "ExecMainStatus": "0",
                 "ActiveExitTimestampMonotonic": stopped,
                 "InactiveEnterTimestampMonotonic": stopped}
        blocks.append("".join(f"{name}={props[name]}\n"
                              for name in _option(args, "-p").split(",")
                              if name in props))
    print("\n".join(blocks), end="")
    return 0


def dig(root: str, args: list[str]) -> int:
    from ..sources.domains import matches
    from .world import LOCAL_IP, SPOOF_IP, origin_ip, read_generated

    server = next((a[1:] for a in args if a.startswith("@")), "")
    name, qtype = _option(args, "-q") or "", _option(args, "-t") or "A"
    allowed = read_generated(os.path.join(root, "etc", "domains.proxy"))
    ours = server == LOCAL_IP and any(matches(name, s) for s in allowed)
    if qtype == "A":
        print(SPOOF_IP if ours else origin_ip(name))
    return 0


def journalctl(root: str, args: list[str]) -> int:
    now, trouble = time.time(), _trouble(root)
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    if _option(args, "-o") == "json":               # when units were started
        starts = [("unbound", 5 * 3600), ("dnsdist", 5 * 3600 - 2)]
        if trouble:
            with open(os.path.join(root, "run", "trouble"),
                      encoding="ascii") as fh:
                starts.append(("dnsdist", now - float(fh.read())))
        for unit, ago in starts:
            print(json.dumps({
                "UNIT": f"{unit}.service",
                "__REALTIME_TIMESTAMP": str(int((now - ago) * 1e6))}))
        return 0
    if "-k" in args:
        if not trouble:
            return 1                                # nothing matched
        print(f"{stamp} demo kernel: nf_conntrack: nf_conntrack: table full, "
              "dropping packet")
        return 0
    if _option(args, "-p") == "warning":
        for i in range(60 if trouble else 3):
            print(f"{now - 60 * i:.6f} demo dnsdist[900]: Timeout while "
                  "waiting for the health check response from backend "
                  f"192.0.2.{53 + i % 2}:53")
        # One client that keeps asking for its dead domain.
        for i in range(26):
            print(f"{now - 120 * i:.6f} demo unbound[901]: [901:0] error: "
                  f"SERVFAIL <{'wpad' if i % 3 else '_ldap._tcp.dc._msdcs'}"
                  ".office.example. A IN>: all the configured stub or forward "
                  "servers failed, at zone .")
        return 0
    unit = _option(args, "-u") or "demo"
    print(f"{stamp} demo systemd[1]: {unit}.service is simulated.")
    return 0


def ssh(root: str, args: list[str]) -> int:
    """The other server: a directory. Nothing leaves this machine."""
    from .. import __version__
    from ..sources.peer import REMOTE_VERSION

    host, remote = args[-2].rsplit("@", 1)[-1], args[-1]
    if host != PEER_HOST:
        print(f"demo ssh: only {PEER_HOST} is simulated", file=sys.stderr)
        return 255
    if remote == REMOTE_VERSION:
        print(__version__)
        return 0
    return subprocess.run(
        ["sh", "-c", remote.replace(root, os.path.join(root, "peer"))]
    ).returncode


def systemd_run(root: str, args: list[str]) -> int:
    """Starts a pretend update, which installs nothing and then goes back."""
    if f"--unit={UPDATE_UNIT}" not in args:
        print("demo systemd-run: refusing", file=sys.stderr)
        return 1
    if os.fork():
        return 0
    os.setsid()
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    from ..updater import Progress, Said

    with open(os.path.join(root, "run", "update.pid"), "w",
              encoding="ascii") as fh:
        fh.write(str(os.getpid()))
    version = _option(args, "--version")
    p = Progress(_option(args, "--dir"), version=version,
                 by=_option(args, "--by"), **{"from": _option(args, "--from")})
    for stage, line in (
            ("download", f"downloading v{version}"),
            ("backup", "keeping a copy of the version that runs now"),
            ("install", f"installing v{version}"),
            ("check", "waiting for the new version to answer"),
            ("rollback", "this is a demo; putting the previous version back")):
        p.stage(stage, line)
        time.sleep(2)
    p.finish("rolled-back", Said(
        "this is a demo: nothing is ever installed",
        "این یک دمو است: هیچ‌وقت چیزی نصب نمی‌شود"))
    return 0


# ----------------------------------------------------------------------
# only for the health checks
# ----------------------------------------------------------------------

def curl(root: str, args: list[str]) -> int:
    from .world import EXIT_IPS

    site = re.sub(r"^https?://|/.*", "", args[-1])
    if site not in EXIT_IPS:
        print(f"demo curl: refusing {args[-1]}", file=sys.stderr)
        return 6
    print(EXIT_IPS[site])
    return 0


def unbound_control(root: str, args: list[str]) -> int:
    options = {"num-queries-per-thread": 2048, "num-threads": 4}
    if args[:1] == ["get_option"] and args[1:] and args[1] in options:
        print(options[args[1]])
        return 0
    if args != ["stats_noreset"]:
        print(f"demo unbound-control: refusing {args}", file=sys.stderr)
        return 1
    up = int(time.time()) % 10 ** 6         # as if it ran since then
    print(f"total.num.queries={up * 90}\ntotal.num.cachemiss={up * 23}\n"
          f"total.requestlist.exceeded={up // 60}\n"
          "total.requestlist.current.all=61\n"
          "total.requestlist.current.user=48\n"
          f"total.recursion.time.avg=0.061200\ntime.up={up}.000000")
    return 0


def relay(root: str, args: list[str]) -> int:
    if args != ["--check"]:
        print("demo setup-udp-relay.sh: refusing to apply", file=sys.stderr)
        return 1
    if _trouble(root):
        print("WRONG    voice.example.com: 198.51.100.9, not direct\n"
              "MISSING  relay 5058/udp")
    print("mikrotik = 192.0.2.1 5058/udp must be DNATed")
    print("2 problems" if _trouble(root) else "OK")
    return int(_trouble(root))


def du(root: str, args: list[str]) -> int:
    print("734208\t/var/log")
    return 0


PEER_HOST = "192.0.2.253"        # not one of world.CLIENTS
UPDATE_UNIT = "smartdns-dashboard-update"
PROGRAMS = {"dnsdist": dnsdist, "systemctl": systemctl, "dig": dig,
            "journalctl": journalctl, "ssh": ssh, "systemd-run": systemd_run,
            "curl": curl, "unbound-control": unbound_control,
            "setup-udp-relay.sh": relay, "du": du}


if __name__ == "__main__":
    # python -m smartdns_dash.demo.stubs ROOT PROGRAM ARGS...
    sys.exit(PROGRAMS[sys.argv[2]](sys.argv[1], sys.argv[3:]))
