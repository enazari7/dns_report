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

    m = re.fullmatch(r"topQueries\((\d+)\)", lua)
    if m:
        counts = Counter(r["name"] for r in _rows(root) if "upstream" not in r)
        total = sum(counts.values()) or 1
        for i, (name, n) in enumerate(counts.most_common(int(m.group(1))), 1):
            print(f"{i:4}  {name + '.':<40} {n:7} {100 * n / total:5.1f}%")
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


def systemctl(root: str, args: list[str]) -> int:
    """Answers only about the demo, and never reaches the real systemctl."""
    if args[:1] == ["is-active"]:               # the pretend update
        try:
            with open(os.path.join(root, "run", "update.pid"),
                      encoding="ascii") as fh:
                os.kill(int(fh.read()), 0)
            return 0
        except (OSError, ValueError):
            return 3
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

    pid, stopped = note("sniproxy.pid"), note("sniproxy.stopped")
    up = pid != "0"
    props = {"ActiveState": "active" if up else "inactive",
             "SubState": "running" if up else "dead", "MainPID": pid,
             "NRestarts": "0", "Result": "success", "ExecMainStatus": "0",
             "ActiveExitTimestampMonotonic": stopped,
             "InactiveEnterTimestampMonotonic": stopped}
    for name in _option(args, "-p").split(","):
        if name in props:
            print(f"{name}={props[name]}")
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
    unit = _option(args, "-u") or "demo"
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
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
    from ..updater import Progress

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
    p.finish("rolled-back", "this is a demo: nothing is ever installed")
    return 0


PEER_HOST = "192.0.2.2"
UPDATE_UNIT = "smartdns-dashboard-update"
PROGRAMS = {"dnsdist": dnsdist, "systemctl": systemctl, "dig": dig,
            "journalctl": journalctl, "ssh": ssh, "systemd-run": systemd_run}


if __name__ == "__main__":
    # python -m smartdns_dash.demo.stubs ROOT PROGRAM ARGS...
    sys.exit(PROGRAMS[sys.argv[2]](sys.argv[1], sys.argv[3:]))
