"""Is this server ready? The last section of `doctor`, and `doctor --ready`.

One row for each thing that has to be right before a server is left alone:
"ready", "look" (look at this) or "not" (not ready), with what to do. What
does not apply to this server is ready, and says so. What could not be found
out is never ready.

It only reads: no audit entry, no firewall rule, no settings change taken
back, no capture, and one DNS question. Every row has a time limit and is
asked on its own, so a command that hangs costs its own row and no more.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from . import (
    __version__,
    firewall,
    i18n,
    identity,
    oplock,
    peerapi,
    preflight,
    resources,
    update,
    updater,
)
from .config import (
    address_to_listen_on,
    copied_values,
    is_loopback,
    plain_http,
)
from .healthcenter import _SECRET_NAME
from .sources import domains as dom
from .sources import sysinfo

READY, LOOK, NOT = "ready", "look", "not"
WORDS = {READY: "ready", LOOK: "look at this", NOT: "NOT READY"}

LIMIT_S = 3.0           # for one row
SLOW_S = 8.0            # for one that asks another server, or reads a lot
ALL_S = 10.0            # for all of them together
FULL_PERCENT, FULL_BYTES = 97, 200 << 20


@dataclass
class Row:
    state: str
    text: str
    do: str = ""


def _run(*args: str) -> str:
    """What a program says. OSError or SubprocessError if it does not."""
    return subprocess.run(args, capture_output=True, text=True,
                          errors="replace",
                          timeout=LIMIT_S).stdout or ""


# ----------------------------------------------------------------------
# the dashboard itself
# ----------------------------------------------------------------------

def _unit(name: str) -> dict[str, str]:
    return sysinfo.show_units([name], (
        "LoadState", "ActiveState", "SubState", "MainPID",
        "UnitFileState"))[0] or {}


def service(cfg) -> Row:
    u = _unit(identity.UNIT)
    scheme = "https" if cfg.serving_https else "http"
    where = f"{scheme}://{cfg.bind[0]}:{cfg.port}"
    active, answers = u.get("ActiveState", ""), updater.answers(cfg.path)
    logs = f"journalctl -u {identity.UNIT} -n 50"
    if active and active != "active":
        return Row(NOT, f"version {__version__} is installed, and the service "
                   f"is {active}", f"systemctl enable --now {identity.UNIT}; "
                   f"if that fails: {logs}")
    if not answers:
        return Row(NOT, f"the service runs, and does not answer on {where}"
                   if active else f"nothing answers on {where}", logs)
    if not active:
        return Row(LOOK, f"version {__version__} answers on {where}, and "
                   "systemctl does not say whether it is the service")
    if u.get("UnitFileState") in ("disabled", "masked"):
        return Row(LOOK, f"version {__version__} runs, but does not start "
                   "with the machine", f"systemctl enable {identity.UNIT}")
    started = sysinfo.process_start_time(int(u.get("MainPID") or 0))
    since = (time.strftime(", running since %Y-%m-%d %H:%M",
                           time.localtime(started)) if started else "")
    return Row(READY, f"version {__version__}{since}, answers on {where}")


def config_in_use(cfg) -> Row:
    pid = int(_unit(identity.UNIT).get("MainPID") or 0)
    started = sysinfo.process_start_time(pid)
    if not started:
        return Row(LOOK, "could not be checked: the service does not run, or "
                   "systemctl does not say")
    written = os.stat(cfg.path).st_mtime
    if written <= started + 1 or _by_the_panel(cfg, written):
        return Row(READY, "the running dashboard uses config.ini as it is")
    return Row(LOOK, "config.ini was changed after the dashboard started, so "
               "it may still use the old values",
               f"systemctl restart {identity.UNIT}")


def _by_the_panel(cfg, written: float) -> bool:
    """The running dashboard wrote it itself, and uses what it wrote."""
    from .store import Store
    if not cfg.history_enabled:
        return False
    store = Store(cfg.history_path, cfg.history_retention_days,
                  read_only=True)
    try:
        return any(-5 <= e["ts"] - written <= 20
                   and not str(e["actor"]).startswith("cli/")
                   for e in store.audit_log(limit=50))
    finally:
        store.close()


def port(cfg) -> Row:
    from .expose import own_pid
    p = preflight.check_port(cfg.port, cfg.bind[0], own_pid() or os.getpid())
    at = f"{cfg.bind[0]}:{cfg.port}"
    if p["no_address"]:
        return Row(NOT, p["fatal"], "smartdns-dashboard reconfigure --listen "
                   f"{address_to_listen_on(cfg)}; systemctl restart "
                   f"{identity.UNIT}")
    if p["fatal"]:
        free = preflight.pick_free_port(cfg.bind[0])
        return Row(NOT, p["fatal"], "smartdns-dashboard reconfigure --port "
                   f"{free}" if free else "")
    if p["warnings"]:
        return Row(LOOK, "; ".join(p["warnings"]))
    return Row(READY, f"{at}, clear of the ports that DNS needs")


# ----------------------------------------------------------------------
# DNS and the proxy
# ----------------------------------------------------------------------

def dns_and_proxy(cfg) -> Row:
    dns = preflight.needs_dnsdist(cfg)
    units = ["dnsdist", "unbound", "sniproxy"] if dns else ["sniproxy"]
    down, unsure = [], []
    shown = sysinfo.show_units(units, ("LoadState", "ActiveState",
                                       "SubState", "MainPID"))
    for unit, u in zip(units, shown, strict=True):
        u = u or {}
        if u.get("LoadState") == "not-found":
            # Another resolver may be behind dnsdist. The other two may only
            # be called something else.
            if unit in cfg.restart:
                down.append(f"{unit} is not installed")
            else:
                unsure.append(f"there is no service called {unit}")
            continue
        state = sysinfo.unit_state(u.get("ActiveState", ""),
                                   u.get("SubState", ""),
                                   int(u.get("MainPID") or 0))
        if state == "down":
            down.append(f"{unit} does not run")
        elif state == "unknown":
            unsure.append(f"systemctl does not say whether {unit} runs")
    do = "systemctl status " + " ".join(units)
    if dns:
        from .activity import interfaces
        tcp, = preflight.dns_stack_intact()
        udp = [a for a in interfaces.listening()
               if not is_loopback(a.split("%")[0])]
        if not tcp["listening"] and tcp["others"]:
            down.append(f"port 53 is held by {', '.join(tcp['others'])}, not "
                        "by dnsdist")
            do = "ss -lntup 'sport = :53'"
        elif not tcp["listening"] or not udp:
            what = " and ".join(["UDP"] * (not udp)
                                + ["TCP"] * (not tcp["listening"]))
            down.append(f"nothing takes DNS questions from clients on port 53 "
                        f"over {what}")
    if down:
        return Row(NOT, "; ".join(down + unsure), do)
    if unsure:
        return Row(LOOK, "; ".join(unsure), do)
    if not dns:
        return Row(READY, "sniproxy runs; the role is heavy-only, so no DNS "
                   "is needed")
    targets = cfg.dns_targets()
    if not targets:
        return Row(READY, "dnsdist, unbound and sniproxy run; not asked a "
                   "question ([health] dns_check)")
    from .sources import dnsdist
    names = dom.parse(cfg.domains).entries
    name = names[0].suffix if names else "localhost"
    if dnsdist.ask(name, targets, timeout=1.0)["rcode"] is None:
        return Row(LOOK, "dnsdist, unbound and sniproxy run, but a question "
                   f"from this server to {', '.join(targets)} got no answer. "
                   "The ACL of dnsdist may not let this server ask",
                   f"dig @{targets[0]} {name}")
    return Row(READY, "dnsdist, unbound and sniproxy run, and a DNS question "
               "was answered")


def console(cfg) -> Row:
    from .sources.dnsdist import DnsdistConsole
    if not preflight.needs_dnsdist(cfg):
        return Row(READY, "not needed for the role heavy-only")
    c = DnsdistConsole(cfg.console, cfg.dnsdist_key, timeout=2)
    problem = c.problem()
    if problem is None:
        return Row(READY, f"dnsdist answers on {cfg.console}")
    return Row(LOOK if c.no_answer else NOT, i18n.pick(problem),
               f"[dnsdist] console and key_var in {cfg.path}, and the key in "
               f"{cfg.env_file}")


def files(cfg) -> Row:
    dns = preflight.needs_dnsdist(cfg)
    bad, soft = [], []
    for row in preflight.path_checks(cfg):
        if row["ok"] or (not dns and row["label"] == "dnsdist.conf"):
            continue
        (bad if row["fatal"] else soft).append(
            f"{row['label']} {row['path']}: {row['detail']}")
    for row in preflight.tool_checks(dns):
        # ssh is only asked for by two servers that are not paired.
        if row["found"] or (row["tool"] == "ssh"
                            and peerapi.method(cfg) != "ssh"):
            continue
        if row["required"]:
            bad.append(f"{row['tool']} is missing")
        elif row["tool"] != "dnsdist":
            soft.append(f"{row['tool']} is missing ({row['why']})")
    if bad:
        return Row(NOT, "; ".join(bad + soft), "smartdns-dashboard doctor")
    if soft:
        return Row(LOOK, "; ".join(soft))
    return Row(READY, "everything the dashboard reads, writes and starts is "
               "there")


# ----------------------------------------------------------------------
# who gets in
# ----------------------------------------------------------------------

def reach(cfg) -> Row:
    if not cfg.is_public_bind:
        return Row(READY, "only from this machine, or through an SSH tunnel")
    how = "over plain HTTP" if plain_http(cfg) else "over HTTPS"
    if cfg.behind_proxy:
        return Row(READY, f"through the proxy {cfg.forwarded_allow_ips}")
    if cfg.allow_ips:
        return Row(READY, f"{len(cfg.allow_ips)} address(es) or ranges on the "
                   f"allow-list, {how}")
    return Row(LOOK if plain_http(cfg) else READY,
               f"everybody gets the login page, {how}",
               "smartdns-dashboard reconfigure --allow-ips YOUR-ADDRESS"
               if plain_http(cfg) else "")


def fire(cfg) -> Row:
    if not cfg.is_public_bind:
        return Row(READY, "nothing to open: the dashboard listens on this "
                   "machine only")
    rep = firewall.status()
    if rep.state == "unknown":
        return Row(LOOK, "could not be checked: ufw did not answer",
                   "ufw status numbered")
    if rep.state == "active":
        shut = firewall.missing(cfg, rep)
        if shut:
            return Row(NOT, "ufw is on and does not let in "
                       + ", ".join(shut) + f" to port {cfg.port}",
                       "; ".join(firewall.allow_command(
                           s, cfg.port, firewall.PEER_COMMENT
                           if s == firewall.partner(cfg) else firewall.COMMENT)
                           for s in shut))
        if firewall.wanted(cfg) is None and not any(
                r.lets_in and r.port == cfg.port and r.source == "Anywhere"
                for r in rep.all):
            return Row(LOOK, "ufw is on and nobody is on the allow-list, so "
                       "the dashboard opened its port for nobody",
                       "smartdns-dashboard reconfigure --allow-ips "
                       "YOUR-ADDRESS")
        return Row(READY, "ufw is on and lets in who may connect")
    off = "ufw is off" if rep.state == "inactive" else "ufw is not installed"
    if firewall._iptables_blocks(cfg, None):
        if not (cmd := firewall.iptables_command(cfg)):
            return Row(READY, f"{off}, and iptables lets nobody in: only this "
                       "machine is on the allow-list")
        return Row(NOT, f"{off}, and iptables does not let anybody in to port "
                   f"{cfg.port}", cmd)
    if others := firewall.other_firewalls():
        return Row(LOOK, f"{off}, and {' and '.join(others)} decides what "
                   "comes in. Its rules are not read here",
                   "firewall-cmd --list-all" if "firewalld" in others
                   else "nft list ruleset")
    return Row(LOOK, f"{off}, and no other firewall was found: only the "
               "allow-list keeps others away" if cfg.allow_ips else
               f"{off}, and no other firewall was found")


# ----------------------------------------------------------------------
# which server this is, and the other one
# ----------------------------------------------------------------------

def who(cfg) -> Row:
    clone = identity.clone_warning(cfg)
    if clone:
        return Row(NOT, "this looks like a copy of another server",
                   "smartdns-dashboard reconfigure --new-identity (or "
                   "--accept-identity if it is the same server)")
    if cfg.public.mismatch:
        return Row(NOT, i18n.pick(cfg.public.mismatch))
    copied = copied_values(cfg)
    if copied:
        return Row(LOOK, "config.ini has values that do not fit this server: "
                   + ", ".join(c["option"] for c in copied),
                   "; ".join(dict.fromkeys(c["fix"] for c in copied)))
    if not cfg.spoof_ip:
        return Row(LOOK, "the public address of this server is not known",
                   "smartdns-dashboard reconfigure --public-ip ADDRESS")
    return Row(READY, f"{cfg.display_name}, public address {cfg.spoof_ip}")


def pairing(cfg) -> Row:
    how = peerapi.method(cfg)
    if how == "none":
        if peerapi.read_offer(cfg.path):
            return Row(LOOK, "an offer to pair is open and was not taken up "
                       "yet", "smartdns-dashboard peer pair, on the other "
                       "server")
        return Row(READY, f"off (the address {cfg.peer_host} is kept)"
                   if cfg.peer_host else "a single server")
    name = f"{cfg.peer_name} @ {cfg.peer_host}"
    if how == "ssh":
        return Row(LOOK, f"{name} is set but not paired, so it is reached "
                   "over SSH", "smartdns-dashboard peer pair --show")
    got = peerapi.test(peerapi.link_of(cfg))
    if not got["ok"]:
        return Row(NOT, f"paired with {name}, but: "
                   f"{i18n.pick(got['reason'])}", "smartdns-dashboard peer "
                   "test, here and on the other server")
    if got["version"] != __version__:
        return Row(LOOK, f"paired with {name}, which runs version "
                   f"{got['version'] or '?'} and this one {__version__}",
                   "smartdns-dashboard update, on the older one")
    return Row(READY, f"paired with {name}, and it answers")


# ----------------------------------------------------------------------
# the machine
# ----------------------------------------------------------------------

def activity_log(cfg) -> Row:
    from .activity import interfaces, overview
    if not cfg.activity_enabled:
        return Row(READY, "off")
    s = overview.summary(cfg)
    do = "smartdns-dashboard activity status"
    if s["state"] in ("failed", "stopped") or s["problem"] == "bad":
        return Row(NOT, f"on, and {s['state']}" + (
            f" ({', '.join(s['problems'])})" if s["problems"] else ""), do)
    found = interfaces.find(cfg)
    if not found.interfaces:
        return Row(NOT, "on, but " + (found.error or "no interface to record "
                                      "from was found"), do)
    if s["problem"] or s["state"] != "recording":
        return Row(LOOK, f"{s['state']}" + (
            f" ({', '.join(s['problems'])})" if s["problems"] else ""), do)
    return Row(READY, f"recording on {s['interface'] or '?'}")


def disk(cfg) -> Row:
    seen, bad, soft, worst = set(), [], [], 0.0
    app = updater.APP_DIR
    for path in ("/", "/var/log", os.path.dirname(cfg.history_path) or "/",
                 app):
        d = resources.disk(path)
        if not d or d["device"] in seen or not d["size"]:
            continue
        seen.add(d["device"])
        free, used = d["size"] - d["used"], d["percent"] or 0
        worst = max(worst, used)
        text = (f"{path} is {used:g}% full, "
                f"{i18n.pick(i18n.size(free))} free")
        if used >= FULL_PERCENT or free < FULL_BYTES:
            bad.append(text)
        elif used >= cfg.health_disk_percent:
            soft.append(text)
    if not seen:
        return Row(LOOK, "could not be checked")
    if os.path.isdir(app):
        need, room = updater.space_for_update(app)
        if room < need:
            soft.append(f"an update needs {need >> 20} MB beside {app}, and "
                        f"there are {room >> 20} MB")
    do = "du -xh --max-depth=2 /var | sort -h | tail"
    if bad:
        return Row(NOT, "; ".join(bad + soft), do)
    if soft:
        return Row(LOOK, "; ".join(soft), do)
    return Row(READY, f"{worst:g}% used at most, and there is room for an "
               "update")


def clock(cfg) -> Row:
    try:
        said = _run("timedatectl", "show", "-p", "NTPSynchronized",
                    "--value").strip()
    except (OSError, subprocess.SubprocessError):
        said = ""
    if said == "yes":
        return Row(READY, "synchronised")
    do = "timedatectl set-ntp true (or, with chrony: chronyc tracking)"
    if said != "no":
        return Row(LOOK, "could not be checked: timedatectl does not say "
                   "whether the clock is synchronised", do)
    needs = [what for what, on in (
        ("this server is paired", peerapi.paired(cfg)),
        ("the activity log is on", cfg.activity_enabled)) if on]
    return Row(NOT if needs else LOOK, "not synchronised" + (
        f", and {' and '.join(needs)}" if needs else ""), do)


def half_done(cfg) -> Row:
    if trial := identity.trial_waiting(cfg.path):
        return Row(LOOK, f"a settings change by {trial['by']} waits to be "
                   "kept or undone", "the Settings panel")
    help_ = "docs/DEPLOYMENT.md, An update that was interrupted"
    new = updater.APP_DIR + ".previous.new"
    last = update.last_run(cfg) or {}
    how, version = last.get("result"), last.get("version") or "?"
    if version == __version__:
        how = "ok"          # it runs: installed by hand since, for one
    # Asked by the install that an update started: that is this very one.
    if last.get("running") and not os.environ.get(oplock.FD_VAR):
        return Row(LOOK, "an update is running")
    if how in ("interrupted", "broken"):
        return Row(NOT, f"the last update (to {version}) was {how}"
                   if how == "interrupted" else f"the last update (to "
                   f"{version}) went wrong and could not be taken back", help_)
    if os.path.isdir(new) and not last.get("running"):
        return Row(NOT, f"a half copy of an earlier version is left: {new}",
                   help_)
    if how in ("rolled-back", "failed"):
        return Row(LOOK, f"the last update (to {version}) did not succeed, "
                   "and the version before runs", "journalctl -u "
                   f"{update.UNIT}")
    return Row(READY, "no settings change and no update is half done")


def known_problems(cfg) -> Row:
    from .state import AppState
    state = AppState(cfg, read_only=True)
    try:
        if not state.store.enabled:
            state.backfill(cfg.feed_ring)
        state.tailer.read_new()
        health = state.summary()["health"]
    finally:
        state.store.close()
    named = ", ".join(health["problems"])
    if health["level"] == "bad":
        return Row(NOT, named or "the dashboard shows this server as bad",
                   "Health and Problems in the dashboard")
    if health["level"] != "ok":
        return Row(LOOK, named, "Health and Problems in the dashboard")
    if not cfg.health_enabled:
        return Row(READY, "none; the health checks are switched off")
    checks = health["checks"].values()
    if not checks:
        return Row(LOOK, "the health checks have not run yet",
                   "wait some minutes and ask again")
    if all(c["level"] == "unknown" for c in checks):
        return Row(LOOK, "the results of the health checks are too old",
                   f"systemctl status {identity.UNIT}")
    return Row(READY, "none")


ITEMS: tuple[tuple[str, str, Callable, float], ...] = (
    ("service", "version and service", service, 6),
    ("config", "config in use", config_in_use, LIMIT_S),
    ("port", "address and port", port, LIMIT_S),
    ("dns", "DNS and proxy", dns_and_proxy, 5),
    ("console", "dnsdist console", console, 4),
    ("files", "files and tools", files, LIMIT_S),
    ("reach", "who can reach it", reach, LIMIT_S),
    ("firewall", "firewall", fire, LIMIT_S),
    ("identity", "which server it is", who, LIMIT_S),
    ("pairing", "the other server", pairing, SLOW_S),
    ("activity", "activity log", activity_log, LIMIT_S),
    ("disk", "disk", disk, LIMIT_S),
    ("clock", "clock", clock, LIMIT_S + 0.5),
    ("half_done", "nothing half done", half_done, LIMIT_S),
    ("problems", "known problems", known_problems, SLOW_S),
)


# ----------------------------------------------------------------------
# all of it
# ----------------------------------------------------------------------

def _secrets(cfg) -> set[str]:
    """What no row may show. None of them does; but they quote programs."""
    got = {v for k, v in cfg.env().items() if _SECRET_NAME.search(k)}
    got |= {cfg.secret_key, cfg.metrics_token, cfg.alerts_telegram_token,
            cfg.alerts_webhook_url, cfg.peer_api_secret, cfg.password_hash,
            cfg.viewer_password_hash, cfg.logs_password_hash}
    return {s for s in got if s and len(s) >= 6}


def check(cfg) -> dict:
    """Every row, and the worst of them."""
    got: dict[str, Row] = {}

    def ask(key: str, fn: Callable) -> None:
        try:
            row = fn(cfg)
        except Exception as exc:  # noqa: BLE001 - said, and not ready
            row = Row(LOOK, "could not be checked: "
                      f"{str(exc) or type(exc).__name__}")
        got.setdefault(key, row)
    # Daemons: what still hangs at the end does not keep the command alive.
    began = time.monotonic()
    threads = [(key, limit, threading.Thread(target=ask, args=(key, fn),
                                             daemon=True))
               for key, _, fn, limit in ITEMS]
    for _, _, t in threads:
        t.start()
    for key, limit, t in threads:
        t.join(max(0.0, began + min(limit, ALL_S) - time.monotonic()))
        got.setdefault(key, Row(LOOK, "could not be checked: no answer "
                                f"within {limit:g} seconds"))
    secrets = _secrets(cfg)

    def clean(text: str) -> str:
        for s in secrets:
            text = text.replace(s, "***")
        return " ".join(text.split())
    items = [{"id": key, "name": name, "state": got[key].state,
              "text": clean(got[key].text), "do": clean(got[key].do)}
             for key, name, _, _ in ITEMS]
    states = {i["state"] for i in items}
    return {"version": __version__, "hostname": socket.gethostname(),
            "ready": next((s for s in (NOT, LOOK) if s in states), READY),
            "items": items}


def verdict(r: dict) -> str:
    n = {s: sum(i["state"] == s for i in r["items"]) for s in WORDS}
    if r["ready"] == NOT:
        more = f", {n[LOOK]} more to look at" if n[LOOK] else ""
        text = f"NOT READY: {n[NOT]} item{'s' * (n[NOT] != 1)}{more}"
    elif r["ready"] == LOOK:
        text = f"ready, with {n[LOOK]} item{'s' * (n[LOOK] != 1)} to look at"
    else:
        text = "READY"
    return text + ". Nothing was changed."


CODES = {READY: 0, LOOK: 1, NOT: 2}


def report(cfg, as_json: bool = False) -> int:
    """Print it. 0 ready, 1 something to look at, 2 not ready."""
    r = check(cfg)
    if as_json:
        print(json.dumps(r, ensure_ascii=False))
        return CODES[r["ready"]]
    print("=== ready? ===")
    for i in r["items"]:
        print(f"  {WORDS[i['state']]:<14} {i['name']:<20} {i['text']}")
        if i["do"] and i["state"] != READY:
            print(f"  {'':<14} {'do':<20} {i['do']}")
    print(f"\n  {verdict(r)}")
    return CODES[r["ready"]]
