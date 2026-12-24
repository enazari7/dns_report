"""`smartdns-dashboard peer ...`: pairing the two dashboards from a shell.

    peer pair --show                                   # on the first server
    peer pair --host ADDR --port N --secret-file FILE  # on the second
    peer unpair
    peer test

The same as Settings > Other systems > The other server, with the same audit entries; the
actor is the CLI's. A pairing written here is taken up by the running
service when it restarts, which this does if the service is running.
"""

from __future__ import annotations

import datetime
import os
import socket
import sys
from collections.abc import Callable

from . import config as configmod
from . import firewall as firewallmod
from . import i18n, identity, oplock, peerapi, settings
from .sources import peer as peermod


def add_parser(sub) -> None:
    pp = sub.add_parser("peer", help="pair this dashboard with the other "
                                     "server's, for the signed peer API")
    ps = pp.add_subparsers(dest="peer_cmd", required=True)
    pair = ps.add_parser("pair", help="--show on the first server; --host, "
                                      "--port and --secret-file on the second")
    pair.add_argument("--show", action="store_true",
                      help="make a secret for the other server and show it "
                           "once")
    pair.add_argument("--host", help="the first server's local address")
    pair.add_argument("--port", type=int, help="the first server's "
                                                "dashboard port")
    pair.add_argument("--secret-file",
                      help="a file holding the secret --show printed ('-': "
                           "read it from stdin)")
    ps.add_parser("unpair", help="forget the pairing (and take the other "
                                 "server off the allow-list again)")
    ps.add_parser("test", help="ask the other server, through the API if "
                               "paired, else over SSH")


def run(cfg, args, audit: Callable, firewall: Callable) -> int:
    if args.peer_cmd == "test":
        return _test(cfg, audit)
    try:
        with oplock.held("peer"):
            offer = args.peer_cmd == "pair" and args.show
            if offer and (args.host or args.port or args.secret_file):
                print("--show takes no other option", file=sys.stderr)
                return 2
            if _trial_waits(cfg, args, audit):
                return 2
            if offer:
                return _offer(cfg, audit)
            # Both restart the dashboard: not in the middle of a change of
            # the list. Taken before the other server is asked, so that a
            # pairing it keeps is kept here too.
            with oplock.list_held(cfg.domains, waiting=oplock.tell_waiting):
                if _trial_waits(cfg, args, audit):  # begun meanwhile
                    return 2
                cfg = _as_it_is_now(cfg, audit)
                if args.peer_cmd == "unpair":
                    return _unpair(cfg, audit, firewall)
                return _pair(cfg, args, audit, firewall)
    except configmod.ConfigError as exc:
        print(f"refused, nothing was changed: {exc}", file=sys.stderr)
        audit(cfg, "refused", action=f"peer:{args.peer_cmd}",
              detail=str(exc)[:2000])
        return 2
    except oplock.Busy as exc:
        print(f"refused, nothing was changed:\n  {exc}", file=sys.stderr)
        audit(cfg, "refused", action=f"peer:{args.peer_cmd}",
              detail=i18n.pick(exc.msg))
        return 2


def _trial_waits(cfg, args, audit: Callable) -> bool:
    """A pairing changes the allow-list, and would end a change of it that
    waits to be kept or undone."""
    trial = identity.trial_waiting(cfg.path)
    if not trial:
        return False
    why = (f"a settings change ({trial['what']}, by {trial['by']}) is waiting "
           "to be kept or undone; decide about it in the Settings panel first")
    print(f"refused, nothing was changed: {why}", file=sys.stderr)
    audit(cfg, "refused", cfg.peer_host, action=(
        "settings:peer-offer" if getattr(args, "show", False)
        else f"settings:peer-{args.peer_cmd}"), detail=why)
    return True


def _as_it_is_now(cfg, audit: Callable):
    """Waiting for the locks takes a while, and the panel may have changed
    who can connect meanwhile. A settings change whose time ran out while the
    dashboard was down is undone first, as its next start would."""
    new, undone = settings.recover(cfg.path)
    if undone:
        audit(new, "reverted", action=f"settings:{undone['what']}",
              detail=undone["reason"],
              diff=settings.describe(undone["after"], undone["before"]))
        print(f"  note: the settings change by {undone['by']} was "
              f"{undone['reason']}; the settings before it are back")
    return new


def _offer(cfg, audit: Callable) -> int:
    if not cfg.is_public_bind:
        print("refused: the dashboard listens on 127.0.0.1 only, so the "
              "other server cannot reach it. First:\n  smartdns-dashboard "
              "reconfigure --listen <this server's local address>",
              file=sys.stderr)
        audit(cfg, "refused", action="settings:peer-offer",
              detail="listens on loopback only")
        return 2
    bound = cfg.bind[0]
    where = ([bound] if bound not in ("0.0.0.0", "::") else [
        a for a in dict.fromkeys([cfg.resolved_local_ip,
                                  *configmod.local_addresses()])
        if a and not configmod.is_loopback(a)])
    if where and not _answers(where[0], cfg.port):
        print("refused: the dashboard does not answer on "
              f"{where[0]}:{cfg.port}, so the other server could not reach it "
              "and no secret was made. It is not running, or runs with the "
              "address from before:\n"
              "  systemctl restart smartdns-dashboard\n"
              "  smartdns-dashboard doctor", file=sys.stderr)
        audit(cfg, "refused", action="settings:peer-offer",
              detail=f"nothing answers on {where[0]}:{cfg.port}")
        return 2
    offer = peerapi.make_offer(cfg.path, "cli/root")
    until = datetime.datetime.fromtimestamp(offer["until"]).strftime("%H:%M")
    audit(cfg, "applied", action="settings:peer-offer",
          detail=f"offer to pair made, valid for {peerapi.OFFER_S // 60} "
          "minutes (the secret is shown once and not logged)")
    print("On the other server, pair with this one (until "
          f"{until}; it is shown only now):\n")
    print(f"  address  {' or '.join(where) or '?'}")
    print(f"  port     {cfg.port}")
    print(f"  secret   {offer['secret']}\n")
    print("There: Settings > Other systems > The other server > Pair, or put the secret in a "
          "file only root can read and run\n  smartdns-dashboard peer pair "
          f"--host {where[0] if where else 'ADDRESS'} --port {cfg.port} "
          "--secret-file FILE")
    for line in _offer_firewall(cfg):
        print(line)
    return 0


def _answers(addr: str, port: int) -> bool:
    """Does something listen there? Asked of this machine itself."""
    try:
        with socket.create_connection((addr, port), timeout=3):
            return True
    except OSError:
        return False


def _offer_firewall(cfg) -> list[str]:
    """The other server's address is not known yet, so nothing was opened for
    it, and with a firewall its first call may not get here."""
    rep = firewallmod.status()
    if rep.state == "active":
        if firewallmod.verdict(cfg, rep.all, firewallmod.EVERYBODY)[0] \
                == firewallmod.IN:
            return []
        cmd = firewallmod.allow_command("OTHER_ADDRESS", cfg.port,
                                        firewallmod.PEER_COMMENT)
        return ["", "ufw is on here. Unless the other server's address is "
                "allowed already, let it in", "first, on this server "
                "(OTHER_ADDRESS is the other server's local address):",
                f"  {cmd}",
                "Once paired, the dashboard looks after that rule itself."]
    if rep.state == "unknown":
        return ["", "ufw did not answer. If it is on, the other server has to "
                f"be let in to port {cfg.port} first."]
    said = i18n.pick_all(firewallmod.without_ufw(cfg))
    return ["", *said] if said else []


def _source_towards(host: str) -> str:
    """The address this server is seen with there. No packet is sent."""
    try:
        with socket.socket(socket.AF_INET6 if ":" in host
                           else socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, 9))
            return s.getsockname()[0]
    except OSError:
        return "THIS_ADDRESS"


def _read_secret(path: str) -> str:
    if path == "-":
        return sys.stdin.readline().strip().lower()
    with open(path, encoding="utf-8") as fh:
        return fh.readline().strip().lower()


def _pair(cfg, args, audit: Callable, firewall: Callable) -> int:
    if not (args.host and args.port and args.secret_file):
        print("give --show (on the first server), or --host, --port and "
              "--secret-file (on the second)", file=sys.stderr)
        return 2
    host = args.host.strip()

    def refuse(why: str) -> int:
        print(f"refused, nothing was changed: {why}", file=sys.stderr)
        audit(cfg, "refused", host, action="settings:peer-pair", detail=why)
        return 2
    if not peerapi.is_ip(host):
        return refuse("--host must be the other server's local IP address")
    if configmod.is_this_server(cfg, host):
        return refuse("that is this server itself")
    if not 1 <= args.port <= 65535:
        return refuse("--port is not a port")
    try:
        secret = _read_secret(args.secret_file)
    except OSError as exc:
        return refuse(f"cannot read the secret file: {exc.strerror or exc}")
    if not peerapi.valid_secret(secret):
        return refuse("the secret is 64 characters, 0-9 and a-f")
    try:
        scheme, them = peerapi.hello(host, args.port, secret,
                                     peerapi.me(cfg), cfg.peer_ssh_timeout)
    except peerapi.Refused as exc:
        return refuse(exc.msg["en"])
    except peermod.PeerError as exc:
        rc = refuse(f"the other server could not be reached: {exc}")
        cmd = firewallmod.allow_command(_source_towards(host), args.port,
                                        firewallmod.PEER_COMMENT)
        print("  Is its dashboard running, and is this its address and port? "
              "If a firewall is on\n  there, it has to let this server in "
              f"first. On that server, with ufw:\n    {cmd}",
              file=sys.stderr)
        return rc
    # The other server took its time, too.
    cfg = configmod.load(cfg.path)
    name = str(them.get("name") or "").strip()[:60]
    if not peerapi.valid_name(name):
        name = host
    plain, secret_change = peerapi.pair_changes(
        cfg, host, args.port, name, secret, scheme,
        str(them.get("hostname") or "")[:253],
        str(them.get("public_ip") or "")[:64])
    return _write(cfg, plain, secret_change, audit, firewall,
                  "settings:peer-pair", host,
                  f"paired with {name} ({them.get('hostname') or '?'}, "
                  f"{them.get('public_ip') or '?'}, version "
                  f"{them.get('version') or '?'}) over {scheme}; "
                  "[peer] api_secret stored")


def _unpair(cfg, audit: Callable, firewall: Callable) -> int:
    if not cfg.peer_api_secret:
        print("this server is not paired", file=sys.stderr)
        return 1
    plain, secret = peerapi.unpair_changes(cfg)
    rc = _write(cfg, plain, secret, audit, firewall, "settings:peer-unpair",
                cfg.peer_host, "pairing removed; [peer] api_secret cleared")
    if rc == 0:
        print("Unpair the other server as well: smartdns-dashboard peer "
              "unpair")
    return rc


def _write(cfg, plain: list, secret: list, audit: Callable,
           firewall: Callable, action: str, target: str, detail: str) -> int:
    before = [(s, k, settings.current(cfg, s, k)) for s, k, _ in plain]
    try:
        new, backup = settings.write(cfg.path, plain + secret)
    except settings.SettingsError as exc:
        print(f"refused, nothing was changed: {exc}", file=sys.stderr)
        audit(cfg, "failed", target, action=action, detail=str(exc)[:2000])
        return 2
    audit(new, "applied", target, action=action, detail=detail,
          diff=settings.describe(before, plain),
          backup=os.path.basename(backup))
    for _, k, v in plain:
        if k == "allow_ips":
            print(f"  [server] allow_ips = {v}")
    print(f"  {detail}")
    print(f"  backup: {backup}")
    firewall(new, cfg)
    return identity.restart_to_use_it()


def _test(cfg, audit: Callable) -> int:
    link = peerapi.link_of(cfg)
    if link:
        got = peerapi.test(link)
    elif cfg.peer_enabled and cfg.peer_host:
        got = {**peermod.test(cfg.peer_host, cfg.peer_ssh_user,
                              cfg.peer_ssh_port, cfg.peer_ssh_key,
                              cfg.peer_ssh_timeout), "method": "ssh"}
    else:
        print("no other server is set: Settings > Other systems > The other server, or "
              "smartdns-dashboard peer pair", file=sys.stderr)
        return 2
    how = ("signed API" if got["method"] == "api" else
           "SSH (not paired: pair the two to stop using SSH)")
    print(f"  other server  {cfg.peer_name} @ {cfg.peer_host}")
    print(f"  through       {how}")
    print(f"  version       {got.get('version') or '?'}")
    who = got.get("identity") or {}
    if who:
        print(f"  identity      {who.get('hostname') or '?'}, "
              f"{who.get('public_ip') or '?'}")
    if got["ok"]:
        print("  ok: a change can be applied to both")
    else:
        print(f"  NOT ready: {i18n.pick(got['reason'])}", file=sys.stderr)
    audit(cfg, "ok" if got["ok"] else "failed", cfg.peer_host,
          action="peer-test",
          detail=i18n.pick(got["reason"]) or f"version {got['version']}")
    return 0 if got["ok"] else 1
