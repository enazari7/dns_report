"""CLI entry point.

    smartdns-dashboard run
    smartdns-dashboard hash-password
    smartdns-dashboard selftest [logs|dnsdist|domains|status|peer|portwatch|all]
    smartdns-dashboard check          # config sanity, no server started
    smartdns-dashboard doctor         # port safety + environment check
    smartdns-dashboard status --json  # one line, for checking many servers
    smartdns-dashboard make-cert      # self-signed TLS, no proxy needed
    smartdns-dashboard reconfigure    # re-point a clone at new addresses
    smartdns-dashboard update         # install the latest release
    smartdns-dashboard peer pair      # pair with the other server's dashboard
    smartdns-dashboard demo           # try it locally with simulated data
    smartdns-dashboard user list      # who may sign in
    smartdns-dashboard api token list # the tokens of other systems
    smartdns-dashboard quiet begin 30 --reason TEXT  # planned work
    smartdns-dashboard activity on    # the per-address activity log
    smartdns-dashboard logs-account set  # the account that may search it
    smartdns-dashboard collect        # (started by the service itself)
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import getpass
import ipaddress
import json
import os
import socket
import sys

from . import (
    __version__,
    activity_cli,
    api_cli,
    auth,
    expose,
    firewall,
    gametests_cli,
    groups_cli,
    i18n,
    identity,
    oplock,
    peer_cli,
    peerapi,
    pingset,
    quiet_cli,
    same,
    settings,
    systems,
    update,
    user_cli,
    users,
)
from .config import (
    DEFAULT_CONFIG_PATH,
    ConfigError,
    address_to_listen_on,
    config_path,
    copied_values,
    load,
    local_addresses,
    not_an_address_here,
)
from .config import warnings as cfg_warnings


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="smartdns-dashboard",
                                description="Smart DNS observability dashboard")
    p.add_argument("--config", "-c", default=None,
                   help=f"config file (default {DEFAULT_CONFIG_PATH})")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("run", help="start the web server")
    sub.add_parser("check", help="validate config and exit")
    dc = sub.add_parser("doctor",
                        help="full environment check: port safety, what else "
                             "is listening, paths, tools, data sources, and "
                             "whether this server is ready")
    dc.add_argument("--ready", action="store_true",
                    help="only the last part: is this server ready? Exit code "
                         "0 ready, 1 something to look at, 2 not ready")
    dc.add_argument("--json", action="store_true",
                    help="with --ready: one line of JSON instead")

    ss = sub.add_parser("status",
                        help="version, health, public IP and clone warning "
                             "in a few lines (read-only)")
    ss.add_argument("--json", action="store_true",
                    help="one line of JSON instead")

    mc = sub.add_parser("make-cert",
                        help="generate a self-signed TLS cert so the password "
                             "is not sent in the clear without a proxy")
    mc.add_argument("--days", type=int, default=3650)
    mc.add_argument("--cn", default=None, help="certificate CN (default: hostname)")
    mc.add_argument("--dir", default="/etc/smartdns-dashboard")
    mc.add_argument("--write-config", action="store_true",
                    help="also point tls_cert/tls_key at the new files")

    rc = sub.add_parser(
        "reconfigure",
        help="change identity/network settings in place - use after cloning "
             "a VM or changing an address")
    rc.add_argument("--name")
    rc.add_argument("--public-ip", help="spoof target, or 'auto'")
    rc.add_argument("--local-ip", help="this box's address, or 'auto'")
    rc.add_argument("--listen", metavar="ADDR",
                    help="127.0.0.1: this machine only (an SSH tunnel). "
                         "0.0.0.0: every address. Or one of this machine's")
    rc.add_argument("--port", type=int)
    rc.add_argument("--allow-ips", metavar="A,B",
                    help="only these addresses/CIDRs get an answer, and the "
                         "SSH tunnel. Empty: everybody gets the login page")
    rc.add_argument("--trusted-proxy", metavar="IP|off",
                    help="the reverse proxy in front: it is believed when it "
                         "says who the client is")
    rc.add_argument("--tls", metavar="CERT,KEY|off",
                    help="serve HTTPS with this certificate. See also "
                         "make-cert")
    rc.add_argument("--expose", metavar="PORT|off",
                    help="short for --listen 0.0.0.0 --port PORT; `off` for "
                         "--listen 127.0.0.1")
    rc.add_argument("--language", choices=["en", "fa"])
    rc.add_argument("--bind", metavar="ADDR",
                    help="as --listen; a name or several addresses are "
                         "written as they are")
    rc.add_argument("--behind-proxy", choices=["true", "false"])
    rc.add_argument("--forwarded-allow-ips")
    rc.add_argument("--root-path")
    rc.add_argument("--exposed", choices=["true", "false"])
    rc.add_argument("--tls-cert")
    rc.add_argument("--tls-key")
    rc.add_argument("--peer-enabled", choices=["true", "false"])
    rc.add_argument("--peer-name")
    rc.add_argument("--peer-host")
    rc.add_argument("--reset-secret", action="store_true",
                    help="issue a new session secret, logging everyone out "
                         "(do this on a cloned VM)")
    rc.add_argument("--new-identity", action="store_true",
                    help="make a cloned VM a server of its own: new session "
                         "secret, new password, and the history DELETED. "
                         "Everything else is kept")
    rc.add_argument("--accept-identity", action="store_true",
                    help="this is the same server under a new name or "
                         "address: stop the clone warning, keep everything")
    pw = rc.add_mutually_exclusive_group()
    pw.add_argument("--password", help="also set a new password (visible in "
                                       "shell history; prefer --password-file)")
    pw.add_argument("--password-file", metavar="F",
                    help="the same, read from the first line of file F")
    rc.add_argument("--show", action="store_true",
                    help="print what was detected and exit")

    up = sub.add_parser(
        "update",
        help="install the latest release, and go back to this version by "
             "itself if the new one does not answer")
    up.add_argument("--check", action="store_true",
                    help="only say what is new")
    up.add_argument("--version", dest="to_version", metavar="X",
                    help="this release instead of the latest, e.g. 1.4.1")

    hp = sub.add_parser("hash-password", help="produce a password_hash line")
    hp.add_argument("--password", default=None,
                    help="read from argv instead of prompting (shell history!)")

    sub.add_parser("secret", help="generate a secret_key value")

    rp = sub.add_parser("report",
                        help="top games, hostnames and allow-list entries "
                             "from the history (read-only)")
    rp.add_argument("--days", type=float, default=14,
                    help="window in days (default 14)")
    rp.add_argument("--all", action="store_true",
                    help="list every row instead of the top 30")

    peer_cli.add_parser(sub)
    activity_cli.add_parsers(sub)
    user_cli.add_parser(sub)
    api_cli.add_parser(sub)
    quiet_cli.add_parser(sub)
    pingset.add_parser(sub)
    gametests_cli.add_parser(sub)
    groups_cli.add_parser(sub)
    sub.add_parser("collect", help="the activity log's collector; the "
                                   "dashboard's service starts it itself")

    st = sub.add_parser("selftest", help="exercise one data source")
    st.add_argument("what", nargs="?", default="all",
                    choices=["all", "logs", "dnsdist", "domains", "status",
                             "peer", "portwatch"])
    st.add_argument("--client-ip", default=None,
                    help="a client IP to test grepq / portwatch against")
    st.add_argument("--seconds", type=int, default=15,
                    help="portwatch capture duration")

    dm = sub.add_parser("demo",
                        help="run locally against a simulated server: no "
                             "dnsdist, sniproxy or root needed")
    dm.add_argument("--port", type=int, default=None,
                    help="default: the first safe free port")
    dm.add_argument("--clients", type=int, default=12,
                    help="simulated client addresses (default 12)")
    dm.add_argument("--rate", type=float, default=8,
                    help="proxied connections per second (default 8)")
    dm.add_argument("--trouble", action="store_true",
                    help="make many connections fail, to see an open incident")

    args = p.parse_args(argv)
    cmd = args.cmd or "run"

    if cmd == "demo":
        from .demo import runner
        return runner.run(args.port, args.clients, args.rate, args.trouble)

    if cmd == "hash-password":
        pw = args.password
        if not pw:
            pw = getpass.getpass("New dashboard password: ")
            again = getpass.getpass("Repeat: ")
            if pw != again:
                print("passwords do not match", file=sys.stderr)
                return 1
        if identity.password_problem(pw):
            print(f"refused: a password needs {identity.MIN_PASSWORD} to "
                  f"{auth.MAX_PASSWORD} characters; nothing was made",
                  file=sys.stderr)
            return 2
        if len(pw) < 12:
            print("warning: shorter than 12 characters. If this dashboard is "
                  "reachable from outside, use a long random password.",
                  file=sys.stderr)
        print("\nPut this in [auth] of your config.ini:\n")
        print("password_hash = " + auth.hash_password(pw))
        return 0

    if cmd == "secret":
        print("secret_key = " + auth.new_secret_key())
        return 0

    undone = None
    try:
        if cmd == "run":
            cfg, undone = settings.recover(config_path(args.config))
        else:
            cfg = load(args.config)
    except ConfigError as exc:
        print(f"config error:\n\n{exc}\n", file=sys.stderr)
        if cmd in ("status", "doctor") and args.json:
            # Still one line, so a loop over many servers has a row for it.
            print(json.dumps({"version": __version__,
                              "hostname": socket.gethostname(),
                              **({"ready": "not", "items": []}
                                 if cmd == "doctor" else {}),
                              "error": "config error"}))
        return 2

    if cmd == "status":
        return _status(cfg, args.json)

    if cmd == "check":
        print(f"config ok: {cfg.path}")
        print(f"  server         {cfg.display_name}")
        print(f"  public IP      {cfg.spoof_ip or '(undetermined)'}"
              f"   [{cfg.spoof_source}]")
        print(f"  local address  {cfg.resolved_local_ip}")
        print(f"  interfaces     {', '.join(local_addresses()) or '(none)'}")
        print(f"  bind           {','.join(cfg.bind)}:{cfg.port}"
              + ("  [TLS]" if cfg.serving_https else ""))
        print(f"  root_path      {cfg.root_path or '/'}")
        print(f"  behind_proxy   {cfg.behind_proxy}"
              + (f"  (trusting {cfg.forwarded_allow_ips})"
                 if cfg.behind_proxy else ""))
        print(f"  exposed        {cfg.exposed}")
        print(f"  language       {cfg.language}")
        print(f"  domains        {cfg.domains}")
        print(f"  logs           {', '.join(cfg.log_files.values())}")
        print(f"  dnsdist        {cfg.console}")
        print("  console key    "
              + ("readable" if cfg.dnsdist_key() else "NOT READABLE"))
        print(f"  restart units  {' '.join(cfg.restart)}")
        print("  peer           "
              + (f"{cfg.peer_name} @ {cfg.peer_host}" if cfg.peer_enabled
                 else "disabled (single server / paste mode)"))
        print("  portwatch      "
              + ("enabled" if cfg.pw_enabled else "disabled"))
        copied = copied_values(cfg)
        warns = i18n.pick_all(cfg_warnings(cfg) + [
            c["detail"] for c in copied if c["detail"] not in cfg.public.notes
        ] + [
            m for m in (cfg.public.mismatch, identity.clone_warning(cfg)) if m])
        if warns:
            print()
            for w in warns:
                print("  WARNING: " + w.replace("\n", "\n           "))
        for fix in dict.fromkeys(c["fix"] for c in copied):
            print("  fix:     " + fix)
        return 0

    if cmd == "doctor":
        from . import preflight, ready
        if args.ready or args.json:
            return ready.report(cfg, args.json)
        rc = preflight.report(cfg)
        print()
        ready.report(cfg)
        return rc

    if cmd == "make-cert":
        return _make_cert(cfg, args)

    if cmd == "reconfigure":
        if args.show:
            return _reconfigure(cfg, args)
        try:
            password = None
            if args.new_identity and not args.accept_identity:
                # Asked for before the locks are taken: nothing else waits
                # for somebody who types. But if it could not run now, that
                # is said first.
                with oplock.held("reconfigure"):
                    pass
                try:
                    _clones_address(cfg, args)
                    password = _new_password(args)
                except KeyboardInterrupt:
                    print("\nnothing was changed", file=sys.stderr)
                    return 1
            # Not while an update or install.py replaces things under it. A
            # new identity restarts the dashboard: not in the middle of a
            # change of the list either.
            with oplock.held("reconfigure"), (
                    oplock.list_held(cfg.domains, waiting=oplock.tell_waiting)
                    if args.new_identity else contextlib.nullcontext()):
                if args.new_identity:
                    # Typing and waiting take a while: what the file says now.
                    cfg = load(args.config)
                return _reconfigure(cfg, args, password)
        except ConfigError as exc:
            print(f"config error:\n\n{exc}\n", file=sys.stderr)
            return 2
        except identity.IdentityError as exc:
            print(f"\nrefused, nothing was changed:\n  {exc}",
                  file=sys.stderr)
            _cli_audit(cfg, "refused", detail=str(exc))
            return 2
        except oplock.Busy as exc:
            print(f"refused, nothing was changed:\n  {exc}", file=sys.stderr)
            _cli_audit(cfg, "refused", detail=i18n.pick(exc.msg))
            return 2

    if cmd == "peer":
        return peer_cli.run(cfg, args, _cli_audit, _cli_firewall)

    if cmd in ("activity", "logs-account"):
        return activity_cli.run(cfg, args, _cli_audit)

    if cmd == "user":
        return user_cli.run(cfg, args, _cli_audit)

    if cmd == "api":
        return api_cli.run(cfg, args, _cli_audit, _cli_firewall)

    if cmd == "quiet":
        return quiet_cli.run(cfg, args, _cli_audit)

    if cmd == "gametest":
        return gametests_cli.run(cfg, args, _cli_audit)

    if cmd == "groups":
        return groups_cli.run(cfg, args, _cli_audit)

    if cmd == "ping":
        return pingset.run(cfg, args, _cli_audit)

    if cmd == "collect":
        from .activity import collector
        return collector.main(cfg)

    if cmd == "update":
        return update.command(cfg, args.check, args.to_version)

    if cmd == "report":
        from . import report
        return report.run(cfg, args.days, args.all)

    if cmd == "selftest":
        return _selftest(cfg, args.what, args.client_ip, args.seconds)

    return _serve(cfg, undone)


def _serve(cfg, undone: dict | None = None) -> int:
    """Run the web server until it is told to stop.

    A new listen address, port or certificate only takes effect at a start, so
    for those the Settings panel comes round here again. It is the same
    process: systemd sees no restart, and it works without systemd. If the
    service cannot start with settings that are on trial, the old ones come
    back at once.
    """
    import uvicorn

    from . import preflight
    from .app import create_app

    class Server(uvicorn.Server):
        again = False

        def handle_exit(self, sig, frame):
            # Not from here: the signal may come while a stream is about to
            # wait on its queue, and what is put there then wakes nobody.
            app.state.dash.in_loop(app.state.dash.broadcaster.close)
            super().handle_exit(sig, frame)

        def start_again(self):
            # Requests that are being answered are still finished.
            self.again = True
            self.should_exit = True
            app.state.dash.in_loop(app.state.dash.broadcaster.close)

    def undo():
        trial = settings.revert(cfg.path)
        if trial:
            trial["reason"] = "the new settings did not start"
            print("the new settings do not work, the old ones are back",
                  file=sys.stderr)
        return trial

    while True:
        host = cfg.bind[0]
        verdict = preflight.check_port(cfg.port, host)
        if verdict["fatal"]:
            print(f"refusing to start: {verdict['fatal']}", file=sys.stderr)
            if undone := undo():
                cfg = load(cfg.path)
                continue
            alt = preflight.pick_free_port(host)
            if alt:
                print(f"\n  a safe free port is {alt}:\n"
                      f"    smartdns-dashboard reconfigure --port {alt}\n"
                      f"    systemctl restart smartdns-dashboard",
                      file=sys.stderr)
            print("\n  full diagnosis:  smartdns-dashboard doctor",
                  file=sys.stderr)
            return 3
        for w in verdict["warnings"]:
            print("warning: " + w, file=sys.stderr)

        app = create_app(cfg)
        if len(cfg.bind) > 1:
            print(f"note: multiple bind addresses configured "
                  f"({','.join(cfg.bind)}); uvicorn binds one. Using {host}. "
                  "Use --listen 0.0.0.0 if you need both.", file=sys.stderr)
        kwargs = {
            "host": host,
            "port": cfg.port,
            "log_level": "info",
            "access_log": False,
            "timeout_keep_alive": 65,
            "proxy_headers": cfg.behind_proxy,
        }
        if cfg.behind_proxy:
            kwargs["forwarded_allow_ips"] = cfg.forwarded_allow_ips
        if cfg.serving_https:
            kwargs["ssl_certfile"] = cfg.tls_cert
            kwargs["ssl_keyfile"] = cfg.tls_key
        for w in i18n.pick_all(cfg_warnings(cfg)):
            print("warning: " + w, file=sys.stderr)

        server = Server(uvicorn.Config(app, **kwargs))
        app.state.dash.trial.restart = server.start_again
        # The rules follow the config it starts with: also one that a revert
        # brought back while it was not running.
        app.state.dash.firewall_sync(cfg, "dashboard (start)")
        if undone:
            app.state.dash.trial_ended(undone)
            undone = None
        try:
            server.run()
        except KeyboardInterrupt:
            pass
        except SystemExit:
            # How uvicorn says that it could not listen.
            if not (undone := undo()):
                raise
        else:
            if server.again:
                cfg, undone = settings.recover(cfg.path)
                continue
            if server.started or not (undone := undo()):
                return 0 if server.started else 3
        if undone is None:
            return 0
        cfg = load(cfg.path)


def _status(cfg, as_json: bool) -> int:
    from .state import AppState
    state = AppState(cfg, read_only=True)
    if not state.store.enabled:
        # Without a history the service judges by its live feed; the end of
        # the same logs is the closest thing to it.
        state.backfill(cfg.feed_ring)
    state.tailer.read_new()             # notices a log that cannot be read
    s = state.summary()
    state.store.close()
    if as_json:
        print(json.dumps(s, ensure_ascii=False))
        return 0
    h = s["health"]
    print(f"  {s['hostname']}   v{s['version']}   service {s['service']}")
    print(f"  health         {h['level']}   (server {h['server']}, proxy "
          f"{h['proxy']})" + "".join(f"\n                 - {p}"
                                    for p in h["problems"]))
    print(f"  public IP      {s['public_ip'] or '(undetermined)'}   "
          f"[{s['public_ip_source']}]")
    exits = [f"{s[key] or '(not known)'}{note}" for key, note in (
        ("exit_ip", ""), ("exit_ip_google", " (Google)"))]
    print(f"  exit IP        {', '.join(exits)}   role {s['role']}")
    print(f"  listens on     {s['scheme']}://{s['listen']}:{s['port']}"
          + ("   behind a trusted proxy" if s["proxy_trusted"] else ""))
    p = s["peer"]
    if p["method"] != "none":
        print(f"  other server   {p['name']}   through " + (
            "the signed API" if p["method"] == "api"
            else "SSH (not paired: smartdns-dashboard peer pair)"))
    lg = s["logs"]
    if lg.get("enabled"):
        print(f"  activity log   {lg['state']}"
              + (f" on {lg['interface']}" if lg.get("interface") else "")
              + (f", {lg['bytes'] / (1 << 30):.2f} GB kept, about "
                 f"{lg['keeps_days']} days" if lg.get("keeps_days")
                 else "")
              + ("" if not lg.get("problems") else
                 f"   problems: {', '.join(lg['problems'])}"))
    else:
        print("  activity log   off")
    lines = [pingset.line(p) for p in s["ping"]["targets"]]
    if lines and not s["ping"]["history"]:
        lines.insert(0, pingset.no_history(state.store.error))
    for i, text in enumerate(lines):
        print(f"  {'' if i else 'ping':<15}{text}")
    if s["clone_warning"]:
        print(f"  WARNING        {s['clone_warning']}")
    for c in s["copied_values"]:
        print(f"  WARNING        {c['detail']}\n                 fix: "
              f"{c['fix']}")
    return 0


def _make_cert(cfg, args) -> int:
    """Self-signed TLS, for when there is no reverse proxy on the box.

    A browser warning once is a much smaller problem than a password crossing
    the network in cleartext.
    """
    cert = os.path.join(args.dir, "cert.pem")
    key = os.path.join(args.dir, "key.pem")
    try:
        sans = expose.make_cert(cfg, cert, key, args.days, args.cn)
    except expose.ExposeError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"wrote {cert}")
    print(f"wrote {key}  (mode 600)")
    print("SANs: " + ", ".join(sans))

    if args.write_config:
        try:
            settings.write(cfg.path, [("server", "tls_cert", cert),
                                      ("server", "tls_key", key)])
        except settings.SettingsError as exc:
            print(f"\n{cfg.path} was left as it is:\n\n{exc}",
                  file=sys.stderr)
            return 1
        print(f"\nupdated {cfg.path}")
        print("apply it:  systemctl restart smartdns-dashboard")
    else:
        print("\nAdd to [server] in your config, then restart:")
        print(f"  tls_cert = {cert}")
        print(f"  tls_key  = {key}")
    return 0


def _reconfigure(cfg, args, password: str | None = None) -> int:
    """Edit identity/network settings in the existing config file.

    This is the path for a cloned VM or a changed address: nothing about the
    deployment is compiled in, so re-pointing an instance is a config edit and
    a restart, never a reinstall. `password`: the one asked for already.
    """
    detected_ifaces = local_addresses()
    # What `auto` would give, whatever is pinned now.
    found = dataclasses.replace(cfg, public_ip="auto").public

    print("Detected on this machine:")
    print(f"  hostname          {socket.gethostname()}")
    print(f"  interfaces        {', '.join(detected_ifaces) or '(none)'}")
    print(f"  public IP         {found.ip or '(not found)'}"
          f"   [{found.source}]")
    print()
    print("Currently configured:")
    print(f"  name              {cfg.name}")
    print(f"  public_ip         {cfg.public_ip}  -> {cfg.spoof_ip or '?'}")
    print(f"  local_ip          {cfg.local_ip}  -> {cfg.resolved_local_ip}")
    print(f"  bind              {','.join(cfg.bind)}:{cfg.port}")
    print(f"  behind_proxy      {cfg.behind_proxy}")
    print(f"  root_path         {cfg.root_path or '/'}")
    print(f"  language          {cfg.language}")
    print("  peer              "
          + (f"{cfg.peer_name} @ {cfg.peer_host}" if cfg.peer_enabled
             else "disabled"))

    if args.show:
        print("\n--show: nothing written.")
        return 0

    changes = [
        ("server", "name", args.name),
        ("server", "public_ip", args.public_ip),
        ("server", "local_ip", args.local_ip),
        ("server", "language", args.language),
        ("server", "behind_proxy", args.behind_proxy),
        ("server", "forwarded_allow_ips", args.forwarded_allow_ips),
        ("server", "root_path", args.root_path),
        ("server", "exposed", args.exposed),
        ("server", "tls_cert", args.tls_cert),
        ("server", "tls_key", args.tls_key),
        ("peer", "enabled", args.peer_enabled),
        ("peer", "name", args.peer_name),
        ("peer", "host", args.peer_host),
    ]
    todo = [(s, k, v) for s, k, v in changes if v is not None]
    try:
        # An option that names a config value directly has the last word.
        todo = [c for c in _access_changes(cfg, args)
                if c[:2] not in {t[:2] for t in todo}] + todo
    except expose.ExposeError as exc:
        print(f"\nrefused, nothing was changed:\n  {exc}", file=sys.stderr)
        _cli_audit(cfg, "refused", detail=str(exc))
        return 2

    if args.accept_identity and args.new_identity:
        print("\nrefused, nothing was changed:\n  --accept-identity says this "
              "is the same server, --new-identity that it is not",
              file=sys.stderr)
        _cli_audit(cfg, "refused", detail="--accept-identity together with "
                   "--new-identity")
        return 2
    try:
        if args.new_identity:
            identity.history_files(cfg)         # refuses a wrong path now
            identity.activity_in_reach(cfg)
        else:
            password = _new_password(args)
    except identity.IdentityError as exc:
        print(f"\nrefused, nothing was changed:\n  {exc}", file=sys.stderr)
        _cli_audit(cfg, "refused", detail=str(exc))
        return 2
    reset_secret = args.reset_secret or args.new_identity

    if args.accept_identity and not (todo or reset_secret or password):
        return _accept_identity(cfg)

    if not todo and not reset_secret and not password:
        print("\nNothing to change. Pass options, e.g.:")
        print("  smartdns-dashboard reconfigure --public-ip auto "
              "--local-ip auto --name auto")
        print("  smartdns-dashboard reconfigure --new-identity     "
              "# on a cloned VM")
        print("  smartdns-dashboard reconfigure --listen 0.0.0.0 "
              "--trusted-proxy 192.0.2.10")
        print("  smartdns-dashboard reconfigure --peer-enabled true "
              "--peer-host 10.0.0.2 --peer-name OTHER-01")
        return 0

    if not args.new_identity:
        return _rewrite(cfg, args, todo, password)
    # The running service holds the old session key and an open history
    # database, so for a new identity it is stopped first and started last.
    service = None
    try:
        with identity.stopped() as service:
            return _rewrite(cfg, args, todo, password, service)
    except (KeyboardInterrupt, Exception) as exc:  # noqa: BLE001 - said
        why = (f"interrupted ({exc or 'SIGINT'})" if isinstance(
            exc, KeyboardInterrupt) else str(exc) or type(exc).__name__)
        if service is None:                 # not even stopped
            said, outcome, code = f"refused: {why}", "refused", 2
        elif service.complete:
            said, outcome, code = ("The new identity is complete, but the "
                                   f"command did not get to its end: {why}",
                                   "", 1)
        else:
            said, outcome, code = (
                f"The new identity is not complete: {why}\nRun the same "
                "command again; it does what is left."
                + (" The clone warning stays until then."
                   if identity.clone_warning(cfg) else ""), "failed", 1)
        # The terminal may be gone. The audit log is not.
        with contextlib.suppress(OSError):
            print(f"\n{said}", file=sys.stderr, flush=True)
        if outcome:
            with contextlib.suppress(OSError):
                _cli_audit(cfg, outcome, detail=" ".join(said.split())[:2000])
        return code


def _rewrite(cfg, args, todo: list, password: str | None,
             service: identity.Stopped | None = None) -> int:
    """The writing half of _reconfigure. `service`: for a new identity, the
    stopped dashboard, which identity.stopped() starts again if this does not
    get to it."""
    reset_secret = args.reset_secret or args.new_identity
    print()
    secrets = []
    for section, key, value in todo:
        print(f"  [{section}] {key} = {value}")
    if reset_secret:
        secrets.append(("auth", "secret_key", auth.new_secret_key()))
        print("  [auth] secret_key = (new - all sessions invalidated)")
    if password:
        secrets.append(("auth", "password_hash", auth.hash_password(password)))
        print(f"  [auth] password_hash of {cfg.username!r} = (new - this "
              "user has to log in again)")
        others = [u["name"] + (" (disabled)" if u["disabled"] else "")
                  for u in users.Users(cfg).view()
                  if u["role"] == "operator" and u["name"] != cfg.username]
        if others and not args.new_identity:
            print(f"  note: not of {', '.join(others)}: smartdns-dashboard "
                  "user password NAME")
    # A clone carries the original's pairing, secret and all, and its other
    # server. An option given now has the last word.
    said = {t[:2] for t in todo}
    dropped = []
    paired = bool(args.new_identity and cfg.peer_api_secret)
    if paired:
        plain, secret = peerapi.unpair_changes(cfg)
        dropped = [(s, k, v) for s, k, v in plain + secret
                   if (s, k) not in said]
        print("  [peer] pairing = (removed - it was the original server's; "
              "pair this one: smartdns-dashboard peer pair)")
        for _, k, v in dropped:
            if k == "allow_ips":
                print(f"  [server] allow_ips = {v}")
    peer_off = bool(args.new_identity and cfg.peer_enabled and not said & {
        ("peer", "enabled"), ("peer", "host")})
    if peer_off:
        dropped.append(("peer", "enabled", "false"))
        print(f"  [peer] enabled = false  ({cfg.peer_name} @ {cfg.peer_host} "
              "is the original's other server. Its address is kept; nothing "
              "is sent there until you turn it on or pair again)")
    # The account that reads the original's activity log goes with it.
    logs_account = cfg.logs_username or cfg.logs_password_hash
    if args.new_identity and logs_account:
        dropped += [("auth", "logs_username", ""),
                    ("auth", "logs_password_hash", "")]
        print(f"  [auth] logs account {cfg.logs_username!r} = (removed - it "
              "was the original server's; make one for this server: "
              "smartdns-dashboard logs-account set)")
    others = [u["name"] for u in users.Users(cfg).view()
              if u["name"] not in (cfg.username, cfg.viewer_username,
                                   cfg.logs_username)]
    if args.new_identity and others:
        print(f"  users = ({', '.join(others)} removed - they were the "
              "original server's; add this server's own: smartdns-dashboard "
              "user add)")
    forgot_days: int | None = None

    before = [(s, k, settings.current(cfg, s, k)) for s, k, _ in todo]
    target = ", ".join([k for _, k, _ in todo] + [k for _, k, _ in secrets])
    try:
        new, backup = settings.write(cfg.path, todo + secrets + dropped)
    except settings.SettingsError as exc:
        print(f"\nthe result does not validate, restoring the backup:\n\n"
              f"{exc}", file=sys.stderr)
        _cli_audit(cfg, "failed", target, detail=str(exc)[:2000])
        return 2
    print(f"  backup: {backup}")
    # Never the values of the secrets: only that they were renewed. After a
    # new identity, in the new history: the old one goes with the original.
    def applied() -> None:
        _cli_audit(new, "applied", target,
                   diff=settings.describe(before, todo),
                   detail="; ".join(
                       ["new identity"] * bool(args.new_identity)
                       + [f"[{s}] {k} renewed" + (
                           f" (of {cfg.username})" if k == "password_hash"
                           and not args.new_identity else "")
                          for s, k, _ in secrets]
                       + ["the copied peer pairing removed"] * paired
                       + [f"the original's other server {cfg.peer_host} "
                          "turned off"] * peer_off
                       + [f"the original server's logs account "
                          f"{cfg.logs_username!r} removed"]
                       * bool(args.new_identity and logs_account)
                       + [f"the original server's users {', '.join(others)} "
                          "removed"] * bool(args.new_identity and others)
                       + [f"the original server's activity log deleted "
                          f"({forgot_days} days)"] * bool(forgot_days)),
                   backup=os.path.basename(backup))
    if not args.new_identity:
        applied()
    if new.superseded:
        p = new.superseded
        print("  note: this ended the Settings change on trial by "
              f"{p['by']}; what was written here stays", file=sys.stderr)
        _cli_audit(new, "superseded", ", ".join(k for _, k, _ in p["after"]),
                   action=f"settings:{p['what']}",
                   detail=f"the change on trial by {p['by']} was ended by "
                   "reconfigure, which wrote the same settings")
    _cli_firewall(new, cfg)

    if args.new_identity:
        half = "the config has its new secret and password, but "
        try:
            for path in identity.forget(new):
                print(f"  deleted {path}")
        except (OSError, identity.IdentityError) as exc:
            raise identity.IdentityError(
                f"{half}the history could not be deleted: {exc}") from exc
        # Who used the original, and when: the original's, not this one's.
        try:
            forgot_days, left = identity.forget_activity(new)
        except (OSError, identity.IdentityError) as exc:
            raise identity.IdentityError(
                f"{half}the original's activity log could not be deleted: "
                f"{exc}") from exc
        if forgot_days:
            print(f"  deleted the original server's activity log: "
                  f"{forgot_days} day(s) in {new.activity_dir}")
        for path in left:
            print(f"  note: {path} is not part of the activity log; it was "
                  "left as it is")
        # They hold the secrets of the server this one was cloned from.
        gone = settings.drop_backups(new.path)
        if gone:
            print(f"  deleted {gone} earlier backup(s) of config.ini: they "
                  "hold the original server's secrets")
        try:
            users.Users(new).forget_others()
        except OSError as exc:
            raise identity.IdentityError(
                f"{half}the original's users could not be removed: {exc}"
            ) from exc
        # The other systems know the original, not this one.
        try:
            if systems.forget(new.path):
                print("  deleted the original server's API tokens, webhook, "
                      "Telegram bot, neighbour, reference servers and the "
                      "token for user names")
                _cli_firewall(new, cfg)
        except OSError as exc:
            raise identity.IdentityError(
                f"{half}the original's API tokens could not be removed: "
                f"{exc}") from exc
        # What was the same there and on its other server ends with it.
        try:
            if same.forget(new.path):
                print("  forgot what the original had the same as its other "
                      "server")
        except OSError as exc:
            raise identity.IdentityError(
                f"{half}same.json could not be deleted: {exc}") from exc
        # An offer to pair that the original made holds one as well.
        with contextlib.suppress(OSError):
            peerapi.drop_offer(new.path)
        if kept := settings.backups(new.path):
            raise identity.IdentityError(
                f"{half}these copies of the original's could not be deleted: "
                + ", ".join(kept))
        applied()
        # Last: from here on there is no clone warning.
        try:
            identity.record(new)
        except OSError as exc:
            raise identity.IdentityError(
                f"{half}{identity.record_path(new)} could not be written: "
                f"{exc}") from exc
        if service is not None:
            service.complete = True
        for line in _left_from_the_original(new):
            print(f"  note: {line}")

    print("\nNew effective values:")
    print(f"  name              {new.display_name}")
    print(f"  public IP         {new.spoof_ip or '(undetermined)'}"
          f"   [{new.spoof_source}]")
    print(f"  local address     {new.resolved_local_ip}")
    print(f"  bind              {','.join(new.bind)}:{new.port}")
    for w in i18n.pick_all(cfg_warnings(new)):
        print("  WARNING: " + w)
    if args.accept_identity:
        _accept_identity(new)
    if service is None or not service.was_running:
        print("\nApply it:  systemctl restart smartdns-dashboard")
    elif service.start():
        print("\nThe service was restarted; everyone has to log in again.")
    else:
        print("\nthe service did not start again: journalctl -u "
              "smartdns-dashboard -n 50", file=sys.stderr)
        return 1
    return 0


CLI_ACTOR = "cli/root"


def _cli_audit(cfg, outcome: str, target: str = "", *,
               action: str = "reconfigure", detail: str = "", diff: str = "",
               backup: str = "") -> None:
    """Into the same audit log as the panel's changes. Without history
    there is no log to write to; that is said."""
    if not cfg.history_enabled:
        return
    from .store import Store
    store = Store(cfg.history_path, cfg.history_retention_days)
    try:
        why = store.audit(CLI_ACTOR, action, outcome, target, detail=detail,
                          diff=diff, backup=backup)
    finally:
        store.close()
    if why:
        print(f"  note: not in the audit log: {why}", file=sys.stderr)


def _cli_firewall(cfg, before=None) -> None:
    """The dashboard's own ufw rules, made to fit what was just written, and
    what it was `before`. Every rule added or removed is in the audit log."""
    rep = firewall.sync(cfg, was=before and firewall.partner(before))
    for what in rep.added:
        print(f"  ufw: allowed {what}")
        _cli_audit(cfg, "applied", f"allow {what}", action="firewall")
    for what in rep.removed:
        print(f"  ufw: removed {what}")
        _cli_audit(cfg, "applied", f"remove {what}", action="firewall")
    for what in rep.failed:
        print(f"  ufw: FAILED {what}", file=sys.stderr)
        _cli_audit(cfg, "failed", what[:200], action="firewall",
                   detail=what[:2000])
    for w in i18n.pick_all(rep.warnings):
        print(f"  ufw: {w}")


def _clones_address(cfg, args) -> None:
    """A clone of a server that listens on one address of its own has that
    address in its config, and does not start with it. So a new identity asks
    for this machine's, before anything is stopped or deleted."""
    if args.expose is not None:
        return
    given = args.bind if args.listen is None else args.listen
    addr = (cfg.bind[0] if given is None else given).split(",")[0].strip()
    if not not_an_address_here(addr):
        return
    mine = local_addresses()
    why = (f"this machine has not got the address {addr}, on which the "
           "dashboard is to listen")
    if given is not None or not sys.stdin.isatty():
        raise identity.IdentityError(
            f"{why}. It has {', '.join(mine) or 'none'}. Say on which one: "
            f"the same command with --listen {address_to_listen_on(cfg)}")
    print(f"\n{why[0].upper()}{why[1:]}.\nIt was the original server's. This "
          f"one has {', '.join(mine) or 'none'}.")
    offered = address_to_listen_on(cfg) if mine else expose.LOOPBACK
    while True:
        try:
            typed = input(f"Listen on [{offered}]: ").strip() or offered
        except EOFError:
            raise identity.IdentityError(f"{why}; give --listen") from None
        try:
            expose.check_listen(typed)
        except expose.ExposeError as exc:
            print(f"  {exc}")
            continue
        args.listen, args.bind = typed, None
        return


def _new_password(args) -> str | None:
    """From --password or --password-file, or typed in. A new identity cannot
    go without one: the old hash is the original server's."""
    password = args.password
    if args.password_file is not None:
        try:
            with open(args.password_file, encoding="utf-8") as fh:
                password = fh.readline().rstrip("\r\n")
        except OSError as exc:
            raise identity.IdentityError(
                f"cannot read {args.password_file}: {exc.strerror}") from None
    elif args.new_identity and password is None:
        if not sys.stdin.isatty():
            raise identity.IdentityError(
                "--new-identity needs a new password: --password-file F")
        print("\nThe history will be deleted and everyone logged out.")
        password = getpass.getpass("New dashboard password: ")
        if password != getpass.getpass("Repeat: "):
            raise identity.IdentityError("the passwords do not match")
    if password is not None and (
            problem := identity.password_problem(password)):
        raise identity.IdentityError(f"the password {problem}")
    return password


def _accept_identity(cfg) -> int:
    try:
        identity.record(cfg)
    except OSError as exc:
        print(f"\ncannot write {identity.record_path(cfg)}: {exc.strerror}",
              file=sys.stderr)
        return 1
    print(f"\naccepted: this server is {socket.gethostname()}, "
          f"{cfg.spoof_ip or 'public IP unknown'}")
    return 0


def _left_from_the_original(cfg) -> list[str]:
    """What a new identity deliberately keeps, where that may be a surprise."""
    out = []
    if cfg.display_name != socket.gethostname():
        out.append(f"the label is still {cfg.display_name}; --name auto "
                   "follows the hostname")
    if cfg.viewer_username:
        out.append(f"the viewer {cfg.viewer_username} keeps the "
                   "password ([auth] viewer_password_hash)")
    if cfg.serving_https:
        out.append(f"{cfg.tls_cert} and its key were kept; a self-signed pair "
                   "copied from another server is replaced with: "
                   "smartdns-dashboard make-cert")
    tells = [f"[{where}] {key}" for where, key, value in (
        ("metrics", "token", cfg.metrics_token),
        ("alerts", "webhook_url", cfg.alerts_webhook_url),
        ("alerts", "telegram_token", cfg.alerts_telegram_token),
        ("alerts", "telegram_chat_id", cfg.alerts_telegram_chat)) if value]
    if tells:
        out.append(f"{', '.join(tells)} in config.ini: kept. They are the "
                   "original's; give this server its own if they should "
                   "differ")
    if cfg.peer_enabled:
        out.append(f"the peer is still {cfg.peer_name} @ {cfg.peer_host}")
    return out


def _access_changes(cfg, args) -> list[expose.Change]:
    """The config edits for where it listens and who may connect."""
    listen, port = args.listen, args.port
    as_is = []
    if args.bind is not None:
        if listen is not None:
            raise expose.ExposeError("--listen and --bind are the same; give "
                                     "one of them")
        try:
            ipaddress.IPv4Address(args.bind.strip())
            listen = args.bind
        except ValueError:          # `localhost`, `::1`, or a list
            as_is = [("server", "bind", args.bind)]
    if args.expose is not None:
        if listen is not None or port is not None or as_is:
            raise expose.ExposeError("--expose sets the address and the port "
                                     "itself; leave --listen and --port out")
        if args.expose == "off":
            listen = expose.LOOPBACK
        elif args.expose.isdecimal():
            listen, port = expose.EVERYWHERE, int(args.expose)
        else:
            raise expose.ExposeError(
                f"--expose takes a port number or `off`, not {args.expose!r}")
    if args.behind_proxy is not None:       # given the long way round
        cfg = dataclasses.replace(cfg, behind_proxy=args.behind_proxy == "true")
    changes, notes = expose.plan(cfg, listen, port, args.allow_ips,
                                 args.trusted_proxy, args.tls,
                                 service_pid=expose.own_pid())
    for n in notes:
        print(f"  note: {n}")
    return as_is + changes


def _selftest(cfg, what: str, client_ip: str | None, seconds: int) -> int:
    from .sources import dnsdist as dd
    from .sources import domains as dom
    from .sources import peer as peermod
    from .sources import portwatch as pw
    from .sources import sniproxy_log as slog
    from .sources import sysinfo

    rc = 0
    order = ["logs", "domains", "dnsdist", "status", "peer", "portwatch"]
    todo = order if what == "all" else [what]

    for name in todo:
        print("\n" + "=" * 68)
        print(f"  selftest: {name}")
        print("=" * 68)
        if name == "logs":
            rc |= slog.selftest(list(cfg.log_files.values()))
        elif name == "domains":
            rc |= dom.selftest(cfg.domains)
        elif name == "dnsdist":
            rc |= dd.selftest(cfg.console, cfg.dnsdist_key(), client_ip,
                              min(cfg.grepq_limit, 300))
        elif name == "status":
            watch = [cfg.domains]
            if cfg.generated_proxy:
                watch.append(cfg.generated_proxy)
            rc |= sysinfo.selftest(cfg.staleness_unit, watch)
        elif name == "peer":
            if not cfg.peer_enabled or not cfg.peer_host:
                print("  peer disabled in config - paste mode only")
            elif link := peerapi.link_of(cfg):
                print(f"--- signed peer API {link.url('')} ---")
                try:
                    raw, _ = peerapi.fetch(link)
                except peermod.PeerError as exc:
                    print(f"  FAIL fetch: {exc}")
                    rc |= 1
                else:
                    res = peermod.compare(
                        cfg.domains, raw.decode("utf-8", "surrogateescape"),
                        cfg.display_name, cfg.peer_name)
                    print(f"  in sync: {res['in_sync']}  ({res['my_count']} "
                          f"here, {res['their_count']} there)")
            else:
                rc |= peermod.selftest(cfg.peer_host, cfg.peer_ssh_user,
                                       cfg.peer_ssh_port, cfg.peer_ssh_key,
                                       cfg.peer_ssh_timeout, cfg.domains,
                                       cfg.display_name, cfg.peer_name)
        elif name == "portwatch":
            if not cfg.pw_enabled and what == "all":
                print("  portwatch disabled in config - skipping "
                      "(run `selftest portwatch` explicitly to force)")
            else:
                rc |= pw.selftest(cfg.pw_interface, client_ip, seconds,
                                  cfg.pw_ignore_ports)

    print("\n" + "=" * 68)
    print("  RESULT:", "all checks passed" if rc == 0 else
          "something failed - see FAIL lines above")
    print("=" * 68)
    return rc


if __name__ == "__main__":
    sys.exit(main())
