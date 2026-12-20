"""`smartdns-dashboard activity on|off|status` and
`smartdns-dashboard logs-account set|remove`: the activity log's two
switches, for root on the server only. The panel has neither: recording
who visited what is a decision taken on the machine, on purpose."""

from __future__ import annotations

import getpass
import os
import sys
import time
from collections.abc import Callable

from . import auth, identity, settings
from .activity import collector, interfaces, store
from .activity.capture import CaptureError

MIN_PASSWORD = 12


def add_parsers(sub) -> None:
    ac = sub.add_parser(
        "activity", help="the per-address activity log: switch it on or off, "
                         "or show what is kept")
    a = ac.add_subparsers(dest="activity_cmd", required=True)
    a.add_parser("on", help="test the network capture, then start "
                            "recording (restarts the dashboard)")
    a.add_parser("off", help="stop recording; what is kept stays until "
                             "keep_days")
    a.add_parser("status", help="what is kept, and how much disk it takes")
    la = sub.add_parser("logs-account",
                        help="the account that sees the activity log and "
                             "nothing else")
    ls = la.add_subparsers(dest="logs_cmd", required=True)
    st = ls.add_parser("set", help="make it, or give it a new password")
    st.add_argument("--username", default="logs")
    st.add_argument("--password-file", metavar="F",
                    help="read the password from the first line of F "
                         "('-': stdin) instead of asking")
    ls.add_parser("remove", help="remove it; its sessions end")


def run(cfg, args, audit: Callable) -> int:
    if args.cmd == "activity":
        if args.activity_cmd == "status":
            return _status(cfg)
        return _switch(cfg, args.activity_cmd == "on", audit)
    if args.logs_cmd == "remove":
        return _write(cfg, [("auth", "logs_username", ""),
                            ("auth", "logs_password_hash", "")],
                      audit, "logs-account:remove", cfg.logs_username,
                      "the logs account was removed")
    return _set_account(cfg, args, audit)


def self_test(cfg) -> tuple[bool, str]:
    """Open the capture once, where the collector would, and close it."""
    try:
        cap, choice = collector.open_capture(cfg)
    except CaptureError as exc:
        return False, str(exc)
    cap.close()
    return True, (f"the network capture opens on "
                  f"{', '.join(choice.interfaces)} ({choice.why()})")


def _switch(cfg, on: bool, audit: Callable) -> int:
    if on:
        ok, said = self_test(cfg)
        if not ok:
            print(f"refused, nothing was changed: {said}", file=sys.stderr)
            audit(cfg, "failed", cfg.activity_dir, action="activity:on",
                  detail=f"self-test: {said}"[:2000])
            return 2
        print(f"  self-test: {said}")
    if on and not cfg.logs_username:
        print("note: nobody can search it yet. Make the account with\n"
              "  smartdns-dashboard logs-account set", file=sys.stderr)
    return _write(cfg, [("activity", "enabled", "true" if on else "false")],
                  audit, "activity:" + ("on" if on else "off"),
                  cfg.activity_dir,
                  "the activity log is " + ("on: recording starts with the "
                                            "dashboard" if on else
                                            "off: nothing new is recorded"))


def _read_password(path: str | None) -> str:
    if path == "-":
        return sys.stdin.readline().rstrip("\r\n")
    if path:
        with open(path, encoding="utf-8") as fh:
            return fh.readline().rstrip("\r\n")
    pw = getpass.getpass("Password for the logs account: ")
    if pw != getpass.getpass("Repeat: "):
        raise ValueError("the passwords do not match")
    return pw


def _set_account(cfg, args, audit: Callable) -> int:
    name = args.username.strip()
    if not name or not name.isprintable() or len(name) > 60:
        print("refused: not a usable user name", file=sys.stderr)
        return 2
    if name in (cfg.username, cfg.viewer_username):
        print("refused: the logs account needs a name of its own",
              file=sys.stderr)
        return 2
    try:
        pw = _read_password(args.password_file)
    except (OSError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    if len(pw) < MIN_PASSWORD:
        print(f"refused: the password must be at least {MIN_PASSWORD} "
              "characters", file=sys.stderr)
        return 2
    return _write(cfg, [("auth", "logs_username", name),
                        ("auth", "logs_password_hash",
                         auth.hash_password(pw))],
                  audit, "logs-account:set", name,
                  f"the logs account {name!r} can sign in; it sees the "
                  "activity log and nothing else", secret=True)


def _now(cfg, section: str, key: str) -> str:
    """What the running config says, the way the file would say it."""
    attr = f"activity_{key}" if section == "activity" else key
    value = getattr(cfg, attr)
    return ("true" if value else "false") if isinstance(value, bool) \
        else str(value)


def _write(cfg, changes: list, audit: Callable, action: str, target: str,
           detail: str, secret: bool = False) -> int:
    shown = [c for c in changes if c[1] != "logs_password_hash"]
    before = [(s, k, _now(cfg, s, k)) for s, k, _ in shown]
    try:
        new, backup = settings.write(cfg.path, changes)
    except settings.SettingsError as exc:
        print(f"refused, nothing was changed: {exc}", file=sys.stderr)
        audit(cfg, "failed", target, action=action, detail=str(exc)[:2000])
        return 2
    audit(new, "applied", target, action=action,
          detail=detail + ("; a new password hash was stored" if secret
                           else ""),
          diff=settings.describe(before, shown),
          backup=os.path.basename(backup))
    print(f"  {detail}")
    print(f"  backup: {backup}")
    if identity.service_active():
        ok = identity.restart_service()
        print("  the dashboard was restarted to use it" if ok else
              "  the dashboard did not restart: systemctl restart "
              "smartdns-dashboard", file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1
    print("  start the dashboard to use it: systemctl start "
          "smartdns-dashboard")
    return 0


def _status(cfg) -> int:
    print(f"activity log   {'on' if cfg.activity_enabled else 'off'}")
    print(f"  directory    {cfg.activity_dir}")
    print(f"  kept         {cfg.activity_hot_days} days for fast search, "
          f"{cfg.activity_keep_days} days in all")
    print(f"  logs account {cfg.logs_username or '(none)'}")
    if not os.path.isdir(cfg.activity_dir):
        print("  nothing recorded yet")
        return 0
    have = store.days(cfg.activity_dir)
    hot = [d for d, e in have.items() if e["kind"] == "hot"]
    arch = [d for d, e in have.items() if e["kind"] == "archive"]
    total = sum(e["bytes"] for e in have.values())
    print(f"  days         {len(hot)} hot, {len(arch)} archived, "
          f"{total / (1 << 20):.1f} MB")
    if have:
        print(f"  from         {min(have)} to {max(have)}")
    d = store.disk(cfg.activity_dir, cfg.activity_max_disk_percent,
                   cfg.activity_max_gb)
    print(f"  disk         {d['percent']}% used, recording stops at "
          f"{d['max_percent']}%"
          + (f" or {d['max_bytes'] / (1 << 30):.0f} GB" if d["max_bytes"]
             else ""))
    if cfg.activity_enabled or cfg.activity_interfaces:
        choice = interfaces.find(cfg)
        print("  capture on   " + (f"{', '.join(choice.interfaces)} "
                                   f"({choice.why()})" if not choice.error
                                   else f"nowhere: {choice.error}"))
    st = collector.read_status(cfg)
    if st:
        age = time.time() - float(st.get("updated") or 0)
        if st.get("state") == "failed":
            since = time.strftime("%Y-%m-%d %H:%M", time.localtime(
                float(st.get("failed_since") or 0)))
            print(f"  collector    NOT RECORDING since {since}: "
                  f"{st.get('error')}")
            print("               the dashboard tries again after 1, 5 and "
                  "15 minutes, then every hour")
        else:
            last = st.get("last_answer")
            print(f"  collector    {st.get('state')}, {age:.0f} s ago; "
                  f"rows not kept: "
                  f"{st.get('dropped', 0) + st.get('not_kept', 0)}")
            print("  last answer  " + (time.strftime(
                "%Y-%m-%d %H:%M:%S", time.localtime(last)) if last else
                "none seen yet"))
    elif cfg.activity_enabled:
        print("  collector    has not reported yet")
    return 0
