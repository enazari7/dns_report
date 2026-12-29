"""`smartdns-dashboard user list|add|remove|disable|enable|password|role`.

The same changes as Settings -> Users and API, by the same code (users.py). A running
dashboard sees them at once: there is nothing to restart, and the sessions of
a user who was removed or disabled end within a second.
"""

from __future__ import annotations

import getpass
import json
import sys
import time
from collections.abc import Callable

from . import i18n, oplock, settings, users

CHOICES = [users.SAID[role]["en"] for role in users.ROLES]


def add_parser(sub) -> None:
    us = sub.add_parser(
        "user", help="who may sign in: list, add or remove users, give one a "
                     "new password or role")
    u = us.add_subparsers(dest="user_cmd", required=True)
    ls = u.add_parser("list", help="every user, with role")
    ls.add_argument("--json", action="store_true")
    ad = u.add_parser("add", help="a new user; asks for the password")
    ad.add_argument("name")
    ad.add_argument("--role", required=True, choices=CHOICES,
                    help="admin: everything. support: sees what a viewer "
                         "sees, the user names and the activity log, and "
                         "changes nothing. viewer: sees, changes nothing. "
                         "logs: the activity log and nothing else")
    pw = u.add_parser("password", help="a new password; the user's sessions "
                                       "end")
    pw.add_argument("name")
    ro = u.add_parser("role", help="another role; the user's sessions end. "
                                   "For the roles support and logs it asks "
                                   "for a new password")
    for p in (ad, pw, ro):
        p.add_argument("--password-file", metavar="F",
                       help="read the password from the first line of F "
                            "('-': stdin) instead of asking")
    ro.add_argument("name")
    ro.add_argument("role", choices=CHOICES)
    for name, text in (
            ("remove", "remove a user; their sessions end"),
            ("disable", "keep a user, but let them in no more; their "
                        "sessions end"),
            ("enable", "let a disabled user in again")):
        u.add_parser(name, help=text).add_argument("name")


def read_password(path: str | None, whose: str) -> str:
    if path == "-":
        return sys.stdin.readline().rstrip("\r\n")
    if path:
        with open(path, encoding="utf-8") as fh:
            return fh.readline().rstrip("\r\n")
    pw = getpass.getpass(f"Password for {whose}: ")
    if pw != getpass.getpass("Repeat: "):
        raise ValueError("the passwords do not match")
    return pw


def run(cfg, args, audit: Callable) -> int:
    people = users.Users(cfg)
    if args.user_cmd == "list":
        return _list(people, args.json)
    action, pw = f"user:{args.user_cmd}", ""
    name = args.name.strip()
    if args.user_cmd in ("add", "password") or (
            args.user_cmd == "role" and args.role in users.READS_THE_LOG):
        # Before the lock: nothing has to wait until somebody has typed it.
        try:
            pw = read_password(args.password_file, name)
        except (OSError, ValueError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
    # What is no name could be anything, also a password.
    target = name if users.NAME.fullmatch(name) else "?"
    try:
        with oplock.held("user"):
            said = people.do(args.user_cmd, name, password=pw,
                             role=getattr(args, "role", ""))
    except (settings.SettingsError, oplock.Busy) as exc:
        print(f"refused, nothing was changed: {i18n.pick(exc.msg)}",
              file=sys.stderr)
        audit(cfg, "refused", target, action=action,
              detail=i18n.pick(exc.msg)[:2000])
        return 2
    audit(cfg, "applied", target, action=action, detail=said)
    print(f"  {name}: {said}")
    return 0


def _list(people: users.Users, as_json: bool) -> int:
    rows = [{**u, "role": users.SAID[u["role"]]["en"]}
            for u in people.view()]
    if as_json:
        print(json.dumps(rows))
        return 0
    wide = max(len(u["name"]) for u in rows)
    for u in rows:
        since = (time.strftime("since %Y-%m-%d", time.localtime(u["created"]))
                 if u["created"] else "")
        print(f"  {u['name']:<{wide}}  {u['role']:<7}  "
              f"{'disabled' if u['disabled'] else 'active  '}  {since}"
              .rstrip())
    if people.file.trouble:
        print(f"WARNING: {people.file.path} cannot be read: "
              f"{people.file.trouble}", file=sys.stderr)
        return 1
    return 0
