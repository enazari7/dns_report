"""`smartdns-dashboard activity on|off|set|status` and
`smartdns-dashboard logs-account set|remove`.

Recording on and off and how much is kept are decided by activity.control,
the same code the Logs place's settings use. `logs-account` is from before
1.10.0, when there was one: it changes a user with the role logs, by the same
code as `user` (users.py)."""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable

from . import i18n, identity, oplock, settings, user_cli, users
from .activity import collector, control, interfaces, overview, store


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
    se = a.add_parser("set", help="how much is kept: the same settings as "
                                  "the Logs place (restarts the dashboard)")
    se.add_argument("--hot-days", type=int, help="fast-search days")
    se.add_argument("--keep-days", type=int, help="days kept in all")
    se.add_argument("--max-gb", type=float,
                    help="size limit in GB (0: none)")
    se.add_argument("--max-share", type=float,
                    help="size limit in %% of the disk (0: none)")
    se.add_argument("--at-limit", choices=store.AT_LIMIT,
                    help="at the limit: delete the oldest archived days, or "
                         "stop recording")
    se.add_argument("--interfaces", metavar="LIST",
                    help="network interfaces to record on ('': find them)")
    se.add_argument("--confirm", metavar="SERVER_NAME",
                    help="needed when the change deletes days at once")
    la = sub.add_parser("logs-account",
                        help="a user who sees the activity log and "
                             "nothing else (more of them: user add --role "
                             "logs)")
    ls = la.add_subparsers(dest="logs_cmd", required=True)
    st = ls.add_parser("set", help="make it, or give it a new password")
    st.add_argument("--username", default="logs")
    st.add_argument("--password-file", metavar="F",
                    help="read the password from the first line of F "
                         "('-': stdin) instead of asking")
    rm = ls.add_parser("remove", help="remove it; its sessions end")
    rm.add_argument("--username", help="which one, if there are several")


def run(cfg, args, audit: Callable) -> int:
    if args.cmd == "activity" and args.activity_cmd == "status":
        return _status(cfg)
    if (args.cmd == "activity" and args.activity_cmd == "on"
            and cfg.activity_enabled):
        # Nothing to switch: no write, no audit, no restart. The self-test
        # still says whether the capture opens, as `activity on` always has.
        ok, why = control.self_test(cfg)
        if not ok:
            print(f"refused, nothing was changed: {why}", file=sys.stderr)
            return 2
        print(f"  self-test: {why}")
        print("the activity log is on already; nothing was changed")
        return 0
    if (args.cmd == "logs-account" and args.logs_cmd == "remove"
            and not _logs_users(cfg)):
        print("refused, nothing was changed: there is no logs account",
              file=sys.stderr)
        return 2
    pw = ""
    if args.cmd == "logs-account" and args.logs_cmd == "set":
        # Before the lock: nothing has to wait until somebody has typed it.
        try:
            pw = user_cli.read_password(args.password_file,
                                        "the logs account")
        except (OSError, ValueError) as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 2
    # Not while an update, install.py or another command changes the config
    # or restarts the dashboard.
    try:
        with oplock.held(args.cmd):
            return _changing(cfg, args, audit, pw)
    except oplock.Busy as exc:
        print(f"refused, nothing was changed:\n  {exc}", file=sys.stderr)
        audit(cfg, "refused", cfg.activity_dir if args.cmd == "activity"
              else args.username or "",
              action=_action(args), detail=i18n.pick(exc.msg))
        return 2


def _action(args) -> str:
    """The audit log's name for what the command does."""
    if args.cmd == "logs-account":
        return f"logs-account:{args.logs_cmd}"
    return {"set": "activity:settings"}.get(args.activity_cmd,
                                             f"activity:{args.activity_cmd}")


def _changing(cfg, args, audit: Callable, pw: str) -> int:
    if args.cmd == "activity":
        if args.activity_cmd == "set":
            return _set(cfg, args, audit)
        return _switch(cfg, args.activity_cmd == "on", audit)
    return _account(cfg, args, audit, pw)


def _switch(cfg, on: bool, audit: Callable) -> int:
    action = "activity:" + ("on" if on else "off")
    try:
        ch = control.switch(cfg, on)
    except control.Refusal as exc:
        print(f"refused, nothing was changed: {exc.msg['en']}",
              file=sys.stderr)
        audit(cfg, "failed", cfg.activity_dir, action=action,
              detail=f"self-test: {exc.msg['en']}"[:2000])
        return 2
    for line in ch.said:
        print(f"  {line}")
    if on and not _logs_users(cfg):
        print("note: only the operator can search it in the panel. An "
              "account that sees the log and nothing else:\n"
              "  smartdns-dashboard logs-account set", file=sys.stderr)
    rc = _write(cfg, ch.changes, audit, ch.action, cfg.activity_dir,
                "; ".join([ch.detail, *ch.said]))
    if not on and rc == 0:
        # Also when the dashboard is not running: what comes from now on is
        # not to be read afterwards.
        store.forget_position(cfg.activity_dir)
    return rc


def _set(cfg, args, audit: Callable) -> int:
    now = store.Policy.of(cfg)
    given = {"hot_days": args.hot_days, "keep_days": args.keep_days,
             "max_gb": args.max_gb, "max_share": args.max_share,
             "at_limit": args.at_limit}
    values = {k: getattr(now, k) if v is None else v
              for k, v in given.items()}
    try:
        pol = control.policy_from(values)
        names = (control.interfaces_from(args.interfaces)
                 if args.interfaces is not None else None)
        ch = control.changes(cfg, pol, names)
        pv = control.preview(cfg, pol)
    except control.Refusal as exc:
        print(f"refused, nothing was changed: {exc.msg['en']}",
              file=sys.stderr)
        audit(cfg, "failed", cfg.activity_dir, action="activity:settings",
              detail=exc.msg["en"][:2000])
        return 2
    print(f"  keeps about {pv['steady_days']} days"
          if pv["steady_days"] is not None else "  nothing recorded yet")
    if pv["needs_confirm"]:
        print(f"  deletes at once: {', '.join(pv['delete_now'])} "
              f"({pv['delete_bytes'] / (1 << 20):.1f} MB)")
        if not control.confirmed(cfg, args.confirm):
            print(f"refused, nothing was changed: it deletes days; add "
                  f"--confirm {cfg.display_name!r}", file=sys.stderr)
            audit(cfg, "refused", cfg.activity_dir,
                  action="activity:settings",
                  detail="deletes days, and the server's name was not given")
            return 2
        ch.said.append(f"deletes {len(pv['delete_now'])} days at once")
    return _write(cfg, ch.changes, audit, ch.action, cfg.activity_dir,
                  "; ".join([ch.detail, *ch.said]))


def _logs_users(cfg) -> list[str]:
    """Everybody with the role logs, also who is disabled."""
    return sorted(users.Users(cfg).names("logs"))


def _account(cfg, args, audit: Callable, pw: str) -> int:
    """`logs-account set|remove`: one user is changed, and it is said who
    else can read the activity log."""
    people = users.Users(cfg)
    logs, action = _logs_users(cfg), _action(args)

    def refused(why: str) -> int:
        print(f"refused, nothing was changed: {why}", file=sys.stderr)
        return 2
    if args.logs_cmd == "remove":
        name = (args.username or "").strip() or (
            logs[0] if len(logs) == 1 else "")
        if not name:
            return refused(
                f"several users have the role logs: {', '.join(logs)}. Say "
                "which one: --username NAME")
        what, role = "remove", ""
    else:
        name = args.username.strip()
        what, role = ("password", "") if name in logs else ("add", "logs")
    there = people.all().get(name)
    if there and there["role"] != "logs":
        return refused("the logs account needs a name of its own; there is a "
                       f"user {name} already (smartdns-dashboard user list)")
    if there and there["disabled"] and what == "password":
        return refused(f"{name} is disabled. To let them in again: "
                       f"smartdns-dashboard user enable {name}")
    # What is no name could be anything, also a password.
    target = name if there or users.NAME.fullmatch(name) else "?"
    # The restart below must not cut a change of the list in half.
    with oplock.list_held(cfg.domains, waiting=oplock.tell_waiting):
        return _account_held(cfg, audit, people, what, name, pw, role, action,
                             target)


def _account_held(cfg, audit: Callable, people: users.Users, what: str,
                  name: str, pw: str, role: str, action: str,
                  target: str) -> int:
    try:
        said = people.do(what, name, password=pw, role=role)
    except settings.SettingsError as exc:
        audit(cfg, "failed", target, action=action,
              detail=i18n.pick(exc.msg)[:2000])
        print(f"refused, nothing was changed: {i18n.pick(exc.msg)}",
              file=sys.stderr)
        return 2
    audit(cfg, "applied", target, action=action, detail=said)
    print(f"  {name}: {said}")
    if what != "remove":
        print("  sees the activity log and nothing else")
    left = [u["name"] for u in people.view() if u["role"] == "logs"
            and not u["disabled"] and u["name"] != name]
    if left:
        print(f"  note: {', '.join(left)} can read the activity log as well "
              "(smartdns-dashboard user list)")
    return identity.restart_to_use_it()


def _write(cfg, changes: list, audit: Callable, action: str, target: str,
           detail: str) -> int:
    before = [(s, k, control.current(cfg, s, k)) for s, k, _ in changes]
    # The restart below must not cut a change of the list in half.
    with oplock.list_held(cfg.domains, waiting=oplock.tell_waiting):
        return _write_held(cfg, changes, audit, action, target, detail,
                           before)


def _write_held(cfg, changes: list, audit: Callable, action: str,
                target: str, detail: str, before: list) -> int:
    try:
        new, backup = settings.write(cfg.path, changes)
    except settings.SettingsError as exc:
        print(f"refused, nothing was changed: {exc}", file=sys.stderr)
        audit(cfg, "failed", target, action=action, detail=str(exc)[:2000])
        return 2
    audit(new, "applied", target, action=action, detail=detail,
          diff=settings.describe(before, changes),
          backup=os.path.basename(backup))
    print(f"  {detail}")
    print(f"  backup: {backup}")
    return identity.restart_to_use_it()


def _status(cfg) -> int:
    print(f"activity log   {'on' if cfg.activity_enabled else 'off'}")
    print(f"  directory    {cfg.activity_dir}")
    print(f"  kept         {cfg.activity_hot_days} days for fast search, "
          f"{cfg.activity_keep_days} days in all")
    print(f"  logs account {', '.join(_logs_users(cfg)) or '(none)'}")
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
    pol = store.Policy.of(cfg)
    d = store.disk(cfg.activity_dir, cfg.activity_max_disk_percent, pol)
    print(f"  disk         {d['percent']}% used, recording stops at "
          f"{d['max_percent']}%")
    print("  size limit   " + (f"{d['max_bytes'] / (1 << 30):.1f} GB "
                               f"(the smaller of {pol.max_gb:g} GB and "
                               f"{pol.max_share:g}% of the disk); at the "
                               f"limit: {pol.at_limit}"
                               if d["max_bytes"] else "none"))
    pv = control.preview(cfg, pol)
    if pv["steady_days"] is not None:
        print(f"  keeps        about {pv['steady_days']} days at today's "
              "rate" + (f"; recording would stop in {pv['stops_in']} days"
                        if pv["stops_in"] else ""))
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
            print("               the dashboard looks for the network card "
                  "every minute" if st.get("away") is True else
                  "               the dashboard tries again after 1, 5 and "
                  "15 minutes, then every hour")
        else:
            last = st.get("last_answer")
            h = overview.header(cfg)
            if h["state"] == "stopped":
                print(f"  collector    {overview.stopped_text(h)['en']}")
                print("               the dashboard tries again after 1, 5 "
                      "and 15 minutes, then every hour")
            else:
                print(f"  collector    {h['state']}, {age:.0f} s ago; "
                      "rows not kept: "
                      f"{st.get('dropped', 0) + st.get('not_kept', 0)}")
            for p in h["problems"]:
                if p["code"] in ("late", "write", "files", "day_damaged",
                                 "day_left", "day_aside", "clock",
                                 "read_back", "left_out", "no_card",
                                 "unmatched"):
                    print(f"  problem      {p['text']['en']}")
                    print(f"               {p['fix']['en']}")
            lost = overview.losses(st)
            print(f"  lost         {lost['kernel_drops']} answers dropped "
                  f"by the kernel of {lost['kernel_packets']} since the "
                  f"start; {lost['dropped']} rows over the memory bound, "
                  f"{lost['late']} for a day already archived, "
                  f"{lost['not_kept']} while stopped, "
                  f"{lost['unwritten']} that could not be written")
            if lost["recent_s"]:
                print(f"               last {round(lost['recent_s'] / 60)} "
                      f"min: {lost['recent_lost']} lost of "
                      f"{lost['recent_packets']}"
                      + (" (a warning in Health)" if lost["warn"] else ""))
            print("  last answer  " + (time.strftime(
                "%Y-%m-%d %H:%M:%S", time.localtime(last)) if last else
                "none seen yet"))
    elif cfg.activity_enabled:
        print("  collector    has not reported yet; if the dashboard has "
              "run for more than five\n               minutes, nothing is "
              "recorded: journalctl -u smartdns-dashboard says why")
    return 0
