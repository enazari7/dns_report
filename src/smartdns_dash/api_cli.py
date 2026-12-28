"""`smartdns-dashboard api token ...`, `api webhook ...`,
`api reference ...` and `api names ...`.

The same as Settings -> Other systems, by the same code (systems.py,
webhooks.py, references.py, ipnames/). A running dashboard knows of a change
at once.
"""

from __future__ import annotations

import contextlib
import getpass
import json
import sys
import time
from collections.abc import Callable, Iterator

from . import (
    i18n,
    oplock,
    outbound,
    references,
    settings,
    systems,
    webhooks,
)
from .ipnames.source import Names


def add_parser(sub) -> None:
    a = sub.add_parser("api", help="other systems: the tokens that may read "
                                   "this server over /api/v1, and the one "
                                   "that is told about problems")
    what = a.add_subparsers(dest="api_cmd", required=True)
    tk = what.add_parser("token", help="add, list, extend or revoke a token")
    t = tk.add_subparsers(dest="token_cmd", required=True)
    ad = t.add_parser("add", help="make a token; it is shown once")
    ad.add_argument("name", help="the system it is for")
    ad.add_argument("--scopes", required=True, metavar="A,B",
                    help="what it may read: " + ", ".join(systems.SCOPES))
    ad.add_argument("--from", required=True, dest="sources", metavar="IPS",
                    help="the addresses or networks it may be used from")
    ad.add_argument("--days", type=int, default=systems.DAYS,
                    help="good for so many days (default: %(default)s)")
    ls = t.add_parser("list", help="every token, without the token itself")
    ls.add_argument("--json", action="store_true")
    ex = t.add_parser("extend", help="the same token, good for longer; also "
                                     "one that has expired")
    ex.add_argument("name")
    ex.add_argument("--days", type=int, default=systems.DAYS,
                    help="good for so many days from now (default: "
                         "%(default)s)")
    t.add_parser("revoke", help="it stops working at once"
                 ).add_argument("name")
    wh = what.add_parser("webhook", help="the system that is told about "
                                         "problems, signed")
    w = wh.add_subparsers(dest="webhook_cmd", required=True)
    st = w.add_parser("set", help="its address; the secret is shown once")
    st.add_argument("url")
    st.add_argument("--fingerprint", default="", metavar="SHA256",
                    help="of its certificate, if it is a self-signed one")
    for name, text in (("show", "the address, and what waits for it"),
                       ("test", "send one message now"),
                       ("secret", "make a new secret; it is shown once"),
                       ("remove", "nothing is sent any more")):
        w.add_parser(name, help=text)
    rf = what.add_parser("reference", help="other servers whose domain list "
                                           "this one's is compared with")
    r = rf.add_subparsers(dest="reference_cmd", required=True)
    ra = r.add_parser("add", help="asks for its token and compares at once")
    ra.add_argument("name")
    ra.add_argument("url", help="its dashboard, as https://192.0.2.10:9443")
    ra.add_argument("--fingerprint", default="", metavar="SHA256",
                    help="of its certificate, if it is a self-signed one")
    r.add_parser("list", help="each one, and how the last comparison went")
    for name, text in (("compare", "now; nothing is changed"),
                       ("remove", "it is not compared any more")):
        r.add_parser(name, help=text).add_argument("name")
    au = r.add_parser("auto", help="compare by itself, once a night")
    au.add_argument("name")
    au.add_argument("onoff", choices=("on", "off"))
    nm = what.add_parser("names", help="the system that knows which user has "
                                       "which address")
    n = nm.add_subparsers(dest="names_cmd", required=True)
    ns = n.add_parser("set", help="its base address; asks for its token, "
                                  "tests it and switches it on")
    ns.add_argument("url", help="as https://panel.example.com")
    ns.add_argument("--fingerprint", default="", metavar="SHA256",
                    help="of its certificate, if it is a self-signed one")
    for name, text in (("show", "the address, and how the fetching goes"),
                       ("test", "ask it now; nothing is changed"),
                       ("on", "fetch and show names"),
                       ("off", "neither; what is stored stays"),
                       ("forget", "delete the stored names; only while it "
                                  "is off")):
        n.add_parser(name, help=text)
    nv = n.add_parser("viewers", help="may the read-only accounts see names?")
    nv.add_argument("onoff", choices=("on", "off"))
    nf = n.add_parser("users-first",
                      help="show users instead of addresses")
    nf.add_argument("onoff", choices=("on", "off"))
    nr = n.add_parser("remove", help="delete the address and the token")
    nr.add_argument("--forget", action="store_true",
                    help="the stored names, too")


def run(cfg, args, audit: Callable, firewall: Callable) -> int:
    if args.api_cmd == "webhook":
        return _webhook(cfg, args, audit)
    if args.api_cmd == "reference":
        return _reference(cfg, args, audit)
    if args.api_cmd == "names":
        return _names(cfg, args, audit)
    tokens = systems.Tokens(cfg)
    if args.token_cmd == "list":
        return _list(cfg, tokens, args.json)
    action, name = f"token:{args.token_cmd}", args.name.strip()
    target = name if systems.NAME.fullmatch(name) else "?"
    try:
        with oplock.held("api"):
            if args.token_cmd == "add":
                token, row = tokens.add(
                    name, [s.strip() for s in args.scopes.split(",")
                           if s.strip()],
                    args.sources, args.days, "cli")
            elif args.token_cmd == "extend":
                token, row = "", tokens.extend(name, args.days)
            else:
                token, row = "", tokens.revoke(name)
    except (settings.SettingsError, oplock.Busy) as exc:
        print(f"refused, nothing was changed: {i18n.pick(exc.msg)}",
              file=sys.stderr)
        audit(cfg, "refused", target, action=action,
              detail=i18n.pick(exc.msg)[:2000])
        return 2
    audit(cfg, "applied", name, action=action, detail=systems.said(row))
    if token:
        print(f"  {name}: {systems.said(row)}")
        print("  The token. It is shown this once only:\n")
        print(token)
        print()
    elif args.token_cmd == "extend":
        print(f"  {name}: {systems.said(row)}")
    else:
        print(f"  {name}: revoked")
    firewall(cfg)
    return 0


@contextlib.contextmanager
def _history(cfg) -> Iterator:
    """What the service has written down, read only; None without it."""
    from .store import Store
    store = Store(cfg.history_path, cfg.history_retention_days,
                  read_only=True) if cfg.history_enabled else None
    try:
        yield store
    finally:
        if store:
            store.close()


def _webhook(cfg, args, audit: Callable) -> int:
    hook = webhooks.Webhook(cfg)
    what = args.webhook_cmd
    if what == "show":
        with _history(cfg) as hook.store:
            v = hook.view()
        if not v["set"]:
            print("  no webhook")
            return 0
        ok = (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v["last_ok"]))
              if v["last_ok"] else "nothing yet")
        print(f"  {v['url']}\n      last received: {ok}; waiting: "
              f"{'not known now' if v['waiting'] is None else v['waiting']}")
        if v["failed"]:
            print(f"      failing: {i18n.pick(v['failed']['why'])}")
        if v["blind"]:
            print(f"      WARNING: {i18n.pick(v['blind'])}")
        return 1 if v["failed"] or v["blind"] else 0
    action, secret, done, target = f"webhook:{what}", "", "", ""
    try:
        if what == "set":
            target = outbound.host_of(outbound.check_url(args.url))
        if what == "test":
            done = f"received in {hook.test()['ms']} ms"
        else:
            with oplock.held("api"):
                if what == "set":
                    secret = hook.set(args.url, args.fingerprint, "cli")
                elif what == "secret":
                    secret = hook.new_secret()
                else:
                    target, done = hook.remove(), "removed"
    except (settings.SettingsError, oplock.Busy) as exc:
        print(f"{'not received' if what == 'test' else 'refused'}: "
              f"{i18n.pick(exc.msg)}", file=sys.stderr)
        audit(cfg, "refused", target, action=action,
              detail=i18n.pick(exc.msg)[:2000])
        return 2
    audit(cfg, "applied", target, action=action)
    if secret:
        print("  The secret that signs each message. It is shown this once "
              "only:\n")
        print(secret)
        print("\n  Try it with: smartdns-dashboard api webhook test")
    else:
        print(f"  {done}")
    return 0


def _print_diff(d: dict) -> None:
    print(f"  {i18n.pick(d['message'])}")
    for key, mark in (("only_mine", "only here "), ("only_theirs",
                                                    "only there")):
        for name in d[key]:
            print(f"    {mark}  {name}")
    for x in d["other_lines"]:
        print(f"    other line  {x['here']}  |  {x['there']}")


def _reference(cfg, args, audit: Callable) -> int:
    what = args.reference_cmd
    if what == "list":
        with _history(cfg) as store:
            refs = references.References(cfg, store)
            said = dict(refs.said())
            for r in refs.view(admin=True):
                print(f"  {r['name']}  {r['url']}\n      "
                      f"{i18n.pick(said[r['name']])}; by itself: "
                      f"{'every night' if r['auto'] else 'no'}")
                if why := r["last"].get("failed"):
                    print(f"      the last try: {i18n.pick(why['why'])}")
            if not said:
                print("  no reference servers")
        return 0
    refs, name = references.References(cfg), args.name.strip()
    target = name if systems.NAME.fullmatch(name) else "?"
    detail = getattr(args, "onoff", "")
    diff = None
    try:
        if what == "compare":
            _print_diff(refs.diff(name))
            return 0
        if what == "add":
            detail = outbound.host_of(outbound.check_url(args.url))
            # Not an option: those are seen by everybody on the machine.
            token = (getpass.getpass("Its token (sd1_...): ")
                     if sys.stdin.isatty() else sys.stdin.readline())
        if what == "add":
            diff = refs.add(name, args.url, token, args.fingerprint, "cli",
                            held=lambda: oplock.held("api"))
        else:
            with oplock.held("api"):
                if what == "remove":
                    refs.remove(name)
                else:
                    refs.set_auto(name, args.onoff == "on")
    except (settings.SettingsError, oplock.Busy) as exc:
        print(f"{'not compared' if what == 'compare' else 'refused'}: "
              f"{i18n.pick(exc.msg)}", file=sys.stderr)
        if what != "compare":
            audit(cfg, "refused", target, action=f"reference:{what}",
                  detail=i18n.pick(exc.msg)[:2000])
        return 2
    audit(cfg, "applied", target, action=f"reference:{what}", detail=detail)
    if diff:
        _print_diff(diff)
    print(f"  {name}: {'added' if what == 'add' else 'done'}")
    return 0


def _names_show(names: Names) -> int:
    v = names.view()
    if not v["set"]:
        print("  not set up" + ("; names are still stored here, see: api "
                                "names forget" if v["stored"] else ""))
        return 0
    ok = (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v["ok"]))
          if v["ok"] else "nothing yet")
    print(f"  {v['url']}  {'on' if v['on'] else 'OFF'}\n"
          f"      last fetched: {ok}; addresses with a user now: {v['ips']}; "
          f"stored: {v['bytes'] / 2 ** 20:.1f} MB\n"
          f"      the read-only accounts see names: "
          f"{'yes' if v['viewers'] else 'no'}\n"
          f"      users are shown instead of addresses: "
          f"{'yes' if v['first'] else 'no'}")
    if v["failed"]:
        print(f"      failing: {i18n.pick(v['failed']['why'])}")
    return 1 if v["on"] and v["failed"] else 0


def _names(cfg, args, audit: Callable) -> int:
    names, what = Names(cfg), args.names_cmd
    if what == "show":
        return _names_show(names)

    def held():
        return oplock.held("api")
    action, target, detail, steps = f"names:{what}", "", "", []
    try:
        if what == "set":
            target = outbound.host_of(outbound.check_url(args.url))
            # Not an option: those are seen by everybody on the machine.
            token = (getpass.getpass("Its token: ") if sys.stdin.isatty()
                     else sys.stdin.readline())
            steps = names.set(names.wanted(args.url, token,
                                           args.fingerprint), "cli", held)
        elif what == "test":
            steps = names.test()
        elif what == "remove":
            target = outbound.host_of(names.remove(held)["url"])
            if args.forget:
                names.forget()
                detail = "with the stored names"
        elif what == "forget":
            with held():
                if names.on():
                    raise settings.SettingsError(
                        "Switch it off first (api names off): else the names "
                        "come again.",
                        "اول خاموشش کن (api names off): وگرنه نام‌ها دوباره "
                        "می‌آیند.")
                detail = f"{names.forget()} files"
        else:
            key = {"viewers": "viewers", "users-first": "first"}.get(
                what, "on")
            on = (what if key == "on" else args.onoff) == "on"
            action, detail = "names:switch", f"{key}: {'yes' if on else 'no'}"
            target = outbound.host_of(names.change(held, **{key: on})["url"])
    except (settings.SettingsError, oplock.Busy) as exc:
        print(f"refused, nothing was changed: {i18n.pick(exc.msg)}",
              file=sys.stderr)
        audit(cfg, "refused", target, action=action,
              detail=i18n.pick(exc.msg)[:2000])
        return 2
    for s in steps:
        print(f"  {'ok  ' if s['ok'] else 'NOT '} {s['what']}: "
              f"{i18n.pick(s['said'])}")
    fine = all(s["ok"] for s in steps)
    audit(cfg, "applied" if fine or what == "set" else "failed", target,
          action=action, detail=detail)
    if what != "test":
        print(f"  {'set up, and on' if what == 'set' else 'done'}")
    if what in ("off", "remove") and names.view()["stored"]:
        print("  The names are still stored here. To delete them: "
              "smartdns-dashboard api names forget")
    return 0 if fine or what == "set" else 1


def _list(cfg, tokens: systems.Tokens, as_json: bool) -> int:
    with _history(cfg) as store:
        rows = tokens.view(store.get_meta if store else lambda _key: None)
    if as_json:
        print(json.dumps(rows))
    elif not rows:
        print("  no tokens")
    else:
        for t in rows:
            until = time.strftime("%Y-%m-%d", time.localtime(t["expires"]))
            last = (time.strftime("%Y-%m-%d %H:%M",
                                  time.localtime(t["last_used"]))
                    if t["last_used"] else "never")
            print(f"  {t['name']}  {', '.join(t['scopes'])}\n"
                  f"      from {', '.join(t['from'])}; "
                  f"{'EXPIRED' if t['expired'] else 'until'} {until}; "
                  f"last used: {last}")
    if tokens.file.trouble:
        print(f"WARNING: {tokens.file.path} cannot be read: "
              f"{tokens.file.trouble}", file=sys.stderr)
        return 1
    return 0
