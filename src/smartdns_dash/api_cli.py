"""`smartdns-dashboard api token ...`, `api webhook ...`,
`api telegram ...`, `api neighbour ...`, `api reference ...` and
`api names ...`.

The same as Settings -> Alerts and -> Other systems, by the same code (systems.py,
webhooks.py, telegram.py, neighbour.py, references.py, ipnames/). A running dashboard knows of a change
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
    alertkinds,
    i18n,
    neighbour,
    oplock,
    outbound,
    references,
    settings,
    systems,
    telegram,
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
    _telegram_parser(what)
    nb = what.add_parser("neighbour", help="the server beside this one, "
                                           "which is asked whether it is "
                                           "there")
    n = nb.add_subparsers(dest="neighbour_cmd", required=True)
    ns = n.add_parser("set", help="where it is, in the private network")
    ns.add_argument("host", help="its private address")
    ns.add_argument("port", help="of its dashboard")
    ns.add_argument("--name", default="", help="as DNS-02 (default: from the "
                                               "pairing, if they are paired)")
    for name, text in (("show", "which one it is"),
                       ("test", "ask it now"),
                       ("remove", "it is not asked any more")):
        n.add_parser(name, help=text)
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


def _telegram_parser(what) -> None:
    tg = what.add_parser("telegram", help="the Telegram group that is told "
                                          "about problems")
    t = tg.add_subparsers(dest="telegram_cmd", required=True)
    st = t.add_parser("set", help="the bot, the group and the topics; asks "
                                  "for the bot's token. What is not given "
                                  "stays")
    st.add_argument("--group", metavar="ID", help="as -1001234567890")
    st.add_argument("--topic", metavar="N",
                    help="for all that has no topic of its own; 0: none")
    st.add_argument("--critical", metavar="N",
                    help="a topic for all that is critical; it wins over the "
                         "others; 0: none")
    st.add_argument("--kind", action="append", default=[],
                    metavar="KIND=N[@GROUP]",
                    help="a topic for one kind, and another group for it: "
                         + ", ".join(alertkinds.GROUPS))
    hw = t.add_parser("how", help="language, time zone, quiet hours, link")
    hw.add_argument("--lang", choices=("", *i18n.LANGS),
                    help="of the messages (default: the dashboard's)")
    hw.add_argument("--zone", help="of the times, as Asia/Tehran")
    hw.add_argument("--quiet", metavar="HH:MM-HH:MM|off",
                    help="warnings wait until these hours are over")
    hw.add_argument("--link", help="the dashboard's public address, for "
                                   "every message; '' for none")
    gr = t.add_parser("grade", help="how much one kind of event matters")
    gr.add_argument("kind", help="see: api telegram grades")
    gr.add_argument("grade", choices=("0", "1", "2", "3", "default"),
                    help="0 never sent, 1 only in History, 2 a warning, 3 "
                         "critical")
    for name, text in (("show", "how it is set, and how it goes"),
                       ("grades", "every kind of event, with its grade"),
                       ("test", "one message to every place, now"),
                       ("on", "send"),
                       ("off", "do not send; the settings stay"),
                       ("remove", "forget the bot and the group")):
        t.add_parser(name, help=text)


def run(cfg, args, audit: Callable, firewall: Callable) -> int:
    if args.api_cmd == "webhook":
        return _webhook(cfg, args, audit)
    if args.api_cmd == "telegram":
        return _telegram(cfg, args, audit)
    if args.api_cmd == "neighbour":
        return _neighbour(cfg, args, audit)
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


def _topic(n: int, chat: str = "") -> str:
    return (f"topic {n}" if n else "no topic") + (f" in {chat}" if chat
                                                  else "")


def _telegram_show(cfg, tg: telegram.Telegram, grades: bool) -> int:
    with _history(cfg) as tg.store:
        v = tg.view()
    if grades:
        for g in v["groups"]:
            print(f"  {i18n.pick(g['name'])} ({g['id']})")
            for k in g["kinds"]:
                own = ("" if k["grade"] == k["default"]
                       else f" (default {k['default']})")
                print(f"    {k['grade']}{own}  {k['id']}: "
                      f"{i18n.pick(k['name'])}")
        return 0
    q = v["how"]["quiet"]
    if not v["set"]:
        print("  no bot")
        return 0
    ok = (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v["last_ok"]))
          if v["last_ok"] else "nothing yet")
    print(f"  {'on' if v['on'] else 'OFF'}; group {v['chat']}, "
          f"{_topic(v['topic'])}")
    if v["critical"]:
        print(f"      critical: {_topic(v['critical'])}")
    for g, own in v["kinds"].items():
        print(f"      {g}: {_topic(own['topic'], own['chat'])}")
    print(f"      language: {v['lang']}; zone: {v['how']['zone']}; quiet "
          f"hours: {q['from'] + '-' + q['to'] if q['on'] else 'off'}\n"
          f"      last arrived: {ok}; waiting: "
          f"{'not known now' if v['waiting'] is None else v['waiting']}")
    if v["why"]:
        print(f"      not sent: {i18n.pick(v['why'])}")
    for old, new in v["moved"].items():
        print(f"      WARNING: the group {old} has the ID {new} now; set it "
              "with: api telegram set --group")
    if v["gone"]:
        print("      WARNING: a topic is gone; its messages go to the group "
              "without one")
    if v["blind"]:
        print(f"      WARNING: {i18n.pick(v['blind'])}")
    return 1 if v["on"] and (v["why"] or v["blind"] or v["gone"]) else 0


def _telegram_asked(args) -> dict:
    """What `api telegram set` was given."""
    # Not an option: those are seen by everybody on the machine.
    token = (getpass.getpass("The bot's token (empty: as it is): ")
             if sys.stdin.isatty() else sys.stdin.readline())
    kinds = {}
    for one in args.kind:
        kind, _, place = one.partition("=")
        topic, _, chat = place.partition("@")
        kinds[kind.strip()] = {"topic": topic.strip() or 0, "chat": chat}
    return {"token": token.strip(), "chat": args.group, "topic": args.topic,
            "critical": args.critical, "kinds": kinds}


def _telegram_how(args) -> dict:
    asked = {k: getattr(args, k) for k in ("lang", "zone", "link")
             if getattr(args, k) is not None}
    if args.quiet == "off":
        asked["quiet"] = {"on": False}
    elif args.quiet:
        begin, _, end = args.quiet.partition("-")
        asked["quiet"] = {"on": True, "from": begin.strip(),
                          "to": end.strip()}
    return asked


def _telegram(cfg, args, audit: Callable) -> int:
    tg, what = telegram.Telegram(cfg), args.telegram_cmd
    if what in ("show", "grades"):
        return _telegram_show(cfg, tg, what == "grades")
    action = "telegram:" + {"on": "set", "off": "set", "grade": "how"}.get(
        what, what)
    detail, fine = "", True
    try:
        if what == "test":
            rows = tg.test()
            for r in rows:
                print(f"  {'ok  ' if r['ok'] else 'NOT '} {r['chat']}, "
                      f"{_topic(r['topic'])}"
                      + ("" if r["ok"] else f": {i18n.pick(r['why'])}")
                      + (f" Its new ID: {r['moved']}" if r["moved"] else ""))
            fine = all(r["ok"] for r in rows)
            detail = f"{sum(r['ok'] for r in rows)} of {len(rows)} arrived"
        else:
            asked = (_telegram_asked(args) if what == "set" else
                     {"on": what == "on"} if what in ("on", "off") else {})
            with oplock.held("api"):
                was = tg.how()
                if what == "remove":
                    tg.remove()
                elif what in ("set", "on", "off"):
                    tg.set("cli", **asked)
                    detail = ", ".join(
                        f"on: {'yes' if v else 'no'}" if k == "on" else k
                        for k, v in asked.items() if v not in (None, "", {}))
                else:
                    tg.set_how(_telegram_how(args) if what == "how" else {
                        "grades": {args.kind: None if args.grade == "default"
                                   else int(args.grade)}})
                    detail = telegram.changed(was, tg.how())
    except (settings.SettingsError, oplock.Busy) as exc:
        print(f"refused, nothing was changed: {i18n.pick(exc.msg)}",
              file=sys.stderr)
        audit(cfg, "refused", "", action=action,
              detail=i18n.pick(exc.msg)[:2000])
        return 2
    audit(cfg, "applied", "", action=action, detail=detail)
    if what != "test":
        print("  done" + (". Try it with: smartdns-dashboard api telegram "
                          "test" if what == "set" else ""))
    return 0 if fine else 1


def _neighbour(cfg, args, audit: Callable) -> int:
    near, what = neighbour.Neighbour(cfg), args.neighbour_cmd
    if what == "show":
        rec = near.current()
        print(f"  {rec['name']}  {rec['host']}:{rec['port']}" if rec
              else "  no neighbour")
        return 0
    target, fine = "", True
    try:
        if what == "test":
            got = near.test()
            for key, text in (("ping", "answers a ping"),
                              ("web", "its dashboard answers")):
                print(f"  {'ok  ' if got[key] else 'NOT '} {text}")
            fine = got["ping"] or got["web"]
        else:
            with oplock.held("api"):
                rec = (near.set(args.host, args.port, args.name)
                       if what == "set" else near.remove())
                target = rec["name"]
    except (settings.SettingsError, oplock.Busy) as exc:
        print(f"refused, nothing was changed: {i18n.pick(exc.msg)}",
              file=sys.stderr)
        audit(cfg, "refused", target, action=f"neighbour:{what}",
              detail=i18n.pick(exc.msg)[:2000])
        return 2
    audit(cfg, "applied", target, action=f"neighbour:{what}")
    if what != "test":
        print(f"  {target}: {'set' if what == 'set' else 'removed'}")
    return 0 if fine else 1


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
