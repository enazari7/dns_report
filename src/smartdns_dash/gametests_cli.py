"""`smartdns-dashboard gametest list|add|remove|try`: the tests of the games
(gametests.py), as in Settings. The running dashboard sees a change within
seconds: there is nothing to restart."""

from __future__ import annotations

import json
import sys
import time
from collections.abc import Callable

from . import gametests, i18n
from .choices import Choices
from .settings import SettingsError
from .sources import domains as dom


def add_parser(sub) -> None:
    gp = sub.add_parser("gametest", help="the tests of the games through "
                                         "this server")
    g = gp.add_subparsers(dest="gametest_cmd", required=True)
    ls = g.add_parser("list", help="each test and how it is")
    ls.add_argument("--json", action="store_true")
    for cmd, says in (("add", "test a name of the domain list, every few "
                              "minutes"),
                      ("try", "once, now; nothing is kept")):
        p = g.add_parser(cmd, help=says)
        p.add_argument("name", help="a name of the domain list")
        p.add_argument("--label", default="", help="what it is called; the "
                                                   "name if not given")
        p.add_argument("--port", type=int, default=443)
        p.add_argument("--kind", choices=gametests.KINDS, default="tls",
                       help="tls: a handshake with that name, through the "
                            "proxy to the destination (default); tcp: only a "
                            "connection")
    rm = g.add_parser("remove", help="test it no more")
    rm.add_argument("id", help="as `list` shows it")


def run(cfg, args, audit: Callable) -> int:
    choices, cmd = Choices(cfg.path), args.gametest_cmd
    if cmd == "list":
        return _list(cfg, choices, args.json)
    what = args.id if cmd == "remove" else dom.normalize(args.name)
    try:
        if cmd == "remove":
            gone = choices.drop_test(args.id)
            what, said = gone.name, gone.label
        else:
            label = " ".join((args.label or what)[:200].split())
            why = gametests.why_not(label, what, args.port, args.kind)
            if why:
                raise SettingsError(why["en"], why["fa"])
            group = _group_of(cfg, what)
            if cmd == "try":
                return _try(cfg, choices, gametests.Test(
                    "", 0, label, what, args.port, args.kind, group))
            t = choices.add_test(label, what, args.port, args.kind, group,
                                 "cli/root")
            said = f"{t.label}: {t.kind} {t.port}"
            print(f"  {t.id}  {said}, every {cfg.tests_minutes} min")
    except (SettingsError, OSError, ValueError) as exc:
        why = i18n.pick(exc.msg) if isinstance(exc, SettingsError) \
            else str(exc)
        print(f"refused, nothing was changed: {why}", file=sys.stderr)
        if cmd != "try":
            audit(cfg, "refused", what, action=f"test:{cmd}", detail=why)
        return 2
    audit(cfg, "applied", what, action=f"test:{cmd}", detail=said)
    if cmd == "remove":
        print(f"  {said} is not tested any more.")
    return 0


def _group_of(cfg, name: str) -> str:
    listed = dom.parse(cfg.domains)
    suffix = dom.match_suffix(name, listed)
    if not suffix:
        raise SettingsError("This name is not on the domain list, so users "
                            "do not go through this server for it.")
    return next((e.group or "" for e in listed.entries
                 if e.suffix == suffix), "")


def _try(cfg, choices: Choices, t: gametests.Test) -> int:
    from .store import NullStore
    got = gametests.Runner(cfg, NullStore(), choices.tests,
                           cfg.dns_targets).once(t)
    steps = ", ".join(f"{word} {ms:g} ms" for word, ms in (
        ("DNS", got.dns), ("proxy", got.proxy), ("destination", got.far))
        if ms is not None)
    if not got.failed:
        print(f"  {t.label}: OK ({steps})")
        return 0
    where = gametests.PLACES[gametests.place(gametests.State(got), [])]["en"]
    print(f"  {t.label}: fails at {where}"
          + (f": {i18n.pick(got.why)}" if got.why else "")
          + (f" ({steps})" if steps else ""))
    return 1


def _list(cfg, choices: Choices, as_json: bool) -> int:
    from .store import NullStore, Store
    store = (Store(cfg.history_path, cfg.history_retention_days,
                   read_only=True) if cfg.history_enabled else NullStore())
    try:
        listed = dom.parse(cfg.domains)
        of = {e.suffix: e.group or "" for e in listed.entries}
        runner = gametests.Runner(cfg, store, choices.tests, list)
        runner.load()
        got = runner.view(lambda name: of.get(
            dom.match_suffix(name, listed) or "~"))
    finally:
        runner.stop()
        store.close()
    if as_json:
        print(json.dumps(got, ensure_ascii=False))
        return 0
    if not got:
        print("  no test. For example:\n  smartdns-dashboard gametest add "
              "NAME --label GAME")
    for t in got:
        how = {"waiting": "no result of the last minutes",
               "ok": f"OK, {t['ms']:g} ms" if t["ms"] is not None
               else "failed once",
               "down": "fails since " + time.strftime(
                   "%Y-%m-%d %H:%M", time.localtime(t["since"] or 0))
               + (f", at {gametests.PLACES[t['place']]['en']}"
                  if t["place"] else "")}[t["state"]]
        print(f"  {t['id']}  {t['label']} ({t['group'] or 'no group'}, "
              f"{t['kind']} {t['sni']}:{t['port']}): {how}")
    return 0
