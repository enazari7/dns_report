"""`smartdns-dashboard quiet begin|end|show`: planned work, as the button on
the Problems page. The running dashboard sees it at its next look, within
seconds: there is nothing to restart."""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable

from . import i18n, planned, settings


def add_parser(sub) -> None:
    qp = sub.add_parser(
        "quiet", help="planned work: for a while problems are recorded but "
                      "nobody is told")
    q = qp.add_subparsers(dest="quiet_cmd", required=True)
    b = q.add_parser("begin", help="begin, or give the one that is going on "
                                   "another end")
    b.add_argument("minutes", type=int, nargs="?",
                   default=planned.DEFAULT_MIN,
                   help=f"default {planned.DEFAULT_MIN}, at most "
                        f"{planned.MOST_MIN}")
    b.add_argument("--reason", required=True, metavar="TEXT",
                   help="shown on every page and in the audit log")
    q.add_parser("end", help="end it now; what is still wrong is told")
    s = q.add_parser("show", help="is any going on?")
    s.add_argument("--json", action="store_true")


def run(cfg, args, audit: Callable) -> int:
    from .store import NullStore, Store
    show = args.quiet_cmd == "show"
    store = Store(cfg.history_path, cfg.history_retention_days,
                  read_only=show) if cfg.history_enabled else NullStore()
    try:
        work = planned.Planned(store)
        if store.error and os.path.exists(cfg.history_path):
            print(f"The history cannot be opened: {store.error}. Without it "
                  "there is no planned work, and problems are told.",
                  file=sys.stderr)
            return 1
        if show:
            now = work.now()
            if args.json:
                print(json.dumps(now))
            else:
                print(f"  {i18n.pick(planned.said(now))} ({now['by']})" if now
                      else "  No planned work is going on.")
            return 0
        try:
            got = (work.begin(args.minutes, args.reason, "cli/root")
                   if args.quiet_cmd == "begin" else work.end())
        except settings.SettingsError as exc:
            why = i18n.pick(exc.msg)
            print(f"refused, nothing was changed: {why}", file=sys.stderr)
            audit(cfg, "refused", action=f"planned:{args.quiet_cmd}",
                  detail=why)
            return 2
    finally:
        store.close()
    audit(cfg, "applied", action=f"planned:{args.quiet_cmd}",
          detail=i18n.pick(planned.said(got)))
    print(f"  Planned work {i18n.pick(planned.said(got))}. Problems are "
          "recorded; nobody is told." if args.quiet_cmd == "begin" else
          "  Ended. What is still wrong is told now.")
    return 0
