"""`smartdns-dashboard groups …`: what the admins say about the groups of the
domain list (groupinfo.py), as in Settings. The list itself is not touched,
and the running dashboard sees a change at once."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable

from . import groupinfo, i18n
from .choices import Choices
from .games import Groups
from .settings import SettingsError
from .sources import domains as dom


def add_parser(sub) -> None:
    gp = sub.add_parser("groups", help="the groups of the domain list: their "
                                       "kind, platforms, names, and which are "
                                       "important")
    g = gp.add_subparsers(dest="groups_cmd", required=True)
    ls = g.add_parser("list", help="each group and what was said of it")
    ls.add_argument("--json", action="store_true")
    st = g.add_parser("set", help="of one group or several; what is not "
                                  "given stays as it is")
    st.add_argument("group", nargs="+")
    st.add_argument("--kind", help="game, download, other, or a kind of your "
                                   "own (its id or English name); none: not "
                                   "said any more")
    st.add_argument("--important", choices=("yes", "no"))
    st.add_argument("--platforms", help="any of "
                    + ",".join(groupinfo.PLATFORMS) + "; or none")
    st.add_argument("--name-en", help='a name for people; "" for none')
    st.add_argument("--name-fa", help="the same in Persian")
    ka = g.add_parser("kind", help="a kind of your own, new or changed")
    ka.add_argument("en", help="its name in English")
    ka.add_argument("fa", help="and in Persian")
    ka.add_argument("--colour", type=int, default=1,
                    help=f"1 to {groupinfo.COLOURS}")
    ka.add_argument("--id", help="of the one to change, or one of "
                    + ", ".join(groupinfo.OFFERED))
    kr = g.add_parser("kind-remove", help="its groups are not said yet again")
    kr.add_argument("id")
    pt = g.add_parser("part", help="a name is always a download, or always "
                                   "play; auto: as its numbers say")
    pt.add_argument("name")
    pt.add_argument("part", choices=("download", "play", "auto"))
    ex = g.add_parser("export", help="all of it as one file, for the other "
                                     "servers")
    ex.add_argument("file", help="- for the terminal")
    im = g.add_parser("import", help="such a file; without --yes it only "
                                     "says what would change")
    im.add_argument("file")
    im.add_argument("--yes", action="store_true", help="and keep it")


def _wanted(about: groupinfo.GroupInfo, kind: str) -> str:
    own = about.file.get()["own_kinds"]
    if kind in ("none", *groupinfo.FIXED, *own):
        return "" if kind == "none" else kind
    return next((k for k, it in own.items()
                 if it["en"].casefold() == kind.casefold()), kind)


def run(cfg, args, audit: Callable) -> int:
    about, cmd = Choices(cfg.path).about, args.groups_cmd
    listed = dom.parse(cfg.domains)
    groups = Groups()
    groups.take(listed)
    names = groups.names()
    if cmd == "list":
        try:
            about.file.sure()
        except SettingsError as exc:
            print(i18n.pick(exc.msg), file=sys.stderr)
            return 2
        return _list(about, names, groups, args.json)
    what = {"set": lambda: ", ".join(args.group),
            "kind": lambda: args.en, "kind-remove": lambda: args.id,
            "part": lambda: args.name}.get(cmd, lambda: args.file)()
    action = "group:" + {"set": "say", "kind": "kinds",
                         "kind-remove": "kinds-remove"}.get(cmd, cmd)
    detail, lines = "", []
    try:
        if listed.error:
            raise SettingsError(f"the domain list cannot be read: "
                                f"{listed.error}")
        if cmd == "set":
            of = [dom.group_key(g) for g in args.group]
            if gone := [g for g in of if g not in names]:
                raise SettingsError("no such group on the domain list: "
                                    + ", ".join(gone))
            if len(of) > 1 and (args.name_en or args.name_fa):
                raise SettingsError("a name is given to one group at a time")
            was, now = about.say(
                of, "cli/root",
                kind=None if args.kind is None
                else _wanted(about, args.kind),
                pin=None if args.important is None
                else args.important == "yes",
                platforms=None if args.platforms is None
                else [p for p in args.platforms.split(",")
                      if p and p != "none"],
                en=args.name_en, fa=args.name_fa)
            lines = groupinfo.lines(was, now, of)
        elif cmd == "kind":
            detail, was, now = about.keep_kind(
                args.id, args.en, args.fa, args.colour, "cli/root")
            lines = groupinfo.lines(was, now, ())
        elif cmd == "kind-remove":
            gone, was, now = about.drop_kind(_wanted(about, args.id))
            lines = groupinfo.lines(was, now, gone)
        elif cmd == "part":
            detail = args.part
            about.put_name(args.name, "" if args.part == "auto"
                           else args.part, "cli/root", groups.listed)
            lines = [f"+ {args.name}: {args.part}"]
        elif cmd == "export":
            text = json.dumps(about.export(names, groups.listed),
                              ensure_ascii=False, indent=1) + "\n"
            if args.file == "-":
                print(text, end="")
            else:
                with open(args.file, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"  {len(names)} groups written to {args.file}")
        else:
            with open(args.file, encoding="utf-8") as fh:
                text = fh.read()
            got = about.preview(text, names, groups.listed)
            left = got["left_out"]
            if args.yes:
                _, was, now = about.take(text, got["stamp"], names,
                                         groups.listed, "cli/root")
                lines = groupinfo.lines(was, now, names)
            else:
                lines = about.would(text, names, groups.listed)
            for word, gone in (("groups", left["groups"]),
                               ("names", left["names"])):
                if gone:
                    print(f"  left out, not on this server's list, {word}: "
                          + ", ".join(gone))
            detail = "left out: " + (", ".join(
                left["groups"] + left["names"]) or "nothing")
    except (SettingsError, OSError, ValueError) as exc:
        why = i18n.pick(exc.msg) if isinstance(exc, SettingsError) \
            else str(exc)
        print(f"refused, nothing was changed: {why}", file=sys.stderr)
        audit(cfg, "refused", what, action=action, detail=why)
        return 2
    for line in lines:
        print(f"  {line}")
    if cmd == "import" and not args.yes:
        print("  nothing was changed. To keep it, add --yes" if lines
              else "  nothing would change")
        return 0
    if cmd != "export" and not lines:
        print("  nothing changed")
        return 0
    audit(cfg, "applied", what, action=action, detail=detail or "",
          diff="\n".join(lines))
    return 0


def _list(about: groupinfo.GroupInfo, names: set[str], groups: Groups,
          as_json: bool) -> int:
    got = about.said(names)
    own = {n: it["part"] for n, it in sorted(about.parts().items())
           if groups.listed(n) is not None}
    if as_json:
        print(json.dumps({**got, "all": sorted(names), "names": own},
                         ensure_ascii=False))
        return 0
    kinds = {k["id"]: k["en"] for k in got["kinds"]}
    for g in sorted(names):
        it = got["groups"].get(g)
        said = [] if not it else [x for x in (
            it["pin"] and "important", kinds.get(it["kind"], it["kind"]),
            ", ".join(it["platforms"]),
            " / ".join(filter(None, (it["en"], it["fa"])))) if x]
        print(f"  {g}" + (f": {'; '.join(said)}" if said else ""))
    for k in got["kinds"]:
        print(f"  kind {k['id']}: {k['en']} / {k['fa']}, colour "
              f"{k['colour']}")
    for n, part in own.items():
        print(f"  {n}: always {part}")
    return 0
