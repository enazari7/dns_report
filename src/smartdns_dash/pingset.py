"""Which places are pinged, and what counts as slow: one implementation for
Settings > Network quality and for `smartdns-dashboard ping`.

Nothing here writes. The panel passes the changes to the running service,
which takes them over without a restart; the command writes the file and
restarts it. Both keep a backup and say what changed in the audit log.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from collections.abc import Callable

from . import addresses, i18n, identity, ping, settings
from .config import Config
from .i18n import M, Msg
from .store import NullStore, Store


class Refusal(Exception):
    """Nothing was changed, and this is why."""

    def __init__(self, msg: Msg, slot: int = 0):
        super().__init__(msg["en"])
        self.msg: Msg = (M(f"Target {slot}: {msg['en']}",
                           f"مقصد {slot}: {msg['fa']}") if slot else msg)


def own_addresses(cfg: Config) -> set[str]:
    """Where a ping would only find this server itself."""
    return {a for a in (*addresses.local_addresses(), cfg.spoof_ip,
                        cfg.resolved_local_ip) if a}


def _number(raw, words: Msg, whole: bool = False) -> float:
    try:
        if isinstance(raw, bool):
            raise ValueError
        v = float(str(raw).strip())
        if v != v or abs(v) == float("inf") or (whole and v != int(v)):
            raise ValueError
    except ValueError:
        raise Refusal(M(f"{words['en']} is not a number.",
                        f"{words['fa']} عدد نیست.")) from None
    return int(v) if whole else v


def target_from(slot, values: dict, cfg: Config) -> ping.Target:
    """One row of the form, checked. Raises Refusal."""
    if slot not in range(1, ping.MAX_TARGETS + 1):
        raise Refusal(M("There are three targets: 1, 2 and 3.",
                        "سه مقصد هست: ۱، ۲ و ۳."))

    def text(key: str, default: str = "") -> str:
        v = values.get(key)
        return default if v is None else str(v).strip()

    def number(key: str, words: Msg, whole: bool = False):
        v = values.get(key)
        return (getattr(ping.Target, key) if v in (None, "")
                else _number(v, words, whole))
    try:
        t = ping.Target(
            slot, text("host").rstrip(".").lower(), text("label"),
            text("method", "icmp").lower() or "icmp",
            number("port", M("The port", "پورت"), True), text("source"),
            values.get("enabled", True) is not False,
            number("ok_ms", M("The normal limit", "حد عادی")),
            number("warn_ms", M("The warning limit", "حد هشدار")),
            number("loss_warn", M("The loss for a warning",
                                  "درصد گم‌شدن برای هشدار")),
            number("loss_bad", M("The loss for critical",
                                 "درصد گم‌شدن برای بحرانی")))
        why = ping.problem(t)
        if why:
            raise Refusal(why)
        mine = own_addresses(cfg)
        if t.host in mine:
            raise Refusal(M(f"{t.host} is this server itself.",
                            f"{t.host} خود همین سرور است."))
        if t.source and t.source not in addresses.local_addresses():
            raise Refusal(M(
                f"{t.source} is not an address of this server.",
                f"{t.source} آدرس این سرور نیست."))
    except Refusal as exc:
        raise Refusal(exc.msg, slot) from None
    return t


def targets_from(rows, cfg: Config) -> list[ping.Target]:
    """The whole form. A row without an address is an empty one."""
    if not isinstance(rows, list) or len(rows) > ping.MAX_TARGETS or any(
            not isinstance(r, dict) for r in rows):
        raise Refusal(M("The targets must be a list of up to three.",
                        "مقصدها باید فهرستی تا سه‌تایی باشند."))
    out = [target_from(r.get("slot"), r, cfg) for r in rows
           if str(r.get("host") or "").strip()]
    if len({t.slot for t in out}) != len(out):
        raise Refusal(M("Two targets have the same number.",
                        "دو مقصد یک شماره دارند."))
    if len({t.key for t in out}) != len(out):
        raise Refusal(M("Two targets are the same place, probed the same "
                        "way.", "دو مقصد یکی هستند و یک‌جور پینگ می‌شوند."))
    return sorted(out, key=lambda t: t.slot)


def interval_from(raw) -> int:
    v = _number(raw, M("The interval", "فاصله"), True)
    if not ping.INTERVAL_MIN <= v <= ping.INTERVAL_MAX:
        raise Refusal(M(
            f"The interval must be {ping.INTERVAL_MIN} to "
            f"{ping.INTERVAL_MAX} seconds.",
            f"فاصله باید از {ping.INTERVAL_MIN} تا {ping.INTERVAL_MAX} "
            "ثانیه باشد."))
    return int(v)


def changes(cfg: Config, targets: list[ping.Target],
            interval: int) -> list[settings.Change]:
    """Only what differs from now. A row that is gone loses its address, and
    with it all it says."""
    out: list[settings.Change] = []
    if interval != cfg.ping_interval:
        out.append(("ping", "interval", str(interval)))
    new = {t.slot: t for t in targets}
    now = {t.slot: t for t in cfg.ping_targets}
    for slot in range(1, ping.MAX_TARGETS + 1):
        a, b = now.get(slot), new.get(slot)
        if a == b:
            continue
        for key in ping.KEYS:
            value = ping.shown(b, key)
            # A new row is written out in full, for whoever reads the file.
            if value != ping.shown(a, key) or (b and not a):
                out.append((f"ping{slot}", key, value))
    if not out:
        raise Refusal(M("That is how it is set already.",
                        "همین حالا هم همین‌طور تنظیم است."))
    return out


def said(targets: list[ping.Target], interval: int) -> str:
    """For the audit log."""
    return (f"every {interval} s: " + (", ".join(
        t.name + ("" if t.enabled else " (off)") for t in targets)
        or "no target"))


# ----------------------------------------------------------------------
# the command
# ----------------------------------------------------------------------

def add_parser(sub) -> None:
    pc = sub.add_parser("ping", help="the places this server pings: show, "
                                     "set, remove or test them")
    p = pc.add_subparsers(dest="ping_cmd", required=True)
    sh = p.add_parser("show", help="the targets and how they do")
    sh.add_argument("--json", action="store_true")
    st = p.add_parser("set", help="make or change a target, or the interval "
                                  "(restarts the dashboard)")
    te = p.add_parser("test", help="send four packets now; changes nothing")
    rm = p.add_parser("remove", help="remove a target (restarts the "
                                     "dashboard)")
    for q, need in ((st, False), (te, False), (rm, True)):
        q.add_argument("--slot", type=int, choices=(1, 2, 3), required=need,
                       help="which of the three")
    st.add_argument("--interval", help="seconds between two packets, for all "
                                       "targets (5 to 60)")
    for q in (st, te):
        q.add_argument("--host", help="IPv4 address or hostname")
        q.add_argument("--label")
        q.add_argument("--method", choices=ping.METHODS)
        q.add_argument("--port", help="with --method tcp")
        q.add_argument("--source", metavar="IP",
                       help="one of this server's addresses, or auto")
        q.add_argument("--ok-ms", help="normal up to")
        q.add_argument("--warn-ms", help="a warning up to, critical above")
        q.add_argument("--loss-warn", help="%% lost for a warning")
        q.add_argument("--loss-bad", help="%% lost for critical")
    onoff = st.add_mutually_exclusive_group()
    onoff.add_argument("--enable", action="store_true")
    onoff.add_argument("--disable", action="store_true")


def _asked(cfg: Config, args) -> ping.Target:
    """The target as it is, with what the options say."""
    slot = args.slot or 1
    now = next((t for t in cfg.ping_targets if t.slot == slot), None)
    values = {k: getattr(now, k) for k in ping.FIELDS} if now else {}
    values.update({k: v for k in ping.FIELDS
                   if (v := getattr(args, k, None)) is not None})
    if values.get("source") == "auto":
        values["source"] = ""
    if getattr(args, "enable", False) or getattr(args, "disable", False):
        values["enabled"] = bool(args.enable)
    if not str(values.get("host") or "").strip():
        raise Refusal(M("Say what to ping: --host ADDRESS.",
                        "بگو چه چیزی پینگ شود: --host ADDRESS."))
    return target_from(slot, values, cfg)


def run(cfg: Config, args, audit: Callable) -> int:
    if args.ping_cmd == "show":
        return _show(cfg, args.json)
    what = f"ping {args.ping_cmd}"
    try:
        if args.ping_cmd == "test":
            return _test(cfg, _asked(cfg, args))
        rows = {t.slot: t for t in cfg.ping_targets}
        interval = cfg.ping_interval
        if args.ping_cmd == "remove":
            rows.pop(args.slot, None)
        else:
            if args.interval is not None:
                interval = interval_from(args.interval)
            only = args.interval is not None and args.slot is None \
                and args.host is None
            if not only:
                t = _asked(cfg, args)
                rows[t.slot] = t
        targets = targets_from([{"slot": t.slot, **{
            k: getattr(t, k) for k in ping.FIELDS}} for t in rows.values()],
            cfg)
        todo = changes(cfg, targets, interval)
    except Refusal as exc:
        print(f"refused, nothing was changed: {exc.msg['en']}",
              file=sys.stderr)
        if args.ping_cmd != "test":
            audit(cfg, "refused", what, action="settings:ping",
                  detail=exc.msg["en"][:2000])
        return 2
    # Not while an update, install.py or another command changes the config
    # or restarts the dashboard; and the restart must not cut a change of
    # the list in half.
    from . import oplock
    try:
        with oplock.held("ping"), oplock.list_held(
                cfg.domains, waiting=oplock.tell_waiting):
            return _write(cfg, todo, said(targets, interval), audit)
    except oplock.Busy as exc:
        print(f"refused, nothing was changed:\n  {exc}", file=sys.stderr)
        audit(cfg, "refused", what, action="settings:ping",
              detail=i18n.pick(exc.msg)[:2000])
        return 2


def _write(cfg: Config, todo: list, detail: str, audit: Callable) -> int:
    before = [(s, k, settings.current(cfg, s, k)) for s, k, _ in todo]
    target = ", ".join(dict.fromkeys(s for s, *_ in todo))
    try:
        new, backup = settings.write(cfg.path, todo)
    except settings.SettingsError as exc:
        print(f"refused, nothing was changed: {exc}", file=sys.stderr)
        audit(cfg, "failed", target, action="settings:ping",
              detail=str(exc)[:2000])
        return 2
    audit(new, "applied", target, action="settings:ping", detail=detail,
          diff=settings.describe(before, todo),
          backup=os.path.basename(backup))
    print(f"  {detail}\n  backup: {backup}")
    if not identity.service_active():
        print("  start the dashboard to use it: systemctl start "
              "smartdns-dashboard")
        return 0
    if identity.restart_service():
        print("  the dashboard was restarted to use it")
        return 0
    print("  the dashboard did not restart: systemctl restart "
          "smartdns-dashboard", file=sys.stderr)
    return 1


def _test(cfg: Config, t: ping.Target) -> int:
    got = asyncio.run(ping.test(t, own_addresses(cfg), cfg.probe_resolver))
    where = got["address"] or t.host
    why = f", {i18n.pick(got['error'])}" if got["error"] else ""
    if got["avg"] is None:
        print(f"  {t.name} ({where}): no answer{why}")
        return 1
    print(f"  {t.name} ({where}): {got['sent'] - got['lost']} of "
          f"{got['sent']} answered, {got['avg']:g} ms on average, jitter "
          f"{got['jitter'] or 0:g} ms{why}")
    print(f"  limits that fit: --ok-ms {got['ok_ms']} --warn-ms "
          f"{got['warn_ms']}")
    return 0


def _show(cfg: Config, as_json: bool) -> int:
    store = (Store(cfg.history_path, cfg.history_retention_days,
                   read_only=True) if cfg.history_enabled else NullStore())
    got = ping.brief(cfg, store, time.time())
    unread = store.error
    store.close()
    if as_json:
        print(json.dumps(got, ensure_ascii=False))
        return 0
    if not got["targets"]:
        print("no target. For example:\n  smartdns-dashboard ping set "
              "--slot 1 --host ADDRESS --label NAME")
        return 0
    print(f"one packet to each every {got['interval']} s")
    if not got["history"]:
        print(f"  {no_history(unread)}")
    for t in got["targets"]:
        print(f"  {t['slot']}  {line(t)}")
        print(f"     normal up to {t['ok_ms']:g} ms, warning up to "
              f"{t['warn_ms']:g} ms; loss {t['loss_warn']:g}% / "
              f"{t['loss_bad']:g}%; from {t['source'] or 'auto'}")
    return 0


def no_history(why: str | None) -> str:
    """Why this command does not know the numbers."""
    return (f"the history cannot be read ({why}), so " if why else
            "the history is off, so ") + "only the panel shows how they do"


def line(t: dict) -> str:
    """One target of ping.brief() in a line, for `ping show` and `status`:
    what the badge in the panel says, and the last hour."""
    where = f"{t['method']} {t['host']}" + (
        f":{t['port']}" if t["method"] == "tcp" else "")
    head = f"{t['label']} ({where}): "
    if not t["enabled"]:
        return head + "off"
    level, why, reason = t["level"], t["why"], (
        f": {t['error']}" if t["error"] else "")
    if why == "no_history":
        return head + "not known here"
    if why == "unreachable":
        return f"{head}{level}, unreachable{reason}"
    if why == "waiting":
        # Measured before, but not in the last minutes: is the service on?
        return head + ("nothing measured yet" if t["loss_percent"] is None
                       else f"nothing measured in the last "
                            f"{ping.STALE_S // 60} minutes")
    said = ""
    if why == "silent":
        said = "waiting for an answer"
    elif why == "down":
        said = f"no answer{reason}"
    elif why == "loss":
        said = f"losing packets, {t['value']:g}% in 15 minutes"
    elif why == "slow":
        said = (f"{'very ' if level == 'bad' else ''}slow, "
                f"{t['value']:g} ms now")
    level = ", ".join(w for w in ("" if level == "unknown" else level, said)
                      if w)
    avg = ("no answer" if t["avg_ms"] is None else
           f"{t['avg_ms']:g} ms on average")
    return (f"{head}{level}, {avg}, "
            f"{t['loss_percent']:g}% lost in the last hour")

