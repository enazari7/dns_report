"""The health checks: what is looked at, and what is expected.

Every one of them only reads. None restarts, reloads or applies anything, and
none runs a fix: that is a command for the operator to look at and run. See
docs/HEALTH.md for what each one reads and why that is safe.

A check gets a `Look` and returns a `Result`. When it runs, what is
remembered, and when a problem becomes an event is healthcenter.py's business.
"""

from __future__ import annotations

import glob
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import time
import zlib
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field

from . import i18n, resources
from . import telegram as telegram_way
from .config import Config
from .i18n import M, Msg
from .ipnames import source
from .sources import dnsdist as dd
from .sources import domains as dom
from .sources import suggest, sysinfo
from .sources.sniproxy_log import Tailer

UNITS = ("dnsdist", "unbound", "sniproxy", "sniproxy-extra")
FINE = ("up", "post_start")                     # see sysinfo.unit_state

# systemd's number for "this unit was started". Every start counts, also one
# that a script asked for, which NRestarts leaves out.
STARTED = "39f53479d3a045ac8e11786248231fbf"

PUBLIC_EXIT = ("https://api.ipify.org", "https://icanhazip.com")
GOOGLE_EXIT = ("https://ifconfig.me/ip",)       # hosted at Google
GOOGLE_DNS = {"8.8.8.8", "8.8.4.4",
              "2001:4860:4860::8888", "2001:4860:4860::8844"}

# Which of a server's timers are ours to judge, and the one that must not run.
OUR_TIMERS = re.compile(r"relay|provider|psn|bnet|stun|cache|harden|smartdns")
PROVIDER = "provider-downloads"
PROVIDER_CONF = "35-provider-downloads.conf"

RELAY_TIMEOUT_S = 240
CHANGE_SHOWN_S = 86400      # a changed exit address stays visible for a day
ALMOST_FULL = 97            # percent; from here on it is about to fail
RESTART_WAIT_S = 3          # before a service that does not run is looked at
                            # again: it may just be restarting


@dataclass
class Problem:
    """Something a check found. `key` names it across runs, `needs` is how
    many runs in a row have to find it before it counts as a problem. 0:
    never, it is only shown. `short` is the same in a few words."""
    key: str
    severity: str
    subject: str
    detail: Msg
    short: Msg
    needs: int = 1
    fix: str = ""
    # Of one severity there can be worse and better reasons: a higher one is
    # told again (see Store.open_event). 0: all the same.
    grade: int = 0
    # How bad it is now: {of: what is measured, value, said: Msg}. The worst
    # of an event is kept in it (Store.open_event). None: no such number.
    peak: dict | None = None


@dataclass
class Result:
    summary: Msg
    problems: list[Problem] = field(default_factory=list)
    details: list[str | Msg] = field(default_factory=list)
    data: dict = field(default_factory=dict)
    level: str = ""             # else it follows from the problems
    not_run: bool = False       # the program could not even be started


@dataclass
class Look:
    """What a check may use."""
    cfg: Config
    run: Callable                       # like subprocess.run; see quiet.py
    console: dd.DnsdistConsole
    sampler: resources.Sampler
    errors: ErrorCounter
    ask: Callable = lambda name, servers: dd.ask(name, servers)
    previous: dict = field(default_factory=dict)    # its last `data`
    # units whose state is watched, and reported, every few seconds anyway
    watched: frozenset = frozenset()
    applied_at: float = 0.0             # last change made in the dashboard
    # does a change of the list, from anywhere, explain a start at that time?
    explained: Callable[[float], bool] = lambda t: False
    now: float = field(default_factory=time.time)
    pause: Callable = time.sleep
    # why a ping target cannot be asked at all, by its key
    ping_errors: dict = field(default_factory=dict)
    # the minutes the prober has not handed over yet, by key
    ping_live: dict = field(default_factory=dict)
    # (name, how the last comparison went) of each reference server
    references: list[tuple[str, Msg]] = field(default_factory=list)
    # the tests of the games (gametests.Runner.view()); None: none is set
    games: list[dict] | None = None
    # somebody outside answers a ping (wayout.py)
    way_open: bool = False
    # how the user names come in (ipnames/source.py health())
    names: dict | None = None
    # how the messages to Telegram go (telegram.py health())
    telegram: dict | None = None
    # the problems that its last run that could tell has found, as stored
    standing: list[dict] = field(default_factory=list)


def skipped(en: str, fa: str) -> Result:
    return Result(M(en, fa), level="idle")


def _failed(tool: str, said: str | Msg = "", not_run: bool = False,
            data: dict | None = None) -> Result:
    """`data`: what the next run compares with, which is not lost because
    this one could not tell."""
    return Result(M(f"{tool} did not answer, so this is not known.",
                    f"{tool} جواب نداد، پس این معلوم نیست."),
                  details=[said] if isinstance(said, dict)
                  else list(said.strip().splitlines()[-3:]),
                  data=data or {}, level="unknown", not_run=not_run)


def _judged(problems: list[Problem], fine: Msg, details: list | None = None,
            data: dict | None = None) -> Result:
    """All that is wrong, in one line, or else that nothing is."""
    summary = (M(" ".join(p.detail["en"] for p in problems),
                 " ".join(p.detail["fa"] for p in problems))
               if problems else fine)
    return Result(summary, problems, details or [], data or {})


def _ask(look: Look, cmd: list[str], timeout: float = 20,
         ok: tuple[int, ...] = (0,)) -> tuple[str, Result | None]:
    """What a command printed, and else why that is not known."""
    try:
        proc = look.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "", _failed(cmd[0], M(
            f"no end in {timeout:g} seconds",
            f"در {_n(timeout)} ثانیه تمام نشد"))
    except OSError as exc:
        return "", _failed(cmd[0], str(exc), not_run=True)
    # 1 can mean "nothing found", but then there is no complaint either.
    if proc.returncode not in ok or (
            proc.returncode and proc.stderr and not proc.stdout):
        return "", _failed(cmd[0], proc.stderr or proc.stdout or "")
    return proc.stdout or "", None


def _n(x: float) -> str:
    """A number in a Persian sentence."""
    return i18n.fa(f"{x:g}")


def _n_str(text: str) -> str:
    """The same, of one that is written already."""
    return i18n.fa(text.replace(".", "٫"))


def _ltr(text: str) -> str:
    """A path in a Persian sentence; its slashes would wander off."""
    return f"\u2066{text}\u2069"


def reapply(cfg: Config) -> str:
    """The rules at run time come from this script, so this is what puts them
    right, and the check after it says whether it did."""
    return f"{cfg.relay_script}; {cfg.relay_script} --check"


# ----------------------------------------------------------------------
# every five minutes
# ----------------------------------------------------------------------

def services(look: Look) -> Result:
    props = ("LoadState", "ActiveState", "SubState", "MainPID")
    # unit, systemd's word, ours, and whether it is masked
    rows: list[tuple[str, str, str, bool]] = []
    for attempt in (1, 2):
        shown = sysinfo.show_units(UNITS, props, look.run)
        if not all(p and p.get("ActiveState") for p in shown):
            return _failed("systemctl", data=look.previous)
        rows = [(unit, f"{p.get('ActiveState')}/{p.get('SubState')}",
                 sysinfo.unit_state(p.get("ActiveState", ""),
                                    p.get("SubState", ""),
                                    int(p.get("MainPID") or 0)),
                 p.get("LoadState") == "masked")
                for unit, p in zip(UNITS, shown, strict=True)
                if p.get("LoadState") != "not-found"]
        if attempt == 2 or all(state in FINE for _, _, state, _ in rows):
            break
        look.pause(RESTART_WAIT_S)
    unused = {"dnsdist"} if look.cfg.health_role == "heavy-only" else set()
    # Masked is off on purpose, unless it is one that is to be watched.
    watched = {u.removesuffix(".service") for u in look.watched}
    off = {unit for unit, _, state, masked in rows
           if masked and state not in FINE and unit not in watched}
    starts = _starts(look)

    problems: list[Problem] = []
    details: list[str | Msg] = []
    for unit, word, state, masked in rows:
        en, fa = f"{unit}: {word}", f"{unit}: {word}"
        if masked:
            en += ", masked" + (
                " (switched off on purpose: no problem)" if unit in off else "")
            fa += "، mask شده" + (
                " (عمداً خاموش: مشکلی نیست)" if unit in off else "")
        if starts is not None:
            n = len(starts[unit])
            en += f", started {n} times in 24 hours"
            fa += f"، در ۲۴ ساعت {i18n.fa(n)} بار راه افتاده"
        details.append(M(en, fa))
        if state in FINE or unit in unused | off:
            continue
        # unbound takes dnsdist down with it.
        again = {"unbound": "systemctl start unbound dnsdist",
                 "dnsdist": "systemctl start dnsdist"}.get(
                     unit, f"systemctl restart {unit}")
        if masked:                  # nothing can start it as it is
            again = f"systemctl unmask {unit}; {again}"
        problems.append(Problem(
            unit, "critical", unit,
            M(f"{unit} is not running ({word}).",
              f"سرویس {unit} در حال اجرا نیست ({word})."),
            M(f"{unit} is not running", f"{unit} در حال اجرا نیست"),
            needs=0 if unit in look.watched else 1,
            fix=f"journalctl -u {unit} -n 50 --no-pager; {again}"))
    if starts is None:
        details.append(M("The journal did not answer, so the starts are not "
                         "counted.", "ژورنال جواب نداد، پس تعداد راه‌افتادن‌ها "
                         "شمرده نشد."))

    stopped = [p.key for p in problems]
    # A journal that did not answer does not end what the last one said.
    recent = [t for t in (look.previous.get("starts") or []
                          if starts is None else starts["dnsdist"])
              if look.now - 600 < t <= look.now + 60]
    if recent and "dnsdist" not in unused:
        n, at = len(recent), i18n.at(recent[-1])
        # A change of the allow-list from here restarts it on purpose.
        own = all(abs(t - look.applied_at) < 120 for t in recent)
        # Or from a shell, on the list or on what is made of it.
        work = not own and all(
            abs(t - look.applied_at) < 120 or look.explained(t)
            for t in recent)
        problems.append(Problem(
            "dnsdist_restart", "info" if own or work else "warning",
            "dnsdist",
            M(f"dnsdist was restarted {n} time(s) in the last 10 minutes, "
              f"last at {at['en']}. "
              + ("A change made in this dashboard does that." if own
                 else "The domain list or the config made of it was changed "
                 "just before: somebody is working on it." if work else "For about a minute after each start, while its "
                 "ExecStartPost scripts run, dnsdist already answers but its "
                 "runtime rules are not in place yet: clients can get wrong "
                 "answers then, such as this server's own address for a name "
                 "that should get its real one."),
              f"dnsdist در ۱۰ دقیقهٔ گذشته {i18n.fa(n)} بار ری‌استارت شده، آخرین "
              f"بار ساعت {at['fa']}. "
              + ("تغییری که از همین داشبورد اعمال شود همین کار را می‌کند."
                 if own else "لیست دامنه‌ها یا کانفیگی که از آن ساخته می‌شود "
                 "درست قبل از آن عوض شده: کسی دارد رویش کار می‌کند."
                 if work else "تا حدود یک دقیقه بعد از هر بار راه‌افتادن، "
                 "وقتی اسکریپت‌های ExecStartPost اجرا می‌شوند، dnsdist جواب "
                 "می‌دهد ولی هنوز قاعده‌های زمان اجرایش اعمال نشده‌اند: در این "
                 "مدت ممکن است کلاینت‌ها جواب غلط بگیرند، مثلاً آدرس خود همین "
                 "سرور برای نامی که باید آدرس واقعی‌اش را بگیرد.")),
            M("dnsdist restarted", "dnsdist ری‌استارت شد"),
            fix="journalctl -u dnsdist -u unbound -u provider-downloads "
                "--since '24 hours ago' --no-pager -o short-iso "
                "| grep -E 'Started|Stopping' | tail -20"))
        stopped = list(dict.fromkeys([*stopped, "dnsdist"]))
    # for "what was logged just before that?"
    data = {"stopped": stopped, "starts": recent}
    n = sum(state in FINE for _, _, state, _ in rows)
    if not n and not problems:
        return Result(M(
            f"None of these services runs on this server: {', '.join(UNITS)}.",
            "هیچ‌کدام از این سرویس‌ها روی این سرور اجرا نمی‌شود: "
            f"{'، '.join(UNITS)}."), [], details, data, level="idle")
    return _judged(problems, M(
        "1 service is running." if n == 1 else f"{n} services are running.",
        f"{i18n.fa(n)} سرویس در حال اجراست."), details, data)


def _starts(look: Look) -> dict[str, list[float]] | None:
    """When each unit was started in the last day. None: not known."""
    text, why = _ask(look, [
        "journalctl", "-q", "--no-pager", "-o", "json",
        "--output-fields=UNIT", "--since", f"@{int(look.now - 86400)}",
        f"MESSAGE_ID={STARTED}", *(f"UNIT={u}.service" for u in UNITS)])
    if why:
        return None
    out: dict[str, list[float]] = {u: [] for u in UNITS}
    for line in text.splitlines():
        try:
            entry = json.loads(line)
            out[entry["UNIT"].removesuffix(".service")].append(
                int(entry["__REALTIME_TIMESTAMP"]) / 1e6)
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return out


RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
          4: "NOTIMP", 5: "REFUSED"}
NOTHING = M("no answer", "بی‌جواب")


def _said(answer: dict) -> Msg:
    if not answer["addresses"] and answer["rcode"] is None:
        return NOTHING
    text = (", ".join(answer["addresses"])
            or RCODES.get(answer["rcode"], str(answer["rcode"])))
    return M(text, text)


def _asked(name: str, answer: dict) -> str | Msg:
    """A name and what was said about it, for the details."""
    said = _said(answer)
    return (f"{name}: {said['en']}" if said["en"] == said["fa"]
            else M(f"{name}: {said['en']}", f"{_ltr(name)}: {said['fa']}"))


def dns(look: Look) -> Result:
    cfg = look.cfg
    if cfg.health_role == "heavy-only":
        return skipped("Not checked: nobody uses this server's DNS "
                       "(role heavy-only).", "بررسی نمی‌شود: کسی از DNS این "
                       "سرور استفاده نمی‌کند (نقش heavy-only).")
    targets = cfg.dns_targets()
    if not targets:
        return skipped("Not checked: [dnsdist] dns_check is off, or this "
                       "server has no address.", "بررسی نمی‌شود: مقدار "
                       "[dnsdist] dns_check خاموش است یا این سرور آدرسی "
                       "ندارد.")
    problems: list[Problem] = []
    details: list[str | Msg] = []
    total, answered = 5, 0
    for _ in range(total):
        # Nobody has asked for this one before, so no cache can answer it.
        name = f"h{secrets.token_hex(5)}.example.com"
        got = look.ask(name, targets)
        answered += got["rcode"] in (0, 3)
        details.append(_asked(name, {**got, "addresses": []}))
    if answered < total:
        problems.append(Problem(
            "unanswered", "warning" if answered else "critical", "DNS",
            M(f"{answered} of {total} new names got an answer from this "
              "server's DNS. Names that are not on the allow-list go to "
              "unbound and from there to the public resolvers.",
              f"DNS این سرور به {i18n.fa(answered)} اسم از {i18n.fa(total)} اسم "
              "تازه جواب داد. اسم‌هایی که در لیست نیستند به unbound و از آنجا "
              "به resolverهای عمومی می‌روند."),
            M(f"{answered} of {total} names answered",
              f"جواب به {i18n.fa(answered)} اسم از {i18n.fa(total)}"),
            needs=2,
            fix=f"unbound-control reload; {reapply(cfg)}; dig +short "
                f"@{targets[0]} {cfg.health_psn_name}".rstrip()))
        try:                            # does dnsdist think unbound is down?
            details += [s["raw"] for s in look.console.show_servers()][:8]
        except dd.DnsdistError as exc:
            details.append(exc.msg)

    spoof, want = cfg.health_spoof_name, cfg.spoof_ip
    if spoof and not want:
        details.append(M("This server's public address is not known, so "
                         f"{spoof} was not compared.", "آدرس عمومی این سرور "
                         f"معلوم نیست، پس {spoof} مقایسه نشد."))
    elif spoof:
        got = look.ask(spoof, targets)
        details.append(_asked(spoof, got))
        listed = dom.match_suffix(spoof, dom.parse(cfg.domains))
        if want not in got["addresses"] and listed:
            problems.append(Problem(
                "spoof", "critical", spoof,
                M(f"{spoof} should get this server's address, {want}, but the "
                  f"answer is: {_said(got)['en']}. Clients go past the proxy.",
                  f"{spoof} باید آدرس همین سرور، {want}، را بگیرد ولی جواب این "
                  f"است: {_said(got)['fa']}. کلاینت‌ها پروکسی را دور "
                  "می‌زنند."),
                M(f"{spoof} goes past the proxy",
                  f"{spoof} از پروکسی نمی‌گذرد"),
                needs=2, fix=reapply(cfg)))
        elif want not in got["addresses"]:
            problems.append(Problem(
                "spoof", "warning", spoof,
                M(f"{spoof} is not on this server's allow-list, so it cannot "
                  "show whether listed names get this server's address. Put a "
                  "name that is listed in [health] spoof_name.",
                  f"{spoof} در لیست این سرور نیست، پس معلوم نمی‌کند اسم‌های لیست "
                  "آدرس این سرور را می‌گیرند یا نه. در [health] spoof_name "
                  "اسمی از لیست بگذار."),
                M("the test name is not listed", "اسم آزمایش در لیست نیست"),
                needs=2))
    fine = (M(f"All {total} new names were answered, and {spoof} gets this "
              "server's address.", f"هر {i18n.fa(total)} اسم تازه جواب گرفت و "
              f"{spoof} آدرس همین سرور را می‌گیرد.") if spoof and want
            else M(f"All {total} new names were answered.",
                   f"هر {i18n.fa(total)} اسم تازه جواب گرفت."))
    return _judged(problems, fine, details)


def psn(look: Look) -> Result:
    cfg, name = look.cfg, look.cfg.health_psn_name
    targets = cfg.dns_targets()
    if not targets or not name:
        return skipped("Not checked: there is no address or no name to ask.",
                       "بررسی نمی‌شود: آدرس یا اسمی برای پرسیدن نیست.")
    got = look.ask(name, targets)
    problems = []
    if set(got["addresses"]) & cfg.self_ips():
        problems.append(Problem(
            "direct", "warning", name,
            M(f"{name} should go directly on this server, but it gets this "
              f"server's own address: {_said(got)['en']}.",
              f"{name} باید روی این سرور مستقیم برود، ولی آدرس خود سرور را "
              f"می‌گیرد: {_said(got)['fa']}."),
            M("not direct", "مستقیم نیست"), needs=2, fix=reapply(cfg)))
    elif not got["addresses"]:
        problems.append(Problem(
            "direct", "warning", name,
            M(f"{name} got no address: {_said(got)['en']}.",
              f"{name} آدرسی نگرفت: {_said(got)['fa']}."),
            M("no address", "بدون آدرس"), needs=2,
            fix=reapply(cfg)))
    return _judged(problems, M(
        f"{name} goes directly, not through this server.",
        f"{name} مستقیم می‌رود، نه از این سرور."), [_asked(name, got)])


def server(look: Look) -> Result:
    """Processor, memory, disks, connection table."""
    cfg = look.cfg
    problems: list[Problem] = []
    details: list[str | Msg] = []
    data: dict = {}

    def of(used: float, whole: float) -> Msg:
        """(3.2 / 7.8 GB): sizes as everywhere in the page."""
        u, w = i18n.size(used), i18n.size(whole)
        return M(f"({u['en']} / {w['en']})", f"({u['fa']} / {w['fa']})")

    def judge(key: str, en: str, fa: str, value: float | None, limit: float,
              note: str | Msg, needs: int, fix: str) -> None:
        if value is None:
            return
        words = note if isinstance(note, dict) else M(note, note)
        details.append(M(f"{en}: {value:g}% {words['en']}".strip(),
                         f"{fa}: {_n(value)}٪ {words['fa']}".strip()))
        if value < limit:
            return
        full = value >= ALMOST_FULL and key != "cpu"
        problems.append(Problem(
            key, "critical" if full else "warning", en,
            M(f"{en} is at {value:g}% (limit {limit:g}%).",
              f"{fa} به {_n(value)}٪ رسیده (حد {_n(limit)}٪)."),
            M(f"{en} {value:g}%", f"{fa} {_n(value)}٪"),
            needs=needs, fix=fix))

    cpu = look.sampler.average("cpu", 5)
    steal = look.sampler.average("steal", 5)
    stolen = steal is not None and steal >= 5
    judge("cpu", "CPU", "پردازنده", None if cpu is None else round(cpu, 1),
          cfg.health_cpu_percent,
          f"(steal {round(steal, 1):g}%)" if stolen else "", 2,
          "ps aux --sort=-%cpu | head")
    if stolen and problems and problems[-1].key == "cpu":
        # Not this server's own work: the host is short of processor time.
        s = round(steal, 1)
        problems[-1].detail = M(
            problems[-1].detail["en"] + f" Of this, {s:g}% is steal: time "
            "the host gave to other machines.",
            problems[-1].detail["fa"] + f" {_n(s)}٪ از آن steal است: وقتی "
            "که میزبان به ماشین‌های دیگر داده است.")
    mem = resources.memory()
    judge("memory", "Memory", "حافظه", mem["percent"],
          cfg.health_memory_percent,
          of(mem['used'] or 0, mem['total'] or 0), 2,
          "ps aux --sort=-%mem | head")
    for d in resources.disks():
        judge(f"disk:{d['path']}", f"Disk {d['path']}",
              f"دیسک {_ltr(d['path'])}",
              d["percent"], cfg.health_disk_percent,
              of(d['used'], d['size']), 1, WHAT_IS_BIG)
        # The days it is judged by must all be after the log had its size.
        # Not known yet, after an update: as if it had grown until now.
        key, grows = f"log_grew:{d['path']}", _log_grows_yet(look, d)
        if grows is not None:
            data[key] = look.now if grows else look.previous.get(key, look.now)
        settled = grows is None or (
            look.now - data[key] >= (resources.GREW_DAYS + 1) * 86400)
        if settled and (d["percent"] or 0) < cfg.health_disk_percent:
            problems += _fills_up(look, d)
    ct = resources.conntrack()
    if ct:
        judge("conntrack", "Connection table", "جدول اتصال‌ها (conntrack)",
              ct["percent"], cfg.health_conntrack_percent,
              M(f"({ct['count']} / {ct['max']})",
                f"({i18n.fa(ct['count'])} / {i18n.fa(ct['max'])})"), 2,
              "sysctl net.netfilter.nf_conntrack_max")
    return _judged(problems, M(
        "Memory, disk and the connection table have room.",
        "حافظه، دیسک و جدول اتصال‌ها جا دارند."), details, data)


WHAT_IS_BIG = "du -xh --max-depth=2 /var/log | sort -h | tail"
# Said so many days before a disk is full; and once said, until it is so many
# more, so that it does not come and go.
FULL_SOON, FULL_LATER = 14, 17


def _fills_up(look: Look, d: dict) -> list[Problem]:
    """Not over its limit yet, but it will be full soon."""
    store, field = look.sampler.store, ("disk_root" if d["path"] == "/"
                                        else "disk_log")
    got = resources.full_in(store, field, look.now)
    key = f"fills:{d['path']}"
    said = any(p["key"] == key for p in look.standing)
    if (not got or got[0] > (FULL_LATER if said else FULL_SOON)
            or resources.rotated_weekly(store, field, look.now, got[0],
                                        said)):
        return []
    days, rate = max(1, round(got[0])), f"{got[1]:.1f}"
    s = "" if days == 1 else "s"
    path = _ltr(d["path"])
    return [Problem(
        key, "warning", f"Disk {d['path']}",
        M(f"Disk {d['path']} will be full in about {days} day{s} if it goes "
          f"on growing as in the last {resources.GREW_DAYS} days ({rate}% a "
          "day or more).",
          f"اگر دیسک {path} مثل {i18n.fa(resources.GREW_DAYS)} روز گذشته رشد "
          f"کند (روزی {i18n.fa(rate)}٪ یا بیشتر)، حدود {i18n.fa(days)} روز "
          "دیگر پر می‌شود."),
        M(f"Disk {d['path']} full in about {days} day{s}",
          f"دیسک {path} حدود {i18n.fa(days)} روز دیگر پر می‌شود"),
        fix=WHAT_IS_BIG)]


def _log_grows_yet(look: Look, d: dict) -> bool | None:
    """The activity log grows until it has the days it is meant to keep, and
    then no more. While it does, on this disk, and there is room for all of
    it, its growth says nothing of the end. None: it is not on this disk, or
    does not fit on it, and then its growth is what counts."""
    cfg = look.cfg
    if not cfg.activity_enabled:
        return None
    from .activity import overview
    try:
        if os.stat(cfg.activity_dir).st_dev != d["device"]:
            return None
        h = overview.header(cfg, look.now)
    except OSError:
        return None
    settled = h["plan"]["steady_bytes"]
    if settled is None:                 # before its first whole day
        return True
    more = settled - h["disk"]["used"]
    # `settled` counts today as a whole day, and each day begins empty.
    if more <= max(0.05 * settled, 1.1 * h["rate"]["hot"]):
        return False
    return True if d["used"] + more < 0.95 * d["size"] else None


SELF_CPU, SELF_MEM = 30, 70             # percent of what systemd allows it


def dashboard(look: Look) -> Result:
    """Is the dashboard itself a burden?"""
    s, limits = look.sampler, look.sampler.limits
    if not s.recent:
        return skipped("The first sample is taken a minute after the start.",
                       "اولین نمونه یک دقیقه بعد از شروع گرفته می‌شود.")
    if not limits.get("cpu_quota") and not limits.get("mem_max"):
        return skipped("It has no limits here: it does not run as the systemd "
                       "service.", "اینجا محدودیتی ندارد: به‌شکل سرویس systemd "
                       "اجرا نشده است.")
    row = s.recent[-1]
    cpu, mem = row["self_cpu"] or 0, row["self_mem_held"] or 0
    problems = []
    if limits.get("cpu_quota") and s.over("self_cpu", SELF_CPU):
        problems.append(Problem(
            "cpu", "warning", "dashboard",
            M(f"The dashboard used more than {SELF_CPU}% of its CPU quota for "
              f"10 minutes (now {cpu:g}%).",
              f"داشبورد ۱۰ دقیقه بیش از {i18n.fa(SELF_CPU)}٪ سهم پردازنده‌اش را "
              f"مصرف کرده (حالا {_n(cpu)}٪)."),
            M(f"CPU {cpu:g}%", f"پردازنده {_n(cpu)}٪"),
            fix="ps aux --sort=-%cpu | head"))
    if limits.get("mem_max") and s.over("self_mem_held", SELF_MEM):
        problems.append(Problem(
            "memory", "warning", "dashboard",
            M(f"The dashboard held more than {SELF_MEM}% of its memory limit "
              f"for 10 minutes (now {mem:g}%).",
              f"داشبورد ۱۰ دقیقه بیش از {i18n.fa(SELF_MEM)}٪ سقف حافظه‌اش را "
              f"نگه داشته (حالا {_n(mem)}٪)."),
            M(f"memory {mem:g}%", f"حافظه {_n(mem)}٪"),
            fix="systemctl status smartdns-dashboard --no-pager"))
    used = row["self_mem"] or 0
    return _judged(problems, M(
        "It stays within its limits.", "زیر سقف‌هایش است."), [
        M(f"CPU: {cpu:g}% of its quota", f"پردازنده: {_n(cpu)}٪ سهمش"),
        M(f"Memory: {used:g}% of its limit; {mem:g}% without the copies of "
          "files that the kernel can drop",
          f"حافظه: {_n(used)}٪ سقفش؛ {_n(mem)}٪ بدون کپی فایل‌ها که کرنل "
          "می‌تواند رهایشان کند")])


# -- sniproxy's error logs ---------------------------------------------

ERROR_KINDS = (
    ("harmless", re.compile(r"waitpid.*No child processes")),
    ("no_name", re.compile(r"did not include a hostname")),
    ("origin", re.compile(r"\(server\).*(refused|timed out)", re.I)),
    ("client", re.compile(r"\(client\).*reset", re.I)),
)
ERROR_WORDS = {
    "origin": M("destination refused or timed out (the destination or the "
                "tunnel)", "مقصد رد کرد یا جواب نداد (مشکل از مقصد یا تونل)"),
    "client": M("client hung up (normal on a busy server)",
                "کلاینت قطع کرد (روی سرور شلوغ عادی است)"),
    "no_name": M("client sent no name (some consoles do)",
                 "کلاینت اسمی نفرستاد (بعضی کنسول‌ها این‌طورند)"),
    "other": M("something else", "چیز دیگر"),
}


# At the start of a line of sniproxy's own log.
_STAMP = re.compile(r"^\S*\d[\d:. TZ+-]*(?:\S+\[\d+\]:)?\s*")
KINDS_KEPT = 50


def error_kind(line: str, source: str = "") -> dict:
    kind = next((kind for kind, rx in ERROR_KINDS if rx.search(line)), "other")
    if kind != "other":
        return {"kind": kind}
    # What is quoted came from a client, like the addresses.
    what = re.sub(r"\"[^\"]*\"|'[^']*'|\[?[0-9a-f]*:[0-9a-f:.]*:[0-9a-f:.]*\]?",
                  "*", _STAMP.sub("", line.strip(), count=1), flags=re.I)
    return {"kind": kind,
            "what": re.sub(r"\*(?:[*:]*\*)", "*", alike(what))[:120]}


def error_log_path(conf: str) -> str | None:
    """The file in sniproxy's `error_log { filename ... }`. None if the config
    cannot be read, "" if it names no file."""
    try:
        with open(conf, encoding="utf-8", errors="replace") as fh:
            text = re.sub(r"#.*", "", fh.read())
    except OSError:
        return None
    block = re.search(r"\berror_log\s*\{([^}]*)\}", text)
    name = re.search(r"\bfilename\s+(\S+)", block[1]) if block else None
    return name[1].strip("\"'") if name else ""


class ErrorCounter:
    """Follows the error logs. Each line is read once, when it is new."""

    WINDOW_S = 300

    def __init__(self):
        self._tails: dict[str, Tailer] = {}
        self._until: dict[str, float] = {}
        self._parts: dict[str, list[tuple[float, float, Counter]]] = {}
        # What is behind "something else", of the same parts.
        self._others: dict[str, list[tuple[float, Counter]]] = {}

    def count(self, path: str, now: float) -> tuple[Counter, float] | None:
        """What was logged in about the last five minutes, and in how many
        seconds exactly. None the first time: counting starts there."""
        tail = self._tails.setdefault(path, Tailer(path, parse=error_kind))
        since = self._until.get(path)
        new = tail.read_new()
        found = Counter(r["kind"] for r in new)
        if tail.error:
            raise OSError(tail.error)
        self._until[path] = now
        if since is None or now <= since:
            return None
        # The last one always, and those that reach into the window.
        parts = [p for p in self._parts.get(path, ())
                 if p[1] > now - self.WINDOW_S] + [(since, now, found)]
        self._parts[path] = parts
        others = Counter(r["what"] for r in new if r.get("what"))
        self._others[path] = [
            o for o in self._others.get(path, ()) if o[0] >= parts[0][1]
        ] + [(now, Counter(dict(others.most_common(KINDS_KEPT))))]
        return (sum((c for _, _, c in parts), Counter()), now - parts[0][0])

    def others(self, path: str, most: int = 3) -> list[tuple[str, int]]:
        """The most frequent kinds behind "something else" in what count()
        has just told, without any address or name."""
        return sum((c for _, c in self._others.get(path, ())),
                   Counter()).most_common(most)


def sniproxy_errors(look: Look) -> Result:
    cfg = look.cfg
    details: list[str | Msg] = []
    problems: list[Problem] = []
    logs, counted, total = 0, 0, 0
    for unit, conf in (("sniproxy", cfg.sniproxy_conf),
                       ("sniproxy-extra", cfg.sniproxy_extra_conf)):
        path = error_log_path(conf)
        if path is None:
            continue                        # this server has no such instance
        if not path:
            details.append(M(f"{unit}: {conf} names no error_log file.",
                             f"{unit}: در {_ltr(conf)} فایلی برای error_log نیست."))
            continue
        logs += 1
        try:
            got = look.errors.count(path, look.now)
        except OSError as exc:
            problems.append(Problem(
                f"log:{unit}", "warning", unit,
                M(f"The error log of {unit} cannot be read: {exc}.",
                  f"لاگ خطای {unit} خوانده نمی‌شود: {exc}."),
                M(f"the log of {unit} is unreadable",
                  f"لاگ {unit} خوانده نمی‌شود"), needs=2,
                fix=f"ls -l {path}"))
            continue
        if got is None:
            continue
        counted += 1
        kinds, secs = got
        total += kinds["origin"]
        mins = max(1, round(secs / 60))
        for kind, word in ERROR_WORDS.items():
            if kinds[kind]:
                details.append(M(
                    f"{unit}: {kinds[kind]} in {mins} min: {word['en']}",
                    f"{unit}: {i18n.fa(kinds[kind])} در {i18n.fa(mins)} دقیقه: "
                    f"{word['fa']}"))
        details += [f"{unit}: {n}x {what}"
                    for what, n in look.errors.others(path)]
        if kinds["origin"] * 300 / secs >= cfg.health_sniproxy_errors:
            problems.append(Problem(
                f"origin:{unit}", "warning", unit,
                M(f"{unit}: {kinds['origin']} connections to destinations "
                  f"were refused or timed out in {mins} minutes. The "
                  "destination or the tunnel has a problem.",
                  f"{unit}: در {i18n.fa(mins)} دقیقه {i18n.fa(kinds['origin'])} "
                  "اتصال به مقصدها رد شد یا جواب نگرفت. مقصد یا تونل مشکل "
                  "دارد."),
                M(f"{kinds['origin']} at {unit}",
                  f"{i18n.fa(kinds['origin'])} تا در {unit}"), needs=2,
                fix=f"tail -n 2000 {path} | grep '(server)' | tail -20"))
    if not problems and not logs:
        return Result(M("There is no sniproxy error log on this server.",
                        "روی این سرور لاگ خطای sniproxy نیست."),
                      details=details, level="idle")
    if not problems and not counted:
        return skipped("Counting starts now; the first result comes with the "
                       "next run.", "شمارش از حالا شروع شد؛ نتیجهٔ اول با اجرای "
                       "بعدی می‌آید.")
    return _judged(problems, M(
        f"{total} destination errors in the last minutes, below the limit.",
        f"{i18n.fa(total)} خطای مقصد در چند دقیقهٔ گذشته، کمتر از حد."),
        details)


# ----------------------------------------------------------------------
# every ten minutes
# ----------------------------------------------------------------------

def relay(look: Look) -> Result:
    """`setup-udp-relay.sh --check`. Without that argument it would apply all
    the rules again, and without its two lists it would first create them,
    which triggers an apply as well. So neither ever happens here."""
    cfg = look.cfg
    script = shutil.which(cfg.relay_script)
    if script is None:
        return skipped(f"{cfg.relay_script} is not installed here.",
                       f"{cfg.relay_script} اینجا نصب نیست.")
    lists = [cfg.relay_list, cfg.direct_list]
    missing = [p for p in lists if not os.path.isfile(p)]

    def wrong(what: Msg, short: Msg, details: list | None = None,
              key: str = "wrong", needs: int = 2, fix: str = "") -> Result:
        return _judged([Problem(key, "warning", "relay", what, short, needs,
                                fix or reapply(cfg))], what, details)
    if missing:
        return wrong(M(
            f"Not run, because of missing files: {', '.join(missing)}. The "
            "script would create them, and with that apply rules.",
            "اجرا نشد چون این فایل‌ها نیستند: "
            f"{'، '.join(map(_ltr, missing))}. اسکریپت "
            "آن‌ها را می‌ساخت و با این کار قانون‌ها اعمال می‌شدند."),
            M("not run, files are missing", "اجرا نشد، فایل‌ها نیستند"),
            key="lists", needs=1, fix=f"ls -l {' '.join(lists)}")
    try:
        proc = look.run([script, "--check"], capture_output=True, text=True,
                        timeout=RELAY_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return wrong(M(
            f"The check did not finish within {RELAY_TIMEOUT_S} seconds.",
            f"بررسی در {i18n.fa(RELAY_TIMEOUT_S)} ثانیه تمام نشد."),
            M("the check did not finish", "بررسی تمام نشد"))
    except OSError as exc:
        return _failed(cfg.relay_script, str(exc))
    # It always prints this one, as a reminder about the router.
    lines = [line.strip() for line in proc.stdout.splitlines()
             if line.strip() and not re.match(r"\s*mikrotik\s*=", line, re.I)]
    if proc.returncode == 0 and lines[-1:] == ["OK"]:
        return Result(M("All relay and direct rules are in place.",
                        "همهٔ قانون‌های relay و direct سر جایشان هستند."))
    bad = [line for line in lines if re.search(r"\b(WRONG|MISSING)\b", line)]
    if bad:
        return wrong(M(f"{len(bad)} rule(s) are wrong or missing.",
                       f"{i18n.fa(len(bad))} قانون اشتباه است یا نیست."),
                     M(f"{len(bad)} wrong or missing",
                       f"{i18n.fa(len(bad))} مورد اشتباه یا ناموجود"),
                     bad[:20])
    return wrong(M(
        f"The check ended without OK (exit code {proc.returncode}).",
        f"بررسی بدون OK تمام شد (کد خروج {i18n.fa(proc.returncode)})."),
        M("ended without OK", "بدون OK تمام شد"),
        [*lines, *(proc.stderr or "").splitlines()][-5:])


# ----------------------------------------------------------------------
# every hour
# ----------------------------------------------------------------------

def timers(look: Look) -> Result:
    text, why = _ask(look, ["systemctl", "list-unit-files", "--type=timer",
                            "--no-legend", "--no-pager", "--plain"])
    if why:
        return why
    units = {line.split()[0] for line in text.splitlines() if line.strip()}
    units = sorted({u for u in units if OUR_TIMERS.search(u) and "@." not in u}
                   | {PROVIDER + ".timer"})
    shown = sysinfo.show_units(units, ("LoadState", "UnitFileState",
                                       "ActiveState"), look.run)
    if None in shown:
        return _failed("systemctl")
    allowed = {t.removesuffix(".timer") for t in look.cfg.health_allowed_timers}
    problems: list[Problem] = []
    on: list[str] = []
    for unit, p in zip(units, shown, strict=True):
        name = unit.removesuffix(".timer")
        if (p.get("ActiveState") not in ("active", "activating")
                and not p.get("UnitFileState", "").startswith("enabled")):
            continue
        on.append(name)
        if name == PROVIDER:
            problems.insert(0, Problem(
                name, "critical", unit,
                M(f"{unit} is on. It keeps restarting unbound, and dnsdist "
                  "with it: each time DNS is gone for most of a minute.",
                  f"تایمر {unit} روشن است. مدام unbound و همراهش dnsdist را "
                  "ری‌استارت می‌کند و هر بار نزدیک یک دقیقه DNS قطع می‌شود."),
                M(f"{name} is on", f"{name} روشن است"),
                fix=f"systemctl disable --now {unit}"))
        elif name not in allowed:
            problems.append(Problem(
                name, "warning", unit,
                M(f"{unit} is on, but it is not one of the allowed timers.",
                  f"تایمر {unit} روشن است ولی جزو تایمرهای مجاز نیست."),
                M(f"{name} is on", f"{name} روشن است"),
                fix=f"systemctl cat {unit}; systemctl disable --now {unit}"))
    return _judged(problems, M("Only allowed timers are on.",
                               "فقط تایمرهای مجاز روشن‌اند."),
                   [M(f"on: {', '.join(on) or 'none'}",
                      f"روشن: {'، '.join(on) or 'هیچ'}")])


# How unbound's own config is found. unbound.conf sits next to the folder of
# its parts, and only what it includes counts, as for unbound itself.
UNBOUND_MAIN = "unbound.conf"
UNBOUND_OPTIONS = ("serve-expired-client-timeout",)
_KEY = re.compile(r"[a-z][a-z0-9-]*:")
_TOKEN = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')


def _unbound_lines(raw: str) -> list[str]:
    """The words of one line, without its comment. `192.0.2.1@853#name` is
    one value: only a # at the start of a word begins a comment."""
    out = []
    for tok in _TOKEN.findall(raw):
        if tok.startswith("#"):
            break
        out.append(tok)
    return out


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def unbound_files(cfg: Config) -> dict:
    """The config files unbound reads, in its order, and the folders whose
    *.conf it takes: `include:` and `include-toplevel:` are followed from
    unbound.conf, as unbound does. Without an unbound.conf next to the folder
    of parts, every *.conf there is read. Only *.conf, never a .bak."""
    folder = cfg.unbound_dir.rstrip("/") or "/"
    main = os.path.join(os.path.dirname(folder), UNBOUND_MAIN)
    out: dict = {"files": [], "dirs": [], "skipped": [], "lines": [],
                 "base": os.path.dirname(main)}
    if not os.path.isfile(main):
        if not os.path.isdir(folder):
            raise FileNotFoundError(folder)
        # As `include:` puts them, in the middle of `server:`.
        out["dirs"].append(folder)
        for name in sorted(os.listdir(folder)):
            if name.endswith(".conf"):
                out["lines"].append(("<section>", "server"))
                _read_unbound(os.path.join(folder, name), out, 1)
        return out
    out["lines"].append(("<section>", ""))
    _read_unbound(main, out, 0)
    return out


def _read_unbound(path: str, out: dict, depth: int) -> None:
    """Put the lines of a file, and of what it includes in their place, into
    out["lines"]. A file that cannot be read is noted, not fatal."""
    if depth > 8 or path in out["files"]:
        return
    if not path.endswith(".conf"):
        out["skipped"].append(path)
        return
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        out["skipped"].append(f"{path}: {exc.strerror or exc}")
        return
    out["files"].append(path)
    for raw in text.splitlines():
        words = _unbound_lines(raw)
        i = 0
        while i < len(words):
            word = words[i]
            if not _KEY.fullmatch(word):
                i += 1
                continue
            key = word[:-1]
            value = ""
            if i + 1 < len(words) and not _KEY.fullmatch(words[i + 1]):
                value, i = _unquote(words[i + 1]), i + 1
            i += 1
            if key in ("include", "include-toplevel") and value:
                pattern = os.path.join(out["base"], value)
                wild = any(c in pattern for c in "*?[")
                if wild:
                    out["dirs"].append(os.path.dirname(pattern))
                for name in sorted(glob.glob(pattern)) if wild else [pattern]:
                    if key == "include-toplevel":
                        out["lines"].append(("<section>", ""))
                    _read_unbound(name, out, depth + 1)
                if key == "include-toplevel":
                    out["lines"].append(("<section>", ""))
                continue
            out["lines"].append((key, value))


def parse_unbound(lines: list[tuple[str, str]]) -> dict:
    """Forwarders per zone and the server's options, from the lines that
    unbound_files() collected. A zone written twice counts once, the first
    time, as in unbound."""
    zones: dict[str, dict] = {}
    options: dict[str, str] = {}
    section, zone = "", None

    def done() -> None:
        if zone and zone["name"] and zone["name"] not in zones:
            zones[zone["name"]] = zone

    for key, value in lines:
        if key == "<section>" or not value and key not in (
                "name", "forward-addr", "forward-host"):
            done()
            section = value if key == "<section>" else key
            zone = ({"name": "", "addrs": set(), "hosts": set()}
                    if section == "forward-zone" else None)
            continue
        if section == "server":
            options[key] = value
        elif zone is not None and key == "name":
            zone["name"] = value.rstrip(".") or "."
        elif zone is not None and key == "forward-addr":
            zone["addrs"].add(re.split(r"[@#]", value)[0])
        elif zone is not None and key == "forward-host":
            zone["hosts"].add(re.split(r"[@#]", value)[0].rstrip("."))
    done()
    return {"zones": zones, "options": options}


def unbound_live(look: Look) -> dict | None:
    """What unbound itself uses now, through its remote control. None if it
    does not answer (not installed, or remote-control is off)."""
    if shutil.which("unbound-control") is None:
        return None
    options = {}
    for name in UNBOUND_OPTIONS:
        text, why = _ask(look, ["unbound-control", "get_option", name],
                         timeout=5)
        value = text.strip()
        if why or not value or value.startswith("error"):
            return None
        options[name] = value
    text, why = _ask(look, ["unbound-control", "list_forwards"], timeout=5)
    if why or text.startswith("error"):
        return None
    zones: dict[str, dict] = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) < 3 or words[2] != "forward":
            continue
        name = words[0].rstrip(".") or "."
        zone = zones.setdefault(name, {"name": name, "addrs": set(),
                                       "hosts": set()})
        rest = words[3:]
        for i, word in enumerate(rest):
            if word.startswith("+") or word == "port" or (
                    i and rest[i - 1] == "port"):
                continue
            addr = re.split(r"[@#]", word)[0]
            try:
                ipaddress.ip_address(addr)
                zone["addrs"].add(addr)
            except ValueError:
                zone["hosts"].add(addr.rstrip("."))
    return {"zones": zones, "options": options}


def _zone(name: str) -> Msg:
    """A forward-zone in words. The one for everything is called ".", which
    in a sentence looks like a name that was forgotten."""
    return (M("all names (the root zone)", "همهٔ اسم‌ها (zone ریشه)")
            if name == "." else M(name, _ltr(name)))


def unbound_config(look: Look) -> Result:
    """What unbound uses, asked of unbound itself (`get_option`,
    `list_forwards`: both only read). Its files are read for the two that
    must, or must not, be there, and for everything when it cannot be asked."""
    cfg = look.cfg
    live = unbound_live(look)
    if live is None and look.previous.get("live"):
        # It did the last time, and the files need not say the same: a busy
        # machine gets a second chance. Twice is an answer.
        live = unbound_live(look)
    try:
        read = unbound_files(cfg)
    except FileNotFoundError:
        if live is None:
            return skipped(f"There is no {cfg.unbound_dir} on this server.",
                           f"روی این سرور {_ltr(cfg.unbound_dir)} نیست.")
        read = {"files": [], "dirs": [], "skipped": [], "lines": []}
    except OSError as exc:
        return _failed(cfg.unbound_dir, str(exc))
    got = live or parse_unbound(read["lines"])
    names = {os.path.basename(f) for f in read["files"]}
    watch = {"files": read["files"], "dirs": sorted(set(read["dirs"]))}
    problems: list[Problem] = []

    def add(key: str, short: Msg, en: str, fa: str,
            fix: str = "dns-harden.sh") -> None:
        problems.append(Problem(key, "warning", "unbound", M(en, fa), short,
                                fix=fix))

    zones = got["zones"]
    root = zones.get(".", {"addrs": set(), "hosts": set()})
    want = set(cfg.health_forwarders)
    if not root["addrs"] and not root["hosts"] and want:
        add("forwarders", M("no forwarders", "بدون forwarder"),
            "unbound has no forwarders for all names. Expected: "
            f"{', '.join(sorted(want))}.",
            "در unbound برای همهٔ اسم‌ها هیچ forwarderی نیست. باید این‌ها "
            f"باشند: {'، '.join(sorted(want))}.")
    elif root["addrs"] != want:
        now = sorted(root["addrs"]) + sorted(root["hosts"])
        add("forwarders", M("other forwarders", "forwarderهای دیگر"),
            f"unbound forwards to {', '.join(now)}. Expected: "
            f"{', '.join(sorted(want)) or 'no forwarders'}.",
            f"unbound به {'، '.join(now)} می‌فرستد. باید این‌ها باشند: "
            f"{'، '.join(sorted(want)) or 'بدون forwarder'}.")
    google = [_zone(z) for z, a in sorted(zones.items())
              if a["addrs"] & GOOGLE_DNS]
    if google and not want & GOOGLE_DNS:
        add("google", M("Google DNS", "DNS گوگل"),
            "Google DNS is used for: "
            f"{', '.join(z['en'] for z in google)}.",
            "از DNS گوگل استفاده می‌شود برای: "
            f"{'، '.join(z['fa'] for z in google)}.")
    if read["files"] and cfg.health_quad9_file and (
            cfg.health_quad9_file not in names):
        add("quad9", M("no Quad9 file", "بدون فایل Quad9"),
            f"{cfg.health_quad9_file} is missing: Sony and Akamai "
            "names do not go to Quad9.",
            f"فایل {_ltr(cfg.health_quad9_file)} نیست: اسم‌های سونی و Akamai "
            "به Quad9 نمی‌روند.")
    if PROVIDER_CONF in names:
        where = next(f for f in read["files"]
                     if os.path.basename(f) == PROVIDER_CONF)
        add("provider", M("provider file", "فایل provider"),
            f"{PROVIDER_CONF} is there. It belongs to {PROVIDER}, "
            "which must not run.", f"فایل {_ltr(PROVIDER_CONF)} هست. مال "
            f"{PROVIDER} است که نباید اجرا شود.",
            f"mv {where} /root/; unbound-control reload; {reapply(cfg)}")
    timeout = got["options"].get("serve-expired-client-timeout")
    if timeout != str(cfg.health_expired_client_timeout):
        want_ms = cfg.health_expired_client_timeout
        short = M("client timeout", "client timeout")
        if live:
            add("timeout", short,
                f"unbound uses serve-expired-client-timeout {timeout}. "
                f"Expected: {want_ms}.",
                f"unbound گزینهٔ serve-expired-client-timeout را "
                f"{i18n.fa(timeout)} گذاشته است. باید {i18n.fa(want_ms)} "
                "باشد.")
        else:
            add("timeout", short,
                "serve-expired-client-timeout is "
                f"{timeout or 'not set (unbound default)'}. "
                f"Expected: {want_ms}.",
                "گزینهٔ serve-expired-client-timeout "
                + (f"برابر {i18n.fa(timeout)} است." if timeout
                   else "تنظیم نشده است (پیش‌فرض unbound).")
                + f" باید {i18n.fa(want_ms)} باشد.")
    how = (M("Asked unbound itself (unbound-control).",
             "از خود unbound پرسیده شد (unbound-control).") if live else
           M("Read from the files: unbound-control did not answer.",
             "از فایل‌ها خوانده شد: unbound-control جواب نداد."))
    shown = [M(f"{_zone(z)['en']}: "
               f"{', '.join(sorted(a['addrs']) + sorted(a['hosts'])) or 'nothing'}",
               f"{_zone(z)['fa']}: "
               f"{'، '.join(sorted(a['addrs']) + sorted(a['hosts'])) or 'هیچ'}")
             for z, a in sorted(zones.items())][:12]
    files = [", ".join(read["files"])] if read["files"] else []
    skipped_ = [M(f"not read: {', '.join(read['skipped'])}",
                  f"خوانده نشد: {_ltr(', '.join(read['skipped']))}")
                ] if read["skipped"] else []
    return _judged(problems, M(
        "The forwarders, files and timeout are the expected ones.",
        "forwarderها، فایل‌ها و timeout همان‌هایی هستند که باید."),
        [how] + shown + files + skipped_,
        data={"watch": watch, "stamp": unbound_stamp(watch),
              "live": live is not None})


def unbound_changed(previous: dict) -> bool:
    """Has a file or folder of unbound's config changed since the check last
    looked? One stat each, so it can be asked every few seconds."""
    watch = previous.get("watch") or {}
    seen = previous.get("stamp")
    return seen is not None and seen != unbound_stamp(watch)


def unbound_stamp(watch: dict) -> list:
    """The mtime and size of each file, and the mtime of each folder whose
    *.conf are read: a file that is added changes its folder."""
    out = []
    for path in [*watch.get("files", ()), *watch.get("dirs", ())]:
        try:
            st = os.stat(path)
            out.append([path, st.st_mtime_ns, st.st_size])
        except OSError:
            out.append([path, None, None])
    return out


# The counters are compared over about so long, whatever the interval is: on a
# quiet server a few minutes are a handful of queries.
COMPARED_S = 600


def _counters(text: str, now: float) -> dict | None:
    """What of `stats_noreset` is compared. `up`: since when unbound runs."""
    total = dict(re.findall(r"^(?:total\.)?([\w.]+)=([\d.]+)$", text, re.M))
    if "num.cachemiss" not in total:
        return None

    def count(key: str) -> int:
        return int(float(total.get(key, 0)))
    return {"at": now, "up": float(total.get("time.up", 0)),
            "queries": count("num.queries"),
            "exceeded": count("requestlist.exceeded"),
            # unbound 1.23 and later count these on their own.
            "own": {k: count(k) for k in ("num.queries_discard_timeout",
                                          "num.queries_wait_limit")
                    if k in total},
            "cachemiss": count("num.cachemiss"),
            "users": count("requestlist.current.user"),
            "all": count("requestlist.current.all"),
            "wait": float(total.get("recursion.time.avg", 0))}


def same_run(old: dict, new: dict) -> bool:
    """Has unbound been running since, with the same counters? They start
    again with it, and with its config read again."""
    try:
        return (new["at"] > old["at"]
                and new["queries"] >= old["queries"]
                and new["exceeded"] >= old["exceeded"]
                and (not new["up"]
                     or new["up"] + 5 >= new["at"] - old["at"]))
    except (KeyError, TypeError):           # of another version
        return False


def _share(old: dict, new: dict) -> float:
    """Of the queries between two looks, how many percent of the answers
    were late or dropped."""
    queries = new["queries"] - old["queries"]
    return min(100.0, 100 * (new["exceeded"] - old["exceeded"]) / queries
               ) if queries else 0.0


def _capacity(look: Look) -> int | None:
    """How many queries of clients may wait in unbound at once, over all its
    threads. None: it did not say."""
    got = []
    for option in ("num-queries-per-thread", "num-threads"):
        text, why = _ask(look, ["unbound-control", "get_option", option])
        if why or not re.fullmatch(r"\d+", text.strip()):
            return None
        got.append(max(1, int(text)))
    return got[0] * got[1]


def unbound_stats(look: Look) -> Result:
    """`stats_noreset`, never `stats`: that one sets the counters to zero.

    Two different things: answers that came too late or not at all, from what
    was counted in the last ten minutes, and how full the queue is now. What
    counts for the limit of the queue is requestlist.current.user; .all also
    has unbound's own questions, which take no place in it."""
    if shutil.which("unbound-control") is None:
        return skipped("unbound is not installed here.",
                       "unbound اینجا نصب نیست.")
    cfg = look.cfg
    text, why = _ask(look, ["unbound-control", "stats_noreset"])
    if why:
        why.data = look.previous
        return why
    now = _counters(text, look.now)
    if now is None:
        return _failed("unbound-control", text, data=look.previous)
    looks = [x for x in look.previous.get("looks") or ()
             if same_run(x, now)]
    # The newest that is old enough. After a break it may be very old: then
    # nothing is known of these ten minutes.
    old_enough = [x for x in looks
                  if COMPARED_S * 0.9 <= now["at"] - x["at"]
                  <= max(2 * COMPARED_S, 150 * cfg.health_fast_minutes)]
    base = old_enough[-1] if old_enough else None
    # Two looks five minutes apart share five of their ten minutes: a short
    # burst in those would be found by both. So it has to go on, too.
    lately = next((x for x in reversed(looks)
                   if now["at"] - x["at"] >= COMPARED_S / 4), base)
    kept = [x for x in looks if base is None or x["at"] >= base["at"]]
    data = {"looks": [*kept[-60:], now]}

    problems: list[Problem] = []
    if base:
        queries = now["queries"] - base["queries"]
        late = now["exceeded"] - base["exceeded"]
        mins = max(1, round((now["at"] - base["at"]) / 60))
        percent = _share(base, now)
        share = f"{percent:.2f}".rstrip("0").rstrip(".")
        said = M(f"{share}% of the answers late or dropped",
                 f"{_n_str(share)}٪ جواب‌ها دیر یا رها شده")
        counted = [M(
            f"requestlist.exceeded: {late} more in {mins} minutes, of "
            f"{queries} queries",
            f"{i18n.ltr('requestlist.exceeded')}: {i18n.fa(late)} تا بیشتر در "
            f"{i18n.fa(mins)} دقیقه، از {i18n.fa(queries)} پرس‌وجو")]
        counted += [M(
            f"{k}: {n - base['own'].get(k, n)} more in {mins} minutes",
            f"{i18n.ltr(k)}: {i18n.fa(n - base['own'].get(k, n))} تا بیشتر در "
            f"{i18n.fa(mins)} دقیقه") for k, n in now["own"].items()]
        if (percent > cfg.health_unbound_late_percent
                and late >= cfg.health_unbound_late_min
                and _share(lately, now) > cfg.health_unbound_late_percent):
            problems.append(Problem(
                "late", "warning", "unbound",
                M(f"unbound counted {late} late or dropped answers in the "
                  f"last {mins} minutes, {share}% of {queries} queries. "
                  + ("Those that came too late are counted on their own "
                     "here, see the details of this check."
                     if now["own"] else
                     "Depending on its version, unbound also counts answers "
                     "here that came later than discard-timeout: the queue "
                     "need not have been full."),
                  f"unbound در {i18n.fa(mins)} دقیقهٔ گذشته {i18n.fa(late)} جواب "
                  f"دیر یا رهاشده شمرده، {_n_str(share)}٪ از "
                  f"{i18n.fa(queries)} پرس‌وجو. "
                  + ("آن‌هایی که دیر رسیده‌اند اینجا جدا شمرده می‌شوند؛ جزئیات "
                     "همین بررسی را ببین." if now["own"] else
                     "بسته به نسخه، unbound جواب‌هایی را هم که دیرتر از "
                     "discard-timeout رسیده‌اند همین‌جا می‌شمارد: لازم نیست صف پر "
                     "بوده باشد.")),
                M(f"{share}% late or dropped",
                  f"{_n_str(share)}٪ دیر یا رهاشده"),
                needs=2,
                fix="unbound-control stats_noreset | grep -E "
                    "'requestlist|recursion|discard|wait_limit'"))
    else:
        said = M("the share of late answers is known after two looks 10 "
                 "minutes apart", "سهم جواب‌های دیر بعد از دو بررسی با فاصلهٔ ۱۰ "
                 "دقیقه معلوم می‌شود")
        counted = [M(f"requestlist.exceeded = {now['exceeded']} since unbound "
                     "started",
                     f"{i18n.ltr('requestlist.exceeded')} = "
                     f"{i18n.fa(now['exceeded'])} از شروع unbound")]

    capacity, users = _capacity(look), now["users"]
    if capacity is None:
        queue = M(f"{users} queries wait", f"{i18n.fa(users)} پرس‌وجو منتظر است")
        counted.append(M("capacity of the queue: not known, unbound-control "
                         "get_option did not say",
                         "ظرفیت صف: معلوم نیست، unbound-control get_option "
                         "نگفت"))
    else:
        queue = M(f"{users} of {capacity} places in the queue are taken",
                  f"{i18n.fa(users)} جا از {i18n.fa(capacity)} جای صف پر است")
        full = 100 * users / capacity
        if full > cfg.health_unbound_queue_percent:
            problems.append(Problem(
                "queue", "warning", "unbound",
                M(f"The queue of unbound is filling up: {users} of "
                  f"{capacity} places are taken ({full:.0f}%). When it is "
                  "full, unbound refuses new names.",
                  f"صف unbound دارد پر می‌شود: {i18n.fa(users)} جا از "
                  f"{i18n.fa(capacity)} جا پر است ({i18n.fa(f'{full:.0f}')}٪). "
                  "وقتی پر شود، unbound اسم‌های تازه را قبول نمی‌کند."),
                M(f"queue {full:.0f}% full",
                  f"صف {i18n.fa(f'{full:.0f}')}٪ پر"),
                fix="unbound-control stats_noreset | grep requestlist"))
    ms = f"{now['wait'] * 1000:.0f}"
    return _judged(problems, M(
        f"{said['en'][0].upper()}{said['en'][1:]}; {queue['en']}; a new name "
        f"takes {ms} ms on average.",
        f"{said['fa']}؛ {queue['fa']}؛ یک اسم تازه به‌طور میانگین {i18n.fa(ms)} "
        "میلی‌ثانیه طول می‌کشد."),
        [*counted,
         M(f"in the queue now: {now['all']}, with unbound's own questions",
           f"الان در صف: {i18n.fa(now['all'])}، با پرسش‌های خود unbound"),
         M(f"cachemiss = {now['cachemiss']} of {now['queries']} queries",
           f"cachemiss = {i18n.fa(now['cachemiss'])} از "
           f"{i18n.fa(now['queries'])} پرس‌وجو"),
         f"recursion.time.avg = {now['wait']:.3f} s"], data)


def _address(look: Look, urls: tuple[str, ...]) -> str | Result | None:
    """The address they tell; None: none of them answered; a Result: curl
    could not even be started, so that is not known. One that did not end in
    time got no answer: with dead name servers it may outlast its own limit."""
    not_run = None
    asked = False
    for url in urls:
        text, why = _ask(look, ["curl", "-q", "-4", "-s", "-m", "8",
                              "--max-filesize", "1000", url], timeout=12)
        try:
            return str(ipaddress.IPv4Address(text.strip()))
        except ValueError:          # an error page is not an address either
            if why and why.not_run:
                not_run = why
            else:
                asked = True
    return None if asked else not_run


def exit_ips(look: Look) -> Result:
    """From which addresses does this server's traffic leave?"""
    if shutil.which("curl") is None:
        return skipped("curl is not installed here.", "curl اینجا نصب نیست.")
    words = {"public": ("public", "عمومی"), "google": ("Google", "گوگل")}
    last = {w: look.previous.get(w) for w in words}
    changed = dict(look.previous.get("changed") or {})
    back = {w: b for w, b in (look.previous.get("back") or {}).items()
            if look.now - b["to"] < CHANGE_SHOWN_S}
    found = {"public": _address(look, PUBLIC_EXIT),
             "google": _address(look, GOOGLE_EXIT)}
    if isinstance(found["public"], Result):
        found["public"].data = {**look.previous, "answered": []}
        return found["public"]
    if isinstance(found["google"], Result):
        found["google"] = None
    for which, ip in found.items():
        if not ip or not last[which] or ip == last[which]:
            continue
        new = {"from": last[which], "to": ip, "at": look.now}
        was = changed.get(which)
        if was and look.now - was["at"] < CHANGE_SHOWN_S:
            # While a change still shows: what it was before the first one.
            new["first"] = was.get("first") or was["from"]
        if new.get("first") == ip:      # as it was before: that is over
            del changed[which]
            back[which] = {"was": last[which], "ip": ip,
                           "from": min(was["at"], look.now), "to": look.now}
        else:
            changed[which] = new
            back.pop(which, None)
    see = ("curl -4 -s -m 8 https://api.ipify.org; echo; "
           "curl -4 -s -m 8 https://ifconfig.me/ip")
    problems: list[Problem] = []
    details: list[str | Msg] = [
        M(f"{en}: {found[w] or 'no answer'}"
          + (f" (last known {last[w]})" if last[w] and not found[w] else ""),
          f"{fa}: {found[w] and _ltr(found[w]) or 'بی‌جواب'}"
          + (f" (آخرین آدرس شناخته‌شده {_ltr(last[w])})"
             if last[w] and not found[w] else ""))
        for w, (en, fa) in words.items()]
    if not found["public"] and look.way_open:
        problems.append(Problem(
            "sites", "warning", "exit address",
            M("Neither of the two sites that tell the public exit address "
              "answered, and ping targets outside do. The way out is open: "
              "it is these sites, or what lies before them.",
              "هیچ‌کدام از دو سایتی که آدرس خروجی عمومی را می‌گویند جواب نداد، "
              "ولی مقصدهای پینگ بیرون جواب می‌دهند. راه بیرون باز است: اشکال "
              "از همین سایت‌هاست یا از چیزی سر راهشان."),
            M("the exit address is not known", "آدرس خروجی معلوم نیست"),
            needs=0, fix=see))
    elif not found["public"]:
        problems.append(Problem(
            "tunnel", "critical", "tunnel",
            M("Neither of the two sites that tell the public exit address "
              "answered. That points to the tunnel, which proxied "
              "connections use as well.",
              "هیچ‌کدام از دو سایتی که آدرس خروجی عمومی را می‌گویند جواب نداد. "
              "این به تونل اشاره می‌کند که اتصال‌های پروکسی‌شده هم از آن "
              "می‌روند."),
            M("no answer through the tunnel", "بی‌جواب از راه تونل"),
            fix=see))
    if not found["google"]:
        problems.append(Problem(
            "google", "warning", "Google exit",
            M("The site that tells the Google exit address did not answer.",
              "سایتی که آدرس خروجی گوگل را می‌گوید جواب نداد."),
            M("the Google address is not known", "آدرس گوگل معلوم نیست"),
            needs=0, fix=see))
    for which in changed:
        change = changed[which] = dict(changed[which])
        # Later than now: noted by a clock that was ahead, or it is this one
        # that is behind. Until that shows, both are kept.
        noted = change.pop("noted", change["at"])
        if noted > look.now:
            change.update(at=min(change["at"], look.now), noted=noted)
        else:
            change["at"] = noted
        en, fa = words[which]
        when = i18n.at(change["at"], "%Y-%m-%d %H:%M")
        text = M(f"The {en} exit address changed from {change['from']} to "
                 f"{change['to']} ({when['en']}).",
                 f"آدرس خروجی {fa} از {_ltr(change['from'])} به "
                 f"{_ltr(change['to'])} عوض شد ({when['fa']}).")
        if look.now - change["at"] >= CHANGE_SHOWN_S:
            details.append(text)
            change.pop("noted", None)       # a day has gone by since then
        else:
            # With the address in its name, each change is something new.
            problems.append(Problem(
                f"{which}:{change['to']}", "warning", f"{en} exit", text,
                M(f"the {en} address changed", f"آدرس {fa} عوض شد"),
                fix=see))
    for which, b in back.items():
        en, fa = words[which]
        a, z = (i18n.at(b[k], "%Y-%m-%d %H:%M") for k in ("from", "to"))
        b["text"] = M(
            f"The {en} exit address was {b['was']} from {a['en']} to "
            f"{z['en']}. It is {b['ip']} again, as before.",
            f"آدرس خروجی {fa} از {a['fa']} تا {z['fa']} "
            f"{_ltr(b['was'])} بود. حالا مثل قبل {_ltr(b['ip'])} است.")
        details.append(b["text"])
    return _judged(problems, M(
        f"Public {found['public']}, Google {found['google']}.",
        f"عمومی {found['public']}، گوگل {found['google']}."), details,
        {**{w: found[w] or last[w] for w in words}, "changed": changed,
         "back": back, "answered": [w for w in words if found[w]]})


def kernel(look: Look) -> Result:
    # With a filter, exit code 1 means that nothing matched.
    text, why = _ask(look, [
        "journalctl", "-q", "-k", "--no-pager", "-o", "short-iso", "--since",
        f"@{int(look.now - 86400)}", "-g",
        "out of memory|oom-kill|nf_conntrack.*table full"], timeout=60,
        ok=(0, 1))
    if why:
        return why
    lines = text.splitlines()
    full = [line for line in lines if "table full" in line.lower()]
    oom = [line for line in lines if line not in full]
    problems = []
    if oom:
        problems.append(Problem(
            "oom", "warning", "kernel",
            M("In the last 24 hours the kernel ended a process for lack of "
              "memory.", "در ۲۴ ساعت گذشته کرنل به‌خاطر کمبود حافظه پردازه‌ای را "
              "بسته است."),
            M("out of memory", "کمبود حافظه"),
            fix="journalctl -k --since '24 hours ago' --no-pager "
                "| grep -iE 'out of memory|oom-kill'"))
    if full:
        problems.append(Problem(
            "conntrack", "warning", "kernel",
            M(f"The kernel said {len(full)} times in the last 24 hours that "
              "the connection table is full. New connections were dropped.",
              f"کرنل در ۲۴ ساعت گذشته {i18n.fa(len(full))} بار گفته جدول "
              "اتصال‌ها پر است. اتصال‌های تازه رها شده‌اند."),
            M("connection table full", "جدول اتصال‌ها پر"),
            fix="sysctl net.netfilter.nf_conntrack_max "
                "net.netfilter.nf_conntrack_count"))
    return _judged(problems, M(
        "No lack of memory and no full connection table in 24 hours.",
        "در ۲۴ ساعت نه کمبود حافظه بوده و نه جدول اتصال پر."),
        oom[-5:] + full[-3:])


def logs(look: Look) -> Result:
    """How big is /var/log, and how fast does it grow?"""
    # 1: a file went away while it was counting.
    text, why = _ask(look, ["du", "-sxk", "/var/log"], timeout=60, ok=(0, 1))
    size = re.match(r"\d+", text)
    if not size:
        return why or _failed("du")
    mb, now = int(size[0]) / 1024, _size(int(size[0]) * 1024)
    data = {"mb": round(mb, 1), "at": look.now}
    grown = None
    if "mb" in look.previous:
        hours = (look.now - look.previous["at"]) / 3600
        if hours <= -0.5:           # noted by a clock that was ahead
            pass
        elif hours < 0.5:           # too short to tell: keep the old mark
            data = look.previous
            grown = look.previous.get("grown")
        else:
            grown = data["grown"] = round((mb - look.previous["mb"]) / hours)
    problems = []
    if grown is not None and grown >= look.cfg.health_log_growth_mb:
        problems.append(Problem(
            "growth", "warning", "/var/log",
            M(f"/var/log grows by {grown} MB an hour and is now {now['en']}.",
              f"{_ltr('/var/log')} ساعتی {i18n.fa(grown)} مگابایت بزرگ می‌شود و حالا "
              f"{now['fa']} است."),
            M(f"{grown} MB an hour", f"ساعتی {i18n.fa(grown)} مگابایت"),
            fix="du -xh --max-depth=2 /var/log | sort -h | tail"))
    return _judged(problems, M(
        f"/var/log holds {now['en']}"
        + ("." if grown is None else f" ({grown:+d} MB an hour)."),
        f"{_ltr('/var/log')} {now['fa']} است"
        + ("." if grown is None
           else f" (ساعتی {_ltr(i18n.fa(f'{grown:+d}'))} مگابایت).")),
        data=data)


def _size(n: float) -> Msg:
    """Bytes for people, as the page writes them: 1.4 MB, 42 GB."""
    return i18n.size(n)


ACTIVITY_SHORT = {
    "capture": M("not recording", "ثبت نمی‌شود"),
    "capped": M("stopped at its limit", "در حد متوقف شد"),
    "disk_full": M("disk full", "دیسک پر"),
    "late": M("no heartbeat", "بی‌ضربان"),
    "no_card": M("a network card is missing", "یک کارت شبکه نیست"),
    "near": M("near its limit", "نزدیک حد"),
    "fast_too_big": M("limit too small", "حد کوچک است"),
    "drops": M("answers lost", "جواب‌ها از دست رفت"),
    "stopped": M("not recording", "ثبت نمی‌شود"),
    "write": M("cannot write", "نوشته نمی‌شود"),
    "files": M("its files need a look", "فایل‌هایش را ببین"),
    "day_damaged": M("a damaged day", "یک روز خراب"),
    "day_left": M("a day not archived", "یک روز بایگانی نشد"),
    "day_aside": M("a damaged file", "یک فایل خراب"),
    "clock": M("the clock is far ahead", "ساعت خیلی جلو است"),
}


def activity(look: Look) -> Result:
    """Does the activity log record, and how long will its disk last? The
    same numbers as the head of the Logs place; none of its rows."""
    from .activity import overview
    if not look.cfg.activity_enabled:
        return skipped("The activity log is off.", "لاگ فعالیت خاموش است.")
    h = overview.header(look.cfg, look.now)
    s = overview.summary(look.cfg, look.now, h)
    severity = {"bad": "critical", "warn": "warning"}
    problems = [Problem(
        p["code"], severity[p["level"]], "activity", p["text"],
        ACTIVITY_SHORT.get(p["code"], M(p["code"], p["code"])),
        fix="smartdns-dashboard activity status") for p in h["problems"]
        if p["level"] in severity]
    if h["state"] == "starting":
        # After a restart of the dashboard: not over because nobody has said
        # so again yet.
        found = {p.key for p in problems}
        problems += [Problem(
            p["key"], p["severity"], p["subject"], p["detail"],
            p.get("short") or i18n.plain(p["subject"]),
            fix=p.get("fix") or "") for p in look.standing
            if p["key"] not in found]
    used, limit = _size(h["disk"]["used"]), _size(h["disk"]["limit"])
    days = h["plan"]["steady_days"]
    age = (max(0, int(look.now - h["heartbeat"])) if h["heartbeat"]
           else None)
    where = s["interface"] or "?"
    if h["state"] == "starting" and not problems:
        since = i18n.at(h["since"]) if h["since"] else None
        return _judged([], M(
            "The recorder is starting; nothing is recorded until it reports"
            + (f" (the last one stopped at {since['en']})." if since
               else "."),
            "ضبط‌کننده در حال شروع است؛ تا خبر ندهد چیزی ثبت نمی‌شود"
            + (f" (قبلی ساعت {since['fa']} متوقف شد)." if since else ".")),
            data={"recording": False})
    # Without a limit there is nothing it is a part of; and before the first
    # whole day nobody can say how many days will fit.
    size = M(used["en"], used["fa"]) if not h["disk"]["limit"] else M(
        f"{used['en']} of {limit['en']}", f"{used['fa']} از {limit['fa']}")
    kept = M(f"about {days} days kept.",
             f"حدود {i18n.fa(days)} روز نگه داشته می‌شود.") \
        if days is not None else M(
        "how many days fit is known after the first whole day.",
        "این‌که چند روز جا می‌شود پس از اولین روز کامل معلوم می‌شود.")
    return _judged(problems, M(
        f"Recording on {where}: {size['en']}, {kept['en']}",
        f"در حال ثبت روی {_ltr(where)}: {size['fa']}، {kept['fa']}"), [
        M(f"Last heartbeat {age} seconds ago" if age is not None else
          "No heartbeat yet",
          f"آخرین ضربان {i18n.fa(age)} ثانیه پیش" if age is not None
          else "هنوز ضربانی نیامده"),
        M(f"{h['kept']['hot']} fast-search days, {h['kept']['archived']} "
          "archived", f"{i18n.fa(h['kept']['hot'])} روز جست‌وجوی سریع، "
          f"{i18n.fa(h['kept']['archived'])} روز بایگانی")],
        data={"recording": s["recording"]})


def ping_key(secret: str, t) -> str:
    """The name of a target's problem: the same for as long as the target is.
    The read-only account gets it too, so it is made with this server's
    secret: nobody can find out the place by trying them all."""
    return hidden_key(secret, f"{t.slot}-{zlib.crc32(t.key.encode()):08x}")


def hidden_key(secret: str, key: str) -> str:
    """ping_key() of a key from before 1.9.5, which had no secret in it. Any
    other key stays as it is."""
    if not re.fullmatch(r"\d-[0-9a-f]{8}", key):
        return key
    return f"{key[0]}-" + hmac.new(secret.encode(), f"ping:{key}".encode(),
                                   hashlib.sha256).hexdigest()[:16]


def ping(look: Look) -> Result:
    """Do the ping targets answer, fast enough and without losses? Judged
    like the Overview judges them, also from what the prober has not handed
    over yet: without a history, that is all there is.

    A problem ends when the target was measured and is fine, not because too
    little is known yet (right after a start): until then it stands as it
    was."""
    from . import ping as pinger
    standing = {p["key"]: p for p in look.standing}
    found = pinger.levels(look.cfg, look.sampler.store, look.now,
                          look.ping_live, look.ping_errors)
    if not found:
        return skipped("No ping target is set (Settings).",
                       "هیچ مقصد پینگی تنظیم نشده (تنظیمات).")

    def ms(v: float | None) -> str:
        return "–" if v is None else f"{v:.0f}" if v >= 10 else f"{v:g}"
    problems, details, fine_en, fine_fa = [], [], [], []
    for t, j, n in found:
        severity = {"warn": "warning", "bad": "critical"}.get(j["level"])
        why = look.ping_errors.get(t.key)
        v = j["value"]
        # Not its address: the read-only account reads this too.
        en = t.label or f"Target {t.slot}"
        fa = _ltr(t.label) if t.label else f"مقصد {i18n.fa(t.slot)}"
        if j["why"] == "unreachable":
            text = M(f"{en} is not pinged: {i18n.pick(why)}.",
                     f"{fa} پینگ نمی‌شود: {i18n.fa_part(why)}.")
            short = M(f"{en}: not pinged", f"{fa}: پینگ نمی‌شود")
        elif severity and j["why"] == "down":
            # As long as it has been: three minutes at least, more at a
            # long interval, which needs six packets too.
            gone = j.get("minutes") or pinger.LASTS_MIN
            text = M(f"{en} has not answered for at least {gone} minutes"
                     + (f": {i18n.pick(why)}." if why else "."),
                     f"{fa} دست‌کم {i18n.fa(gone)} دقیقه است جواب نمی‌دهد"
                     + (f": {i18n.fa_part(why)}." if why else "."))
            short = M(f"{en}: no answer", f"{fa}: بی‌پاسخ")
        elif severity and j["why"] == "loss":
            text = M(f"{en}: {v:g}% of the packets were lost.",
                     f"{fa}: {i18n.fa(f'{v:g}')}٪ بسته‌ها گم شد.")
            # The share may be under the limit by now, and the level waits.
            limit = t.loss_bad if severity == "critical" else t.loss_warn
            if j["loss_next"]:
                over = j["loss_next"] == "ok"
                text = M(f"{en} was losing packets. {v:g}% were lost in what "
                         "was measured of the last 15 minutes, and that is "
                         "too little yet to say whether this is "
                         + ("over." if over else "still critical."),
                         f"{fa} بسته گم می‌کرد. در آنچه از ۱۵ دقیقهٔ آخر "
                         f"اندازه گرفته شده {i18n.fa(f'{v:g}')}٪ گم شد؛ هنوز "
                         "آن‌قدر اندازه گرفته نشده که معلوم شود "
                         + ("برطرف شده یا نه." if over
                            else "هنوز بحرانی است یا نه."))
            elif v < limit:
                ends = f"{limit * pinger.LOSS_ENDS:g}"
                text = M(f"{text['en']} It was over the limit of {limit:g}%, "
                         f"and this ends below {ends}%.",
                         f"{text['fa']} از حد {i18n.fa(f'{limit:g}')}٪ بیشتر "
                         f"بود و با کمتر از {i18n.fa(ends)}٪ تمام می‌شود.")
            short = (M(f"{en}: was losing packets", f"{fa}: بسته گم می‌کرد")
                     if j["loss_next"] else
                     M(f"{en}: {v:g}% lost",
                       f"{fa}: {i18n.fa(f'{v:g}')}٪ گم شد"))
        elif severity and j["why"] == "silent":
            text = M(f"{en} was slow, and has not answered since.",
                     f"{fa} کند بود و از آن وقت جواب نداده است.")
            short = M(f"{en}: slow, then silent", f"{fa}: کند، بعد بی‌پاسخ")
        elif severity:
            text = M(f"{en} takes {ms(v)} ms, normal is up to "
                     f"{t.ok_ms:g} ms.",
                     f"{fa} {i18n.fa(ms(v))} میلی‌ثانیه طول می‌کشد؛ عادی تا "
                     f"{i18n.fa(f'{t.ok_ms:g}')} است.")
            short = M(f"{en}: {ms(v)} ms", f"{fa}: {i18n.fa(ms(v))} میلی‌ثانیه")
        key = ping_key(look.cfg.secret_key, t)
        if severity:
            peak = None
            if v and j["why"] == "slow":
                peak = M(f"{en}: {ms(v)} ms",
                         f"{fa}: {i18n.fa(ms(v))} میلی‌ثانیه")
            elif v and j["why"] == "loss":
                peak = M(f"{en}: {v:g}% lost",
                         f"{fa}: {i18n.fa(f'{v:g}')}٪ گم شد")
            problems.append(Problem(
                key, severity, en, text, short, grade=j["grade"],
                peak=peak and {"of": j["why"], "value": v, "said": peak}))
        elif key in standing and (j["level"] == "unknown" or j["few"]):
            was = standing[key]
            problems.append(Problem(key, was["severity"], en, was["detail"],
                                    was.get("short") or i18n.plain(en),
                                    grade=was.get("grade", 0)))
            details.append(M(f"{en}: too little measured yet to say whether "
                             "this is over",
                             f"{fa}: هنوز آن‌قدر اندازه گرفته نشده که معلوم "
                             "شود برطرف شده یا نه"))
        if not n["sent"]:
            fine_en.append(f"{en}: nothing measured yet")
            fine_fa.append(f"{fa}: هنوز چیزی اندازه گرفته نشده")
            details.append(M(f"{en}: nothing measured in the last hour",
                             f"{fa}: در یک ساعت گذشته چیزی اندازه گرفته نشده"))
            continue
        if j["why"] == "silent":
            fine_en.append(f"{en}: waiting for an answer")
            fine_fa.append(f"{fa}: منتظر جواب")
        elif n["avg"] is None:
            fine_en.append(f"{en}: no answer")
            fine_fa.append(f"{fa}: بی‌پاسخ")
        else:
            fine_en.append(f"{en} {ms(n['avg'])} ms")
            fine_fa.append(f"{fa} {i18n.fa(ms(n['avg']))} میلی‌ثانیه")
        loss = f"{round(n['loss'] or 0, 1):g}"
        details.append(M(
            f"{en}: no answer, {loss}% lost in the last hour"
            if n["avg"] is None else
            f"{en}: {ms(n['avg'])} ms on average, 95% under "
            f"{ms(n['p95'])} ms, {loss}% lost in the last hour",
            f"{fa}: بی‌پاسخ، {i18n.fa(loss)}٪ گم‌شده در یک ساعت گذشته"
            if n["avg"] is None else
            f"{fa}: میانگین {i18n.fa(ms(n['avg']))} و ۹۵٪ زیرِ "
            f"{i18n.fa(ms(n['p95']))} میلی‌ثانیه، {i18n.fa(loss)}٪ گم‌شده در یک ساعت "
            "گذشته"))
    return _judged(problems, M(", ".join(fine_en) + ".",
                               "، ".join(fine_fa) + "."), details,
                   # For `ping show` and `status`, which are not the service.
                   {"errors": {ping_key(look.cfg.secret_key, t):
                               look.ping_errors[t.key] for t, _, _ in found
                               if t.key in look.ping_errors}})


# Single failures of these lookups mean nothing.
SCATTERED = ("TYPE65", "HTTPS", "PTR")
# As unbound logs one that it could not resolve: SERVFAIL <name type class>
SERVFAIL = re.compile(r"SERVFAIL\W*<(\S+)\s+(\S+)\s+\S+>", re.I)
# journalctl -o short-unix: when, host, program, what
_LOGGED = re.compile(r"(\d+(?:\.\d+)?) \S+ [^:]+: (.*)")
JOURNAL_LINES = 20000


def alike(line: str) -> str:
    """With another address, name or number it is still the same thing."""
    return re.sub(r"<[^>]*>|\b[\w-]+(\.[\w-]+)+\.?|[0-9a-f:]*\d[0-9a-f:]*",
                  "*", line)


def failing_domain(name: str) -> str:
    """What somebody registered: a.x.example and _ldap._tcp.x.example are one
    dead domain. All the names of one word are one, too."""
    name = name.strip(".").lower()
    return suggest.registered(name) or ("-" if "." not in name else name)


def _most_at_once(failed: list[tuple[float, str]], window: float,
                  since: float) -> tuple[int, float, float]:
    """The most different domains within any `window` seconds that reaches
    into the time after `since`, and from when to when. `failed`: in the
    order of the time."""
    best, first, here = (0, 0.0, 0.0), 0, Counter()
    for ts, domain in failed:
        here[domain] += 1
        while failed[first][0] < ts - window:
            gone = failed[first][1]
            here[gone] -= 1
            if not here[gone]:
                del here[gone]
            first += 1
        if ts >= since and len(here) > best[0]:
            best = (len(here), failed[first][0], ts)
    return best


def warnings(look: Look) -> Result:
    """Does dnsdist or unbound keep saying the same thing? And could the
    names of many different domains not be resolved at the same time?

    Once an hour, and any ten minutes of that hour count: that costs one
    reading of the journal, and not twelve that each start a program."""
    cfg = look.cfg
    window = 60 * cfg.health_servfail_minutes
    hour = look.now - 3600
    # What was logged since the last look, if that is longer ago.
    since = look.now - max(3600, 60 * cfg.health_slow_minutes)
    text, why = _ask(look, [
        "journalctl", "-q", "--no-pager", "-o", "short-unix", "-p", "warning",
        "--since", f"@{int(since - window)}", "-n", str(JOURNAL_LINES),
        "-u", "dnsdist", "-u", "unbound"], timeout=60)
    if why:
        return why
    kinds: Counter = Counter()
    sample: dict[str, str] = {}
    failed: list[tuple[float, str]] = []
    rows = text.splitlines()
    for row in rows:
        got = _LOGGED.match(row)
        if not got:
            continue
        ts, line = float(got[1]), got[2].strip()
        name = SERVFAIL.search(line)
        if name:
            if name[2].upper() not in SCATTERED:
                failed.append((ts, failing_domain(name[1])))
        elif line and ts >= hour:
            kind = alike(line)
            kinds[kind] += 1
            sample[kind] = line[:300]
    often = [(n, sample[k]) for k, n in kinds.most_common(5)
             if n >= cfg.health_repeated_warnings]
    problems = []
    n, start, end = _most_at_once(sorted(failed), window, since)
    if n >= cfg.health_servfail_domains:
        a, b, mins = i18n.at(start), i18n.at(end), cfg.health_servfail_minutes
        problems.append(Problem(
            "servfail", "warning", "unbound",
            M(f"The names of {n} different domains could not be resolved "
              f"(SERVFAIL) within {mins} minutes, from {a['en']} to "
              f"{b['en']}. So many at once point at the DNS servers that "
              "unbound asks, or at the tunnel to them, and not at one "
              "client.",
              f"نام‌های {i18n.fa(n)} دامنهٔ مختلف در {i18n.fa(mins)} دقیقه پیدا "
              f"نشد (SERVFAIL)، از ساعت {a['fa']} تا {b['fa']}. این تعداد "
              "هم‌زمان نشانهٔ مشکل سرورهای DNSی است که unbound از آن‌ها می‌پرسد، "
              "یا تونل رسیدن به آن‌ها، نه مشکل یک کلاینت."),
            M(f"{n} domains not resolved", f"{i18n.fa(n)} دامنه پیدا نشد"),
            fix="journalctl -u unbound --since '2 hours ago' --no-pager "
                "| grep SERVFAIL | tail -50"))
    if often:
        n, said = often[0]
        problems.append(Problem(
            "repeated", "warning", "dnsdist, unbound",
            M(f"The same warning came {n} times in an hour: {said}",
              f"یک هشدار در یک ساعت {i18n.fa(n)} بار تکرار شده: {said}"),
            M(f"the same one {n} times", f"یکی {i18n.fa(n)} بار"),
            fix="journalctl -u dnsdist -u unbound --since '1 hour ago' "
                "--no-pager -p warning | tail -50"))
    domains = Counter(domain for ts, domain in failed if ts >= since)
    details: list[str | Msg] = [f"{n}x {line}" for n, line in often]
    if domains:
        n, d = sum(domains.values()), len(domains)
        details.append(M(
            f"SERVFAIL (a name that could not be resolved): {n} times, of "
            f"{d} different domains. A few of them are no problem of this "
            "server.",
            f"SERVFAIL (نامی که پیدا نشد): {i18n.fa(n)} بار، از {i18n.fa(d)} "
            "دامنهٔ مختلف. چند تا از این‌ها مشکل این سرور نیست."))
        details += [M(f"{n}x names of one word", f"{i18n.fa(n)} بار نام‌های "
                      "تک‌کلمه‌ای") if domain == "-"
                    else f"{n}x {domain[:100]}"
                    for domain, n in domains.most_common(5)]
    if len(rows) >= JOURNAL_LINES:
        details.append(M(f"Only the newest {JOURNAL_LINES} lines were read.",
                         f"فقط {i18n.fa(JOURNAL_LINES)} خط آخر خوانده شد."))
    n, m = sum(kinds.values()), sum(domains.values())
    return _judged(problems, M(
        f"{n} warnings in the last hour, none of them often"
        + (f", and {m} names not resolved." if m else "."),
        f"{i18n.fa(n)} هشدار در یک ساعت گذشته، هیچ‌کدام پرتکرار نیست"
        + (f"؛ {i18n.fa(m)} نام هم پیدا نشد." if m else ".")), details)


def references(look: Look) -> Result:
    """How this list compared with those of the reference servers. Never a
    problem of this server: whoever reads it may want to know."""
    if not look.references:
        return skipped("No reference server is set.",
                       "سرور مرجعی تنظیم نشده است.")
    lines = [M(f"{name}: {text['en']}", f"{i18n.ltr(name)}: {text['fa']}")
             for name, text in look.references]
    return Result(M("; ".join(m["en"] for m in lines) + ".",
                    "؛ ".join(m["fa"] for m in lines) + "."),
                  details=lines if len(lines) > 1 else [], level="ok")


def games(look: Look) -> Result:
    """The tests of the games. That a test failed twice in a row, and has not
    come back twice, is judged where they run (gametests.State)."""
    from . import gametests
    tests = look.games or []
    details = [
        M(f"{t['label']}: {t['ms']:g} ms",
          f"{_ltr(t['label'])}: {_n(t['ms'])} میلی‌ثانیه")
        if t["ms"] is not None and t["state"] == "ok" else
        M(f"{t['label']}: " + ("not tested yet" if t["state"] == "waiting"
                               else "fails" if t["state"] == "down"
                               else "failed once"),
          f"{_ltr(t['label'])}: " + (
              "هنوز آزمایش نشده" if t["state"] == "waiting"
              else "ناموفق" if t["state"] == "down" else "یک بار ناموفق"))
        for t in tests]
    if all(t["state"] == "waiting" for t in tests):
        return Result(M("The first results come in some minutes.",
                        "نتیجه‌های اول تا چند دقیقهٔ دیگر می‌آید."),
                      details=details, level="unknown")
    return _judged([
        Problem(p["key"], "critical" if p["worst"] else "warning",
                p["subject"], p["detail"], p["short"])
        for p in gametests.problems(tests)],
        M(f"{len(tests)} games are tested through this server, and all "
          "work." if len(tests) > 1 else
          "One game is tested through this server, and it works.",
          f"{i18n.fa(len(tests))} بازی از راه همین سرور آزمایش می‌شود و "
          "همه کار می‌کنند." if len(tests) > 1 else
          "یک بازی از راه همین سرور آزمایش می‌شود و کار می‌کند."), details)


def user_names(look: Look) -> Result:
    """Do the names of the users come in? The numbers and our own words: no
    name, and nothing of what the other system says."""
    n = look.names
    if not n:
        return skipped("User names are not set up.",
                       "نام کاربرها تنظیم نشده است.")
    ok, why = n.get("ok"), source.WHY.get(n.get("why") or "")
    because = (f": {why['en']}", f": {why['fa']}") if why else ("", "")
    problems, details = [], []
    age = look.now - (ok or n["since"])
    long = i18n.lasted(age)
    if age > source.LATE_S:
        problems.append(Problem(
            "late", "warning", "user names",
            M(f"The names of the users have not come for {long['en']}"
              f"{because[0]}. What is shown may be the user of before.",
              f"{long['fa']} است که نام کاربرها نیامده{because[1]}. "
              "شاید چیزی که نشان داده می‌شود کاربر قبلی باشد."),
            M(f"no user names for {long['en']}",
              f"{long['fa']} بدون نام کاربر"),
            fix="smartdns-dashboard api names test"))
    apart = n.get("apart")
    if apart is not None and abs(apart) > source.MOST_APART_S:
        s = round(abs(apart))
        problems.append(Problem(
            "clock", "warning", "user names",
            M(f"The clock of the system that the user names come from and "
              f"this server's are {s} seconds apart. Around the time that "
              "an address changes hands, the wrong user may be shown.",
              f"ساعت سیستمی که نام کاربرها از آن می‌آید با ساعت این سرور "
              f"{i18n.fa(s)} ثانیه فرق دارد. نزدیک لحظه‌ای که یک آدرس دست به "
              "دست می‌شود شاید کاربر اشتباهی نشان داده شود."),
            M(f"clocks {s} s apart", f"{i18n.fa(s)} ثانیه اختلاف ساعت"),
            fix="timedatectl"))
    if ok is None:
        fine = M("The user names have not come yet" + because[0] + ".",
                 "نام کاربرها هنوز نیامده" + because[1] + ".")
    else:
        when = i18n.at(ok)
        ago = long if age >= 60 else M("less than a minute",
                                       "کمتر از یک دقیقه")
        fine = M(f"{n['ips']} addresses have a user now; last fetched at "
                 f"{when['en']}, {ago['en']} ago"
                 + ("; older ones are still coming in" if n.get("behind")
                    else "") + ".",
                 f"الان {i18n.fa(n['ips'])} آدرس کاربر دارد؛ آخرین دریافت ساعت "
                 f"{when['fa']}، {ago['fa']} پیش"
                 + ("؛ قدیمی‌ترها هنوز در راه‌اند" if n.get("behind") else "")
                 + ".")
        if problems:
            details.append(fine)
    if note := source.LIST_NOTES.get(n.get("list") or ""):
        details.append(note)
    if skipped_ := (n.get("skipped") or {}).get("n"):
        details.append(M(
            f"{skipped_} rows did not have the shape that was agreed and "
            "were left out.",
            f"{i18n.fa(skipped_)} ردیف به شکلی که قرار بود نبود و کنار گذاشته "
            "شد."))
    if cut := (n.get("trimmed") or {}).get("n"):
        details.append(M(
            f"The file of the names had reached its limit: the {cut} oldest "
            "rows were deleted.",
            f"فایل نام‌ها به حد خودش رسیده بود: {i18n.fa(cut)} ردیف قدیمی پاک "
            "شد."))
    return _judged(problems, fine, details)


def telegram(look: Look) -> Result:
    """Do the alerts arrive? No ID of a group: viewers read this."""
    n = look.telegram
    if not n:
        return skipped("Telegram is not set up, or off.",
                       "تلگرام تنظیم نشده یا خاموش است.")
    problems, details = [], []
    why, waiting, ok = n.get("why"), n.get("waiting") or 0, n.get("last_ok")
    because = (f": {why['en']}", f": {why['fa']}") if why else ("", "")
    fix = "smartdns-dashboard api telegram test"
    if n.get("gone"):
        problems.append(Problem(
            "topic", "warning", "Telegram",
            M("A topic of the group is gone or closed. Its messages go to "
              "the group without a topic. Set another one in Settings.",
              "یکی از تاپیک‌های گروه حذف یا بسته شده. پیام‌هایش بدون تاپیک به "
              "گروه می‌روند. در تنظیمات تاپیک دیگری بگذار."),
            M("a topic is gone", "یک تاپیک نیست"), fix=fix))
    if n.get("moved"):
        problems.append(Problem(
            "moved", "warning", "Telegram",
            M("The group has another ID now. An admin finds it in Settings "
              "-> Alerts.",
              "گروه حالا شناسهٔ دیگری دارد. مدیر آن را در تنظیمات ← هشدارها "
              "می‌بیند."),
            M("the group has another ID", "شناسهٔ گروه عوض شده"), fix=fix))
    elif n.get("refused"):
        problems.append(Problem(
            "refused", "warning", "Telegram",
            M(f"Telegram refuses the messages{because[0]}",
              f"تلگرام پیام‌ها را رد می‌کند{because[1]}"),
            M("messages are refused", "پیام‌ها رد می‌شوند"), fix=fix))
    elif n.get("since") and look.now - n["since"] > telegram_way.LATE_S:
        long = i18n.lasted(look.now - n["since"])
        problems.append(Problem(
            "unreachable", "warning", "Telegram",
            M(f"No message has arrived for {long['en']}{because[0]}",
              f"{long['fa']} است که هیچ پیامی نرسیده{because[1]}"),
            M(f"not reached for {long['en']}",
              f"{long['fa']} در دسترس نیست"), fix=fix))
    if ok:
        when = i18n.at(ok)
        fine = M(f"The last message arrived at {when['en']}.",
                 f"آخرین پیام ساعت {when['fa']} رسید.")
    else:
        fine = M("Set up; no message was sent yet.",
                 "تنظیم شده؛ هنوز پیامی فرستاده نشده است.")
    if problems:
        details.append(fine)
    if waiting:
        details.append(M(
            f"{waiting} messages wait{because[0] or '.'}" if waiting > 1
            else f"One message waits{because[0] or '.'}",
            f"{i18n.fa(waiting)} پیام در صف است{because[1] or '.'}"))
    return _judged(problems, fine, details)


# ----------------------------------------------------------------------

@dataclass(frozen=True)
class Check:
    id: str
    look: Callable[[Look], Result]
    every: str                  # fast, relay or slow: [health] ..._minutes
    role: str = ""              # only for this one
    # Asked every few seconds with the check's last `data`: True runs it now.
    changed: Callable[[dict], bool] | None = None


# In the order of importance.
CHECKS = (
    Check("services", services, "fast"),
    Check("dns", dns, "fast"),
    Check("psn", psn, "fast", "dns-psn-direct"),
    Check("relay", relay, "relay"),
    Check("timers", timers, "slow"),
    Check("unbound", unbound_config, "slow", changed=unbound_changed),
    Check("unbound_stats", unbound_stats, "fast"),
    Check("exit", exit_ips, "slow"),
    Check("sniproxy", sniproxy_errors, "fast"),
    Check("server", server, "fast"),
    Check("dashboard", dashboard, "fast"),
    Check("kernel", kernel, "slow"),
    Check("logs", logs, "slow"),
    Check("activity", activity, "fast"),
    Check("ping", ping, "fast"),
    Check("warnings", warnings, "slow"),
    Check("references", references, "slow"),
    Check("games", games, "fast"),          # only when there are tests
    Check("names", user_names, "fast"),     # only when they are set up
    Check("telegram", telegram, "fast"),    # only while it is on
)
