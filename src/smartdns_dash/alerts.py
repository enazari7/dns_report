"""Alert rules and the notifier interface.

Conditions are detected, opened and closed in the store, and shown under
History > Problems with a badge in the menu. Notifiers tell about an event when
it opens and, briefly, when it ends: `LogNotifier` writes to the journal and is
always on; a webhook and Telegram are added by their config lines.

Rule design: each rule returns a fingerprint plus a bilingual detail when its
condition is true, and nothing when it is not. The store collapses a continuing
condition into one event with a duration, so a service down for an hour is one
row rather than one per poll. That is what makes "when did this start?"
answerable.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from . import i18n
from .i18n import M, Msg

log = logging.getLogger("smartdns_dash.alerts")

SEVERITIES = ("critical", "warning", "info")


@dataclass
class Finding:
    """One condition, currently true."""
    fingerprint: str
    kind: str
    severity: str
    subject: str
    detail: dict = field(default_factory=dict)
    # The same in a few words, to go after the subject.
    short: dict = field(default_factory=dict)
    # Only of a health check: all that it found, each with a `key`.
    parts: list[dict] = field(default_factory=list)
    # What the source looked at, when it found this: a check's run, a state
    # of the service, a version of the file. Another one is another
    # occurrence; seeing the same again on the next poll is not.
    seen: str = ""


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------

NOT_CHECKED = M("could not be checked", "وضعیتش معلوم نیست")


def rule_services_down(status: dict) -> list[Finding]:
    """Clients of a service are failing - or only systemd thinks so.

    See sysinfo.unit_state for the states. One that is up, or is still running
    its post-start scripts, is no finding at all. One whose state is not
    known is a warning, and only once systemd has said nothing for a while.
    """
    out = []
    for sv in status.get("services") or []:
        unit = sv.get("unit", "?")
        what = sv.get("state") or ("up" if sv.get("healthy") else "down")
        state = f"{sv.get('active_state', '?')}/{sv.get('sub_state', '')}"
        # Its state, and which start of it: a restart is another occurrence.
        seen = f"{what} {state} {sv.get('start_key', '')}"
        if what == "down":
            out.append(Finding(
                fingerprint=f"service:{unit}:down",
                kind="service", severity="critical", subject=unit,
                detail=M(f"{unit} is not running ({state}). Clients depending "
                         "on it are failing right now.",
                         f"سرویس {unit} در حال اجرا نیست ({state}). "
                         "کلاینت‌هایی که به آن وابسته‌اند همین حالا خطا "
                         "می‌گیرند."),
                short=M("not running", "در حال اجرا نیست"), seen=seen))
        elif what == "mute" and sv.get("active_state") == "unknown":
            out.append(Finding(
                fingerprint=f"service:{unit}:down",
                kind="service", severity="critical", subject=unit,
                detail=M(f"{unit} does not answer, and systemctl did not say "
                         "whether it runs. Clients depending on it are "
                         "failing right now.",
                         f"{unit} جواب نمی‌دهد و systemctl هم نگفت که در حال "
                         "اجراست یا نه. کلاینت‌هایی که به آن وابسته‌اند همین "
                         "حالا خطا می‌گیرند."),
                short=M("no answer", "جواب نمی‌دهد"), seen=seen))
        elif what == "unknown" and sv.get("unsure"):
            at = sv.get("known_at") and i18n.at(sv["known_at"])
            serves = bool(sv.get("answering"))
            out.append(Finding(
                fingerprint=f"service:{unit}:unknown",
                kind="service", severity="warning", subject=unit,
                detail=M(f"It could not be checked whether {unit} is running: "
                         + (f"systemctl has not answered since {at['en']}."
                            if at else "systemctl does not answer.")
                         + (" The service itself does answer." if serves
                            else ""),
                         f"معلوم نیست {unit} در حال اجراست یا نه: "
                         + (f"systemctl از ساعت {at['fa']} جواب نداده است."
                            if at else "systemctl جواب نمی‌دهد.")
                         + (" خود سرویس جواب می‌دهد." if serves else "")),
                short=NOT_CHECKED, seen=what))
        elif what == "mute":
            out.append(Finding(
                fingerprint=f"service:{unit}:down",
                kind="service", severity="critical", subject=unit,
                detail=M(f"{unit} has a running process ({state}) but does "
                         "not answer. Clients depending on it are failing "
                         "right now.",
                         f"پردازش {unit} در حال اجراست ({state}) ولی جواب "
                         "نمی‌دهد. کلاینت‌هایی که به آن وابسته‌اند همین حالا "
                         "خطا می‌گیرند."),
                short=M("no answer", "جواب نمی‌دهد"), seen=seen))
        elif what == "unmanaged":
            out.append(Finding(
                fingerprint=f"service:{unit}:unmanaged",
                kind="service", severity="warning", subject=unit,
                detail=M(f"{unit} answers clients, but systemd says it is not "
                         f"running ({state}). It was probably started by "
                         "hand: systemd will not restart it if it stops.",
                         f"{unit} به کلاینت‌ها جواب می‌دهد، ولی systemd می‌گوید "
                         f"در حال اجرا نیست ({state}). احتمالاً دستی اجرا شده: "
                         "اگر متوقف شود، systemd دوباره اجرایش نمی‌کند."),
                short=M("started by hand", "دستی اجرا شده"), seen=seen))
    return out


def rule_dns_unanswered(status: dict) -> list[Finding]:
    """dnsdist is alive, its console says so, but our query got no answer.

    A warning, not "clients are failing": an ACL that leaves this server
    itself out looks exactly the same from here.
    """
    d = status.get("dnsdist") or {}
    if d.get("dns_answers") is not False or d.get("problem"):
        return []
    asked = ", ".join(d.get("dns_asked") or [])
    return [Finding(
        fingerprint="dnsdist:dns", kind="service", severity="warning",
        subject="dnsdist",
        detail=M(f"dnsdist is running and its console answers, but a DNS "
                 f"query from this server to {asked} got no answer. Check "
                 "from a client: either DNS is failing for everybody, or "
                 "dnsdist's ACL does not include this server.",
                 f"dnsdist در حال اجراست و کنسولش جواب می‌دهد، ولی پرس‌وجوی DNS "
                 f"از همین سرور به {asked} بی‌جواب ماند. از یک کلاینت امتحان "
                 "کن: یا DNS برای همه خراب است، یا ACL در dnsdist شامل خود "
                 "این سرور نیست."),
        short=M("no DNS answer", "بدون جواب DNS"))]


def rule_restarts(status: dict, per_hour: int = 3,
                  planned: dict | None = None,
                  explained: Callable[[float], bool] = lambda t: False,
                  by_list: frozenset[str] = frozenset()) -> list[Finding]:
    """A service that somebody or something keeps restarting. systemd calls
    each restart a success, so nothing else would mention it. `planned`: the
    last planned work, if it is over. `explained`: does a change of the list
    explain a restart at that time, of the units that such a change restarts,
    `by_list`?"""
    out = []
    for sv in status.get("services") or []:
        unit, times = sv.get("unit", "?"), sv.get("restart_times") or []
        if planned:
            # Somebody did that on purpose, and it is over.
            times = [t for t in times
                     if not planned["started"] <= t <= planned["ended"]]
        if unit in by_list:
            times = [t for t in times if not explained(t)]
        n = len(times)
        if per_hour <= 0 or n < per_hour:
            continue
        shown = [i18n.at(t) for t in times[-12:]]
        more = "… " if n > len(shown) else ""
        cache = unit.startswith("dnsdist")
        out.append(Finding(
            fingerprint=f"service:{unit}:restarts",
            kind="service", severity="warning", subject=unit,
            detail=M(f"{unit} restarted {n} times in the last hour: {more}"
                     + ", ".join(t["en"] for t in shown) + "."
                     + (" Each restart empties its cache." if cache else ""),
                     f"سرویس {unit} در یک ساعت گذشته {i18n.fa(n)} بار "
                     f"ری‌استارت شده: {more}"
                     + "، ".join(t["fa"] for t in shown) + "."
                     + (" هر ری‌استارت کش آن را خالی می‌کند."
                        if cache else "")),
            short=M(f"{n} restarts in an hour",
                    f"{i18n.fa(n)} ری‌استارت در یک ساعت"),
            # Each restart is one.
            seen=str(times[-1]) if times else ""))
    return out


def rule_config_stale(status: dict) -> list[Finding]:
    """`settling`: a change that somebody is just making (state.py)."""
    st = status.get("staleness") or {}
    if not st.get("stale") or st.get("settling"):
        return []
    unit = st.get("unit", "?")
    lag = int(st.get("lag_s") or 0)
    long = i18n.lasted(lag)
    return [Finding(
        fingerprint=f"stale:{unit}",
        kind="config", severity="warning", subject=unit,
        detail=M(f"{unit} has been serving a config older than the files on "
                 f"disk for {long['en']}. Regenerate and restart, or the "
                 "allow-list you are looking at is not the one in effect.",
                 f"سرویس {unit} به مدت {long['fa']} کانفیگی قدیمی‌تر از فایل‌های "
                 "روی دیسک را سرو می‌کند. بازتولید و ری‌استارت کن، وگرنه لیستی "
                 "که می‌بینی همان چیزی نیست که اجرا می‌شود."),
        short=M("old config", "کانفیگ قدیمی"),
        # A file written again, or the service started again.
        seen=" ".join([str((st.get("service") or {}).get("start_key", ""))]
                      + [str(f.get("mtime")) for f in st.get("files") or []
                         if f.get("stale")]))]


def standing(status: dict, store, findings: list[Finding],
             more: frozenset[str] = frozenset()) -> list[Finding]:
    """`findings`, and what was found about a service before, for as long as
    systemd does not say whether it is still so. Not known is not over: the
    event is neither closed nor told again when systemd answers. Right after
    a start the same goes for that itself, and for the console: they are said
    after some polls only. `more`: others of which nothing is known now."""
    stands = dict.fromkeys(more, "")
    if (status.get("dnsdist") or {}).get("unsure"):
        stands["dnsdist:console"] = ""
    for sv in status.get("services") or []:
        if sv.get("state") != "unknown":
            continue
        unit = sv.get("unit", "?")
        if not sv.get("unsure"):
            stands[f"service:{unit}:unknown"] = unit
        if not sv.get("back"):          # else it was started again
            stands[f"service:{unit}:unmanaged"] = unit
            if not sv.get("answering"):
                stands[f"service:{unit}:down"] = unit
        if not sv.get("started_at"):
            stands[f"stale:{unit}"] = unit
    if not stands:
        return findings
    have = {f.fingerprint for f in findings}
    kept = recorded(store, lambda ev: ev["fingerprint"] in stands
                    and ev["fingerprint"] not in have)
    # One of them says more than that it could not be checked.
    said = {f"service:{stands[f.fingerprint]}:unknown" for f in kept
            if f.kind == "service"
            and not f.fingerprint.endswith(":unknown")}
    return [f for f in findings + kept if f.fingerprint not in said]


def recorded(store, which) -> list[Finding]:
    """The open events for which `which` is true, as findings."""
    return [_as_recorded(ev) for ev in store.open_events() if which(ev)]


def unreadable(why: str) -> Finding:
    """The status could not be made, so none of its rules can say a thing."""
    return Finding(
        "dashboard:status", "datasource", "warning", "dashboard",
        M(f"The state of this server could not be read: {why}. Whether its "
          "services run is not known until that works again.",
          f"وضعیت این سرور خوانده نشد: {i18n.ltr(why)}. تا وقتی این درست "
          "نشود، معلوم نیست سرویس‌هایش در حال اجرا هستند یا نه."),
        short=NOT_CHECKED)


def not_asked(unit: str) -> Finding:
    return Finding(
        f"service:{unit}:unknown", "service", "warning", unit,
        M(f"It could not be checked whether {unit} is running.",
          f"معلوم نیست {unit} در حال اجراست یا نه."), short=NOT_CHECKED)


def of_role(findings: list[Finding], role: str) -> list[Finding]:
    """Without what is expected otherwise on such a server: with heavy-only
    nobody uses its DNS, and dnsdist need not run."""
    if role != "heavy-only":
        return findings
    return [f for f in findings if not f.fingerprint.startswith(
        ("dnsdist:", "service:dnsdist", "health:dns:"))
        and f.fingerprint != "health:dns"]


def _as_recorded(ev: dict) -> Finding:
    return Finding(ev["fingerprint"], ev["kind"], ev["severity"],
                   ev["subject"], M(ev["detail_en"], ev["detail_fa"]),
                   seen=ev.get("observed", ""))


def rule_console_unreachable(status: dict) -> list[Finding]:
    problem = (status.get("dnsdist") or {}).get("problem")
    if not problem:
        return []
    if any(sv.get("unit", "").startswith("dnsdist")
           and sv.get("state") in ("down", "mute")
           for sv in status.get("services") or []):
        return []              # that says it already, and better
    return [Finding(
        fingerprint="dnsdist:console",
        kind="datasource", severity="warning", subject="dnsdist console",
        detail=M(f"The dnsdist console is unreachable: {i18n.pick(problem)}. "
                 "The unproxied-domains panel cannot work without it.",
                 "کنسول dnsdist در دسترس نیست: "
                 f"{i18n.fa_part(problem)}. پنل دامنه‌های "
                 "پروکسی‌نشده بدون آن کار نمی‌کند."),
        short=M("console unreachable", "کنسول در دسترس نیست"))]


# Fewer connections than this say nothing about the share that fails.
MIN_CONNS = 20


# A name in a sentence: what a client sent as one can be anything.
_PLAIN_NAME = re.compile(r"[a-z0-9_*-]+(?:\.[a-z0-9_-]+)*")


def _failed_most(worst: list[dict]) -> Msg:
    """The names that failed most, with how often."""
    en, fa = [], []
    for w in worst:
        name, n = w["sni"], w["problems"]
        if name == "(none)":
            en.append(f"without a name ({n})")
            fa.append(f"بدون نام ({i18n.fa(n)})")
        elif len(name) <= 80 and _PLAIN_NAME.fullmatch(name):
            en.append(f"{name} ({n})")
            fa.append(f"{i18n.ltr(name)} ({i18n.fa(n)})")
    return M(", ".join(en), "، ".join(fa))


def rule_problem_rate(rate_info: dict, threshold: float = 0.25,
                      min_conns: int = MIN_CONNS, min_clients: int = 3,
                      min_names: int = 2, ends: float = 0.0
                      ) -> list[Finding]:
    """Connections that the proxy could not take anywhere, or that came
    without a name, as a share of the recent ones. `rate_info`: what
    Store.problem_rate() says, with Store.failing().

    Needs a minimum sample: two failures out of three connections at 4am is
    noise, not an incident. And more than one device and one site: a broken
    client is not a broken server.

    `ends`: given while the warning stands already. It ends only with a rate
    below this lower limit, whatever else has changed: at the limit itself it
    would come and go with every look.
    """
    conns = rate_info.get("conns") or 0
    rate = rate_info.get("rate") or 0.0
    clients = rate_info.get("clients") or 0
    if (rate < ends if ends else
            conns < min_conns or rate < threshold or clients < min_clients
            or (rate_info.get("names") or 0) < min_names):
        return []
    pct = int(rate * 100)
    most = _failed_most(rate_info.get("worst") or [])
    return [Finding(
        fingerprint="traffic:problem_rate",
        kind="traffic", severity="warning", subject="proxy failures",
        detail=M(f"{pct}% of the last {conns} proxied connections failed, "
                 f"of {clients} different clients."
                 + (f" Most of them: {most['en']}." if most["en"] else ""),
                 f"{i18n.fa(pct)}٪ از {i18n.fa(conns)} اتصال اخیر پروکسی "
                 f"ناموفق بود، از {i18n.fa(clients)} کلاینت مختلف."
                 + (f" بیشترشان: {most['fa']}." if most["fa"] else "")),
        short=M(f"{pct}%", f"{i18n.fa(pct)}٪"))]


def _list_of(diff: dict, side: str) -> tuple[str, str]:
    """Which list one server has, in a few words: names, lines, checksum."""
    sha = diff.get(f"{side}_sha256")
    if not sha:
        return "not known", "نامعلوم"
    n, lines = diff.get(f"{side}_count") or 0, diff.get(f"{side}_lines") or 0
    return (f"{n} names in {lines} lines, sha256 {sha[:12]}",
            f"{i18n.fa(n)} نام در {i18n.fa(lines)} خط، "
            f"sha256 {i18n.ltr(sha[:12])}")


def rule_peer_diverged(diff: dict | None) -> list[Finding]:
    if not diff or diff.get("in_sync") is not False:
        return []
    here, there = _list_of(diff, "my"), _list_of(diff, "their")
    split = diff.get("split")
    if split:
        # "Apply to both" stopped half-way: say which side has which list.
        what = f"{split.get('action')} {split.get('target')}"
        peer_new = split.get("peer") == "changed"
        mine = split.get("here_changed")
        detail = M(
            f"\"Apply to both\" ({what}) stopped half-way, and the two "
            "servers' allow-lists differ now. Here: "
            f"{here[0]}, {'changed' if mine else 'not changed'}. On "
            f"{diff.get('their_name', 'the peer')}: "
            + (f"the new list, {there[0]}." if peer_new else
               "not known whether it has the old list or the new one: the "
               "connection ended before it answered.")
            + " This stays open until the two lists are the same again; "
            "they are compared every few minutes.",
            f"«اعمال روی هر دو» ({i18n.ltr(what)}) نیمه‌کاره ماند و لیست دو "
            f"سرور اکنون یکسان نیست. اینجا: {here[1]}، "
            f"{'تغییر کرده' if mine else 'تغییر نکرده'}. روی "
            f"{diff.get('their_name', 'سرور دیگر')}: "
            + (f"لیست جدید، {there[1]}." if peer_new else
               "معلوم نیست لیست قبلی را دارد یا جدید را: ارتباط پیش از "
               "جواب قطع شد.")
            + " این هشدار باز می‌ماند تا دو لیست دوباره یکی شوند؛ هر چند "
            "دقیقه دوباره مقایسه می‌شوند.")
    else:
        n_mine = len(diff.get("only_mine") or [])
        n_theirs = len(diff.get("only_theirs") or [])
        sides = (f" Here: {here[0]}. There: {there[0]}."
                 if diff.get("my_sha256") else "",
                 f" اینجا: {here[1]}. آنجا: {there[1]}."
                 if diff.get("my_sha256") else "")
        detail = M(f"The two servers' allow-lists differ: {n_mine} here only, "
                   f"{n_theirs} there only. Clients alternate between the "
                   "nameservers, so this shows up as a game that works every "
                   "other launch." + sides[0],
                   f"لیست دو سرور یکسان نیست: {i18n.fa(n_mine)} فقط اینجا، {i18n.fa(n_theirs)} فقط "
                   "آنجا. کلاینت‌ها بین نیم‌سرورها جابه‌جا می‌شوند، پس این به‌شکل "
                   "بازی‌ای که یک بار در میان کار می‌کند ظاهر می‌شود." + sides[1])
    return [Finding(
        fingerprint="peer:diverged",
        kind="peer", severity="warning", subject=diff.get("their_name", "peer"),
        detail=detail,
        short=M("another list", "لیست متفاوت"),
        # Each comparison of the two lists is one.
        seen=str(diff.get("compared_at") or ""))]


def rule_not_compared(trouble: tuple[str, str] | None,
                      name: str) -> list[Finding]:
    """The hourly look at the other server's list does not work. `trouble`:
    see comparisons.Comparisons.trouble."""
    if not trouble:
        return []
    late = trouble[0] == "late"
    return [Finding(
        fingerprint="peer:not-compared",
        kind="peer", severity="warning", subject=name,
        detail=M(
            ("For more than 24 hours" if late else
             "Three times in a row, about an hour apart,")
            + " this dashboard could not compare the two servers' "
            "allow-lists by itself. If they differ now, nothing here says "
            "so. The last error is in Settings, at the other server. This "
            "goes away as soon as a comparison works.",
            ("بیش از ۲۴ ساعت است که" if late else
             "سه بار پشت سر هم، هر بار با فاصلهٔ حدود یک ساعت،")
            + " این داشبورد نتوانسته لیست دو سرور را خودش مقایسه کند. اگر "
            "الان یکسان نباشند، اینجا چیزی آن را نشان نمی‌دهد. آخرین خطا در "
            "تنظیمات، بخش سرور دیگر است. با اولین مقایسهٔ موفق این هشدار "
            "برداشته می‌شود."),
        short=M("lists not compared", "لیست‌ها مقایسه نشده‌اند"),
        # Each try that failed is one.
        seen=trouble[1])]


def rule_unusual(addresses: int) -> list[Finding]:
    """How many addresses have unusual use (activity/unusual.py): one line,
    and never which."""
    if not addresses:
        return []
    return [Finding(
        fingerprint="usage:unusual", kind="usage", severity="warning",
        subject="unusual use",
        detail=M(
            ("1 address has" if addresses == 1 else f"{addresses} addresses "
             "have") + " unusual use: it looks like abuse, or like a broken "
            "device. Nobody is blocked or slowed down.",
            f"{i18n.fa(addresses)} آدرس استفادهٔ غیرعادی دارد: شبیه سوءاستفاده یا دستگاه "
            "خراب است. کسی مسدود یا کند نمی‌شود."),
        short=M("1 address" if addresses == 1 else f"{addresses} addresses",
                f"{i18n.fa(addresses)} آدرس"))]


def rule_webhook(trouble: dict | None) -> list[Finding]:
    """The other system has not been told anything for a while. It is not
    named: the read-only accounts see the events."""
    if not trouble:
        return []
    return [Finding(
        fingerprint="webhook:failing", kind="webhook", severity="warning",
        subject="webhook",
        detail=M(
            "The system that should be told about problems (Settings -> Other "
            "systems) has received nothing for more than 15 minutes. What "
            "waits for it is tried again for 24 hours. The last error is in "
            "Settings, at the webhook.",
            "سیستمی که باید از مشکل‌ها خبردار شود (تنظیمات ← سیستم‌های دیگر) "
            "بیش از ۱۵ دقیقه است که چیزی دریافت نکرده. آنچه منتظر آن است تا "
            "۲۴ ساعت دوباره فرستاده می‌شود. آخرین خطا در تنظیمات، بخش وب‌هوک "
            "است."),
        short=M("not received", "دریافت نشده"),
        seen=str(int(trouble["since"])))]


def rule_tokens(ending: list[dict], now: float) -> list[Finding]:
    """API tokens that expire soon, or have. How many, and not
    which: the read-only accounts see the events."""
    if not ending:
        return []
    parts = []
    for t in sorted(ending, key=lambda t: t["expires"]):
        day = time.strftime("%Y-%m-%d", time.localtime(t["expires"]))
        over = t["expires"] <= now
        parts.append({
            "key": hashlib.sha256(t["sha256"].encode()).hexdigest()[:12],
            # When it ends in fact it is told once more.
            "severity": "warning", "grade": int(over),
            "short": M(f"until {day}", f"تا {i18n.ltr(day)}"),
            "detail": M(
                f"An API token expired on {day}: the system that uses it is "
                "refused. Extend or revoke it: Settings -> Users and API.",
                f"یک توکن API در {i18n.ltr(day)} منقضی شد: سیستمی که از آن "
                "استفاده می‌کند رد می‌شود. تمدید یا باطلش کن: تنظیمات ← کاربران "
                "و API.") if over else M(
                f"An API token expires on {day}. Extend it: Settings -> Users "
                "and API.",
                f"یک توکن API در {i18n.ltr(day)} منقضی می‌شود. تمدیدش کن: "
                "تنظیمات ← کاربران و API.")})
    return [Finding(
        fingerprint="api:tokens", kind="api", severity="warning",
        subject="API", parts=parts, short=parts[0]["short"],
        detail=M(*(" ".join(p["detail"][lang] for p in parts)
                   for lang in i18n.LANGS)))]


def rule_certificate(ending: dict | None) -> list[Finding]:
    """The dashboard's own certificate ends soon, or has ended."""
    if not ending:
        return []
    day = time.strftime("%Y-%m-%d", time.localtime(ending["until"]))
    day_fa = i18n.ltr(day)
    en, fa = ((f"The certificate of this dashboard ended on {day}: browsers "
               "warn, and other systems may refuse it.",
               f"گواهی این داشبورد در {day_fa} تمام شد: مرورگرها هشدار می‌دهند "
               "و سیستم‌های دیگر ممکن است آن را نپذیرند.")
              if ending["over"] else
              (f"The certificate of this dashboard ends on {day}.",
               f"گواهی این داشبورد در {day_fa} تمام می‌شود."))
    if ending["renewed"]:
        en += (" There is a newer one in its file already: restart the "
               "dashboard to use it (systemctl restart smartdns-dashboard).")
        fa += (" گواهی تازه‌تری در فایلش هست: برای استفاده از آن داشبورد را "
               f"راه‌اندازی دوباره کن ({i18n.ltr('systemctl restart smartdns-dashboard')}).")
    else:
        en += (" Renew it and restart the dashboard. A system that knows it "
               "by its fingerprint needs the new one.")
        fa += (" تمدیدش کن و داشبورد را راه‌اندازی دوباره کن. سیستمی که آن را "
               "با اثر انگشت می‌شناسد، اثر انگشت تازه را لازم دارد.")
    short = (M(f"ended {day}", f"در {day_fa} تمام شد") if ending["over"]
             else M(f"until {day}", f"تا {day_fa}"))
    return [Finding(
        fingerprint="tls:certificate", kind="tls", severity="warning",
        subject="HTTPS", detail=M(en, fa), short=short,
        # When it ends in fact it is told once more.
        parts=[{"key": "certificate", "severity": "warning",
                "grade": int(ending["over"]), "short": short,
                "detail": M(en, fa)}])]


def rule_allowlist_issues(status: dict) -> list[Finding]:
    d = status.get("domains") or {}
    out = []
    if d.get("error"):
        out.append(Finding(
            fingerprint="domains:unreadable", kind="config",
            severity="critical", subject="domains.txt",
            detail=i18n.failed_with("The domain list cannot be read",
                                    "لیست دامنه‌ها خوانده نمی‌شود",
                                    d["error"]),
            short=M("unreadable", "خوانده نمی‌شود"),
            seen=str(d.get("mtime") or "")))
    invalid = d.get("invalid") or 0
    if invalid:
        out.append(Finding(
            fingerprint="domains:invalid", kind="config", severity="info",
            subject="domains.txt",
            detail=M(f"{invalid} line(s) in the allow-list are not valid "
                     "hostnames and are being ignored by the generator.",
                     f"{i18n.fa(invalid)} خط در لیست دامنه‌ها نام میزبان معتبر نیست و "
                     "مولد آن‌ها را نادیده می‌گیرد."),
            short=M(f"{invalid} invalid lines",
                    f"{i18n.fa(invalid)} خط نامعتبر"),
            seen=str(d.get("mtime") or "")))
    return out


def rule_log_unreadable(status: dict) -> list[Finding]:
    out = []
    for lg in status.get("logs") or []:
        if lg.get("error"):
            out.append(Finding(
                fingerprint=f"log:{lg.get('label', '?')}",
                kind="datasource", severity="warning",
                subject=lg.get("label", "log"),
                detail=i18n.failed_with("The log cannot be read",
                                        "لاگ خوانده نمی‌شود", lg["error"]),
                short=M("unreadable", "خوانده نمی‌شود")))
    return out


def rule_identity(status: dict) -> list[Finding]:
    """This server's address, or the server itself, is not what it was."""
    ident = status.get("identity") or {}
    out = []
    if ident.get("mismatch"):
        out.append(Finding(
            fingerprint="identity:public_ip", kind="config",
            severity="warning", subject="public address",
            detail=ident["mismatch"],
            short=M("not this server's", "مال این سرور نیست")))
    if ident.get("clone"):
        out.append(Finding(
            fingerprint="identity:clone", kind="config",
            severity="warning", subject="cloned server",
            detail=ident["clone"]))
    return out


def evaluate(status: dict, rate_info: dict,
             peer_diff: dict | None = None,
             problem_threshold: float = 0.25,
             restarts_per_hour: int = 3,
             planned: dict | None = None,
             explained: Callable[[float], bool] = lambda t: False,
             by_list: frozenset[str] = frozenset(),
             min_clients: int = 3, min_names: int = 2,
             problem_ends: float = 0.0) -> list[Finding]:
    """Run every rule. Returns all currently-true conditions."""
    findings: list[Finding] = []
    findings += rule_services_down(status)
    findings += rule_dns_unanswered(status)
    findings += rule_restarts(status, restarts_per_hour, planned, explained,
                              by_list)
    findings += rule_config_stale(status)
    findings += rule_console_unreachable(status)
    findings += rule_allowlist_issues(status)
    findings += rule_log_unreadable(status)
    findings += rule_identity(status)
    findings += rule_problem_rate(rate_info, threshold=problem_threshold,
                                  min_clients=min_clients,
                                  min_names=min_names, ends=problem_ends)
    findings += rule_peer_diverged(peer_diff)
    return findings


def carried(store) -> list[Finding]:
    """Conditions only the running service can see, as it last recorded them.

    Comparing with the peer takes an SSH session and happens in the service;
    another process has to take its word for the result.
    """
    return [_as_recorded(ev) for ev in store.open_events()
            if ev["fingerprint"] == "peer:diverged"]


def reconcile(store, findings: list[Finding],
              now: float | None = None, open_new: bool = True,
              role: str = "") -> dict:
    """Open what is true, close what no longer is.

    Closing matters as much as opening: an event that never resolves teaches
    people to ignore the badge. With alerts turned off nothing is opened,
    but what was opened before still closes when it is no longer true. What
    is only left out on a server of this `role` closes too, but it may well
    be as it was: nobody is told that it is over.
    """
    now = now or time.time()
    store.write_events()
    live = {f.fingerprint for f in findings}
    for f in findings if open_new else ():
        store.open_event(f.fingerprint, f.kind, f.severity, f.subject,
                         f.detail, now=now, parts=f.parts, seen=f.seen)
    closed = 0
    for ev in store.open_events():
        if ev["fingerprint"] not in live and store.close_event(
                ev["fingerprint"], now=now,
                tell=bool(of_role([_as_recorded(ev)], role))):
            closed += 1
    return {"open": len(live), "closed": closed}


# ---------------------------------------------------------------------------
# notifiers
# ---------------------------------------------------------------------------

class Notifier:
    """Delivery target for events.

    Subclass and implement `send`. The dispatcher remembers what each notifier
    accepted, so a transient failure is tried again instead of losing the
    alert, and the others do not get it twice.
    """

    name = "base"
    sends = True                # to somebody: not during planned work

    def __init__(self):
        # Events, while they are pending (see _which), and their ends.
        self.accepted: set[tuple[str, float]] = set()
        self.ended: set[tuple[str, float]] = set()
        self.retry_at = 0.0                 # monotonic

    def enabled(self) -> bool:
        return False

    def send(self, event: dict, lang: str = "en") -> bool:
        raise NotImplementedError

    def send_resolved(self, event: dict, lang: str = "en") -> bool:
        """That something that was told has ended. Short: the subject, and
        how long it lasted."""
        return self.send(resolved(event), lang)


def _which(event: dict) -> tuple[str, float]:
    """Names an event. Its id may change: see Store._change()."""
    return event["fingerprint"], event["started_at"]


def resolved(event: dict) -> dict:
    """An event that has ended, as a message of its own."""
    took = max(0, (event.get("resolved_at") or 0)
               - (event.get("started_at") or 0))
    n, unit_en, unit_fa = ((round(took / 3600, 1), "h", "ساعت")
                           if took >= 5400 else
                           (max(1, round(took / 60)), "min", "دقیقه"))
    return {**event, "severity": "resolved",
            "detail_en": f"Resolved after {n:g} {unit_en}.",
            "detail_fa": f"برطرف شد، پس از {i18n.fa(f'{n:g}')} {unit_fa}."}


class LogNotifier(Notifier):
    """Writes to the journal. The default, and always available.

    Keeping this as the live default means the dispatch path is exercised from
    the start, so wiring up a real transport later is a small change to a
    known-working mechanism.
    """

    name = "log"
    sends = False

    def __init__(self, enabled: bool = True):
        super().__init__()
        self._enabled = enabled

    def enabled(self) -> bool:
        return self._enabled

    def send(self, event: dict, lang: str = "en") -> bool:
        detail = event.get(f"detail_{lang}") or event.get("detail_en") or ""
        level = {"critical": logging.ERROR,
                 "warning": logging.WARNING}.get(event.get("severity"),
                                                 logging.INFO)
        log.log(level, "[%s] %s: %s", event.get("severity"),
                event.get("subject"), detail)
        return True


class WebhookNotifier(Notifier):
    """Generic JSON POST. Telegram, Slack and Gotify all fit behind this.

    Left disabled by default; a URL in the config turns it on.
    """

    name = "webhook"

    def __init__(self, url: str = "", timeout: float = 8.0,
                 template: str = ""):
        super().__init__()
        self.url = (url or "").strip()
        self.timeout = timeout
        self.template = template

    def enabled(self) -> bool:
        return bool(self.url)

    def payload(self, event: dict, lang: str) -> bytes:
        detail = event.get(f"detail_{lang}") or event.get("detail_en") or ""
        text = self.template or "[{severity}] {subject}: {detail}"
        body = {
            "severity": event.get("severity"),
            "kind": event.get("kind"),
            "subject": event.get("subject"),
            "detail": detail,
            "started_at": event.get("started_at"),
            "resolved_at": event.get("resolved_at"),
            "text": (i18n.RLM if lang == "fa" else "") + text.format(
                severity=event.get("severity", ""),
                subject=event.get("subject", ""), detail=detail),
        }
        return json.dumps(body).encode("utf-8")

    def send(self, event: dict, lang: str = "en") -> bool:
        if not self.enabled():
            return False
        req = urllib.request.Request(
            self.url, data=self.payload(event, lang),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log.warning("webhook notify failed: %s", exc)
            return False


class TelegramNotifier(Notifier):
    """Telegram bot API. Disabled until a token and chat id are configured.

    Included now so the shape is settled: when you want it, it is two config
    lines rather than new code.
    """

    name = "telegram"

    def __init__(self, token: str = "", chat_id: str = "",
                 timeout: float = 8.0):
        super().__init__()
        self.token = (token or "").strip()
        self.chat_id = (chat_id or "").strip()
        self.timeout = timeout

    def enabled(self) -> bool:
        return bool(self.token and self.chat_id)

    def send(self, event: dict, lang: str = "en") -> bool:
        if not self.enabled():
            return False
        detail = event.get(f"detail_{lang}") or event.get("detail_en") or ""
        if lang == "fa":
            detail = i18n.RLM + detail
        icon = {"critical": "⛔", "warning": "⚠️", "resolved": "✅"}.get(
            event.get("severity"), "ℹ️")
        text = f"{icon} {event.get('subject', '')}\n{detail}"
        data = json.dumps({"chat_id": self.chat_id, "text": text,
                           "disable_web_page_preview": True}).encode()
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{self.token}/sendMessage",
            data=data, headers={"Content-Type": "application/json"},
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.URLError, OSError, ValueError) as exc:
            log.warning("telegram notify failed: %s", exc)
            return False


# How long a notifier that failed is left alone. It may wait for a timeout,
# and the status poll waits with it.
RETRY_S = 60


# Shown on the dashboard like any other, and never told by a message, neither
# that it began nor that it ended: nobody has to act on it at once.
UNTOLD = frozenset({"peer:not-compared", "usage:unusual", "health:games"})
# Of these, the ones that other systems are not given either when they ask
# (apiv1.py, /metrics), and that say nothing about this server's own health.
HERE_ONLY = frozenset({"usage:unusual", "health:games"})


def outside(events: list[dict]) -> list[dict]:
    """The events that others may be told of."""
    return [e for e in events if e["fingerprint"] not in HERE_ONLY]


def dispatch(store, notifiers: list[Notifier], lang: str = "en",
             min_severity: str = "warning", quiet: bool = False,
             ends_since: float | None = None,
             hold: Callable[[dict], bool] = lambda _ev: False) -> dict:
    """Send pending events to every enabled notifier.

    An event is marked notified only when every enabled notifier accepted it.
    One that failed gets it again after RETRY_S, for as long as the condition
    is open. The journal always succeeds, so one success must not count for
    all.

    `quiet`: planned work is going on. The journal gets what begins as
    always, nobody else gets anything, and what is still true afterwards is
    told then. `ends_since`: from when on an end is still news. `hold(event)`:
    this one may only be left over from the work; not told yet.
    """
    now = time.monotonic()
    order = {s: i for i, s in enumerate(SEVERITIES)}
    cutoff = order.get(min_severity, 1)
    active = [n for n in notifiers if n.enabled()]
    sent = 0
    skipped = 0
    if not active:
        return {"sent": 0, "skipped": 0, "notifiers": []}
    pending = [ev for ev in store.events_pending_notification()
               if ev["fingerprint"] not in UNTOLD]
    for n in active:
        n.accepted &= set(map(_which, pending))
    for ev in pending:
        if order.get(ev.get("severity"), 2) > cutoff:
            skipped += 1
            continue
        delivered = False
        for n in active:
            if (_which(ev) in n.accepted or now < n.retry_at
                    or n.sends and (quiet or hold(ev))):
                continue
            try:
                ok = n.send(ev, lang)
            except Exception as exc:  # noqa: BLE001 - a notifier must not kill the poller
                log.warning("notifier %s raised: %s", n.name, exc)
                ok = False
            if ok:
                n.accepted.add(_which(ev))
                delivered = True
            else:
                n.retry_at = now + RETRY_S
        sent += delivered
        if (all(_which(ev) in n.accepted for n in active)
                and store.mark_notified(ev["id"])):
            # It may come again, when something is added to it.
            for n in active:
                n.accepted.discard(_which(ev))
    sent += _dispatch_ends(
        store, active, lang, now, quiet,
        time.time() - ENDS_KEPT_S if ends_since is None else ends_since)
    return {"sent": sent, "skipped": skipped,
            "notifiers": [n.name for n in active]}


# An end that could not be told in this time is not news any more.
ENDS_KEPT_S = 3600


def _dispatch_ends(store, active: list[Notifier], lang: str,
                   now: float, quiet: bool, since: float) -> int:
    """Tell, once, that something that was told has ended."""
    pending = store.events_pending_resolution(since)
    for n in active:
        n.ended &= set(map(_which, pending))
    sent = 0
    for ev in pending:
        delivered = False
        for n in active:
            if (_which(ev) in n.ended or now < n.retry_at
                    or quiet and n.sends):
                continue
            try:
                ok = n.send_resolved(ev, lang)
            except Exception as exc:  # noqa: BLE001 - a notifier must not kill the poller
                log.warning("notifier %s raised: %s", n.name, exc)
                ok = False
            if ok:
                n.ended.add(_which(ev))
                delivered = True
            else:
                n.retry_at = now + RETRY_S
        sent += delivered
        if (all(_which(ev) in n.ended for n in active)
                and store.mark_resolution_notified(ev["id"])):
            for n in active:
                n.ended.discard(_which(ev))
    return sent


def build_notifiers(cfg) -> list[Notifier]:
    """Assemble notifiers from config. Only `log` is on by default."""
    out: list[Notifier] = [LogNotifier(enabled=cfg.alerts_log)]
    if getattr(cfg, "alerts_webhook_url", ""):
        out.append(WebhookNotifier(cfg.alerts_webhook_url,
                                   template=cfg.alerts_webhook_template))
    if getattr(cfg, "alerts_telegram_token", ""):
        out.append(TelegramNotifier(cfg.alerts_telegram_token,
                                    cfg.alerts_telegram_chat))
    return out
