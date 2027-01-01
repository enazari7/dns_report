"""Bilingual server messages.

Anything the server generates that a human reads - guard blockers, warnings,
lookup verdicts - is returned as ``{"en": ..., "fa": ...}``. The browser picks
the active language and falls back to English. Static UI labels live in the JS
catalog instead; only generated, parameterised text needs to come from here.

Keeping both languages in the payload rather than negotiating a locale means
switching language in the UI is instant and needs no refetch.
"""

from __future__ import annotations

import re
import time
from collections.abc import Sequence

Msg = dict[str, str]
LANGS = ("en", "fa")
DEFAULT_LANG = "en"


def M(en: str, fa: str) -> Msg:
    """One message in both languages."""
    return {"en": en, "fa": fa}


_FRACTION = re.compile(r"[+-]?\d+\.\d+")


def fa(n: object) -> str:
    """A count in Persian digits, for the Persian half of a message. A number
    with a fraction has the Persian sign, as on the page; what has more in it
    (an address, a version, a time) keeps its points."""
    text = str(n)
    if _FRACTION.fullmatch(text):
        text = text.replace(".", "٫")
    return text.translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))


def lasted(secs: float) -> Msg:
    """How long, in the largest unit that says it, as the page writes it
    (static/common.js span()): 45 minutes, 2.5 hours, 5.6 days."""
    if secs < 5400:
        n, en, persian = max(1, int(secs // 60)), "minute", "دقیقه"
    elif secs < 172800:
        n, en, persian = secs / 3600, "hour", "ساعت"
    else:
        n, en, persian = secs / 86400, "day", "روز"
    text = f"{round(n, 1) if n < 9.95 else round(n):g}"
    return M(f"{text} {en}{'' if text == '1' else 's'}", f"{fa(text)} {persian}")


def at(ts: float, fmt: str = "%H:%M") -> Msg:
    """A time of this server, with its zone: a browser or a phone elsewhere
    would read it as its own. In Persian with Persian digits, kept in order."""
    text = time.strftime(f"{fmt} %Z", time.localtime(ts)).strip()
    return {"en": text, "fa": f"\u2066{fa(text)}\u2069"}


# The start of a Persian message. An app that takes the direction from the
# first letter would lay out "dnsdist در …" left to right.
RLM = "\u200f"


def plain(text: str) -> Msg:
    """A string with no translation available (a path, a shell error).
    Shown as-is in both languages."""
    return {"en": text, "fa": text}


def peer_shut_out(name: str, host: str) -> Msg:
    return M(f"{name} ({host}) is paired with this server and is not on this "
             "list: its calls will be refused. \"Apply to both\", a sync and "
             "the hourly comparison then no longer work from there; from "
             f"here they still do. Add {host} to the list to keep both ways.",
             f"{ltr(name)} ({ltr(host)}) با این سرور جفت است و در این فهرست "
             "نیست: درخواست‌هایش رد می‌شود. «اعمال روی هر دو»، یکسان کردن دو لیست و "
             "مقایسهٔ ساعتی دیگر از آن‌جا کار نمی‌کند؛ از این‌جا هنوز کار "
             f"می‌کند. برای حفظ هر دو جهت {ltr(host)} را به فهرست اضافه کن.")


def ltr(text: object) -> str:
    """A path, an address or a program's own words inside a Persian
    sentence: isolated, so that they keep their order."""
    return f"\u2066{text}\u2069"


def size(n: float) -> Msg:
    """Bytes as the page writes them (static/common.js bytes()): 512 B,
    1.4 MB, 120 KB, 5 GB. Units of 1024, one decimal under 10 and none
    above; in Persian with Persian digits, kept together."""
    units = ("B", "KB", "MB", "GB", "TB")
    i, v = 0, abs(float(n))
    while v >= 1024 and i < len(units) - 1:
        v, i = v / 1024, i + 1
    v = (round(v, 1) if v < 9.95 else round(v)) if i else round(v)
    if v >= 1024 and i < len(units) - 1:
        v, i = round(v / 1024, 1), i + 1
    text = ("-" if n < 0 else "") + f"{v:g}"
    persian = fa(text).replace(".", "٫")
    return M(f"{text} {units[i]}", ltr(f"{persian} {units[i]}"))


def failed_with(en: str, fa: str, why: object) -> Msg:
    """A sentence of ours, then what a program or the system said, which
    has no translation: isolated in the Persian one. `why` may be a message
    of ours as well."""
    return M(f"{en}: {pick(why) if isinstance(why, dict) else why}",
             f"{fa}: {fa_part(why)}")


def fa_part(what: object) -> str:
    """Something inside a Persian sentence: a message of ours in Persian,
    anything else as it is, isolated."""
    return what["fa"] if isinstance(what, dict) else ltr(what)


def pick(msg: Msg | str | None, lang: str = DEFAULT_LANG) -> str:
    if msg is None:
        return ""
    if isinstance(msg, str):
        return msg
    return msg.get(lang) or msg.get("en") or ""


def other_words(text: str) -> str:
    """The Persian of a text that was written down in English only (a row of
    the audit log), if it is one of the fixed ones of this file, or several
    of them put together with " | ". Else nothing: one with a name or a
    number in it is not known here."""
    if not _FIXED:
        _FIXED.update((v["en"], v["fa"]) for v in list(globals().values())
                      if isinstance(v, dict) and set(v) == {"en", "fa"})
    said = [_FIXED.get(part) for part in (text or "").split(" | ")]
    return " | ".join(said) if all(said) else ""


_FIXED: dict[str, str] = {}


def pick_all(msgs: list[Msg | str] | None,
             lang: str = DEFAULT_LANG) -> list[str]:
    return [pick(m, lang) for m in (msgs or [])]


def normalize_lang(value: str | None) -> str:
    v = (value or "").strip().lower()
    if v.startswith("fa") or v in ("persian", "farsi", "ir"):
        return "fa"
    return "en"


# ---------------------------------------------------------------------------
# Messages reused in more than one place. Parameterised ones are built at the
# call site with M(); these are the fixed ones.
# ---------------------------------------------------------------------------

SNI_ONLY = M(
    "sniproxy can only route TLS (via SNI) or HTTP (via a Host header). If "
    "this host speaks a raw binary protocol or uses UDP, proxying it will "
    "make things worse, not better.",
    "sniproxy فقط می‌تواند TLS (از طریق SNI) یا HTTP (از طریق هدر Host) را "
    "مسیریابی کند. اگر این میزبان یک پروتکل باینری خام حرف می‌زند یا از UDP "
    "استفاده می‌کند، پروکسی‌کردنش وضع را بدتر می‌کند، نه بهتر.")

OBSERVE_FIRST = M(
    "Add this only after observing a real failure for this exact name. "
    "Speculative additions are what broke Clash of Clans, the CODM "
    "downloader and CODM voice chat.",
    "این را فقط بعد از مشاهده‌ی یک خرابی واقعی برای همین نام دقیق اضافه کن. "
    "اضافه‌کردن حدسی همان کاری است که Clash of Clans، دانلودر CODM و چت صوتی "
    "CODM را از کار انداخت.")

READ_ONLY = M(
    "A viewer changes nothing. Sign in as an admin to make changes.",
    "این کاربر فقط مشاهده می‌کند. برای اعمال تغییر با حساب مدیر وارد شو.")

NO_EXPORT = M("An admin has switched the CSV off for support.",
              "مدیر خروجی CSV را برای پشتیبانی خاموش کرده است.")
SUPPORT_READS = M(
    "A support account changes nothing. An admin has to do this.",
    "حساب پشتیبانی چیزی را عوض نمی‌کند. این کار با مدیر است.")

PEER_NOT_SET = M(
    "No second server is set up. See Settings.",
    "سرور دومی تنظیم نشده. بخش تنظیمات را ببین.")

MIRROR_PEER = M(
    "Remember to make the same change on the other server - clients "
    "alternate between the two nameservers, and a divergent list produces "
    "intermittent behaviour.",
    "یادت باشد همین تغییر را روی سرور دیگر هم اعمال کنی. کلاینت‌ها بین دو "
    "سرور جابه‌جا می‌شوند و لیست ناهمگون باعث رفتار متناوب و گیج‌کننده "
    "می‌شود.")

DISABLE_NOTE = M(
    "Disabling stops spoofing this name; clients will resolve it normally "
    "again. Apply the same change on the other server.",
    "غیرفعال‌کردن، جعل پاسخ برای این نام را متوقف می‌کند و کلاینت‌ها دوباره "
    "آن را به شکل عادی resolve می‌کنند. همین تغییر را روی سرور دیگر هم اعمال "
    "کن.")

PERMITTED_HINT = M(
    "If DNS works but nothing appears in the proxy feed for this client, "
    "check that its IP is in the MikroTik 'Permited' address-list. Port 53 is "
    "open to all, but the DNAT for 80/443 is gated on that list.",
    "اگر DNS کار می‌کند ولی هیچ چیزی برای این کلاینت در فید پروکسی ظاهر "
    "نمی‌شود، بررسی کن که آی‌پی‌اش در address-list با نام Permited روی "
    "MikroTik باشد. پورت ۵۳ برای همه باز است، اما DNAT پورت‌های ۸۰ و ۴۴۳ به "
    "آن لیست وابسته است.")

PASTE_HINT = M(
    "Run this on the other server and paste the whole output:\n"
    "    cat /etc/smartdns/domains.txt",
    "این را روی سرور دیگر اجرا کن و تمام خروجی را اینجا بچسبان:\n"
    "    cat /etc/smartdns/domains.txt")


def bare_root_warning(target: str, subs: list[str]) -> Msg:
    en = (f"{target} is a bare root, not an FQDN. It will capture EVERY "
          "subdomain under it, now and in future - including any UDP or "
          "non-SNI service you have not seen yet. This is exactly how CODM "
          "voice chat and the CODM downloader were broken.")
    persian = (f"{target} یک ریشه‌ی خالی است، نه یک FQDN. تمام زیردامنه‌های زیر آن "
          "را می‌گیرد، هم اکنون و هم در آینده — از جمله هر سرویس UDP یا بدون "
          "SNI که هنوز ندیده‌ای. دقیقاً همین کار چت صوتی CODM و دانلودر CODM "
          "را از کار انداخت.")
    if subs:
        shown = ", ".join(subs[:20]) + (" ..." if len(subs) > 20 else "")
        en += f" Subdomains already observed under it ({len(subs)}): {shown}"
        persian += (f" زیردامنه‌هایی که تا حالا زیر آن دیده شده ({fa(len(subs))}): "
               f"{shown}")
    else:
        en += (" No subdomains have been observed under it yet, which means "
               "you cannot see what you are about to capture.")
        persian += (" هنوز هیچ زیردامنه‌ای زیر آن دیده نشده، یعنی نمی‌توانی ببینی "
               "دقیقاً چه چیزی را داری می‌گیری.")
    return M(en, persian)


def safer_alternative(target: str) -> Msg:
    return M(
        f"Safer alternative: list the exact FQDN you saw failing instead of "
        f"{target}.",
        f"گزینه‌ی امن‌تر: به‌جای {target} همان FQDN دقیقی را که خراب دیدی وارد "
        f"کن.")


def already_listed(target: str) -> Msg:
    return M(
        f"{target} is already listed on its own line.",
        f"{target} از قبل روی خط مستقل خودش در لیست هست.")


def already_covered(target: str, cover: str) -> Msg:
    return M(
        f"{target} is already covered by the existing suffix {cover!r} - a "
        "suffix matches every subdomain under it, so this line would change "
        "nothing.",
        f"{target} از قبل توسط پسوند موجود «{cover}» پوشش داده شده. یک پسوند "
        "همه‌ی زیردامنه‌های زیر خودش را می‌گیرد، پس این خط هیچ تغییری ایجاد "
        "نمی‌کند.")


def invalid_hostname(target: str) -> Msg:
    return M(
        f"{target!r} is not a valid hostname. Expected something like "
        "sg.msdkfaas.com - no scheme, no port, no path, no wildcard.",
        f"«{target}» یک نام میزبان معتبر نیست. چیزی مثل sg.msdkfaas.com انتظار "
        "می‌رود — بدون پروتکل، بدون پورت، بدون مسیر، بدون wildcard.")


LOOKUP_RESOLVER = M(
    "Only an admin may ask a resolver other than this server's own.",
    "فقط مدیر می‌تواند از resolver دیگری جز خود این سرور بپرسد.")


PROBE_RESOLVER = M(
    "Only an admin may probe through a resolver other than the configured "
    "one.",
    "فقط مدیر می‌تواند بررسی را با resolver دیگری جز مقدار تنظیم‌شده انجام "
    "دهد.")


def still_covered(pairs: list[tuple[str, str]]) -> Msg:
    """`pairs` is (name, the suffix that stays and covers it)."""
    shown = ", ".join(f"{n} ({c})" for n, c in pairs[:20])
    shown += " ..." if len(pairs) > 20 else ""
    return M(
        "Still proxied after this change, because a broader suffix (in "
        f"brackets) stays in the list: {shown}",
        "بعد از این تغییر هم پروکسی می‌شود، چون پسوند گسترده‌تری (داخل پرانتز) "
        f"در لیست می‌ماند: {shown}")


def subsumes(target: str, captured: list[str]) -> Msg:
    shown = ", ".join(captured[:20]) + (" ..." if len(captured) > 20 else "")
    return M(
        f"{target} is shorter than {len(captured)} existing entries and will "
        f"subsume them: {shown}. They become redundant but stay harmless.",
        f"{target} کوتاه‌تر از {fa(len(captured))} ورودی موجود است و آن‌ها را در "
        f"خود می‌گیرد: {shown}. آن‌ها زائد می‌شوند ولی بی‌خطر باقی می‌مانند.")


def empty_domain() -> Msg:
    return M("Empty domain.", "دامنه خالی است.")


def not_active_entry(target: str, cover: str | None) -> Msg:
    cov_en = cover or "no match"
    cov_fa = cover or "چیزی پیدا نشد"
    return M(
        f"{target} is not an active entry in this file. Suffix matching means "
        f"it may be covered by a broader entry - check: {cov_en}",
        f"{target} یک ورودی فعال در این فایل نیست. به‌خاطر تطبیق پسوندی ممکن "
        f"است توسط یک ورودی گسترده‌تر پوشش داده شده باشد — بررسی: {cov_fa}")


# -- lookup -----------------------------------------------------------------

def verdict_proxied(matched: str, spoof_ip: str) -> Msg:
    ip = spoof_ip or "this server's public IP"
    ip_fa = spoof_ip or "آی‌پی عمومی این سرور"
    return M(
        f"PROXIED - matches the active suffix {matched!r}. dnsdist should be "
        f"answering A with {ip} and suppressing AAAA/HTTPS/SVCB.",
        f"پروکسی می‌شود — با پسوند فعال «{matched}» تطبیق دارد. dnsdist باید "
        f"رکورد A را با {ip_fa} پاسخ بدهد و AAAA/HTTPS/SVCB را حذف کند.")


def verdict_not_proxied() -> Msg:
    return M(
        "NOT PROXIED - no active suffix matches. This name resolves normally "
        "via the upstream resolvers.",
        "پروکسی نمی‌شود — هیچ پسوند فعالی تطبیق ندارد. این نام به‌شکل عادی از "
        "طریق resolverهای بالادست حل می‌شود.")


def warn_matched_not_spoofed(target: str, matched: str, ip: str) -> Msg:
    ip_en = ip or "the expected public IP"
    ip_fa = ip or "آی‌پی عمومی مورد انتظار"
    return M(
        f"{target} matches {matched!r} but the A answer does not contain "
        f"{ip_en}. Either the config on disk has not been applied (check the "
        "staleness banner), or you are querying a resolver that is not this "
        "server.",
        f"{target} با «{matched}» تطبیق دارد اما پاسخ A شامل {ip_fa} نیست. یا "
        "کانفیگ روی دیسک اعمال نشده (بنر بالای صفحه را ببین)، یا داری از "
        "resolverی می‌پرسی که این سرور نیست.")


def warn_spoofed_not_matched(target: str, ip: str) -> Msg:
    return M(
        f"{target} matches no suffix yet resolves to {ip}. A CNAME target is "
        "not matched by this system - matching is on the query name only - so "
        "check whether a broader entry is in the generated file.",
        f"{target} با هیچ پسوندی تطبیق ندارد ولی به {ip} حل می‌شود. این سیستم "
        "هدف CNAME را تطبیق نمی‌دهد — تطبیق فقط روی نام پرسش انجام می‌شود — پس "
        "بررسی کن آیا ورودی گسترده‌تری در فایل تولیدشده هست یا نه.")


def warn_aaaa_present() -> Msg:
    return M(
        "AAAA returned answers for a proxied name. It should be suppressed; "
        "if the client follows IPv6 it will bypass the proxy entirely.",
        "برای یک نام پروکسی‌شده، AAAA پاسخ برگردانده. باید حذف می‌شد؛ اگر "
        "کلاینت سراغ IPv6 برود کلاً از پروکسی عبور می‌کند.")


def warn_bare_root_lookup(target: str) -> Msg:
    return M(
        f"{target} is a bare root. Listing it would capture every subdomain, "
        "including UDP and non-SNI services.",
        f"{target} یک ریشه‌ی خالی است. وارد کردنش همه‌ی زیردامنه‌ها را می‌گیرد، "
        "از جمله سرویس‌های UDP و بدون SNI.")


# -- apply / write path -----------------------------------------------------

def apply_blocked() -> Msg:
    return M("plan has unresolved blockers",
             "این طرح ایرادهای حل‌نشده دارد")


def file_changed() -> Msg:
    return M(
        "domains.txt changed after this plan was built. Re-run the preview so "
        "you are reviewing the current file.",
        "فایل domains.txt بعد از ساختن این طرح تغییر کرده. پیش‌نمایش را دوباره "
        "بگیر تا فایل فعلی را بررسی کنی.")


def backup_failed(err: str) -> Msg:
    return M(f"backup failed, nothing written: {err}",
             f"گرفتن پشتیبان شکست خورد، هیچ چیزی نوشته نشد: {err}")


def script_failed(script: str, rc: int) -> Msg:
    return M(
        f"{script} exited {rc}; restoring backup",
        f"{script} با کد {rc} خارج شد؛ پشتیبان برگردانده می‌شود")


def not_restored(first: Msg | None, why: object, backup: str) -> Msg:
    """A change failed, and so did putting the old list back."""
    first = M(pick(first).rstrip("."), fa_part(first or "").rstrip("."))
    return M(
        f"{first['en']}. But the old list could NOT be put back: {why}. The "
        "new list is still in place, whole, and the services may not run "
        "with it. Free some space if the disk is full, then restore "
        f"{backup} (Backups).",
        f"{first['fa']}. ولی لیست قبلی برنگشت: {ltr(why)}. لیست "
        "جدید، کامل، سر جایش است و شاید سرویس‌ها با آن کار نکنند. اگر دیسک پر "
        f"است کمی جا باز کن و بعد {ltr(backup)} را برگردان (پشتیبان‌ها).")


def edit_kept(first: Msg | str | None, backup: str) -> Msg:
    """Somebody had edited the list while a change that failed was running."""
    first = M(pick(first).rstrip("."), fa_part(first or "").rstrip("."))
    if not backup:
        return M(f"{first['en']}. Somebody had edited the list meanwhile, and "
                 "no copy of that edit could be kept.",
                 f"{first['fa']}. کسی در این میان لیست را ویرایش کرده بود و نشد "
                 "نسخه‌ای از آن ویرایش نگه داشته شود.")
    return M(f"{first['en']}. Somebody had edited the list meanwhile: that "
             f"edit is in {backup} (Backups).",
             f"{first['fa']}. کسی در این میان لیست را ویرایش کرده بود: آن "
             f"ویرایش در {ltr(backup)} است (پشتیبان‌ها).")


def restart_failed(unit: str) -> Msg:
    return M(f"systemctl restart {unit} failed with the new list.",
             f"دستور {ltr(f'systemctl restart {unit}')} با لیست جدید شکست "
             "خورد.")


def _running(units: Sequence[str], failed: str, made: bool,
             again: dict[str, bool]) -> Msg:
    """Which list each service runs with, after the restart of `failed` did
    not work: those before it had been restarted with the new list already.
    `again`: how the restarts with the old list went; `made`: whether the
    update script had worked with it."""
    new, old, unsure, down = [], [], [], []
    for i, unit in enumerate(units):
        if unit in again:
            (down if not again[unit] else old if made else unsure).append(unit)
        elif unit == failed:
            down.append(unit)
        else:
            (new if i < list(units).index(failed) else old).append(unit)
    said = [M(f"{en}: {', '.join(which)}.",
              f"{fa}: {'، '.join(map(ltr, which))}.")
            for which, en, fa in (
                (old, "Running with the old list", "با لیست قبلی کار می‌کند"),
                (new, "Running with the new list", "با لیست جدید کار می‌کند"),
                (unsure, "Running, not known with which list",
                 "کار می‌کند، معلوم نیست با کدام لیست"),
                (down, "Did not start, so probably not running",
                 "شروع نشد، پس احتمالاً کار نمی‌کند")) if which]
    return M(" ".join(m["en"] for m in said), " ".join(m["fa"] for m in said))


def and_running(first: Msg, units: Sequence[str], failed: str) -> Msg:
    """`first` says that the new list is still on the disk."""
    now = _running(units, failed, False, {})
    return M(f"{first['en']} {now['en']}", f"{first['fa']} {now['fa']}")


def rolled_back(units: Sequence[str], failed: str, script: str, made: bool,
                tried: dict[str, bool]) -> Msg:
    """A restart failed, and the old list is on the disk again. How that
    went, for a change made here, on the other server or over SSH."""
    first, bad = restart_failed(failed), [u for u in units
                                          if tried.get(u) is False]
    if made and not bad:
        return M(
            f"{first['en']} So the old list was put back and the services "
            "were restarted with it: the list on the disk and the one that "
            "runs are those from before this change. Why it failed: "
            f"journalctl -u {failed} -n 50",
            f"{first['fa']} پس لیست قبلی برگردانده شد و سرویس‌ها با آن دوباره "
            "راه افتادند: لیست روی دیسک و لیست در حال کار، همان‌های پیش از این "
            f"تغییر هستند. علت شکست: {ltr(f'journalctl -u {failed} -n 50')}")
    now = _running(units, failed, made, tried)
    again = M("(or press \"Activate again\" on that server's page)",
              "(یا «فعال‌سازی دوباره» را در صفحهٔ همان سرور بزن)")
    if made:
        why = f"journalctl -u {bad[0]} -n 50"
        do = f"systemctl restart {' '.join(bad)}"
        todo = M(f"the same with both lists, so look for another reason: "
                 f"{why}; correct it, then run: {do} {again['en']}",
                 "با هر دو لیست همین شد، پس دنبال علت دیگری بگرد: "
                 f"{ltr(why)}؛ آن را درست کن و بعد اجرا کن: {ltr(do)} "
                 f"{again['fa']}")
        if failed not in bad:
            todo = M(f"see why: {why}; correct it, then run: {do} "
                     f"{again['en']}",
                     f"علت را ببین: {ltr(why)}؛ آن را درست کن و بعد اجرا کن: "
                     f"{ltr(do)} {again['fa']}")
    else:
        do = f"systemctl restart {' '.join(units)}"
        todo = M(f"{script} failed with the old list too. Run it by hand and "
                 f"correct what it says, then run: {do} {again['en']}",
                 f"{ltr(script)} با لیست قبلی هم شکست خورد. آن را دستی اجرا کن "
                 f"و چیزی را که می‌گوید درست کن، بعد اجرا کن: {ltr(do)} "
                 f"{again['fa']}")
    return M(
        f"{first['en']} The old list was put back, but the services are not "
        f"all right with it either. On the disk: the old list. {now['en']} "
        f"Nothing more is tried by itself. What to do: {todo['en']}",
        f"{first['fa']} لیست قبلی برگردانده شد، ولی وضع سرویس‌ها با آن هم درست "
        f"نشد. روی دیسک: لیست قبلی. {now['fa']} دیگر چیزی خودبه‌خود امتحان "
        f"نمی‌شود. چه کار کنی: {todo['fa']}")


def peer_reminder(peer_name: str) -> Msg:
    return M(
        f"Make the same change on {peer_name} as well, at least 3 minutes "
        "later: clients alternate between the two nameservers, and one of "
        "them has to answer at any time.",
        f"همین تغییر را دست‌کم ۳ دقیقه بعد روی {ltr(peer_name)} هم انجام بده: "
        "کلاینت‌ها بین دو سرور جابه‌جا می‌شوند و همیشه باید یکی از آن‌ها جواب "
        "بدهد.")


def stale_message(unit: str, started_ago: Msg | str,
                  config_ago: Msg | str) -> Msg:
    return M(
        f"{unit} started {pick(started_ago)} but its config was modified "
        f"{pick(config_ago)}. The process is still serving the OLD routing "
        f"table. Run the update script and restart {unit}.",
        f"سرویس {unit} {pick(started_ago, 'fa')} شروع شده اما کانفیگش "
        f"{pick(config_ago, 'fa')} تغییر "
        f"کرده. این پروسه هنوز جدول مسیریابی قدیمی را سرو می‌کند. اسکریپت "
        f"update را اجرا کن و {unit} را ری‌استارت کن.")


def fresh_message(unit: str) -> Msg:
    return M(f"{unit} is running config no older than itself.",
             f"سرویس {unit} کانفیگی را اجرا می‌کند که از خودش قدیمی‌تر نیست.")


def unknown_start(unit: str) -> Msg:
    return M(f"{unit} start time unknown - is it running?",
             f"زمان شروع {unit} نامعلوم است — آیا در حال اجراست؟")


def portwatch_known_bad(port: int, count: int, what: Msg) -> Msg:
    return M(
        f"{count} unanswered SYNs to :{port} - {what['en']}. Do NOT proxy "
        "this host; it must stay on the direct path.",
        f"{fa(count)} بسته‌ی SYN بی‌پاسخ به پورت {port} — {what['fa']}. این میزبان را "
        "پروکسی نکن؛ باید روی مسیر مستقیم بماند.")


def portwatch_unknown(port: int, count: int) -> Msg:
    return M(
        f"{count} unanswered SYNs to :{port}. sniproxy only listens on 80/443, "
        "so if this is the game's real data channel, adding a domain will not "
        "help - the traffic never reaches sniproxy. Check whether the port is "
        "blocked upstream instead.",
        f"{fa(count)} بسته‌ی SYN بی‌پاسخ به پورت {port}. sniproxy فقط روی ۸۰ و ۴۴۳ "
        "گوش می‌دهد، پس اگر این کانال دادهٔ واقعی بازی است، اضافه‌کردن دامنه "
        "کمکی نمی‌کند — ترافیک هرگز به sniproxy نمی‌رسد. در عوض بررسی کن آیا "
        "پورت در بالادست بسته شده.")


def portwatch_fine() -> Msg:
    return M("answered - fine", "پاسخ داده شد — مشکلی نیست")


def peer_in_sync() -> Msg:
    return M("Both servers carry an identical active list.",
             "هر دو سرور لیست فعال یکسانی دارند.")


def peer_diverged(n_mine: int, n_theirs: int, mine: str, theirs: str) -> Msg:
    return M(
        f"{n_mine} entries only on {mine}, {n_theirs} only on {theirs}. "
        "Clients alternate between the two nameservers, so this produces "
        "intermittent behaviour.",
        f"{fa(n_mine)} ورودی فقط روی {mine}، و {fa(n_theirs)} ورودی فقط روی {theirs}. "
        "کلاینت‌ها بین دو سرور جابه‌جا می‌شوند، پس این باعث رفتار متناوب "
        "می‌شود.")


# -- groups and enable/disable ---------------------------------------------

def not_disabled(target: str) -> Msg:
    return M(
        f"{target} is not a disabled entry, so there is nothing to re-enable.",
        f"{target} یک ورودی غیرفعال‌شده نیست، پس چیزی برای فعال‌کردن مجدد وجود "
        f"ندارد.")


def no_group_named() -> Msg:
    return M("No group name given.", "نام گروه داده نشده است.")


def bad_group_name(group: str) -> Msg:
    return M(
        f"{group!r} is not a usable group name. Use letters, digits, dot, dash "
        "or underscore, up to 40 characters.",
        f"«{group}» نام گروه قابل استفاده‌ای نیست. از حرف، رقم، نقطه، خط تیره یا "
        "زیرخط استفاده کن، حداکثر ۴۰ نویسه.")


def group_not_found(group: str, known: list) -> Msg:
    have_en = ", ".join(known) if known else "none defined yet"
    have_fa = "، ".join(known) if known else "هنوز هیچ گروهی تعریف نشده"
    return M(
        f"No group called {group!r} in this file. Groups present: {have_en}.",
        f"گروهی با نام «{group}» در این فایل نیست. گروه‌های موجود: {have_fa}.")


def group_already_off(group: str) -> Msg:
    return M(
        f"Every entry in {group!r} is already disabled.",
        f"همه‌ی ورودی‌های گروه «{group}» از قبل غیرفعال هستند.")


def group_already_on(group: str) -> Msg:
    return M(
        f"Every entry in {group!r} is already active.",
        f"همه‌ی ورودی‌های گروه «{group}» از قبل فعال هستند.")


def group_disable_warning(group: str, count: int) -> Msg:
    return M(
        f"This switches OFF all {count} entries in {group!r} at once. Those "
        "names will stop being proxied and will resolve normally again. That is "
        "the right move when a whole game got worse after a change, and the "
        "wrong one if only a single host is at fault.",
        f"این کار هر {fa(count)} ورودی گروه «{group}» را یکجا خاموش می‌کند. آن نام‌ها "
        "دیگر پروکسی نمی‌شوند و به‌شکل عادی resolve خواهند شد. اگر یک بازی کامل "
        "بعد از یک تغییر بدتر شده این حرکت درستی است، و اگر فقط یک میزبان "
        "مشکل دارد حرکت اشتباهی است.")


def group_enable_warning(group: str, count: int) -> Msg:
    return M(
        f"This switches ON all {count} disabled entries in {group!r}. Each one "
        "means routing that name through the proxy again - including any that "
        "were disabled because they broke something.",
        f"این کار هر {fa(count)} ورودی غیرفعال گروه «{group}» را روشن می‌کند. هر کدام "
        "یعنی عبور دادن آن نام از پروکسی — از جمله آن‌هایی که چون چیزی را خراب "
        "کردند غیرفعال شده بودند.")


NO_DUPLICATES = M("The list has no duplicate lines.",
                  "لیست هیچ خط تکراری ندارد.")


def dedupe_note(lines: int, names: int) -> Msg:
    return M(
        f"{lines} repeated line(s) are commented out, not deleted. The first "
        f"line of each name stays, with its comment and group. The same "
        f"{names} names stay proxied.",
        f"{fa(lines)} خط تکراری به توضیح تبدیل می‌شود و حذف نمی‌شود. خط اول هر "
        f"نام با توضیح و گروهش می‌ماند. همان {fa(names)} نام همچنان پروکسی "
        "می‌شوند.")


NOTHING_CHOSEN = M("No entry was chosen.", "هیچ موردی انتخاب نشده.")


def not_redundant(names: list[str]) -> Msg:
    shown = ", ".join(names[:20]) + (" ..." if len(names) > 20 else "")
    return M(
        f"No other entry covers these, so they would stop being proxied: "
        f"{shown}. Nothing was changed; load the list again.",
        f"هیچ مورد دیگری این‌ها را پوشش نمی‌دهد و از پروکسی می‌افتادند: {shown}. "
        "چیزی تغییر نکرد؛ لیست را دوباره بارگذاری کن.")


def redundant_note(n: int) -> Msg:
    return M(
        f"{n} covered entries are commented out, not deleted. Every one stays "
        "proxied through the broader suffix named in its line.",
        f"{fa(n)} مورد تکراری به توضیح تبدیل می‌شود و حذف نمی‌شود. همه همچنان با "
        "پسوند گسترده‌تری که در خطشان نوشته می‌شود پروکسی می‌شوند.")


def restore_one_server(peer_name: str, compared: bool = True) -> Msg:
    """`compared`: the dashboard can look at the other list by itself."""
    first = M(f"This puts the backup back on this server only; {peer_name} is "
              "not changed. ",
              "این کار پشتیبان را فقط روی همین سرور برمی‌گرداند؛ "
              f"{ltr(peer_name)} تغییر نمی‌کند. ")
    then = M("Afterwards the two lists are compared by themselves, and a "
             "difference shows as a problem. Compare servers is where the two "
             "are made the same again.",
             "بعد از آن دو لیست خودبه‌خود با هم مقایسه می‌شوند و اگر فرق داشته "
             "باشند به‌عنوان مشکل نشان داده می‌شود. یکی کردن دوبارهٔ آن‌ها در "
             "«مقایسهٔ دو سرور» است.") if compared else M(
             "Look at the two lists under Compare servers afterwards: the "
             "dashboard cannot reach the other one by itself.",
             "بعد از آن دو لیست را در «مقایسهٔ دو سرور» ببین: داشبورد خودش به "
             "سرور دیگر دسترسی ندارد.")
    return M(first["en"] + then["en"], first["fa"] + then["fa"])


DEDUPE_ONE_SERVER = M(
    "The other server's file may have different duplicates. Remove them "
    "there, in its own dashboard.",
    "فایل سرور دیگر ممکن است تکراری‌های دیگری داشته باشد. همان‌جا، در داشبورد "
    "خودش، حذفشان کن.")


def add_to_group(target: str, group: str, has: int) -> Msg:
    if has:
        return M(f"{target} goes into the group {group!r}, which has {has} "
                 f"name{'' if has == 1 else 's'} now.",
                 f"{ltr(target)} به گروه {ltr(group)} می‌رود که الان "
                 f"{fa(has)} نام دارد.")
    return M(f"{target} starts a new group: {group!r}.",
             f"{ltr(target)} گروه تازهٔ {ltr(group)} را شروع می‌کند.")


def add_replaces(target: str, group: str) -> Msg:
    if group:
        return M(f"{target} was switched off in the group {group!r}. The new "
                 "line replaces that one.",
                 f"{ltr(target)} در گروه {ltr(group)} خاموش بود. خط تازه جای "
                 "آن خط را می‌گیرد.")
    return M(f"{target} was switched off. The new line replaces that one.",
             f"{ltr(target)} خاموش بود. خط تازه جای آن خط را می‌گیرد.")


ADD_WOULD_MOVE = M(
    "That could not be done without moving other names to another group. "
    "Look at the group markers in domains.txt.",
    "این کار بدون آنکه نام‌های دیگر به گروه دیگری بروند شدنی نبود. "
    "نشانه‌های گروه را در domains.txt ببین.")


# In the preview of a change that restarts nothing.
STILL_UNREAD = M(
    "An earlier change has not reached the services yet (see the message about "
    "the old config). This one restarts nothing, so it does not change that: "
    "\"Activate again\" does, at the top of the page.",
    "یک تغییر قبلی هنوز به سرویس‌ها نرسیده (پیام کانفیگ قدیمی را ببین). این کار "
    "چیزی را ری‌استارت نمی‌کند، پس آن را درست نمی‌کند: «فعال‌سازی دوباره» در بالای "
    "صفحه این کار را می‌کند.")


# -- activate again (sources/activation.py) --------------------------------

ACTIVATE_NOTHING = M(
    "No service is behind: each one that runs has started since the list was "
    "last changed. There is nothing to activate.",
    "هیچ سرویسی عقب نیست: هر سرویسی که کار می‌کند بعد از آخرین تغییر لیست شروع "
    "شده. چیزی برای فعال‌سازی نیست.")
ACTIVATE_OTHER = M(
    "The services are not as they were in the preview: another one needs it "
    "now, or one no longer does. Nothing was changed; open the preview again.",
    "وضع سرویس‌ها دیگر مثل پیش‌نمایش نیست: یکی دیگر هم لازمش دارد یا یکی دیگر "
    "لازمش ندارد. چیزی تغییر نکرد؛ پیش‌نمایش را دوباره باز کن.")
ACTIVATE_EMPTY = M(
    "The list on the disk has no active name. Restore a backup first "
    "(Backups).",
    "لیست روی دیسک هیچ نام فعالی ندارد. اول یک پشتیبان را برگردان "
    "(پشتیبان‌ها).")


def activate_not_known(why: str) -> Msg:
    return failed_with("The state of the services could not be read",
                       "وضعیت سرویس‌ها خوانده نشد", why)


def on_disk(names: int, mtime: float) -> Msg:
    when = at(mtime, "%Y-%m-%d %H:%M")
    return M(f"On the disk: {_names(names)}, last changed {when['en']}.",
             f"روی دیسک: {fa(names)} نام، آخرین تغییر {when['fa']}.")


def runs_now(services: list[dict]) -> Msg:
    """Which list each service runs with (activation.look)."""
    said = [M(f"{en}: {', '.join(which)}.",
              f"{fa_}: {'، '.join(map(ltr, which))}.")
            for runs, en, fa_ in (
                ("this", "Running with this list", "با همین لیست کار می‌کند"),
                ("older", "Running with an older list",
                 "با لیست قدیمی‌تری کار می‌کند"),
                ("down", "Not running", "کار نمی‌کند"),
                ("unknown", "Not known with which list",
                 "معلوم نیست با کدام لیست"))
            if (which := [s["unit"] for s in services if s["runs"] == runs])]
    return M(" ".join(m["en"] for m in said), " ".join(m["fa"] for m in said))


def activate_does(script: str, units: list[str]) -> Msg:
    if not units:
        return M(f"{script} will run. No service is restarted after it; what "
                 "the script itself restarts is up to it. Users notice a "
                 "restart of dnsdist.",
                 f"{ltr(script)} اجرا می‌شود. بعد از آن سرویسی ری‌استارت نمی‌شود؛ "
                 "این‌که خود اسکریپت چه چیزی را ری‌استارت کند با خودش است. "
                 "کاربرها ری‌استارت dnsdist را حس می‌کنند.")
    en = (f"{script} will run. After that, this is restarted, once: "
          f"{', '.join(units)}.")
    fa_ = (f"{ltr(script)} اجرا می‌شود و بعد یک بار ری‌استارت می‌شود: "
           f"{'، '.join(map(ltr, units))}.")
    if any(u.startswith("dnsdist") for u in units):
        en += (" Users notice a restart of dnsdist: names can get a wrong "
               "answer, or none, for up to a minute.")
        fa_ += (" کاربرها ری‌استارت dnsdist را حس می‌کنند: تا یک دقیقه ممکن است "
                "نام‌ها جواب اشتباه بگیرند یا جواب نگیرند.")
    if any(u.startswith("sniproxy") for u in units):
        en += " Connections that go through sniproxy now are cut."
        fa_ += " اتصال‌هایی که الان از sniproxy می‌گذرند قطع می‌شوند."
    en += (" The script may restart services itself, on some servers dnsdist "
           "too, which users notice.")
    fa_ += (" خود اسکریپت هم ممکن است سرویسی را ری‌استارت کند، روی بعضی سرورها "
            "dnsdist را هم، که کاربرها حس می‌کنند.")
    return M(en, fa_)


def activate_not_ours(units: list[str]) -> Msg:
    do = f"systemctl restart {' '.join(units)}"
    return M(f"Also behind, but not among the services that this dashboard "
             f"restarts: {', '.join(units)}. If the script does not do it, "
             f"run: {do}",
             f"این هم عقب است ولی جزو سرویس‌هایی نیست که داشبورد ری‌استارت می‌کند: "
             f"{'، '.join(map(ltr, units))}. اگر اسکریپت این کار را نکرد، اجرا "
             f"کن: {ltr(do)}")


def activate_script_failed(script: str, rc: int) -> Msg:
    return M(f"{script} failed (exit {rc}), so nothing was restarted: what "
             "runs goes on as it was. Run it by hand, correct what it says, "
             "then activate again.",
             f"{ltr(script)} شکست خورد (کد {fa(rc)})، پس چیزی ری‌استارت نشد: هر "
             "چه کار می‌کرد همان‌طور ادامه می‌دهد. آن را دستی اجرا کن، چیزی را که "
             "می‌گوید درست کن و بعد دوباره فعال‌سازی را بزن.")


def activate_failed(units: list[str]) -> Msg:
    why = f"journalctl -u {units[0]} -n 50"
    return M(f"Did not start: {', '.join(units)}. Nothing more is tried by "
             f"itself. See why: {why}; correct it, then activate again.",
             f"شروع نشد: {'، '.join(map(ltr, units))}. دیگر چیزی خودبه‌خود امتحان "
             f"نمی‌شود. علت را ببین: {ltr(why)}؛ آن را درست کن و بعد دوباره "
             "فعال‌سازی را بزن.")


def activate_still(units: list[str]) -> Msg:
    return M("The script ran, but this still does not run with the list on "
             f"the disk: {', '.join(units)}.",
             "اسکریپت اجرا شد، ولی این هنوز با لیست روی "
             f"دیسک کار نمی‌کند: {'، '.join(map(ltr, units))}.")


def diff_cut(more: int) -> Msg:
    return M(f"The preview is cut: {more:,} more lines of it are not shown.",
             f"پیش‌نمایش کوتاه شده: {fa(more)} خط دیگر آن نشان داده نمی‌شود.")


NO_GROUP_CHOSEN = M("No group was chosen.", "هیچ گروهی انتخاب نشده.")

# For the audit log: what came of a write that no service had to hear of.
NAMES_SAME = M("The active names did not change: nothing was restarted.",
               "نام‌های فعال عوض نشدند: چیزی ری‌استارت نشد.")


def not_in_the_list(names: list[str]) -> Msg:
    shown = ", ".join(names[:20]) + (" ..." if len(names) > 20 else "")
    return M(f"Not in the list: {shown}. Nothing was changed; load the list "
             "again.",
             f"در لیست نیست: {ltr(shown)}. چیزی تغییر نکرد؛ لیست را دوباره "
             "بارگذاری کن.")


def already_there(group: str) -> Msg:
    if group:
        return M(f"Already in the group {group!r}: nothing to change.",
                 f"از قبل در گروه {ltr(group)} است: چیزی برای تغییر نیست.")
    return M("In no group already: nothing to change.",
             "از قبل در گروهی نیست: چیزی برای تغییر نیست.")


def _names(n: int) -> str:
    return f"{n} name{'' if n == 1 else 's'}"


def move_note(n: int, group: str, has: int) -> Msg:
    if not group:
        return M(f"{_names(n)} will be in no group.",
                 f"{fa(n)} نام دیگر در هیچ گروهی نخواهد بود.")
    if has:
        return M(f"{_names(n)} will move to the group {group!r}, which has "
                 f"{_names(has)} now.",
                 f"{fa(n)} نام به گروه {ltr(group)} می‌رود که الان {fa(has)} "
                 "نام دارد.")
    return M(f"{_names(n)} will start a new group: {group!r}.",
             f"{fa(n)} نام گروه تازهٔ {ltr(group)} را شروع می‌کند.")


def move_from(came: list[tuple[str, int]]) -> Msg:
    more = len(came) - 12
    return M("From: " + ", ".join(
                 f"{g or 'no group'} ({n})" for g, n in came[:12])
             + (f" and {more} more groups" if more > 0 else "") + ".",
             "از: " + "، ".join(
                 f"{ltr(g) if g else 'بدون گروه'} ({fa(n)})"
                 for g, n in came[:12])
             + (f" و {fa(more)} گروه دیگر" if more > 0 else "") + ".")


def move_stay(n: int) -> Msg:
    return M(f"{_names(n)} you chose {'is' if n == 1 else 'are'} there "
             "already.",
             f"{fa(n)} نام از انتخاب‌شده‌ها از قبل همان‌جاست.")


# -- another name for a group ----------------------------------------------

RENAME_NO_NAME = M("Give the new name of the group.",
                   "نام تازهٔ گروه را بنویس.")


def rename_same(name: str) -> Msg:
    return M(f"The group is called {name!r} already: nothing to change.",
             f"نام گروه همین حالا {ltr(name)} است: چیزی برای تغییر نیست.")


def _on_off(on: int, off: int) -> Msg:
    return M(f"{_names(on)} on" + (f" and {off} switched off" if off else ""),
             f"{fa(on)} نام روشن" + (f" و {fa(off)} خاموش" if off else ""))


def rename_note(old: str, on: int, off: int, new: str) -> Msg:
    has = _on_off(on, off)
    return M(f"The group {old!r} ({has['en']}) will be called {new!r}. Only "
             "its markers change; every name stays as it is.",
             f"نام گروه {ltr(old)} ({has['fa']}) می‌شود {ltr(new)}. فقط "
             "نشانه‌های گروه عوض می‌شوند؛ همهٔ نام‌ها همان‌طور می‌مانند.")


def rename_merges(old: str, on: int, off: int, new: str, there_on: int,
                  there_off: int) -> Msg:
    a, b = _on_off(on, off), _on_off(there_on, there_off)
    both = on + off + there_on + there_off
    return M(f"This makes ONE group of two: {new!r} is there already. "
             f"{old!r} has {a['en']}; {new!r} has {b['en']}. Afterwards all "
             f"{both} are in {new!r}, and {old!r} is gone. Which name came "
             "from which is then only in the backup and in the history.",
             f"این کار دو گروه را یکی می‌کند: {ltr(new)} از قبل هست. "
             f"{ltr(old)}: {a['fa']}؛ {ltr(new)}: {b['fa']}. بعد از آن هر "
             f"{fa(both)} نام در {ltr(new)} هستند و {ltr(old)} دیگر نیست. این‌که "
             "کدام نام از کدام گروه آمده فقط در پشتیبان و تاریخچه می‌ماند.")


def rename_left(lines: int, old: str) -> Msg:
    return M(f"{lines} comment line{'' if lines == 1 else 's'} of your own "
             f"mention{'s' if lines == 1 else ''} {old!r} too and stay"
             f"{'s' if lines == 1 else ''} as "
             f"{'it is' if lines == 1 else 'they are'}.",
             f"{fa(lines)} خط توضیح خودت هم از {ltr(old)} نام می‌برد و همان‌طور "
             "می‌ماند.")


# -- taking the last change back (lastchange.py) ---------------------------

UNDO_NONE = M(
    "No change made in this dashboard is remembered, so there is nothing to "
    "undo. Older versions of the list are in Backups.",
    "هیچ تغییری که در این داشبورد انجام شده باشد به خاطر سپرده نشده، پس چیزی "
    "برای برگرداندن نیست. نسخه‌های قبلی لیست در «پشتیبان‌ها» هستند.")
UNDO_CHANGED_SINCE = M(
    "The list was edited after this change, outside of this dashboard. "
    "Undoing would overwrite that edit, so it is not offered. To go back "
    "further, compare and restore a backup (Backups).",
    "لیست بعد از این تغییر، بیرون از این داشبورد، ویرایش شده. برگرداندن تغییر "
    "آن ویرایش را پاک می‌کرد، پس پیشنهاد نمی‌شود. برای برگشت به قبل، یک پشتیبان "
    "را مقایسه کن و برگردان (پشتیبان‌ها).")
UNDO_EMPTY = M(
    "The list was empty before this change, and a list is never emptied this "
    "way. Switch the names off instead.",
    "لیست پیش از این تغییر خالی بود و هیچ لیستی از این راه خالی نمی‌شود. به "
    "جایش نام‌ها را غیرفعال کن.")
UNDO_ONLY_HERE = M(
    "This change was made on this server only, so it is undone here only.",
    "این تغییر فقط روی این سرور انجام شده، پس فقط همین‌جا برگردانده می‌شود.")


def undo_no_backup(name: str) -> Msg:
    return M(f"The backup from before this change ({name}) is gone or is not "
             "the same any more, so it cannot be undone. Look for another one "
             "in Backups.",
             f"پشتیبانِ پیش از این تغییر ({ltr(name)}) دیگر نیست یا عوض شده، پس "
             "نمی‌شود آن را برگرداند. در «پشتیبان‌ها» دنبال یکی دیگر بگرد.")


# As the page calls them (app.js, `au.*`).
_ACTION_WORDS = {
    "add": ("Add", "افزودن"),
    "disable": ("Disable", "غیرفعال کردن"),
    "enable": ("Enable", "فعال کردن"),
    "tag": ("Move names to a group", "جابه‌جایی نام‌ها بین گروه‌ها"),
    "move": ("Move names to a group", "جابه‌جایی نام‌ها بین گروه‌ها"),
    "group-disable": ("Turn a group off", "خاموش کردن یک گروه"),
    "group-enable": ("Turn a group on", "روشن کردن یک گروه"),
    "group-rename": ("Rename or merge a group", "تغییر نام یا ادغام گروه"),
    "dedupe": ("Remove duplicates", "حذف تکراری‌ها"),
    "redundant": ("Comment out covered entries",
                  "توضیح کردن ورودی‌های پوشش‌داده‌شده"),
    "undo": ("Undo the last change", "برگرداندن آخرین تغییر"),
    "sync": ("Make the two lists identical", "یکسان کردن دو لیست"),
    "restore": ("Restore a backup", "بازگردانی پشتیبان"),
}


def undo_what(action: str, target: str, by: str, ts: float) -> Msg:
    when = at(ts, "%Y-%m-%d %H:%M")
    en, fa_ = _ACTION_WORDS.get(action, (action, ltr(action)))
    return M(f"Takes back: {en}, {target}, by {by}, {when['en']}. The list "
             "becomes, to the byte, what it was before that.",
             f"این را برمی‌گرداند: {fa_}، {ltr(target)}، توسط {ltr(by)}، "
             f"{when['fa']}. لیست دقیقاً همانی می‌شود که پیش از آن بود.")


def undo_shrink(guard: dict) -> Msg:
    return M(f"The list was much smaller before this change: "
             f"{guard['source_names']} names instead of "
             f"{guard['target_names']}. Look at the changes below.",
             f"لیست پیش از این تغییر خیلی کوچک‌تر بود: "
             f"{fa(guard['source_names'])} نام به جای "
             f"{fa(guard['target_names'])}. تغییرهای پایین را ببین.")


def undo_both(peer: str) -> Msg:
    return M(f"This change was sent to {peer} too. If {peer} still has it, "
             "undo it on both servers: undone only here, the two lists are "
             f"different. If {peer} does not have it any more, undo it only "
             "here.",
             f"این تغییر به {ltr(peer)} هم فرستاده شده. اگر هنوز آن‌جا هست، روی هر "
             "دو سرور برگردان: اگر فقط این‌جا برگردد، دو لیست با هم فرق خواهند "
             f"داشت. اگر {ltr(peer)} دیگر آن را ندارد، فقط همین‌جا برگردان.")


def undo_only_here(peer: str) -> Msg:
    return M(f"This change was made on this server only, so it is undone here "
             f"only. If {peer} has the same list now, the two are different "
             "afterwards; the comparison will say so.",
             "این تغییر فقط روی این سرور انجام شده، پس فقط همین‌جا برمی‌گردد. اگر "
             f"{ltr(peer)} الان همین لیست را دارد، بعد از آن دو لیست فرق خواهند "
             "داشت؛ مقایسه این را نشان می‌دهد.")


# -- suggested groups (sources/suggest.py) ---------------------------------

def suggest_domain(domain: str, names: int) -> Msg:
    if names == 1:
        return M(f"the only name with a group under {domain} is in this one",
                 f"تنها نام گروه‌دار زیر {ltr(domain)} در همین گروه است")
    return M(f"all {names} names with a group under {domain} are in this one",
             f"هر {fa(names)} نام گروه‌دار زیر {ltr(domain)} در همین گروه است")


def suggest_between(above: str, below: str) -> Msg:
    return M(f"stands between {above} and {below}, both in this group",
             f"بین {ltr(above)} و {ltr(below)} است که هر دو در همین گروه‌اند")


def tag_note(target: str, group: str) -> Msg:
    if group:
        return M(
            f"{target} joins the group {group!r}. Grouping only adds a comment "
            "marker; the routing behaviour is unchanged.",
            f"{target} به گروه «{group}» اضافه می‌شود. گروه‌بندی فقط یک نشانه در "
            "توضیح خط اضافه می‌کند؛ رفتار مسیریابی تغییر نمی‌کند.")
    return M(
        f"{target} is removed from its group. Routing behaviour is unchanged.",
        f"{target} از گروهش خارج می‌شود. رفتار مسیریابی تغییر نمی‌کند.")


# -- history and charts ----------------------------------------------------

NOT_ACCOUNTING = M(
    "Diagnostic history only. These totals are keyed by IP address, and "
    "addresses change hands - a figure here describes an address over a window "
    "of time, not a person. This is not an accounting or billing source.",
    "فقط تاریخچه‌ی تشخیصی. این مجموع‌ها بر اساس آدرس آی‌پی هستند و آدرس‌ها "
    "دست‌به‌دست می‌شوند — عددی که اینجا می‌بینی یک آدرس را در یک بازه‌ی زمانی "
    "توصیف می‌کند، نه یک شخص. این منبع اکانتینگ یا صدور صورت‌حساب نیست.")

GROUP_HOWTO = M(
    "Groups are a comment convention inside domains.txt, so the file stays the "
    "single source of truth. Put '# @group codm' above a block and "
    "'# @endgroup' after it, or tag one line with '# @group codm'.",
    "گروه‌ها یک قرارداد در توضیحات خود domains.txt هستند، پس همان فایل تنها "
    "مرجع باقی می‌ماند. بالای یک بلوک «# @group codm» و پایینش «# @endgroup» "
    "بگذار، یا یک خط را با «# @group codm» برچسب بزن.")


# -- client triage ---------------------------------------------------------
#
# The dashboard cannot read the MikroTik's Permited address-list, so every
# verdict here is phrased as evidence and likelihood, never as fact.

TRIAGE_LIMITATION = M(
    "What this page cannot know: the router's 'Permited' address-list is not "
    "readable from this server. When DNS clearly works but no proxy connection "
    "ever arrives, that points at the Permited list - it does not prove it. "
    "Someone with router access still has to look.",
    "چیزی که این صفحه نمی‌تواند بداند: لیست آدرس «Permited» روی روتر از این "
    "سرور قابل خواندن نیست. وقتی DNS واضحاً کار می‌کند اما هیچ اتصال پروکسی "
    "نمی‌رسد، این نشانه‌ای به سمت لیست Permited است — اثبات آن نیست. کسی که به "
    "روتر دسترسی دارد باید نگاه کند.")

TRIAGE_WORKING = M(
    "Your connections are reaching the proxy and completing. From this side "
    "everything looks healthy.",
    "اتصال‌های تو به پروکسی می‌رسند و کامل می‌شوند. از این طرف همه‌چیز سالم "
    "به‌نظر می‌رسد.")

TRIAGE_PARTIAL = M(
    "Some of your connections are reaching the proxy and completing, others are "
    "failing. That usually means one specific service is the problem rather "
    "than your connection as a whole.",
    "بعضی از اتصال‌های تو به پروکسی می‌رسند و کامل می‌شوند و بعضی شکست "
    "می‌خورند. این معمولاً یعنی یک سرویس خاص مشکل دارد، نه کل اتصال تو.")

TRIAGE_ALL_FAILING = M(
    "Your connections are reaching the proxy but every one of them is failing "
    "to complete - the destination could not be resolved or connected to from "
    "here. This is a server-side problem, not something you can fix.",
    "اتصال‌های تو به پروکسی می‌رسند اما هیچ‌کدام کامل نمی‌شوند — مقصد از این "
    "طرف resolve یا connect نشد. این یک مشکل سمت سرور است، نه چیزی که تو "
    "بتوانی درستش کنی.")

TRIAGE_DNS_BUT_NO_PROXY = M(
    "Your DNS queries are arriving, but no proxy connection from your address "
    "has been seen. That is the signature of an address that is not in the "
    "router's allow-list: DNS is open to everyone, the proxy is not. Send this "
    "page to whoever runs the server.",
    "پرسش‌های DNS تو می‌رسند، اما هیچ اتصال پروکسی از آدرس تو دیده نشده. این "
    "امضای آدرسی است که در لیست مجاز روتر نیست: DNS برای همه باز است، پروکسی "
    "نه. این صفحه را برای کسی که سرور را اداره می‌کند بفرست.")

TRIAGE_STALE = M(
    "We have seen your address before, but nothing recently. Try the game again "
    "and reload this page.",
    "آدرس تو را قبلاً دیده‌ایم، اما اخیراً چیزی نبوده. بازی را دوباره امتحان کن "
    "و این صفحه را تازه کن.")

TRIAGE_NOTHING = M(
    "Nothing has been seen from your address at all. Either you are not using "
    "this server for DNS, or your traffic is not reaching it. Check that the "
    "DNS settings on your device point here.",
    "هیچ چیزی از آدرس تو دیده نشده. یا از این سرور برای DNS استفاده نمی‌کنی، یا "
    "ترافیک تو به آن نمی‌رسد. بررسی کن تنظیمات DNS دستگاهت به اینجا اشاره کند.")


def triage_saw_connections(total: int, failed: int) -> Msg:
    return M(
        f"{total} recent connection(s) from your address reached the proxy, "
        f"{failed} of them failed.",
        f"{fa(total)} اتصال اخیر از آدرس تو به پروکسی رسیده، که {fa(failed)} مورد آن "
        f"شکست خورده است.")


def triage_dns_only() -> Msg:
    return M(
        "DNS queries seen, zero proxy connections.",
        "پرسش DNS دیده شد، هیچ اتصال پروکسی نه.")


# -- mirrored writes -------------------------------------------------------

MIRROR_DIVERGED = M(
    "Nothing was changed on either server, because the two servers' lists "
    "already differ in which names they proxy. Writing the change to both "
    "would have overwritten whatever is different on the other server. Make "
    "the two files identical first (Compare servers), then try again.",
    "روی هیچ‌کدام از دو سرور چیزی تغییر نکرد، چون فهرست دو سرور از قبل در "
    "نام‌هایی که پروکسی می‌کنند با هم فرق دارد. نوشتن تغییر روی هر دو، هر چیزی "
    "را که روی سرور دیگر متفاوت است پاک می‌کرد. اول دو فایل را یکسان کن "
    "(مقایسهٔ سرورها)، بعد دوباره امتحان کن.")

MIRROR_FILES_DIFFER = M(
    "Nothing was changed on either server, because the two files are not the "
    "same: both list the same names, but comments, groups or disabled lines "
    "differ, and writing one over the other would lose them. Make the two "
    "files identical first (Compare servers), then try again.",
    "روی هیچ‌کدام از دو سرور چیزی تغییر نکرد، چون دو فایل یکی نیستند: هر دو "
    "نام‌های یکسانی دارند، اما توضیح‌ها، گروه‌ها یا خط‌های غیرفعال فرق دارند و "
    "نوشتن یکی روی دیگری آن‌ها را از بین می‌برد. اول دو فایل را یکسان کن "
    "(مقایسهٔ سرورها)، بعد دوباره امتحان کن.")

MIRROR_PEER_CHANGED = M(
    "The other server has the new list, but restarting its services did not "
    "finish. Nothing was changed here, so the two servers now DIFFER. Restart "
    "the services there, then apply the change here; or restore the backup "
    "there.",
    "سرور دیگر لیست جدید را دارد، اما راه‌اندازی دوباره سرویس‌هایش کامل نشد. "
    "اینجا چیزی تغییر نکرد، پس اکنون دو سرور متفاوت‌اند. سرویس‌ها را آنجا دوباره "
    "راه‌اندازی کن و بعد تغییر را اینجا اعمال کن؛ یا پشتیبان آنجا را برگردان.")

MIRROR_PEER_UNKNOWN = M(
    "The connection to the other server ended before it reported the result, "
    "so it is not known which list it has. Nothing was changed here. Check "
    "Domains > Compare servers before you try again.",
    "ارتباط با سرور دیگر پیش از اعلام نتیجه قطع شد، پس معلوم نیست کدام لیست "
    "را دارد. اینجا چیزی تغییر نکرد. پیش از تلاش دوباره «دامنه‌ها > "
    "مقایسهٔ دو سرور» را ببین.")

MIRROR_PEER_FAILED = M(
    "The change failed on the peer, so it was NOT applied here either. Both "
    "servers still carry the old list, which is the safe outcome - they are "
    "still identical.",
    "تغییر روی سرور دیگر شکست خورد، پس اینجا هم اعمال نشد. هر دو سرور همان "
    "لیست قبلی را دارند، که نتیجه‌ی امنی است — هنوز یکسان هستند.")

MIRROR_LOCAL_FAILED = M(
    "The change succeeded on the peer but failed here, so the two servers now "
    "DIFFER. Fix this before leaving it: either retry here, or roll the peer "
    "back from its backup.",
    "تغییر روی سرور دیگر موفق بود اما اینجا شکست خورد، پس اکنون دو سرور "
    "متفاوت‌اند. قبل از رها کردن این را درست کن: یا اینجا دوباره تلاش کن، یا "
    "سرور دیگر را از پشتیبانش برگردان.")

PEER_LIST_CHANGED = M(
    "The other server's allow-list changed after it was read for this "
    "change, so nothing was written there or here. Compare the two again "
    "(Domains > Compare servers), then try again.",
    "لیست دامنه‌های سرور دیگر بعد از خوانده شدن برای این تغییر عوض شد؛ پس نه "
    "آن‌جا چیزی نوشته شد و نه این‌جا. دو سرور را دوباره مقایسه کن (مقایسهٔ "
    "سرورها) و بعد دوباره امتحان کن.")

MIRROR_PEER_ROLLED_BACK = M(
    "Restarting the services on the other server failed with the new list, "
    "so it put its old list back. Nothing was changed here: both servers "
    "still carry the old list.",
    "راه‌اندازی دوبارهٔ سرویس‌ها روی سرور دیگر با لیست جدید شکست خورد، پس آن "
    "سرور لیست قبلی‌اش را برگرداند. این‌جا چیزی تغییر نکرد: هر دو سرور هنوز "
    "همان لیست قبلی را دارند.")

LIST_BEING_WRITTEN = M(
    "Another change of the allow-list is being written right now, perhaps one "
    "sent from the other server. Nothing was changed; try again in a minute.",
    "تغییر دیگری در لیست دامنه‌ها همین حالا در حال نوشتن است، شاید از طرف "
    "سرور دیگر. چیزی تغییر نکرد؛ یک دقیقهٔ دیگر دوباره امتحان کن.")


# -- refusals of a request -------------------------------------------------

PLAN_EXPIRED = M(
    "plan not found or expired - re-run the preview",
    "این پیش‌نمایش پیدا نشد یا منقضی شده — پیش‌نمایش را دوباره بگیر")
PLAN_OTHER_ROUTE = M(
    "This preview was made for another kind of change and cannot be applied "
    "here.",
    "این پیش‌نمایش برای نوع دیگری از تغییر ساخته شده و اینجا اعمال نمی‌شود.")


def type_to_confirm(target: str) -> Msg:
    return M(f"type {target!r} exactly to confirm",
             f"برای تأیید، دقیقاً {ltr(target)} را تایپ کن")


RESTORE_EMPTY = M(
    "This backup has no line with anything on it: restoring it would empty "
    "the list. A list is never emptied this way: nothing was changed.",
    "این پشتیبان هیچ خط پُری ندارد: برگرداندنش لیست را خالی می‌کرد. هیچ لیستی "
    "از این راه خالی نمی‌شود: چیزی تغییر نکرد.")
RESTORE_SAME = M("The list is already the same as this backup.",
                 "لیست همین حالا با این پشتیبان یکی است.")


def restore_shrink(guard: dict) -> Msg:
    return M(
        f"This backup is much smaller than the list now "
        f"({guard['source_lines']} lines and {guard['source_names']} names "
        f"instead of {guard['target_lines']} and {guard['target_names']}). "
        "Look at the changes below before you confirm.",
        f"این پشتیبان خیلی کوچک‌تر از لیست فعلی است "
        f"({fa(guard['source_lines'])} خط و {fa(guard['source_names'])} نام به "
        f"جای {fa(guard['target_lines'])} و {fa(guard['target_names'])}). پیش "
        "از تأیید، تغییرهای زیر را ببین.")
NOT_AN_IP = M("not a plausible IP address", "یک نشانی IP معتبر نیست")
THREE_AT_ONCE = M("Three look-ups of yours are still waiting for an answer. "
                  "Try again when one of them has ended.",
                  "سه پرس‌وجوی تو هنوز منتظر جواب‌اند. یکی که تمام شد دوباره "
                  "امتحان کن.")
TOO_MANY = M("Too many questions are waiting for their turn. Try again in a "
             "moment.", "پرسش‌های زیادی در نوبت‌اند. کمی بعد دوباره امتحان کن.")
RESOLVER_NOT_IP = M("resolver must be an IP address",
                    "resolver باید یک نشانی IP باشد")
NOT_A_HOSTNAME = M("not a hostname", "این نام میزبان نیست")
PROBE_OFF = M("the active probe is disabled in config.ini",
              "آزمایش فعال در config.ini خاموش است")
UNKNOWN_LOG = M("unknown log", "چنین لاگی نیست")
NOT_WATCHED_UNIT = M("not a watched unit", "این سرویس زیر نظر نیست")
PEER_PASTE = M("Peer not configured - use paste mode.",
               "سرور دوم تنظیم نشده — از حالت paste استفاده کن.")
PASTE_TOO_LARGE = M("pasted list is implausibly large",
                    "لیست چسبانده‌شده بیش از اندازه بزرگ است")
PREVIEW_ACTIONS = M(
    "action must be add, disable, enable, tag, move, group-disable, "
    "group-enable, group-rename, dedupe, redundant, undo or activate",
    "action باید یکی از add، disable، enable، tag، move، group-disable، "
    "group-enable، group-rename، dedupe، redundant، undo یا activate باشد")
BACKUP_NOT_FOUND = M("backup not found", "این پشتیبان پیدا نشد")


def backup_failed_now(why: object) -> Msg:
    return failed_with("No backup was made", "پشتیبان گرفته نشد", why)


def note_not_kept(why: object) -> Msg:
    return failed_with("The backup was made, but not its note",
                       "پشتیبان گرفته شد، ولی یادداشتش نه", why)


EXPORT_WHAT = M("The export is `file` or `names`.",
                "خروجی یا file است یا names.")
GROUP_HAS_NONE = M("This group has no active name.",
                   "این گروه نام فعالی ندارد.")
PW_ACTIONS = M("action must be 'start' or 'stop'",
               "action باید 'start' یا 'stop' باشد")
PW_OFF = M(
    "portwatch is disabled in config.ini - it runs a continuous packet "
    "capture, so it is opt-in",
    "پایش پورت در config.ini خاموش است — یک ضبط پیوستهٔ بسته‌ها اجرا "
    "می‌کند، پس فقط با روشن‌کردن عمدی کار می‌کند")


def portwatch_failed(why: Msg) -> Msg:
    return M(f"The port watch could not start: {why['en']}",
             f"پایش پورت شروع نشد: {why['fa']}")


def peer_failed(why: object) -> Msg:
    """What ssh or the other server said, which has no translation."""
    return M(f"Comparing with the other server failed: {why}",
             f"مقایسه با سرور دیگر ناموفق بود: {ltr(why)}")


def peer_said(why: object) -> Msg:
    return M(str(why), ltr(why))


def first_without_dns(first: str, why: Msg) -> Msg:
    """The second server is left alone."""
    return M(f"{first} has the new list, and then it stopped there. "
             f"{why['en']} Nothing was changed on this server, which goes on "
             "answering with the old list. Put that one in order, then make "
             "the two lists the same.",
             f"{ltr(first)} لیست جدید را دارد و کار همان‌جا متوقف شد. "
             f"{why['fa']} روی این سرور چیزی عوض نشد و با لیست قبلی به جواب "
             "دادن ادامه می‌دهد. اول آن سرور را درست کن، بعد دو لیست را یکی "
             "کن.")


def mirror_stopped(why: object) -> Msg:
    return M(f"Applying the change to both servers stopped: {why}",
             f"اعمال تغییر روی هر دو سرور متوقف شد: {ltr(why)}")


# -- making the two files identical (1.7.0) ---------------------------------

SYNC_EMPTY = M(
    "The list it would be made identical to is empty. A list is never "
    "emptied this way: nothing was changed.",
    "فهرستی که قرار است این فایل مثل آن شود خالی است. هیچ فهرستی از این راه "
    "خالی نمی‌شود: چیزی تغییر نکرد.")

SYNC_SAME = M("The two files are already identical.",
              "دو فایل از قبل یکسان‌اند.")

SYNC_NEEDS_PAIRING = M(
    "Making the two files identical needs the two dashboards to be paired "
    "(Settings, The other server). Over SSH it is not offered.",
    "یکسان کردن دو فایل نیاز دارد که دو داشبورد جفت شده باشند (تنظیمات، سرور "
    "دیگر). از راه SSH این کار پیشنهاد نمی‌شود.")

SYNC_SOURCE_CHANGED = M(
    "The file it would be copied from changed after the preview, so nothing "
    "was changed. Show the changes again.",
    "فایلی که قرار بود از آن کپی شود بعد از پیش‌نمایش عوض شد، پس چیزی تغییر "
    "نکرد. تغییرات را دوباره نشان بده.")


def sync_shrink(guard: dict) -> Msg:
    return M(
        f"The new file is much smaller than the one it replaces "
        f"({guard['source_lines']} lines and {guard['source_names']} names "
        f"instead of {guard['target_lines']} and {guard['target_names']}). "
        f"Type {SHRINK_CONFIRM!r} as well to confirm that this is intended.",
        f"فایل تازه خیلی کوچک‌تر از فایلی است که جایش را می‌گیرد "
        f"({fa(guard['source_lines'])} خط و {fa(guard['source_names'])} نام به جای "
        f"{fa(guard['target_lines'])} و {fa(guard['target_names'])}). برای تأیید این "
        f"که همین منظور است، {ltr(SHRINK_CONFIRM)} را هم تایپ کن.")


SHRINK_CONFIRM = "shrink"


def synced_from_me(name: str) -> str:
    return f"{name} made its list identical to this server's"


# -- the activity log (1.7.0) -------------------------------------------------

ACTIVITY_NOTICE = M(
    "An address is not a person. Addresses change hands: one user gets a new "
    "address, another inherits the old one. What is here says what an "
    "address did, at a time. Every search and export is recorded, with what "
    "was searched for.",
    "آدرس IP یک شخص نیست. آدرس‌ها دست‌به‌دست می‌شوند: یک کاربر آدرس تازه "
    "می‌گیرد و کاربر دیگری آدرس قبلی را. آن‌چه این‌جاست می‌گوید یک آدرس در یک "
    "زمان چه کرده است. هر جست‌وجو و هر خروجی، با آن‌چه جست‌وجو شده، ثبت می‌شود.")

LOGS_ONLY = M(
    "This account sees the activity log and nothing else.",
    "این حساب فقط گزارش فعالیت را می‌بیند و چیز دیگری را نه.")

