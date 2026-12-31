"""The top of the Logs place: is it recording, how much is kept, how long
the disk lasts, and what is wrong, in plain words with the fix.

Everything here is cheap (a directory listing, a statvfs, a few small reads
of the day files): the header is refreshed while the place is open. The day
files count their own rows as they are written (store.add_counts), per hour
since 1.9.1, so nothing is unpacked to say how much is in them. "Today" is
the server's own day: the hours of the UTC day files that overlap it. How
many addresses and names it saw comes from `seen` of those files, and is
kept for a while (LocalDay).

`plan()` is the one model of retention: what a set of settings keeps, how
big that gets, and what it would delete now. The header, the settings
preview and the collector's housekeeping all ask it.
"""

from __future__ import annotations

import math
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass

from .. import i18n
from ..config import Config
from ..i18n import M
from ..sources import sniproxy_log as slog
from . import collector, interfaces, search, store, views
from .capture import CARDS_MAX, TOO_MANY

GB = store.GB
# Until a day has been archived here, an archived day is taken as this share
# of a fast one (measured: 184 MB gzip from 372 MB SQLite at 10,000 users).
ARCHIVE_RATIO = 0.5
HEARTBEAT_LATE_S = 180
# A report from further ahead than this was made before the clock was set
# back: nothing has come since.
HEARTBEAT_AHEAD_S = 60
# A recorder has this long to report for the first time.
START_S = 300
WARN_AT = 0.9
# Answers lost in the last quarter hour (collector.RECENT_S) that make a
# warning: at least 1% of what the kernel saw, and at least 100. The ring
# holds several seconds; a lone burst on a busy server (some hundreds of a
# hundred thousand or more) is not news, while one answer in a hundred
# missing is what makes a complaint's answer go unfound. The 100 keeps a
# quiet server (3 lost of 200) from warning.
LOST_SHARE = 0.01
LOST_LEAST = 100
SIM_DAYS = 400


Policy = store.Policy


def _age(day: str, today: str) -> int:
    return (store._utc_midnight(today) - store._utc_midnight(day)) // 86400


def rates(have: dict[str, dict], today: str) -> dict:
    """Bytes per day, from the last complete days: fast and archived."""
    hot = [e["bytes"] for d, e in sorted(have.items())
           if e["kind"] == "hot" and d < today][-7:]
    arch = [e["bytes"] for d, e in sorted(have.items())
            if e["kind"] == "archive"][-7:]
    per_hot = sum(hot) / len(hot) if hot else 0
    per_arch = sum(arch) / len(arch) if arch else per_hot * ARCHIVE_RATIO
    return {"hot": int(per_hot), "archive": int(per_arch),
            "measured": bool(hot), "archive_measured": bool(arch)}


def plan(have: dict[str, dict], today: str, p: Policy, disk_bytes: int,
         rate: dict | None = None) -> dict:
    """What `p` does with what is kept now, and where it settles.

    now      the days it would delete at once (too old, or over the limit
             with delete-oldest), and the fast days it would archive
    steady   days kept and bytes, once it has run long enough
    stops_in days until recording would stop (stop, or only fast days
             left over the limit); None if never"""
    rate = rate or rates(have, today)
    limit = p.limit(disk_bytes)
    days = {d: dict(e) for d, e in have.items()}
    delete, archive = [], []
    for d, e in sorted(days.items()):
        age = _age(d, today)
        if age >= p.keep_days:
            delete.append(d)
        elif age >= p.hot_days + store.HOT_EXTRA and e["kind"] == "hot":
            archive.append(d)
    for d in delete:
        days.pop(d)
    for d in archive:
        days[d] = {"kind": "archive",
                   "bytes": int(days[d]["bytes"] * _shrink(rate))}
    over, early = [], []
    total = sum(e["bytes"] for e in days.values())
    if limit and total > limit and p.at_limit == "delete-oldest":
        for d in sorted(x for x, e in days.items() if e["kind"] ==
                        "archive"):
            if total <= limit:
                break
            total -= days.pop(d)["bytes"]
            over.append(d)
    if limit and total > limit:
        # As housekeeping does: archive fast days early; delete none.
        for d in sorted(x for x, e in days.items() if e["kind"] == "hot"
                        and x < today):
            if total <= limit:
                break
            small = int(days[d]["bytes"] * _shrink(rate))
            total -= days[d]["bytes"] - small
            days[d] = {"kind": "archive", "bytes": small}
            early.append(d)
    # Forward, a day at a time, at today's rate, until it settles: as long
    # as the days kept take (keep_days, up to ten years), not a fixed span.
    # The days recorded from now on are alike, and the oldest of them go
    # first, so they are counted (n of them, the h youngest still fast),
    # not listed; the days kept now are listed, oldest first.
    old = sorted(([_age(d, today), e["kind"], e["bytes"]]
                  for d, e in days.items()), key=lambda x: -x[0])
    stops_in = None
    per_hot, per_arch = rate["hot"], rate["archive"]
    fast_n = p.hot_days + store.HOT_EXTRA
    n = h = 0
    total = 0
    steps = max(SIM_DAYS, p.keep_days + fast_n + 2)
    for step in range(1, steps + 1 if per_hot else 1):
        was = (n, h, len(old))
        for x in old:
            x[0] += 1
            if x[1] == "hot" and x[0] >= fast_n:
                x[1], x[2] = "archive", per_arch
        old = [x for x in old if x[0] < p.keep_days]
        n = min(n + 1, p.keep_days)
        h = min(h + 1, fast_n, n)
        total = sum(x[2] for x in old) + h * per_hot + (n - h) * per_arch
        if limit and total > limit:
            if p.at_limit == "delete-oldest":
                while total > limit and old and any(
                        x[1] == "archive" for x in old):
                    i = next(i for i, x in enumerate(old)
                             if x[1] == "archive")
                    total -= old.pop(i)[2]
                if total > limit:
                    gone = (min(n - h, -(-(total - limit) // per_arch))
                            if per_arch else n - h)
                    n -= gone
                    total -= gone * per_arch
            # Then fast days archived early, the oldest first; never today.
            for x in old:
                if total <= limit:
                    break
                if x[1] == "hot" and x[0] > 0:
                    total -= x[2] - per_arch
                    x[1], x[2] = "archive", per_arch
            while total > limit and h > 1:
                h -= 1
                total -= per_hot - per_arch
            if total > limit:
                stops_in = step
                break
        if not old and (n, h, 0) == was:
            break                           # settled
    steady_days = len(old) + n
    steady_bytes = (sum(x[2] for x in old) + h * per_hot
                    + (n - h) * per_arch)
    fast = per_hot * min(p.hot_days + store.HOT_EXTRA, p.keep_days)
    return {
        "limit": limit, "rate": rate,
        "delete_now": sorted(delete + over), "too_old": sorted(delete),
        "over_limit": sorted(over), "archive_now": sorted(archive + early),
        "archive_early": sorted(early),
        "steady_days": min(steady_days, p.keep_days) if per_hot else None,
        "steady_bytes": steady_bytes if per_hot else None,
        "stops_in": stops_in,
        "fast_bytes": fast,
        "fast_fits": not limit or fast <= limit,
    }


def _shrink(rate: dict) -> float:
    """What archiving leaves of a fast day."""
    return rate["archive"] / rate["hot"] if rate["hot"] else ARCHIVE_RATIO


def _disk(base: str) -> tuple[int, int]:
    path = base
    while path and not os.path.exists(path):
        path = os.path.dirname(path)
    try:
        st = os.statvfs(path or "/")
    except (OSError, AttributeError):
        return 0, 0
    return st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize


def local_midnight(now: float) -> int:
    """The start of the server's own day."""
    t = time.localtime(now)
    return int(time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0,
                            -1)))


class LocalDay:
    """How many addresses and names the server's day saw: the union over
    the UTC day files it overlaps, from `active` and `active_name`. Kept for
    KEEP_S, longer if it took long (100 times what it took), never longer
    than MAX_S."""
    KEEP_S = 20
    MAX_S = 300

    def __init__(self):
        self._lock = threading.Lock()
        self._got: dict = {}
        self.unread = ""            # a day that could not be read, last time

    def distinct(self, key: tuple, parts: list[tuple[str, int]]
                 ) -> tuple[int, int]:
        with self._lock:
            got = self._got.get(key)
            if got and time.monotonic() < got[0]:
                return got[1]
            began, self.unread = time.monotonic(), ""
            ips: set[str] = set()
            names: set[str] = set()
            for path, mask in parts:
                try:
                    a, b = store.active_in(path, mask)
                except sqlite3.Error:
                    self.unread = os.path.basename(path)[:10]
                    continue
                ips |= a
                names |= b
            took = time.monotonic() - began
            out = (len(ips), len(names))
            self._got = {key: (time.monotonic() + min(
                self.MAX_S, max(self.KEEP_S, 100 * took)), out)}
            return out


LOCAL_DAY = LocalDay()


def today_counts(base: str, have: dict[str, dict], now: float) -> dict:
    """The header's "today": the server's day, counted by the half hours of
    the log from its midnight: exact in every zone at a whole or half hour.
    In a zone at a quarter hour (+05:45) it begins with the half hour in
    which midnight falls, a quarter of an hour early, and `early` says so.
    A day file begun before 1.9.1 has no such counts, nor has a day that was
    archived early (the size limit): then, as before, the UTC day of the log,
    since its start; `basis` says so, and `why`: "old" or "archived". A file that is
    damaged counts for nothing, and `unread` names it."""
    slot = store.SLOT_S
    midnight = local_midnight(now)
    first, last = midnight // slot, int(now) // slot
    files: list[tuple[str, int]] = []           # (day, its first slot)
    day = store._utc_midnight(store.day_of(first * slot))
    while day <= last * slot:
        files.append((store.day_of(day), day // slot))
        day += 86400
    sums = dict.fromkeys(store.COUNTS, 0)
    parts: list[tuple[str, int]] = []
    local, unread, why = True, "", ""
    for d, h0 in files:
        e = have.get(d)
        if e is None:
            continue                           # nothing recorded that day
        path = store.hot_path(base, d)
        got = store.slot_counts(path) if e["kind"] == "hot" else None
        if got is None and e["kind"] == "hot" and not store.day_counts(path):
            unread = d
            continue
        if got is None:
            local = False
            why = "old" if e["kind"] == "hot" else "archived"
            break
        span = [i for i in range(store.SLOTS) if first <= h0 + i <= last]
        for k in store.COUNTS:
            sums[k] += sum(got[k][i] for i in span)
        parts.append((path, sum(1 << i for i in span)))
    zone = time.strftime("%z", time.localtime(now))
    if local:
        ips, names = LOCAL_DAY.distinct(
            (first, tuple(parts)), parts) if parts else (0, 0)
        unread = unread or (LOCAL_DAY.unread if parts else "")
        since = first * slot
        sums["conns"] -= sums["unused"]
        return {**sums, "ips": ips, "names": names, "whole": True,
                "basis": "local", "since_ts": since, "midnight_ts": midnight,
                "early": since < midnight, "unread": unread,
                "since": time.strftime("%H:%M", time.localtime(since)),
                "zone": zone}
    # The log's own day, as 1.9.0 counted it.
    today = store.day_of(now)
    counts = {}
    if have.get(today, {}).get("kind") == "hot":
        counts = store.day_counts(store.hot_path(base, today))
        if counts:
            counts["conns"] -= counts["unused"]
    since = store._utc_midnight(today)
    return {**counts, "basis": "log", "why": why, "since_ts": since,
            "midnight_ts": midnight, "early": False, "unread": unread,
            "since": time.strftime("%H:%M", time.localtime(since)),
            "zone": time.strftime("%z", time.localtime(since))}


def _alive(pid) -> bool:
    """Whether the recorder that wrote the status file still runs. True
    when that cannot be told."""
    if type(pid) is not int or pid <= 0:
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass
    return True


def recorder_state(st: dict | None, enabled: bool, now: float) -> dict:
    """What the status file says now: `state`, `since` (when it stopped) and
    `error`.

    A recorder that was stopped in order (the dashboard restarts) is
    "starting" for as long as a start may take; one that ended by an error,
    or without a word, or did not come back, or has not reported at all
    START_S after the dashboard started it, is "stopped"."""
    if not enabled:
        return {"state": "off", "since": None, "error": ""}
    if not st:
        up = collector.SERVICE
        if up["mono"] is None or time.monotonic() - up["mono"] <= START_S:
            return {"state": "starting", "since": None, "error": ""}
        return {"state": "stopped", "since": up["since"], "error": "",
                "never": up["ended"] or "?"}
    state, error = st.get("state") or "starting", str(st.get("error") or "")
    beat = float(st.get("updated") or 0)
    if state in ("recording", "capped") and not _alive(st.get("pid")):
        return {"state": "stopped", "since": beat, "error": "", "gone": True}
    if state == "stopped":
        since = float(st.get("stopped_since") or beat)
        if not error and abs(now - beat) <= HEARTBEAT_LATE_S:
            state = "starting"
        return {"state": state, "since": since, "error": error}
    return {"state": state, "since": None, "error": error}


def header(cfg: Config, now: float | None = None) -> dict:
    """Everything the status header of the Logs place shows."""
    now = time.time() if now is None else now
    base = cfg.activity_dir
    have = store.days(base) if os.path.isdir(base) else {}
    disk_total, disk_free = _disk(base)
    pol = Policy.of(cfg)
    p = plan(have, store.day_of(now), pol, disk_total)
    used = sum(e["bytes"] for e in have.values())
    st = collector.read_status(cfg) or {}
    beat = float(st.get("updated") or 0)
    is_now = recorder_state(st, cfg.activity_enabled, now)
    where = st.get("interfaces") or {}
    if not where and cfg.activity_interfaces:
        where = {"interfaces": cfg.activity_interfaces, "source": "config"}
    hot = sorted(d for d, e in have.items() if e["kind"] == "hot")
    arch = sorted(d for d, e in have.items() if e["kind"] == "archive")
    out = {
        "enabled": cfg.activity_enabled, "state": is_now["state"],
        # When it stopped, and whether it ended without a word.
        "since": is_now["since"], "gone": is_now.get("gone", False),
        "never": is_now.get("never", ""),
        "interfaces": where.get("interfaces") or [],
        "found_from": _why(where), "source": where.get("source") or "",
        # Those on a network card; the others are not recorded.
        "addresses": [a for a in where.get("addresses") or []
                      if a not in (where.get("unmatched") or [])],
        "unmatched": list(where.get("unmatched") or []),
        "no_card": st.get("no_card") if isinstance(
            st.get("no_card"), dict) else {},
        "away": st.get("away") is True,
        "error": is_now["error"],
        "trouble": _dicts(st.get("trouble")),
        "bad_days": _dicts(st.get("bad_days")),
        "read_back": st.get("read_back") if isinstance(
            st.get("read_back"), dict) else {},
        "waiting": st.get("waiting") or 0,
        "aside": [{"day": d, "path": p} for d, p in store.aside(base)
                  if not p.endswith(("-wal", "-shm"))],
        "dir": base,
        "capped_why": (st.get("disk") or {}).get("why") or "",
        "disk_percent": (st.get("disk") or {}).get("percent"),
        "disk_max_percent": cfg.activity_max_disk_percent,
        "failed_since": st.get("failed_since"),
        "losses": losses(st) if cfg.activity_enabled else None,
        "last_answer": st.get("last_answer"),
        "heartbeat": beat or None, "now": now,
        "today": today_counts(base, have, now),
        "disk": {"used": used, "limit": p["limit"], "free": disk_free,
                 "total": disk_total, "share": round(100 * used / p["limit"],
                                                     1) if p["limit"] else
                 None},
        "rate": p["rate"],
        "kept": {"hot": len(hot), "archived": len(arch),
                 "from": min(have) if have else None},
        "policy": {"hot_days": pol.hot_days, "keep_days": pol.keep_days,
                   "max_gb": pol.max_gb, "max_share": pol.max_share,
                   "at_limit": pol.at_limit},
        "plan": {k: p[k] for k in ("steady_days", "steady_bytes", "stops_in",
                                   "fast_fits", "fast_bytes")},
        "sizes": [{"day": d, "kind": have[d]["kind"],
                   "bytes": have[d]["bytes"]} for d in sorted(have)[-30:]],
        "timezone": time.strftime("%Z", time.localtime(now)),
        "clock": _held_back(base, have, pol, now),
    }
    out["problems"] = problems(out, cfg)
    for k in ("trouble", "bad_days", "read_back", "clock", "waiting", "aside",
              "dir", "never", "no_card", "away"):
        out.pop(k)              # said in the problems
    return out


def _held_back(base: str, have: dict[str, dict], pol: Policy,
               now: float) -> dict | None:
    """When the clock is not believed: by how much, how many days are too
    old only by it, and for how long they still stay."""
    clock = store.Clock(base)
    believed = clock.look(now)
    if believed == now or clock.first_look():
        return None

    def old(at: float) -> int:
        today = store.day_of(at)
        return sum(_age(d, today) >= pol.keep_days
                   or e["kind"] == "hot"
                   and _age(d, today) >= pol.hot_days + store.HOT_EXTRA
                   for d, e in have.items())
    held = old(now) - old(believed)
    return {"ahead": now - believed, "days": held,
            "left": clock.left()} if held > 0 else None


def _dicts(got) -> dict[str, dict]:
    """A {name: {...}} of the status file, whatever is in it."""
    return {str(k): v for k, v in got.items() if isinstance(v, dict)} \
        if isinstance(got, dict) else {}


class Now:
    """What the Logs place shows before anything is searched: the busiest
    addresses and names of today's file, and the newest rows. Read at most
    every KEEP_S, and less often if it takes long."""
    KEEP_S = 20
    ROWS = 20
    TOP = 8

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._lock = threading.Lock()
        self._got: dict[bool, dict] = {}
        self._until: dict[bool, float] = {}

    MAX_S = 60

    def view(self, whom: views.Whom | None = None) -> dict:
        """With `whom`, the busiest users, too."""
        with self._lock:
            which = whom is not None
            if time.monotonic() >= self._until.get(which, 0.0):
                began = time.monotonic()
                self._got[which] = self._read(whom) if whom else self._read()
                took = time.monotonic() - began
                self._until[which] = time.monotonic() + min(
                    self.MAX_S, max(self.KEEP_S, 100 * took))
            return self._got[which]

    def _read(self, whom: views.Whom | None = None) -> dict:
        out, by_who = self.read_all(whom, time.time(), self.TOP)
        return {**out, **by_who.result(self.TOP)} if by_who else out

    def read_all(self, whom: views.Whom | None, now: float,
                 top: int | None) -> tuple[dict, views.Shares | None]:
        """(the answer, and with `whom` all users before the busiest are
        picked). `top` None: every address and name, [it, how many]."""
        got = None
        out: dict = {"ts": now, "ips": [], "names": [], "rows": [], "warnings": []}
        base, today = self.cfg.activity_dir, store.day_of(now)
        path = store.hot_path(base, today)
        if not os.path.exists(path):
            return out, None            # nothing today yet
        broken = M(
            f"The log file of {today} could not be read in full: what is "
            "here may not be all, or not the newest.",
            f"فایل لاگ \u2066{today}\u2069 کامل خوانده نشد: شاید این‌ها همه "
            "یا تازه‌ترین‌ها نباشند.")
        try:
            day = store.HotDay(path, today)
        except sqlite3.Error:
            return {**out, "warnings": [broken]}, None
        try:
            if top is None:
                out["ips"] = [[ip, n] for ip, n, *_ in day.of_each()]
                out["names"] = day.each_name()
            else:
                out["ips"], out["names"] = day.busiest(top)
            out["rows"] = [search.shown(r) for r in day.newest(self.ROWS)]
            if whom:
                by_who, first = views.Shares("n"), store._utc_midnight(today)
                with whom(first - 2 * 86400, int(now)) as key:
                    open_ = []
                    for ip, n, a, b in day.of_each():
                        if (who := key(ip, a, b)) == views.UNSURE:
                            open_.append((n, ip))
                        else:
                            by_who.add(who, ip, n)
                    for i, (n, ip) in enumerate(sorted(open_, reverse=True)):
                        for who, e in ((views.split(
                                day, today, ip, n, key) if i < views.SPLIT
                                else {}) or {views.UNSURE: {"n": n}}).items():
                            by_who.add(who, ip, e["n"])
                got = by_who
        except store.ERRORS:
            out["warnings"] = [broken]
        finally:
            day.close()
        return out, got


# -- days that may miss rows -------------------------------------------------
# Until 1.9.0 a restart of the dashboard wrote over what the recorder had
# written earlier in the same hour. Day files say which version began them
# since 1.9.1 (meta 'writer'); for older ones only the date tells.
GAP_FROM = (1, 9, 0)


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:3])


def gap_cutoff(cfg: Config, updates: list[dict]) -> float | None:
    """When this server first ran 1.9.0 or newer: the first update to such
    a version in the audit log; else when 1.9.1 first ran here, which is
    later, so no day that may miss rows is left out."""
    done = [float(u["ts"]) for u in updates
            if u.get("action") == "update" and u.get("outcome") == "applied"
            and _version(u.get("target")) >= GAP_FROM]
    if done:
        return min(done)
    first = collector.note_first_start(cfg).get("first_start") or {}
    return float(first["ts"]) if first.get("ts") else None


def gap_notice(cfg: Config, updates: list[dict]) -> dict | None:
    """For the operator, once: days recorded before this server ran 1.9.0
    may miss rows. None when dismissed, or when no such day is kept."""
    base = cfg.activity_dir
    if not os.path.isdir(base):
        return None
    if collector.read_notes(cfg).get("gap_dismissed"):
        return None
    cutoff = gap_cutoff(cfg, updates)
    if cutoff is None:
        return None
    last = store.day_of(cutoff)
    days = [d for d, e in store.days(base).items() if d <= last and not (
        e["kind"] == "hot"
        and store.meta(store.hot_path(base, d), "writer"))]
    if not days:
        return None
    t = time.localtime(cutoff)
    return {"since_ts": cutoff, "date": time.strftime("%Y-%m-%d", t),
            "days": len(days), "first": min(days)}


def _why(where: dict) -> str:
    if not where:
        return ""
    try:
        return interfaces.Choice(
            interfaces=list(where.get("interfaces") or []),
            source=where.get("source") or "",
            addresses=list(where.get("addresses") or []),
            unmatched=list(where.get("unmatched") or [])).why()
    except TypeError:
        return ""


def losses(st: dict) -> dict:
    """What the recorder could not keep since it started, and lately:
    answers the kernel dropped before they were read, rows over its memory
    bound, rows for a day already archived, rows not kept while stopped,
    rows lost to a write that failed."""
    recent = st.get("recent") if isinstance(st.get("recent"), dict) else {}

    def n(d: dict, k: str) -> int:
        try:
            return max(0, int(d.get(k) or 0))
        except (TypeError, ValueError):
            return 0
    out = {"kernel_drops": n(st, "kernel_drops_total"),
           "kernel_packets": n(st, "kernel_packets_total"),
           "dropped": n(st, "dropped"), "late": n(st, "late"),
           "not_kept": n(st, "not_kept"), "unwritten": n(st, "unwritten"),
           "recent_s": n(recent, "s"),
           "recent_lost": n(recent, "kernel_drops") + n(recent, "dropped"),
           "recent_packets": n(recent, "kernel_packets")}
    out["any"] = any(out[k] for k in ("kernel_drops", "dropped", "late",
                                      "not_kept", "unwritten"))
    out["warn"] = (out["recent_lost"] >= LOST_LEAST and out["recent_lost"]
                   >= LOST_SHARE * max(out["recent_packets"], 1))
    return out


def stopped_text(h: dict) -> M:
    """Why nothing is recorded, and since when, in a sentence."""
    en, fa = "Not recording", "ثبت نمی‌شود"
    if h.get("since"):
        t = time.strftime("%Y-%m-%d %H:%M", time.localtime(h["since"]))
        en, fa = f"{en} since {t}", f"از \u2066{t}\u2069 {fa}"
    if h.get("error"):
        return M(f"{en}: the recorder ended with an error: {h['error']}.",
                 f"{fa}: ضبط‌کننده با خطا تمام شد: \u2066{h['error']}\u2069.")
    if h.get("never"):
        folder = h.get("dir") or ""
        why_en, why_fa = [], []
        if h["never"] != "?":
            why_en.append(f"its last start {h['never']}")
            why_fa.append(f"آخرین شروعش \u2066{h['never']}\u2069")
        if folder and not os.path.isdir(folder):
            why_en.append(f"its folder {folder} does not exist")
            why_fa.append(f"پوشه‌اش \u2066{folder}\u2069 وجود ندارد")
        elif folder:
            why_en.append(f"its folder is {folder}")
            why_fa.append(f"پوشه‌اش \u2066{folder}\u2069 است")
        return M(f"{en}: the recorder has not reported since the dashboard "
                 f"started it ({'; '.join(why_en)}).",
                 f"{fa}: ضبط‌کننده از وقتی داشبورد شروعش کرده خبری نداده "
                 f"({'؛ '.join(why_fa)}).")
    if h.get("gone"):
        return M(f"{en}: the recorder ended without saying why (killed, or "
                 "out of memory).",
                 f"{fa}: ضبط‌کننده بی‌آن‌که دلیلش را بگوید تمام شد (متوقفش "
                 "کرده‌اند یا حافظه کم بوده).")
    return M(f"{en}: the recorder was stopped, and has not started again.",
             f"{fa}: ضبط‌کننده متوقف شد و دوباره شروع نشده.")


def _file_problems(h: dict) -> list[dict]:
    """What is wrong with the log's files while it records."""
    out = []

    def add(level: str, code: str, text: M, fix: M) -> None:
        out.append({"level": level, "code": code, "text": text, "fix": fix})
    w = h.get("trouble", {}).get("write")
    if w and h["state"] == "recording":
        since = time.strftime("%H:%M", time.localtime(
            float(w.get("since") or h["now"])))
        lost = (h.get("losses") or {}).get("unwritten", 0)
        add("bad", "write", M(
            f"The log cannot be written since {since}: {w.get('why')}. "
            f"{h['waiting']} rows wait in memory"
            + (f"; {lost} were lost." if lost else "."),
            f"از \u2066{since}\u2069 لاگ نوشته نمی‌شود: "
            f"\u2066{w.get('why')}\u2069. {i18n.fa(h['waiting'])} ردیف در "
            "حافظه منتظرند"
            + (f"؛ {i18n.fa(lost)} ردیف از دست رفت." if lost else ".")),
            M("It is tried again every minute. Look at the disk: free space, "
              "and its errors in the system's journal.",
              "هر دقیقه دوباره امتحان می‌شود. دیسک را ببین: جای خالی، و "
              "خطاهایش در ژورنال سیستم."))
    other = next((e for k, e in h.get("trouble", {}).items()
                  if k != "write"), None)
    if other and h["state"] == "recording":
        since = time.strftime("%H:%M", time.localtime(
            float(other.get("since") or h["now"])))
        add("warn", "files", M(
            f"Looking after the log's files fails since {since}: "
            f"{other.get('why')}. What comes is recorded.",
            f"از \u2066{since}\u2069 رسیدگی به فایل‌های لاگ خطا می‌دهد: "
            f"\u2066{other.get('why')}\u2069. آن‌چه می‌آید ثبت می‌شود."),
            M("It is tried again by itself. Look at the disk, and at the "
              "service's journal.",
              "خودش دوباره امتحان می‌شود. دیسک و ژورنال سرویس را ببین."))
    bad = h.get("bad_days") or {}

    def names(days: list[str]) -> str:
        return ", ".join(days[:3]) + (", ..." if len(days) > 3 else "")
    broken = sorted(d for d, e in bad.items() if e.get("damaged"))
    if broken:
        path = store.hot_path(h["dir"], broken[0])
        today = broken[0] >= store.day_of(h["now"])      # still written
        why = bad[broken[0]].get("why")
        add("warn", "day_damaged", M(
            f"The log file of {names(broken)} is damaged ({why}). It is left "
            "as it is; the recording and the other days go on.",
            f"فایل لاگ \u2066{names(broken)}\u2069 خراب است "
            f"(\u2066{why}\u2069). همان‌طور که هست می‌ماند؛ ثبت و روزهای دیگر "
            "ادامه دارند."),
            M("A search over that day may fail. "
              + ("When the day is over, move " if today else "Move ")
              + f"{path} to another folder (with its -wal file, if there is "
              "one): `sqlite3 FILE .recover` reads most of a damaged file.",
              "جست‌وجو در آن روز شاید خطا بدهد. "
              + ("وقتی روز تمام شد، " if today else "")
              + f"\u2066{path}\u2069 را (با فایل -wal آن، اگر هست) به پوشهٔ "
              "دیگری ببر: `sqlite3 FILE .recover` بیشتر یک فایل خراب را "
              "می‌خواند."))
    left = sorted(d for d, e in bad.items() if not e.get("damaged"))
    if left:
        why = bad[left[0]].get("why")
        add("warn", "day_left", M(
            f"{names(left)} could not be archived or deleted: {why}. "
            "Nothing of it is lost.",
            f"\u2066{names(left)}\u2069 بایگانی یا پاک نشد: "
            f"\u2066{why}\u2069. چیزی از آن از دست نرفته."),
            M("It is tried again every hour. With no space left: free some "
              "on the disk.",
              "هر ساعت دوباره امتحان می‌شود. اگر جا نیست: روی دیسک جا باز "
              "کن."))
    if h.get("aside"):
        a = h["aside"][-1]
        add("warn", "day_aside", M(
            f"The log file of {a['day']} was found damaged while it was "
            "written, and set aside; a new one was begun. What that day held "
            "before is not in the searches.",
            f"فایل لاگ \u2066{a['day']}\u2069 هنگام نوشتن خراب بود و کنار "
            "گذاشته شد؛ فایل تازه‌ای شروع شد. آن‌چه آن روز پیش از آن ثبت شده "
            "بود در جست‌وجوها نیست."),
            M(f"It is kept as {a['path']}: `sqlite3 FILE .recover` reads most "
              "of a damaged file. This goes away when the file is moved or "
              "deleted, or with its day.",
              f"با نام \u2066{a['path']}\u2069 نگه داشته شده: `sqlite3 FILE "
              ".recover` بیشتر یک فایل خراب را می‌خواند. وقتی فایل جابه‌جا یا "
              "پاک شود، یا با روزش، این پیام می‌رود."))
    return out


def _card_problems(h: dict) -> list[dict]:
    """What dnsdist answers on, or the config names, and is not recorded."""
    out = []
    if h["state"] != "recording":
        return out
    if h.get("no_card"):
        # Each with its reason, as the system gives it.
        most = f"حداکثر {i18n.fa(CARDS_MAX)} کارت هم‌زمان ثبت می‌شوند"
        en = ", ".join(f"{n} ({why})" for n, why in h["no_card"].items())
        fa = "، ".join(
            f"\u2066{n}\u2069 (" + (most if why == TOO_MANY else
                                    f"\u2066{why}\u2069") + ")"
            for n, why in h["no_card"].items())
        out.append({"level": "warn", "code": "no_card", "text": M(
            f"Nothing is recorded on the network card {en}.",
            f"روی کارت شبکهٔ {fa} چیزی ثبت نمی‌شود."), "fix": M(
            "It is looked for every minute, and recorded when it is there. If "
            "a name is wrong or a card is gone for good, correct it in the "
            "settings below; with too many, name there those that DNS answers "
            "leave by.",
            "هر دقیقه دنبالش می‌گردد و وقتی باشد ثبت می‌کند. اگر نامی غلط است "
            "یا کارتی برای همیشه رفته، در تنظیمات پایین درستش کن؛ اگر کارت‌ها "
            "زیادند، آن‌جا همان‌هایی را نام ببر که جواب‌های DNS از آن‌ها خارج "
            "می‌شوند.")})
    if h.get("unmatched"):
        some = ", ".join(h["unmatched"])
        out.append({"level": "info", "code": "unmatched", "text": M(
            f"dnsdist listens on {some}, but no network card has that now: "
            "answers from there are not recorded.",
            f"dnsdist روی \u2066{some}\u2069 گوش می‌دهد، اما حالا هیچ کارت "
            "شبکه‌ای آن را ندارد: جواب‌های آن‌جا ثبت نمی‌شوند."), "fix": M(
            "Nothing to do if that is meant to be so (an address that moves "
            "between servers). It is looked for every minute.",
            "اگر باید همین‌طور باشد (آدرسی که بین سرورها جابه‌جا می‌شود) کاری "
            "لازم نیست. هر دقیقه دنبالش می‌گردد.")})
    return out


# Why connections of a time when none was recorded are not read afterwards
# (sniproxy_log.MultiTailer.left).
_LEFT_OUT = {
    "long": M("the recorder was off for longer than it reads back "
              f"({slog.BACK_MAX_S // 3600} hours, or "
              f"{slog.BACK_MAX_BYTES >> 30} GB of each log)",
              "ضبط‌کننده بیشتر از آن خاموش بود که همه را بخواند "
              f"({i18n.fa(slog.BACK_MAX_S // 3600)} ساعت، یا "
              f"{i18n.fa(slog.BACK_MAX_BYTES >> 30)} گیگابایت از هر لاگ)"),
    "gone": M("the proxy's log of that time was compressed or deleted before "
              "it was read",
              "لاگ پروکسی مال آن وقت پیش از خوانده شدن فشرده یا پاک شده بود"),
    "older": M("the proxy's log had been replaced by an older file",
               "به جای لاگ پروکسی فایل قدیمی‌تری گذاشته شده بود"),
    "clock": M("after a power cut the server's clock was behind, and the "
               "proxy's lines of that time cannot be told from older ones",
               "پس از قطع برق ساعت سرور عقب بود و خط‌های آن وقت لاگ پروکسی از "
               "خط‌های قدیمی‌تر جدا نمی‌شوند"),
}
_NO_DNS = M("The DNS answers of that time cannot be read afterwards: they "
            "are not in any file.",
            "جواب‌های DNS آن وقت را نمی‌شود بعداً خواند: در هیچ فایلی نیستند.")


def _read_back(h: dict) -> list[dict]:
    """What the proxy logged while nothing was recorded: that it is being
    read now, and what of it is not."""
    out = []
    got = h.get("read_back") or {}

    def at(ts) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(ts or 0)))
    since = h["now"] - collector.LEFT_KEPT_S
    if h["state"] == "recording" and got.get("bytes_left"):
        first = at(got.get("from"))
        out.append({"level": "info", "code": "read_back", "text": M(
            "Connections from while nothing was recorded are being read from "
            f"the proxy's log, now those from {first}: until that is done a "
            "search may miss some.",
            "اتصال‌های وقتی که چیزی ثبت نمی‌شد دارند از لاگ پروکسی خوانده "
            f"می‌شوند، حالا از \u2066{first}\u2069: تا تمام شود شاید "
            "جست‌وجو بعضی را نشان ندهد."), "fix": M(
            "Nothing to do. " + _NO_DNS["en"],
            "کاری لازم نیست. " + _NO_DNS["fa"])})
    # One of each gap, of both logs together; the newest three.
    gaps: list[list] = []
    for e in sorted((e for e in got.get("left_out") or [] if isinstance(
            e, dict) and e.get("why") in _LEFT_OUT and e["to"] > since),
            key=lambda e: e["from"]):
        if gaps and e["from"] <= gaps[-1][1]:
            gaps[-1][1:] = max(gaps[-1][1], e["to"]), e["why"]
        else:
            gaps.append([e["from"], e["to"], e["why"]])
    for a, b, reason in gaps[-3:]:
        first, last, why = at(a), at(b), _LEFT_OUT[reason]
        out.append({"level": "info", "code": "left_out", "text": M(
            f"Connections that ended between {first} and {last} are not all "
            f"in the log: {why['en']}.",
            f"اتصال‌هایی که بین \u2066{first}\u2069 و \u2066{last}\u2069 تمام "
            f"شدند همه در لاگ نیستند: {why['fa']}."),
            "fix": M("The proxy's own log files may still have them. "
                     + _NO_DNS["en"],
                     "شاید هنوز در فایل‌های لاگ خود پروکسی باشند. "
                     + _NO_DNS["fa"])})
    return out


@dataclass(frozen=True)
class Gap:
    """A time of which the log does not have everything, and why."""
    t0: float
    t1: float
    text: M
    fix: M
    # Only DNS answers are missing: the connections of the time are there.
    dns_only: bool = False
    off: bool = False           # one of many (store.unrecorded), and
    kind: str = ""              # which: dns | some | all


def log_gaps(cfg: Config, now: float | None = None) -> list[Gap]:
    """What a search over it may miss: what the recorder has not written yet
    (it does so once a minute) or nobody recorded, what it still reads back,
    and what it left out. From its status file, read before the rows are."""
    now = time.time() if now is None else now
    st = collector.read_status(cfg) or {}
    out: list[Gap] = []

    def at(ts: float, full: bool) -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S" if full else "%H:%M:%S",
                             time.localtime(ts))
    try:
        off = store.unrecorded(cfg.activity_dir)
        for a, b, what in off:
            t0, t1 = (at(x, store.day_of(x) != store.day_of(now))
                      for x in (a, b))
            out.append(_off_gap(a, b, what, (t0, t1)))
        until = collector.written_until(st)
        out += _not_kept(cfg, now, until, off)
        if until is None:
            return out              # no recorder has said anything
        until = min(until, now)
        t = at(until, store.day_of(until) != store.day_of(now))
        if recorder_state(st, cfg.activity_enabled, now)["state"] in (
                "recording", "starting"):
            out.append(Gap(until, math.inf, M(
                f"What came after {t} is not in the log yet.",
                f"آن‌چه بعد از \u2066{t}\u2069 آمده هنوز در لاگ نیست."), M(
                "It is written once a minute: look again in a minute.",
                "هر دقیقه یک بار نوشته می‌شود: یک دقیقهٔ دیگر دوباره نگاه "
                "کن.")))
        else:
            out.append(Gap(until, math.inf, M(
                f"The log ends at {t}: nothing is recorded now.",
                f"لاگ در \u2066{t}\u2069 تمام می‌شود: حالا چیزی ثبت نمی‌شود."),
                M("The top of Logs says why, and what to do.",
                  "بالای لاگ‌ها می‌گوید چرا، و چه باید کرد.")))
        back = st.get("read_back") or {}
        if back.get("bytes_left"):
            since = float(back.get("from") or 0)
            out.append(Gap(since, float(st.get("started") or now), M(
                "Connections of a time when nothing was recorded are still "
                "being read from the proxy's log.",
                "اتصال‌های وقتی که چیزی ثبت نمی‌شد هنوز دارند از لاگ پروکسی "
                "خوانده می‌شوند."), M(
                "Look again in some minutes. " + _NO_DNS["en"],
                "چند دقیقهٔ دیگر دوباره نگاه کن. " + _NO_DNS["fa"])))
        for e in back.get("left_out") or []:
            why = _LEFT_OUT[e["why"]]
            out.append(Gap(float(e["from"]), float(e["to"]), M(
                f"Not all connections of this time are in the log: "
                f"{why['en']}.",
                f"همهٔ اتصال‌های این زمان در لاگ نیستند: {why['fa']}."), M(
                "The proxy's own log files may still have them.",
                "شاید هنوز در فایل‌های لاگ خود پروکسی باشند.")))
    except (KeyError, TypeError, ValueError, AttributeError):
        pass                        # no recorder has ever said anything
    return out


def _not_kept(cfg: Config, now: float, until: float | None,
              off: list[list]) -> list[Gap]:
    """The time before the log begins, and the days in it that have none.
    `off`: what is said already (store.unrecorded)."""
    base = cfg.activity_dir
    have = store.days(base) if os.path.isdir(base) else {}
    began, sure = collector.beginning(cfg)
    if began is None and not have:
        # A recorder of 1.9.6 or older that never wrote a row left no trace
        # of when it began.
        return [] if until is not None or off else [Gap(
            -math.inf, math.inf, M(
            "Nothing was recorded on this server yet.",
            "روی این سرور هنوز چیزی ثبت نشده."), M(
            "The top of Logs says whether it records now.",
            "بالای لاگ‌ها می‌گوید حالا ثبت می‌کند یا نه."))]

    def at(ts: float) -> str:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    nothing = M("What is not here from then says nothing.",
                "آن‌چه از آن موقع این‌جا نیست چیزی نمی‌گوید.")
    out = []
    kept = store._utc_midnight(min(have)) if have else began
    first = max(began, kept) if began is not None else kept
    if first > now:
        first = kept                # by a clock that was wrong then
    t = at(first)
    out.append(Gap(-math.inf, first, M(
        f"Nothing was recorded before {t}: the recording began then.",
        f"پیش از \u2066{t}\u2069 چیزی ثبت نمی‌شد: ثبت از آن موقع شروع شد.")
        if sure and first == began else M(
        f"The log begins at {t}: what was before was not recorded, or is "
        "deleted by now.",
        f"لاگ از \u2066{t}\u2069 شروع می‌شود: پیش از آن چیزی ثبت نشده یا تا "
        "حالا پاک شده."), nothing))
    # A day without a file: of a server that was off, or that nobody asked
    # anything, or deleted. The last days are of the recorder's own words.
    days = [store._utc_midnight(d) for d in sorted(have)]
    end = store._utc_midnight(store.day_of(min(until or now, now)))
    holes = [(a + 86400, b) for a, b in zip(days, [*days, end][1:],
                                            strict=True)
             if b - a > 86400 and not any(
                 x <= a + 86400 and b <= y and what == "all"
                 for x, y, what in off)]
    for a, b in holes:
        out.append(Gap(a, b, M(
            f"The log has nothing at all from {at(a)} to {at(b)}: it was not "
            "recorded, or is deleted by now.",
            f"لاگ از \u2066{at(a)}\u2069 تا \u2066{at(b)}\u2069 هیچ چیز ندارد: "
            "ثبت نشده یا تا حالا پاک شده."), nothing))
    return out


def _off_gap(t0: float, t1: float, kind: str, said: tuple[str, str],
             n: int = 1) -> Gap:
    """A time when nothing was recorded; of `n`, the last one. `kind`: as
    in store.unrecorded."""
    a, b = said
    dns_only = kind != "all"
    if kind == "some" and n == 1:
        return Gap(t0, t1, M(
            f"Between {a} and {b} not all DNS answers were recorded: a "
            "network card was replaced, or an address moved to another one.",
            f"بین \u2066{a}\u2069 و \u2066{b}\u2069 همهٔ جواب‌های DNS ثبت "
            "نشدند: یک کارت شبکه عوض شد یا آدرسی به کارت دیگری رفت."), M(
            "That a name was not asked for then says nothing. The "
            "connections are here.",
            "این‌که نامی آن موقع پرسیده نشده چیزی نمی‌گوید. اتصال‌ها این‌جا "
            "هستند."), True, True, kind)
    what = ("nothing was", "چیزی ثبت نشد") if not dns_only else (
        "not all DNS answers were", "همهٔ جواب‌های DNS ثبت نشدند") \
        if kind == "some" else ("no DNS answers were",
                                "جواب‌های DNS ثبت نشدند")
    text = M(f"Between {a} and {b} {what[0]} recorded: the recorder was off, "
             "or could not record.",
             f"بین \u2066{a}\u2069 و \u2066{b}\u2069 {what[1]}: ضبط‌کننده "
             "خاموش بود یا نمی‌توانست ثبت کند.")
    if n > 1:
        text = M(f"At {n} times in this range {what[0]} recorded, the last "
                 f"one from {a} to {b}: the recorder was off, or could not "
                 "record.",
                 f"در این بازه {i18n.fa(n)} بار {what[1]}، آخرین بار از "
                 f"\u2066{a}\u2069 تا \u2066{b}\u2069: ضبط‌کننده خاموش بود یا "
                 "نمی‌توانست ثبت کند.")
    return Gap(t0, t1, text, M(
        "That a name was not asked for then says nothing. The connections "
        "are here: they were read from the proxy's log afterwards.",
        "این‌که نامی آن موقع پرسیده نشده چیزی نمی‌گوید. اتصال‌ها این‌جا هستند: "
        "بعداً از لاگ پروکسی خوانده شدند.") if dns_only else M(
        "What is not here from then says nothing.",
        "آن‌چه از آن موقع این‌جا نیست چیزی نمی‌گوید."), dns_only, True, kind)


# So many times off are said one by one; more, in one sentence.
OFF_SAID = 3


def gaps_in(gaps: list[Gap], t0: float, t1: float) -> list[Gap]:
    """Those that a range (t1 not included) touches, each text once."""
    hit = [g for g in gaps if g.t0 < t1 and g.t1 > t0]
    offs = [g for g in hit if g.off]
    if len(offs) > OFF_SAID:
        last = max(offs, key=lambda g: g.t1)
        said = tuple(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(x))
                     for x in (last.t0, last.t1))
        hit = [g for g in hit if not g.off] + [_off_gap(
            last.t0, last.t1, next(k for k in ("all", "some", "dns") if any(
                g.kind == k for g in offs)), said, len(offs))]
    seen: dict[str, Gap] = {}
    for g in hit:
        seen.setdefault(g.text["en"], g)
    return list(seen.values())


def problems(h: dict, cfg: Config) -> list[dict]:
    """What is wrong, worst first, each with what to do about it."""
    out = []
    d = h["disk"]
    if h["state"] == "stopped":
        out.append({"level": "bad", "code": "stopped",
                    "text": stopped_text(h), "fix": M(
            "The dashboard starts it again by itself, after 1, 5 and 15 "
            "minutes, then every hour; restarting the dashboard does it now. "
            "The service's journal has the details.",
            "داشبورد خودش دوباره شروعش می‌کند، پس از ۱، ۵ و ۱۵ دقیقه و بعد "
            "هر ساعت؛ راه‌اندازی دوبارهٔ داشبورد همین حالا این کار را می‌کند. "
            "جزئیات در ژورنال سرویس است.")})
    if h["state"] == "failed":
        out.append({"level": "bad", "code": "capture", "text": M(
            f"Not recording: {h['error']}",
            f"ثبت نمی‌شود: {h['error']}"), "fix": M(
            "The network card is looked for every minute, and recording goes "
            "on when it is there. If another one is meant, name it in the "
            "settings below.",
            "هر دقیقه دنبال کارت شبکه می‌گردد و وقتی باشد ثبت ادامه پیدا "
            "می‌کند. اگر کارت دیگری منظور است، در تنظیمات پایین نامش را "
            "بنویس.") if h.get("away") else M(
            "Name the network interface the DNS answers leave by in the "
            "settings below; the dashboard tries again after 1, 5 and 15 "
            "minutes, then every hour.",
            "در تنظیمات پایین، رابط شبکه‌ای را که جواب‌های DNS از آن خارج "
            "می‌شوند نام ببر؛ داشبورد پس از ۱، ۵ و ۱۵ دقیقه و بعد هر ساعت "
            "دوباره امتحان می‌کند."), "action": "settings"})
    if h["state"] == "capped" and h.get("capped_why") == "disk":
        out.append({"level": "bad", "code": "disk_full", "text": M(
            f"Recording stopped: the disk is {h['disk_percent']}% full; it "
            f"stops at {h['disk_max_percent']:g}%.",
            f"ثبت متوقف شد: دیسک {i18n.fa(h['disk_percent'])}٪ پر است؛ در "
            f"{i18n.fa(format(h['disk_max_percent'], 'g'))}٪ متوقف می‌شود."),
            "fix": M("Free some space on the disk. Nothing of the log was "
                     "deleted to make room.",
                     "روی دیسک جا باز کن. چیزی از لاگ برای جا باز کردن پاک "
                     "نشد.")})
    elif h["state"] == "capped":
        out.append({"level": "bad", "code": "capped", "text": M(
            "Recording stopped: the log reached its limit"
            + (" and only fast-search days are left" if
               h["policy"]["at_limit"] == "delete-oldest" else "") + ".",
            "ثبت متوقف شد: لاگ به حدش رسید"
            + (" و فقط روزهای جست‌وجوی سریع مانده‌اند" if
               h["policy"]["at_limit"] == "delete-oldest" else "") + "."),
            "fix": M("Raise the limit, keep fewer days, or let it delete the "
                     "oldest archived days.",
                     "حد را بالا ببر، روزهای کمتری نگه دار، یا بگذار قدیمی‌ترین "
                     "روزهای بایگانی پاک شوند."), "action": "settings"})
    ahead = (h["heartbeat"] or 0) - h["now"]
    if h["state"] == "recording" and ahead > HEARTBEAT_AHEAD_S:
        mins = max(1, round(ahead / 60))
        out.append({"level": "warn", "code": "late", "text": M(
            f"The recorder's last report is dated {mins} minutes ahead: the "
            "clock was set back, and it has not reported since.",
            f"آخرین گزارش ضبط‌کننده {i18n.fa(mins)} دقیقه جلوتر است: ساعت عقب "
            "کشیده شده و از آن وقت خبری نداده."),
            "fix": M("It reports every minute. If this stays, restart the "
                     "dashboard; the service's journal says why.",
                     "هر دقیقه گزارش می‌دهد. اگر این پیام ماند، داشبورد را "
                     "دوباره راه‌اندازی کن؛ ژورنال سرویس می‌گوید چرا.")})
    if (h["state"] == "recording" and h["heartbeat"]
            and h["now"] - h["heartbeat"] > HEARTBEAT_LATE_S):
        out.append({"level": "warn", "code": "late", "text": M(
            "The recorder has not reported for "
            f"{int((h['now'] - h['heartbeat']) // 60)} minutes.",
            "ضبط‌کننده "
            f"{i18n.fa(int((h['now'] - h['heartbeat']) // 60))} دقیقه است "
            "خبری نداده."),
            "fix": M("See Health; the service's journal says why.",
                     "سلامت را ببین؛ ژورنال سرویس می‌گوید چرا.")})
    if h.get("clock"):
        c = h["clock"]
        ahead = max(1, round(c["ahead"] / 86400))
        left = max(1, -(-c["left"] // 3600))
        out.append({"level": "warn", "code": "clock", "text": M(
            f"The server's clock moved ahead by about {ahead} days, or the "
            f"server was off for so long. {c['days']} days of the log are too "
            "old only by that clock: they are deleted or archived in about "
            f"{left:.0f} hours, not before.",
            f"ساعت سرور حدود {i18n.fa(ahead)} روز جلو رفته، یا سرور همین‌قدر "
            f"خاموش بوده. {i18n.fa(c['days'])} روز از لاگ فقط با این ساعت "
            "زیادی قدیمی‌اند: حدود "
            f"{i18n.fa(format(left, '.0f'))} ساعت دیگر پاک یا بایگانی "
            "می‌شوند، نه زودتر."),
            "fix": M("If the date is wrong, set the clock before then. If it "
                     "is right, there is nothing to do.",
                     "اگر تاریخ غلط است، پیش از آن ساعت را تنظیم کن. اگر درست "
                     "است، کاری لازم نیست.")})
    out += _card_problems(h)
    out += _file_problems(h)
    if h["enabled"]:
        out += _read_back(h)
    stop = h["policy"]["at_limit"] == "stop"
    # With delete-oldest the log sits just under its limit for good while
    # archived days are left to delete: that is how it is meant to work.
    if d["limit"] and d["used"] >= d["limit"] * WARN_AT and \
            h["state"] != "capped" and (stop or not h["kept"]["archived"]):
        out.append({"level": "warn", "code": "near", "text": M(
            f"The log is at {d['share']}% of its limit."
            + (" Recording stops when it is full." if stop else
               " Only fast-search days are left, which are never deleted "
               "to make room: recording stops when it is full."),
            f"لاگ به {i18n.fa(d['share'])}٪ حدش رسیده."
            + (" وقتی پر شود ثبت متوقف می‌شود." if stop else
               " فقط روزهای جست‌وجوی سریع مانده‌اند که هیچ‌وقت برای جا باز "
               "کردن پاک نمی‌شوند: وقتی پر شود ثبت متوقف می‌شود.")),
            "fix": M("Raise the limit or keep fewer days.",
                     "حد را بالا ببر یا روزهای کمتری نگه دار."),
            "action": "settings"})
    lost = h.get("losses") or {}
    if h["state"] == "recording" and lost.get("warn"):
        mins = max(1, round(lost["recent_s"] / 60))
        share = round(100 * lost["recent_lost"]
                      / max(lost["recent_packets"], 1), 1)
        out.append({"level": "warn", "code": "drops", "text": M(
            f"{lost['recent_lost']} DNS answers were lost in the last "
            f"{mins} minutes ({share:g}% of what the kernel saw): they are "
            "not in the log.",
            f"{i18n.fa(lost['recent_lost'])} جواب DNS در {i18n.fa(mins)} "
            f"دقیقهٔ اخیر از دست رفت ({i18n.fa(format(share, 'g'))}٪ از "
            "آن‌چه کرنل دید): در لاگ نیستند."),
            "fix": M("The recorder reads slower than answers come: the "
                     "server is short of CPU (see Resources). It clears by "
                     "itself a quarter of an hour after the losses stop.",
                     "ضبط‌کننده کندتر از رسیدن جواب‌ها می‌خواند: سرور کم‌پردازنده "
                     "است (منابع را ببین). یک ربع پس از قطع شدن این از دست "
                     "رفتن‌ها خودش پاک می‌شود.")})
    pl = h["plan"]
    if h["enabled"] and not pl["fast_fits"]:
        # The days fast_bytes is for: a log day is a UTC day, so one more.
        fast = min(h["policy"]["hot_days"] + store.HOT_EXTRA,
                   h["policy"]["keep_days"])
        out.append({"level": "warn", "code": "fast_too_big", "text": M(
            f"{fast} fast-search days take about "
            f"{pl['fast_bytes'] / GB:.1f} GB at today's rate, more than the "
            "limit.",
            f"{i18n.fa(fast)} روز جست‌وجوی سریع با آهنگ "
            f"امروز حدود {i18n.fa(round(pl['fast_bytes'] / GB, 1))} گیگابایت "
            "می‌شود، بیشتر از حد."),
            "fix": M("Lower the fast-search days or raise the limit, or "
                     "recording will stop.",
                     "روزهای جست‌وجوی سریع را کم کن یا حد را بالا ببر، وگرنه ثبت "
                     "متوقف می‌شود."), "action": "settings"})
    if (h["enabled"] and pl["steady_days"] is not None
            and pl["steady_days"] < h["policy"]["keep_days"]
            and h["policy"]["at_limit"] == "delete-oldest"):
        out.append({"level": "info", "code": "fewer_days", "text": M(
            f"At today's rate the limit holds about {pl['steady_days']} days,"
            f" not the {h['policy']['keep_days']} asked for.",
            f"با آهنگ امروز حد حدود {i18n.fa(pl['steady_days'])} روز را نگه "
            f"می‌دارد، نه {i18n.fa(h['policy']['keep_days'])} روزی که خواسته "
            "شده."),
            "fix": M("Raise the limit to keep them all.",
                     "برای نگه داشتن همه، حد را بالا ببر."),
            "action": "settings"})
    if not h["enabled"]:
        out.append({"level": "info", "code": "off", "text": M(
            "Not recording. Nothing new is kept; what is kept stays until "
            "it is older than the days to keep.",
            "ثبت نمی‌شود. چیز تازه‌ای نگه داشته نمی‌شود؛ آن‌چه هست تا وقتی از "
            "روزهای نگه‌داری قدیمی‌تر شود می‌ماند."),
            "fix": M("Switch recording on: it tests the capture first.",
                     "ثبت را روشن کن: اول ضبط را آزمایش می‌کند.")})
    return out


def summary(cfg: Config, now: float | None = None,
            h: dict | None = None) -> dict:
    """The `activity` block of the status: for `status --json`, the fleet loop,
    Health and the Overview. Numbers about the log, none of its rows."""
    h = h or header(cfg, now)
    worst = next((p["level"] for p in h["problems"]
                  if p["level"] in ("bad", "warn")), "")
    return {
        "enabled": h["enabled"],
        "recording": h["state"] == "recording",
        "state": h["state"],
        "interface": ", ".join(h["interfaces"]),
        "bytes": h["disk"]["used"], "limit": h["disk"]["limit"],
        "days_kept": h["kept"]["hot"] + h["kept"]["archived"],
        "keeps_days": h["plan"]["steady_days"],
        "stops_in_days": h["plan"]["stops_in"],
        "last_answer": h["last_answer"], "heartbeat": h["heartbeat"],
        "problem": worst,
        "problems": [p["code"] for p in h["problems"]
                     if p["level"] in ("bad", "warn")],
    }


def viewer_summary(s: dict) -> dict:
    """What the read-only account may see: whether it records, no more."""
    return {k: s.get(k) for k in ("enabled", "recording", "state")}
