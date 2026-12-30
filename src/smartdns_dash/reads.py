"""What the dashboard's pages read, as plain functions.

Each method of `Reads` gives the data of the route of the same name: a dict
that is ready for JSON, or a text. None knows of a request or a session:

* It is what the operator may see, by default and in every method. Before any
  of it goes to the read-only account the caller must pass it through that
  account's filter (viewer.py), and ask audit() with `hide_logs` and lookup()
  with `public_only`: the filter does not make up for these two.
* A text that is no address, host name or log raises `BadArgument`, and a
  number outside its range is moved into it. The types are the caller's to
  keep: what is no number or no text is not looked for, and raises what
  Python raises. Who may ask at all is for the caller to decide too.
* All of them block (files, SQLite, dig, journalctl): call them in a thread.

Nothing here writes to the list, the config or the history.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable

from . import i18n, shortcache
from .config import Config
from .i18n import Msg
from .sources import dnsdist as dd
from .sources import domains as dom
from .sources import sysinfo
from .state import AppState
from .store import BUCKET_SECONDS, Read

# The audit rows of the Logs place (activity_routes): what was searched for,
# exported or downloaded.
LOGS_AUDIT = "logs:"
# Traffic over more hours than this takes seconds on a busy server: one at a
# time, and so many different ones may be under way.
LONG_H = 24
MOST_LONG = 4


class BadArgument(ValueError):
    """`msg`: why, in both languages. `status`: what a route answers."""

    def __init__(self, msg: Msg, status: int = 400):
        super().__init__(i18n.pick(msg))
        self.msg, self.status = msg, status


def plausible_ip(s: str) -> bool:
    """An address, and only that. An IPv6 scope id (`%...`) is free text."""
    import ipaddress
    if "%" in s:
        return False
    try:
        ipaddress.ip_address(s.strip())
        return True
    except ValueError:
        return False


def in_persian(entries: list[dict]) -> None:
    """Give each audit row its detail in Persian too, where there is one.
    After the filter: of what is shown, nothing that was left out."""
    for row in entries:
        if fa := i18n.other_words(row.get("detail") or ""):
            row["detail_fa"] = fa


class Reads:
    """One per app. `recent`: a few seconds of the answers that start a
    process, shared with the routes that need the same ones."""

    def __init__(self, cfg: Config, state: AppState,
                 recent: shortcache.Recent):
        self.cfg, self.state, self.recent = cfg, state, recent
        self._long = threading.Lock()
        self._places = threading.BoundedSemaphore(MOST_LONG)

    # -- the allow-list ------------------------------------------------
    def domains(self) -> dict:
        pf = dom.parse(self.cfg.domains)
        return {
            "path": self.cfg.domains,
            "error": pf.error,
            "mtime": pf.mtime,
            "entries": [{"lineno": e.lineno, "suffix": e.suffix,
                         "comment": e.comment, "group": e.group}
                        for e in pf.entries],
            "disabled": [{"lineno": e.lineno, "suffix": e.suffix,
                          "comment": e.comment, "group": e.group}
                         for e in pf.disabled],
            "duplicates": pf.duplicates,
            "invalid": pf.invalid,
            "redundant": pf.redundant(),
        }

    def groups(self) -> dict:
        pf = dom.parse(self.cfg.domains)
        return {
            "groups": pf.groups(),
            "ungrouped": pf.ungrouped_count(),
            "disabled": [{"suffix": e.suffix, "lineno": e.lineno,
                          "group": e.group, "comment": e.comment}
                         for e in pf.disabled],
            "error": pf.error,
            "howto": i18n.GROUP_HOWTO,
        }

    def backups(self) -> dict:
        base = os.path.basename(self.cfg.domains)
        return {"dir": self.cfg.backup_dir,
                "backups": dom.list_backups(self.cfg.backup_dir, base)}

    # -- history -------------------------------------------------------
    def traffic(self, hours: float = 6, client_ip: str = "",
                clients: Callable[[float], dict] | None = None) -> dict:
        """BadArgument if `client_ip` is given and is no address, or too many
        long questions are under way. `clients`: asked instead of the busiest
        addresses, for what is to be there."""
        hours = max(0.25, min(float(hours), 24 * 30))
        if client_ip and not plausible_ip(client_ip):
            raise BadArgument(i18n.NOT_AN_IP)
        store = self.state.store

        def counted(read: Read | None = None) -> dict:
            return {
                "series": store.traffic_series(hours, client_ip, read=read),
                **({} if clients else
                   {"top_clients": store.top_talkers(hours, read=read)}),
                "top_snis": store.top_snis(hours, read=read),
                "problem_rate": store.problem_rate(minutes=hours * 60,
                                                   read=read)}

        def long() -> dict:
            if not self._places.acquire(blocking=False):
                raise BadArgument(i18n.TOO_MANY, 503)
            try:
                with self._long, store.aside() as read:
                    return counted(read)
            finally:
                self._places.release()
        got = (counted() if hours <= LONG_H else self.recent.get(
            ("traffic", hours, client_ip, bool(clients)), long))
        return {
            "hours": hours,
            "ts": time.time(),          # the charts end now, by this clock
            "client_ip": client_ip,
            "bucket_seconds": BUCKET_SECONDS,
            **got,
            # Not a pause of which the proxy's logs told afterwards.
            "down": store.traffic_pauses(time.time() - hours * 3600,
                                         time.time()),
            **(clients(hours) if clients else {}),
            "unused_since": store.unused_since(),
            "disclaimer": i18n.NOT_ACCOUNTING,
        }

    def events(self, limit: int = 100, open_only: bool = False) -> dict:
        limit = max(1, min(int(limit), 500))
        state = self.state
        now = state.store.open_events()
        recent = [] if open_only else state.store.recent_events(limit)
        shown = {e["fingerprint"] for e in now + recent}
        return {
            "enabled": self.cfg.alerts_enabled,
            "open": now,
            "recent": recent,
            # By fingerprint: also those of earlier times.
            "notes": {k: v for k, v in state.store.notes().items()
                      if k in shown},
            "planned": state.planned.now(),
            "summary": state.alert_summary,
            "notifiers": [n.name for n in state.notifiers if n.enabled()],
            "min_severity": self.cfg.alerts_min_severity,
        }

    def audit(self, limit: int = 200, action: str = "", who: str = "",
              hide_logs: bool = False) -> dict:
        """`hide_logs`: without what was looked up in the activity log. By
        default it is there: for the read-only account the caller must set
        it, and use the filter. See in_persian for the rest of the route's
        answer."""
        return {
            "entries": self.state.store.audit_log(
                max(1, min(int(limit), 1000)), action=action.strip(),
                actor=who.strip(),
                hide_prefix=LOGS_AUDIT if hide_logs else ""),
            "history_enabled": self.state.store.enabled,
        }

    def registry(self, limit: int = 300, contains: str = "",
                 upstream_only: bool = False) -> dict:
        pf = dom.parse(self.cfg.domains)
        rows = self.state.store.domains_seen(
            max(1, min(int(limit), 2000)), contains.strip(), upstream_only)
        for r in rows:
            r["matched_suffix"] = dom.match_suffix(r["name"], pf)
        return {"domains": rows, "history_enabled": self.state.store.enabled,
                "disclaimer": i18n.NOT_ACCOUNTING}

    # -- one client, one name ------------------------------------------
    def client(self, client_ip: str, limit: int = 300) -> dict:
        """BadArgument if `client_ip` is no address."""
        if not plausible_ip(client_ip):
            raise BadArgument(i18n.NOT_AN_IP)
        limit = max(1, min(int(limit), 2000))
        state = self.state
        proxied_rows = state.recent(limit=limit, client_ip=client_ip)
        grep = (state.grepq_cache.get(client_ip)
                if client_ip in state.watches.clients() else None)
        if grep is None:
            # Every call would ask dnsdist again: a moment's answer is kept.
            grep = self.recent.get(("grepq", client_ip),
                                   lambda: state.grepq(client_ip))
        state.mark_seen(grep.get("unproxied", []), proxied_rows)
        return {
            "client_ip": client_ip,
            "proxy_rows": proxied_rows,
            "grepq": grep,
            "proxy_sni_count": len({r["sni"] for r in proxied_rows
                                    if r["sni"]}),
            "permitted_hint": i18n.PERMITTED_HINT,
        }

    def own_resolver(self) -> str:
        return self.cfg.resolved_local_ip or "127.0.0.1"

    def lookup_of(self, name: str, resolver: str = "") -> tuple[str, str]:
        """(the name, the resolver) that lookup() asks about, or
        BadArgument: no host name, no address."""
        target = dom.normalize(name)
        if not dom.valid_hostname(target):
            raise BadArgument(i18n.invalid_hostname(target))
        server = resolver.strip() or self.own_resolver()
        if not plausible_ip(server):
            raise BadArgument(i18n.RESOLVER_NOT_IP)
        return target, server

    def lookup(self, name: str, resolver: str = "",
               public_only: bool = False) -> dict:
        """Is the name proxied, by the list and by what the resolver says?
        `public_only`: for a reader that is not told this server's other
        addresses. By default it is told: for the read-only account the
        caller must set it, and use the filter. BadArgument as lookup_of."""
        cfg = self.cfg
        target, server = self.lookup_of(name, resolver)
        pf = dom.parse(cfg.domains)
        matched = dom.match_suffix(target, pf)

        def dig_all() -> dict:
            return {qtype: dd.dig(target, server, qtype)
                    for qtype in ("A", "AAAA", "HTTPS")}
        # By the list too, which may be changed by hand: an answer from
        # before is not judged by the list of now.
        results = self.recent.get(("dig", target, server, pf.sha256), dig_all)
        a_answers = [a for a in results["A"]["answers"] if plausible_ip(a)]
        # "Is this being spoofed to us?" is judged against every address that
        # counts as this deployment, so a clone with a different public IP
        # needs no config change.
        # The read-only account hears of the public one only, unless this
        # server answers for the name: else it could ask which are ours.
        ours = (cfg.self_ips() if matched or not public_only
                else {cfg.spoof_ip})
        spoofed_to = [a for a in a_answers if a in ours]
        # None: dig got no answer, so that is not known.
        spoofed = bool(spoofed_to) if a_answers or not (
            results["A"]["error"]) else None
        spoof_ip = cfg.spoof_ip

        verdict = (i18n.verdict_proxied(matched, spoof_ip) if matched
                   else i18n.verdict_not_proxied())

        warns = []
        if matched and spoofed is None:
            why = results["A"]["error"]
            warns.append(i18n.failed_with(
                "This server's own DNS did not answer: clients that use it "
                "may get no answer either",
                "DNS خود این سرور جواب نداد؛ شاید کلاینت‌هایش هم جواب نگیرند",
                why) if server == self.own_resolver() else i18n.failed_with(
                "The resolver did not answer, so it is not known where it "
                "sends this name",
                "resolver جواب نداد، پس معلوم نیست این نام را به کجا می‌برد",
                why))
        if matched and spoofed is False:
            warns.append(i18n.warn_matched_not_spoofed(target, matched,
                                                       spoof_ip))
        if not matched and spoofed:
            warns.append(i18n.warn_spoofed_not_matched(target,
                                                       spoofed_to[0]))
        if matched and results["AAAA"]["answers"]:
            warns.append(i18n.warn_aaaa_present())
        if dom.is_bare_root(target) and not matched:
            warns.append(i18n.warn_bare_root_lookup(target))

        return {
            "name": target,
            "matched_suffix": matched,
            "is_proxied": bool(matched),
            "is_bare_root": dom.is_bare_root(target),
            "resolver": server,
            "dig": results,
            "spoofed_now": spoofed,
            "spoofed_to": spoofed_to,
            "spoof_ip": spoof_ip,
            "spoof_source": cfg.spoof_source,
            "verdict": verdict,
            "warnings": warns,
            "covering_candidates": sorted(
                s for s in pf.active if dom.matches(target, s)),
        }

    # -- the services' logs --------------------------------------------
    def logs(self, which: str, lines: int = 200) -> str:
        """The last lines. BadArgument (404) for a log that is none of this
        server's services."""
        cfg = self.cfg
        lines = max(10, min(int(lines), 2000))
        mapping = {
            "sniproxy-error": cfg.error_log,
            "update": cfg.update_log,
        }
        if which in mapping:
            return sysinfo.tail_file(mapping[which], lines)
        if which in set(cfg.restart) | {cfg.staleness_unit, "unbound"}:
            # journalctl, a process: a moment's answer is kept.
            return self.recent.get(("journal", which, lines),
                                   lambda: sysinfo.journal(which, lines))
        raise BadArgument(i18n.UNKNOWN_LOG, 404)
