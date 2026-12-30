"""What happened in the hour before a problem.

The first question in every incident. All of it is known, on three pages: what
was changed here, which service started, what else went wrong, how the ping
was. This puts it together, for one problem and when somebody asks.

Reading only, and each part has its own limit. It does not say what the cause
was: that something came before is all it knows.
"""

from __future__ import annotations

import time
from array import array

from . import ping
from .config import Config
from .store import Store

BEFORE_S = 3600
MOST = 100                      # of each kind
# Rows of the audit log that changed nothing, or are about something else. A
# colon at the end: all that begin so.
NO_CHANGE = (
    "login", "logout", "logs", "probe", "health-check", "ack-event", "watch",
    "peer-paste", "peer-test", "peer-diff", "peer-probe", "portwatch",
    "update-check", "settings:ping-test", "webhook:test",
    "telegram:test", "neighbour:test", "logs:", "preview:",
    "note:", "portwatch:", "activity:gap-notice", "domains:export",
    "backup:make", "backup:download")


def before(cfg: Config, store: Store, event: dict,
           live: dict | None = None) -> dict:
    """`event`: as the store gives it. `live`: the prober's minutes that are
    not in the history yet (ping.live_of)."""
    until = event["started_at"]
    since = until - BEFORE_S
    problems = [e for e in store.events_between(since, until, MOST)
                if e["id"] != event["id"]]
    changes = store.audit_between(since, until, NO_CHANGE, MOST)
    return {
        "id": event["id"], "from": since, "until": until,
        "changes": changes,
        "starts": store.starts_between(since, until)[-MOST:],
        # When this dashboard itself was off: what happened then is not here.
        "off": store.pauses(since, until),
        "problems": problems,
        "ping": _lost(cfg, store, since, until, live or {}),
        # The audit log is kept for a shorter time than the problems.
        "changes_known": since >= time.time() - store.retention_days * 86400,
        "more": len(changes) >= MOST or len(problems) >= MOST - 1}


def _lost(cfg: Config, store: Store, since: float, until: float,
          live: dict) -> list[dict]:
    """Each time in which a ping target lost packets: minutes with losses
    that follow one another, with at most two good ones between them."""
    out = []
    for t in cfg.ping_targets:
        span: list[tuple[int, dict]] = []

        def close(span: list[tuple[int, dict]], t=t) -> None:
            if span:
                sent = sum(n["sent"] for _, n in span)
                lost = sum(n["lost"] for _, n in span)
                out.append({"slot": t.slot, "label": t.name,
                            "from": span[0][0], "until": span[-1][0] + 60,
                            "lost": lost, "sent": sent})
        good = 0
        for ts, blob in ping.rows_of(t, store, live, since, until):
            n = ping.numbers(array("H", blob))
            if n["lost"]:
                span.append((ts, n))
                good = 0
            elif span:
                good += 1
                if good > 2:
                    close(span)
                    span, good = [], 0
        close(span)
    return sorted(out, key=lambda x: x["from"])[-MOST:]
