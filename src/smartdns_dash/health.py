"""The first screen's three questions, answered once.

Is this server healthy, is the proxy working, what is failing right now? The
answer comes from the same rules that raise alerts, so the first screen and
History > Problems can never disagree, and anything else that needs the answer
(a future API, a page over several servers) calls the same function instead of
deciding again.
"""

from __future__ import annotations

from .alerts import Finding

WINDOW_MINUTES = 15

# What each level means to a reader:
#   ok    nothing wrong that we can see
#   warn  degraded, or something we need in order to know is unavailable
#   bad   clients are failing now
#   idle  (proxy only) running, but no connections to judge by
_LEVEL = {"critical": "bad", "warning": "warn"}


def _level(findings: list[Finding]) -> str:
    levels = {_LEVEL.get(f.severity, "ok") for f in findings}
    return next((lv for lv in ("bad", "warn") if lv in levels), "ok")


def _is_proxy(f: Finding, unit: str) -> bool:
    # A health check is one finding; what it found is in its parts.
    ids = {f.fingerprint} | {f"{f.fingerprint}:{p['key']}" for p in f.parts}
    return (f.fingerprint.startswith(f"service:{unit}:")
            or bool(ids & {f"stale:{unit}", "traffic:problem_rate",
                           f"health:sniproxy:origin:{unit}",
                           "health:exit:tunnel"}))


def assess(findings: list[Finding], rate: dict, proxy_unit: str) -> dict:
    """Split the live findings into the server's and the proxy's, with a level
    for each. `rate` is the connection count and failures over the window."""
    proxy = [f for f in findings if _is_proxy(f, proxy_unit)]
    server = [f for f in findings if not _is_proxy(f, proxy_unit)]
    level = _level(proxy)
    if level == "ok" and not rate.get("conns"):
        level = "idle"
    return {
        # A slow place outside is a problem, but not one of this server.
        "server": {"level": _level([f for f in server
                                    if f.fingerprint != "health:ping"]),
                   "findings": _public(server)},
        "proxy": {"level": level, "findings": _public(proxy),
                  "conns": rate.get("conns") or 0,
                  "problems": rate.get("problems") or 0,
                  "rate": rate.get("rate") or 0.0},
    }


def verdict(overview: dict) -> dict:
    """An overview in a few words, the way the strip on every page shows it:
    the two levels, and how bad the worst current problem is. A slow place
    outside is listed, but is not a problem of this server's: like in
    assess(), it does not make the level."""
    problems = [f for part in ("server", "proxy")
                for f in overview[part]["findings"] if f["severity"] != "info"]
    levels = {_LEVEL.get(f["severity"], "ok") for f in problems
              if f["id"] != "health:ping"}
    return {
        "level": next((lv for lv in ("bad", "warn") if lv in levels), "ok"),
        "server": overview["server"]["level"],
        "proxy": overview["proxy"]["level"],
        "problems": [f["id"] for f in problems],
    }


def _public(findings: list[Finding]) -> list[dict]:
    return [{"id": f.fingerprint, "severity": f.severity,
             "subject": f.subject, "short": f.short, "detail": f.detail,
             "parts": f.parts} for f in findings]
