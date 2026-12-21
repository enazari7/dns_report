"""What the read-only account is shown.

That account is there to help with clients: it sees their addresses (the
live feed, traffic, investigate), and not how this server is set up. So it
is not shown who may open the dashboard (the allow-list and the trusted
proxy), the other server's address, user and pairing, nor this server's own
addresses other than the public one clients are sent to.

Every answer and every event of the live stream that carries any of that
goes through Filter.view() for that account: the server decides, not the
page. A value that is left out reads MARK in a text, and a form field says
whether it is set, or how many there are.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from typing import Any

from . import config as configmod

MARK = "•••"

# Keys whose values are the clients' addresses: always shown.
CLIENT_KEYS = frozenset({"client_ip", "client", "clients", "you"})

# Audit rows of these actions are about the access, the other server or
# this server's addresses: the viewer sees that they happened, not what.
QUIET_ACTIONS = ("settings:access", "settings:peer", "settings:identity",
                 "settings:accept-identity", "settings:ping", "firewall",
                 "peer", "peer-test", "peer:")


def is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(str(text).strip("[]"))
        return True
    except ValueError:
        return False


def _loopback(text: str) -> bool:
    try:
        return ipaddress.ip_address(text.split("/")[0]).is_loopback
    except ValueError:
        return text == "localhost"


def _wildcard(text: str) -> bool:
    return text in ("", "*", "0.0.0.0", "::", "auto")


class Filter:
    """One per app. `values()` are the words never shown to the viewer;
    the machine's addresses in it are looked up at most every
    `refresh_s` (it starts a process), and only where blocking is fine."""

    def __init__(self, cfg, refresh_s: float = 60):
        self.cfg = cfg
        self.refresh_s = refresh_s
        self._mine: list[str] = []
        self._mine_at = float("-inf")
        self._lock = threading.Lock()
        self._values: tuple | None = None
        self._compiled: tuple = ((), None)

    # -- what is withheld --------------------------------------------------
    def refresh(self, force: bool = False) -> None:
        """Blocking: the machine's addresses, and what the files say (the
        bind addresses are in smartdns.env). From a thread."""
        if not force and time.monotonic() - self._mine_at < self.refresh_s:
            return
        try:
            mine = list(configmod.local_addresses())
        except Exception:  # noqa: BLE001 - what is known stays
            return
        with self._lock:
            self._mine, self._mine_at = mine, time.monotonic()
            self._values = (self._key(), self._compute())

    def _key(self) -> tuple:
        """The settings the values come from: changed in the Settings
        panel, they count at once."""
        cfg = self.cfg
        return (tuple(cfg.bind), cfg.local_ip, tuple(cfg.allow_ips),
                cfg.forwarded_allow_ips, cfg.peer_host, cfg.peer_name,
                cfg.peer_remote_hostname, cfg.peer_remote_public_ip,
                cfg.peer_added_allow, cfg.console, cfg.dns_check)

    def values(self) -> tuple[str, ...]:
        """The words never shown to the read-only account."""
        got = self._values
        if got is None or got[0] != self._key():
            got = self._values = (self._key(), self._compute())
        return got[1]

    def _compute(self) -> tuple[str, ...]:
        cfg = self.cfg
        out: list[str] = list(self._mine)
        out += cfg.bind_ips() + list(cfg.bind)
        out.append(cfg.resolved_local_ip)
        out.append(cfg.local_ip)
        out += cfg.allow_ips
        out += configmod._split_list(cfg.forwarded_allow_ips)
        out += [cfg.peer_host, cfg.peer_remote_hostname,
                cfg.peer_remote_public_ip, cfg.peer_added_allow]
        if is_address(cfg.peer_name):
            out.append(cfg.peer_name)
        console = (cfg.console or "").strip()
        out.append(console)
        out.append(console.rsplit(":", 1)[0])
        try:
            out += cfg.dns_targets() if (cfg.dns_check or "").strip().lower(
            ) != "auto" else []
        except Exception:  # noqa: BLE001
            pass
        # The address clients are sent to is no secret: it is in every
        # answer the server gives them. Neither is loopback, nor "any".
        public = {cfg.spoof_ip}
        keep = []
        for v in out:
            v = str(v or "").strip()
            if v and v not in public and not _wildcard(v) \
                    and not _loopback(v):
                keep.append(v)
        return tuple(sorted(set(keep), key=lambda v: (-len(v), v)))

    def _pattern(self) -> re.Pattern | None:
        values = self.values()
        if self._compiled[0] != values:
            pat = None
            if values:
                pat = re.compile(
                    r"(?<![0-9A-Za-z.:_-])(?:"
                    + "|".join(re.escape(v) for v in values)
                    + r")(?![0-9A-Za-z_-])(?!\.[0-9A-Za-z])")
            self._compiled = (values, pat)
        return self._compiled[1]

    # -- applied -----------------------------------------------------------
    def text(self, s: str) -> str:
        pat = self._pattern()
        return pat.sub(MARK, s) if pat and s else s

    def scrub(self, obj: Any) -> Any:
        """A copy of `obj` with every withheld value in its strings replaced
        by MARK. The clients' own addresses stay."""
        pat = self._pattern()
        if pat is None:
            return obj

        def walk(x: Any) -> Any:
            if isinstance(x, str):
                return pat.sub(MARK, x)
            if isinstance(x, dict):
                return {k: (v if k in CLIENT_KEYS else walk(v))
                        for k, v in x.items()}
            if isinstance(x, list | tuple):
                return [walk(v) for v in x]
            if isinstance(x, set | frozenset):
                return sorted(walk(v) for v in x)
            return x
        return walk(obj)

    def view(self, kind: str, data: Any, refresh: bool = True) -> Any:
        """What the read-only account gets of `data`, an answer or event of
        this `kind`. Blocking when `refresh` is set: from a thread."""
        if refresh:
            self.refresh()
        shape = SHAPES.get(kind)
        if shape is not None:
            data = shape(self, data)
        return self.scrub(data)


# --------------------------------------------------------------------------
# one function for each kind of answer that has fields of its own
# --------------------------------------------------------------------------

def _settings(f: Filter, d: dict) -> dict:
    d = dict(d)
    a = dict(d.get("access") or {})
    listen = str(a.get("listen") or "")
    hidden_listen = not (_wildcard(listen) or _loopback(listen))
    d["access"] = {
        **a, "listen": "" if hidden_listen else listen,
        "allow_ips": [], "trusted_proxy": "", "addresses": [],
        "withheld": {"listen": hidden_listen,
                     "allow_ips": len(a.get("allow_ips") or []),
                     "trusted_proxy": bool(a.get("trusted_proxy")),
                     "addresses": len(a.get("addresses") or [])}}
    fw = d.get("firewall")
    if isinstance(fw, dict):
        d["firewall"] = {**fw, "rules": [], "urls": [],
                         "rules_withheld": len(fw.get("rules") or [])}
    ident = d.get("identity")
    if isinstance(ident, dict):
        ident = dict(ident)
        for which in ("now", "auto"):
            if isinstance(ident.get(which), dict):
                ident[which] = {**ident[which], "local_ip": ""}
        ident["withheld"] = ["local_ip"]
        d["identity"] = ident
    d["peer"] = _peer(f, d.get("peer") or {})
    return d


def _peer(f: Filter, p: dict) -> dict:
    """That there is another server, its name if that is no address, and
    whether it answered the last test."""
    test = p.get("test")
    name = str(p.get("name") or "")
    return {
        "enabled": bool(p.get("enabled")),
        "name": "" if is_address(name) else name,
        "host": "", "host_set": bool(p.get("host")),
        "ssh_user": "", "ssh_port": None, "has_key": False,
        "min_version": p.get("min_version"),
        "api_min_version": p.get("api_min_version"),
        "method": "", "pairing": None, "offer": None, "moved_pending": None,
        "test": ({"ok": bool(test.get("ok")), "ts": test.get("ts")}
                 if isinstance(test, dict) else None),
        "withheld": True,
    }


def _probe(f: Filter, d: dict) -> dict:
    name = str(d.get("name") or "")
    out = {k: v for k, v in d.items() if k not in ("host", "method")}
    out["name"] = "" if is_address(name) else name
    return out


def _audit(f: Filter, d: dict) -> dict:
    rows = []
    for e in d.get("entries") or []:
        e = {**e, "actor_ip": ""}
        if str(e.get("action") or "").startswith(QUIET_ACTIONS):
            e.update(target=MARK if e.get("target") else "",
                     detail=MARK if e.get("detail") else "", diff="",
                     withheld=True)
        rows.append(e)
    return {**d, "entries": rows}


def _feed_rows(f: Filter, rows: list) -> list:
    """The clients' connections: the address of this server they came to
    is left out where it is one of its own."""
    out = []
    for r in rows or []:
        if isinstance(r, dict):
            r = dict(r)
            if "listener_ip" in r and f.text(str(r["listener_ip"])) == MARK:
                r["listener_ip"] = MARK
            out.append(r)
        else:
            out.append(r)
    return out


def _client(f: Filter, d: dict) -> dict:
    return {**d, "proxy_rows": _feed_rows(f, d.get("proxy_rows") or [])}


def _feed(f: Filter, d: Any) -> Any:
    if isinstance(d, list):
        return _feed_rows(f, d)
    return {**d, "rows": _feed_rows(f, d.get("rows") or [])}


def _lookup(f: Filter, d: dict) -> dict:
    return {**d, "resolver": ""}


def _healthz(f: Filter, d: dict) -> dict:
    return {"status": d.get("status", "ok")}


SHAPES = {
    "settings": _settings,
    "peer_probe": _probe,
    "audit": _audit,
    "feed": _feed,
    "client": _client,
    "lookup": _lookup,
    "healthz": _healthz,
}
