"""What the read-only account is shown.

That account is there to help with clients: it sees their addresses (the
live feed, traffic, investigate), and not how this server is set up. So it
is not shown who may open the dashboard (the allow-list and the trusted
proxy), the other server's address, port, user and pairing, nor this server's
own addresses other than the public one clients are sent to. What the two
servers are called it does see.

Every answer and every event of the live stream that carries any of that
goes through Filter.view() for that account: the server decides, not the
page. A value that is left out reads MARK in a text, and a form field says
whether it is set, or how many there are. An address is recognised however it
is written (::ffff:192.0.2.1, 192.0.2.1/32, capitals in an IPv6 one).

A client's address in a field of its own (CLIENT_KEYS) is always shown, also
when the same address is withheld elsewhere: there it only says that it is a
client. In a text nothing tells the two apart, so it is hidden, with one
exception: the service logs. sniproxy, dnsdist and unbound know nothing of the
dashboard's allow-list and proxy, so an address of those in their logs is a
client's, often the operator's own, and stays.

Only what is this server's own is ever replaced. What somebody sent, in the
request or as a client (a name looked up, a pasted list, the names a client
asked for, what a name points to in the DNS), is given back as it came, by its
field and never by its value: if it changed with the value, the answer would
say which values are withheld. For the same reason no answer says of such a
value whether it is one of this server's, and the names of the allow-list,
which every account sees, are the same in every answer.

One thing the DNS says is not given back: an address that is not one of the
internet reads MARK, whether it is ours or anybody's.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from collections.abc import Iterable
from typing import Any

from . import addresses, i18n
from . import config as configmod

MARK = "•••"

# Keys whose values are the clients' addresses, or the name they came for:
# always shown.
CLIENT_KEYS = frozenset({"client_ip", "client", "clients", "watched_clients",
                         "you", "sni"})

# Audit rows of these actions are about the access, the other server or
# this server's addresses: the viewer sees that they happened, not what.
QUIET_ACTIONS = ("settings:access", "settings:peer", "settings:identity",
                 "settings:accept-identity", "settings:ping", "firewall",
                 "reconfigure", "peer")
# These are about the other server too, but what they changed is the
# allow-list, which every account sees: the diff stays, and so does the name
# that was added or taken out. What was said about the other server goes: it
# may be one this server is no longer paired with.
PEER_ACTIONS = ("mirror:", "sync:", "preview:sync", "domains/apply-both")

# What the read-only account can do itself, by the name it is written down
# under. What it was refused elsewhere has no target and says no more than
# that. Not "every row under its name": before, the name may have been an
# operator's.
OWN_ACTIONS = frozenset({"probe", "health-check", "login", "logout",
                         "peer-paste", "watch", "logs"})

FAILED = i18n.M("Failed. The reason is not shown to the read-only account.",
                "ناموفق. دلیلش به حساب فقط‌خواندنی نشان داده نمی‌شود.")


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


# --------------------------------------------------------------------------
# finding them in a text
# --------------------------------------------------------------------------

_V4 = r"(?:\d{1,3}\.){3}\d{1,3}"
# Anything that may be an address, with its prefix length if it has one.
_ADDRESS = re.compile(
    r"(?<![0-9A-Za-z_.-])"
    r"((?:[0-9A-Fa-f]{0,4}:){2,8}(?:" + _V4 + r"|[0-9A-Fa-f]{0,4})"
    r"(?:%[0-9A-Za-z_.-]+)?|" + _V4 + r")(/\d{1,3})?"
    r"(?![0-9A-Za-z_-])(?!\.[0-9A-Za-z])")
# Stands for an address of the other server until what belongs to it (a user
# before it, a port after it) has gone with it.
_THEIRS = "\ue000"
_AROUND = re.compile(
    r"(?:[0-9A-Za-z_.$-]+@)?\[?" + _THEIRS + r"\]?"
    r"(?:(?::| port )\d{1,5}(?!\d))?")


def _address(text: str):
    """The address in a text, written the one way, or None."""
    try:
        ip = ipaddress.ip_address(text.split("%")[0].strip("[]"))
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def _network(text: str):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


class _Hider:
    """Replaces `words` in a text: addresses however they are written,
    networks, names whatever their case. `theirs`: the words that are the
    other server's, hidden with the user and the port next to them."""

    def __init__(self, words: Iterable[str], theirs: Iterable[str] = ()):
        words, theirs = list(words), {t.lower() for t in theirs}
        self.ips: dict = {}         # address -> is it the other server's
        self.nets: set = set()
        names = []
        for w in words:
            net = _network(w.strip("[]"))
            if net is None:
                names.append(w)
            elif net.num_addresses == 1:
                ip = _address(str(net.network_address))
                self.ips[ip] = self.ips.get(ip) or w.lower() in theirs
            else:
                self.nets.add(net)
        self.theirs = theirs
        self.names = re.compile(
            r"(?<![0-9A-Za-z._-])(?:"
            + "|".join(re.escape(n) for n in names)
            + r")(?![0-9A-Za-z_-])(?!\.[0-9A-Za-z])",
            re.IGNORECASE) if names else None
        self._known: dict[tuple, str | None] = {}

    def _instead(self, addr: str, prefix: str) -> str | None:
        """What to write for this address; None: it stays."""
        tries = [addr]
        if ":" in addr:
            # An IPv4 one at the end of an IPv6 one, whatever is before it;
            # and an IPv6 one with a port after it, written without [].
            head, _, tail = addr.rpartition(":")
            tries += [tail] if "." in tail else [head]
        for text in tries:
            ip = _address(text)
            if ip in self.ips:
                return _THEIRS if self.ips[ip] else MARK
        if prefix and _network(addr + prefix) in self.nets:
            return MARK
        return None

    def _found(self, m: re.Match) -> str:
        key = (m[1], m[2] or "")
        if key not in self._known:
            if len(self._known) > 5000:
                self._known = {}
            self._known[key] = self._instead(*key)
        got = self._known[key]
        return m[0] if got is None else got

    def text(self, s: str) -> str:
        if self.names is not None:
            s = self.names.sub(lambda m: (
                _THEIRS if m[0].lower() in self.theirs else MARK), s)
        if (s.count(".") >= 3 or s.count(":") >= 2) and (
                self.ips or self.nets):
            s = _ADDRESS.sub(self._found, s)
        return _AROUND.sub(MARK, s) if _THEIRS in s else s


class Sent:
    """Somebody else's text in an answer: left as it is (see above)."""
    __slots__ = ("value",)

    def __init__(self, value: Any):
        self.value = value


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
        self._compiled: tuple = (None, None, None)

    # -- what is withheld --------------------------------------------------
    def refresh(self, force: bool = False) -> None:
        """Blocking: the machine's addresses, and what the files say (the
        bind addresses are in smartdns.env). From a thread."""
        if not force and time.monotonic() - self._mine_at < self.refresh_s:
            return
        try:
            mine = [*configmod.local_addresses(),
                    *addresses.local_addresses_v6()]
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
                self._own_name(),
                cfg.peer_remote_hostname, cfg.peer_remote_public_ip,
                cfg.peer_added_allow, cfg.console, cfg.dns_check)

    def _own_name(self) -> str:
        return str(getattr(self.cfg, "display_name", "") or "")

    def _theirs(self) -> list[str]:
        """The other server's addresses, and what else leads to it."""
        cfg = self.cfg
        return [str(v).strip() for v in (
            cfg.peer_host, cfg.peer_remote_hostname,
            cfg.peer_remote_public_ip, cfg.peer_added_allow) if v]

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
        out += self._theirs()
        if is_address(cfg.peer_name):
            out.append(cfg.peer_name)
        # Not the user of the SSH connection: it goes with the address it is
        # next to (_AROUND). By itself it is a word like any other, "dns" or
        # "smartdns", and would be missing all over the page.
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
        # And what the two servers are called is no secret either, unless a
        # name is an address: often it is the host name.
        public = {cfg.spoof_ip} | {
            n for n in (cfg.peer_name, self._own_name())
            if n and not is_address(n)}
        public = {str(p or "").strip().lower() for p in public}
        spoof = _address(str(cfg.spoof_ip or ""))
        keep = []
        for v in out:
            v = str(v or "").strip()
            net = _network(v.strip("[]"))
            if net is not None and net.num_addresses == 1:
                ip = _address(str(net.network_address))
                if ip == spoof or ip.is_loopback:
                    continue            # however it is written
            if v and v.lower() not in public and not _wildcard(v) \
                    and not _loopback(v):
                keep.append(v)
        return tuple(sorted(set(keep), key=lambda v: (-len(v), v)))

    def servers(self) -> frozenset[str]:
        """The IPv4 addresses of this server and of the other one, but the
        one clients are sent to. Blocking: from a thread."""
        cfg = self.cfg
        words = {*cfg.self_ips(), *self._theirs()}
        host = str(cfg.peer_host or "").strip()
        if host and not is_address(host):
            try:
                words |= {i[4][0] for i in socket.getaddrinfo(
                    host, None, socket.AF_INET)}
            except (OSError, UnicodeError):
                pass
        ips = {_address(w.removesuffix("/32")) for w in words}
        return frozenset(str(ip) for ip in ips - {
            None, _address(str(cfg.spoof_ip or ""))})

    def _hiders(self) -> tuple[_Hider, _Hider]:
        """(for every text, for the service logs)."""
        values = self.values()
        got = self._compiled
        # Not by the values alone: whose they are can change without them,
        # when an address of the allow-list becomes the other server's.
        key = (self._key(), values)
        if got[0] != key:
            theirs = self._theirs()
            may = {v.lower() for v in (
                *self.cfg.allow_ips,
                *configmod._split_list(self.cfg.forwarded_allow_ips))}
            both = {v.lower() for v in (*self._mine, *theirs)}
            got = self._compiled = (
                key, _Hider(values, theirs), _Hider(
                    [v for v in values
                     if v.lower() not in may or v.lower() in both], theirs))
        return got[1], got[2]

    # -- applied -----------------------------------------------------------
    def text(self, s: str) -> str:
        return self._hiders()[0].text(s) if s else s

    def scrub(self, obj: Any) -> Any:
        """A copy of `obj` with every withheld value in its strings replaced
        by MARK. The clients' own addresses stay."""
        return self._walk(obj, self._hiders()[0].text)

    @staticmethod
    def _walk(obj: Any, text: Any) -> Any:
        def walk(x: Any) -> Any:
            if isinstance(x, Sent):
                return x.value
            if isinstance(x, str):
                return text(x)
            if isinstance(x, dict):
                return {k: (v if k in CLIENT_KEYS and not isinstance(v, Sent)
                            else walk(v)) for k, v in x.items()}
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
        if kind == "logs":
            return self._walk(data, self._hiders()[1].text)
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


def _compared(c: Any) -> dict | None:
    """How the two lists compared, without why a try did not work."""
    if not isinstance(c, dict):
        return None
    c = {**c}
    if c.get("failed"):
        c["failed"] = {k: c["failed"].get(k) for k in ("ts", "age_s")}
    if c.get("auto"):
        c["auto"] = _compared(c["auto"])
    return c


def _peer(f: Filter, p: dict) -> dict:
    """That there is another server, its name if that is no address,
    whether it answered the last test, and how the two lists compared: that
    it failed, but not why."""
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
        "test": ({"ok": bool(test.get("ok")), "ts": test.get("ts"),
                  "age_s": test.get("age_s")}
                 if isinstance(test, dict) else None),
        "compared": _compared(p.get("compared")),
        "compares": bool(p.get("compares")),
        "withheld": True,
    }


def _probe(f: Filter, d: dict) -> dict:
    name = str(d.get("name") or "")
    out = {k: v for k, v in d.items() if k not in ("host", "method")}
    out["name"] = "" if is_address(name) else name
    if "compared" in out:
        out["compared"] = _compared(out["compared"])
    return out


def _no_address(f: Filter, x: Any, but_global: bool = False) -> Any:
    """`x` without any address at all, but the public one: for what was
    written about another server, which may be one of before.

    `but_global`: those of the internet stay. For what the DNS says: an
    internal address is left out whether it is ours or not, else a name that
    points to it would tell which."""
    public = _address(str(f.cfg.spoof_ip or ""))

    def out(m: re.Match) -> str:
        ip = _address(m[1])
        if ip is None or ip == public or (
                but_global and ip.is_global
                and not getattr(ip, "is_site_local", False)):
            return m[0]
        return _THEIRS
    return f._walk(x, lambda s: _AROUND.sub(MARK, _ADDRESS.sub(out, s)))


def _audit(f: Filter, d: dict) -> dict:
    rows = []
    for e in d.get("entries") or []:
        e = {**e, "actor_ip": ""}
        action, actor = str(e.get("action") or ""), str(e.get("actor") or "")
        if (actor and actor == f.cfg.viewer_username
                and action in OWN_ACTIONS):
            # What this account did: the name is the one it sent. What a probe
            # said names addresses that are not this server's to hide, and
            # may be its own: then none is shown, whichever it is.
            rows.append({**e, "action": Sent(action),
                         "target": Sent(e.get("target") or ""),
                         "detail": _no_address(f, e.get("detail") or ""),
                         "diff": ""})
            continue
        if actor.startswith("peer:"):
            e["actor"] = _no_address(f, actor)
        if action.startswith(QUIET_ACTIONS):
            e.update(target=MARK if e.get("target") else "",
                     detail=MARK if e.get("detail") else "", diff="",
                     withheld=True)
        elif action.startswith(PEER_ACTIONS):
            # A domain, or the server whose list was replaced: by its name.
            name = action.startswith(("mirror:", "sync:"))
            e.update(target=(_no_address(f, e.get("target") or "") if name
                             else MARK if e.get("target") else ""),
                     detail=MARK if e.get("detail") else "", withheld=True)
        rows.append(e)
    if d.get("who"):
        # Asked for one actor by a name that is not shown: no answer.
        rows = [e for e in rows if e.get("actor") == d["who"]]
    return {**{k: v for k, v in d.items() if k != "who"}, "entries": rows}


def _changes(f: Filter, d: dict) -> dict:
    """The changes since the start. Those that went to the other server, or
    came from it, without what was said about it."""
    rows = []
    for c in d.get("changes") or []:
        action = str(c.get("action") or "")
        if action.endswith(")") or action.startswith("sync:"):
            c = {**c, "error": FAILED if c.get("error") else None,
                 **{k: _no_address(f, c.get(k)) for k in (
                     "action", "target", "by")}}
        rows.append(c)
    return {**d, "changes": rows}


def _events(f: Filter, d: dict) -> dict:
    return {**d, **{k: [_no_address(f, e) if e.get("kind") == "peer" else e
                        for e in d[k]]
                    for k in ("open", "recent") if isinstance(d.get(k), list)}}


def _overview(f: Filter, d: dict) -> dict:
    """A problem about the other server may be about one of before."""
    def walk(x: Any) -> Any:
        if isinstance(x, dict):
            if str(x.get("id") or "").startswith("peer:"):
                return _no_address(f, x)
            return {k: walk(v) for k, v in x.items()}
        return [walk(v) for v in x] if isinstance(x, list | tuple) else x
    return walk(d)


def _feed_rows(f: Filter, rows: list) -> list:
    """The clients' connections: the address of this server they came to
    is left out where it is one of its own."""
    out = []
    for r in rows or []:
        if isinstance(r, dict):
            r = dict(r)
            if "listener_ip" in r and f.text(str(r["listener_ip"])) == MARK:
                r["listener_ip"] = MARK
            if r.get("raw"):
                r["raw"] = Sent(_line(f, str(r["raw"])))
            out.append(r)
        else:
            out.append(r)
    return out


def _line(f: Filter, line: str) -> str:
    """client -> this server -> origin [name] ...: the client's address and
    the name it came for are the client's, as in the fields of their own."""
    parts = line.split(" -> ", 2)
    if len(parts) != 3:
        return MARK
    origin, sep, rest = parts[2].partition(" [")
    return f"{parts[0]} -> {f.text(parts[1])} -> {f.text(origin)}{sep}{rest}"


def _asked(f: Filter, d: Any) -> Any:
    """What dnsdist knows of one client: the names are the client's."""
    if not isinstance(d, dict):
        return d
    return {**d, **{
        k: [{**r, "name": Sent(r.get("name")),
             "matched_suffix": Sent(r.get("matched_suffix"))}
            for r in d[k]]
        for k in ("unproxied", "proxied") if isinstance(d.get(k), list)}}


def _watch(f: Filter, d: dict) -> dict:
    return {**d, "cache": _asked(f, d.get("cache"))}


def _client(f: Filter, d: dict) -> dict:
    return {**d, "proxy_rows": _feed_rows(f, d.get("proxy_rows") or []),
            "grepq": _asked(f, d.get("grepq"))}


def _feed(f: Filter, d: Any) -> Any:
    if isinstance(d, list):
        return _feed_rows(f, d)
    return {**d, "rows": _feed_rows(f, d.get("rows") or [])}


def _lookup(f: Filter, d: dict) -> dict:
    """The name is the caller's, and so is what it points to in the DNS,
    unless this server answers for it; but of the addresses only those of the
    internet. What the resolver said when it failed is this server's. That an
    address is one of this server's, the route does not say."""
    listed = bool(d.get("matched_suffix"))
    # Only then the first warning quotes why (and none the name).
    quoted = listed and d.get("spoofed_now") is None

    def answers(a: dict) -> Any:
        # An older dig writes an HTTPS record as hex, addresses and all.
        got = [MARK if s.startswith("\\#") else s
               for s in _no_address(f, a["answers"], but_global=True)]
        return got if listed else Sent(got)
    return {**d, "resolver": "",
            **{k: Sent(d.get(k)) for k in (
                "name", "matched_suffix", "verdict", "covering_candidates")},
            "dig": {q: {**a, "answers": answers(a)}
                    for q, a in (d.get("dig") or {}).items()},
            "warnings": (d.get("warnings") if quoted
                         else Sent(d.get("warnings")))}


def _probed(f: Filter, d: dict) -> dict:
    """What a name and the server behind it say on the internet. Ours is
    only which resolver was asked, and what it said when it failed. Addresses
    as in _lookup: the resolver may be one that knows internal names."""
    d = {**_no_address(f, d, but_global=True), "name": d.get("name")}
    found = d.get("resolve") or {}
    return {**{k: Sent(v) for k, v in d.items()},
            "resolve": {**found, "addresses": Sent(found.get("addresses"))},
            "verdict": (Sent(d.get("verdict")) if found.get("addresses")
                        else d.get("verdict"))}


def _lists(f: Filter, d: dict) -> dict:
    """The two lists compared: the names of this server's are seen by every
    account (/api/domains)."""
    return {**d, **{k: Sent(d.get(k)) for k in ("only_mine", "both")}}


def _pasted(f: Filter, d: dict, named: bool = False) -> dict:
    """The same with a list that the caller sent, and maybe its name."""
    mine, theirs = f.text(d["my_name"]), d["their_name"]
    if not named:
        theirs = f.text(theirs)
    return {**_lists(f, d), "only_theirs": Sent(d["only_theirs"]),
            "my_name": Sent(mine), "their_name": Sent(theirs),
            "message": Sent(i18n.peer_in_sync() if d["in_sync"] else
                            i18n.peer_diverged(
                                len(d["only_mine"]), len(d["only_theirs"]),
                                mine, theirs))}


def _pasted_named(f: Filter, d: dict) -> dict:
    return _pasted(f, d, True)


def _triage(f: Filter, d: dict) -> dict:
    return {k: v if k == "server" else Sent(v) for k, v in d.items()}


def _healthz(f: Filter, d: dict) -> dict:
    return {"status": d.get("status", "ok")}


SHAPES = {
    "settings": _settings,
    "peer_probe": _probe,
    "audit": _audit,
    "changes": _changes,
    "events": _events,
    "overview": _overview,
    "feed": _feed,
    "client": _client,
    "lookup": _lookup,
    "probe": _probed,
    "peer_diff": _lists,
    "peer_paste": _pasted,
    "peer_paste_named": _pasted_named,
    "triage": _triage,
    "watch": _watch,
    "unproxied": _asked,
    "healthz": _healthz,
}
