"""What a viewer is shown.

A viewer sees what an admin sees, but for the Logs, and changes nothing. What
is left out is who may open the dashboard and how that is kept: the
allow-list, the trusted proxy, the firewall rules made from them, the users,
the API tokens, the webhook, the addresses of other systems, and where the
admins sign in from. It is no help with a client's problem, and it is what an
outsider with a viewer's password would ask for first.

The role support sees the same, and the user names and the Logs besides
(activity_routes.py); a second Filter, without `users`, is for it.

Every answer and every event of the live stream that carries any of that
goes through Filter.view() for a viewer: the server decides, not the page. An
address of the allow-list reads MARK in a text, and a form field says whether
it is set, or how many there are. It is recognised however it is written
(::ffff:192.0.2.1, 192.0.2.1/32, capitals in an IPv6 one). The addresses of
the two servers are shown, also where they are on that list.

A client's address in a field of its own (CLIENT_KEYS) is always shown, also
when it is on the allow-list: there it only says that it is a client. So it is
in the rows of the live feed and in the services' logs, which know nothing of
the allow-list. In any other text nothing tells the two apart, and it is
hidden.

What somebody sent, in the request or as a client (a name looked up, a pasted
list, the names a client asked for, what a name points to in the DNS), is
given back as it came, by its field and never by its value: if it changed with
the value, the answer would say which values are withheld. The names of the
domain list, which every user sees, are the same in every answer.

What other systems read with an API token (apiv1.py) goes through the same
filter. In free text, the comments of the domain list and the reason of
planned work, they are not given the names of tokens and users either, nor
where the webhook and the reference servers are (Filter.free).

Who has an address (ipnames) is asked for elsewhere, and a viewer gets no
answer unless an admin wants that. But an admin may have typed a user's name:
into a note, the reason of planned work, a comment of the domain list. There it
reads MARK, for as long as viewers do not see the names (Filter.typed).

One thing the DNS says is not given back: an address that is not one of the
internet reads MARK. A viewer chooses the name, and with it could ask this
server's resolver for a map of the network it stands in.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from collections.abc import Callable, Iterable
from typing import Any

from . import addresses, i18n
from . import config as configmod

MARK = "•••"

# Keys whose values are the clients' addresses, or the name they came for:
# always shown.
CLIENT_KEYS = frozenset({"client_ip", "client", "clients", "watched_clients",
                         "you", "sni"})

# Audit rows of these actions are about who may come in, or about the
# addresses and secrets of other systems: a viewer sees that they happened,
# not what.
QUIET_ACTIONS = ("settings:access", "firewall", "reconfigure", "user:",
                 "logs-account", "token:", "webhook:", "reference:",
                 "names:", "peer-api", "telegram:", "neighbour:", "same:")
# In the diff of any other row: a pairing puts the other server on the list.
_ACCESS_LINE = re.compile(
    r"^[-+](?:\[\w+\]\s*)?(?:allow_ips|forwarded_allow_ips|added_allow)\b.*$\n?",
    re.MULTILINE)

_COMMENT = re.compile(r"#.*$", re.MULTILINE)

# What a viewer can do themself, by the name it is written down
# under. What it was refused elsewhere has no target and says no more than
# that. Not "every row under its name": before, the name may have been an
# operator's.
OWN_ACTIONS = frozenset({"probe", "health-check", "login", "logout",
                         "peer-paste", "watch", "logs"})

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
# Stands for an internal address until what belongs to it (a user before it, a
# port after it) has gone with it.
_INTERNAL = "\ue000"
_AROUND = re.compile(
    r"(?:(?<![0-9A-Za-z_.$-])[0-9A-Za-z_.$-]+@)?\[?" + _INTERNAL + r"\]?"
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
    """Replaces `words` in a text by MARK: addresses however they are
    written, networks, names whatever their case."""

    def __init__(self, words: Iterable[str]):
        self.ips: set = set()
        self.nets: set = set()
        names = []
        for w in words:
            net = _network(w.strip("[]"))
            if net is None:
                names.append(w)
            elif net.num_addresses == 1:
                self.ips.add(_address(str(net.network_address)))
            else:
                self.nets.add(net)
        self.names = re.compile(
            r"(?<![0-9A-Za-z._-])(?:"
            + "|".join(re.escape(n) for n in names)
            + r")(?![0-9A-Za-z_-])(?!\.[0-9A-Za-z])",
            re.IGNORECASE) if names else None
        self._known: dict[tuple, bool] = {}

    def _hidden(self, addr: str, prefix: str) -> bool:
        tries = [addr]
        if ":" in addr:
            # An IPv4 one at the end of an IPv6 one, whatever is before it;
            # and an IPv6 one with a port after it, written without [].
            head, _, tail = addr.rpartition(":")
            tries += [tail] if "." in tail else [head]
        return any(_address(text) in self.ips for text in tries) or bool(
            prefix and _network(addr + prefix) in self.nets)

    def _found(self, m: re.Match) -> str:
        key = (m[1], m[2] or "")
        if key not in self._known:
            if len(self._known) > 5000:
                self._known = {}
            self._known[key] = self._hidden(*key)
        return MARK if self._known[key] else m[0]

    def text(self, s: str) -> str:
        if self.names is not None:
            s = self.names.sub(MARK, s)
        if (s.count(".") >= 3 or s.count(":") >= 2) and (
                self.ips or self.nets):
            s = _ADDRESS.sub(self._found, s)
        return s


def _without(text: str, words: Iterable[str]) -> str:
    """`text` with each of the users' names in it as MARK. A name inside of a
    longer word, or of a domain name, is another one."""
    low = text.casefold()
    here = sorted({w for w in words if len(w) > 1 and w.casefold() in low},
                  key=len, reverse=True)
    if not here:
        return text
    return re.sub(r"(?<![\w.-])(?:" + "|".join(map(re.escape, here))
                  + r")(?![\w-])(?!\.\w)", MARK, text, flags=re.IGNORECASE)


class Sent:
    """Somebody else's text in an answer: left as it is (see above)."""
    __slots__ = ("value",)

    def __init__(self, value: Any):
        self.value = value


class Filter:
    """One per app. `values()` are the words never shown to a viewer; the
    machine's addresses, which are no part of them, are looked up at most
    every `refresh_s` (it starts a process), and only where blocking is
    fine. `names()` gives who the viewers are, `private()` the words that
    free() takes out as well, `users()` the names of the users that have the
    addresses, unless viewers may see them."""

    def __init__(self, cfg, refresh_s: float = 60,
                 names: Callable[[], Iterable[str]] | None = None,
                 private: Callable[[], Iterable[str]] = lambda: (),
                 users: Callable[[], Iterable[str]] = lambda: ()):
        self.cfg, self.private, self.users = cfg, private, users
        self.refresh_s = refresh_s
        self.names = names or (lambda: (cfg.viewer_username,))
        self._mine: list[str] = []
        self._mine_at = float("-inf")
        self._lock = threading.Lock()
        self._made: tuple = (None, (), None)

    # -- what is withheld --------------------------------------------------
    def refresh(self, force: bool = False) -> None:
        """Blocking: the machine's addresses. From a thread."""
        if not force and time.monotonic() - self._mine_at < self.refresh_s:
            return
        try:
            mine = [*configmod.local_addresses(),
                    *addresses.local_addresses_v6()]
        except Exception:  # noqa: BLE001 - what is known stays
            return
        with self._lock:
            self._mine, self._mine_at = mine, time.monotonic()

    def _now(self) -> tuple[tuple[str, ...], _Hider]:
        """The words, and what replaces them. By the settings they come from:
        changed in the Settings panel, they count at once."""
        cfg = self.cfg
        key = (tuple(self._mine), tuple(cfg.bind), cfg.local_ip,
               cfg.resolved_local_ip, tuple(cfg.allow_ips),
               cfg.forwarded_allow_ips, cfg.peer_host,
               cfg.peer_remote_hostname, cfg.peer_remote_public_ip,
               cfg.peer_name, cfg.display_name, cfg.spoof_ip)
        made = self._made
        if made[0] != key:
            words = self._compute()
            made = self._made = (key, words, _Hider(words))
        return made[1], made[2]

    def values(self) -> tuple[str, ...]:
        """The words never shown to a viewer."""
        return self._now()[0]

    def _compute(self) -> tuple[str, ...]:
        """The allow-list and the trusted proxy."""
        return self._secret((
            *self.cfg.allow_ips,
            *configmod._split_list(self.cfg.forwarded_allow_ips)))

    def _secret(self, words: Iterable[str]) -> tuple[str, ...]:
        """`words` without what is no secret: the addresses and the names of
        the two servers, loopback and "any"."""
        cfg = self.cfg
        shown, names = set(), set()
        for w in (*self._mine, *cfg.bind_ips(), *cfg.bind, cfg.local_ip,
                  cfg.resolved_local_ip, cfg.spoof_ip, cfg.peer_host,
                  cfg.peer_remote_hostname, cfg.peer_remote_public_ip,
                  cfg.peer_name, cfg.display_name):
            w = str(w or "").strip()
            shown.add(_address(w))
            names.add(w.lower())
        keep = set()
        for v in words:
            v = str(v or "").strip()
            net = _network(v.strip("[]"))
            if net is not None and net.num_addresses == 1:
                # However it is written.
                known = _address(str(net.network_address)) in shown
            else:
                known = v.lower() in names
            if v and not known and not _wildcard(v) and not _loopback(v):
                keep.add(v)
        return tuple(sorted(keep, key=lambda v: (-len(v), v)))

    def servers(self) -> frozenset[str]:
        """The IPv4 addresses of this server and of the other one, but the
        one clients are sent to: a probe that a viewer starts does not look
        at them from the inside. Blocking: from a thread."""
        cfg = self.cfg
        words = {*cfg.self_ips(), *(str(v).strip() for v in (
            cfg.peer_host, cfg.peer_remote_hostname,
            cfg.peer_remote_public_ip, cfg.peer_added_allow) if v)}
        host = str(cfg.peer_host or "").strip()
        if host and _address(host) is None:
            try:
                words |= {i[4][0] for i in socket.getaddrinfo(
                    host, None, socket.AF_INET)}
            except (OSError, UnicodeError):
                pass
        ips = {_address(w.removesuffix("/32")) for w in words}
        return frozenset(str(ip) for ip in ips - {
            None, _address(str(cfg.spoof_ip or ""))})

    # -- applied -----------------------------------------------------------
    def text(self, s: str) -> str:
        return self._now()[1].text(s) if s else s

    def free(self) -> Callable[[str], str]:
        """What makes of a text that somebody wrote the one for other
        systems: see above."""
        more = _Hider(self._secret(self.private()))
        return lambda s: self.typed(more.text(self.text(s))) if s else s

    def typed(self, s: Any) -> Any:
        """What an admin typed, without the names of users."""
        return _without(s, self.users()) if s and isinstance(s, str) else s

    def _typed_in(self, x: Any) -> Any:
        """`x` with typed() where it has something that an admin typed."""
        if isinstance(x, list | tuple):
            return [self._typed_in(v) for v in x]
        if not isinstance(x, dict):
            return x
        out = {k: self._typed_in(v) for k, v in x.items()}
        for k in ("comment", "reason", *(("text",) if "author" in x else ())):
            if k in out:
                out[k] = self.typed(out[k])
        if isinstance(out.get("diff"), str):
            out["diff"] = _COMMENT.sub(lambda m: self.typed(m[0]),
                                       out["diff"])
        if str(x.get("action") or "").startswith("planned:"):
            out["detail"] = self.typed(out.get("detail"))
        return out

    def scrub(self, obj: Any) -> Any:
        """A copy of `obj` with every withheld value in its strings replaced
        by MARK. The clients' own addresses stay."""
        return self._walk(obj, self._now()[1].text)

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
        """What a viewer gets of `data`, an answer or event of this `kind`. Blocking when `refresh` is set: from a thread."""
        if refresh:
            self.refresh()
        if kind in ("logs", "feed"):
            return data             # only clients, and what they came for
        if kind == "side":          # each was filtered where it was read
            return self.scrub(data)
        shape = SHAPES.get(kind)
        if shape is not None:
            data = shape(self, data)
        return self.scrub(self._typed_in(data))


# --------------------------------------------------------------------------
# one function for each kind of answer that has fields of its own
# --------------------------------------------------------------------------

def _settings(f: Filter, d: dict) -> dict:
    d = dict(d)
    a = d.get("access") or {}
    d["access"] = {**a, "allow_ips": [], "trusted_proxy": "", "withheld": {
        "allow_ips": len(a.get("allow_ips") or []),
        "trusted_proxy": bool(a.get("trusted_proxy"))}}
    fw = d.get("firewall")
    if isinstance(fw, dict):
        # The warnings quote rules and who they are for.
        d["firewall"] = {**fw, "rules": [], "urls": [], "failed": [],
                         "warnings": [],
                         "rules_withheld": len(fw.get("rules") or []),
                         "warnings_withheld": len(fw.get("warnings") or [])}
    peer = dict(d.get("peer") or {})
    if peer.get("pairing"):
        peer["pairing"] = {**peer["pairing"], "added_allow": ""}
    # Of an offer to pair not even that it is open.
    d["peer"] = {**peer, "offer": None}
    return d


def _no_internal(f: Filter, x: Any) -> Any:
    """`x` without any address that is not one of the internet, but the
    public one of this server. For what the DNS says: whether it is ours or
    not, else a name that points to it would tell which."""
    public = _address(str(f.cfg.spoof_ip or ""))

    def out(m: re.Match) -> str:
        ip = _address(m[1])
        if ip is None or ip == public or (
                ip.is_global and not getattr(ip, "is_site_local", False)):
            return m[0]
        return _INTERNAL
    return f._walk(x, lambda s: _AROUND.sub(MARK, _ADDRESS.sub(out, s)))


def _audit(f: Filter, d: dict) -> dict:
    """`me`: whose answer it is."""
    d = dict(d)
    me = d.pop("me", "")
    rows, viewers = [], frozenset(f.names())
    for e in d.get("entries") or []:
        e = {**e, "actor_ip": ""}
        action, actor = str(e.get("action") or ""), str(e.get("actor") or "")
        if action in ("login", "logout"):
            # Who else may sign in, as what, and who is not let in any more,
            # is for admins. That a lockout was the reason may be read, but
            # not of what: "this account" would say that there is one.
            e.update(detail="too many failed attempts"
                     if e.get("outcome") == "refused" else "")
            if actor != me:
                e.update(actor=MARK, target="")
        if actor in viewers and action in OWN_ACTIONS:
            # What a viewer did: the name is the one they sent. What a probe
            # said may name an internal address: then none is shown.
            rows.append({**e, "action": Sent(action),
                         "target": Sent(e.get("target") or ""),
                         "detail": _no_internal(f, e.get("detail") or ""),
                         "diff": ""})
            continue
        if action.startswith(QUIET_ACTIONS):
            e.update(target=MARK if e.get("target") else "",
                     detail=MARK if e.get("detail") else "", diff="",
                     withheld=True)
            if actor.startswith("api:"):        # with the token's name
                e["actor"] = "api:?"
        elif e.get("diff"):
            e["diff"] = _ACCESS_LINE.sub("", e["diff"])
        rows.append(e)
    return {**d, "entries": rows}


def _before(f: Filter, d: dict) -> dict:
    """Some of its rows are of the audit log."""
    return {**d, "changes": _audit(f, {"entries": d["changes"]})["entries"]}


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
    return {**d, "proxy_rows": Sent(d.get("proxy_rows") or []),
            "grepq": _asked(f, d.get("grepq"))}


def _lookup(f: Filter, d: dict) -> dict:
    """The name is the caller's, and so is what it points to in the DNS,
    unless this server answers for it; but of the addresses only those of the
    internet. That an address is one of this server's, the route does not
    say."""
    listed = bool(d.get("matched_suffix"))
    # Only then the first warning quotes why (and none the name).
    quoted = listed and d.get("spoofed_now") is None

    def answers(a: dict) -> Any:
        # An older dig writes an HTTPS record as hex, addresses and all.
        got = [MARK if s.startswith("\\#") else s
               for s in _no_internal(f, a["answers"])]
        return got if listed else Sent(got)
    return {**d, **{k: Sent(d.get(k)) for k in (
                "name", "matched_suffix", "verdict", "covering_candidates")},
            "dig": {q: {**a, "answers": answers(a)}
                    for q, a in (d.get("dig") or {}).items()},
            "warnings": (d.get("warnings") if quoted
                         else Sent(d.get("warnings")))}


def _probed(f: Filter, d: dict) -> dict:
    """What a name and the server behind it say on the internet. Ours is
    only what the resolver said when it failed. Addresses as in _lookup: the resolver may be one that knows internal names."""
    d = {**_no_internal(f, d), "name": d.get("name")}
    found = d.get("resolve") or {}
    return {**{k: Sent(v) for k, v in d.items()},
            "resolve": {**found, "addresses": Sent(found.get("addresses"))},
            "verdict": (Sent(d.get("verdict")) if found.get("addresses")
                        else d.get("verdict"))}


def _domains(f: Filter, d: dict) -> dict:
    """The list, or its groups: a comment, or a line that is no name, may
    name anybody."""
    def names(rows: Any) -> Any:
        return [{**r, "suffix": Sent(r["suffix"])} for r in rows or []]
    d = {**d, **{k: names(d[k]) for k in ("entries", "disabled") if k in d}}
    return {**d, **{k: Sent(d[k]) for k in ("duplicates", "redundant",
                                            "groups") if k in d}}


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
    "audit": _audit,
    "before": _before,
    "client": _client,
    "domains": _domains,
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
