"""Configuration loading for the Smart DNS dashboard.

Stdlib only. The config file is a plain INI read once at startup; the dnsdist
console key is read from /etc/smartdns/smartdns.env on every use so that a key
rotation does not require restarting the dashboard.
"""

from __future__ import annotations

import configparser
import errno
import hashlib
import io
import ipaddress
import math
import os
import re
import shlex
import socket
from dataclasses import dataclass, field, fields

from .activity.unusual import Limits
from .activity.unusual import problem as unusual_problem
from .addresses import (
    BIND_IPS_VAR,
    PublicIP,
    local_addresses,
    parse_bind_ips,
    resolve_public_ip,
)
from .i18n import M, Msg, ltr

DEFAULT_CONFIG_PATH = "/etc/smartdns-dashboard/config.ini"

LOOPBACK = ("127.0.0.1", "localhost", "::1", "0:0:0:0:0:0:0:1")

# What a server is for, which decides what is expected of it: dnsdist answers
# clients; the same with PlayStation names left alone; or only the proxy is
# used, and nobody asks this server's DNS.
AT_LIMIT = ("delete-oldest", "stop")
ROLES = ("dns", "dns-psn-direct", "heavy-only")
# Rows of the live feed kept in memory: a few hundred bytes each.
FEED_RING_MIN, FEED_RING_MAX = 100, 50_000


class ConfigError(Exception):
    pass


@dataclass
class Config:
    path: str

    # [server]
    name: str = ""
    public_ip: str = "auto"
    public_ip_var: str = "SMARTDNS_PUBLIC_IP"
    local_ip: str = "auto"
    bind: list[str] = field(default_factory=lambda: ["127.0.0.1"])
    port: int = 9443
    exposed: bool = False
    tls_cert: str = ""
    tls_key: str = ""
    behind_proxy: bool = False
    forwarded_allow_ips: str = "127.0.0.1"
    allow_ips: list[str] = field(default_factory=list)
    root_path: str = ""
    language: str = "en"

    # [auth]
    username: str = "admin"
    password_hash: str = ""
    secret_key: str = ""
    session_hours: int = 12
    max_login_attempts: int = 5
    # A second credential that can see everything and change nothing. Useful
    # when someone else needs to look without being able to break anything.
    viewer_username: str = ""
    viewer_password_hash: str = ""
    # The account that sees the activity log and nothing else (1.7.0).
    # Made with `smartdns-dashboard logs-account set`.
    logs_username: str = ""
    logs_password_hash: str = ""

    # [activity] the per-address activity log (1.7.0). Off by default.
    activity_enabled: bool = False
    activity_dir: str = "/var/lib/smartdns-dashboard/activity"
    activity_hot_days: int = 30
    activity_keep_days: int = 183
    activity_max_disk_percent: float = 85.0
    # The log's own size limit (1.8.0): the smaller of these two, each off at
    # 0. max_share is a percent of the disk's size, not of what is free.
    activity_max_gb: float = 20.0
    activity_max_share: float = 15.0
    # At the limit: delete the oldest archived days, or stop recording.
    activity_at_limit: str = "delete-oldest"
    activity_session_hours: int = 2
    # Where to read the answers. Empty: found from the addresses dnsdist
    # answers on (activity/interfaces.py). 1.7.1.
    activity_interfaces: list[str] = field(default_factory=list)

    # How often each test of a game runs: gametests.py.
    tests_minutes: int = 5
    # What looks like abuse or a broken device: activity/unusual.py.
    unusual: Limits = field(default_factory=Limits)

    ping_interval: int = 10
    ping_targets: list = field(default_factory=list)    # of ping.Target

    # [history]
    history_enabled: bool = True
    history_path: str = "/var/lib/smartdns-dashboard/history.db"
    history_retention_days: int = 14

    # [names]
    names_only_assigned: bool = True

    # [overview]
    overview_failing_least: int = 5
    overview_games_least: int = 20
    overview_failing_clients: int = 2
    overview_games_clients: int = 2

    # [groups]
    groups_download_mb: float = 1.0
    groups_play_mb: float = 0.25

    # [alerts]
    alerts_enabled: bool = True
    alerts_log: bool = True
    alerts_problem_threshold: float = 0.25
    # Where the warning ends again. 0: at four fifths of the threshold.
    alerts_problem_ends: float = 0.0
    alerts_problem_clients: int = 3
    alerts_problem_names: int = 2
    alerts_min_severity: str = "warning"
    # A warning goes to Telegram when it has lasted so many minutes.
    alerts_warn_after: float = 3
    alerts_restarts: int = 3
    alerts_webhook_url: str = ""
    alerts_webhook_template: str = ""
    alerts_telegram_token: str = ""
    alerts_telegram_chat: str = ""

    # [probe]
    probe_enabled: bool = True
    probe_resolver: str = "1.1.1.1"
    probe_timeout: float = 4.0

    # [metrics]
    metrics_enabled: bool = False
    metrics_token: str = ""

    # [triage]
    triage_enabled: bool = False

    # [health]
    health_enabled: bool = True
    health_role: str = "dns"
    health_lock: str = "/run/smartdns-dashboard/health.lock"
    health_spoof_name: str = "accounts.ea.com"
    health_psn_name: str = "ps5.np.playstation.net"
    health_allowed_timers: list[str] = field(default_factory=lambda: [
        "udp-relay", "stun-mode", "stun-relay", "bnet-split"])
    health_forwarders: list[str] = field(default_factory=lambda: [
        "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112"])
    health_quad9_file: str = "30-quad9-sony-akamai.conf"
    health_expired_client_timeout: int = 500
    health_fast_minutes: int = 5
    health_relay_minutes: int = 10
    health_slow_minutes: int = 60
    health_cpu_percent: float = 90
    health_memory_percent: float = 90
    health_disk_percent: float = 85
    health_conntrack_percent: float = 80
    health_sniproxy_errors: int = 100
    health_log_growth_mb: int = 500
    health_repeated_warnings: int = 20
    health_unbound_late_percent: float = 0.5
    health_unbound_late_min: int = 100
    health_unbound_queue_percent: float = 50
    health_servfail_domains: int = 10
    health_servfail_minutes: int = 10

    # [paths]
    domains: str = "/etc/smartdns/domains.txt"
    generated_proxy: str = "/etc/smartdns/generated/domains.proxy"
    dnsdist_conf: str = "/etc/dnsdist/dnsdist.conf"
    sniproxy_conf: str = "/etc/sniproxy.conf"
    env_file: str = "/etc/smartdns/smartdns.env"
    update_script: str = "/usr/local/bin/update-smartdns.sh"
    backup_dir: str = "/root/smartdns-backups"
    https_log: str = "/var/log/sniproxy/https_access.log"
    http_log: str = "/var/log/sniproxy/http_access.log"
    error_log: str = "/var/log/sniproxy/error.log"
    update_log: str = "/var/log/smartdns/update.log"
    sniproxy_extra_conf: str = "/etc/sniproxy-extra.conf"
    unbound_dir: str = "/etc/unbound/unbound.conf.d"
    relay_script: str = "setup-udp-relay.sh"
    relay_list: str = "/etc/smartdns/udp-relay.txt"
    direct_list: str = "/etc/smartdns/dns-direct.txt"

    # [dnsdist]
    console: str = "127.0.0.1:5199"
    key_var: str = "SMARTDNS_DNSDIST_KEY"
    grepq_limit: int = 600
    dns_check: str = "auto"
    # Read, so that a config that sets them still loads; nothing asks
    # dnsdist's web API any more (1.9.2).
    api_url: str = ""
    api_key_var: str = "SMARTDNS_DNSDIST_API_KEY"

    # [services]
    restart: list[str] = field(default_factory=lambda: ["sniproxy", "dnsdist"])
    staleness_unit: str = "sniproxy"

    # [peer]
    peer_enabled: bool = False
    peer_name: str = "peer"
    peer_host: str = ""
    peer_ssh_user: str = "root"
    peer_ssh_port: int = 22
    peer_ssh_key: str = ""
    peer_ssh_timeout: int = 8
    # The pairing of the signed API (peerapi). Empty secret: not paired.
    peer_port: int = 0
    peer_scheme: str = "http"
    peer_api_secret: str = ""
    peer_remote_hostname: str = ""
    peer_remote_public_ip: str = ""
    peer_paired_at: str = ""
    # The address that pairing put on the allow-list; unpairing takes it off.
    peer_added_allow: str = ""
    # May the paired server start this dashboard's own update (peerupdate.py)?
    peer_accept_updates: bool = True
    # May settings be kept the same with the paired server (same.py)?
    peer_accept_same: bool = True
    # May the paired dashboard show this server's data beside its own (both/)?
    peer_accept_view: bool = True

    # [poll]
    log_ms: int = 1000
    grepq_ms: int = 5000
    status_ms: int = 15000
    feed_ring: int = 2000

    # [portwatch]
    pw_enabled: bool = False
    pw_interface: str = "any"
    pw_ignore_ports: list[int] = field(default_factory=lambda: [53, 80, 443])
    pw_timeout_s: float = 3.0
    pw_max_runtime_s: int = 900

    # -- identity, resolved at runtime ---------------------------------
    # Nothing about this deployment is hard-coded. Clone the VM, change the
    # addresses, and these resolve to the new values with no code change.
    # Remembered until one of the files it was read from changes.
    _public: tuple | None = None
    _local: str | None = None
    # A trial that a write of the same keys ended (settings.write).
    superseded: dict | None = None
    # Of the file as it was loaded: is what runs what the file says?
    file_sha256: str = ""

    @property
    def public(self) -> PublicIP:
        """The address listed hosts are spoofed to, where it came from, every
        other address that was considered, and what disagrees."""
        key = (self.public_ip, self.public_ip_var, self.env_file,
               self.dnsdist_conf, _stamp(self.env_file),
               _stamp(self.dnsdist_conf))
        if self._public is None or self._public[0] != key:
            self._public = (key, resolve_public_ip(
                self.public_ip, self.env_file, self.env(), self.public_ip_var,
                self.dnsdist_conf, local_addresses()))
        return self._public[1]

    @property
    def spoof_ip(self) -> str:
        return self.public.ip

    @property
    def spoof_source(self) -> str:
        return self.public.source

    def bind_ips(self) -> list[str]:
        """The addresses smartdns.env says this server listens on."""
        return parse_bind_ips(self.env().get(BIND_IPS_VAR))

    @property
    def resolved_local_ip(self) -> str:
        """The address of this box. `auto` takes the first one it is told to
        listen on, or else the first global IPv4 on an interface."""
        v = (self.local_ip or "").strip()
        if v and v.lower() != "auto":
            return v
        bound = self.bind_ips()
        if bound:
            return bound[0]
        if self._local is None:
            addrs = local_addresses()
            self._local = addrs[0] if addrs else "127.0.0.1"
        return self._local

    def self_ips(self) -> set[str]:
        """Every address that counts as "us" when judging a DNS answer."""
        out = set(local_addresses()) | set(self.bind_ips())
        if self.spoof_ip:
            out.add(self.spoof_ip)
        out.add(self.resolved_local_ip)
        return {a for a in out if a}

    def dns_targets(self) -> list[str]:
        """Where dnsdist on this machine should answer, for the health check.

        Only addresses this machine really has: on a clone the configured one
        may still be the original's, and that server would answer for us.
        """
        v = (self.dns_check or "").strip().lower()
        if v in ("", "off", "none", "false", "no"):
            return []
        if v != "auto":
            return [v]
        mine = local_addresses()
        known = [ip for ip in [*self.bind_ips(), self.resolved_local_ip]
                 if ip in mine]
        return list(dict.fromkeys(known)) or mine

    @property
    def display_name(self) -> str:
        if self.name and self.name.lower() != "auto":
            return self.name
        return socket.gethostname() or "smartdns"

    @property
    def is_public_bind(self) -> bool:
        return any(not is_loopback(b) for b in self.bind)

    @property
    def serving_https(self) -> bool:
        return bool(self.tls_cert and self.tls_key)

    def listening(self) -> dict:
        """How it can be reached, as this config says: for /healthz and the
        panel that is the running one; `status` reads the file, so after a
        change without a restart it shows what the next start will use."""
        return {"listen": self.bind[0], "port": self.port,
                "scheme": "https" if self.serving_https else "http",
                "proxy_trusted": self.behind_proxy}

    # ------------------------------------------------------------------
    @property
    def log_files(self) -> dict[str, str]:
        """Access logs to tail, keyed by the label shown in the UI."""
        out = {}
        if self.https_log:
            out["https"] = self.https_log
        if self.http_log:
            out["http"] = self.http_log
        return out

    def env(self) -> dict[str, str]:
        """Parse smartdns.env fresh. Returns {} if unreadable."""
        return read_env_file(self.env_file)

    def dnsdist_key(self) -> str | None:
        return self.env().get(self.key_var) or None


def _stamp(path: str) -> tuple:
    """Changes whenever the file does."""
    try:
        st = os.stat(path)
    except OSError:
        return ()
    return (st.st_mtime_ns, st.st_size, st.st_ino)


_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


def read_env_file(path: str) -> dict[str, str]:
    """Parse a shell-style KEY=VALUE env file.

    Handles `export FOO=bar`, single/double quotes, and inline comments on
    unquoted values. Deliberately does not execute anything.
    """
    out: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                m = _ENV_LINE.match(line)
                if not m:
                    continue
                key, val = m.group(1), m.group(2).strip()
                if val[:1] in ("'", '"'):
                    try:
                        parts = shlex.split(val, comments=True)
                        val = parts[0] if parts else ""
                    except ValueError:
                        val = val.strip("\"'")
                else:
                    # Unquoted: an inline comment must be preceded by whitespace.
                    val = re.split(r"\s+#", val, maxsplit=1)[0].strip()
                out[key] = val
    except OSError:
        return {}
    return out


def _split_list(value: str, sep: str = ",") -> list[str]:
    if not value:
        return []
    if sep == ",":
        parts = value.split(",")
    else:
        parts = value.split()
    return [p.strip() for p in parts if p.strip()]


TRUE = ("1", "true", "yes", "on")
FALSE = ("0", "false", "no", "off")


def _line_of(text: str, section: str, key: str) -> int | str:
    """The line of `key` in [section], counted from 1, as configparser reads
    it (keys in any case, `=` or `:`)."""
    cur = None
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip()
        elif cur == section and not s.startswith(("#", ";")):
            name = re.split(r"[=:]", s, maxsplit=1)[0].strip().lower()
            if name == key.lower():
                return n
    return "?"


def _parse_problem(exc: configparser.Error) -> str:
    """What is wrong and where. Not the line itself: it may be a secret."""
    lines = ([n for n, _ in getattr(exc, "errors", [])]
             or [getattr(exc, "lineno", None)])
    where = ", ".join(f"line {n}" for n in lines if n)
    if isinstance(exc, configparser.DuplicateOptionError):
        return f"{where}: [{exc.section}] {exc.option} is there twice"
    if isinstance(exc, configparser.DuplicateSectionError):
        return f"{where}: [{exc.section}] is there twice"
    if isinstance(exc, configparser.MissingSectionHeaderError):
        return f"{where}: there is no [section] above this line"
    return f"{where}: not a [section], a `key = value` or a comment"


def config_path(path: str | None = None) -> str:
    return (path or os.environ.get("SMARTDNS_DASH_CONFIG")
            or DEFAULT_CONFIG_PATH)


def load(path: str | None = None) -> Config:
    path = config_path(path)
    if not os.path.exists(path):
        raise ConfigError(f"config file not found: {path}")

    # No interpolation: a `%` in a name or a URL is just that character.
    cp = configparser.ConfigParser(inline_comment_prefixes=None,
                                   interpolation=None)
    # Preserve case of keys is not needed; values are what matter.
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
        text = raw.decode("utf-8")
        cp.read_file(io.StringIO(text), source=path)
    except configparser.Error as exc:
        raise ConfigError(f"{path}: {_parse_problem(exc)}") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{path} is not UTF-8 text") from None

    def g(section: str, key: str, default):
        if not cp.has_option(section, key):
            return default
        val = cp.get(section, key).strip()
        if val == "":
            return default if isinstance(default, (list, bool, int, float)) else ""
        return val

    def gb(section: str, key: str, default: bool) -> bool:
        raw = g(section, key, None)
        if raw is None:
            return default
        word = str(raw).strip().lower()
        if word not in TRUE + FALSE:
            raise bad(section, key, "true or false")
        return word in TRUE

    def bad(section: str, key: str, what: str) -> ConfigError:
        # Where and what is wrong, not the value: it may be a secret.
        return ConfigError(
            f"{path}: line {_line_of(text, section, key)}: [{section}] {key} "
            f"must be {what}. A comment has to be on a line of its own: "
            "`; ...` or `# ...` after a value is part of the value.")

    def gi(section: str, key: str, default: int) -> int:
        raw = g(section, key, None)
        if raw is None:
            return default
        try:
            return int(str(raw).strip())
        except ValueError:
            raise bad(section, key, "a whole number") from None

    def gf(section: str, key: str, default: float) -> float:
        raw = g(section, key, None)
        if raw is None:
            return default
        try:
            value = float(str(raw).strip())
            if not math.isfinite(value):        # float() reads nan and inf
                raise ValueError(raw)
        except ValueError:
            raise bad(section, key, "a number") from None
        return value

    c = Config(path=path, file_sha256=hashlib.sha256(raw).hexdigest())

    c.name = g("server", "name", c.name)
    c.public_ip = g("server", "public_ip", c.public_ip)
    c.public_ip_var = g("server", "public_ip_var", c.public_ip_var)
    c.local_ip = g("server", "local_ip", c.local_ip)
    c.bind = _split_list(g("server", "bind", "127.0.0.1")) or ["127.0.0.1"]
    c.port = gi("server", "port", c.port)
    c.exposed = gb("server", "exposed", c.exposed)
    c.tls_cert = g("server", "tls_cert", "")
    c.tls_key = g("server", "tls_key", "")
    c.behind_proxy = gb("server", "behind_proxy", c.behind_proxy)
    c.allow_ips = _split_list(g("server", "allow_ips", ""))
    for entry in c.allow_ips:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            # An entry that can never match: everybody but loopback is out,
            # or the list is not what its author meant.
            raise bad("server", "allow_ips", "addresses or networks "
                      "separated by commas") from None
    c.forwarded_allow_ips = g("server", "forwarded_allow_ips",
                              c.forwarded_allow_ips)
    c.root_path = (g("server", "root_path", "") or "").rstrip("/")
    if c.root_path and not c.root_path.startswith("/"):
        c.root_path = "/" + c.root_path
    c.language = g("server", "language", c.language)

    c.username = g("auth", "username", c.username)
    c.password_hash = g("auth", "password_hash", "")
    c.secret_key = g("auth", "secret_key", "")
    c.session_hours = gi("auth", "session_hours", c.session_hours)
    c.max_login_attempts = gi("auth", "max_login_attempts", c.max_login_attempts)
    c.viewer_username = g("auth", "viewer_username", "")
    c.viewer_password_hash = g("auth", "viewer_password_hash", "")
    c.logs_username = g("auth", "logs_username", "")
    c.logs_password_hash = g("auth", "logs_password_hash", "")

    c.activity_enabled = gb("activity", "enabled", c.activity_enabled)
    c.activity_dir = g("activity", "dir", c.activity_dir)
    c.activity_hot_days = gi("activity", "hot_days", c.activity_hot_days)
    c.activity_keep_days = gi("activity", "keep_days", c.activity_keep_days)
    c.activity_max_disk_percent = gf("activity", "max_disk_percent",
                                     c.activity_max_disk_percent)
    c.activity_max_gb = gf("activity", "max_gb", c.activity_max_gb)
    c.activity_max_share = gf("activity", "max_share", c.activity_max_share)
    c.activity_at_limit = (g("activity", "at_limit", c.activity_at_limit)
                           or c.activity_at_limit).strip().lower()
    c.activity_session_hours = gi("activity", "session_hours",
                                  c.activity_session_hours)
    c.activity_interfaces = _split_list(
        (g("activity", "interfaces", "") or "").replace(" ", ","))

    c.tests_minutes = gi("tests", "minutes", c.tests_minutes)
    c.unusual = Limits(**{
        f.name: {bool: gb, int: gi, float: gf}[type(f.default)](
            "unusual", f.name, f.default) for f in fields(Limits)})

    from . import ping
    c.ping_interval = gi("ping", "interval", c.ping_interval)
    for n in range(1, ping.MAX_TARGETS + 1):
        s = f"ping{n}"
        if not g(s, "host", ""):
            continue
        c.ping_targets.append(ping.Target(
            n, g(s, "host", "").lower(), g(s, "label", ""),
            (g(s, "method", "") or "icmp").lower(), gi(s, "tcp_port", 443),
            g(s, "source", ""), gb(s, "enabled", True),
            gf(s, "ok_ms", 80), gf(s, "warn_ms", 150),
            gf(s, "loss_warn", 2), gf(s, "loss_bad", 10)))

    c.history_enabled = gb("history", "enabled", c.history_enabled)
    c.history_path = g("history", "path", c.history_path)
    c.history_retention_days = gi("history", "retention_days",
                                  c.history_retention_days)

    c.names_only_assigned = gb("names", "only_assigned",
                               c.names_only_assigned)

    c.alerts_enabled = gb("alerts", "enabled", c.alerts_enabled)
    c.alerts_log = gb("alerts", "log", c.alerts_log)
    c.alerts_problem_threshold = gf("alerts", "problem_threshold",
                                    c.alerts_problem_threshold)
    c.alerts_problem_ends = gf("alerts", "problem_ends",
                               c.alerts_problem_ends)
    c.overview_failing_least = gi("overview", "failing_least",
                                  c.overview_failing_least)
    c.overview_games_least = gi("overview", "games_least",
                                c.overview_games_least)
    c.overview_failing_clients = gi("overview", "failing_clients",
                                    c.overview_failing_clients)
    c.overview_games_clients = gi("overview", "games_clients",
                                  c.overview_games_clients)
    c.groups_download_mb = gf("groups", "download_mb", c.groups_download_mb)
    c.groups_play_mb = gf("groups", "play_mb", c.groups_play_mb)
    c.alerts_problem_clients = gi("alerts", "problem_clients",
                                  c.alerts_problem_clients)
    c.alerts_problem_names = gi("alerts", "problem_names",
                                c.alerts_problem_names)
    c.alerts_min_severity = g("alerts", "min_severity", c.alerts_min_severity)
    c.alerts_warn_after = gf("alerts", "warn_after", c.alerts_warn_after)
    c.alerts_restarts = gi("alerts", "restarts_per_hour", c.alerts_restarts)
    c.alerts_webhook_url = g("alerts", "webhook_url", "")
    c.alerts_webhook_template = g("alerts", "webhook_template", "")
    c.alerts_telegram_token = g("alerts", "telegram_token", "")
    c.alerts_telegram_chat = g("alerts", "telegram_chat_id", "")

    c.probe_enabled = gb("probe", "enabled", c.probe_enabled)
    c.probe_resolver = g("probe", "resolver", c.probe_resolver)
    c.probe_timeout = gf("probe", "timeout", c.probe_timeout)

    c.metrics_enabled = gb("metrics", "enabled", c.metrics_enabled)
    c.metrics_token = g("metrics", "token", "")

    c.triage_enabled = gb("triage", "enabled", c.triage_enabled)

    c.health_enabled = gb("health", "enabled", c.health_enabled)
    c.health_role = g("health", "role", "") or c.health_role
    c.health_lock = g("health", "lock", "") or c.health_lock
    c.health_spoof_name = g("health", "spoof_name", c.health_spoof_name)
    c.health_psn_name = g("health", "psn_name", c.health_psn_name)
    for key in ("allowed_timers", "forwarders"):
        if cp.has_option("health", key):
            setattr(c, f"health_{key}", _split_list(cp.get("health", key)))
    c.health_quad9_file = g("health", "quad9_file", c.health_quad9_file)
    c.health_expired_client_timeout = gi("health", "expired_client_timeout",
                                         c.health_expired_client_timeout)
    for key in ("fast_minutes", "relay_minutes", "slow_minutes",
                "sniproxy_errors", "log_growth_mb", "repeated_warnings"):
        setattr(c, f"health_{key}",
                max(1, gi("health", key, getattr(c, f"health_{key}"))))
    for key in ("cpu", "memory", "disk", "conntrack"):
        name = f"health_{key}_percent"
        setattr(c, name, gf("health", f"{key}_percent", getattr(c, name)))
    for key, get, low, high in (
            ("unbound_late_percent", gf, 0.01, 100),
            ("unbound_late_min", gi, 1, 1_000_000),
            ("unbound_queue_percent", gf, 1, 100),
            ("servfail_domains", gi, 2, 1000),
            ("servfail_minutes", gi, 1, 60)):
        value = get("health", key, getattr(c, f"health_{key}"))
        if not low <= value <= high:
            raise bad("health", key, f"from {low:,} to {high:,}")
        setattr(c, f"health_{key}", value)

    for key in ("domains", "generated_proxy", "dnsdist_conf", "sniproxy_conf",
                "env_file", "update_script", "backup_dir", "https_log",
                "http_log", "error_log", "update_log", "sniproxy_extra_conf",
                "unbound_dir", "relay_script", "relay_list", "direct_list"):
        setattr(c, key, g("paths", key, getattr(c, key)))

    c.console = g("dnsdist", "console", c.console)
    c.key_var = g("dnsdist", "key_var", c.key_var)
    c.grepq_limit = gi("dnsdist", "grepq_limit", c.grepq_limit)
    c.dns_check = g("dnsdist", "dns_check", c.dns_check)
    c.api_url = g("dnsdist", "api_url", "")
    c.api_key_var = g("dnsdist", "api_key_var", c.api_key_var)

    # An explicitly empty (or `none`) value means "restart nothing" - for a
    # deployment that manages restarts elsewhere, and for tests. Absent means
    # use the default, because silently restarting nothing would reintroduce
    # the stale-config trap this tool exists to catch.
    if cp.has_option("services", "restart"):
        raw_restart = cp.get("services", "restart").strip()
        c.restart = ([] if raw_restart.lower() in ("", "none")
                     else _split_list(raw_restart, sep=" "))
    else:
        c.restart = ["sniproxy", "dnsdist"]
    c.staleness_unit = g("services", "staleness_unit", c.staleness_unit)

    c.peer_enabled = gb("peer", "enabled", False)
    c.peer_name = g("peer", "name", c.peer_name)
    c.peer_host = g("peer", "host", "")
    c.peer_ssh_user = g("peer", "ssh_user", c.peer_ssh_user)
    c.peer_ssh_port = gi("peer", "ssh_port", c.peer_ssh_port)
    c.peer_ssh_key = g("peer", "ssh_key", "")
    c.peer_ssh_timeout = gi("peer", "ssh_timeout", c.peer_ssh_timeout)
    c.peer_port = gi("peer", "api_port", 0) if (g("peer", "api_port", "")
                                            or "").strip() else 0
    c.peer_scheme = (g("peer", "api_scheme", "http") or "http").strip().lower()
    if c.peer_scheme not in ("http", "https"):
        raise bad("peer", "api_scheme", "http or https")
    if not 0 <= c.peer_port <= 65535:
        raise bad("peer", "api_port", "a port number")
    c.peer_api_secret = (g("peer", "api_secret", "") or "").strip()
    if c.peer_api_secret and not re.fullmatch(r"[0-9a-f]{64}",
                                              c.peer_api_secret):
        # Never the value: it is a secret.
        raise bad("peer", "api_secret", "64 hex digits, as pairing wrote it "
                  "(pair again: smartdns-dashboard peer pair)")
    c.peer_remote_hostname = g("peer", "remote_hostname", "")
    c.peer_remote_public_ip = g("peer", "remote_public_ip", "")
    c.peer_paired_at = g("peer", "paired_at", "")
    c.peer_added_allow = g("peer", "added_allow", "")
    c.peer_accept_updates = gb("peer", "accept_updates", True)
    c.peer_accept_same = gb("peer", "accept_same", True)
    c.peer_accept_view = gb("peer", "accept_view", True)

    c.log_ms = gi("poll", "log_ms", c.log_ms)
    c.grepq_ms = gi("poll", "grepq_ms", c.grepq_ms)
    c.status_ms = gi("poll", "status_ms", c.status_ms)
    c.feed_ring = gi("poll", "feed_ring", c.feed_ring)

    c.pw_enabled = gb("portwatch", "enabled", False)
    c.pw_interface = g("portwatch", "interface", c.pw_interface)
    ports = _split_list(g("portwatch", "ignore_ports", "53,80,443"))
    c.pw_ignore_ports = [int(p) for p in ports if p.isdigit()] or [53, 80, 443]
    c.pw_timeout_s = gf("portwatch", "timeout_s", c.pw_timeout_s)
    c.pw_max_runtime_s = gi("portwatch", "max_runtime_s", c.pw_max_runtime_s)

    _validate(c)
    return c


def _validate(c: Config) -> None:
    problems = []
    if not c.secret_key or len(c.secret_key) < 32:
        problems.append(
            "[auth] secret_key is missing or too short. Generate one with:\n"
            '    python3 -c "import secrets;print(secrets.token_hex(32))"')
    if not c.password_hash:
        problems.append(
            "[auth] password_hash is empty. Generate one with:\n"
            "    smartdns-dashboard hash-password")
    if c.is_public_bind and not (c.exposed or c.behind_proxy):
        problems.append(
            f"[server] bind={','.join(c.bind)} is not loopback, but neither "
            "exposed nor behind_proxy is set.\n"
            "    Set exposed=true if you mean it, or let this do both:\n"
            f"    smartdns-dashboard reconfigure --listen {c.bind[0]}\n"
            "    The login applies either way - see README section 4.")
    # Never take a port the DNS/proxy machinery needs. This box exists to
    # answer DNS; the dashboard is a guest on it.
    from .preflight import PREFERRED, RESERVED
    if not 1 <= c.port <= 65535:
        problems.append(
            f"[server] port must be 1 to 65535, e.g. port = {PREFERRED[0]}.")
    elif c.port in RESERVED:
        problems.append(
            f"[server] port = {c.port} belongs to {RESERVED[c.port]}.\n"
            "    The dashboard must not take a port the DNS/proxy stack "
            "needs.\n"
            f"    Use something in the {PREFERRED[0]}+ range, e.g. "
            f"port = {PREFERRED[0]}")
    if c.session_hours < 1:
        problems.append(
            "[auth] session_hours must be 1 or more: with less, a sign-in is "
            "over at once and nobody gets in.")
    if c.max_login_attempts < 1:
        problems.append(
            "[auth] max_login_attempts must be 1 or more: with less, nobody "
            "can sign in.")
    if c.viewer_username and not c.viewer_password_hash:
        problems.append(
            "[auth] viewer_username is set but viewer_password_hash is empty.\n"
            "    Generate one with:  smartdns-dashboard hash-password\n"
            "    and name the line viewer_password_hash.")
    if c.viewer_username and c.viewer_username == c.username:
        problems.append(
            "[auth] viewer_username must differ from username, otherwise the "
            "read-only account would shadow the operator account.")
    if c.logs_username and not c.logs_password_hash:
        problems.append(
            "[auth] logs_username is set but logs_password_hash is empty.\n"
            "    Set both with:  smartdns-dashboard logs-account set")
    if c.logs_username and c.logs_username in (c.username,
                                               c.viewer_username):
        problems.append(
            "[auth] logs_username must differ from username and "
            "viewer_username: the activity log has an account of its own.")
    if not 1 <= c.activity_hot_days <= c.activity_keep_days <= 3660:
        problems.append(
            "[activity] needs 1 <= hot_days <= keep_days <= 3660.")
    if not 10 <= c.activity_max_disk_percent <= 99:
        problems.append("[activity] max_disk_percent must be 10 to 99.")
    if c.activity_max_gb < 0:
        problems.append("[activity] max_gb must be 0 (no limit) or more.")
    if not 0 <= c.activity_max_share <= 90:
        problems.append("[activity] max_share must be 0 (no limit) to 90 "
                        "(percent of the disk).")
    if c.activity_at_limit not in AT_LIMIT:
        problems.append("[activity] at_limit must be "
                        + " or ".join(AT_LIMIT) + ".")
    if not 1 <= c.activity_session_hours <= 24:
        problems.append("[activity] session_hours must be 1 to 24.")
    for name in c.activity_interfaces:
        if (len(name) > 15 or name in (".", "..") or name == "lo"
                or not all(ch.isalnum() or ch in "-_." for ch in name)):
            problems.append(
                f"[activity] interfaces: {name!r} is not an interface name "
                "that can be recorded (up to 15 letters, digits, - _ and .; "
                "not lo).")
    if not 1 <= c.tests_minutes <= 60:
        problems.append("[tests] minutes must be 1 to 60.")
    if why := unusual_problem(c.unusual):
        problems.append("[unusual] " + why)
    from . import ping
    if not ping.INTERVAL_MIN <= c.ping_interval <= ping.INTERVAL_MAX:
        problems.append(f"[ping] interval must be {ping.INTERVAL_MIN} to "
                        f"{ping.INTERVAL_MAX} seconds.")
    for t in c.ping_targets:
        why = ping.problem(t)
        if why:
            problems.append(f"[ping{t.slot}] {why['en']}")
    if len({t.key for t in c.ping_targets}) != len(c.ping_targets):
        problems.append("[ping1] to [ping3]: two of them are the same place, "
                        "probed the same way.")
    if not 0 < c.alerts_problem_threshold <= 1:
        problems.append(
            "[alerts] problem_threshold must be a share above 0 and at most "
            "1 (0.25 is a quarter of the connections).")
    if not 0 <= c.alerts_problem_ends <= c.alerts_problem_threshold:
        problems.append("[alerts] problem_ends must not be above "
                        "problem_threshold (0 = four fifths of it).")
    if c.overview_failing_least < 1 or c.overview_games_least < 1:
        problems.append("[overview] failing_least and games_least must be 1 "
                        "or more.")
    if c.overview_failing_clients < 1 or c.overview_games_clients < 1:
        problems.append("[overview] failing_clients and games_clients must "
                        "be 1 or more.")
    if not 0 < c.groups_play_mb <= c.groups_download_mb < float("inf"):
        problems.append("[groups] play_mb must be above 0 and not above "
                        "download_mb.")
    if c.alerts_problem_clients < 1 or c.alerts_problem_names < 0:
        problems.append("[alerts] problem_clients must be 1 or more, and "
                        "problem_names 0 or more.")
    if not FEED_RING_MIN <= c.feed_ring <= FEED_RING_MAX:
        problems.append(f"[poll] feed_ring must be {FEED_RING_MIN} to "
                        f"{FEED_RING_MAX} rows.")
    if not 0 <= c.alerts_warn_after <= 120:
        problems.append("[alerts] warn_after must be 0 to 120 minutes.")
    if c.alerts_min_severity not in ("critical", "warning", "info"):
        problems.append(
            "[alerts] min_severity must be critical, warning or info.")
    if c.health_role not in ROLES:
        problems.append(f"[health] role must be {', '.join(ROLES[:-1])} or "
                        f"{ROLES[-1]}.")
    if c.tls_cert and not c.tls_key:
        problems.append("[server] tls_cert is set but tls_key is not.")
    if c.tls_key and not c.tls_cert:
        problems.append("[server] tls_key is set but tls_cert is not.")
    if problems:
        raise ConfigError("\n\n".join(problems))


def is_loopback(entry: str) -> bool:
    """127.0.0.0/8, ::1, or the name localhost."""
    entry = entry.strip()
    if entry.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_network(entry, strict=False).is_loopback
    except ValueError:
        return False


def allowed_client(c: Config, addr: str) -> bool:
    """Is this source address permitted at all?

    An empty allow_ips means no restriction. Entries may be single addresses
    or CIDR networks. This is a second lock, not the only one - the password
    still applies.
    """
    if not c.allow_ips:
        return True
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for entry in c.allow_ips:
        entry = entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
            elif ip == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False


FIX_COPIED = ("smartdns-dashboard reconfigure --name auto --public-ip auto "
              "--local-ip auto")


def is_this_server(c: Config, peer: str) -> bool:
    """Would the peer be this machine?"""
    host = socket.gethostname().lower()
    return peer.lower() in {
        *local_addresses(), host, host.split(".")[0], *LOOPBACK,
        c.env().get(c.public_ip_var, "").strip()}


def not_an_address_here(addr: str) -> bool:
    """Can nothing listen on this address, because this machine has not got
    it? The kernel says: a list of the interfaces does not know of an address
    that may be taken without being there (ip_nonlocal_bind). Port 0, so no
    port is touched. False for a name, and for what cannot be found out."""
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or str(ip) in local_addresses():
        return False
    try:
        with socket.socket(socket.AF_INET6 if ip.version == 6
                           else socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((str(ip), 0))
    except OSError as exc:
        return exc.errno == errno.EADDRNOTAVAIL
    return False


def address_to_listen_on(c: Config) -> str:
    """One this machine has, for a command that sets a new one: its own local
    address if that is right, else the first. A word to replace without any."""
    mine = local_addresses()
    own = c.resolved_local_ip
    return own if own in mine else mine[0] if mine else "ADDRESS"


def copied_values(c: Config) -> list[dict]:
    """Explicit values that do not fit this machine: {option, detail, fix}.

    A cloned VM brings the original's config.ini along. `auto` finds the new
    machine's values by itself, but a name or an address written out stays the
    original's, and an upgrade rightly leaves it alone. It may also be meant,
    so this is only ever pointed out.
    """
    out: list[dict] = []

    def add(option: str, detail: Msg, fix: str = FIX_COPIED) -> None:
        out.append({"option": option, "detail": detail, "fix": fix})

    host = socket.gethostname()
    name = c.name.strip()
    if name.lower() not in ("", "auto", host.lower(),
                            host.lower().split(".")[0]):
        add("name", M(
            f"[server] name is {name}, but this machine is called {host}. "
            "Fine if you chose it; on a clone it is the original's.",
            f"مقدار [server] name برابر {name} است، ولی نام این ماشین {host} "
            "است. اگر خودت انتخابش کرده‌ای مشکلی نیست؛ روی کلون، نام سرور "
            "اصلی است."))
    if c.public.pinned:
        add("public_ip", c.public.pinned)

    mine = local_addresses()
    if not_an_address_here(c.bind[0]):
        # First of what matters: with this one the dashboard does not start.
        have = ", ".join(mine) or "none"
        add("bind", M(
            f"[server] bind is {c.bind[0]}, but this machine has not got that "
            f"address (it has {have}), so the dashboard cannot start. On a "
            "clone it is the original's; a VPN's is there only while the VPN "
            "is up.",
            f"مقدار [server] bind برابر {c.bind[0]} است، ولی این ماشین آن آدرس "
            f"را ندارد (آدرس‌هایش: {'، '.join(mine) or 'هیچ'})؛ پس داشبورد "
            "بالا نمی‌آید. روی کلون، آدرس سرور اصلی است؛ آدرس VPN هم فقط وقتی "
            "هست که VPN وصل باشد."),
            "smartdns-dashboard reconfigure --listen "
            f"{address_to_listen_on(c)}")
    local = c.local_ip.strip()
    if local.lower() not in ("", "auto") and mine and local not in mine:
        add("local_ip", M(
            f"[server] local_ip is {local}, but this machine has "
            f"{', '.join(mine)}.",
            f"مقدار [server] local_ip برابر {local} است، ولی آدرس این ماشین "
            f"{'، '.join(mine)} است."))

    peer = c.peer_host.strip()
    if peer and is_this_server(c, peer):
        add("peer.host", M(
            f"[peer] host is {peer}, which is this server itself, so it is "
            "compared with itself.",
            f"مقدار [peer] host برابر {peer} است، یعنی همین سرور؛ پس با خودش "
            "مقایسه می‌شود."),
            "smartdns-dashboard reconfigure --peer-host OTHER-SERVER")
    return out


PLAIN_HTTP = M(
    "Plain HTTP beyond this machine: the password crosses the network "
    "unencrypted. Use it behind your own proxy or on a private network.",
    "HTTP ساده بیرون از این ماشین: رمز بدون رمزنگاری از شبکه رد می‌شود. آن را "
    "پشت پروکسی خودت یا روی یک شبکهٔ خصوصی استفاده کن.")


def plain_http(c: Config) -> bool:
    """Reached from other machines without HTTPS: the password crosses the
    network as it is. Often chosen on purpose, on a private network."""
    return c.is_public_bind and not c.serving_https and not c.behind_proxy


def page_warnings(c: Config) -> list[str | Msg]:
    """The warnings every page shows. Plain HTTP is not one of them: it is a
    choice of the operator, said in Settings > Access, `check` and `doctor`,
    and not again on every page."""
    return [w for w in warnings(c) if w is not PLAIN_HTTP]


def warnings(c: Config) -> list[str | Msg]:
    """Non-fatal advice, surfaced by `check` and (see page_warnings) in the UI
    header.

    A dnsdist config that disagrees about the address is not in here: it
    concerns clients, so it is an alert rule (alerts.rule_identity)."""
    out: list[str | Msg] = list(c.public.notes)
    if not c.spoof_ip:
        out.append(M(
            "Could not determine the address that listed domains are spoofed "
            f"to. Tried [server] public_ip, {c.env_file}, {c.dnsdist_conf} "
            "and the network interfaces. Investigate > "
            "A name will still work but cannot confirm a spoofed answer. Set "
            "[server] public_ip explicitly to fix.",
            "معلوم نشد نام‌های فهرست به کدام آدرس فرستاده می‌شوند. این‌ها "
            f"امتحان شد: {ltr('[server] public_ip')}، {ltr(c.env_file)}، "
            f"{ltr(c.dnsdist_conf)} و رابط‌های شبکه. «بررسی ← یک نام» کار "
            "می‌کند، ولی نمی‌تواند آدرس جایگزین را در جواب تأیید کند. برای رفع "
            f"آن، {ltr('[server] public_ip')} را خودت تنظیم کن."))
    if plain_http(c):
        out.append(PLAIN_HTTP)
    if c.metrics_enabled and not c.metrics_token:
        out.append(M(
            "[metrics] is enabled, but has no token, so /metrics refuses "
            "every request. Set [metrics] token.",
            f"بخش {ltr('[metrics]')} روشن است ولی توکن ندارد، پس "
            f"{ltr('/metrics')} همهٔ درخواست‌ها را رد می‌کند. مقدار token را در "
            f"{ltr('[metrics]')} بگذار."))
    if c.triage_enabled:
        out.append(M(
            "[triage] the client triage page is unauthenticated by design. It "
            "reveals only whether the dashboard has seen the caller's own "
            "address, but it is still a public endpoint - keep it off unless "
            "you want players using it.",
            f"صفحهٔ خودآزمایی کلاینت ({ltr('[triage]')}) عمداً بدون ورود باز "
            "می‌شود. فقط می‌گوید داشبورد آدرس خود بازدیدکننده را دیده یا نه، "
            "ولی باز هم صفحه‌ای عمومی است؛ اگر نمی‌خواهی بازیکن‌ها از آن "
            "استفاده کنند، خاموشش نگه دار."))
    if (not c.is_public_bind and not c.behind_proxy
            and any(not is_loopback(e) for e in c.allow_ips)):
        out.append(M(
            "allow_ips is set, but the dashboard listens on this machine only "
            "and trusts no proxy: through a proxy on this machine everybody "
            "arrives as 127.0.0.1, which is always allowed, so the list keeps "
            "nobody out. Set the proxy as trusted (--trusted-proxy "
            "127.0.0.1), or let the proxy do the allowing.",
            "allow_ips تنظیم شده، ولی داشبورد فقط روی همین ماشین گوش می‌دهد و "
            "به هیچ پراکسی‌ای اعتماد ندارد: از راه پراکسیِ همین ماشین همه با "
            "۱۲۷.۰.۰.۱ می‌رسند که همیشه مجاز است؛ پس فهرست جلوی کسی را "
            "نمی‌گیرد. پراکسی را مورد اعتماد کن (--trusted-proxy 127.0.0.1) "
            "یا اجازه دادن را به خود پراکسی بسپار."))
    if c.behind_proxy and "*" in _split_list(c.forwarded_allow_ips):
        out.append(M(
            "forwarded_allow_ips is '*'. Any client could then spoof its own "
            "source address in X-Forwarded-For and defeat the login rate "
            "limit. Set it to the proxy's address.",
            f"مقدار forwarded_allow_ips برابر {ltr('*')} است. این‌طور هر "
            "کلاینتی می‌تواند در X-Forwarded-For آدرس مبدأ خودش را جعل کند و "
            "محدودیت تلاش برای ورود را دور بزند. آن را برابر آدرس پروکسی "
            "بگذار."))
    return out
