"""Persistent history and the alert rules.

The history is deliberately NOT an accounting source - client IPs change hands -
and a couple of tests below pin that intent so it cannot quietly drift into one.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time

import pytest

from smartdns_dash import alerts, i18n, telegram
from smartdns_dash.store import BUCKET_SECONDS, NullStore, Store


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "history.db"), retention_days=14)
    yield s
    s.close()


# --------------------------------------------------------------------------
# the worst of an event
# --------------------------------------------------------------------------

def _measured(store, value, of="loss", now=None, key="a"):
    said = {"en": f"{value}", "fa": f"{value}"}
    store.open_event("health:ping", "health", "warning", "Target 1", said,
                     now=now, parts=[{
                         "key": key, "severity": "warning", "grade": 1,
                         "detail": said, "short": said, "peak": value and {
                             "of": of, "value": value, "said": said}}])


def test_an_event_keeps_the_worst_that_was_measured(store):
    for now, value in ((100, 4.4), (200, 26.7), (300, 13.3), (400, 1.1)):
        _measured(store, value, now=now)
    ev, = store.open_events()
    assert ev["detail_en"] == "1.1"
    assert ev["worst"] == [{"key": "a", "of": "loss", "value": 26.7,
                            "said": {"en": "26.7", "fa": "26.7"}, "at": 200}]
    store.close_event("health:ping", now=500)
    assert store.recent_events(since=1)[0]["worst"] == ev["worst"]
    _measured(store, 2.5, now=600)              # the next one is another
    assert store.open_events()[0]["worst"][0]["value"] == 2.5


def test_a_loss_is_not_compared_with_a_time(store):
    _measured(store, 300, "slow")
    _measured(store, 12, "loss")
    _measured(store, 12, "loss", key="b")
    _measured(store, None)
    assert [(w["key"], w["of"], w["value"]) for w in
            store.open_events()[0]["worst"]] == [
        ("a", "slow", 300), ("a", "loss", 12), ("b", "loss", 12)]


# --------------------------------------------------------------------------
# what this database is and is not
# --------------------------------------------------------------------------

def test_disclaimer_is_recorded_in_the_file_itself(store):
    """Anyone who opens the database with sqlite3 should find the warning."""
    rows = store._query("SELECT value FROM meta WHERE key = 'disclaimer'")
    assert rows
    assert "accounting" in rows[0]["value"]


def test_only_aggregates_are_stored_never_connections(store):
    """No per-connection log: the schema must make that structurally true."""
    store.add_traffic([
        {"ts": time.time(), "client_ip": "1.1.1.1", "sni": "a.com",
         "from_origin": 10, "to_origin": 5, "problem": False},
        {"ts": time.time(), "client_ip": "1.1.1.1", "sni": "a.com",
         "from_origin": 20, "to_origin": 5, "problem": False},
    ])
    rows = store._query("SELECT * FROM traffic")
    assert len(rows) == 1, "two connections must fold into one bucket row"
    assert rows[0]["conns"] == 2
    assert rows[0]["from_origin"] == 30
    tables = {r["name"] for r in store._query(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert "connections" not in tables


def test_retention_defaults_to_14_days_and_never_below_one(tmp_path):
    assert Store(str(tmp_path / "a.db")).retention_days == 14
    assert Store(str(tmp_path / "b.db"), retention_days=0).retention_days == 1


def test_prune_drops_old_traffic(store):
    old = int(time.time() - 60 * 86400)
    store._exec("INSERT INTO traffic(bucket, client_ip, conns) VALUES (?,?,?)",
                (old, "1.1.1.1", 5))
    store.add_traffic([{"ts": time.time(), "client_ip": "2.2.2.2",
                        "sni": "a.com", "from_origin": 1, "to_origin": 1}])
    store.prune(force=True)
    remaining = {r["client_ip"] for r in store._query(
        "SELECT client_ip FROM traffic")}
    assert remaining == {"2.2.2.2"}


# --------------------------------------------------------------------------
# events
# --------------------------------------------------------------------------

def test_a_continuing_condition_is_one_event_not_one_per_poll(store):
    """Seeing the same thing again on the next poll is not another
    occurrence; what the source looked at being another one is."""
    for i in range(10):
        store.open_event("service:sniproxy:down", "service", "critical",
                         "sniproxy", i18n.M("down", "خاموش"),
                         now=1000.0 + i, seen="failed/failed 1")
    open_ = store.open_events()
    assert len(open_) == 1
    assert open_[0]["occurrences"] == 1
    assert open_[0]["last_seen"] == 1009.0          # it is still seen
    store.open_event("service:sniproxy:down", "service", "critical",
                     "sniproxy", i18n.M("down", "خاموش"), seen="failed 2")
    assert store.open_events()[0]["occurrences"] == 2


def _occurrences(store, status, rate=None, peer=None, polls=20) -> dict:
    """The status poll, many times over the same state of things."""
    for _ in range(polls):
        alerts.reconcile(store, alerts.evaluate(status, rate or {}, peer))
    return {e["fingerprint"]: e["occurrences"] for e in store.open_events()}


def _down(start_key="b:1", sub="failed", restarts=()):
    return {"unit": "sniproxy", "state": "down", "healthy": False,
            "active_state": "failed", "sub_state": sub,
            "start_key": start_key, "restarts_1h": len(restarts),
            "restart_times": list(restarts)}


def test_a_service_counts_its_changes_not_the_polls(store):
    assert _occurrences(store, {"services": [_down()]}) == {
        "service:sniproxy:down": 1}
    # Started again, and down again: another occurrence.
    got = _occurrences(store, {"services": [_down("b:2")]})
    assert got["service:sniproxy:down"] == 2
    got = _occurrences(store, {"services": [_down("b:2", sub="dead")]})
    assert got["service:sniproxy:down"] == 3


def test_restarts_count_each_restart_once(store):
    sv = [{**_down(), "state": "up", "healthy": True,
           "restarts_1h": 3, "restart_times": [100.0, 200.0, 300.0]}]
    assert _occurrences(store, {"services": sv}) == {
        "service:sniproxy:restarts": 1}
    sv[0].update(restarts_1h=4, restart_times=[100.0, 200.0, 300.0, 400.0])
    assert _occurrences(store, {"services": sv}) == {
        "service:sniproxy:restarts": 2}


def test_an_old_config_counts_each_new_version_of_its_files(store):
    st = {"stale": True, "unit": "sniproxy", "lag_s": 900,
          "service": {"start_key": "b:1"},
          "files": [{"path": "/etc/sniproxy.conf", "mtime": 10.0,
                     "stale": True}]}
    assert _occurrences(store, {"staleness": st}) == {"stale:sniproxy": 1}
    st["files"][0]["mtime"] = 20.0
    assert _occurrences(store, {"staleness": st}) == {"stale:sniproxy": 2}


def test_invalid_lines_count_each_version_of_the_list(store):
    d = {"invalid": 2, "mtime": 10.0}
    assert _occurrences(store, {"domains": d}) == {"domains:invalid": 1}
    d["mtime"] = 11.0
    assert _occurrences(store, {"domains": d}) == {"domains:invalid": 2}


def test_each_comparison_with_the_peer_is_one_occurrence(store):
    diff = {"in_sync": False, "only_mine": ["a"], "only_theirs": [],
            "their_name": "DNS-02", "compared_at": 1000.0}
    assert _occurrences(store, {}, peer=diff) == {"peer:diverged": 1}
    diff["compared_at"] = 1300.0                    # five minutes later
    assert _occurrences(store, {}, peer=diff) == {"peer:diverged": 2}
    # Another process takes the service's word for it: nothing new.
    for _ in range(10):
        alerts.reconcile(store, alerts.carried(store))
    assert store.open_events()[0]["occurrences"] == 2


def test_states_the_poll_sees_again_are_one_occurrence(store):
    """The DNS answer, the console, the logs, the address, the share of
    failures: a condition that goes on is one occurrence, with a duration."""
    status = {
        "dnsdist": {"dns_answers": False, "dns_asked": ["192.0.2.1"]},
        "logs": [{"label": "sniproxy", "error": "permission denied"}],
        "identity": {"mismatch": i18n.M("not ours", "مال ما نیست")},
        "domains": {"error": "cannot read", "mtime": None},
    }
    got = _occurrences(store, status, rate={**MANY, "conns": 100, "rate": 0.5})
    assert got == {"dnsdist:dns": 1, "log:sniproxy": 1,
                   "identity:public_ip": 1, "domains:unreadable": 1,
                   "traffic:problem_rate": 1}
    console = {"dnsdist": {"problem": "connection refused"}}
    assert _occurrences(store, console)["dnsdist:console"] == 1


def test_event_records_a_duration(store):
    store.open_event("x", "k", "warning", "s", now=1000.0)
    store.open_event("x", "k", "warning", "s", now=1600.0)
    ev = store.open_events()[0]
    assert ev["started_at"] == 1000.0
    assert ev["last_seen"] == 1600.0


def test_closing_and_reopening_makes_a_second_event(store):
    store.open_event("x", "k", "warning", "s", now=1000.0)
    assert store.close_event("x", now=1100.0) is True
    assert store.open_events() == []
    store.open_event("x", "k", "warning", "s", now=2000.0)
    assert len(store.open_events()) == 1
    assert len(store.recent_events()) == 2


def test_closing_something_not_open_is_harmless(store):
    assert store.close_event("never-opened") is False


def test_events_are_bilingual(store):
    store.open_event("x", "k", "warning", "s",
                     i18n.M("english detail", "جزئیات فارسی"))
    ev = store.open_events()[0]
    assert ev["detail_en"] == "english detail"
    assert ev["detail_fa"] == "جزئیات فارسی"


def test_ack_marks_but_does_not_close(store):
    store.open_event("x", "k", "warning", "s")
    ev = store.open_events()[0]
    assert store.ack_event(ev["id"]) is True
    still = store.open_events()[0]
    assert still["acked_at"] is not None
    assert still["resolved_at"] is None


def part(key):
    return {"key": key, "severity": "warning", "short": i18n.M(key, key),
            "detail": i18n.M(key, key)}


def test_something_new_in_an_open_event_is_told_again(store):
    """unbound fails while the event about sniproxy is still open."""
    chat = Transport("telegram")

    def poll(severity, *keys):
        store.open_event("health:services", "health", severity, "services",
                         i18n.M("d", "د"), parts=[part(k) for k in keys])
        alerts.dispatch(store, [chat])
        return len(chat.got)

    assert poll("warning", "a") == 1
    assert poll("warning", "a") == 1
    first, = store.open_events()
    store.ack_event(first["id"])
    assert poll("warning", "a", "b") == 2
    assert store.open_events()[0]["acked_at"] is None
    assert poll("warning", "b") == 2            # one less is no news
    assert poll("critical", "b") == 3
    still, = store.open_events()
    assert (still["id"], still["started_at"]) == (
        first["id"], first["started_at"])
    assert still["severity"] == "critical"
    assert [p["key"] for p in still["parts"]] == ["b"]


def test_a_history_from_before_there_were_parts_goes_on(tmp_path):
    path = str(tmp_path / "old.db")
    s = Store(path)
    s.open_event("x", "k", "warning", "s", now=1000.0)
    s._exec("ALTER TABLE events DROP COLUMN parts")
    s.close()
    look = Store(path, read_only=True)          # `status`, before the service
    assert look.open_events()[0]["parts"] == []
    look.close()
    s = Store(path)
    s.open_event("x", "k", "warning", "s", now=2000.0, parts=[part("a")])
    ev, = s.open_events()
    # and the version before can write to it again, after a rollback
    s._exec("INSERT INTO events(fingerprint, kind, severity, started_at, "
            "last_seen) VALUES ('y', 'k', 'warning', 1, 1)")
    both = s.open_events()
    s.close()
    assert (ev["started_at"], ev["parts"]) == (1000.0, [part("a")])
    assert [e["parts"] for e in both] == [[part("a")], []]


# --------------------------------------------------------------------------
# domain registry
# --------------------------------------------------------------------------

def test_first_seen_only_moves_backwards(store):
    """The dnsdist ring forgets; this must not. Otherwise a name's apparent
    first-seen time walks forward as ring entries age out."""
    store.note_domains([{"name": "a.com", "upstream": True}], now=2000.0)
    store.note_domains([{"name": "a.com", "upstream": True}], now=1000.0)
    store.note_domains([{"name": "a.com", "upstream": True}], now=3000.0)
    assert store.domain_first_seen("a.com") == 1000.0
    row = store.domains_seen()[0]
    assert row["last_seen"] == 3000.0
    assert row["times_seen"] == 3


def test_registry_tracks_upstream_versus_proxied(store):
    store.note_domains([{"name": "a.com", "upstream": True}])
    store.note_domains([{"name": "a.com", "upstream": False}])
    row = store.domains_seen()[0]
    assert row["went_upstream"] == 1
    assert row["was_proxied"] == 1


def test_registry_filters(store):
    store.note_domains([{"name": "a.example.com", "upstream": True},
                        {"name": "b.other.net", "upstream": False}])
    assert len(store.domains_seen(contains="example")) == 1
    assert [r["name"] for r in store.domains_seen(upstream_only=True)] == \
        ["a.example.com"]


# --------------------------------------------------------------------------
# audit
# --------------------------------------------------------------------------

def test_refusals_are_audited_not_just_successes(store):
    store.audit("admin", "add", "refused", "newgame.net", actor_ip="1.2.3.4",
                detail="bare root")
    store.audit("admin", "add", "applied", "dl.newgame.net")
    outcomes = {a["outcome"] for a in store.audit_log()}
    assert outcomes == {"refused", "applied"}


def test_audit_filters(store):
    store.audit("admin", "add", "applied", "a.com")
    store.audit("viewer", "login", "ok", "")
    assert len(store.audit_log(action="add")) == 1
    assert len(store.audit_log(actor="viewer")) == 1


# --------------------------------------------------------------------------
# a broken database must never take the dashboard down
# --------------------------------------------------------------------------

def test_unwritable_path_degrades_quietly(tmp_path):
    s = Store(str(tmp_path / "nope" / "sub" / "x.db"))
    bad = Store("/proc/definitely/not/writable.db")
    assert bad.enabled is False
    assert bad.error
    # And every call is still safe.
    bad.open_event("x", "k", "warning", "s")
    bad.audit("a", "b", "c")
    bad.add_traffic([{"ts": 1, "client_ip": "1.1.1.1", "sni": "a"}])
    # What is wrong now is still known, and so can be told (since 1.9.7).
    assert [e["fingerprint"] for e in bad.open_events()] == ["x"]
    assert bad.close_event("x") and bad.open_events() == []
    assert bad.traffic_series() == []
    assert bad.stats()["enabled"] is False
    s.close()


def test_null_store_is_silent():
    n = NullStore()
    n.open_event("x", "k", "warning", "s")
    n.audit("a", "b", "c")
    n.note_domains([{"name": "a.com"}])
    n.add_traffic([{"ts": 1, "client_ip": "1.1.1.1", "sni": "a"}])
    assert n.open_events() == []
    assert n.top_talkers() == []
    assert n.stats()["enabled"] is False
    # "Both servers" asks it whether something was done since.
    assert n.audits == 1


# --------------------------------------------------------------------------
# rollups and series
# --------------------------------------------------------------------------

def test_traffic_series_and_top_lists(store):
    now = time.time()
    store.add_traffic([
        {"ts": now, "client_ip": "1.1.1.1", "sni": "a.com",
         "from_origin": 1000, "to_origin": 100, "problem": False},
        {"ts": now, "client_ip": "1.1.1.1", "sni": "", "from_origin": 0,
         "to_origin": 0, "problem": True},
        {"ts": now, "client_ip": "2.2.2.2", "sni": "b.com",
         "from_origin": 50, "to_origin": 5, "problem": False},
    ])
    series = store.traffic_series(hours=1)
    assert len(series) == 1
    assert series[0]["conns"] == 3
    assert series[0]["problems"] == 1

    top = store.top_talkers(hours=1)
    assert top[0]["client_ip"] == "1.1.1.1"          # ordered by bytes
    snis = {r["sni"] for r in store.top_snis(hours=1)}
    assert "(none)" in snis, "an empty SNI must still be visible"

    rate = store.problem_rate(minutes=60)
    assert rate["conns"] == 3 and rate["problems"] == 1
    assert rate["rate"] == pytest.approx(1 / 3)


def test_traffic_series_can_be_filtered_to_one_client(store):
    now = time.time()
    store.add_traffic([
        {"ts": now, "client_ip": "1.1.1.1", "sni": "a", "from_origin": 10,
         "to_origin": 1},
        {"ts": now, "client_ip": "2.2.2.2", "sni": "a", "from_origin": 99,
         "to_origin": 9},
    ])
    only = store.traffic_series(hours=1, client_ip="2.2.2.2")
    assert len(only) == 1 and only[0]["from_origin"] == 99


def test_buckets_are_aligned(store):
    store.add_traffic([{"ts": 1_700_000_123, "client_ip": "1.1.1.1",
                        "sni": "a", "from_origin": 1, "to_origin": 1}])
    bucket = store._query("SELECT bucket FROM traffic")[0]["bucket"]
    assert bucket % BUCKET_SECONDS == 0


# --------------------------------------------------------------------------
# alert rules
# --------------------------------------------------------------------------

def test_service_down_is_critical():
    f = alerts.rule_services_down({"services": [
        {"unit": "sniproxy", "healthy": False, "active_state": "inactive",
         "sub_state": "dead"},
        {"unit": "dnsdist", "healthy": True},
    ]})
    assert len(f) == 1
    assert f[0].severity == "critical"
    assert f[0].fingerprint == "service:sniproxy:down"
    assert "fa" in f[0].detail


def test_stale_config_is_flagged():
    f = alerts.rule_config_stale({"staleness": {
        "stale": True, "unit": "sniproxy", "lag_s": 900}})
    assert len(f) == 1 and f[0].severity == "warning"
    assert "15" in f[0].detail["en"]


def test_not_stale_produces_nothing():
    assert alerts.rule_config_stale({"staleness": {"stale": False}}) == []


MANY = {"clients": 3, "names": 2, "worst": [
    {"sni": "a.example", "problems": 31}, {"sni": "(none)", "problems": 5},
    {"sni": "b<b>.example", "problems": 4}]}


@pytest.mark.parametrize("clients, names, said", [
    (3, 2, True), (2, 9, False), (90, 1, False), (0, 0, False)])
def test_one_broken_client_is_not_a_broken_server(clients, names, said):
    got = {**MANY, "conns": 35, "rate": 0.8, "clients": clients,
           "names": names}
    assert bool(alerts.rule_problem_rate(got)) == said
    assert alerts.rule_problem_rate({**got, "clients": 1, "names": 0},
                                    min_clients=1, min_names=0)


def test_the_warning_says_which_names_and_of_how_many_clients():
    """And a name that no site has is not quoted."""
    f, = alerts.rule_problem_rate({**MANY, "conns": 100, "rate": 0.4})
    assert f.detail["en"] == (
        "40% of the last 100 proxied connections failed, of 3 different "
        "clients. Most of them: a.example (31), without a name (5).")
    for part in ("۴۰٪", "۳ کلاینت", "\u2066a.example\u2069 (۳۱)",
                 "بدون نام (۵)"):
        assert part in f.detail["fa"]


def never_used(n, ip="198.51.100.1", now=None):
    return [{"ts": now or time.time(), "client_ip": ip, "sni": "",
             "from_origin": 0, "to_origin": 0, "problem": False,
             "unused": True}] * n


def test_connections_that_were_never_used_are_counted_apart(store):
    """The night of a real server: 825 of 864 "failed" ones."""
    now = time.time()
    rows = never_used(825, now=now)
    for i in range(136):
        rows.append({"ts": now, "client_ip": f"198.51.100.{i % 9 + 1}",
                     "sni": f"s{i % 5}.example", "from_origin": 9,
                     "to_origin": 1, "problem": i < 4})
    store.add_traffic(rows + never_used(3, "198.51.100.200", now))
    rate = store.problem_rate(minutes=60)
    assert (rate["conns"], rate["problems"], rate["unused"]) == (136, 4, 828)
    assert store.traffic_series(1)[0]["conns"] == 136
    assert store.traffic_series(1)[0]["unused"] == 828
    assert sum(r["conns"] for r in store.top_snis(1)) == 136
    assert "(none)" not in {r["sni"] for r in store.failing_snis(60)}
    got = {r["client_ip"]: r["conns"] for r in store.top_talkers(1)}
    assert sum(got.values()) == 136 and "198.51.100.200" not in got
    got = store.failing(60)
    assert (got["clients"], got["names"]) == (4, 4)
    assert [w["problems"] for w in got["worst"]] == [1, 1, 1]


def test_a_history_of_before_stays_as_it_is(tmp_path):
    """Nobody can tell there which of the failed were only never used. Since
    when it is known stands beside it; and 1.14.0 goes on writing."""
    path = str(tmp_path / "h.db")
    s = Store(path)
    assert s.unused_since() is None             # a new one: all of it
    s.close()
    db = sqlite3.connect(path)
    with db:
        db.execute("ALTER TABLE traffic DROP COLUMN unused")
        b = int(time.time() // BUCKET_SECONDS * BUCKET_SECONDS)
        older = ("INSERT INTO traffic(bucket, client_ip, conns, problems, "
                 "from_origin, to_origin) VALUES (?, ?, 9, 7, 0, 0)")
        db.execute(older, (b, "198.51.100.1"))
    db.close()
    s = Store(path)
    at = s.unused_since()
    assert abs(at - time.time()) < 60
    assert s.problem_rate(15)["problems"] == 7
    s.add_traffic(never_used(5))
    assert s.problem_rate(15) == {"conns": 9, "problems": 7, "rate": 7 / 9,
                                  "unused": 5}
    s.close()
    db = sqlite3.connect(path)
    with db:
        db.execute(older, (b, "198.51.100.2"))
    db.close()
    s = Store(path)
    assert s.unused_since() == at
    assert s.problem_rate(15)["conns"] == 18
    s.close()


def test_problem_rate_needs_a_minimum_sample():
    """Two failures out of three at 4am is noise, not an incident."""
    assert alerts.rule_problem_rate({**MANY, "conns": 3, "rate": 0.66}) == []
    hit = alerts.rule_problem_rate({**MANY, "conns": 100, "rate": 0.4})
    assert len(hit) == 1
    assert "40%" in hit[0].detail["en"]


def test_problem_rate_respects_the_threshold():
    assert alerts.rule_problem_rate({**MANY, "conns": 100, "rate": 0.1},
                                    threshold=0.25) == []
    assert alerts.rule_problem_rate({**MANY, "conns": 100, "rate": 0.1},
                                    threshold=0.05)


def test_peer_divergence_is_flagged():
    f = alerts.rule_peer_diverged({"in_sync": False, "only_mine": ["a"],
                                   "only_theirs": ["b", "c"],
                                   "their_name": "DNS-02"})
    assert len(f) == 1 and f[0].subject == "DNS-02"
    assert alerts.rule_peer_diverged({"in_sync": True}) == []
    assert alerts.rule_peer_diverged(None) == []


def test_reconcile_opens_then_closes(store):
    status = {"services": [{"unit": "sniproxy", "healthy": False,
                            "active_state": "inactive", "sub_state": "dead"}]}
    r = alerts.reconcile(store, alerts.evaluate(status, {}))
    assert r["open"] == 1
    assert len(store.open_events()) == 1

    # Service recovers: the event must close itself, or the badge becomes noise
    # that people learn to ignore.
    healthy = {"services": [{"unit": "sniproxy", "healthy": True}]}
    r = alerts.reconcile(store, alerts.evaluate(healthy, {}))
    assert r["closed"] == 1
    assert store.open_events() == []


# --------------------------------------------------------------------------
# notifiers
# --------------------------------------------------------------------------

def test_log_notifier_is_the_default_and_enabled():
    n = alerts.LogNotifier()
    assert n.enabled() is True
    assert n.send({"severity": "warning", "subject": "x",
                   "detail_en": "y", "detail_fa": "ی"}) is True


def test_webhook_and_telegram_are_off_until_configured(cfg):
    assert alerts.WebhookNotifier().enabled() is False
    tg = telegram.Telegram(cfg)
    assert tg.on() is False
    tg.set("admin", token="123456789:" + "made-up-" * 5, chat="-1001")
    assert tg.on() is True


def test_webhook_payload_shape():
    n = alerts.WebhookNotifier("http://example.invalid/hook")
    import json
    body = json.loads(n.payload({"severity": "critical", "kind": "service",
                                 "subject": "sniproxy", "detail_en": "down",
                                 "detail_fa": "خاموش",
                                 "started_at": 1.0}, "fa"))
    assert body["severity"] == "critical"
    assert body["detail"] == "خاموش"          # language honoured
    assert "sniproxy" in body["text"]


def test_dispatch_marks_notified_only_on_success(store):
    store.open_event("x", "service", "critical", "sniproxy",
                     i18n.M("down", "خاموش"))

    class Failing(alerts.Notifier):
        name = "failing"

        def enabled(self):
            return True

        def send(self, event, lang="en"):
            return False

    r = alerts.dispatch(store, [Failing()])
    assert r["sent"] == 0
    assert len(store.events_pending_notification()) == 1, "must retry later"

    r = alerts.dispatch(store, [alerts.LogNotifier()])
    assert r["sent"] == 1
    assert store.events_pending_notification() == []


def test_dispatch_respects_min_severity(store):
    store.open_event("i", "config", "info", "x", i18n.M("a", "ا"))
    r = alerts.dispatch(store, [alerts.LogNotifier()], min_severity="warning")
    assert r["sent"] == 0 and r["skipped"] == 1


def test_a_raising_notifier_does_not_break_dispatch(store):
    store.open_event("x", "service", "critical", "s", i18n.M("d", "د"))

    class Exploding(alerts.Notifier):
        name = "boom"

        def enabled(self):
            return True

        def send(self, event, lang="en"):
            raise RuntimeError("kaboom")

    r = alerts.dispatch(store, [Exploding(), alerts.LogNotifier()])
    assert r["sent"] == 1, "the working notifier still delivered"


class Transport(alerts.Notifier):
    """Delivers once `up`; remembers the subjects it was given."""

    def __init__(self, name, up=True):
        super().__init__()
        self.name, self.up, self.tried, self.got = name, up, 0, []

    def enabled(self):
        return True

    def send(self, event, lang="en"):
        self.tried += 1
        if self.up:
            self.got.append(event["subject"])
        return self.up


def test_a_failed_alert_is_sent_again_and_only_to_the_one_that_missed_it(
        store, monkeypatch):
    now = [5000.0]
    monkeypatch.setattr(alerts.time, "monotonic", lambda: now[0])
    journal, chat = Transport("log"), Transport("telegram", up=False)
    store.open_event("x", "service", "critical", "sniproxy", i18n.M("d", "د"))
    store.open_event("y", "service", "critical", "dnsdist", i18n.M("d", "د"))

    alerts.dispatch(store, [journal, chat])
    assert len(store.events_pending_notification()) == 2
    # One timeout per round, and none at all until it is due again.
    alerts.dispatch(store, [journal, chat])
    assert chat.tried == 1

    chat.up = True
    now[0] += alerts.RETRY_S
    alerts.dispatch(store, [journal, chat])
    assert chat.got == journal.got == ["sniproxy", "dnsdist"]
    assert store.events_pending_notification() == []


class Keeping(alerts.Notifier):
    """Keeps every message it was given."""
    name = "keeping"

    def __init__(self):
        super().__init__()
        self.got: list[dict] = []

    def enabled(self):
        return True

    def send(self, event, lang="en"):
        self.got.append(event)
        return True


def test_an_end_that_was_told_is_told_once(store):
    """Somebody who got "sniproxy is down" also gets that it is back."""
    chat = Keeping()
    store.open_event("x", "service", "critical", "sniproxy",
                     i18n.M("down", "خاموش"), now=time.time() - 600)
    alerts.dispatch(store, [chat])
    alerts.reconcile(store, [])
    alerts.dispatch(store, [chat])
    alerts.dispatch(store, [chat])
    assert [e["severity"] for e in chat.got] == ["critical", "resolved"]
    end = chat.got[1]
    assert end["subject"] == "sniproxy"
    assert end["detail_en"] == "Resolved after 10 min."
    assert end["detail_fa"] == "برطرف شد، پس از ۱۰ دقیقه."


def test_an_end_that_nobody_was_told_about_is_not_told(store):
    chat = Keeping()
    store.open_event("i", "config", "info", "x", i18n.M("a", "ا"))
    alerts.dispatch(store, [chat], min_severity="warning")
    alerts.reconcile(store, [])
    alerts.dispatch(store, [chat], min_severity="warning")
    assert chat.got == []


def test_an_end_that_failed_to_go_out_is_tried_again(store, monkeypatch):
    now = [100.0]
    monkeypatch.setattr(alerts.time, "monotonic", lambda: now[0])
    chat = Transport("telegram")
    store.open_event("x", "service", "critical", "sniproxy", i18n.M("d", "د"))
    alerts.dispatch(store, [chat])
    alerts.reconcile(store, [])
    chat.up = False
    alerts.dispatch(store, [chat])
    chat.up, now[0] = True, now[0] + alerts.RETRY_S
    alerts.dispatch(store, [chat])
    assert chat.got == ["sniproxy", "sniproxy"]
    assert store.events_pending_resolution(0) == []


def test_ends_from_before_the_update_are_not_told(tmp_path):
    """A history from 1.5.1 has told events that ended long ago."""
    import sqlite3
    path = str(tmp_path / "history.db")
    old = Store(path)
    old.open_event("x", "service", "critical", "s", i18n.M("d", "د"))
    old.mark_notified(old.open_events()[0]["id"])
    old.close_event("x")
    old.close()
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE events DROP COLUMN resolved_notified_at")
    conn.commit()
    conn.close()
    again = Store(path)
    chat = Keeping()
    alerts.dispatch(again, [chat])
    again.close()
    assert chat.got == []


def test_a_history_from_1_5_2_counts_on_and_can_go_back(tmp_path):
    """An event open from before 1.5.3 goes on; the version before can write
    to the file again after a rollback."""
    import sqlite3
    path = str(tmp_path / "history.db")
    old = Store(path)
    old.open_event("x", "health", "warning", "s", now=1000.0)
    old.close()
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE events DROP COLUMN observed")
    conn.execute("UPDATE events SET occurrences = 3201")
    conn.commit()
    conn.close()
    look = Store(path, read_only=True)          # `status`, before the service
    assert look.open_events()[0]["occurrences"] == 3201
    look.close()
    s = Store(path)
    for _ in range(5):
        s.open_event("x", "health", "warning", "s", seen="run 1")
    assert s.open_events()[0]["occurrences"] == 3202    # once, then no more
    s._exec("INSERT INTO events(fingerprint, kind, severity, started_at, "
            "last_seen) VALUES ('y', 'k', 'warning', 1, 1)")
    s._exec("UPDATE events SET occurrences = occurrences + 1, last_seen = 2 "
            "WHERE fingerprint = 'y'")
    assert {e["fingerprint"] for e in s.open_events()} == {"x", "y"}
    s.close()


def test_telegram_says_that_it_is_over(cfg, store, telegram_api):
    tg = telegram.Telegram(cfg, store)
    tg.set("admin", token=telegram_api.token, chat=telegram_api.GROUP)

    def poll(now):
        tg.note(store.open_events(), {}, store.event_of, now)
        tg.step(now)
    now = time.time()
    store.open_event("service:unbound:down", "service", "critical", "unbound",
                     i18n.M("d", "د"), now=now - 7200)
    poll(now - 7200)
    store.close_event("service:unbound:down", now=now)
    poll(now)
    assert "✅" in telegram_api.texts[0] and "2 h" in telegram_api.texts[0]
    tg.line.close()


def test_a_persian_message_reads_right_to_left_in_a_chat(monkeypatch):
    """It begins with a Latin word ("dnsdist در ..."): without a mark, an
    app that takes the direction from the first letter shows it backwards."""
    w = alerts.WebhookNotifier("http://example.invalid/hook")
    ev = {"severity": "critical", "subject": "dnsdist",
          "detail_en": "down", "detail_fa": "dnsdist در دسترس نیست"}
    body = json.loads(w.payload(ev, "fa"))
    assert body["text"].startswith("\u200f")
    assert body["detail"] == "dnsdist در دسترس نیست"
    assert not json.loads(w.payload(ev, "en"))["text"].startswith("\u200f")


def test_the_webhook_address_is_hidden_like_a_token(cfg, tmp_path):
    from smartdns_dash.healthcenter import HealthCenter
    cfg.alerts_webhook_url = "https://hooks.example.net/T0K3N-abcdef"
    hc = HealthCenter(cfg, NullStore(), None)
    got = hc._without_secrets({"x": f"curl {cfg.alerts_webhook_url} said"})
    assert got == {"x": "curl *** said"}


# --------------------------------------------------------------------------
# one failure is not the end of the history (1.9.6)
# --------------------------------------------------------------------------

def locked(store, monkeypatch, *words):
    """Statements with one of these words fail, as on a locked file."""
    import sqlite3
    real, on = store._conn, [True]

    class Conn:
        def __getattr__(self, name):
            return getattr(real, name)

        def __enter__(self):
            return real.__enter__()

        def __exit__(self, *exc):
            return real.__exit__(*exc)

        def execute(self, sql, *a):
            if on[0] and any(w in sql for w in words):
                raise sqlite3.OperationalError("database is locked")
            return real.execute(sql, *a)
        executemany = execute
    monkeypatch.setattr(store, "_conn", Conn())
    return on


def test_one_failed_write_does_not_make_the_history_unreadable(
        store, monkeypatch, capsys):
    on = locked(store, monkeypatch, "health_checks")
    store.save_check("dns", 1.0, "{}")
    assert store.stats()["error"] is None
    assert "database is locked" in capsys.readouterr().out     # said once
    on[0] = False
    store.save_check("dns", 2.0, "{}")
    on[0] = True
    store.save_check("dns", 3.0, "{}")
    assert store.stats()["error"] is None


def test_a_failure_that_lasts_shows_until_it_is_over(store, monkeypatch):
    """Also while everything else goes on working."""
    on = locked(store, monkeypatch, "health_checks")
    for _ in range(3):
        store.save_check("dns", 1.0, "{}")
        store.audit("admin", "add", "applied", "x.example.com")
        store.open_events()
        assert store.audit_log()
    assert store.stats()["error"] == "database is locked"
    on[0] = False
    store.save_check("dns", 1.0, "{}")
    assert store.stats()["error"] is None


@pytest.mark.parametrize("word, call", [
    ("ping_", lambda s: s.add_ping([("icmp:x@", 60, b"\1\0")])),
    ("domain_registry", lambda s: s.note_domains([{"name": "a.example"}])),
    ("traffic", lambda s: s.add_traffic([{"ts": 1.0, "client_ip": "x"}])),
    ("samples", lambda s: s.add_samples([{"ts": 60}])),
    ("FROM events", lambda s: s.open_events())])
def test_each_kind_of_statement_that_keeps_failing_is_said(
        store, monkeypatch, word, call):
    locked(store, monkeypatch, word)
    call(store)
    assert store.error is None
    call(store)
    assert store.error == "database is locked"


def test_what_failed_and_is_not_tried_again_is_forgotten(store, monkeypatch):
    from smartdns_dash import store as storemod
    clock = [1000.0]
    monkeypatch.setattr(storemod.time, "monotonic", lambda: clock[0])
    locked(store, monkeypatch, "acked_at")
    store.ack_event(1)
    store.ack_event(1)
    assert store.error
    clock[0] += storemod.FAILED_KEPT_S + 1
    assert store.error is None


def test_a_database_that_cannot_be_opened_is_said(tmp_path):
    (tmp_path / "file").write_text("")
    s = Store(str(tmp_path / "file" / "h.db"))
    assert not s.enabled and str(tmp_path) in s.error


def test_an_audit_row_that_was_not_written_is_said(store, monkeypatch):
    assert store.audit("admin", "add", "applied") is None
    locked(store, monkeypatch, "INTO audit")
    assert store.audit("admin", "add", "applied") == "database is locked"


# --------------------------------------------------------------------------
# a clock that was wrong for a while (1.9.6)
# --------------------------------------------------------------------------

DAY = 86400


@pytest.fixture
def clocked(store, monkeypatch):
    """[wall clock, the time that passed], and rows of the last ten days."""
    from smartdns_dash import resources
    from smartdns_dash import store as storemod
    now = time.time()
    clock = [now, 500.0]
    for mod in (storemod, resources):
        monkeypatch.setattr(mod.time, "time", lambda: clock[0])
        monkeypatch.setattr(mod.time, "monotonic", lambda: clock[1])
    for day in range(10):
        at = now - day * DAY
        store.audit("admin", "add", "applied", now=at)
        store.add_ping([("icmp:198.51.100.40@", int(at), b"\1\0")])
        store.add_traffic([{"ts": at, "client_ip": "198.51.100.20",
                            "sni": "a.example"}])

    def goes_on(seconds, ahead=0.0):
        """Like the status poll: prune() is asked all the time."""
        clock[0] += ahead
        for _ in range(int(seconds // 600)):
            clock[0] += 600
            clock[1] += 600
            store.prune()

    def left():
        return {t: store._query(f"SELECT COUNT(*) AS n FROM {t}")[0]["n"]
                for t in ("audit", "ping_minutes", "traffic", "sni_traffic")}
    store.begin_run()
    goes_on(1200)
    assert set(left().values()) == {10}
    return clock, goes_on, left


@pytest.mark.parametrize("wrong_for", [600, 7200, DAY - 3600])
def test_a_clock_weeks_ahead_does_not_delete_the_history(clocked, wrong_for):
    clock, goes_on, left = clocked
    goes_on(wrong_for, ahead=28 * DAY)
    assert set(left().values()) == {10}
    goes_on(2 * DAY, ahead=-28 * DAY)
    assert set(left().values()) == {10}


def test_a_restart_while_the_clock_is_ahead_deletes_nothing(clocked, store):
    clock, goes_on, left = clocked
    goes_on(3600, ahead=28 * DAY)

    def restart(off=0.0, ahead=0.0):
        from smartdns_dash.resources import ClockGuard
        store.end_run()
        clock[0] += off + ahead
        clock[1] = 50.0                         # the machine as well
        store.clock, store._last_prune = ClockGuard(), float("-inf")
        store.begin_run()
    restart(off=5)
    goes_on(3600)
    assert set(left().values()) == {10}
    restart(ahead=-28 * DAY)
    goes_on(3600)
    assert set(left().values()) == {10}
    # Jumped while it was off.
    goes_on(2 * DAY)
    restart(ahead=28 * DAY)
    goes_on(7200)
    assert set(left().values()) == {10}


def test_what_is_old_goes_again_a_day_later(clocked):
    clock, goes_on, left = clocked
    goes_on(3600, ahead=28 * DAY)
    goes_on(DAY + 3600, ahead=-28 * DAY)        # right again for a day
    assert set(left().values()) == {10}
    goes_on(6 * DAY)                            # and fourteen days are kept
    assert max(left().values()) < 10
    # A clock that stays ahead is the clock.
    goes_on(DAY + 7200, ahead=28 * DAY)
    assert left()["audit"] == 0


def test_an_hour_between_two_prunes_is_an_hour_that_passed(clocked, store):
    """After a clock that was ahead, the next one waited until that late."""
    clock, goes_on, left = clocked
    clock[0] += 28 * DAY
    store.prune(force=True)
    store.audit("admin", "add", "applied", now=clock[0] - 60 * DAY)
    clock[0] -= 28 * DAY
    store.audit("admin", "add", "applied", now=clock[0] - 60 * DAY)
    goes_on(DAY + 7200)
    assert left()["audit"] == 0


def test_the_samples_follow_the_same_guard(clocked, store, monkeypatch):
    from smartdns_dash import resources
    clock, goes_on, left = clocked
    goes_on(DAY)                        # the first day of a new history
    s = resources.Sampler(store)
    asked = []
    monkeypatch.setattr(store, "add_samples",
                        lambda rows, prune=True: asked.append(prune))
    s.sample()
    for ahead in (0, 28 * DAY):
        clock[0] += ahead
        for _ in range(5):
            clock[0] += 60
            clock[1] += 60
            s.sample()
    # A new process does not see the jump, but the store knows of it.
    store.clock.distrust()
    s = resources.Sampler(store)
    for _ in range(6):
        clock[0] += 60
        clock[1] += 60
        s.sample()
    assert asked == [True, False, False]


def test_numbers_and_lengths_of_time_in_persian_texts():
    from smartdns_dash import i18n
    assert [i18n.fa(x) for x in (12, 1.5, "2.3", "-0.5")] == [
        "۱۲", "۱٫۵", "۲٫۳", "-۰٫۵"]
    # What is no number keeps its points.
    assert [i18n.fa(x) for x in ("192.0.2.9", "1.14.1", "12:30")] == [
        "۱۹۲.۰.۲.۹", "۱.۱۴.۱", "۱۲:۳۰"]
    assert [i18n.lasted(s)["en"] for s in (
        5, 60, 300, 7200, 9000, 8059 * 60, 86400 * 30)] == [
        "1 minute", "1 minute", "5 minutes", "2 hours", "2.5 hours",
        "5.6 days", "30 days"]
    assert i18n.lasted(8059 * 60)["fa"] == "۵٫۶ روز"


def test_no_persian_text_has_a_bare_number():
    """What is counted goes through i18n.fa(): its name says so here."""
    import ast
    import pathlib

    import smartdns_dash
    root = pathlib.Path(smartdns_dash.__file__).parent
    bare = []
    for path in root.rglob("*.py"):
        if "demo" in path.parts:
            continue
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(n, ast.JoinedStr) and any(
                    isinstance(v, ast.Constant) and "\u0600" <= max(
                        str(v.value), default="") <= "\u06ff"
                    for v in n.values):
                bare += [(path.name, n.lineno, ast.unparse(v.value))
                         for v in n.values if isinstance(v, ast.FormattedValue)
                         and re.fullmatch(
                             r"len\(.*\)|n|n_\w+|\w*count|mins|hours|total|"
                             r"failed|(?!.*\bfa\().*percent.*", ast.unparse(v.value))]
    assert bare == []


def test_the_new_limits_are_read_and_checked(deployment):
    import pathlib

    from smartdns_dash import settings
    from smartdns_dash.config import ConfigError, load
    p = pathlib.Path(deployment.config)
    cfg = load(str(p))
    assert (cfg.alerts_problem_clients, cfg.alerts_problem_names,
            cfg.names_only_assigned) == (3, 2, True)
    text = p.read_text()
    for section, key, value in (("alerts", "problem_clients", "5"),
                                ("alerts", "problem_names", "0"),
                                ("names", "only_assigned", "false")):
        text = settings.set_ini(text, section, key, value)
    p.write_text(text)
    cfg = load(str(p))
    assert (cfg.alerts_problem_clients, cfg.alerts_problem_names,
            cfg.names_only_assigned) == (5, 0, False)
    p.write_text(settings.set_ini(text, "alerts", "problem_clients", "0"))
    with pytest.raises(ConfigError):
        load(str(p))
