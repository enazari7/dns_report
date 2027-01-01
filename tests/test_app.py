"""HTTP surface: auth, CSRF, the allow-list gate, and every read-only route."""

from __future__ import annotations

import re
import subprocess
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor

import pytest

from smartdns_dash import __version__
from smartdns_dash.sources import dnsdist

# The fixture in conftest.py replaces it in every test.
from smartdns_dash.sources.dnsdist import dig as real_dig

# --------------------------------------------------------------------------
# authentication
# --------------------------------------------------------------------------

def test_index_requires_a_session(anon_client):
    r = anon_client.get("/", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"].endswith("/login")


def test_api_requires_a_session(anon_client):
    assert anon_client.get("/api/status").status_code == 401


def test_bad_credentials_rejected(anon_client):
    r = anon_client.post("/login", data={"username": "admin",
                                         "password": "wrong"},
                         follow_redirects=False)
    assert r.headers["location"].endswith("/login?error=bad")
    assert "Invalid credentials." in anon_client.get(r.headers["location"]).text


def test_wrong_username_rejected(anon_client, deployment):
    r = anon_client.post("/login", data={"username": "root",
                                         "password": deployment.password},
                         follow_redirects=False)
    assert r.headers["location"].endswith("/login?error=bad")


def test_login_then_logout(anon_client, deployment):
    r = anon_client.post("/login", data={"username": "admin",
                                         "password": deployment.password},
                         follow_redirects=False)
    assert r.status_code == 302
    page = anon_client.get("/")
    assert page.status_code == 200
    token = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    anon_client.post("/logout", data={"csrf": token}, follow_redirects=False)
    assert anon_client.get("/", follow_redirects=False).status_code == 302


def test_logout_needs_the_csrf_token(client):
    """Else any page could sign the operator out. The refusal is recorded."""
    for form in ({}, {"csrf": "forged"}):
        r = client.post("/logout", data=form, follow_redirects=False)
        assert r.status_code == 403
        assert client.get("/", follow_redirects=False).status_code == 200
    got = client.get("/api/audit", params={"action": "logout"}).json()
    assert [(e["actor"], e["outcome"]) for e in got["entries"]] == [
        ("admin", "refused")] * 2


@pytest.mark.parametrize("query, shown", [
    ("error=bad", "Invalid credentials."),
    ("error=locked&minutes=7", "Try again in 7 minutes."),
    # Never more than the 15 minutes of the lockout, and one minute is one.
    ("error=locked&minutes=9999", "Try again in 15 minutes."),
    ("error=locked&minutes=lots", "Try again in 1 minute."),
    ("error=locked&minutes=1", "Try again in 1 minute."),
])
def test_the_login_page_says_what_went_wrong(anon_client, query, shown):
    page = anon_client.get("/login?" + query).text
    said = page.split('<div class="alert error" role="alert">')[1].split("</div>")[0]
    # In both languages, and nothing else: the page shows the browser's own.
    assert len(re.findall("<span", said)) == 2
    assert re.search(r'class="say-en"[^>]*>[^<]*' + re.escape(shown) + "</span>", said), said
    assert re.search(r'class="say-fa"[^>]*>[^<]*[\u0600-\u06ff][^<]*</span>', said), said


def test_the_login_page_shows_no_words_from_the_address(anon_client):
    for words in ("Call+203.0.113.9+for+help", "bad+", "BAD", "__class__"):
        page = anon_client.get("/login?error=" + words).text
        assert 'class="alert error"' not in page
        assert "203.0.113.9" not in page


def test_login_is_rate_limited_per_source(anon_client):
    for _ in range(4):
        anon_client.post("/login", data={"username": "admin",
                                         "password": "wrong"},
                         follow_redirects=False)
    r = anon_client.post("/login", data={"username": "admin",
                                         "password": "wrong"},
                         follow_redirects=False)
    assert "/login?error=locked&minutes=" in r.headers["location"]


def test_a_login_during_a_lockout_is_recorded(anon_client, client):
    """Once a minute for each address: the attempts during a lockout are
    as many as anybody likes."""
    for name in ["admin"] * 3 + ["hunter2-my-password"] + ["admin"] * 20:
        anon_client.post("/login", data={"username": name,
                                         "password": "wrong"})
    got = client.get("/api/audit", params={"action": "login"}).json()
    newest = [(e["actor"], e["outcome"], e["detail"])
              for e in got["entries"]]
    assert [o for _, o, _ in newest][:4] == ["refused"] + ["failed"] * 3
    assert newest[0][:2] == ("?", "refused")
    assert newest[0][2].startswith("too many failed attempts")
    assert newest[1][:2] == ("admin", "failed")
    assert "hunter2" not in str(got)


@pytest.mark.parametrize("forged", [
    "forged.signature",
    "eyJ1IjoiYWRtaW4ifQ.bm90YXNpZ25hdHVyZQ",
    "nodot",
    "",
])
def test_forged_cookie_is_rejected(anon_client, forged):
    """The session cookie is HMAC-signed; anything unsigned must not pass."""
    r = anon_client.get("/api/status",
                        headers={"Cookie": f"smartdns_dash={forged}"})
    assert r.status_code == 401


def test_a_cookie_signed_with_another_key_is_rejected(anon_client, cfg):
    from smartdns_dash import auth
    other = auth.make_token(auth.new_secret_key(), "admin", 12)
    r = anon_client.get("/api/status",
                        headers={"Cookie": f"smartdns_dash={other}"})
    assert r.status_code == 401


def test_an_expired_cookie_is_rejected(anon_client, cfg):
    from smartdns_dash import auth
    expired = auth.make_token(cfg.secret_key, "admin", -1)
    r = anon_client.get("/api/status",
                        headers={"Cookie": f"smartdns_dash={expired}"})
    assert r.status_code == 401


def test_a_session_ends_when_its_hours_are_over(cfg, monkeypatch):
    """Good to the last second, and not one longer."""
    from smartdns_dash import auth
    now = [1_800_000_000.0]
    monkeypatch.setattr(auth.time, "time", lambda: now[0])
    token = auth.make_token(cfg.secret_key, "admin", 12)
    now[0] += 12 * 3600 - 1
    assert auth.read_token(cfg.secret_key, token)["u"] == "admin"
    now[0] += 2
    assert auth.read_token(cfg.secret_key, token) is None


# --------------------------------------------------------------------------
# hardening
# --------------------------------------------------------------------------

def test_security_headers_present(client):
    h = client.get("/").headers
    assert h["x-frame-options"] == "DENY"
    assert h["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in h["content-security-policy"]


def test_csp_allows_no_external_scripts(client):
    """The box may have no outbound HTTP at all, and a dashboard that needs a
    CDN to render is useless there."""
    csp = client.get("/").headers["content-security-policy"]
    assert "script-src 'self'" in csp
    page = client.get("/").text
    assert "http://" not in page.replace("http://127.0.0.1", "")
    assert "cdn" not in page.lower()


@pytest.mark.parametrize("path,body", [
    ("/api/domains/preview", {"action": "add", "domain": "a.example.com"}),
    ("/api/watch", {"client_ip": "1.2.3.4"}),
    ("/api/peer/paste", {"text": "a.com"}),
    ("/api/portwatch", {"action": "start"}),
    ("/api/backups/restore", {"name": "x", "confirm": "RESTORE"}),
])
def test_state_changing_routes_need_csrf(client, path, body):
    assert client.post(path, json=body).status_code == 403


@pytest.mark.parametrize("path, action", [
    ("/api/domains/preview", "domains/preview"),
    ("/api/domains/apply", "domains/apply"),
    ("/api/domains/apply-both", "domains/apply-both"),
    ("/api/backups/restore", "restore"),
    ("/api/watch", "watch"),
    ("/api/peer/paste", "peer/paste"),
    ("/api/portwatch", "portwatch"),
    ("/api/health/run", "health-check"),
    ("/api/events/ack", "ack-event"),
    ("/api/probe", "probe"),
])
def test_a_refused_csrf_token_is_recorded(client, path, action):
    for given in ({}, {"X-CSRF-Token": "forged"}):
        assert client.post(path, json={}, headers=given).status_code == 403
    got = client.get("/api/audit", params={"action": action}).json()
    assert [(e["actor"], e["outcome"], e["detail"]) for e in got["entries"]
            ] == [("admin", "refused", "bad or missing CSRF token")] * 2


def test_backup_path_traversal_blocked(client):
    for name in ["../../etc/passwd", "/etc/passwd", ".hidden"]:
        r = client.get("/api/backups/diff", params={"name": name})
        assert r.status_code in (400, 404), name


def test_unknown_log_is_404(client):
    assert client.get("/api/logs/etc-passwd").status_code == 404


def test_watch_rejects_non_addresses(client):
    r = client.post("/api/watch", json={"client_ip": "not-an-ip"},
                    headers=client.h)
    assert r.status_code == 400


# --------------------------------------------------------------------------
# read-only routes
# --------------------------------------------------------------------------

# The keys the page reads, and something true of this deployment.
@pytest.mark.parametrize("path, keys, true", [
    ("/api/status", "ts server domains services staleness trial",
     lambda d, dep: d["server"]["port"] == 19443
     and d["domains"]["count"] == 6),
    ("/api/feed", "rows seq total",
     lambda d, dep: [r["sni"] for r in d["rows"]] == ["sg.msdkfaas.com", ""]
     and d["total"] == 2),
    ("/api/clients", "clients",
     lambda d, dep: [(c["client_ip"], c["count"], c["problems"])
                     for c in d["clients"]] == [("198.51.100.20", 2, 1)]),
    ("/api/domains", "path error entries duplicates invalid redundant",
     lambda d, dep: d["path"] == str(dep.domains) and len(d["entries"]) == 6),
    ("/api/backups", "dir backups",
     lambda d, dep: d == {"dir": str(dep.backups), "backups": []}),
    ("/api/changes", "changes", lambda d, dep: d == {"changes": []}),
    ("/api/portwatch", "running rows error available config_enabled",
     lambda d, dep: d["running"] is False and d["rows"] == []),
    ("/api/peer/probe", "enabled reachable message paste_hint",
     lambda d, dep: not d["enabled"] and "paste" in d["message"]["en"]),
    ("/api/watch", "client_ip cache",
     lambda d, dep: d == {"client_ip": None, "cache": None}),
    ("/api/doctor", "port dns_stack listeners paths tools console_key",
     lambda d, dep: d["port"]["port"] == 19443
     and str(dep.domains) in [p["path"] for p in d["paths"]]),
])
def test_read_routes_answer_with_what_the_page_reads(
        client, deployment, path, keys, true):
    r = client.get(path)
    assert r.status_code == 200, r.text
    got = r.json()
    assert set(keys.split()) <= got.keys()
    assert true(got, deployment), got


def test_healthz_needs_no_auth(cfg, client_from):
    """How it can be reached, and nothing about the server: that only for
    this machine, where the installer and the updater ask."""
    with client_from(cfg, "127.0.0.1") as c:
        assert c.get("/healthz").json() == {
            "status": "ok", "listen": "127.0.0.1", "port": cfg.port,
            "scheme": "http", "proxy_trusted": False,
            "version": __version__}


@pytest.mark.parametrize("header", [
    "X-Forwarded-For", "X-Real-IP", "Forwarded", "Via"])
def test_healthz_tells_nobody_behind_a_proxy_which_version_runs(
        cfg, client_from, header):
    """nginx on this machine that the dashboard was not told about."""
    with client_from(cfg, "127.0.0.1") as c:
        got = c.get("/healthz", headers={header: "198.51.100.7"}).json()
        assert got["status"] == "ok" and "version" not in got


def test_healthz_tells_others_only_that_it_is_up(cfg, client_from):
    with client_from(cfg, "198.51.100.7") as c:
        assert c.get("/healthz").json() == {"status": "ok"}
        c.post("/login", data={"username": "admin",
                               "password": "correct horse battery staple"})
        got = c.get("/healthz").json()
        assert got["port"] == cfg.port and "version" not in got


def test_feed_parsed_the_seed_log(client):
    rows = client.get("/api/feed").json()["rows"]
    snis = {r["sni"] for r in rows}
    assert "sg.msdkfaas.com" in snis
    assert any(r["problem"] for r in rows)      # the NONE/empty-SNI line


def test_feed_filters(client):
    assert client.get("/api/feed",
                      params={"client_ip": "9.9.9.9"}).json()["rows"] == []
    only = client.get("/api/feed", params={"problems_only": True}).json()["rows"]
    assert only and all(r["problem"] for r in only)


def test_clients_list_is_derived_from_the_feed(client):
    ips = [c["client_ip"] for c in client.get("/api/clients").json()["clients"]]
    assert "198.51.100.20" in ips


def test_domains_route_reports_issues(client):
    d = client.get("/api/domains").json()
    assert [e["suffix"] for e in d["entries"]][:2] == \
        ["sg.msdkfaas.com", "west-tdm.codmwest.com"]
    assert d["redundant"] == [["west-tdm.codmwest.com", "codmwest.com"]]


def test_client_view_combines_both_sides(client):
    d = client.get("/api/client/198.51.100.20").json()
    assert len(d["proxy_rows"]) == 2
    assert "grepq" in d
    # bilingual hint about the MikroTik Permited list
    assert "en" in d["permitted_hint"] and "fa" in d["permitted_hint"]


# --------------------------------------------------------------------------
# identity resolution
# --------------------------------------------------------------------------

def test_spoof_target_read_from_the_dnsdist_config(client):
    """Nothing is hard-coded: the address listed domains resolve to is read
    back out of the generated config, so a clone needs no edit."""
    srv = client.get("/api/status").json()["server"]
    assert srv["spoof_ip"] == "203.0.113.7"
    assert "dnsdist.conf" in srv["spoof_source"]


def test_changing_the_generated_config_changes_the_spoof_target(deployment):
    from smartdns_dash.config import load
    deployment.dnsdist_conf.write_text(
        deployment.dnsdist_conf.read_text().replace("203.0.113.7",
                                                    "198.51.100.9"))
    assert load(deployment.config).spoof_ip == "198.51.100.9"


def test_name_falls_back_to_hostname(cfg):
    import socket
    assert cfg.display_name == socket.gethostname()


# --------------------------------------------------------------------------
# lookup
# --------------------------------------------------------------------------

def test_lookup_explains_a_matching_suffix(client):
    d = client.get("/api/lookup",
                   params={"name": "west-tdm.codmwest.com"}).json()
    assert d["is_proxied"] is True
    assert d["matched_suffix"] == "west-tdm.codmwest.com"
    assert "en" in d["verdict"] and "fa" in d["verdict"]
    assert d["spoof_ip"] == "203.0.113.7"


def test_lookup_on_an_unlisted_name(client):
    d = client.get("/api/lookup",
                   params={"name": "totally.unlisted.example.org"}).json()
    assert d["is_proxied"] is False
    assert d["matched_suffix"] is None


def test_lookup_reports_covering_suffixes(client):
    d = client.get("/api/lookup", params={"name": "x.codmwest.com"}).json()
    assert d["matched_suffix"] == "codmwest.com"
    assert "codmwest.com" in d["covering_candidates"]


@pytest.mark.parametrize("name", ["", "example", "a b.com", "-a.example.com",
                                  "http://a.com/", "a..com"])
def test_lookup_takes_host_names_only(client, name):
    assert client.get("/api/lookup", params={"name": name}).status_code == 400


def test_dig_is_never_run_for_anything_but_a_host_name(monkeypatch):
    ran = []
    monkeypatch.setattr(dnsdist.shutil, "which", lambda name: name)
    monkeypatch.setattr(
        dnsdist.subprocess, "run",
        lambda cmd, **kw: ran.append(cmd)
        or subprocess.CompletedProcess(cmd, 0, "192.0.2.1\n", ""))
    assert real_dig("-a.example.com", "127.0.0.1")["error"]
    assert ran == []
    assert real_dig("a.example.com", "127.0.0.1")["answers"] == ["192.0.2.1"]
    assert ran[0][-4:] == ["-q", "a.example.com", "-t", "A"]


def test_only_an_operator_may_choose_the_lookup_resolver(
        client, viewer_client):
    """A viewer may name the one that is asked anyway, and no other."""
    ask = {"name": "a.example.com", "resolver": "192.0.2.53"}
    assert viewer_client.get("/api/lookup", params=ask).status_code == 403
    assert client.get("/api/lookup", params=ask).status_code == 200
    own = client.get("/api/lookup",
                     params={"name": "a.example.com"}).json()["resolver"]
    for resolver, status in (("", 200), (own, 200), ("192.0.2.54", 403)):
        assert viewer_client.get("/api/lookup", params={
            "name": "a.example.com",
            "resolver": resolver}).status_code == status


def test_lookup_rejects_a_non_ip_resolver(client):
    r = client.get("/api/lookup", params={"name": "a.com",
                                          "resolver": "not-an-ip"})
    assert r.status_code == 400


# --------------------------------------------------------------------------
# guarded write path over HTTP
# --------------------------------------------------------------------------

def test_preview_refuses_a_covered_domain(client):
    d = client.post("/api/domains/preview",
                    json={"action": "add", "domain": "sub.codmwest.com"},
                    headers=client.h).json()
    assert d["ok"] is False
    assert d["blockers"][0]["fa"]


def test_preview_warns_on_a_bare_root(client):
    d = client.post("/api/domains/preview",
                    json={"action": "add", "domain": "newgame.net"},
                    headers=client.h).json()
    assert d["ok"] is True
    assert len(d["warnings"]) >= 2


def test_apply_requires_the_typed_domain(client, deployment):
    before = deployment.domains.read_text()
    p = client.post("/api/domains/preview",
                    json={"action": "add", "domain": "dl.newgame.net"},
                    headers=client.h).json()
    bad = client.post("/api/domains/apply",
                      json={"token": p["token"], "confirm": "wrong"},
                      headers=client.h)
    assert bad.status_code == 400
    assert "dl.newgame.net" in bad.json()["detail"]["en"]
    assert deployment.domains.read_text() == before
    # a typo must not burn the plan
    good = client.post("/api/domains/apply",
                       json={"token": p["token"],
                             "confirm": "dl.newgame.net"},
                       headers=client.h)
    assert good.status_code == 200 and good.json()["ok"] is True
    assert "\ndl.newgame.net  # added" in deployment.domains.read_text()


def test_apply_with_an_unknown_token_is_refused(client):
    r = client.post("/api/domains/apply",
                    json={"token": "nope", "confirm": "a.com"},
                    headers=client.h)
    assert r.status_code == 400


def test_applied_change_appears_in_the_history(client, deployment):
    p = client.post("/api/domains/preview",
                    json={"action": "add", "domain": "dl.newgame.net",
                          "comment": "from a test"},
                    headers=client.h).json()
    client.post("/api/domains/apply",
                json={"token": p["token"], "confirm": "dl.newgame.net"},
                headers=client.h)
    changes = client.get("/api/changes").json()["changes"]
    assert changes[0]["target"] == "dl.newgame.net"
    assert "from a test" in deployment.domains.read_text()


def test_preview_rejects_an_unknown_action(client):
    r = client.post("/api/domains/preview",
                    json={"action": "delete", "domain": "a.com"},
                    headers=client.h)
    assert r.status_code == 400


# --------------------------------------------------------------------------
# peer diff
# --------------------------------------------------------------------------

def test_peer_probe_when_disabled(client):
    d = client.get("/api/peer/probe").json()
    assert d["enabled"] is False
    assert "fa" in d["message"]


def test_paste_mode_diff(client):
    d = client.post("/api/peer/paste",
                    json={"text": "codmwest.com\nzz.example.com # note\n"},
                    headers=client.h).json()
    assert d["in_sync"] is False
    assert d["only_theirs"] == ["zz.example.com"]
    assert "sg.msdkfaas.com" in d["only_mine"]
    assert "fa" in d["message"]


def test_paste_mode_in_sync(client, deployment):
    same = deployment.domains.read_text()
    d = client.post("/api/peer/paste", json={"text": same},
                    headers=client.h).json()
    assert d["in_sync"] is True


def test_paste_rejects_an_implausible_payload(client):
    r = client.post("/api/peer/paste", json={"text": "x" * 2_000_001},
                    headers=client.h)
    assert r.status_code == 400


def test_ssh_diff_unavailable_when_peer_disabled(client):
    assert client.get("/api/peer/diff").status_code == 400


# --------------------------------------------------------------------------
# port watcher is opt-in
# --------------------------------------------------------------------------

def test_portwatch_cannot_be_started_when_disabled(client):
    r = client.post("/api/portwatch", json={"action": "start"},
                    headers=client.h)
    assert r.status_code == 403


def test_portwatch_status_readable_when_disabled(client):
    d = client.get("/api/portwatch").json()
    assert d["running"] is False
    assert d["config_enabled"] is False


# --------------------------------------------------------------------------
# i18n
# --------------------------------------------------------------------------

def test_page_carries_both_language_options(client):
    page = client.get("/").text
    assert 'data-lang="en"' in page
    assert 'data-lang="fa"' in page


def test_login_page_renders_in_persian(cfg, anon_client):
    cfg.language = "fa"
    page = anon_client.get("/login").text
    assert "رمز عبور" in page
    assert 'dir="rtl"' in page


def test_generated_messages_are_bilingual(client):
    st = client.get("/api/status").json()
    assert set(st["staleness"]["message"]) >= {"en", "fa"}


# --------------------------------------------------------------------------
# sessions and logins
# --------------------------------------------------------------------------

def _status_with(cookies, config: str) -> int:
    """What a browser with these cookies gets from a dashboard started with
    `config`."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    from smartdns_dash.config import load
    with TestClient(create_app(load(config)), cookies=dict(cookies)) as c:
        return c.get("/api/status").status_code


def test_a_new_password_ends_the_sessions_of_the_old_one(
        client, viewer_client, deployment, tmp_path):
    from smartdns_dash.__main__ import main
    assert _status_with(client.cookies, deployment.config) == 200
    pw = tmp_path / "pw"
    pw.write_text("another long password\n")
    assert main(["-c", deployment.config, "reconfigure",
                 "--password-file", str(pw)]) == 0
    assert _status_with(client.cookies, deployment.config) == 401
    # The read-only account kept its password, so its sessions go on.
    assert _status_with(viewer_client.cookies, deployment.config) == 200


def test_removing_the_read_only_account_ends_its_sessions(
        viewer_client, deployment):
    with open(deployment.config) as fh:
        text = fh.read()
    with open(deployment.config, "w") as fh:
        fh.write(text.replace("viewer_username = viewer", "viewer_username ="))
    assert _status_with(viewer_client.cookies, deployment.config) == 401


@pytest.mark.parametrize("name, recorded", [
    ("admin", "admin"), ("viewer", "viewer"), ("hunter2-my-password", "?")])
def test_every_failed_login_costs_one_check_and_is_audited(
        client, monkeypatch, name, recorded):
    checked = []
    monkeypatch.setattr("smartdns_dash.auth.verify_password",
                        lambda *a: checked.append(a) or False)
    client.post("/login", data={"username": name, "password": "guess-1234"})
    assert len(checked) == 1
    got = client.get("/api/audit", params={"action": "login"})
    newest = got.json()["entries"][0]
    assert (newest["actor"], newest["outcome"]) == (recorded, "failed")
    assert "guess-1234" not in got.text and "hunter2" not in got.text


def test_the_operators_password_does_not_fit_another_name(
        anon_client, deployment):
    for name in ("viewer", "nobody"):
        anon_client.post("/login", data={"username": name,
                                         "password": deployment.password})
        assert anon_client.get("/api/status").status_code == 401, name


def test_two_dashboards_in_one_browser_keep_both_logins(
        client, deployment, tmp_path):
    """Two SSH tunnels are the same host to a browser: cookies ignore ports."""
    from fastapi.testclient import TestClient

    from smartdns_dash import auth
    from smartdns_dash.app import create_app
    from smartdns_dash.config import load
    with open(deployment.config) as fh:
        text = fh.read()
    other = tmp_path / "other.ini"
    other.write_text(text.replace(load(deployment.config).secret_key,
                                  auth.new_secret_key()))
    with TestClient(create_app(load(str(other)))) as second:
        second.post("/login", data={"username": "admin",
                                    "password": deployment.password})
        browser = {**client.cookies, **second.cookies}
    assert _status_with(browser, str(other)) == 200
    assert _status_with(browser, deployment.config) == 200


# --------------------------------------------------------------------------
# backups
# --------------------------------------------------------------------------

def test_only_a_backup_of_the_allow_list_can_be_read_or_restored(
        client, deployment):
    (deployment.backups / "domains.txt.20260101-000000").write_text("a.com\n")
    (deployment.backups / "something-else.conf").write_text("other-content\n")
    listed = [b["name"] for b in client.get("/api/backups").json()["backups"]]
    assert listed == ["domains.txt.20260101-000000"]

    r = client.get("/api/backups/diff", params={"name": listed[0]})
    assert r.status_code == 200 and "-a.com" in r.text
    r = client.get("/api/backups/diff", params={"name": "something-else.conf"})
    assert r.status_code == 404 and "other-content" not in r.text
    before = deployment.domains.read_text()
    r = client.post("/api/backups/restore/preview", headers=client.h,
                    json={"name": "something-else.conf"})
    assert r.status_code == 404 and "other-content" not in r.text
    assert deployment.domains.read_text() == before


# --------------------------------------------------------------------------
# nothing slow on the event loop
# --------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "/api/groups", "/api/domains", "/api/registry", "/api/traffic",
    "/api/history", "/api/events", "/api/audit"])
def test_a_route_that_reads_a_lot_does_not_hold_up_the_others(
        client, monkeypatch, path):
    import asyncio

    from smartdns_dash.sources import domains as dom
    from smartdns_dash.store import Store
    on_the_loop = []

    def watch(owner, name):
        real = getattr(owner, name)

        def spy(*a, **kw):
            try:
                asyncio.get_running_loop()
                on_the_loop.append(name)
            except RuntimeError:
                pass
            return real(*a, **kw)
        monkeypatch.setattr(owner, name, spy)

    watch(dom, "parse")
    watch(Store, "_query")
    assert client.get(path).status_code == 200
    assert on_the_loop == []


# --------------------------------------------------------------------------
# watching a client
# --------------------------------------------------------------------------

def _watch(c, ip):
    return c.post("/api/watch", json={"client_ip": ip}, headers=c.h).json()


def test_two_users_watch_their_own_client(client, cfg):
    from fastapi.testclient import TestClient
    with TestClient(client.app) as second:
        second.post("/login", data={"username": "viewer",
                                    "password": "read only account password"})
        second.h = {"X-CSRF-Token": second.get("/").text.split(
            'data-csrf="')[1].split('"')[0]}
        _watch(client, "198.51.100.20")
        _watch(second, "198.51.100.21")
        assert client.get("/api/watch").json()["client_ip"] == "198.51.100.20"
        assert second.get("/api/watch").json()["client_ip"] == "198.51.100.21"
        _watch(second, "")
        assert client.get("/api/watch").json()["client_ip"] == "198.51.100.20"
        assert second.get("/api/watch").json()["client_ip"] is None


def test_a_watch_ends_when_the_page_is_closed(client, monkeypatch):
    from smartdns_dash import state as statemod
    now = [1000.0]
    monkeypatch.setattr(statemod, "time", types.SimpleNamespace(
        time=time.time, monotonic=lambda: now[0]))
    _watch(client, "198.51.100.20")
    now[0] += 3600
    assert client.get("/api/watch").json()["client_ip"] is None
    assert client.get("/api/status").status_code == 200


def test_an_open_page_keeps_its_watch_and_a_reload_does_not_lose_it(
        monkeypatch):
    from smartdns_dash import state as statemod
    now = [1000.0]
    monkeypatch.setattr(statemod, "time", types.SimpleNamespace(
        time=time.time, monotonic=lambda: now[0]))
    w = statemod.Watches()
    w.connected("s1")
    w.set("s1", "198.51.100.20")
    now[0] += 3600
    assert w.clients() == ["198.51.100.20"]
    w.disconnected("s1")
    now[0] += w.GRACE_S - 1
    assert w.of("s1") == "198.51.100.20"
    w.connected("s1")                           # the reload
    now[0] += 3600
    assert w.of("s1") == "198.51.100.20"
    w.disconnected("s1")
    now[0] += w.GRACE_S
    assert w.clients() == []


# --------------------------------------------------------------------------
# the dnsdist console
# --------------------------------------------------------------------------

@pytest.fixture
def fake_dnsdist(tmp_path, monkeypatch):
    """A `dnsdist` that notes its arguments and the config it was given."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    prog = bindir / "dnsdist"
    prog.write_text("#!/bin/sh\n"
                    f'echo "$@" > {tmp_path}/args\n'
                    'while [ $# -gt 1 ]; do\n'
                    f'  [ "$1" = -C ] && cat "$2" > {tmp_path}/conf\n'
                    '  shift\ndone\necho answered\n')
    prog.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    return tmp_path


def test_the_console_client_gets_its_key_through_its_config(fake_dnsdist):
    key = "abc123+key/with=chars"
    c = dnsdist.DnsdistConsole("127.0.0.1:5199", lambda: key)
    assert c.run("showVersion()") == "answered\n"
    args = (fake_dnsdist / "args").read_text()
    assert key not in args and "showVersion()" in args
    assert (fake_dnsdist / "conf").read_text() == f'setKey("{key}")\n'


def test_a_console_key_that_is_not_base64_is_refused_and_not_shown(
        fake_dnsdist):
    c = dnsdist.DnsdistConsole("127.0.0.1:5199", lambda: 'x")os.exit(')
    with pytest.raises(dnsdist.DnsdistError) as e:
        c.run("showVersion()")
    assert "Base64" in str(e.value) and "os.exit" not in str(e.value)
    assert not (fake_dnsdist / "args").exists()


# --------------------------------------------------------------------------
# hardening of the HTTP layer (1.9.1)
# --------------------------------------------------------------------------

def _store(c):
    """The store behind a TestClient, also through a wrapper of the app."""
    app = c.app
    while not hasattr(app, "state"):
        app = app.app
    return app.state.dash.store


def test_the_read_only_account_sees_nothing_of_what_was_looked_up(
        client, viewer_client):
    st = _store(client)
    for who, action in (("admin", "logs:search"), ("logs", "logs:export"),
                        ("admin", "logs:download"), ("logs", "logs:now")):
        st.audit(who, action, "applied", "ip ip=198.51.100.23 domain=*",
                 actor_ip="127.0.0.1", detail="search ip=198.51.100.23")
    st.audit("admin", "add", "applied", "example.org", actor_ip="127.0.0.1")
    for params in ({}, {"action": "logs:search"}, {"who": "logs"},
                   {"limit": 1}):
        got = viewer_client.get("/api/audit", params=params).json()
        assert not [e for e in got["entries"]
                    if e["action"].startswith("logs:")], params
        assert "198.51.100.23" not in str(got), params
    # Left out before the limit is counted, not after.
    one = viewer_client.get("/api/audit", params={"limit": 1}).json()
    assert [e["target"] for e in one["entries"]] == ["example.org"]
    # The operator sees every one of them.
    seen = {e["action"] for e in client.get("/api/audit").json()["entries"]}
    assert {"logs:search", "logs:export", "logs:download",
            "logs:now"} <= seen


class _Counting:
    """ASGI wrapper: how many bytes of the body the app has read."""

    def __init__(self, app):
        self.app, self.read = app, 0

    async def __call__(self, scope, receive, send):
        async def counted():
            m = await receive()
            self.read += len(m.get("body") or b"")
            return m
        await self.app(scope, counted, send)


def test_a_sign_in_form_over_its_size_is_refused_before_it_is_read(cfg):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    app = _Counting(create_app(cfg))
    with TestClient(app) as c:
        body = b"username=admin&password=" + b"x" * (1 << 20)
        r = c.post("/login", content=body, follow_redirects=False, headers={
            "content-type": "application/x-www-form-urlencoded"})
        assert r.status_code == 413, r.text
        assert app.read == 0
        assert "set-cookie" not in r.headers
        assert r.json()["detail"]["fa"]
        # One of a usual size is read and answered as always.
        r = c.post("/login", data={"username": "admin", "password": "no"},
                   follow_redirects=False)
        assert r.status_code == 302 and "error=bad" in r.headers["location"]


def test_a_body_without_a_length_is_counted_as_it_arrives(cfg):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    with TestClient(create_app(cfg)) as c:
        def chunks(n):
            for _ in range(n):
                yield b"x" * 1024
        form = {"content-type": "application/x-www-form-urlencoded"}
        r = c.post("/login", content=chunks(64), headers=form,
                   follow_redirects=False)
        assert r.status_code == 413, r.text
        r = c.post("/login", content=chunks(2), headers=form,
                   follow_redirects=False)
        assert r.status_code == 302


def test_a_streamed_body_is_not_read_past_its_limit():
    import asyncio

    from smartdns_dash.bodylimit import BodyLimit

    pulled, sent = [], []

    async def app(scope, receive, send):
        while True:                     # reads all that comes
            m = await receive()
            if not m.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200,
                    "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def receive():
        pulled.append(1)
        return {"type": "http.request", "body": b"x" * 1024,
                "more_body": len(pulled) < 100000}

    async def send(m):
        sent.append(m)

    asyncio.run(BodyLimit(app, default=16 * 1024)(
        {"type": "http", "path": "/api/x", "headers": []}, receive, send))
    assert sent[0]["status"] == 413
    assert len(pulled) == 17


def test_the_largest_paste_of_another_list_still_fits(client):
    text = ("ä.example.com\n" * 150000)[:2_000_000]
    r = client.post("/api/peer/paste", headers=client.h,
                    json={"text": text})
    assert r.status_code == 200, r.text[:200]


def test_a_password_too_long_to_be_one_is_not_hashed(monkeypatch):
    from smartdns_dash import auth
    stored = auth.hash_password("x" * auth.MAX_PASSWORD)
    assert auth.verify_password("x" * auth.MAX_PASSWORD, stored)

    def slow(*a, **k):
        raise AssertionError("scrypt ran")
    monkeypatch.setattr(auth.hashlib, "scrypt", slow)
    assert auth.verify_password("x" * (auth.MAX_PASSWORD + 1), stored) is False


def test_signed_requests_elsewhere_write_one_row_a_minute(deployment,
                                                          client_from):
    import pathlib

    from smartdns_dash import settings
    from smartdns_dash.config import load
    p = pathlib.Path(deployment.config)
    p.write_text(settings.set_ini(p.read_text(), "server", "allow_ips",
                                  "192.0.2.10, 127.0.0.1"))
    cfg = load(str(p))
    for addr, rows in (("203.0.113.45", 0), ("192.0.2.10", 1)):
        with client_from(cfg, addr) as c:
            before = len(_store(c).audit_log(limit=1000))
            for i in range(50):
                r = c.get(f"/x{i}", headers={"X-Peer-Key": "x"})
                assert r.status_code == 403
            assert len(_store(c).audit_log(limit=1000)) - before == rows, addr


def test_a_try_of_the_logs_account_to_change_something_is_written_down(
        deployment, cfg):
    import pathlib

    from fastapi.testclient import TestClient

    from smartdns_dash import auth, settings
    from smartdns_dash.app import create_app
    from smartdns_dash.config import load
    p = pathlib.Path(deployment.config)
    text = p.read_text()
    for k, v in (("logs_username", "logs"), ("logs_password_hash",
                                              auth.hash_password("logs pw 1"))):
        text = settings.set_ini(text, "auth", k, v)
    p.write_text(text)
    with TestClient(create_app(load(str(p)))) as c:
        c.post("/login", data={"username": "logs", "password": "logs pw 1"})
        csrf = re.search(r'data-csrf="([^"]+)"', c.get("/").text).group(1)
        for path in ("/api/domains/preview", "/api/settings/peer/unpair",
                     "/api/events/ack"):
            r = c.post(path, headers={"X-CSRF-Token": csrf}, json={})
            assert r.status_code == 403, path
        assert c.get("/api/status").status_code == 403
        rows = [(e["actor"], e["action"], e["outcome"], e["detail"])
                for e in _store(c).audit_log(limit=50)
                if e["action"] != "login"]
    assert rows == [("logs", a, "refused", "logs account") for a in (
        "events/ack", "settings/peer/unpair", "domains/preview")]


def test_a_lockout_says_the_minutes_it_lasts_rounded_up(anon_client,
                                                         monkeypatch):
    """15 minutes left is 15, not 16; a minute is one minute."""
    from smartdns_dash import auth
    for wait, minutes in ((900.0, 15), (60.0, 1), (61.0, 2), (0.5, 1)):
        monkeypatch.setattr(auth.LoginThrottle, "locked_for",
                            lambda self, ip, *more, w=wait, **kw: w)
        r = anon_client.post("/login", data={"username": "admin",
                                             "password": "x"},
                             follow_redirects=False)
        assert r.headers["location"].endswith(f"&minutes={minutes}"), wait


def test_a_refused_csrf_token_is_explained_in_both_languages(client):
    r = client.post("/api/health/run", json={}, headers={"X-CSRF-Token": "x"})
    assert r.status_code == 403
    said = r.json()["detail"]
    assert "Reload the page" in said["en"]
    assert said["fa"] and "CSRF" not in said["fa"]


def test_the_triage_page_says_yes_or_no_in_its_language(cfg, anon_client):
    cfg.language = "fa"
    page = anon_client.get("/triage").text
    dns = page.split("پرسش DNS دیده شد")[1].split("</dd>")[0]
    assert ("بله" in dns or "نه" in dns) and "no" not in dns.lower()


def test_fixed_messages_of_the_server_are_in_both_languages(tmp_path):
    """Said by this server, so translated: not one English text for both."""
    from smartdns_dash import probe
    from smartdns_dash.sources import domains
    lst = tmp_path / "domains.txt"
    lst.write_text("example.net\n", encoding="utf-8")
    said = [probe.probe("not-a-host-name")["verdict"],
            *domains.build_group_plan(str(lst), "x", "explode").blockers]
    for m in said:
        assert m["fa"] and m["fa"] != m["en"], m


# --------------------------------------------------------------------------
# a dig without an answer (1.9.6)
# --------------------------------------------------------------------------

def test_what_dig_complains_about_is_no_answer(monkeypatch):
    out = [(";; communications error to 192.0.2.53#53: timed out\n"
            ";; no servers could be reached\n", 9), ("192.0.2.1\n", 0),
           (subprocess.TimeoutExpired("dig", 4), 0),
           (OSError(11, "Try again"), 0)]

    def run(cmd, **kw):
        said, rc = out.pop(0)
        if isinstance(said, Exception):
            raise said
        return subprocess.CompletedProcess(cmd, rc, said, "")
    monkeypatch.setattr(dnsdist.shutil, "which", lambda name: name)
    monkeypatch.setattr(dnsdist.subprocess, "run", run)
    got = real_dig("a.example.com", "192.0.2.53")
    assert got["answers"] == []
    assert got["error"]["en"].startswith("communications error to")
    assert real_dig("a.example.com", "192.0.2.53") == {
        "error": None, "answers": ["192.0.2.1"], "qtype": "A",
        "server": "192.0.2.53"}
    late = real_dig("a.example.com", "192.0.2.53")["error"]
    assert late["en"] == "dig timed out" and late["fa"] != late["en"]
    busy = real_dig("a.example.com", "192.0.2.53")["error"]
    assert "could not be started" in busy["en"] and "اجرا نشد" in busy["fa"]


def test_a_lookup_without_an_answer_does_not_say_where_the_name_goes(
        client, stub_dig, monkeypatch):
    ask = {"name": "sg.msdkfaas.com"}
    nothing = client.get("/api/lookup", params=ask).json()
    assert nothing["is_proxied"] and nothing["spoofed_now"] is False
    assert nothing["warnings"]                  # an answer, and an empty one

    late = {"error": {"en": "dig timed out", "fa": "x"}, "answers": [],
            "qtype": "A", "server": "x"}
    monkeypatch.setattr(dnsdist, "dig", lambda *a, **kw: dict(late))
    ask = {"name": "x.sg.msdkfaas.com"}
    got = client.get("/api/lookup", params=ask).json()
    assert got["is_proxied"] and got["spoofed_now"] is None
    # Said as what it is, and not as a config that was not applied.
    said, = got["warnings"]
    assert "own DNS did not answer" in said["en"]
    assert "dig timed out" in said["en"] and "x" in said["fa"]
    assert got["dig"]["A"]["error"]["en"] == "dig timed out"
    said, = client.get("/api/lookup", params={
        **ask, "resolver": "192.0.2.53"}).json()["warnings"]
    assert said["en"].startswith("The resolver did not answer")


# --------------------------------------------------------------------------
# 1.20.1: what is dear
# --------------------------------------------------------------------------

def test_a_long_word_is_looked_through_once():
    from smartdns_dash import viewer
    began = time.process_time()
    viewer._AROUND.sub("x", "a" * 200_000)
    assert time.process_time() - began < 1
    assert viewer._AROUND.sub("x", "root@\ue000:22 and [\ue000]") == (
        "x and x")


def test_only_a_list_may_be_long(client):
    big = "x" * (2 * 1024 * 1024)
    assert client.post("/api/probe", headers=client.h,
                       json={"domain": big}).status_code == 413
    # And it may not be made of millions of little pieces.
    raw = b'{"text":"a.example","x":[' + b"{}," * 1_000_000 + b"1]}"
    assert client.post("/api/peer/paste", content=raw,
                       headers=client.h).status_code == 413


def test_who_waits_for_a_dead_resolver_keeps_nobody_else_waiting(
        client, monkeypatch):
    from smartdns_dash.sources import dnsdist as dd
    free = threading.Event()

    def dig(name, server, qtype="A", timeout=4.0):
        free.wait(20)
        return {"error": {"en": "timed out", "fa": "x"}, "server": server,
                "qtype": qtype, "answers": []}
    monkeypatch.setattr(dd, "dig", dig)

    def ask(n):
        return client.get(f"/api/lookup?name=n{n}.example.com").status_code
    with ThreadPoolExecutor(5) as ex:
        jobs = [ex.submit(ask, n) for n in range(5)]
        until = time.monotonic() + 10
        while sum(j.done() for j in jobs) < 2 and time.monotonic() < until:
            time.sleep(0.02)
        early = [j.result() for j in jobs if j.done()]
        free.set()
        codes = [j.result() for j in jobs]
    assert early == [429, 429]
    assert sorted(codes) == [200, 200, 200, 429, 429]
    assert ask(9) == 200                # and they are given back
