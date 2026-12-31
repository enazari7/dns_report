"""The first screen: the three answers, the page, and what it loads."""

from __future__ import annotations

import re
import time
from pathlib import Path
from urllib.parse import urljoin

import pytest

import smartdns_dash
from smartdns_dash import alerts, health
from smartdns_dash.state import AppState
from smartdns_dash.store import BUCKET_SECONDS, Store

PACKAGE = Path(smartdns_dash.__file__).parent
RATE = {"conns": 100, "problems": 2, "rate": 0.02}


def finding(fingerprint, severity):
    return alerts.Finding(fingerprint, "kind", severity, "subject",
                          {"en": "detail", "fa": "detail"})


def connection(sni, problem, ts=None):
    return {"ts": ts or time.time(), "client_ip": "192.0.2.9", "sni": sni,
            "from_origin": 1, "to_origin": 1, "problem": problem,
            "unused": False}


# --------------------------------------------------------------------------
# healthy? working?
# --------------------------------------------------------------------------

def test_no_findings_means_server_and_proxy_are_ok():
    h = health.assess([], RATE, "sniproxy")
    assert (h["server"]["level"], h["proxy"]["level"]) == ("ok", "ok")


def test_a_proxy_with_no_connections_is_idle_not_ok():
    h = health.assess([], {"conns": 0, "problems": 0, "rate": 0.0}, "sniproxy")
    assert h["proxy"]["level"] == "idle"


@pytest.mark.parametrize("fingerprint,severity,server,proxy", [
    ("service:sniproxy:down", "critical", "ok", "bad"),
    ("traffic:problem_rate", "warning", "ok", "warn"),
    ("stale:sniproxy", "warning", "ok", "warn"),
    ("service:dnsdist:down", "critical", "bad", "ok"),
    ("dnsdist:console", "warning", "warn", "ok"),
])
def test_each_finding_counts_against_the_right_half(
        fingerprint, severity, server, proxy):
    h = health.assess([finding(fingerprint, severity)], RATE, "sniproxy")
    assert (h["server"]["level"], h["proxy"]["level"]) == (server, proxy)


@pytest.mark.parametrize("check,found,server,proxy", [
    ("exit", "tunnel", "ok", "bad"),
    ("exit", "public:198.51.100.9", "bad", "ok"),
    ("sniproxy", "origin:sniproxy", "ok", "bad"),
    ("sniproxy", "origin:sniproxy-extra", "bad", "ok"),
])
def test_a_check_counts_against_the_half_that_it_found_broken(
        check, found, server, proxy):
    f = finding(f"health:{check}", "critical")
    f.parts = [{"key": found}]
    h = health.assess([f], RATE, "sniproxy")
    assert (h["server"]["level"], h["proxy"]["level"]) == (server, proxy)


def test_every_rule_also_says_it_in_a_few_words():
    """For the strip, where a sentence would be cut off in the middle."""
    down = {"active_state": "failed", "sub_state": "failed",
            "restarts_1h": 9, "restart_times": [0.0] * 9}
    status = {
        "services": [{"unit": u, "state": s, **down} for u, s in
                     (("a", "down"), ("b", "mute"), ("c", "unmanaged"))],
        "staleness": {"stale": True, "unit": "sniproxy"},
        "dnsdist": {"problem": "refused"},
        "domains": {"error": "gone", "invalid": 2},
        "logs": [{"label": "sniproxy", "error": "gone"}],
        "identity": {"mismatch": {"en": "d", "fa": "d"}}}
    findings = alerts.evaluate(
        status, {"conns": 100, "rate": 0.5},
        {"in_sync": False, "their_name": "DNS-2"})
    findings += alerts.rule_dns_unanswered({"dnsdist": {"dns_answers": False}})
    assert len(findings) >= 12
    for f in findings:
        assert 0 < len(f.short["en"]) < 30 and f.short["fa"], f.fingerprint


def test_the_worst_finding_decides_the_level():
    h = health.assess([finding("dnsdist:console", "warning"),
                       finding("service:dnsdist:down", "critical")],
                      RATE, "sniproxy")
    assert h["server"]["level"] == "bad"
    assert len(h["server"]["findings"]) == 2


# --------------------------------------------------------------------------
# what is failing
# --------------------------------------------------------------------------

def test_failing_destinations_are_recent_and_worst_first(tmp_path):
    store = Store(str(tmp_path / "h.db"))
    old = time.time() - 4 * 3600 - BUCKET_SECONDS
    store.add_traffic(
        [connection("one.example.com", True)]
        + [connection("two.example.com", True)] * 2
        + [connection("", True)] * 3
        + [connection("fine.example.com", False)]
        + [connection("old.example.com", True, ts=old)] * 9)
    rows = store.failing_snis(minutes=15)
    store.close()
    assert [(r["sni"], r["problems"]) for r in rows] == [
        ("(none)", 3), ("two.example.com", 2), ("one.example.com", 1)]


def test_without_history_the_failures_come_from_memory(cfg):
    cfg.history_enabled = False
    cfg.overview_failing_least = 2
    state = AppState(cfg)
    state.feed.extend([connection("a.example.com", True),
                       connection("a.example.com", False),
                       connection("b.example.com", False),
                       connection("a.example.com", True, ts=time.time() - 7200),
                       {**connection("", False), "unused": True}])
    d = state.overview()
    assert d["failing"] == [{"sni": "a.example.com", "conns": 2,
                             "problems": 1, "clients": 0}]
    assert (d["proxy"]["conns"], d["proxy"]["problems"]) == (3, 1)


def test_overview_needs_a_login(anon_client):
    assert anon_client.get("/api/overview").status_code == 401


def test_a_viewer_gets_the_overview(viewer_client):
    d = viewer_client.get("/api/overview").json()
    assert {"server", "proxy", "failing", "window_minutes"} <= set(d)


# --------------------------------------------------------------------------
# the page
# --------------------------------------------------------------------------

def test_every_panel_has_exactly_one_way_in(client):
    page = client.get("/").text
    panels = re.findall(r'<section class="panel[^>]*id="tab-([\w-]+)"', page)
    tabs = re.findall(r'data-tab="([\w-]+)"', page)
    assert sorted(panels) == sorted(tabs)
    assert len(set(tabs)) == len(tabs) == 24


def test_the_menu_has_nine_places_and_old_links_still_open_a_panel(client):
    page = client.get("/").text
    nav = page[page.index("<nav>"):page.index("</nav>")]
    places = re.findall(r'class="(tab|navgrp)" data-(?:tab|group)="(\w+)"', nav)
    assert [p for _, p in places] == [
        "overview", "traffic", "domains", "investigate", "logs",
        "history", "health", "tools", "settings"]
    rows = dict(re.findall(
        r'<div class="subtabs hidden" data-group="(\w+)">(.*?)</div>', page,
        re.S))
    assert {g: re.findall(r'data-tab="([\w-]+)"', r) for g, r in rows.items()} \
        == {"traffic": ["feed", "traffic", "usage", "groups", "unusual"],
            "domains": ["allow", "missing", "peer", "backups"],
            "investigate": ["debug", "lookup"],
            "history": ["events", "audit"], "tools": ["ports", "service-logs"],
            "settings": ["settings", "users", "groupset", "pair", "alerts",
                         "systems"]}
    # A place opens its first panel; the panels keep their #names.
    for group, first in re.findall(
            r'data-group="(\w+)" data-first="(\w+)"', nav):
        assert re.findall(r'data-tab="([\w-]+)"', rows[group])[0] == first
    for name in ("feed", "allow", "peer", "audit", "ports", "service-logs"):
        assert f'id="tab-{name}"' in page
    # Logs is a place of the operator's (1.8.0), the fifth.
    assert 'data-tab="logs"' in nav and "logs.js" in page
    assert 'id="tab-logs"' in page


def test_a_viewer_has_no_page_of_users_and_tokens(viewer_client):
    page = viewer_client.get("/").text
    for name in ("tab-users", 'data-tab="users"', "tkForm", "usForm", "whForm",
                 "rfForm", "whNow"):
        assert name not in page, name
    # The other part of it is there: the names of the reference servers.
    assert 'id="tab-systems"' in page and 'id="rfList"' in page


def test_every_element_of_the_page_is_closed_where_it_should_be(
        client, viewer_client):
    """A </div> too many ends the panel early, and what follows it is shown
    in every place."""
    from html.parser import HTMLParser

    class Page(HTMLParser):
        def __init__(self):
            super().__init__()
            self.open = []

        def handle_starttag(self, tag, attrs):
            if tag not in ("br", "hr", "img", "input", "link", "meta"):
                self.open.append(tag)

        def handle_endtag(self, tag):
            assert self.open.pop() == tag, self.getpos()
    for c in (client, viewer_client):
        page = Page()
        page.feed(c.get("/").text)
        assert page.open == []


def test_no_element_id_is_repeated(client):
    ids = re.findall(r'\sid="([^"]+)"', client.get("/").text)
    assert sorted(ids) == sorted(set(ids))


def test_every_id_the_scripts_ask_for_exists(client):
    """$('x') on a missing element throws and takes the whole page with it."""
    page = client.get("/").text
    scripts = "".join(p.read_text(encoding="utf-8")
                      for p in (PACKAGE / "static").glob("*.js"))
    have = set(re.findall(r'\bid="([\w-]+)"', page + scripts))
    # and those a script makes itself (the address menu)
    have |= set(re.findall(r"\.id = '([\w-]+)'", scripts))
    wanted = set(re.findall(r"\$\('([\w-]+)'\)", scripts))
    assert len(wanted) > 50
    assert wanted - have == set()


def test_every_id_the_logs_account_page_asks_for_exists():
    """The logs account's page is the Logs place alone: the same part and
    script the operator's page includes, and nothing else of the
    dashboard."""
    page = (PACKAGE / "templates" / "activity.html").read_text(
        encoding="utf-8")
    part = (PACKAGE / "templates" / "_logs.html").read_text(encoding="utf-8")
    script = "".join((PACKAGE / "static" / name).read_text(encoding="utf-8")
                     for name in ("logs.js", "names.js"))
    have = set(re.findall(r'\bid="([\w-]+)"', page + part + script))
    wanted = set(re.findall(r"\$\('([\w-]+)'\)", script))
    assert len(wanted) > 30
    assert wanted - have == set()
    # The shared formatter, the other server, the users' names, the search box and what moves
    # first, then the Logs place: nothing of the dashboard's own.
    assert re.findall(r'src="[^"]*/static/(\w+)\.js', page) == [
        "common", "both", "names", "asked", "search", "motion", "logs"]
    assert '{% include "_head.html" %}' in page
    assert '{% include "_logs.html" %}' in page
    index = (PACKAGE / "templates" / "index.html").read_text(
        encoding="utf-8")
    assert '{% include "_logs.html" %}' in index


def test_every_link_into_logs_is_a_route_the_place_follows():
    """#logs/<what>/... from Overview, Traffic, Investigate, Health and
    History: each <what> is one logs.js follow() handles."""
    js = {p.name: p.read_text(encoding="utf-8")
          for p in (PACKAGE / "static").glob("*.js")}
    follows = set(re.findall(r"what === '(\w+)'", js["logs.js"]))
    assert follows == {"settings", "complaint", "ip", "domain", "user",
                       "q"}
    made = set()
    for name, text in js.items():
        if name == "logs.js":
            continue
        made |= set(re.findall(r"'#?logs/(\w+)/", text))
        made |= set(re.findall(r"logs(?:Href|Link)\('(\w+)'", text))
    assert made and made <= follows, made - follows
    # Every place the brief names links in.
    assert "ipCell(r.client_ip, beganAt(r))" in js["app.js"]   # Traffic
    assert "ipCell(r.client_ip, NOW)" in js["app.js"]     # blocked ports
    assert "logsLink('domain'" in js["app.js"]            # Investigate
    assert "auditAgain(a)" in js["app.js"]                # History
    assert "goto = 'logs'" in js["overview.js"]       # Overview
    assert "words.more && !READONLY" in js["health.js"]   # Health


# --------------------------------------------------------------------------
# what a page loads
# --------------------------------------------------------------------------

def test_the_font_is_local_licensed_and_allowed_by_the_csp(client):
    csp = client.get("/").headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "font-src 'self'" in csp
    assert client.get("/static/vazirmatn.woff2").content[:4] == b"wOF2"
    assert "SIL Open Font License" in client.get(
        "/static/vazirmatn-OFL.txt").text


@pytest.mark.parametrize("path", ["/", "/login", "/triage"])
def test_everything_a_page_links_to_exists_and_is_local(client, path):
    if path == "/login":
        client.cookies.clear()
    page = client.get(path).text
    links = re.findall(r'(?:src|href)="([^"#]+)"', page)
    assert len(links) >= 2
    for link in links:
        assert link.startswith("/") and not link.startswith("//"), link
        assert client.get(link).status_code == 200, link


@pytest.mark.parametrize("path", ["/", "/login", "/triage"])
def test_the_theme_is_set_before_the_page_is_painted(client, path):
    if path == "/login":
        client.cookies.clear()
    page = client.get(path).text
    assert 0 < page.index("/static/theme.js") < page.index("</head>")


def test_an_update_never_runs_old_scripts_against_the_new_page(client):
    """Versions before 1.3 sent no Cache-Control, so browsers still hold
    copies under the plain names: the version makes every name a new one."""
    page = client.get("/").text
    for name in re.findall(r'(?:src|href)="/static/([^"]+\.(?:js|css)[^"]*)"', page):
        assert name.endswith("?v=" + smartdns_dash.__version__), name
    assert client.get("/static/app.js").headers["cache-control"] == "no-cache"


def test_the_service_worker_may_cover_the_page(client):
    r = client.get("/static/sw.js")
    assert r.headers["service-worker-allowed"] == "/"
    assert "service-worker-allowed" not in client.get("/static/app.js").headers


def test_the_home_screen_app_opens_the_dashboard(client):
    manifest = client.get("/static/manifest.webmanifest").json()
    for key in ("start_url", "scope"):
        assert urljoin("/static/manifest.webmanifest", manifest[key]) == "/"


def test_no_shipped_script_or_style_names_an_external_origin():
    files = [p for p in (PACKAGE / "static").iterdir()
             if p.suffix in (".js", ".css", ".webmanifest")]
    assert len(files) == 29             # one of them of 1.20.0
    for p in files:
        body = p.read_text(encoding="utf-8").replace(
            "https://api.telegram.org", "")     # a configured notifier target
        assert "https://" not in body, p.name


def test_templates_have_no_inline_script_or_style():
    """The CSP would silently refuse them."""
    for p in (PACKAGE / "templates").iterdir():
        body = p.read_text(encoding="utf-8")
        assert not re.search(r"<script(?![^>]*\bsrc=)", body), p.name
        assert "<style" not in body, p.name
        assert not re.search(r'\s(?:style|on\w+)="', body), p.name
