"""The first screen: the three answers, the two designs, and what they load."""

from __future__ import annotations

import re
import time
from pathlib import Path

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
            "from_origin": 1, "to_origin": 1, "problem": problem}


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
    state = AppState(cfg)
    state.feed.extend([connection("a.example.com", True),
                       connection("a.example.com", False),
                       connection("b.example.com", False),
                       connection("a.example.com", True, ts=time.time() - 7200)])
    d = state.overview()
    assert d["failing"] == [{"sni": "a.example.com", "conns": 2, "problems": 1}]
    assert (d["proxy"]["conns"], d["proxy"]["problems"]) == (3, 1)


def test_overview_needs_a_login(anon_client):
    assert anon_client.get("/api/overview").status_code == 401


def test_a_viewer_gets_the_overview(viewer_client):
    d = viewer_client.get("/api/overview").json()
    assert {"server", "proxy", "failing", "window_minutes"} <= set(d)


# --------------------------------------------------------------------------
# the two designs
# --------------------------------------------------------------------------

def test_design_a_is_shown_until_b_is_asked_for_and_then_remembered(client):
    assert "/static/design-a.js" in client.get("/").text
    assert "/static/design-b.js" in client.get("/?design=b").text
    assert "/static/design-b.js" in client.get("/").text


def test_the_chosen_design_survives_the_login_page(anon_client):
    anon_client.get("/?design=b", follow_redirects=False)
    assert "/static/design-b.css" in anon_client.get("/login").text


def test_an_unknown_design_falls_back_to_the_default(client):
    r = client.get("/?design=../login")
    assert r.status_code == 200
    assert "/static/design-a.js" in r.text


@pytest.mark.parametrize("design", ["a", "b"])
def test_both_designs_offer_every_panel_exactly_once(client, design):
    page = client.get("/?design=" + design).text
    panels = re.findall(r'<section class="panel[^>]*id="tab-(\w+)"', page)
    tabs = re.findall(r'data-tab="(\w+)"', page)
    assert sorted(panels) == sorted(tabs)
    assert len(set(tabs)) == len(tabs) == 12


@pytest.mark.parametrize("design", ["a", "b"])
def test_no_element_id_is_repeated(client, design):
    ids = re.findall(r'\sid="([^"]+)"', client.get("/?design=" + design).text)
    assert sorted(ids) == sorted(set(ids))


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


@pytest.mark.parametrize("design", ["a", "b"])
def test_everything_a_page_links_to_exists_and_is_local(client, design):
    page = client.get("/?design=" + design).text
    links = re.findall(r'(?:src|href)="([^"#]+)"', page)
    assert len(links) > 5
    for link in links:
        assert link.startswith("/") and not link.startswith("//"), link
        assert client.get(link).status_code == 200, link


def test_no_shipped_script_or_style_names_an_external_origin():
    files = [p for p in (PACKAGE / "static").iterdir()
             if p.suffix in (".js", ".css", ".webmanifest")]
    assert len(files) >= 8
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
