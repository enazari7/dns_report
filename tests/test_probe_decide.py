"""The probe's decision logic, fed canned measurements.

The probe itself talks to the internet, which tests never do (see the
no_network fixture). What matters is that a given set of measurements turns
into the right verdict, and that is pure.
"""

from __future__ import annotations

from smartdns_dash import probe


def _result(tls_ok=False, http_ok=False, open_ports=()):
    return {
        "name": "dl.example.com",
        "tls": {"ok": tls_ok, "protocol": "TLSv1.3", "sni_respected": True,
                "error": None if tls_ok else "timed out"},
        "http": {"ok": http_ok, "status": 200 if http_ok else None},
        "ports": [{"port": p, "open": True} for p in open_ports],
    }


def _verdict(r):
    return r["verdict"]["en"]


def test_tls_on_443_is_proxyable():
    r = _result(tls_ok=True)
    probe._decide(r, "198.51.100.1")
    assert r["proxyable"] is True
    assert _verdict(r) == "PROXYABLE"
    assert r["target"] == "198.51.100.1"


def test_http_only_is_still_proxyable():
    r = _result(http_ok=True)
    probe._decide(r, "198.51.100.1")
    assert r["proxyable"] is True


def test_codm_downloader_ports_downgrade_the_verdict():
    r = _result(tls_ok=True, open_ports=(8085,))
    probe._decide(r, "198.51.100.1")
    assert r["proxyable"] is True
    assert _verdict(r) == "PROXYABLE, BUT NOT ENOUGH"
    assert any("8085" in x["en"] for x in r["reasons"])


def test_nothing_on_80_or_443_is_not_proxyable():
    r = _result(open_ports=(8080,))
    probe._decide(r, "198.51.100.1")
    assert r["proxyable"] is False
    assert _verdict(r) == "NOT PROXYABLE"
    assert "8080" in r["recommendation"]["en"]


def test_every_reason_is_bilingual():
    r = _result(tls_ok=True, http_ok=True, open_ports=(8013, 9000))
    probe._decide(r, "198.51.100.1")
    for reason in r["reasons"]:
        assert reason["en"] and reason["fa"]


def test_unresolvable_name_stops_before_any_connection(monkeypatch):
    called = []
    monkeypatch.setattr(probe, "tls_with_sni",
                        lambda *a, **k: called.append("tls"))
    r = probe.probe("nothing.invalid", timeout=0.5)
    assert r["proxyable"] is None
    assert r["verdict"]["en"].startswith("Could not resolve")
    assert called == []


def test_a_name_resolving_only_to_our_spoof_ip_is_called_out(monkeypatch):
    monkeypatch.setattr(probe, "resolve_via", lambda *a, **k: {
        "addresses": ["203.0.113.7"], "error": None})
    r = probe.probe("game.example.com", spoof_ips={"203.0.113.7"})
    assert r["proxyable"] is None
    assert "spoofing resolver" in r["verdict"]["en"]
