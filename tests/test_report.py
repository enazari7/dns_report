"""`smartdns-dashboard report`, built on a small synthetic history."""

from __future__ import annotations

import time

from smartdns_dash import report
from smartdns_dash.__main__ import main
from smartdns_dash.store import Store


def _history(path, now):
    s = Store(str(path))
    recs = []
    for host, n, size in [("egdownload.fastly-edge.com", 3, 9_000_000),
                          ("west-tdm.codmwest.com", 5, 1_000),
                          ("old.removed-game.net", 1, 500),
                          ("", 2, 0)]:
        recs += [{"ts": now - 60, "client_ip": "10.0.0.9", "sni": host,
                  "from_origin": size, "to_origin": 0}] * n
    s.add_traffic(recs, now=now)
    s._conn.close()


def test_vendor_heuristic():
    assert report.vendor("egdownload.fastly-edge.com") == "Epic Games / Fortnite"
    assert report.vendor("ocsp.digicert.com") == "Certificate checks (OCSP/CRL)"
    assert report.vendor("xyz.demonware.net") == "Activision / Battle.net"
    assert report.vendor("example.org") == "other"
    assert report.vendor("(none)").startswith("(no SNI")


def test_collect_attributes_traffic(tmp_path, deployment):
    now = time.time()
    db = tmp_path / "h.db"
    _history(db, now)
    d = report.collect(str(db), str(deployment.domains), days=14, now=now)
    assert d["total_conns"] == 11
    assert d["vendors"][0]["label"] == "Epic Games / Fortnite"
    entries = {r["label"]: r for r in d["entries"]}
    assert entries["west-tdm.codmwest.com"]["conns"] == 5
    unmatched = {r["label"] for r in d["unmatched"]}
    assert "old.removed-game.net" in unmatched
    assert "(none)" in unmatched
    text = report.render(d)
    assert "Epic Games / Fortnite" in text and "not an accounting" in text


def test_cli_report(deployment, capsys):
    from smartdns_dash.config import load
    cfg = load(str(deployment.config))
    _history(cfg.history_path, time.time())
    assert main(["-c", str(deployment.config), "report", "--days", "1"]) == 0
    assert "games and vendors" in capsys.readouterr().out


def test_volumes_are_in_units_of_1024_as_in_the_page():
    assert report._vol(9_000_000) == "8.6 MB"
    assert report._vol(5 * (1 << 30)) == "5 GB"
