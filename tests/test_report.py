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


def test_without_the_allow_list_nothing_is_called_unmatched(
        tmp_path, deployment):
    now = time.time()
    db = tmp_path / "h.db"
    _history(db, now)
    d = report.collect(str(db), str(tmp_path / "gone.txt"), days=14, now=now)
    assert d["list_error"] and "gone.txt" in d["list_error"]
    assert d["unmatched"] == [] and d["entries"] == []
    assert d["total_conns"] == 11                  # the rest is all there
    text = report.render(d)
    assert "NOT matched" not in text
    assert "the allow-list cannot be read" in text


def test_an_empty_window_is_said_and_is_no_failure(deployment, capsys):
    from smartdns_dash.config import load
    cfg = load(str(deployment.config))
    _history(cfg.history_path, time.time() - 5 * 86400)
    assert main(["-c", str(deployment.config), "report", "--days", "1"]) == 0
    out = capsys.readouterr().out
    assert "no proxied connection recorded in the last 1 days" in out


def test_hash_password_refuses_an_empty_or_short_one(capsys, monkeypatch):
    import getpass
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "")
    assert main(["hash-password"]) == 2                 # typed nothing
    assert "refused: a password needs 8 to 1024" in capsys.readouterr().err
    assert main(["hash-password", "--password", "short"]) == 2
    assert main(["hash-password", "--password", "x" * 2000]) == 2
    assert "password_hash" not in capsys.readouterr().out
    assert main(["hash-password", "--password", "a long pass phrase"]) == 0
    assert "password_hash = " in capsys.readouterr().out
