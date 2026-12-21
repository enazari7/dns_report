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


def _a_answer(query: bytes, address: str, qid: bytes | None = None) -> bytes:
    """An answer to `query` with one A record."""
    import socket
    import struct
    end = query.index(b"\0", 12) + 5
    return ((qid or query[:2]) + b"\x81\x80" + struct.pack(">HHHH", 1, 1, 0, 0)
            + query[12:end] + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4)
            + socket.inet_aton(address))


def test_an_answer_is_taken_only_from_the_resolver_and_with_its_id():
    """Datagrams from another address, or with another id, are not the
    answer; the query id is not a constant."""
    import socket
    import threading
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    other.bind(("127.0.0.2", 0))
    ids = []

    def serve():
        for _ in range(2):
            q, client = srv.recvfrom(512)
            ids.append(q[:2])
            # From elsewhere, with the right id: not the resolver.
            other.sendto(_a_answer(q, "198.51.100.66"), client)
            # From the resolver, with another id.
            wrong = bytes([q[0] ^ 0xFF, q[1]])
            srv.sendto(_a_answer(q, "198.51.100.77", wrong), client)
            srv.sendto(_a_answer(q, "198.51.100.88"), client)
    th = threading.Thread(target=serve, daemon=True)
    th.start()
    port = srv.getsockname()[1]
    try:
        got = [probe.resolve_via("game.example.com", "127.0.0.1", 2.0, port)
               for _ in range(2)]
    finally:
        th.join(3)
        srv.close()
        other.close()
    assert [g["addresses"] for g in got] == [["198.51.100.88"]] * 2
    assert all(g["error"] is None for g in got)
    assert len(ids) == 2 and set(ids) != {b"\x12\x34"}      # not fixed


def test_the_probe_never_asks_the_system_resolver(monkeypatch):
    """Not even when the upstream does not answer: this server's own
    resolver hands out the spoof address. Nothing sets a timeout for the
    whole process either."""
    import socket

    def never(*a, **k):
        raise AssertionError("must not be called")
    monkeypatch.setattr(socket, "getaddrinfo", never)
    monkeypatch.setattr(socket, "setdefaulttimeout", never)
    from smartdns_dash.sources import dnsdist
    monkeypatch.setattr(dnsdist, "ask", lambda *a, **k: {
        "rcode": None, "addresses": []})
    r = probe.probe("game.example.com", resolver="198.51.100.53",
                    timeout=0.5)
    assert r["resolve"]["error"] == ("no answer from 198.51.100.53 within "
                                     "0.5 s")
    assert r["verdict"]["en"].startswith("Could not resolve")
    assert not hasattr(probe, "_resolve")
