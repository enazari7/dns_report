"""Input that no page and no other dashboard sends is answered like any other
wrong input: never with an error of the server."""

from __future__ import annotations

import pytest

ODD = ("²", "٣", "é", "\x00", "9" * 5000, "-1", "nan", "inf", "%", " ",
       "a b", "‮x", "../..", "1e999")


def _named(text: str) -> str:
    return ascii(text)[1:9].replace("\\", "")


@pytest.fixture
def raw(cfg, deployment):
    """The app as the server runs it: an exception is a 500."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    cfg.metrics_enabled = True
    cfg.metrics_token = "x" * 32
    with TestClient(create_app(cfg), raise_server_exceptions=False) as c:
        c.headers["X-Forwarded-For"] = "198.51.100.5"
        c.headers["X-Forwarded-Proto"] = "http"
        yield c


def _login(c, deployment) -> str:
    r = c.post("/login", data={"username": "admin",
                               "password": deployment.password},
               follow_redirects=False)
    assert r.status_code == 302, r.text
    return c.get("/").text.split('data-csrf="')[1].split('"')[0]


@pytest.mark.parametrize("text", ODD, ids=_named)
def test_the_sign_in_page_takes_any_number_of_minutes(raw, text):
    r = raw.get("/login", params={"error": "locked", "minutes": text})
    assert r.status_code == 200


@pytest.mark.parametrize("header, text", [
    (h, t) for h in ("X-Peer-Key", "X-Peer-Time", "X-Peer-Nonce",
                     "X-Peer-Signature")
    for t in ("é", "²", "9" * 5000, "--1", "")], ids=_named)
def test_a_call_of_the_other_dashboard_with_an_odd_header_is_refused(
        raw, header, text):
    from smartdns_dash import peerapi
    raw.app.state.cfg.peer_enabled = True
    raw.app.state.cfg.peer_host = "testclient"    # where it asks from
    raw.app.state.cfg.peer_port = 8443
    raw.app.state.cfg.peer_api_secret = "ab" * 32
    raw.app.state.cfg.allow_ips = []
    good = peerapi.sign("ab" * 32, "GET", peerapi.PREFIX + "version", b"")
    assert header in good
    r = raw.get(peerapi.PREFIX + "version", headers={
        **good, header: text.encode("latin-1")})
    assert 400 <= r.status_code < 500, r.text
    assert r.json()["code"] in ("unsigned", "unknown", "clock")


def test_a_signed_answer_with_an_odd_signature_is_not_believed(monkeypatch):
    from smartdns_dash import peerapi
    monkeypatch.setattr(peerapi, "transport", lambda *a: (
        200, {peerapi.H_SIG.lower(): "é"}, b"{}"))
    link = peerapi.Link("192.0.2.66", 8443, "http", "ab" * 32)
    with pytest.raises(peerapi.PeerError):
        peerapi.call(link, "GET", "version")


@pytest.mark.parametrize("text", ["é", "²", "x" * 10000], ids=_named)
def test_an_odd_token_is_a_wrong_token(raw, deployment, text):
    assert raw.get("/metrics", params={"token": text}).status_code == 403
    assert raw.get("/metrics", headers={
        "Authorization": f"Bearer {text}".encode()}).status_code == 403
    csrf = _login(raw, deployment)
    r = raw.post("/api/watch", json={"client_ip": ""},
                 headers={"X-CSRF-Token": text.encode()})
    assert r.status_code == 403
    r = raw.post("/logout", data={"csrf": text}, follow_redirects=False)
    assert r.status_code == 403
    # And the right one is still the right one.
    assert raw.post("/api/watch", json={"client_ip": ""}, headers={
        "X-CSRF-Token": csrf}).status_code == 200


def test_the_right_metrics_token_may_be_any_text(raw):
    raw.app.state.cfg.metrics_token = "é" * 20
    assert raw.get("/metrics", params={"token": "é" * 20}).status_code == 200
    assert raw.get("/metrics", params={"token": "é" * 19}).status_code == 403


def test_no_parameter_of_any_page_is_an_error_of_the_server(raw, deployment):
    """Every route that is read with GET, each of its parameters in turn."""
    _login(raw, deployment)
    bad, asked = [], 0
    for route in raw.app.routes:
        dep = getattr(route, "dependant", None)
        if dep is None or "GET" not in route.methods or route.path in (
                "/events", "/logout"):
            continue
        names = [p.alias for p in dep.query_params]
        for text in ODD:
            path = route.path
            for p in dep.path_params:
                path = path.replace("{" + p.name + "}", "x")
            for name in names:
                asked += 1
                # The others that are needed get something.
                rest = {p.alias: "1" for p in dep.query_params
                        if p.required and p.alias != name}
                r = raw.get(path, params={**rest, name: text})
                if r.status_code >= 500 and r.status_code != 502:
                    bad.append((path, name, text[:9], r.status_code))
    assert asked > 100 and bad == []
