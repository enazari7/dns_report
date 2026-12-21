"""Signing in and out: the throttle on failed logins, and a sign-out that
ends the session on the server."""

from __future__ import annotations

import asyncio
import json
import pathlib
import re

from smartdns_dash import auth, settings

# --------------------------------------------------------------------------
# the throttle
# --------------------------------------------------------------------------


def test_the_throttle_forgets_old_failures_and_holds_a_bounded_number():
    t = auth.LoginThrottle(max_attempts=3, window_s=900, lockout_s=900,
                           most=100)
    for i in range(1000):
        t.record_failure(f"10.{i // 250}.{i % 250}.1", now=1000.0 + i)
    assert len(t._fails) <= 101
    # An hour on, a failure from anywhere sweeps out what has aged.
    t.record_failure("192.0.2.1", now=1000.0 + 1000 + 3600)
    assert list(t._fails) == ["192.0.2.1"]


def test_an_ipv6_source_is_counted_by_its_64():
    t = auth.LoginThrottle(max_attempts=3)
    for host in ("1", "2", "abcd:1"):
        t.record_failure(f"2001:db8:1:2::{host}")
    assert t.locked_for("2001:db8:1:2:ffff::99") > 0
    assert t.locked_for("2001:db8:1:3::1") == 0
    assert t.locked_for("::ffff:192.0.2.9") == 0
    # An IPv4 address written as IPv6 is that IPv4 address.
    for _ in range(3):
        t.record_failure("::ffff:192.0.2.9")
    assert t.locked_for("192.0.2.9") > 0


def test_many_sources_slow_one_account_but_not_where_it_signs_in_from():
    t = auth.LoginThrottle(max_attempts=3, account_max=20,
                           account_lock_s=60)
    t.succeeded("198.51.100.4", "operator", now=100.0)
    for i in range(20):
        t.record_failure(f"203.0.113.{i}", "operator", now=1000.0 + i)
    now = 1020.0
    assert 0 < t.locked_for("192.0.2.77", "operator", now=now) <= 60
    # Not the operator where they signed in before, nor another account,
    # nor a name that is no account.
    assert t.locked_for("198.51.100.4", "operator", now=now) == 0
    assert t.locked_for("192.0.2.77", "viewer", now=now) == 0
    assert t.locked_for("192.0.2.77", None, now=now) == 0
    # Not for long: a minute after the last failure, one more try.
    assert t.locked_for("192.0.2.77", "operator", now=now + 60) == 0
    t.record_failure("192.0.2.77", "operator", now=now + 60)
    assert t.locked_for("192.0.2.78", "operator", now=now + 61) > 0


def _proxied(deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    from smartdns_dash.config import load
    p = pathlib.Path(deployment.config)
    text = p.read_text()
    for k, v in (("behind_proxy", "true"),
                 ("forwarded_allow_ips", "testclient")):
        text = settings.set_ini(text, "server", k, v)
    p.write_text(text)
    return TestClient(create_app(load(str(p))))


def _login(c, addr, password, user="admin"):
    return c.post("/login", data={"username": user, "password": password},
                  headers={"X-Forwarded-For": addr,
                           "X-Forwarded-Proto": "http"},
                  follow_redirects=False).headers["location"]


def test_failures_for_one_account_from_many_addresses_slow_that_account(
        deployment):
    with _proxied(deployment) as c:
        assert _login(c, "198.51.100.4", deployment.password).endswith("/")
        c.cookies.clear()
        for i in range(20):
            assert _login(c, f"203.0.113.{i}", "wrong").endswith("error=bad")
        assert "error=locked" in _login(c, "192.0.2.77", deployment.password)
        # Where the operator signed in before, they still can.
        assert _login(c, "198.51.100.4", deployment.password).endswith("/")
        c.cookies.clear()
        # The read-only account is another account.
        assert _login(c, "192.0.2.77", deployment.viewer_password,
                      "viewer").endswith("/")
        got = c.get("/api/audit", params={"action": "login"},
                    headers={"X-Forwarded-For": "192.0.2.77",
                             "X-Forwarded-Proto": "http"}).json()
    refused = [e for e in got["entries"] if e["outcome"] == "refused"]
    assert [e["detail"].split(" (")[0] for e in refused] == [
        "too many failed attempts for this account"]


def test_a_restart_remembers_where_the_operator_signed_in(deployment):
    with _proxied(deployment) as c:
        assert _login(c, "198.51.100.4", deployment.password).endswith("/")
    with _proxied(deployment) as c:
        for i in range(20):
            _login(c, f"203.0.113.{i}", "wrong")
        assert "error=locked" in _login(c, "192.0.2.77", deployment.password)
        assert _login(c, "198.51.100.4", deployment.password).endswith("/")


# --------------------------------------------------------------------------
# signing out
# --------------------------------------------------------------------------


def _cookie(c) -> tuple[str, str]:
    [(name, value)] = [(k, v) for k, v in c.cookies.items()
                       if k.startswith("smartdns_dash_")]
    return name, value


def _logout(c):
    token = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text)
    return c.post("/logout", data={"csrf": token.group(1)},
                  follow_redirects=False)


def test_a_signed_out_session_is_refused_also_with_a_copy_of_its_cookie(
        cfg, deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    with TestClient(create_app(cfg)) as c:
        c.post("/login", data={"username": "admin",
                               "password": deployment.password})
        name, value = _cookie(c)
        assert c.get("/api/status").status_code == 200
        assert _logout(c).status_code == 302
        c.cookies.set(name, value)
        assert c.get("/api/status").status_code == 401
        assert c.get("/", follow_redirects=False).status_code == 302
        got = c.get("/api/audit", params={"action": "logout"},
                    cookies={}).status_code
        assert got == 401
    # A restart does not bring it back.
    with TestClient(create_app(cfg)) as c:
        c.cookies.set(name, value)
        assert c.get("/api/status").status_code == 401
        c.cookies.clear()
        c.post("/login", data={"username": "admin",
                               "password": deployment.password})
        rows = c.get("/api/audit", params={"action": "logout"}).json()
    assert [(e["actor"], e["outcome"], e["detail"])
            for e in rows["entries"]] == [("admin", "ok", "operator")]


def test_signing_out_ends_the_sessions_live_streams(cfg, deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    app = create_app(cfg)
    with TestClient(app) as c:
        c.post("/login", data={"username": "viewer",
                               "password": deployment.viewer_password})
        jti = auth.read_token(cfg.secret_key, _cookie(c)[1])["jti"]
        b = app.state.dash.broadcaster
        loop = asyncio.new_event_loop()
        mine = loop.run_until_complete(b.subscribe(jti, viewer=True))
        other = loop.run_until_complete(b.subscribe("someone-else"))
        _logout(c)
        assert mine.get_nowait() is None
        assert other in b._subs and mine not in b._subs
        got = []
        while not other.empty():
            got.append(other.get_nowait())
        assert None not in got
        loop.close()


def test_the_signed_out_sessions_kept_are_bounded(tmp_path):
    path = str(tmp_path / "signed-out.json")
    r = auth.Revoked(path, most=3)
    import time
    now = time.time()
    r.add("old", now - 5)                   # expired already: not kept
    for i in range(5):
        r.add(f"s{i}", now + 100 + i)
    assert "old" not in r and "s0" not in r and "s1" not in r
    assert all(f"s{i}" in r for i in (2, 3, 4))
    kept = json.loads(pathlib.Path(path).read_text())
    assert sorted(kept) == ["s2", "s3", "s4"]
    assert "s4" in auth.Revoked(path)
