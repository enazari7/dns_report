"""Signing in and out: the throttle on failed logins, and a sign-out that
ends the session on the server."""

from __future__ import annotations

import asyncio
import json
import pathlib
import re
import time

import pytest

from smartdns_dash import auth, peerapi, settings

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
        kept = c.app.state.dash.store.audit_log(50, action="login")

    def refused(rows):
        return [e["detail"].split(" (")[0] for e in rows
                if e["outcome"] == "refused"]
    assert refused(kept) == ["too many failed attempts for this account"]
    # Whether there is such an account, a viewer is not told.
    assert refused(got["entries"]) == ["too many failed attempts"]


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


# --------------------------------------------------------------------------
# failures are counted for each account (1.9.5)
# --------------------------------------------------------------------------

def test_a_login_of_one_account_keeps_the_failures_of_another(anon_client,
                                                              deployment):
    """Signing in to one account between the attempts is no way around the
    limit on another. The fixture allows 3 attempts."""
    said = []
    for _ in range(4):
        for _ in range(2):
            said.append(_login(anon_client, "", "wrong").split("error=")[-1]
                        .split("&")[0])
        got = _login(anon_client, "", deployment.viewer_password, "viewer")
        assert got.endswith("/"), "the other account is not locked out"
        anon_client.cookies.clear()
    assert said == ["bad"] * 3 + ["locked"] * 5
    # Nor does the right password get in while it is locked.
    assert "error=locked" in _login(anon_client, "", deployment.password)


def test_guessing_one_account_locks_the_other_out_no_more_than_the_source():
    """Behind a tunnel everybody is one address. The operator is locked out
    by the count of the whole source alone, which any login starts again."""
    t = auth.LoginThrottle(max_attempts=3, window_s=900, lockout_s=900)
    for i in range(3):
        for k in range(2):
            t.record_failure("127.0.0.1", "viewer", now=1000.0 + 10 * i + k)
        t.succeeded("127.0.0.1", "operator", now=1005.0 + 10 * i)
        assert t.locked_for("127.0.0.1", "operator", now=1006.0 + 10 * i) == 0
    assert t.locked_for("127.0.0.1", "viewer", now=1030.0) > 0
    assert t.locked_for("127.0.0.1", "logs", now=1030.0) == 0
    # Its own login starts it again, and so does the end of the lockout.
    t.succeeded("127.0.0.1", "viewer", now=1031.0)
    assert t.locked_for("127.0.0.1", "viewer", now=1031.0) == 0
    for k in range(3):
        t.record_failure("127.0.0.1", "viewer", now=2000.0 + k)
    assert t.locked_for("127.0.0.1", "viewer", now=2002.0) == 900
    assert t.locked_for("127.0.0.1", "viewer", now=2902.1) == 0


def test_a_name_that_is_no_account_is_counted_like_one():
    t = auth.LoginThrottle(max_attempts=3)
    for i in range(3):
        for who, name in (("operator", "admin"), (None, "nobody")):
            t.record_failure("192.0.2.9", who, now=100.0 + i, name=name)
            t.succeeded("192.0.2.9", "viewer", now=100.0 + i)
    waits = {name: t.locked_for("192.0.2.9", who, now=103.0, name=name)
             for who, name in (("operator", "admin"), (None, "nobody"),
                               (None, "somebody"))}
    assert waits["admin"] == waits["nobody"] > 0 == waits["somebody"]
    assert "nobody" not in repr(t._named)


def test_the_names_counted_are_bounded_too():
    t = auth.LoginThrottle(max_attempts=3, most=100)
    for i in range(1000):
        t.record_failure("192.0.2.9", None, now=1000.0 + i, name=f"n{i}")
        t.succeeded("192.0.2.9", "viewer", now=1000.0 + i)
    assert len(t._named) <= 101
    t.record_failure("192.0.2.1", now=1000.0 + 1000 + 3600)
    assert not t._named


# --------------------------------------------------------------------------
# where an account signs in from, the clock, and two sessions (1.9.6)
# --------------------------------------------------------------------------

def test_many_failed_attempts_do_not_make_the_operator_a_stranger(deployment):
    from smartdns_dash.store import Store
    with _proxied(deployment) as c:
        assert _login(c, "198.51.100.4", deployment.password).endswith("/")
    store = Store(str(deployment.history))
    for i in range(1500):
        store.audit("?", "login", "failed", actor_ip=f"203.0.113.{i % 250}",
                    detail="unknown user name")
    store.audit("admin", "login", "ok", actor_ip="198.51.100.9",
                detail="operator", now=time.time() - 40 * 86400)
    store.close()
    with _proxied(deployment) as c:
        for i in range(20):
            _login(c, f"203.0.113.{i}", "wrong")
        assert "error=locked" in _login(c, "192.0.2.77", deployment.password)
        # A failure is no sign-in, and one of 40 days ago is too old.
        assert "error=locked" in _login(c, "198.51.100.9",
                                        deployment.password)
        assert _login(c, "198.51.100.4", deployment.password).endswith("/")


def test_a_clock_that_is_set_back_changes_no_lockout(monkeypatch):
    t, once = auth.LoginThrottle(max_attempts=3), auth.OncePer(60)
    limit = peerapi.Limiter(rate=2, per=60)
    who = ("192.0.2.1", "operator")
    for _ in range(3):
        t.record_failure(*who, name="admin")
    assert once.first("x") and not once.first("x")
    assert limit.allow("a") and limit.allow("a") and not limit.allow("a")
    wall, passed = time.time() - 6 * 3600, time.monotonic()
    monkeypatch.setattr(time, "time", lambda: wall)
    assert 0 < t.locked_for(*who, name="admin") <= t.lockout_s
    assert not once.first("x")
    monkeypatch.setattr(time, "monotonic", lambda: passed + 61)
    assert once.first("x") and limit.allow("a")
    assert t.locked_for(*who, name="admin") > 0
    monkeypatch.setattr(time, "monotonic", lambda: passed + t.lockout_s + 1)
    assert t.locked_for(*who, name="admin") == 0


def test_signing_out_ends_both_sessions_of_the_browser(cfg, deployment):
    """One made over HTTP and one over HTTPS: each has its own cookie, and
    both come with the request."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    app = create_app(cfg)

    def works(token, https):
        other = TestClient(app)
        other.cookies.set(auth.cookie_name(cfg.secret_key, https), token)
        return other.get("/api/status").status_code == 200
    with TestClient(app) as c:
        c.post("/login", data={"username": "admin",
                               "password": deployment.password})
        name, value = _cookie(c)
        assert name == auth.cookie_name(cfg.secret_key, False)
        other = auth.make_token(
            cfg.secret_key, "viewer", 1, role="viewer", mark=auth.account_mark(
                cfg.secret_key, cfg.viewer_username,
                cfg.viewer_password_hash))
        assert works(value, False) and works(other, True)
        c.cookies.set(auth.cookie_name(cfg.secret_key, True), other)
        # Without the page's token neither ends.
        assert c.post("/logout", data={"csrf": "x"}).status_code == 403
        assert works(value, False) and works(other, True)
        assert _logout(c).status_code == 302
        assert not works(value, False) and not works(other, True)
        c.cookies.clear()
        c.post("/login", data={"username": "admin",
                               "password": deployment.password})
        rows = c.get("/api/audit", params={"action": "logout"}).json()
    assert sorted(e["actor"] for e in rows["entries"]
                  if e["outcome"] == "ok") == ["admin", "viewer"]


def test_the_live_stream_ends_when_the_session_does(cfg):
    from types import SimpleNamespace

    from smartdns_dash.app import create_app
    app = create_app(cfg)
    [route] = [r for r in app.routes if getattr(r, "path", "") == "/events"]

    async def disconnected():
        return False
    request = SimpleNamespace(is_disconnected=disconnected)

    async def read(lasts):
        r = await route.endpoint(request, sess={
            "u": "admin", "r": "operator", "jti": f"s{lasts}",
            "m": auth.account_mark(cfg.secret_key, cfg.username,
                                   cfg.password_hash),
            "exp": time.time() + lasts})
        started, got = time.monotonic(), []
        async for frame in r.body_iterator:
            got.append(frame)
        return time.monotonic() - started, got

    async def run():
        soon = await asyncio.wait_for(read(0.3), 13)
        try:
            await asyncio.wait_for(read(60), 1)
        except asyncio.TimeoutError:
            return soon, "goes on"
        return soon, "ended"
    (took, got), other = asyncio.run(run())
    assert 0.2 < took < 12 and other == "goes on"
    # Not "come again": there is nothing to come back to.
    assert got[0].startswith("event: hello")
    assert not any(f.startswith("event: again") for f in got)
    app.state.dash.store.close()


def test_the_login_page_says_what_failed_attempts_do(deployment):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    from smartdns_dash.config import load
    p = pathlib.Path(deployment.config)
    for lang, says in (("en", ("that address", "one account")),
                       ("fa", ("از همان", "یک حساب"))):
        p.write_text(settings.set_ini(p.read_text(), "server", "language",
                                      lang))
        with TestClient(create_app(load(str(p)))) as c:
            page = c.get("/login").text
        assert all(w in page for w in says), lang
        assert "per source IP" not in page and "بر اساس آی‌پی مبدأ" not in page


def test_healthz_tells_the_operator_only(deployment, client_from):
    from smartdns_dash.config import load
    p = pathlib.Path(deployment.config)
    text = p.read_text()
    for k, v in (("logs_username", "logs"), ("logs_password_hash",
                                             auth.hash_password("logs pw 1"))):
        text = settings.set_ini(text, "auth", k, v)
    p.write_text(text)
    cfg = load(str(p))
    for addr in ("198.51.100.7", "127.0.0.1"):
        for user, password, told in (
                ("logs", "logs pw 1", False),
                ("viewer", deployment.viewer_password, False),
                ("admin", deployment.password, True)):
            with client_from(cfg, addr) as c:
                c.post("/login", data={"username": user,
                                       "password": password})
                got = c.get("/healthz").json()
                assert ("port" in got) is told, (addr, user, got)
                assert got["status"] == "ok"


@pytest.mark.parametrize("host", ["[", "[::zz]", "a:b:c", ""])
def test_an_odd_host_header_is_no_error_of_the_server(client, host):
    for path in ("/login", "/", "/api/status"):
        r = client.get(path, headers={"Host": host}, follow_redirects=False)
        assert r.status_code < 500, (path, host)
