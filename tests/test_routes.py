"""Every route that can change something, found in the app itself.

A new route is in these tests the day it is added: one that forgets the CSRF
token, or lets in an account that should not be let in, fails here until it is
right or until the exception is written down below, with its reason.
"""

from __future__ import annotations

import hashlib
import pathlib
import re

import pytest

from smartdns_dash import app as appmod
from smartdns_dash import auth, i18n, peerapi, settings
from smartdns_dash.activity_routes import NOT_YOURS, OPERATOR_ONLY

READS = {"GET", "HEAD", "OPTIONS"}

# No CSRF token, because no session gives them their authority. Everything
# else that can change something needs one.
NO_CSRF = {
    # There is no session yet that a token could belong to.
    ("POST", "/login"),
    # The other dashboard of a pair: every request is signed, and a session
    # counts for nothing (see test_a_session_is_no_signature).
    ("POST", "/api/peer/v1/hello"),
    ("POST", "/api/peer/v1/apply"),
    ("POST", "/api/peer/v1/event"),
    ("POST", "/api/peer/v1/moved"),
}

# Who else than the operator may send one that needs a session.
# The checks, the probe and the comparison with a pasted list only read, and
# a watch is of the session itself.
VIEWER_MAY = {("POST", "/api/health/run"), ("POST", "/api/probe"),
              ("POST", "/api/peer/paste"), ("POST", "/api/watch"),
              ("POST", "/logout")}
# The logs account searches; how the log is kept is the operator's.
LOGS_MAY = {("POST", "/api/activity/search"), ("POST", "/api/activity/export"),
            ("POST", "/api/activity/jobs/{job_id}/cancel"),
            ("POST", "/logout")}

# What would change something, if the token were right. Others get {}.
BODIES = {
    "/api/domains/preview": {"action": "add", "domain": "dl.newgame.net"},
    "/api/watch": {"client_ip": "198.51.100.20"},
    "/api/portwatch": {"action": "start", "client_ip": "198.51.100.20"},
    "/api/events/ack": {"id": 7000},
    "/api/backups/restore/preview": {"name": "domains.txt.20260101-000000"},
    "/api/settings/access/apply": {"allow_ips": ["127.0.0.0/8"]},
    "/api/settings/health": {"role": "dns"},
    "/api/settings/peer": {"enabled": True, "host": "192.0.2.3",
                           "name": "dns-03"},
    "/api/settings/ping": {"interval": 30, "targets": []},
    "/api/activity/switch": {"on": False},
    "/api/activity/settings": {"hot_days": 5, "keep_days": 50, "max_gb": 0,
                               "max_share": 0, "at_limit": "stop"},
    "/api/activity/search": {"view": "ip", "ip": "198.51.100.20"},
    "/api/activity/export": {"ip": "198.51.100.20"},
}

LOGS_PASSWORD = "the logs account's password"
LOGS_HASH = auth.hash_password(LOGS_PASSWORD)
ROLE_REFUSALS = (i18n.READ_ONLY, i18n.LOGS_ONLY, NOT_YOURS, OPERATOR_ONLY)


def changing(app) -> list[tuple[str, str]]:
    """(method, path) of everything that answers more than a read. A route
    of a kind that this does not know is an error, not nothing."""
    found = []
    for r in app.routes:
        if isinstance(getattr(r, "app", None), appmod.Static):
            continue                        # files, read only
        # Not a plain route (a mounted app, a websocket): decide about it.
        assert getattr(r, "methods", None), f"what does {r!r} accept?"
        found += [(m, r.path) for m in sorted(r.methods - READS)]
    return found


@pytest.fixture
def everything_on(deployment, tmp_path):
    """A config with all three accounts and every feature switched on, so
    that no route refuses for another reason first."""
    p = pathlib.Path(deployment.config)
    text = p.read_text()
    for s, k, v in (("auth", "logs_username", "logs"),
                    ("auth", "logs_password_hash", LOGS_HASH),
                    ("activity", "dir", str(tmp_path / "activity")),
                    ("portwatch", "enabled", "true"),
                    ("peer", "enabled", "true"),
                    ("peer", "host", "192.0.2.2"),
                    ("peer", "port", "9443"),
                    ("peer", "api_secret", "ab" * 32)):
        text = settings.set_ini(text, s, k, v)
    p.write_text(text)
    (deployment.backups / "domains.txt.20260101-000000").write_text("a.com\n")
    from smartdns_dash.config import load
    return load(str(p))


@pytest.fixture
def sign_in(everything_on, monkeypatch):
    """`with sign_in("viewer") as c:` - with `c.csrf`, and `c.restarts`:
    how often the service was asked to restart. Nothing runs in the
    background, so what changes is what a request changed."""
    from fastapi.testclient import TestClient

    from smartdns_dash.state import AppState

    async def idle(self):
        pass
    pollers = [n for n in vars(AppState) if n.startswith("_poll_")]
    assert len(pollers) > 4
    for name in pollers:
        monkeypatch.setattr(AppState, name, idle)
    passwords = {"admin": "correct horse battery staple",
                 "viewer": "read only account password",
                 "logs": LOGS_PASSWORD}

    class In:
        def __init__(self, user):
            self.user = user
            self.client = TestClient(appmod.create_app(everything_on),
                                     follow_redirects=False)

        def __enter__(self):
            c = self.client.__enter__()
            c.post("/login", data={"username": self.user,
                                   "password": passwords[self.user]})
            c.csrf = re.search(r'data-csrf="([^"]+)"', c.get("/").text)[1]
            c.restarts = []
            c.app.state.dash.trial.restart = lambda: c.restarts.append(1)
            return c

        def __exit__(self, *exc):
            return self.client.__exit__(*exc)
    return In


def send(c, method, path, headers=None, body=None):
    url = re.sub(r"\{\w+\}", "x", path)
    return c.request(method, url, headers=headers or {},
                     json=BODIES.get(path, {}) if body is None else body)


def what_is(c, root) -> dict:
    """All that a change could change: every file but the database's own, and
    what the service keeps in memory."""
    dash = c.app.state.dash
    return {
        "files": {str(p.relative_to(root)):
                  hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in sorted(root.rglob("*"))
                  if p.is_file() and not p.name.startswith("history.db")},
        "acked": dash.store._query(
            "SELECT acked_at FROM events WHERE id = 7000"),
        "watching": dash.watches.clients(),
        "portwatch": dash.portwatcher.snapshot()["running"],
        "changes": list(dash.change_log),
        "peer_test": dash.peer_test, "trial": dash.trial.state(),
        "restarts": list(c.restarts),
        "signed_in": c.get("/").status_code,
    }


def rows(c) -> list[tuple[str, str]]:
    return [(e["actor"], e["outcome"])
            for e in c.app.state.dash.store.audit_log(limit=1000)]


def test_every_changing_route_refuses_a_session_without_its_csrf_token(
        sign_in, deployment, everything_on):
    other = auth.csrf_token(everything_on.secret_key, "another-session")
    with sign_in("admin") as c:
        store = c.app.state.dash.store
        store.open_event("test:1", "test", "warning")
        store._exec("UPDATE events SET id = 7000 WHERE fingerprint = 'test:1'")
        assert not {"", "forged", other} & {c.csrf}
        routes = changing(c.app)
        assert len(routes) > 30
        # A route that is gone needs no exception any more.
        assert set(routes) >= NO_CSRF
        before = what_is(c, deployment.root)
        assert before["acked"] == [{"acked_at": None}]
        assert before["signed_in"] == 200
        for method, path in routes:
            if (method, path) in NO_CSRF:
                continue
            for headers in ({}, {"X-CSRF-Token": "forged"},
                            {"X-CSRF-Token": other}):
                audited = rows(c)
                r = send(c, method, path, headers)
                assert (r.status_code, r.json().get("detail")) == (
                    403, appmod.CSRF_REFUSED), (method, path, headers, r.text)
                # Written down once, and nothing else came of it.
                assert rows(c) == [("admin", "refused"), *audited], path
                assert what_is(c, deployment.root) == before, path


def test_a_session_is_no_signature(sign_in, deployment):
    """The peer API's routes have no CSRF token, so the operator's cookie
    must be worth nothing there, with or without the page's token."""
    with sign_in("admin") as c:
        before = what_is(c, deployment.root)
        signed = [k for k in changing(c.app)
                  if k[1].startswith(peerapi.PREFIX)]
        assert set(signed) == NO_CSRF - {("POST", "/login")}
        for method, path in signed:
            for headers in ({}, {"X-CSRF-Token": c.csrf}):
                r = send(c, method, path, headers)
                assert r.status_code == 401 and r.json()["code"], path
            assert rows(c)[0] == ("peer:?", "refused"), path
        assert what_is(c, deployment.root) == before


def declared(app) -> dict[tuple[str, str], str]:
    """Who may send it, as the route's own dependencies say it: what
    docs/API.md is compared with, in test_docs.py."""
    out = {}
    for r in app.routes:
        for m in getattr(r, "methods", None) or ():
            if m not in READS and hasattr(r, "dependant"):
                needs = {d.call.__name__ for d in r.dependant.dependencies}
                out[m, r.path] = (
                    "operator" if {"require_operator", "operator"} & needs
                    else "reader" if "reader" in needs
                    else "session" if "require_session" in needs else "—")
    return out


@pytest.mark.parametrize("user, may, role", [
    ("viewer", VIEWER_MAY, "session"), ("logs", LOGS_MAY, "reader")])
def test_every_changing_route_refuses_the_accounts_it_is_not_for(
        sign_in, deployment, user, may, role):
    """With the right token, so that only the account is in the way."""
    with sign_in(user) as c:
        routes = [k for k in changing(c.app) if k not in NO_CSRF]
        assert set(routes) >= may
        says = declared(c.app)
        assert {k for k in routes if says[k] == role} | {
            ("POST", "/logout")} == may
        before = what_is(c, deployment.root)
        for method, path in routes:
            if (method, path) in may:
                continue
            audited = rows(c)
            r = send(c, method, path, {"X-CSRF-Token": c.csrf})
            assert r.status_code == 403, (method, path, r.text)
            assert r.json()["detail"] in ROLE_REFUSALS, (path, r.text)
            assert rows(c) == [(user, "refused"), *audited], path
            assert what_is(c, deployment.root) == before, path
        # And what it may do is not refused for who it is. Last, because
        # it does change something: signing out is one of them.
        for method, path in sorted(may, key=lambda k: k[1] == "/logout"):
            if path == "/logout":
                r = c.post(path, data={"csrf": c.csrf})
                assert r.status_code == 302, r.text
                assert c.get("/").status_code == 302
                continue
            r = send(c, method, path, {"X-CSRF-Token": c.csrf}, {})
            assert r.status_code not in (401, 403), (path, r.text)


def test_nobody_changes_anything_without_a_session(sign_in, deployment):
    with sign_in("admin") as c:
        token = c.csrf
        c.cookies.clear()
        before = what_is(c, deployment.root)
        for method, path in changing(c.app):
            if (method, path) in NO_CSRF:
                continue
            r = send(c, method, path, {"X-CSRF-Token": token})
            if path == "/logout":           # nobody to sign out
                assert r.headers["location"].endswith("/login")
            else:
                assert r.status_code == 401, (method, path, r.text)
        assert what_is(c, deployment.root) == before
