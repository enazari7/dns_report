"""Every route that can change something, found in the app itself.

A new route is in these tests the day it is added: one that forgets the CSRF
token, or lets in an account that should not be let in, fails here until it is
right or until the exception is written down below, with its reason.
"""

from __future__ import annotations

import hashlib
import json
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
    ("POST", "/api/peer/v1/way"),
    ("POST", "/api/peer/v1/same"),
    ("POST", "/api/peer/v1/sealed"),
    ("POST", "/api/peer/v1/turn"),
    ("POST", "/api/peer/v1/update"),
    ("POST", "/api/peer/v1/moved"),
    # Another system: a token, and a session counts for nothing
    # (test_api_v1.py).
    ("DELETE", "/api/v1/jobs/{job_id}"),
}

# Who else than the operator may send one that needs a session.
# The checks, the probe and the comparison with a pasted list only read, and
# a watch is of the session itself.
VIEWER_MAY = {("POST", "/api/health/run"), ("POST", "/api/probe"),
              ("POST", "/api/peer/paste"), ("POST", "/api/watch"),
              # Who had an address: it reads, and answers for each role.
              ("POST", "/api/names/at"), ("POST", "/api/names/find"),
              ("POST", "/api/names/traffic"), ("POST", "/api/names/clients"),
              # How much each user or address asks: counted, nothing changed.
              ("POST", "/api/usage/table"), ("POST", "/api/usage/what-if"),
              ("POST", "/api/usage/one"), ("POST", "/api/unusual/unknown"),
              ("POST", "/logout")}
# Of both servers in one view each question has its own roles, here and on the
# other server (test_both_line.py).
BOTH = {("POST", "/api/both/{name}"), ("POST", "/api/both/{name}/stop"),
        ("POST", "/api/both/{name}/file"), ("POST", "/api/both-again")}
VIEWER_MAY |= BOTH
# The logs account searches; how the log is kept is the operator's.
LOGS_MAY = {("POST", "/api/activity/search"), ("POST", "/api/activity/export"),
            ("POST", "/api/activity/jobs/{job_id}/cancel"),
            ("POST", "/api/names/at"), ("POST", "/api/names/find"),
            ("POST", "/api/usage/one"), ("POST", "/api/usage/export"),
            ("POST", "/logout")} | BOTH
# Support reads what both of them do, and changes nothing either.
SUPPORT_MAY = VIEWER_MAY | LOGS_MAY

# What would change something, if the token were right. Others get {}.
BODIES = {
    "/api/domains/preview": {"action": "add", "domain": "dl.newgame.net"},
    "/api/watch": {"client_ip": "198.51.100.20"},
    "/api/portwatch": {"action": "start", "client_ip": "198.51.100.20"},
    "/api/events/ack": {"id": 7000},
    "/api/events/note": {"id": 7000, "text": "a disk was changed"},
    "/api/events/note/remove": {"id": 7000},
    "/api/planned": {"minutes": 30, "reason": "a restart"},
    "/api/backups/restore/preview": {"name": "domains.txt.20260101-000000"},
    "/api/destinations/hide": {"name": "always-fails.example.com"},
    "/api/destinations/show": {"name": "always-fails.example.com"},
    "/api/unusual/known": {"client_ip": "198.51.100.20"},
    "/api/unusual/not-known": {"client_ip": "198.51.100.20"},
    "/api/settings/users/support": {"export": False},
    "/api/settings/access/apply": {"allow_ips": ["127.0.0.0/8"]},
    "/api/settings/health": {"role": "dns"},
    "/api/settings/users/add": {"name": "ann", "role": "admin",
                                "password": "a-good-password"},
    "/api/settings/users/remove": {"name": "viewer"},
    "/api/settings/users/disable": {"name": "viewer"},
    "/api/settings/users/password": {"name": "viewer",
                                     "password": "a-good-password"},
    "/api/settings/users/role": {"name": "viewer", "role": "admin"},
    "/api/settings/tokens/add": {"name": "x", "scopes": ["monitor"],
                                 "sources": "192.0.2.50"},
    "/api/settings/peer": {"enabled": True, "host": "192.0.2.3",
                           "name": "dns-03"},
    "/api/settings/ping": {"interval": 30, "targets": []},
    "/api/activity/switch": {"on": False},
    "/api/activity/settings": {"hot_days": 5, "keep_days": 50, "max_gb": 0,
                               "max_share": 0, "at_limit": "stop"},
    "/api/activity/search": {"view": "ip", "ip": "198.51.100.20"},
    "/api/activity/export": {"ip": "198.51.100.20"},
    "/api/usage/one": {"client_ip": "198.51.100.20"},
    "/api/usage/what-if": {"per": "hour", "limit": 100},
}

LOGS_PASSWORD = "the logs account's password"
LOGS_HASH = auth.hash_password(LOGS_PASSWORD)
ROLE_REFUSALS = (i18n.READ_ONLY, i18n.LOGS_ONLY, NOT_YOURS, OPERATOR_ONLY,
                 i18n.SUPPORT_READS)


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
    """A config with all four accounts and every feature switched on, so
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
    from smartdns_dash.users import Users
    cfg = load(str(p))
    Users(cfg).do("add", "helper", LOGS_PASSWORD, "support")
    return cfg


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
                 "logs": LOGS_PASSWORD, "helper": LOGS_PASSWORD}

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
        assert set(signed) == NO_CSRF - {
            ("POST", "/login"), ("DELETE", "/api/v1/jobs/{job_id}")}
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
                    else "account" if "anybody" in needs
                    else "session" if "require_session" in needs else "—")
    return out


@pytest.mark.parametrize("user, may, role", [
    ("viewer", VIEWER_MAY, ("session",)), ("logs", LOGS_MAY, ("reader",)),
    ("helper", SUPPORT_MAY, ("session", "reader"))])
def test_every_changing_route_refuses_the_accounts_it_is_not_for(
        sign_in, deployment, user, may, role):
    """With the right token, so that only the account is in the way."""
    with sign_in(user) as c:
        routes = [k for k in changing(c.app) if k not in NO_CSRF]
        assert set(routes) >= may
        says = declared(c.app)
        assert {k for k in routes if says[k] in (*role, "account")} | {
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


# --------------------------------------------------------------------------
# a field of the wrong type (1.9.6)
# --------------------------------------------------------------------------

# What each route reads from its body, and of what kind it has to be. A new
# route that reads one is listed here; () for one that reads nothing.
TEXT, NUMBER, WHOLE, YES, LIST, OBJECT = (
    (str,), (int, float, str), (int,), (bool,), (list,), (dict,))
LIMITS = {**dict.fromkeys(("hot_days", "keep_days", "max_gb", "max_share"),
                          NUMBER), "at_limit": TEXT}
ASKED = {**dict.fromkeys(("view", "ip", "domain", "at", "range", "from",
                          "to", "user"), TEXT), "window": WHOLE, "filters": OBJECT}
READS_FIELDS = {
    "/api/health/run": {}, "/api/settings/identity/accept": {},
    "/api/settings/peer/offer": {}, "/api/settings/peer/offer/cancel": {},
    "/api/settings/peer/unpair": {}, "/api/settings/peer/test": {},
    "/api/update/check": {}, "/api/activity/notice/gap": {},
    "/api/activity/jobs/{job_id}/cancel": {},
    "/api/events/ack": {"id": (int, str)},
    "/api/events/note": {"id": WHOLE, "text": TEXT},
    "/api/events/note/remove": {"id": WHOLE},
    "/api/planned": {"minutes": WHOLE, "reason": TEXT},
    "/api/planned/end": {},
    "/api/probe": {"domain": TEXT, "resolver": TEXT},
    "/api/watch": {"client_ip": TEXT},
    "/api/peer/paste": {"text": TEXT, "peer_name": TEXT},
    "/api/domains/preview": {"action": TEXT, "domain": TEXT, "comment": TEXT,
                             "group": TEXT, "names": LIST},
    "/api/domains/apply": {"token": TEXT, "confirm": TEXT},
    "/api/domains/export": {"what": TEXT, "group": TEXT},
    "/api/backups/make": {"note": TEXT},
    "/api/backups/download": {"name": TEXT},
    "/api/domains/apply-both": {"token": TEXT, "confirm": TEXT},
    "/api/peer/sync/preview": {"direction": TEXT},
    "/api/peer/sync/apply": {"token": TEXT, "confirm": TEXT, "shrink": TEXT},
    "/api/backups/restore/preview": {"name": TEXT},
    "/api/backups/restore": {"token": TEXT, "confirm": TEXT},
    "/api/portwatch": {"action": TEXT, "client_ip": TEXT},
    "/api/settings/ping/test": {
        "slot": WHOLE, "enabled": YES,
        **dict.fromkeys(("host", "label", "method", "source"), TEXT),
        **dict.fromkeys(("port", "ok_ms", "warn_ms", "loss_warn",
                         "loss_bad"), NUMBER)},
    "/api/settings/ping": {"interval": NUMBER, "targets": LIST},
    "/api/settings/access/preview": {
        "listen": TEXT, "port": WHOLE, "allow_ips": LIST,
        "trusted_proxy": TEXT},
    "/api/settings/access/apply": {
        "listen": TEXT, "port": WHOLE, "allow_ips": LIST,
        "trusted_proxy": TEXT, "confirm": TEXT},
    "/api/settings/access/keep": {"id": TEXT},
    "/api/settings/access/undo": {"id": TEXT},
    "/api/settings/identity/auto": {"expected": OBJECT},
    "/api/settings/health": {"role": TEXT},
    **{f"/api/settings/users/{what}": {"name": TEXT}
       for what in ("remove", "disable", "enable")},
    "/api/settings/users/add": {"name": TEXT, "password": TEXT, "role": TEXT},
    "/api/settings/users/password": {"name": TEXT, "password": TEXT},
    "/api/settings/users/role": {"name": TEXT, "role": TEXT},
    "/api/settings/users/support": {"export": YES},
    "/api/destinations/hide": {"name": TEXT},
    "/api/destinations/show": {"name": TEXT},
    "/api/settings/tokens/add": {"name": TEXT, "scopes": LIST,
                                 "sources": TEXT, "days": WHOLE},
    "/api/settings/tokens/extend": {"name": TEXT, "days": WHOLE},
    "/api/settings/tokens/revoke": {"name": TEXT},
    "/api/settings/webhook/set": {"url": TEXT, "pin": TEXT},
    **{f"/api/settings/webhook/{what}": {}
       for what in ("secret", "test", "remove")},
    "/api/settings/telegram/set": {
        "token": TEXT, "chat": (str, int), "topic": (str, int),
        "critical": (str, int), "kinds": (dict,), "on": YES,
        "how": (dict,)},
    "/api/settings/telegram/how": {
        "lang": TEXT, "zone": TEXT, "link": TEXT, "quiet": (dict,),
        "grades": (dict,)},
    "/api/offers/decline": {"what": TEXT},
    "/api/settings/neighbour/set": {"host": TEXT, "port": (int, str),
                                    "name": TEXT},
    **{f"/api/settings/{what}": {}
       for what in ("telegram/remove", "neighbour/test",
                    "neighbour/remove")},
    "/api/same/look": {"parts": LIST},
    "/api/same/choose": {"token": TEXT, "how": (dict,), "skip": LIST},
    "/api/same/off": {"part": TEXT}, "/api/same/now": {},
    "/api/same/leave-out": {"key": TEXT, "out": YES, "whose": TEXT},
    "/api/same/settle": {"key": TEXT, "whose": TEXT},
    "/api/same/put-back": {"id": TEXT},
    "/api/settings/peer/updates": {"accept": YES},
    "/api/settings/peer/same": {"accept": YES},
    "/api/settings/peer/view": {"accept": YES},
    **dict.fromkeys(("/api/both/{name}", "/api/both/{name}/stop",
                     "/api/both/{name}/file"), {
        "q": OBJECT, "wait": YES, "press": YES}),
    "/api/both-again": {},
    "/api/peer/update": {"version": TEXT},
    "/api/settings/telegram/test": {"row": TEXT},
    "/api/settings/telegram/topics": {"rows": LIST},
    "/api/names/at": {"asks": LIST},
    "/api/names/find": {"user": TEXT, "days": NUMBER},
    "/api/names/traffic": {"user": TEXT, "hours": NUMBER},
    "/api/names/clients": {"client_ip": TEXT, "hours": NUMBER},
    **dict.fromkeys(("/api/usage/table", "/api/usage/export"), {
        "hours": WHOLE, "sort": TEXT, "down": YES, "q": TEXT}),
    "/api/usage/what-if": {"per": TEXT, "limit": NUMBER},
    "/api/usage/one": {"user": TEXT, "client_ip": TEXT, "hours": WHOLE},
    "/api/unusual/unknown": {}, "/api/unusual/known": {"client_ip": TEXT},
    "/api/unusual/not-known": {"client_ip": TEXT},
    "/api/groups/kind": {"group": TEXT, "kind": TEXT},
    "/api/groups/say": {"groups": LIST, "kind": TEXT, "pin": YES,
                        "platforms": LIST, "add": LIST, "drop": LIST,
                        "en": TEXT, "fa": TEXT},
    "/api/groups/kinds": {"id": TEXT, "en": TEXT, "fa": TEXT,
                          "colour": WHOLE},
    "/api/groups/kinds/remove": {"id": TEXT},
    "/api/groups/part": {"name": TEXT, "part": TEXT},
    "/api/groups/export": {},
    "/api/groups/import/preview": {"text": TEXT},
    "/api/groups/import": {"text": TEXT, "stamp": TEXT},
    "/api/tests/try": {"label": TEXT, "name": TEXT, "port": NUMBER,
                       "kind": TEXT},
    "/api/tests/add": {"label": TEXT, "name": TEXT, "port": NUMBER,
                       "kind": TEXT},
    "/api/tests/remove": {"id": TEXT},
    "/api/missing/look": {},
    "/api/missing/not-this": {"name": TEXT},
    "/api/missing/maybe-this": {"name": TEXT},
    **{f"/api/settings/names/{what}": {"url": TEXT, "token": TEXT,
                                       "pin": TEXT}
       for what in ("test", "set")},
    "/api/settings/names/switch": {"on": YES, "viewers": YES, "first": YES},
    "/api/settings/names/remove": {"forget": YES},
    "/api/settings/names/forget": {},
    "/api/settings/references/add": {"name": TEXT, "url": TEXT, "token": TEXT,
                                     "pin": TEXT},
    "/api/settings/references/remove": {"id": TEXT},
    "/api/settings/references/auto": {"id": TEXT, "on": YES},
    "/api/settings/peer": {"enabled": YES, "host": TEXT, "name": TEXT},
    "/api/settings/peer/pair": {"host": TEXT, "port": (int, str),
                                "secret": TEXT},
    "/api/update/start": {"version": TEXT, "confirm": TEXT},
    "/api/activity/search": {**ASKED, "site": TEXT, "archive": YES,
                             "offset": WHOLE, "after": TEXT, "back": LIST},
    "/api/activity/export": ASKED,
    "/api/activity/switch": {"on": YES, "confirm": TEXT},
    "/api/activity/settings/preview": LIMITS,
    "/api/activity/settings": {**LIMITS, "interfaces": (str, list),
                               "confirm": TEXT},
}
# The last ones are no JSON that an answer could hold: never right.
VALUES = (0, 7, -1.5, 10 ** 30, False, True, "", "\x00", "9" * 30, [], [1],
          [[]], {}, {"a": 1}, [{"slot": [], "host": 5}],
          [{"slot": 1, "host": "192.0.2.9", "label": []}])
NEVER = ("\ud800", ["\ud800"], {"\ud800": 1}, float("nan"), float("inf"),
         [{"slot": 1, "host": "192.0.2.9", "ok_ms": float("nan")}])


@pytest.mark.parametrize("part", range(10))
def test_a_field_of_the_wrong_type_is_an_answer_and_never_an_error(
        sign_in, monkeypatch, part):
    """Whatever stands in a field: an answer below 500. What is of another
    kind than the route needs is a 400, written down once, and nothing came
    of it."""
    from smartdns_dash import ping, probe, update
    from smartdns_dash.sources import portwatch

    async def tested(*a, **k):
        return {"sent": 4, "lost": 0}
    monkeypatch.setattr(probe, "probe", lambda *a, **k: {"verdict": ""})
    monkeypatch.setattr(ping, "test", tested)
    monkeypatch.setattr(portwatch.PortWatcher, "start", lambda *a: None)
    monkeypatch.setattr(update.Checker, "check", lambda *a, **k: {
        "latest": "9.9.9"})
    bad = []
    with sign_in("admin") as c:
        paths = {p for m, p in changing(c.app)
                 if not p.startswith((peerapi.PREFIX, "/api/v1/"))
                 and p not in ("/login", "/logout")}
        assert paths == set(READS_FIELDS)

        def ask(path, body, wrong):
            before = rows(c)
            try:
                r = c.post(path, content=json.dumps(body),
                           headers={"X-CSRF-Token": c.csrf})
            except Exception as exc:  # noqa: BLE001 - what is tested
                return repr(exc)
            now = rows(c)
            if r.status_code >= 500:
                return f"{r.status_code} {r.text}"
            if wrong and (r.status_code != 400
                          or now != [("admin", "refused"), *before]):
                return f"{r.status_code}, {len(now) - len(before)} rows"
            return None

        for path in sorted(READS_FIELDS)[part::10]:
            fields = READS_FIELDS[path]
            tries = [({**BODIES.get(path, {}), f: v}, v in NEVER or
                      not isinstance(v, kinds)
                      or isinstance(v, bool) and bool not in kinds)
                     for f, kinds in fields.items()
                     for v in (*VALUES, *NEVER)]
            if fields:
                tries += [(b, True) for b in ([], "x", 7, None)]
            bad += [(path, body, why) for body, wrong in tries
                    if (why := ask(path, body, wrong))]
            if fields:
                r = c.post(path, content="[" * 100_000,
                           headers={"X-CSRF-Token": c.csrf})
                assert r.status_code == 400, path
    assert bad == []
