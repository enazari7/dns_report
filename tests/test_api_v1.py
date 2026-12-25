"""/api/v1 for other systems (apiv1.py) and its tokens (systems.py): who gets
in and to what, that it gives way to the rest, and that every answer is what
the served OpenAPI document says."""

from __future__ import annotations

import itertools
import json
import os
import pathlib
import re
import threading
import time
import types

import pytest

from smartdns_dash import apidoc, apiv1, systems
from smartdns_dash.activity import store as logstore

FAR = "203.0.113.50"                # another system, over HTTPS
LAN = "192.168.7.8"                 # one in a private network
CLIENT, OTHER = "198.51.100.23", "198.51.100.40"
ALL = list(systems.SCOPES)


@pytest.fixture
def server(cfg, tmp_path):
    """A server with something to tell: traffic, an event, a log."""
    cfg.activity_dir = str(tmp_path / "activity")
    now = int(time.time())
    w = logstore.Writer(cfg.activity_dir)
    for i in range(7):
        w.add_dns(now - 600 + i * 60, CLIENT, "game.example.com", 1, 0, True)
    w.add_dns(now - 500, CLIENT, "bad.example.org", 1, 2, False)
    w.add_dns(now - 500, OTHER, "game.example.com", 1, 0, True)
    w.add_conn(now - 450, CLIENT, "game.example.com", 9000, 800, 3.0, 0)
    w.flush()
    w.close()
    return cfg


@pytest.fixture
def api(server, from_address, monkeypatch):
    """`api(FAR)` is a client there; `api.token(...)` makes a token."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    # Not how busy the machine is that runs the tests.
    monkeypatch.setattr(apiv1, "pressure", lambda: 0.0)
    app = create_app(server)
    app.state.api["pause"] = 0
    # Only what a test opens is open: nothing is closed behind its back.
    dash = app.state.dash
    dash._alerts_once = dash._close_only = lambda _status: None
    with TestClient(app) as own:
        store = app.state.dash.store
        now = time.time()
        store.add_traffic([
            {"ts": now - 400 * i, "client_ip": ip, "sni": "game.example.com",
             "bytes_tx": 1000, "bytes_rx": 50, "problem": i == 1}
            for i in range(4) for ip in (CLIENT, OTHER)])
        store.open_event("service:x:down", "service", "critical", "x",
                         {"en": "x is down", "fa": "x"})
        made = []

        class Api:
            pass

        def at(addr, https=True, token=None):
            c = TestClient(from_address(app, addr), base_url=(
                "https" if https else "http") + "://testserver")
            made.append(c)
            if token:
                c.headers["Authorization"] = "Bearer " + token
            return c

        def token(scopes=ALL, sources=FAR, name="billing", days=30):
            return app.state.tokens.add(name, scopes, sources, days)[0]
        got = Api()
        got.at, got.token, got.app, got.store, got.own = (
            at, token, app, store, own)
        yield got


def codes(r):
    return r.status_code, r.json().get("code")


# --------------------------------------------------------------------------
# who gets in
# --------------------------------------------------------------------------

def test_a_token_opens_its_scopes_and_nothing_else(api):
    t = api.token(["monitor"])
    c = api.at(FAR, token=t)
    assert c.get("/api/v1/status").status_code == 200
    for path, scope in (("alerts", "alerts"), ("traffic", "traffic"),
                        (f"traffic/clients/{CLIENT}", "traffic"),
                        ("logs/search?ip=" + CLIENT, "logs"),
                        ("domains", "domains:read")):
        r = c.get("/api/v1/" + path)
        assert codes(r) == (403, "scope") and scope in r.json()["message"]
    # Nothing of the dashboard itself: it is no session.
    for path in ("/api/status", "/api/settings", "/api/domains"):
        assert c.get(path).status_code in (401, 403), path


def test_a_session_is_no_token(client, from_address):
    client.app.state.tokens.add("x", ALL, "127.0.0.1")
    client.app.state.api["pause"] = 0
    from fastapi.testclient import TestClient
    c = TestClient(from_address(client.app, "127.0.0.1"))
    c.cookies = client.cookies
    assert c.get("/api/overview").status_code == 200
    assert codes(c.get("/api/v1/status")) == (401, "token")


def test_a_token_works_from_its_own_addresses_only(api):
    t = api.token(sources="203.0.113.48/28")
    api.token(name="other", sources=OTHER)
    assert api.at(FAR, token=t).get("/api/v1/server").status_code == 200
    # On another token's list: in through the door, and no further.
    assert codes(api.at(OTHER, token=t).get("/api/v1/server")) == (
        403, "address")
    # On nobody's list: not even whether the token is a good one.
    for sent in (t, "nonsense", None):
        r = api.at("192.0.2.200", token=sent).get("/api/v1/server")
        assert codes(r) == (403, "address")
    # And it opens no sign-in page to that address.
    api.app.state.cfg.allow_ips = ["192.0.2.0/24"]
    assert api.at(FAR).get("/login").status_code == 403


def test_the_dashboards_allow_list_is_not_the_apis(api):
    """An address that may open the dashboard has no token by that."""
    api.app.state.cfg.allow_ips = [OTHER]
    api.token()
    assert api.at(OTHER).get("/login").status_code == 200
    assert codes(api.at(OTHER).get("/api/v1/status")) == (403, "address")


def test_over_plain_http_only_from_a_private_address(api):
    t = api.token(sources=f"{FAR}, {LAN}, 127.0.0.1")
    assert codes(api.at(FAR, https=False, token=t).get("/api/v1/server")) == (
        403, "https")
    for addr in (LAN, "127.0.0.1", "::ffff:" + LAN):
        r = api.at(addr, https=False, token=t).get("/api/v1/server")
        assert r.status_code == 200, addr


def test_what_a_proxy_says_of_the_connection_counts(api):
    cfg = api.app.state.cfg
    cfg.behind_proxy, cfg.forwarded_allow_ips = True, "192.0.2.7"
    t = api.token()
    c = api.at("192.0.2.7", https=False, token=t)
    said = {"X-Forwarded-For": FAR}
    assert codes(c.get("/api/v1/server", headers={
        **said, "X-Forwarded-Proto": "http"})) == (403, "https")
    assert c.get("/api/v1/server", headers={
        **said, "X-Forwarded-Proto": "https"}).status_code == 200


def test_a_revoked_or_expired_token_stops_at_once(api):
    t = api.token(["monitor"])
    api.token(name="other")             # keeps the address on a list
    c = api.at(FAR, token=t)
    assert c.get("/api/v1/server").status_code == 200
    # By another process, as the command does.
    systems.Tokens(api.app.state.cfg).revoke("billing")
    assert codes(c.get("/api/v1/server")) == (401, "token")
    t = api.token(["monitor"])
    with api.app.state.tokens.file.changing() as d:
        d["tokens"][-1]["expires"] = int(time.time()) - 1
    assert codes(api.at(FAR, token=t).get("/api/v1/server")) == (
        401, "token")


def test_wrong_tokens_are_written_down_once_and_do_not_lock_anybody_out(api):
    good = api.token()
    bad = good[:-1] + ("a" if good[-1] != "a" else "b")
    c = api.at(FAR, token=bad)
    got = [codes(c.get("/api/v1/server")) for _ in range(8)]
    assert got[0] == (401, "token") and got[-1] == (429, "rate")
    rows = api.store.audit_log(50, action="token:use")
    assert [(e["actor"], e["outcome"], e["actor_ip"]) for e in rows] == [
        ("api:?", "refused", FAR)]
    assert bad not in json.dumps(api.store.audit_log(500))
    # The good token of the same address goes on, and so do its people.
    assert api.at(FAR, token=good).get("/api/v1/server").status_code == 200
    r = api.at(FAR).post("/login", data={
        "username": "admin", "password": "correct horse battery staple"},
        follow_redirects=False)
    assert "error" not in r.headers["location"]


def test_a_token_is_kept_as_a_hash_and_root_only(api):
    t = api.token()
    path = pathlib.Path(systems.path_of(api.app.state.cfg.path))
    text = path.read_text()
    assert t not in text and t.rpartition("_")[2] not in text
    assert systems.digest(t) in text
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("change, word", [
    ({"scopes": []}, "scope"), ({"scopes": ["write"]}, "scope"),
    ({"sources": ""}, "addresses"), ({"sources": "0.0.0.0/0"}, "restriction"),
    ({"sources": "0.0.0.0/1"}, "restriction"), ({"sources": "nope"}, "nope"),
    ({"days": 0}, "days"), ({"days": 99999}, "days"),
    ({"name": "a b"}, "name"), ({"name": "billing"}, "already")])
def test_a_token_that_makes_no_sense_is_refused(api, change, word):
    api.token()
    ask = {"name": "x", "scopes": ["monitor"], "sources": FAR, "days": 5,
           **change}
    with pytest.raises(systems.Refused) as e:
        api.app.state.tokens.add(**ask)
    assert word in e.value.msg["en"] and e.value.msg["fa"]
    assert len(api.app.state.tokens.live()) == 1


def test_when_a_token_was_last_used_outlives_a_restart(api):
    t = api.token()
    tokens = api.app.state.tokens
    assert tokens.view(api.store.get_meta)[0]["last_used"] is None
    api.at(FAR, token=t).get("/api/v1/server")
    again = systems.Tokens(api.app.state.cfg)
    row, = again.view(api.store.get_meta)
    assert time.time() - row["last_used"] < 60 and row["last_from"] == FAR
    assert "sha256" not in row


# --------------------------------------------------------------------------
# the answers
# --------------------------------------------------------------------------

def check(value, schema, doc, at="answer"):
    """Is `value` what the schema says? Also that nothing is in it that the
    document does not name."""
    if "$ref" in schema:
        name = schema["$ref"].rpartition("/")[2]
        return check(value, doc["components"]["schemas"][name], doc, at)
    if "anyOf" in schema:
        if value is None:
            assert {"type": "null"} in schema["anyOf"], at
            return None
        return check(value, schema["anyOf"][0], doc, at)
    if "const" in schema:
        assert value == schema["const"], at
        return None
    kind = {"string": str, "integer": int, "number": (int, float),
            "boolean": bool, "array": list, "object": dict}[schema["type"]]
    assert isinstance(value, kind), (at, value)
    assert not (isinstance(value, bool) and kind is not bool), at
    if "enum" in schema:
        assert value in schema["enum"], (at, value)
    if schema.get("format") == "date-time":
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value), at
    if kind is list:
        for i, x in enumerate(value):
            check(x, schema["items"], doc, f"{at}[{i}]")
    elif kind is dict and "properties" in schema:
        assert set(schema["required"]) <= set(value), (at, value)
        for k, v in value.items():
            assert k in schema["properties"], f"{at}.{k} is not documented"
            check(v, schema["properties"][k], doc, f"{at}.{k}")
    elif kind is dict:
        for k, v in value.items():
            check(v, schema["additionalProperties"], doc, f"{at}.{k}")
    return None


def z(ts):
    return apiv1.iso(ts)


def test_every_answer_is_what_the_document_says(api, monkeypatch):
    from smartdns_dash import checks
    monkeypatch.setattr(api.app.state.dash, "status_cache",
                        api.app.state.dash._status_once())
    api.app.state.dash.sampler.sample()
    api.app.state.dash.health.run([
        c for c in api.app.state.dash.health.checks() if c.id == "references"])
    assert checks
    c = api.at(FAR, token=api.token())
    doc = c.get("/api/v1/openapi.json").json()
    assert doc["servers"] == [{"url": "/api/v1"}]
    now = int(time.time())
    asked = {
        "/server": "", "/status": "", "/health": "", "/ping": "?hours=6",
        "/resources": "?hours=3", "/alerts": "", "/domains": "",
        "/traffic": "", "/traffic/clients": "?limit=5&sort=conns",
        "/traffic/clients/{ip}": "", "/logs/search": f"?ip={CLIENT}",
        "/logs/complaint": f"?ip={CLIENT}&at={z(now - 450)}"}
    assert set(asked) | {"/jobs/{job_id}", "/openapi.json"} == set(
        doc["paths"])
    got = {}
    for path, query in asked.items():
        r = c.get("/api/v1" + path.replace("{ip}", CLIENT) + query)
        assert r.status_code == 200, (path, r.text)
        says = doc["paths"][path]["get"]["responses"]["200"]["content"]
        check(r.json(), says["application/json"]["schema"], doc, path)
        got[path] = r.json()
    assert got["/status"]["services"] and got["/status"]["resources"]
    assert got["/status"]["open_alerts"] == len(got["/alerts"]["open"])
    assert "x is down" in [a["detail"] for a in got["/alerts"]["open"]]
    assert got["/health"]["checks"]
    assert got["/traffic"]["total"]["conns"] == 8
    assert got["/traffic"]["total"]["bytes_down"] == sum(
        x["bytes_down"] for x in got["/traffic"]["series"])
    assert {x["ip"] for x in got["/traffic/clients"]["clients"]} == {
        CLIENT, OTHER}
    assert got["/traffic/clients/{ip}"]["total"]["conns"] == 4
    assert got["/logs/search"]["total"] == 9
    assert got["/logs/complaint"]["findings"]
    assert got["/domains"]["names"] == len(
        set(re.findall(r"^[^#\s]+", got["/domains"]["text"], re.M)))


def test_a_webhook_is_what_the_document_says_too(api):
    from smartdns_dash import webhooks
    doc = apidoc.document()
    hook = webhooks.Webhook(api.app.state.cfg)
    ev, = api.store.open_events()
    for event, alert in (("alert.opened", webhooks.alert(ev)),
                         ("heartbeat", None), ("test", None)):
        check(hook._delivery(event, alert, time.time()),
              doc["components"]["schemas"]["Delivery"], doc)


def test_every_route_is_documented_and_the_other_way_round(api):
    real = {(m, r.path.removeprefix("/api/v1")) for r in api.app.routes
            for m in getattr(r, "methods", None) or ()
            if r.path.startswith(apiv1.PREFIX)}
    said = {(m.upper(), p) for p, x in apidoc.PATHS.items()
            for m in x if m != "parameters"}
    assert real == said
    text = json.dumps(apidoc.document())
    for kind, name in set(re.findall(r"#/components/(\w+)/(\w+)", text)):
        assert name in apidoc.document()["components"][kind]


def test_the_viewers_filter_and_secrets_have_no_part_in_it(api):
    """An answer over the API names no secret of the dashboard."""
    cfg = api.app.state.cfg
    c = api.at(FAR, token=api.token())
    text = "".join(c.get("/api/v1/" + p).text for p in (
        "server", "status", "health", "alerts", "openapi.json"))
    for secret in (cfg.secret_key, cfg.password_hash, cfg.metrics_token):
        assert secret and secret not in text


def test_an_answer_that_did_not_change_is_an_empty_304(api):
    c = api.at(FAR, token=api.token())
    for path in ("server", "domains", "alerts", "status"):
        r = c.get("/api/v1/" + path)
        tag = r.headers["etag"]
        assert "private" in r.headers["cache-control"]
        again = c.get("/api/v1/" + path, headers={"If-None-Match": tag})
        assert (again.status_code, again.content) == (304, b""), path
    with open(api.app.state.cfg.domains, "a") as fh:
        fh.write("new.example.org\n")
    api.app.state.api["kept"].clear()
    r = c.get("/api/v1/domains", headers={"If-None-Match": tag})
    assert r.status_code == 200 and "new.example.org" in r.json()["text"]


def test_ten_that_ask_cost_what_one_does(api, monkeypatch):
    calls = []
    state = api.app.state.dash
    real = state.overview
    monkeypatch.setattr(state, "overview",
                        lambda: calls.append(1) or real())
    c = api.at(FAR, token=api.token())
    for _ in range(10):
        assert c.get("/api/v1/status").status_code == 200
    assert len(calls) == 1


@pytest.mark.parametrize("path, code", [
    ("traffic?start=yesterday", "time"),
    ("traffic?start=2026-12-24T10:00:00Z&end=2026-12-24T09:00:00Z", "range"),
    ("traffic?start=2026-10-01T00:00:00Z&end=2026-12-01T00:00:00Z", "range"),
    ("traffic?hours=5", "query"), ("traffic/clients/nobody", "query"),
    ("traffic/clients?limit=0", "query"),
    ("traffic/clients?limit=1001", "query"),
    ("traffic/clients?limit=0000001009999999", "query"),
    ("traffic/clients?sort=client_ip", "query"),
    ("ping?hours=5", "query"), ("alerts?since=x", "query"),
    ("logs/search", "query"), ("logs/search?ip=x", "query"),
    ("logs/search?ip=198.51.100.23&username=ann", "query"),
    ("logs/search?ip=198.51.100.23&cursor=abc", "query"),
    ("logs/search?ip=198.51.100.23&failed=yes", "query"),
    ("logs/search?domain=example.com&start=2026-12-01T00:00:00Z"
     "&end=2026-12-03T00:00:00Z", "range"),
    ("logs/complaint?ip=198.51.100.23", "query"),
    ("logs/complaint?ip=198.51.100.23&at=now", "time")])
def test_a_wrong_question_is_a_422_that_says_so(api, path, code):
    r = api.at(FAR, token=api.token()).get("/api/v1/" + path)
    assert codes(r) == (422, code), r.text
    assert r.json()["message"]


def test_the_pages_of_a_search_are_all_its_rows_once(api):
    c = api.at(FAR, token=api.token())
    ask = f"/api/v1/logs/search?ip={CLIENT}&limit=4"
    seen, at, pages = [], "", 0
    api.app.state.api["seldom"].burst = 99
    api.app.state.api["seldom"]._have.clear()
    while True:
        r = c.get(ask + (f"&cursor={at}" if at else "")).json()
        assert len(r["rows"]) <= 4 and r["total"] == 9
        seen += [json.dumps(x) for x in r["rows"]]
        at, pages = r["next"], pages + 1
        if not at:
            break
    assert (pages, len(seen), len(set(seen))) == (3, 9, 9)
    one = c.get(f"/api/v1/logs/search?ip={CLIENT}&kind=dns&failed=true")
    row, = one.json()["rows"]
    assert (row["name"], row["rcode"]) == ("bad.example.org", "SERVFAIL")


def test_every_look_into_the_log_is_in_the_audit_log(api):
    c = api.at(FAR, token=api.token())
    c.get(f"/api/v1/logs/search?ip={CLIENT}")
    c.get(f"/api/v1/logs/complaint?ip={CLIENT}&at={z(time.time() - 60)}")
    rows = api.store.audit_log(50, action="logs:search")
    assert [(e["actor"], e["actor_ip"]) for e in rows] == [
        ("api:billing", FAR)] * 2
    assert all(CLIENT in e["target"] for e in rows)
    assert "over the API" in rows[0]["detail"]


def test_what_changed_since_a_cursor(api):
    c = api.at(FAR, token=api.token())
    first = c.get("/api/v1/alerts").json()
    assert [a["fingerprint"] for a in first["changed"]] == ["service:x:down"]
    # Time goes on; something ends, something begins.
    later = time.time() + 60
    api.store.close_event("service:x:down", now=later)
    api.store.open_event("disk:/", "disk", "warning", "/", {"en": "full"},
                         now=later + 1)
    api.app.state.api["kept"].clear()
    r = c.get(f"/api/v1/alerts?since={first['next']}").json()
    assert [(a["fingerprint"], bool(a["resolved_at"]))
            for a in r["changed"]] == [("service:x:down", True),
                                       ("disk:/", False)]
    assert int(r["next"]) > int(first["next"])
    # One at a time comes to all of them as well, by `next` as it is, also
    # when many changed at one moment.
    for i in range(3):
        api.store.open_event(f"disk:/{i}", "disk", "warning", "/", {},
                             now=later + 2)
    at, seen = "0", []
    for _ in range(6):
        api.app.state.api["kept"].clear()
        r = c.get("/api/v1/alerts", params={"since": at, "limit": 1}).json()
        seen += [a["fingerprint"] for a in r["changed"]]
        at = r["next"]
    assert seen == ["service:x:down", "disk:/", "disk:/0", "disk:/1",
                    "disk:/2"]
    # At the end it is a time again, a little before: what was written late
    # is not missed.
    assert at.isdigit() and int(at) == int((later + 2 - 5) * 1000)
    for bad in ("1.5", "-1", "1.5-", "1-2", "9" * 16, "1.5-2-3"):
        assert codes(c.get("/api/v1/alerts", params={"since": bad})) == (
            422, "query"), bad


# --------------------------------------------------------------------------
# it gives way
# --------------------------------------------------------------------------

def test_a_token_may_ask_so_often_and_is_told_when_again(api):
    a = api.at(FAR, token=api.token())
    got = [a.get("/api/v1/server") for _ in range(32)]
    assert [r.status_code for r in got[:30]] == [200] * 30
    assert codes(got[-1]) == (429, "rate")
    assert 1 <= int(got[-1].headers["retry-after"]) <= 3
    # Each has its own count.
    b = api.at(FAR, token=api.token(name="other"))
    assert b.get("/api/v1/server").status_code == 200


def test_long_queries_run_one_at_a_time_at_the_lowest_priority(
        api, monkeypatch):
    from smartdns_dash.activity import reads
    running, most, nice = [0], [0], []

    def slow(*_a, **_k):
        running[0] += 1
        most[0] = max(most[0], running[0])
        if hasattr(os, "getpriority"):
            nice.append(os.getpriority(os.PRIO_PROCESS,
                                       threading.get_native_id()))
        time.sleep(0.15)
        running[0] -= 1
        return {"rows": [], "total": 0, "next": None}
    monkeypatch.setattr(reads, "rows", slow)
    tokens = [api.token(name=f"t{i}") for i in range(3)]
    out = []

    def ask(t):
        out.append(api.at(FAR, token=t).get(
            f"/api/v1/logs/search?ip={CLIENT}").status_code)
    threads = [threading.Thread(target=ask, args=(t,)) for t in tokens]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert out == [200] * 3 and most == [1]
    assert not nice or set(nice) == {19}


@pytest.fixture
def stuck(api, monkeypatch):
    """A search that goes on until it is told to stop."""
    from smartdns_dash.activity import reads
    begun, let, stopped = threading.Event(), threading.Event(), []

    def slow(_cfg, _q, _f, stop, **_k):
        begun.set()
        while not let.is_set():
            if stop():
                stopped.append(1)
                break
            time.sleep(0.01)
        return {"rows": [], "total": 0, "next": None}
    monkeypatch.setattr(reads, "rows", slow)
    api.app.state.api["wait"] = 0.1
    api.begun, api.let, api.stopped = begun, let, stopped
    yield api
    let.set()


ASK = f"/api/v1/logs/search?ip={CLIENT}"


def test_what_takes_longer_is_fetched_afterwards(stuck):
    c = stuck.at(FAR, token=stuck.token())
    r = c.get(ASK)
    assert r.status_code == 202 and r.json()["done"] is False
    where = r.headers["location"]
    assert where == f"/api/v1/jobs/{r.json()['job']}"
    assert int(r.headers["retry-after"]) >= 1
    assert c.get(where).status_code == 202
    # Not another token's.
    other = stuck.at(FAR, token=stuck.token(name="other"))
    assert codes(other.get(where)) == (404, "job")
    assert codes(other.delete(where)) == (404, "job")
    stuck.let.set()
    for _ in range(100):
        r = c.get(where)
        if r.status_code == 200:
            break
        time.sleep(0.02)
    assert r.json()["rows"] == []


def test_a_cancelled_query_stops(stuck, wait_for):
    c = stuck.at(FAR, token=stuck.token())
    where = c.get(ASK).headers["location"]
    assert c.delete(where).status_code == 204
    assert wait_for(lambda: stuck.stopped)
    assert codes(c.get(where)) == (404, "job")


def test_a_query_is_given_up_after_its_time(stuck, wait_for, monkeypatch):
    long = stuck.app.state.api["long"]
    monkeypatch.setattr(type(long), "MAX_S", 0.2)
    c = stuck.at(FAR, token=stuck.token())
    where = c.get(ASK).headers["location"]
    assert wait_for(lambda: stuck.stopped)
    assert wait_for(lambda: c.get(where).status_code != 202)
    assert codes(c.get(where)) == (422, "too_long")


def test_one_runs_and_one_waits_for_each_token(stuck):
    api = stuck.app.state.api
    api["seldom"].burst = 99
    c = stuck.at(FAR, token=stuck.token())
    assert [c.get(ASK).status_code for _ in range(2)] == [202, 202]
    assert codes(c.get(ASK)) == (429, "busy")
    # And so many for all of them together.
    got = [codes(stuck.at(FAR, token=stuck.token(name=f"n{i}")).get(ASK))
           for i in range(5)]
    assert got[0] == (202, None) and got[-1] == (429, "busy")


def test_too_many_long_queries_in_a_minute(api):
    c = api.at(FAR, token=api.token())
    got = [codes(c.get(ASK)) for _ in range(4)]
    assert got == [(200, None)] * 3 + [(429, "rate")]


def test_no_long_query_while_programs_wait_for_a_processor(api, monkeypatch):
    monkeypatch.setattr(apiv1, "pressure", lambda: 80.0)
    c = api.at(FAR, token=api.token())
    r = c.get(ASK)
    assert codes(r) == (429, "server_busy")
    assert int(r.headers["retry-after"]) >= 30
    # What is there already is given all the same.
    assert c.get("/api/v1/status").status_code == 200


def test_more_than_a_day_of_traffic_is_a_long_query(api, monkeypatch):
    c = api.at(FAR, token=api.token())
    now = time.time()
    monkeypatch.setattr(apiv1, "pressure", lambda: 80.0)
    day = f"/api/v1/traffic?end={z(now)}&start="
    assert c.get(day + z(now - 80000)).status_code == 200
    assert codes(c.get(day + z(now - 3 * 86400))) == (429, "server_busy")
    monkeypatch.setattr(apiv1, "pressure", lambda: 0.0)
    r = c.get(day + z(now - 3 * 86400))
    assert r.status_code == 200 and r.json()["total"]["conns"] == 8


def test_whoever_is_refused_waits_for_it(api):
    api.app.state.api["pause"] = 0.3
    c = api.at(FAR, token=api.token(["monitor"]))
    t = time.monotonic()
    assert c.get("/api/v1/server").status_code == 200
    quick = time.monotonic() - t
    t = time.monotonic()
    assert c.get("/api/v1/alerts").status_code == 403
    assert time.monotonic() - t >= 0.3 > quick


# --------------------------------------------------------------------------
# the command, the page, the firewall, another server's copy
# --------------------------------------------------------------------------

@pytest.fixture
def cli(deployment, capsys):
    from smartdns_dash import __main__ as main

    def run(*args):
        code = main.main(["--config", str(deployment.config), "api", "token",
                          *args])
        out = capsys.readouterr()
        return code, out.out, out.err
    return run


def test_the_command_makes_lists_and_revokes(cli, cfg):
    code, out, _ = cli("add", "billing", "--scopes", "monitor,alerts",
                       "--from", FAR, "--days", "9")
    token, = re.findall(r"^sd1_\S+$", out, re.M)
    assert code == 0 and systems.Tokens(cfg).find(token)
    code, out, _ = cli("list")
    assert "billing" in out and token not in out and "never" in out
    row, = json.loads(cli("list", "--json")[1])
    assert row["scopes"] == ["monitor", "alerts"] and row["by"] == "cli"
    assert cli("add", "billing", "--scopes", "monitor", "--from",
               FAR)[0] == 2
    assert cli("revoke", "billing")[0] == 0
    assert systems.Tokens(cfg).find(token) is None
    assert cli("revoke", "billing")[0] == 2
    from smartdns_dash.store import Store
    store = Store(cfg.history_path)
    rows = [(e["action"], e["outcome"], e["target"])
            for e in store.audit_log(20)]
    text = json.dumps(store.audit_log(20))
    store.close()
    assert rows == [("token:revoke", "refused", "billing"),
                    ("token:revoke", "applied", "billing"),
                    ("token:add", "refused", "billing"),
                    ("token:add", "applied", "billing")]
    assert token not in text


def test_an_admin_makes_and_revokes_one_on_the_page(client):
    def do(what, **body):
        return client.post(f"/api/settings/tokens/{what}", json=body,
                           headers=client.h)
    r = do("add", name="billing", scopes=["monitor"], sources=FAR, days=3)
    assert r.status_code == 200, r.text
    token = r.json()["token"]
    assert client.app.state.tokens.find(token)["by"] == "admin"
    later = client.get("/api/settings/tokens")
    assert token not in later.text and "sha256" not in later.text
    assert later.json()["tokens"][0]["name"] == "billing"
    assert do("add", name="x", scopes=["monitor"],
              sources="").status_code == 400
    assert do("revoke", name="billing").json()["tokens"] == []
    text = client.get("/api/audit").text
    assert token not in text and "token:add" in text


def test_tokens_are_for_admins_only(viewer_client):
    assert viewer_client.get("/api/settings/tokens").status_code == 403


def test_a_tokens_address_gets_through_the_firewall(cfg):
    from smartdns_dash import firewall
    cfg.bind, cfg.allow_ips = ["0.0.0.0"], ["192.0.2.5", "127.0.0.1"]
    tokens = systems.Tokens(cfg)
    tokens.add("billing", ["monitor"], f"{FAR}, 127.0.0.1")
    assert firewall.systems(cfg) == [FAR]
    assert FAR in firewall._named(cfg)
    # Nobody on the allow-list: the token's address is opened all the same.
    cfg.allow_ips = []
    assert firewall._named(cfg) == [FAR]
    cfg.behind_proxy = True
    assert firewall.systems(cfg) == []
    cfg.behind_proxy = False
    tokens.revoke("billing")
    assert firewall.systems(cfg) == []


def test_an_expired_tokens_address_goes_from_the_firewall(api, monkeypatch):
    dash, synced = api.app.state.dash, []
    said = {"state": "active", "failed": [], "rules": []}
    monkeypatch.setattr(dash, "firewall_sync",
                        lambda cfg, actor: synced.append(actor) or said)
    api.token()
    dash.look_at_tokens()
    assert synced == []
    with api.app.state.tokens.file.changing() as d:
        d["tokens"][-1]["expires"] = int(time.time()) - 1
    dash.look_at_tokens()
    dash.look_at_tokens()
    assert synced == ["dashboard"]


RULE = {"source": FAR, "port": 9443, "proto": "tcp"}


@pytest.mark.parametrize("trouble", [
    {"state": "active", "failed": [f"from {FAR} port 9443: no"],
     "rules": [RULE]},
    {"state": "unknown", "failed": [], "rules": []}])
def test_a_rule_that_ufw_did_not_take_away_is_tried_again(
        api, monkeypatch, trouble):
    from smartdns_dash import state
    dash, at, clock = api.app.state.dash, [], [1000.0]
    says = [trouble]
    monkeypatch.setattr(dash, "firewall_sync",
                        lambda cfg, actor: at.append(clock[0]) or says[0])
    monkeypatch.setattr(state, "time", types.SimpleNamespace(**{
        **vars(time), "monotonic": lambda: clock[0]}))
    api.token()
    dash.look_at_tokens()
    with api.app.state.tokens.file.changing() as d:
        d["tokens"][-1]["expires"] = int(time.time()) - 1

    def minutes(n):
        for _ in range(n):
            dash.look_at_tokens()
            clock[0] += 60
    minutes(8)
    # Not every minute: each one that fails is a line in the audit log.
    assert [(t - 1000) / 60 for t in at] == [0, 1, 3, 7]
    minutes(300)
    assert max(b - a for a, b in itertools.pairwise(at)) <= 3660
    # Another token that ends does not wait for that.
    api.token(name="other", sources=OTHER)
    minutes(1)
    with api.app.state.tokens.file.changing() as d:
        d["tokens"][-1]["expires"] = int(time.time()) - 1
    n = len(at)
    minutes(1)
    assert len(at) == n + 1
    # Its rule is gone; what else ufw refuses is no reason to go on.
    says[0] = {"state": "active", "failed": ["from 2001:db8::5 port 9443: no"],
               "rules": []}
    minutes(62)
    n = len(at)
    minutes(120)
    assert len(at) == n


def test_the_advice_for_a_token_is_not_that_of_the_allow_list(api):
    with pytest.raises(systems.Refused) as e:
        api.app.state.tokens.add("x", ["monitor"], "0.0.0.0/0")
    assert "empty" not in e.value.msg["en"] and "خالی" not in e.value.msg["fa"]
    with pytest.raises(systems.Refused) as e:
        api.app.state.tokens.add("n" * 65, ["monitor"], FAR)
    assert "64" in e.value.msg["en"] and "۶۴" in e.value.msg["fa"]
    api.app.state.tokens.add("noc@" + "n" * 60, ["monitor"], FAR)


def test_traffic_waits_for_its_turn_outside_the_shared_threads(
        api, monkeypatch):
    import asyncio
    import threading
    from concurrent.futures import ThreadPoolExecutor
    go, began = threading.Event(), threading.Event()

    def slow(*_a, **_k):
        began.set()
        go.wait(20)
        return []
    monkeypatch.setattr(api.store, "traffic_between", slow)

    async def two_threads():
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(2))
    api.own.portal.call(two_threads)
    t, got = api.token(), []

    async def call(ip):
        import httpx
        async with httpx.AsyncClient(transport=httpx.ASGITransport(
                api.app, client=(FAR, 1)), base_url="https://testserver",
                headers={"Authorization": "Bearer " + t}) as c:
            got.append((await c.get(
                f"/api/v1/traffic/clients/{ip}")).status_code)
    waiting = [api.own.portal.start_task_soon(call, f"192.0.2.{i}")
               for i in range(1, 5)]
    try:
        assert began.wait(10)

        async def another():
            return await asyncio.wait_for(asyncio.to_thread(int, "7"), 5)
        assert api.own.portal.call(another) == 7
    finally:
        go.set()
        for w in waiting:
            w.result(20)
    assert got == [200] * 4


def test_a_damaged_file_lets_nobody_in_and_is_not_written_over(cfg):
    path = pathlib.Path(systems.path_of(cfg.path))
    path.write_text('{"tokens": [{"id": "x"}]}')
    tokens = systems.Tokens(cfg)
    assert tokens.live() == [] and tokens.file.trouble
    with pytest.raises(systems.SettingsError):
        tokens.add("x", ["monitor"], FAR)
    assert path.read_text() == '{"tokens": [{"id": "x"}]}'
