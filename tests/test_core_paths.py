"""The data paths under load and the allow-list's text: what waits for what,
what is refused and written down, and what a comment may contain."""

from __future__ import annotations

import ast
import asyncio
import pathlib
import sqlite3
import threading
import time

import pytest

from smartdns_dash import app as appmod
from smartdns_dash import i18n
from smartdns_dash import state as statemod
from smartdns_dash.sources import domains as dom
from smartdns_dash.sources import peer, sysinfo
from smartdns_dash.sources import portwatch as pw
from smartdns_dash.state import AppState, Broadcaster
from smartdns_dash.store import Store

ROOT = pathlib.Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------
# C1: long reads of the history beside the writer
# --------------------------------------------------------------------------

def _store_with_traffic(tmp_path) -> Store:
    s = Store(str(tmp_path / "h.db"))
    now = time.time()
    s.add_traffic([{"ts": now - i * 60, "client_ip": f"198.51.100.{i % 5}",
                    "sni": f"h{i % 3}.example.com", "from_origin": 10,
                    "to_origin": 5} for i in range(50)])
    return s


def test_history_reads_do_not_wait_for_the_writer(tmp_path):
    s = _store_with_traffic(tmp_path)
    got = {}

    def read():
        got["series"] = s.traffic_series(6)
        got["client"] = s.traffic_series(6, "198.51.100.1")
        got["talkers"] = s.top_talkers(6)
        got["snis"] = s.top_snis(6)
        got["rate"] = s.problem_rate(60)
        got["failing"] = s.failing_snis(60)
        got["audit"] = s.audit_log()
        got["seen"] = s.domains_seen()
        got["stats"] = s.stats()

    with s._lock:                   # the writer is busy for as long as it is
        t = threading.Thread(target=read)
        t.start()
        t.join(5)
        waited = t.is_alive()
    t.join()
    assert not waited
    assert sum(r["conns"] for r in got["talkers"]) == 50
    assert len(got["snis"]) == 3 and got["rate"]["conns"] == 50
    assert got["stats"]["counts"]["traffic"] > 0


def test_what_was_written_is_read_at_once(tmp_path):
    s = _store_with_traffic(tmp_path)
    s.audit("op", "add", "applied", "a.example.com")
    assert [e["target"] for e in s.audit_log()] == ["a.example.com"]


def test_one_client_over_a_long_window_has_an_index(tmp_path):
    s = _store_with_traffic(tmp_path)
    plan = s._conn.execute(
        "EXPLAIN QUERY PLAN SELECT bucket, conns FROM traffic "
        "WHERE bucket >= 0 AND client_ip = ? ORDER BY bucket",
        ("198.51.100.1",)).fetchall()
    assert "traffic_client" in " ".join(str(tuple(r)) for r in plan)


def test_a_store_opened_read_only_still_reads(tmp_path):
    _store_with_traffic(tmp_path).close()
    ro = Store(str(tmp_path / "h.db"), read_only=True)
    assert sum(r["conns"] for r in ro.top_talkers(6)) == 50


# The calls that wait for a lock, a file or another process. In an `async
# def` route they would stop every other request and every live stream.
BLOCKING = {"dom.parse", "dom.list_backups", "dom.diff_backup",
            "dom.active_names", "dom.backup_by_hand", "read_file",
            "read_backup",
            "peermod.compare", "_backup_path", "state.record_change"}


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return _name(node.value) + "." + node.attr
    return node.id if isinstance(node, ast.Name) else "?"


@pytest.mark.parametrize("file", ["app.py", "lists_api.py", "peer_routes.py"])
def test_async_routes_do_no_blocking_work_on_the_event_loop(file):
    tree = ast.parse((ROOT / "src/smartdns_dash" / file).read_text("utf-8"))
    found = []
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.AsyncFunctionDef):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Call):
                name = _name(node.func)
                if name == "asked":         # it calls the read it is given
                    name = _name(node.args[0])
                if name in BLOCKING or name.startswith("state.store.") or (
                        name.startswith("reads.") and name not in (
                            "reads.lookup_of", "reads.own_resolver")):
                    found.append(f"{fn.name}: {name}() line {node.lineno}")
    assert found == []


# --------------------------------------------------------------------------
# C3: a comment stays on its line
# --------------------------------------------------------------------------

BREAKS = ["\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028",
          "\u2029", "\x00", "\x1b"]


@pytest.mark.parametrize("brk", BREAKS, ids=[hex(ord(c)) for c in BREAKS])
@pytest.mark.parametrize("action", ["add", "disable"])
def test_a_comment_cannot_start_a_line_of_its_own(deployment, brk, action):
    path = str(deployment.domains)
    text = f"ticket 12{brk}evil.example.net"
    plan = (dom.build_add_plan(path, "b.example.net", comment=text)
            if action == "add" else
            dom.build_disable_plan(path, "codmwest.com", text))
    assert plan.ok and brk not in plan.rendered
    assert "ticket 12" in plan.rendered
    assert dom.apply_plan(plan, path, str(deployment.backups),
                          str(deployment.update_script), [])["ok"]
    raw = deployment.domains.read_bytes()
    text_now = raw.decode("utf-8")
    assert dom.parse(path).normalized() == dom.normalize_text(text_now)
    assert "evil.example.net" not in dom.normalize_text(text_now)
    # Every reader sees as many lines as parse() does.
    assert len(text_now.splitlines()) == len(dom.parse(path).lines)
    assert peer.compare(path, text_now, "a", "b")["in_sync"]


def test_persian_in_a_comment_keeps_its_joiners(deployment):
    plan = dom.build_add_plan(str(deployment.domains), "b.example.net",
                              comment="می\u200cشود")
    assert "می\u200cشود" in plan.rendered


def test_a_list_is_read_the_same_way_everywhere():
    """parse() ends a line at "\\n" only; the compare must too."""
    text = "a.example.com  # x\x0bevil.example.net\nb.example.com\r\n"
    assert dom.normalize_text(text) == ["a.example.com", "b.example.com"]


def test_the_peers_list_arrives_as_it_is(tmp_path, monkeypatch):
    """Text mode would make a line of a lone carriage return."""
    f = tmp_path / "domains.txt"
    data = b"a.example.com  # x\revil.example.net\r\nb.example.com # \xe9\n"
    f.write_bytes(data)
    monkeypatch.setattr(peer.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(peer, "ssh_command",
                        lambda *a: ["sh", "-c", a[-1]])
    text = peer.fetch_via_ssh("192.0.2.2", path=str(f))
    assert dom.to_bytes(text) == data
    got = peer.compare(str(f), text, "a", "b")
    assert got["in_sync"] and got["their_sha256"] == got["my_sha256"]
    assert got["their_lines"] == got["my_lines"] == 2


# --------------------------------------------------------------------------
# C4: the pollers have threads of their own
# --------------------------------------------------------------------------

def test_the_log_poller_does_not_wait_for_slow_calls(cfg, monkeypatch):
    async def go():
        state = AppState(cfg)
        release = threading.Event()
        read = asyncio.Event()
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(state.tailer, "read_new",
                            lambda: loop.call_soon_threadsafe(read.set) or [])
        # Applies, SSH and probes started from pages fill the shared pool.
        slow = [asyncio.create_task(asyncio.to_thread(release.wait, 30))
                for _ in range(64)]
        await asyncio.sleep(0.2)
        task = asyncio.create_task(state._poll_logs())
        try:
            await asyncio.wait_for(read.wait(), 5)
        finally:
            release.set()
            task.cancel()
            await asyncio.gather(*slow, return_exceptions=True)
            state._pool.shutdown()
    asyncio.run(go())


# --------------------------------------------------------------------------
# C6: an address is an address
# --------------------------------------------------------------------------

SCOPED = ["fe80::1%eth0", "2001:db8::1%x or tcp port 22", "2001:db8::1%1"]


@pytest.mark.parametrize("addr", SCOPED)
def test_an_ipv6_scope_id_is_not_an_address(addr):
    assert appmod._plausible_ip(addr) is False
    with pytest.raises(ValueError):
        pw.build_filter(addr, [53])
    assert appmod._plausible_ip("2001:db8::1")
    assert "host 2001:db8::1" in pw.build_filter("2001:db8::1", [53])


def test_the_api_refuses_a_scope_id(client):
    r = client.get("/api/traffic", params={"client_ip": SCOPED[1]})
    assert r.status_code == 400


# --------------------------------------------------------------------------
# C8 and K5: a refused apply keeps its plan, and is written down
# --------------------------------------------------------------------------

def _preview(client, domain="dl.newgame.net") -> dict:
    return client.post("/api/domains/preview", headers=client.h, json={
        "action": "add", "domain": domain}).json()


def _audit(client, action: str) -> list[dict]:
    return client.get("/api/audit", params={"action": action}).json()[
        "entries"]


def test_a_plan_outlives_a_busy_moment(client):
    p = _preview(client)
    lock = client.app.state.dash.write_lock
    with lock:
        r = client.post("/api/domains/apply", headers=client.h,
                        json={"token": p["token"], "confirm": p["target"]})
    assert r.status_code == 409
    assert r.json()["detail"]["fa"]
    r = client.post("/api/domains/apply", headers=client.h,
                    json={"token": p["token"], "confirm": p["target"]})
    assert r.status_code == 200 and r.json()["ok"] is True
    refused = [e for e in _audit(client, "add") if e["outcome"] == "refused"]
    assert len(refused) == 1 and refused[0]["target"] == "dl.newgame.net"
    assert "Another change" in refused[0]["detail"]


def _no_status(monkeypatch, state) -> None:
    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(state, "_status_once", full)


def test_a_change_that_was_written_is_not_answered_with_an_error(
        client, deployment, monkeypatch):
    """The status is made anew after it, and that may fail by itself."""
    _no_status(monkeypatch, client.app.state.dash)
    p = _preview(client)
    r = client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": p["target"]})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert "dl.newgame.net" in deployment.domains.read_text()
    assert "No space left" in client.app.state.dash.status_cache["error"]
    name = client.get("/api/backups").json()["backups"][0]["name"]
    plan = client.post("/api/backups/restore/preview", headers=client.h,
                       json={"name": name}).json()
    r = client.post("/api/backups/restore", headers=client.h,
                    json={"token": plan["token"], "confirm": name})
    assert r.status_code == 200 and r.json()["ok"] is True
    assert "dl.newgame.net" not in deployment.domains.read_text()


def test_every_refused_apply_is_in_the_audit_log(client):
    r = client.post("/api/domains/apply", headers=client.h,
                    json={"token": "nope", "confirm": "x"})
    assert r.status_code == 400
    assert r.json()["detail"] == i18n.PLAN_EXPIRED
    p = _preview(client)
    r = client.post("/api/domains/apply", headers=client.h,
                    json={"token": p["token"], "confirm": "dl.newgame"})
    assert r.status_code == 400 and "dl.newgame.net" in r.json()["detail"][
        "fa"]
    [expired] = _audit(client, "domains/apply")
    assert expired["outcome"] == "refused" and "expired" in expired["detail"]
    [typo] = _audit(client, "add")
    assert typo["outcome"] == "refused" and "exactly" in typo["detail"]


def test_every_refused_restore_is_in_the_audit_log(client, deployment):
    p = _preview(client)
    assert client.post("/api/domains/apply", headers=client.h, json={
        "token": p["token"], "confirm": p["target"]}).json()["ok"]
    name = client.get("/api/backups").json()["backups"][0]["name"]
    plan = client.post("/api/backups/restore/preview", headers=client.h,
                       json={"name": name}).json()
    r = client.post("/api/backups/restore", headers=client.h,
                    json={"token": plan["token"], "confirm": "restore"})
    assert r.status_code == 400 and r.json()["detail"] == \
        i18n.type_to_confirm(name)
    with client.app.state.dash.write_lock:
        r = client.post("/api/backups/restore", headers=client.h,
                        json={"token": plan["token"], "confirm": name})
    assert r.status_code == 409
    got = [(e["outcome"], e["target"]) for e in _audit(client, "restore")]
    assert got == [("refused", name)] * 2


def test_every_refused_apply_to_both_is_in_the_audit_log(client, cfg):
    r = client.post("/api/domains/apply-both", headers=client.h,
                    json={"token": "nope", "confirm": "x"})
    assert r.status_code == 400 and r.json()["detail"] == i18n.PEER_NOT_SET
    cfg.peer_enabled, cfg.peer_host = True, "192.0.2.2"
    r = client.post("/api/domains/apply-both", headers=client.h,
                    json={"token": "nope", "confirm": "x"})
    assert r.status_code == 400 and r.json()["detail"] == i18n.PLAN_EXPIRED
    p = _preview(client)
    r = client.post("/api/domains/apply-both", headers=client.h,
                    json={"token": p["token"], "confirm": "typo"})
    assert r.status_code == 400
    with client.app.state.dash.write_lock:
        client.app.state.dash.peer_test = {
            "ok": True, "ssh": True, "version": "1.5.2", "reason": None,
            "args": client.app.state.dash._peer_args(), "ts": time.time()}
        r = client.post("/api/domains/apply-both", headers=client.h,
                        json={"token": p["token"], "confirm": p["target"]})
    assert r.status_code == 409
    assert [e["outcome"] for e in _audit(client, "domains/apply-both")] == [
        "refused", "refused"]
    assert [e["outcome"] for e in _audit(client, "mirror:add")] == [
        "refused", "refused"]


# --------------------------------------------------------------------------
# C9: what reaches the page is in both languages
# --------------------------------------------------------------------------

@pytest.mark.parametrize("method, path, body", [
    ("get", "/api/traffic?client_ip=nope", None),
    ("get", "/api/client/nope", None),
    ("get", "/api/lookup?name=a.example.com&resolver=nope", None),
    ("get", "/api/logs/nope", None),
    ("get", "/api/backups/diff?name=nope", None),
    ("get", "/api/peer/diff", None),
    ("post", "/api/probe", {"domain": "-"}),
    ("post", "/api/watch", {"client_ip": "nope"}),
    ("post", "/api/peer/paste", {"text": "x" * 2_000_001}),
    ("post", "/api/domains/preview", {"action": "nope"}),
    ("post", "/api/portwatch", {"action": "nope"}),
    ("post", "/api/portwatch", {"action": "start"}),
])
def test_refusals_are_in_both_languages(client, method, path, body):
    kw = {"headers": client.h, "json": body} if method == "post" else {}
    r = getattr(client, method)(path, **kw)
    assert 400 <= r.status_code < 500
    d = r.json()["detail"]
    assert isinstance(d, dict) and d["en"] and d["fa"] != d["en"], d


def test_an_error_of_the_peer_is_isolated_in_persian(client, cfg,
                                                     monkeypatch):
    cfg.peer_enabled, cfg.peer_host = True, "192.0.2.2"

    def fails(*a):
        raise peer.PeerError("ssh: connect to host 192.0.2.2 port 22: "
                             "Connection refused")
    monkeypatch.setattr(peer, "fetch_via_ssh", fails)
    d = client.get("/api/peer/diff").json()["detail"]
    assert "\u2066ssh: connect" in d["fa"] and "Connection refused" in d["en"]


def test_how_long_ago_is_said_in_persian_too(tmp_path):
    f = tmp_path / "domains.txt"
    f.write_text("a.example.com\n")
    st = sysinfo.staleness("sniproxy", [str(f)], {
        "started_at": time.time() - 600})
    assert st["stale"]
    assert "10m ago" in st["message"]["en"]
    assert "ago" not in st["message"]["fa"]
    assert "۱۰ دقیقه پیش" in st["message"]["fa"]


# --------------------------------------------------------------------------
# C10: every tab gets the same text, made once
# --------------------------------------------------------------------------

def test_a_batch_is_serialized_once_for_every_tab(monkeypatch):
    made = []
    real = statemod.sse_frame
    monkeypatch.setattr(statemod, "sse_frame",
                        lambda e, d: made.append(e) or real(e, d))

    async def go():
        b = Broadcaster()
        tabs = [await b.subscribe() for _ in range(5)]
        await b.publish("feed", [{"seq": 1, "sni": "a.example.com"}])
        return [await q.get() for q in tabs]
    items = asyncio.run(go())
    assert made == ["feed"]
    assert {i.frame for i in items} == {
        'event: feed\ndata: [{"seq": 1, "sni": "a.example.com"}]\n\n'}
    assert appmod._sse(*items[0]) == items[0].frame


def test_the_history_never_raises_on_odd_text(tmp_path):
    s = Store(str(tmp_path / "h.db"))
    s.audit("op", "dedupe", "applied", diff="+a.example.com  # caf\udce9\n",
            detail="\ud800")
    [row] = s.audit_log()
    assert row["diff"] == "+a.example.com  # caf\ufffd\n"
    assert s._exec("SELECT ?", ("\udce9",)) is None


def test_sqlite_refuses_lone_surrogates():
    """Why the store cleans text up first."""
    with pytest.raises(UnicodeEncodeError):
        sqlite3.connect(":memory:").execute("SELECT ?", ("\udce9",))


# --------------------------------------------------------------------------
# 1.9.1: refusals that are written down, and plans that keep to their route
# --------------------------------------------------------------------------

BODY_ROUTES = {
    "/api/domains/preview": "domains/preview",
    "/api/domains/apply": "domains/apply",
    "/api/backups/restore": "restore",
    "/api/backups/restore/preview": "preview:restore",
    "/api/probe": "probe",
    "/api/portwatch": "portwatch",
    "/api/watch": "watch",
    "/api/events/ack": "ack-event",
    "/api/peer/paste": "peer-paste",
    "/api/peer/sync/preview": "preview:sync",
    "/api/peer/sync/apply": "sync",
}


def test_a_body_that_is_no_json_object_is_refused_and_written_down(cfg):
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    with TestClient(create_app(cfg), raise_server_exceptions=False) as c:
        c.post("/login", data={"username": "admin",
                               "password": "correct horse battery staple"})
        h = {"X-CSRF-Token": c.get("/").text.split('data-csrf="')[1]
             .split('"')[0]}
        for path, action in BODY_ROUTES.items():
            for body in ({"json": [1]}, {"json": "x"},
                         {"content": b"{not json"}):
                r = c.post(path, headers=h, **body)
                assert r.status_code == 400, (path, body, r.text)
                assert r.json()["detail"]["fa"], path
            got = [e["outcome"] for e in c.get("/api/audit", params={
                "action": action}).json()["entries"]]
            assert got == ["refused"] * 3, (path, got)


def test_a_restore_of_a_name_that_is_no_backup_is_written_down(client):
    r = client.post("/api/backups/restore/preview", headers=client.h,
                    json={"name": "../../etc/passwd"})
    assert r.status_code == 404
    [e] = _audit(client, "preview:restore")
    assert (e["outcome"], e["target"]) == ("refused", "../../etc/passwd")
    assert "not found" in e["detail"]


def _sync_plan(deployment) -> dom.Plan:
    import hashlib
    import secrets
    here = deployment.domains.read_bytes()
    return dom.Plan(token=secrets.token_urlsafe(18), action="sync",
                    target="PEER-01", ok=True, direction="pull",
                    file_sha256=hashlib.sha256(here).hexdigest(),
                    peer_sha256="0" * 64, rendered="other.example\n",
                    diff="x")


def test_a_plan_is_applied_only_by_the_route_it_was_made_for(
        client, cfg, deployment):
    import os
    st = client.app.state.dash
    before = deployment.domains.read_bytes()
    cfg.peer_enabled, cfg.peer_host = True, "192.0.2.2"
    sync = _sync_plan(deployment)
    st.plans.put(sync)
    for path in ("/api/domains/apply", "/api/domains/apply-both"):
        r = client.post(path, headers=client.h,
                        json={"token": sync.token, "confirm": "PEER-01"})
        assert r.status_code == 400, path
        assert r.json()["detail"] == i18n.PLAN_OTHER_ROUTE
    # Still there for its own route.
    assert st.plans.take(sync.token) is sync
    add = _preview(client)
    r = client.post("/api/peer/sync/apply", headers=client.h,
                    json={"token": add["token"], "confirm": add["target"]})
    assert r.status_code == 400 and r.json()["detail"] == i18n.PLAN_OTHER_ROUTE
    assert deployment.domains.read_bytes() == before
    assert os.listdir(deployment.backups) == []
    got = [(e["action"], e["outcome"]) for e in client.get(
        "/api/audit").json()["entries"] if e["action"] != "login"]
    assert got == [("sync", "refused"), ("domains/apply-both", "refused"),
                   ("domains/apply", "refused")]
    # ...and the plan of an addition is still good for its own.
    r = client.post("/api/domains/apply", headers=client.h,
                    json={"token": add["token"], "confirm": add["target"]})
    assert r.status_code == 200 and r.json()["ok"] is True


def test_no_backup_is_made_for_a_plan_of_another_kind(deployment):
    import os
    got = dom.apply_plan(_sync_plan(deployment), str(deployment.domains),
                         str(deployment.backups), str(deployment.update_script),
                         [])
    assert got["ok"] is False and os.listdir(deployment.backups) == []
    assert got["steps"] == [] and got["error"] == i18n.PLAN_OTHER_ROUTE
