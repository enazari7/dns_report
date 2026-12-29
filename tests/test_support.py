"""1.15.0: the role support. It answers customers: it sees what a viewer
sees, the names of the users and the Logs, and it changes nothing."""

from __future__ import annotations

import json
import pathlib
import re
import time

import pytest
from fastapi.testclient import TestClient

from smartdns_dash import auth, i18n, settings, users
from smartdns_dash.activity import store as log
from smartdns_dash.app import create_app
from smartdns_dash.config import load
from smartdns_dash.ipnames import adapter, source
from smartdns_dash.ipnames.adapter import Row
from smartdns_dash.state import AppState

PASSWORD = "who answers the phone"
ADMINS = "correct horse battery staple"
MINE, OTHER = "192.0.2.21", "192.0.2.22"


@pytest.fixture
def site(deployment, tmp_path, monkeypatch):
    """A dashboard that knows whose an address is, with a few connections in
    its log and its history. `site("support")`: that one, signed in."""
    p = pathlib.Path(deployment.config)
    p.write_text(settings.set_ini(p.read_text(), "activity", "dir",
                                  str(tmp_path / "activity")))
    cfg = load(str(p))

    async def quiet(_self):
        return None
    for name in [n for n in vars(AppState) if n.startswith("_poll_")]:
        monkeypatch.setattr(AppState, name, quiet)
    now = int(time.time())
    names = source.Names(cfg)
    with names.table.writing() as w:
        w.put([Row(MINE, "ada", now - 86400, None),
               Row(OTHER, "grace", now - 86400, None)])
        w.note({"id": "one", "ok": now, "since": w.first()})
    with names.file.changing() as d:
        d["names"] = {
            "id": "one", "url": "https://panel.example.com", "pin": "",
            "token": "made-up-token-0123456789", "kind": adapter.KIND,
            "on": True, "viewers": False, "first": True, "by": "admin",
            "created": now}
    at = now - 300
    w = log.Writer(cfg.activity_dir)
    for n in range(40):
        w.add_conn(at + n % 60, MINE, "play.game.example", 0 if n < 24 else 10,
                   10, 0.1, 2 if n < 24 else 0)
    w.flush()
    w.close()
    people = users.Users(cfg)
    for role in ("viewer", "logs", "support"):
        people.add(f"one-{role}", PASSWORD, role)
    with TestClient(create_app(cfg), follow_redirects=False) as c:
        state = c.app.state.dash

        def row(ip, bad):
            return {"ts": at, "client_ip": ip, "sni": "play.game.example",
                    "from_origin": 9, "to_origin": 9, "problem": bad,
                    "unused": False}
        records = [row(MINE, n < 24) for n in range(40)] + [
            row(f"198.51.100.{n % 9}", n < 4) for n in range(190)] + [
            row(OTHER, False) for _ in range(10)]
        state.store.add_traffic(records)

        def sign_in(role):
            c.cookies.clear()
            c.post("/login", data={
                "username": "admin" if role == "operator" else f"one-{role}",
                "password": ADMINS if role == "operator" else PASSWORD})
            c.page = c.get("/").text
            c.h = {"X-CSRF-Token": re.search(r'data-csrf="([^"]+)"',
                                             c.page)[1]}
            return c

        def look(**body):
            r = c.post("/api/activity/search", headers=c.h, json=body)
            assert r.status_code == 200, r.text
            j = r.json()
            while not j["done"]:
                time.sleep(0.05)
                j = c.get(f"/api/activity/jobs/{j['id']}").json()
            assert not j["error"], j
            return j["result"]
        c.look, c.at, c.cfg = look, at, cfg
        yield sign_in


def test_support_sees_the_panel_with_names_and_logs(site):
    c = site("support")
    assert 'data-role="support"' in c.page
    assert 'id="tab-logs"' in c.page and 'id="tab-users"' not in c.page
    for path in ("/api/overview", "/api/status", "/api/health", "/api/events",
                 "/api/audit", "/api/traffic", "/api/ping", "/api/clients",
                 "/api/domains", "/api/activity/header"):
        assert c.get(path).status_code == 200, path
    got = c.get("/api/overview").json()["now"]["users"]
    assert got["what"] == "users"
    found = c.post("/api/names/find", headers=c.h, json={"user": "ada"})
    assert found.json()["user"] == "ada"


def test_a_viewer_sees_no_name_and_no_log(site):
    c = site("viewer")
    assert 'id="tab-logs"' not in c.page
    for path in ("/api/overview", "/api/status", "/api/events", "/api/audit"):
        r = c.get(path)
        assert r.status_code == 200
        assert "ada" not in r.text and "grace" not in r.text, path
    assert c.get("/api/overview").json()["now"]["users"]["what"] == "addresses"
    assert c.get("/api/activity/header").status_code == 403


def test_what_support_is_not_shown_is_what_a_viewer_is_not_shown(site):
    """The names of the users of the panel, the peer and the tokens."""
    c = site("support")
    for path in ("/api/audit", "/api/settings", "/api/status"):
        text = c.get(path).text
        assert "made-up-token" not in text and ADMINS not in text
        assert "one-logs" not in text, path
    for path in ("/api/settings/users", "/api/settings/names",
                 "/api/settings/tokens"):
        assert c.get(path).status_code == 403, path


def test_support_is_told_who_it_is_when_refused(site):
    c = site("support")
    r = c.post("/api/destinations/hide", headers=c.h,
               json={"name": "play.game.example"})
    assert r.status_code == 403 and r.json()["detail"] == i18n.SUPPORT_READS
    entry = c.app.state.dash.store.audit_log(limit=1)[0]
    assert (entry["outcome"], entry["detail"]) == ("refused",
                                                   "support account")
    assert c.app.state.dash.choices.hidden() == {}


def test_a_search_of_support_is_in_the_audit_log_and_says_who_else(site):
    c = site("support")
    at = time.strftime("%Y-%m-%dT%H:%M", time.localtime(c.at))
    res = c.look(view="complaint", ip=MINE, at=at, window=600)
    assert res["compare"]["mine"] == {"conns": 40, "failed": 24}
    assert res["compare"]["others"] == {"conns": 200, "failed": 4,
                                        "clients": 4}
    assert res["compare"]["verdict"] == "only"
    assert [(g["group"], g["conns"], g["problems"], g["level"])
            for g in res["games"]] == [("", 40, 24, "bad")]
    # The user's page says the same.
    assert c.look(view="user", user="ada", range="today" if
                  time.localtime(c.at).tm_yday == time.localtime().tm_yday
                  else "7d")["compare"]["verdict"] == "only"
    searches = [e for e in c.app.state.dash.store.audit_log(limit=20)
                if e["action"] == "logs:search"]
    assert len(searches) == 2
    assert {e["actor"] for e in searches} == {"one-support"}


def test_the_csv_is_supports_until_an_admin_switches_it_off(site):
    def export(c):
        return c.post("/api/activity/export", headers=c.h, json={
            "view": "ip", "ip": MINE, "range": "7d"})
    c = site("support")
    assert c.get("/api/activity/header").json()["export"] is True
    assert export(c).status_code == 200
    assert c.app.state.dash.store.audit_log(limit=1)[0]["action"] == (
        "logs:export")
    assert c.post("/api/settings/users/support", headers=c.h,
                  json={"export": True}).status_code == 403
    c = site("operator")
    r = c.post("/api/settings/users/support", headers=c.h,
               json={"export": False})
    assert r.status_code == 200 and r.json()["support_export"] is False
    assert c.post("/api/settings/users/support", headers=c.h,
                  json={"export": "no"}).status_code == 400
    assert export(c).status_code == 200         # the admins' own stays
    c = site("logs")
    assert c.get("/api/activity/header").json()["export"] is True
    c = site("support")
    assert c.get("/api/activity/header").json()["export"] is False
    r = export(c)
    assert r.status_code == 403
    assert c.app.state.dash.store.audit_log(limit=1)[0]["outcome"] == "refused"


def test_support_hears_what_a_viewer_hears_and_the_names(site):
    b = site("support").app.state.dash.broadcaster
    feed = [{"client_ip": MINE, "sni": "play.game.example", "error": "of ada"}]
    assert "ada" in b.for_support("feed", feed)
    # Of the people of the panel no more than a viewer.
    for event, data in (("change", {"actor": "one-logs", "target": "x"}),
                        ("event", {"detail": f"admin and {ADMINS}"})):
        assert b.for_support(event, data) == b.for_viewer(event, data)


@pytest.mark.parametrize("role", ["support", "logs"])
def test_its_password_has_twelve_characters(cfg, role):
    people = users.Users(cfg)
    with pytest.raises(users.Refused) as e:
        people.add("helper", "elevenchars", role)
    assert e.value.code == "password"
    people.add("helper", "twelve chars", role)
    people.add("other", "eight888", "viewer")
    with pytest.raises(users.Refused):          # its own may be too short
        people.set_role("other", role)
    people.set_role("other", role, "twelve chars")
    assert people.find("other")["role"] == role


def test_support_is_kept_where_an_older_version_leaves_it_alone(cfg):
    """1.14.1 takes a role that it does not know for a damaged file, and then
    nobody could sign in."""
    people = users.Users(cfg)
    people.add("helper", PASSWORD, "support")
    people.add("second", PASSWORD, "viewer")
    data = json.loads(pathlib.Path(users.path_of(cfg.path)).read_text())
    assert [u["name"] for u in data["support"]] == ["helper"]
    assert {u["role"] for u in data["users"]} <= {"operator", "viewer", "logs"}
    assert "helper" not in {u["name"] for u in data["users"]}
    people.set_role("helper", "viewer")
    data = json.loads(pathlib.Path(users.path_of(cfg.path)).read_text())
    assert data["support"] == []
    assert "helper" in {u["name"] for u in data["users"]}


def test_the_command_makes_a_support_user(cfg, tmp_path, capsys):
    from smartdns_dash.__main__ import main
    pw = tmp_path / "pw"
    pw.write_text(PASSWORD + "\n")
    assert main(["-c", cfg.path, "user", "add", "helper", "--role", "support",
                 "--password-file", str(pw)]) == 0
    capsys.readouterr()
    assert main(["-c", cfg.path, "user", "list"]) == 0
    assert re.search(r"helper\s+support", capsys.readouterr().out)
    assert auth.verify_password(PASSWORD, json.loads(pathlib.Path(
        users.path_of(cfg.path)).read_text())["support"][0]["hash"])
