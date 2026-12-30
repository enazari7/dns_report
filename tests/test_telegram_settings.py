"""Settings -> Other systems: Telegram and the neighbour, over the page's
routes and from the command line. Who may see and change them, and that the
token is in no answer, no page, no log and no argument of a command."""

from __future__ import annotations

import io
import json
import pathlib

import pytest

from smartdns_dash import __main__ as cli
from smartdns_dash import neighbour, systems, telegram
from smartdns_dash.config import load

GROUP = "-1001111111111"
SET = "/api/settings/telegram/set"


def put(client, telegram_api, **more):
    r = client.post(SET, json={"token": telegram_api.token, "chat": GROUP,
                               **more})
    assert r.status_code == 200, r.text
    return r.json()


def rows(client, action):
    return [e for e in client.app.state.dash.store.audit_log(limit=100)
            if e["action"] == action]


@pytest.fixture
def client(client):
    client.headers.update(client.h)
    return client


# --------------------------------------------------------------------------
# the page's routes
# --------------------------------------------------------------------------

def test_set_test_change_and_remove(client, telegram_api):
    assert client.get("/api/settings/telegram").json()["set"] is False
    v = put(client, telegram_api, topic="2",
            kinds={"games": {"topic": "4", "chat": ""}})
    assert (v["on"], v["chat"], v["topic"]) == (True, GROUP, 2)
    assert v["kinds"] == {"games": {"chat": "", "topic": 4}}
    v = client.post("/api/settings/telegram/test").json()
    assert [r["ok"] for r in v["tested"]] == [True, True]
    v = client.post(SET, json={"on": False}).json()
    assert v["on"] is False and v["topic"] == 2
    v = client.post("/api/settings/telegram/how", json={
        "lang": "fa", "grades": {"console": 3, "dns_some": 0},
        "quiet": {"on": True, "from": "23:00", "to": "07:00"}}).json()
    assert v["lang"] == "fa" and v["how"]["quiet"]["on"]
    grades = {k["id"]: k["grade"] for g in v["groups"] for k in g["kinds"]}
    assert (grades["console"], grades["dns_some"]) == (3, 0)
    assert client.post("/api/settings/telegram/remove").json()["set"] is False
    assert client.post("/api/settings/telegram/test").status_code == 400
    # What an admin did is written down, and no ID of a group with it.
    assert [r["detail"] for r in rows(client, "telegram:set")][::-1] == [
        "token, chat, topic, kinds", "on: no"]
    assert rows(client, "telegram:how")[0]["detail"] == (
        "lang: fa, quiet: 23:00-07:00, console: 2 -> 3, dns_some: 2 -> 0")
    assert GROUP not in json.dumps(rows(client, "telegram:set"))


def test_the_token_is_in_no_answer_and_no_page(client, telegram_api):
    secret = telegram_api.token.partition(":")[2]
    said = [json.dumps(put(client, telegram_api))]
    said.append(client.post(SET, json={"token": "1:" + secret}).text)
    assert rows(client, "telegram:set")[0]["outcome"] == "refused"
    said.append(client.post("/api/settings/telegram/test").text)
    for path in ("/", "/api/settings/telegram", "/api/audit", "/api/status",
                 "/api/health/overview", "/api/settings/neighbour"):
        said.append(client.get(path).text)
    said.append(json.dumps(client.app.state.dash.store.audit_log(limit=100)))
    assert all(secret not in s for s in said)
    path = pathlib.Path(systems.path_of(client.app.state.cfg.path))
    assert secret in path.read_text() and path.stat().st_mode & 0o77 == 0


@pytest.mark.parametrize("path", [
    "telegram", "telegram/set", "telegram/how", "telegram/remove",
    "telegram/test", "neighbour", "neighbour/set", "neighbour/remove",
    "neighbour/test"])
@pytest.mark.parametrize("role", ["viewer", "support", "logs"])
def test_only_an_admin(as_role, path, role):
    c = as_role(role)
    url = f"/api/settings/{path}"
    r = c.post(url, json={}, headers=c.h) if "/" in path else c.get(url)
    assert r.status_code == 403
    page = c.get("/").text
    assert 'id="tgCard"' not in page and 'id="nbCard"' not in page


def test_an_admin_has_the_cards(client):
    page = client.get("/").text
    assert 'id="tgCard"' in page and 'id="nbCard"' in page


def test_the_neighbour(client, monkeypatch):
    monkeypatch.setattr(neighbour, "echoes", lambda host: False)
    monkeypatch.setattr(neighbour, "answers", lambda host, port: True)
    path = "/api/settings/neighbour"
    assert client.get(path).json()["set"] is False
    assert client.post(f"{path}/test").status_code == 400
    assert client.post(f"{path}/set", json={
        "host": "203.0.113.5", "port": "8443", "name": "x"}
        ).status_code == 400
    v = client.post(f"{path}/set", json={
        "host": "10.20.0.2", "port": 8443, "name": "DNS-02"}).json()
    assert v["set"] and v["name"] == "DNS-02" and not v["paired"]
    assert client.post(f"{path}/test").json()["tested"] == {
        "ping": False, "web": True, "told": None, "why": None}
    assert client.post(f"{path}/remove").json()["set"] is False


# --------------------------------------------------------------------------
# the command line
# --------------------------------------------------------------------------

@pytest.fixture
def run(deployment, monkeypatch, capsys):
    def go(*args, typed=""):
        monkeypatch.setattr("sys.stdin", io.StringIO(typed))
        code = cli.main(["--config", str(deployment.config), "api", *args])
        got = capsys.readouterr()
        return code, got.out, got.err
    return go


def test_from_the_command_line(run, telegram_api, deployment):
    secret = telegram_api.token.partition(":")[2]
    code, out, err = run("telegram", "show")
    assert code == 0 and "no bot" in out
    code, out, err = run("telegram", "set", "--group", GROUP, "--topic", "2",
                         "--kind", "games=4", "--kind", "usage=0@-1003",
                         typed=telegram_api.token + "\n")
    assert code == 0, err
    code, out, err = run("telegram", "test")
    assert code == 1 and "NOT  -1003, no topic: " in out
    assert out.count("ok  ") == 2
    # Without a token the one that is there stays.
    code, out, err = run("telegram", "set", "--kind", "usage=0",
                         "--critical", "9")
    assert code == 0, err
    assert run("telegram", "test")[0] == 0
    code, out, err = run("telegram", "how", "--lang", "fa", "--quiet",
                         "23:00-07:00", "--zone", "Europe/Berlin")
    assert code == 0, err
    assert run("telegram", "grade", "console", "3")[0] == 0
    code, out, err = run("telegram", "show")
    assert "zone: Europe/Berlin; quiet hours: 23:00-07:00" in out
    assert "critical: topic 9" in out and "usage" not in out
    code, out, err = run("telegram", "grades")
    assert "3 (default 2)  console:" in out
    assert run("telegram", "off")[0] == 0
    assert "OFF" in run("telegram", "show")[1]
    code, out, err = run("telegram", "how", "--zone", "Mars/One")
    assert code == 2 and "time zone" in err
    code, out, err = run("telegram", "set", typed="no-token\n")
    assert code == 2 and "no-token" not in out + err
    assert run("telegram", "remove")[0] == 0
    cfg = load(str(deployment.config))
    assert telegram.Telegram(cfg).current() is None
    assert secret not in json.dumps(telegram_api.asked)


def test_a_token_is_no_option_of_a_command(run, telegram_api):
    """The options of a command are for everybody on the machine to read."""
    with pytest.raises(SystemExit):
        run("telegram", "set", "--token", telegram_api.token)


def test_the_neighbour_from_the_command_line(run, monkeypatch):
    monkeypatch.setattr(neighbour, "echoes", lambda host: True)
    monkeypatch.setattr(neighbour, "answers", lambda host, port: False)
    assert "no neighbour" in run("neighbour", "show")[1]
    assert run("neighbour", "set", "10.20.0.2", "8443")[0] == 2    # no name
    code, out, err = run("neighbour", "set", "10.20.0.2", "8443", "--name",
                         "DNS-02")
    assert code == 0 and "DNS-02: set" in out
    code, out, err = run("neighbour", "test")
    assert code == 0 and "NOT  its dashboard answers" in out
    assert run("neighbour", "remove")[0] == 0
    assert run("neighbour", "remove")[0] == 2
