"""Settings: Telegram and the neighbour, over the page's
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


MAKE = "/api/settings/telegram/topics"
ALL = ["critical", "services", "network", "games", "usage", "server",
       "dashboard"]


def test_the_bot_makes_the_topics_that_are_missing(client, telegram_api):
    v = put(client, telegram_api, kinds={"games": {"topic": "4"}},
            how={"lang": "fa"})
    assert [m["id"] for m in v["missing"]] == [r for r in ALL if r != "games"]
    v = client.post(MAKE, json={"rows": ALL}).json()
    assert [m["ok"] for m in v["made"]] == [True] * 6, v["made"]
    assert v["missing"] == [] and v["kinds"]["games"]["topic"] == 4
    # In the language of the messages, each with its own number.
    names = telegram_api.groups[GROUP]["made"]
    assert names[0] == "بحرانی" and len(set(names)) == 6
    assert v["critical"] == v["made"][0]["topic"] > 9
    assert len({r["topic"] for r in v["rows"]} - {0}) == 7
    # Asked for once more, nothing is made.
    v = client.post(MAKE, json={"rows": ALL}).json()
    assert v["made"] == [] and len(telegram_api.groups[GROUP]["made"]) == 6
    assert rows(client, "telegram:topics")[-1]["detail"].startswith(
        "critical: made, services: made")
    methods = {m for m, _ in telegram_api.asked}
    assert methods == {"createForumTopic"}


@pytest.mark.parametrize("group,words", [
    ({"may_make": False}, "may not make topics"),
    ({"plain": True}, "has no topics"),
    ({"kicked": True}, "not in this group")])
def test_topics_that_cannot_be_made(client, telegram_api, group, words):
    telegram_api.groups[GROUP].update(group)
    put(client, telegram_api)
    v = client.post(MAKE, json={"rows": ALL}).json()
    # One try is enough, and nothing is kept.
    assert len(v["made"]) == 1 and words in v["made"][0]["why"]["en"], v
    assert len(v["missing"]) == 7
    assert rows(client, "telegram:topics")[0]["outcome"] == "failed"


def test_what_was_made_before_the_line_broke_is_kept(client, telegram_api):
    put(client, telegram_api)
    telegram_api.next = ["", "", "cut", "cut"]
    v = client.post(MAKE, json={"rows": ALL}).json()
    assert [m["ok"] for m in v["made"]] == [True, True, False], v["made"]
    assert [m["id"] for m in v["missing"]] == ALL[2:]
    telegram_api.next = []
    v = client.post(MAKE, json={"rows": ALL}).json()
    assert v["missing"] == [] and all(m["ok"] for m in v["made"])


def test_only_rows_that_there_are(client, telegram_api):
    put(client, telegram_api)
    for bad in ([], ["x"], None, "critical"):
        assert client.post(MAKE, json={"rows": bad}).status_code == 400


def test_one_row_is_tested_and_keeps_its_result(client, telegram_api):
    put(client, telegram_api, topic="2", critical="77",
        kinds={"games": {"topic": "4"}})
    test = "/api/settings/telegram/test"
    v = client.post(test, json={"row": "games"}).json()
    assert [(r["topic"], r["ok"]) for r in v["tested"]] == [(4, True)]
    row = {r["id"]: r for r in v["rows"]}
    assert row["games"]["test"]["ok"] is True
    assert row["critical"]["test"] is row["default"]["test"] is None
    v = client.post(test, json={"row": "critical"}).json()
    row = {r["id"]: r for r in v["rows"]}
    assert row["critical"]["test"]["ok"] is False
    assert "no such topic" in row["critical"]["test"]["why"]["en"]
    assert row["games"]["test"]["ok"] is True
    # Another topic there: what was said of the old one goes.
    v = client.post(SET, json={"critical": "5"}).json()
    assert {r["id"]: r for r in v["rows"]}["critical"]["test"] is None
    # A row without a topic of its own is that of the default one.
    v = client.post(test, json={"row": "server"}).json()
    assert v["tested"][0]["topic"] == 2
    assert client.post(test, json={"row": "x"}).status_code == 400


def test_all_is_saved_at_once_or_nothing(client, telegram_api):
    v = put(client, telegram_api, critical="3", how={
        "lang": "en", "grades": {"console": 3}})
    assert v["lang"] == "en" and v["critical"] == 3
    r = client.post(SET, json={"critical": "4", "how": {"zone": "Mars"}})
    assert r.status_code == 400
    r = client.post(SET, json={"critical": "x", "how": {"lang": "fa"}})
    assert r.status_code == 400
    v = client.get("/api/settings/telegram").json()
    assert (v["critical"], v["lang"]) == (3, "en")
    assert "console: 2 -> 3" in rows(client, "telegram:set")[-1]["detail"]


def test_a_message_as_it_would_look(client, telegram_api):
    way = "/api/settings/telegram/preview"
    now = client.get(way, params={"lang": "en", "zone": "Europe/Berlin"})
    one, over = now.json()["messages"]
    assert "Critical" in one and "Berlin" in one and "Over" in over
    fa = client.get(way, params={"lang": "fa", "zone": "Asia/Tehran"}).json()
    assert "بحرانی" in fa["messages"][0] and "تهران" in fa["messages"][0]
    assert client.get(way, params={"zone": "Mars"}).status_code == 400
    assert telegram_api.asked == []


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
    "neighbour/test", "offers", "offers/decline"])
@pytest.mark.parametrize("role", ["viewer", "support", "logs"])
def test_only_an_admin(as_role, path, role):
    c = as_role(role)
    url = f"/api/{path}" if "offers" in path else f"/api/settings/{path}"
    r = (c.post(url, json={}, headers=c.h) if "/" in path
         else c.get(url))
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


# -- what the review of 1.19.0 found -----------------------------------------

@pytest.mark.parametrize("before", [[], [""]], ids=["first", "second"])
def test_a_topic_whose_answer_was_lost_is_not_made_again(client, telegram_api,
                                                         before):
    put(client, telegram_api, how={"lang": "en"})
    telegram_api.next = [*before, "cut"]
    made = client.post(MAKE, json={"rows": ALL}).json()["made"]
    assert [m["ok"] for m in made] == [True] * len(before) + [False]
    assert "may have made" in made[-1]["why"]["en"]
    names = telegram_api.groups[GROUP]["made"]
    assert len(names) == len(set(names)) == len(before) + 1


def test_odd_rows_and_settings_are_refused(client, telegram_api):
    put(client, telegram_api)
    for rows_ in (["default"], ["critical", "default"]):
        assert client.post(MAKE, json={"rows": rows_}).status_code == 400
    assert not telegram_api.groups[GROUP].get("made")
    for how in ({"quiet": 5}, {"quiet": "x"}, {"grades": [1]}, {"grades": 3}):
        assert client.post(SET, json={"how": how}).status_code == 400, how
    assert client.post(SET, json={"how": {"quiet": None, "zone": None,
                                     "lang": "en"}}).status_code == 200
