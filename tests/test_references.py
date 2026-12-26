"""Comparing the domain list with a reference server's (references.py): two
real dashboards' code, one asking the other's /api/v1/domains."""

from __future__ import annotations

import io
import json
import pathlib
import re
import time
from urllib.parse import urlsplit

import pytest

from smartdns_dash import outbound, references, settings, systems
from smartdns_dash.store import Store

URL = "https://203.0.113.80:9443"
HERE = "192.0.2.10"             # this server, as the other one sees it


@pytest.fixture
def other(tmp_path, monkeypatch, from_address):
    """Another server with a dashboard, asked for real: only the network
    between the two is pretended."""
    from fastapi.testclient import TestClient

    from smartdns_dash.app import create_app
    from smartdns_dash.config import load
    d = tmp_path / "other"
    d.mkdir()
    (d / "domains.txt").write_text(
        "game.example.com\nonly-there.example.net\n")
    (d / "config.ini").write_text(
        "[auth]\nusername = admin\npassword_hash = x\nsecret_key = "
        + "k" * 40 + f"\n[paths]\ndomains = {d / 'domains.txt'}\n"
        f"[history]\nenabled = true\npath = {d / 'history.db'}\n")
    cfg = load(str(d / "config.ini"))
    app = create_app(cfg)
    app.state.api["pause"] = 0

    class Other:
        asked, down = [], False
        domains = d / "domains.txt"

        def token(self, scopes=("domains:read",), sources=HERE, name="t"):
            return app.state.tokens.add(name, list(scopes), sources)[0]
    o = Other()
    o.app = app
    with TestClient(from_address(app, HERE),
                    base_url="https://testserver") as c:
        def ask(method, url, headers=None, body=None, pin="", timeout=5,
                most=1024):
            o.asked.append((method, url))
            if o.down:
                raise outbound.Failed("203.0.113.80 does not answer")
            r = c.request(method, urlsplit(url).path, headers=headers)
            app.state.api["kept"].clear()
            return outbound.Answer(r.status_code, dict(r.headers),
                                   r.content[:most + 1])
        monkeypatch.setattr(outbound, "ask", ask)
        yield o


@pytest.fixture
def refs(cfg, other):
    with open(cfg.domains, "w") as fh:
        fh.write("game.example.com   # ours\nonly-here.example.org\n")
    store = Store(cfg.history_path)
    yield references.References(cfg, store)
    store.close()


def test_what_each_has_and_the_other_has_not(refs, other):
    d = refs.add("DNS-A", URL + "/", other.token())
    assert (d["only_mine"], d["only_theirs"]) == (
        ["only-here.example.org"], ["only-there.example.net"])
    assert [(x["name"], x["here"], x["there"]) for x in d["other_lines"]] == [
        ("game.example.com", "game.example.com   # ours",
         "game.example.com")]
    assert "does not affect the clients" in d["message"]["en"]
    assert other.asked == [("GET", URL + "/api/v1/domains")]
    row, = refs.view(admin=True)
    assert row["last"]["only_here"] == 1 and row["auto"] is True
    # The same names, and then the same file.
    other.domains.write_text("only-here.example.org\ngame.example.com\n")
    assert "Only comments" in refs.diff("DNS-A")["message"]["en"]
    with open(refs.cfg.domains, "rb") as fh:
        other.domains.write_bytes(fh.read())
    d = refs.diff(row["id"])
    assert d["same_file"] and d["other_count"] == 0
    assert "same file" in d["message"]["en"]


def test_what_the_reference_withholds_is_no_difference(refs, other, cfg):
    """An address of its allow-list in a comment reads ••• here."""
    other.app.state.cfg.allow_ips = ["198.51.100.77"]
    text = ("game.example.com  # of 198.51.100.77, or 198.51.100.77 # x\n"
            "b.example.com  # @group one\n")
    for path in (pathlib.Path(cfg.domains), other.domains):
        path.write_text(text)
    d = refs.add("DNS-A", URL, other.token())
    assert (d["in_sync"], d["same_file"], d["other_count"]) == (True, False, 0)
    assert "withholds" in d["message"]["en"]
    assert refs.said()[0][1]["en"] == "the same names"
    # What is not the same is still said.
    for here in ("game.example.com  # of nobody\nb.example.com  # @group one\n",
                 text.replace("# x", "# y"), text.replace("one", "two"),
                 text.replace(" or ", " and "), "game.example.com  # of \n"
                 "b.example.com  # @group one\n"):
        pathlib.Path(cfg.domains).write_text(here)
        d = refs.diff("DNS-A")
        assert d["other_count"] == 1, here
        assert "Only comments" in d["message"]["en"]
    assert "198.51.100.77" not in json.dumps(refs.diff("DNS-A")["other_lines"])


def test_nothing_is_written_on_either_side(refs, other, cfg):
    ours = pathlib.Path(cfg.domains)
    before = other.domains.read_bytes(), ours.read_bytes()
    refs.add("DNS-A", URL, other.token())
    refs.diff("DNS-A")
    assert (other.domains.read_bytes(), ours.read_bytes()) == before
    assert {m for m, _u in other.asked} == {"GET"}


@pytest.mark.parametrize("token, words", [
    ({"scopes": ("monitor",)}, "domains:read"),
    ({"sources": "192.0.2.99"}, "this server's address")])
def test_it_is_asked_before_it_is_kept(refs, other, token, words):
    other.token(name="opens-the-address")
    with pytest.raises(settings.SettingsError) as e:
        refs.add("DNS-A", URL, other.token(**{"name": "x", **token}))
    assert words in e.value.msg["en"] and e.value.msg["fa"]
    assert refs.all() == []


def test_what_is_no_dashboard_of_this_version(refs, monkeypatch):
    token = "sd1_00000000_" + "a" * 43
    for status, body in ((404, b"<html>"), (200, b'{"text": 5}'),
                         (200, b"[]"), (302, b""), (200, b"[" * 5000)):
        got = outbound.Answer(status, {}, body)
        monkeypatch.setattr(outbound, "ask", lambda *a, got=got, **k: got)
        with pytest.raises(settings.SettingsError) as e:
            refs.add("DNS-A", URL, token)
        assert "1.10.0" in e.value.msg["en"]


@pytest.mark.parametrize("change", [
    {"name": "a b"}, {"url": "http://203.0.113.80:9443"},
    {"url": "https://127.0.0.1:9443"}, {"url": URL + "/?x=1"},
    {"token": "hello"}, {"pin": "12:34"}])
def test_what_is_refused_before_anybody_is_asked(refs, other, change):
    ask = {"name": "DNS-A", "url": URL, "token": other.token(), **change}
    with pytest.raises(settings.SettingsError):
        refs.add(**ask)
    assert other.asked == [] and refs.all() == []


def test_once_a_night_at_a_time_of_its_own(refs, other, monkeypatch):
    refs.add("DNS-A", URL, other.token())
    other.asked.clear()

    def at(day, hour, minute=0):
        return time.mktime((2026, 12, day, hour, minute, 0, 0, 0, -1))
    times = []
    for day in range(1, 11):
        for m in range(0, 24 * 60, 10):
            n = len(other.asked)
            refs.nightly(at(day, m // 60, m % 60))
            if len(other.asked) > n:
                times.append(m)
    assert len(times) == 10                 # once each day
    assert all(60 <= m <= 5 * 60 + 10 for m in times)
    assert len(set(times)) > 4              # and not at the same time
    # The dashboard was not running that night: not at noon instead.
    assert refs.due(at(12, 12)) == []
    refs.set_auto("DNS-A", False)
    assert refs.due(at(12, 5, 5)) == []


def test_once_a_night_also_when_nothing_can_be_written(refs, other,
                                                       monkeypatch):
    refs.add("DNS-A", URL, other.token())
    other.asked.clear()
    monkeypatch.setattr(refs.store, "set_meta", lambda *_a: False)
    for day in (5, 6):
        for minute in range(5):
            refs.nightly(time.mktime((2026, 12, day, 5, 5 + minute, 0, 0, 0,
                                      -1)))
    assert len(other.asked) == 2


def test_an_expired_token_there_is_said_in_its_words(refs, other):
    refs.add("DNS-A", URL, other.token())
    with other.app.state.tokens.file.changing() as d:
        d["tokens"][0]["expires"] = int(time.time()) - 5
    with pytest.raises(settings.SettingsError) as e:
        refs.diff("DNS-A")
    assert "expired on" in e.value.msg["en"]
    assert "expired on" in e.value.msg["fa"]


def test_a_night_that_did_not_work_is_kept_and_said(refs, other):
    refs.add("DNS-A", URL, other.token())
    other.down = True
    with pytest.raises(settings.SettingsError):
        refs.diff("DNS-A")
    last = refs.view(admin=True)[0]["last"]
    assert "does not answer" in last["failed"]["why"]["en"]
    assert last["only_here"] == 1           # what was known is still known
    # Where it is, is not for the read-only account.
    text = json.dumps(refs.view(admin=False))
    assert "203.0.113.80" not in text and "url" not in text
    assert "names only here: 1" in refs.said()[0][1]["en"]
    assert "not compared for 4 days" in refs.said(
        time.time() + 4 * 86400 + 60)[0][1]["en"]


def test_health_says_it_and_it_is_no_problem(client, other):
    dash = client.app.state.dash

    def look():
        dash.health.run([c for c in dash.health.checks()
                         if c.id == "references"])
        return next(c for c in dash.health.view()["checks"]
                    if c["id"] == "references")
    assert look()["level"] == "idle"
    dash.references.add("DNS-A", URL, other.token())
    got = look()
    assert got["level"] == "ok" and got["problems"] == []
    assert "DNS-A" in got["summary"]["en"]


def test_an_admin_adds_and_removes_on_the_page(client, other):
    def do(what, **body):
        return client.post(f"/api/settings/references/{what}", json=body,
                           headers=client.h)
    token = other.token()
    r = do("add", name="DNS-A", url=URL, token=token)
    assert r.status_code == 200, r.text
    assert r.json()["diff"]["only_theirs"]
    row, = client.get("/api/references").json()["references"]
    assert row["url"] == URL and "token" not in row
    assert do("auto", id=row["id"], on=False).json()[
        "references"][0]["auto"] is False
    assert client.get("/api/references/diff",
                      params={"id": row["id"]}).status_code == 200
    assert do("add", name="DNS-A", url=URL, token=token).status_code == 400
    assert do("remove", id=row["id"]).json()["references"] == []
    text = client.get("/api/audit").text
    assert "reference:add" in text and token not in text


def test_the_viewer_compares_and_is_not_told_where(viewer_client, other):
    c = viewer_client
    ref = c.app.state.dash.references
    ref.add("DNS-A", URL, other.token())
    row, = c.get("/api/references").json()["references"]
    assert set(row) == {"id", "name", "auto", "last"}
    r = c.get("/api/references/diff", params={"id": row["id"]})
    assert r.status_code == 200
    assert r.json()["only_theirs"] == [
        "game.example.com", "only-there.example.net"]
    assert "203.0.113.80" not in r.text
    other.down = True
    time.sleep(0)
    r = c.get("/api/references/diff", params={"id": "nobody"})
    assert r.status_code == 502 and "203.0.113.80" not in r.text


def test_a_reference_that_does_not_answer_holds_up_nothing_else(
        viewer_client, other, monkeypatch, wait_for):
    """However many ask: they wait for one question, and not in the threads
    that the sign-in and everything else need."""
    import asyncio
    import threading
    from concurrent.futures import ThreadPoolExecutor
    c = viewer_client
    refs = c.app.state.dash.references
    ids = [refs.add(n, URL, other.token(name=n))["id"] for n in "ABC"]
    go, asked = threading.Event(), []

    def slow(ref):
        asked.append(ref["name"])
        go.wait(20)
        raise settings.SettingsError("does not answer", "x")
    monkeypatch.setattr(references, "fetch", slow)

    async def two_threads():
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(2))
    c.portal.call(two_threads)
    got = []
    people = [threading.Thread(target=lambda k=k: got.append(c.get(
        "/api/references/diff", params={"id": k}).status_code))
        for k in ids * 3]
    try:
        for p in people:
            p.start()
        wait_for(lambda: asked)
        t = time.monotonic()

        async def another():
            return await asyncio.wait_for(asyncio.to_thread(int, "7"), 5)
        assert c.portal.call(another) == 7
        assert time.monotonic() - t < 5
    finally:
        go.set()
        for p in people:
            p.join(20)
    assert got == [502] * 9 and sorted(asked) == ["A", "B", "C"]


def test_nobody_waits_while_a_new_reference_is_asked(client, other,
                                                     monkeypatch):
    from smartdns_dash import oplock
    real, free = references.fetch, []

    def fetch(ref):
        with oplock.held("user"):
            free.append(True)
        return real(ref)
    monkeypatch.setattr(references, "fetch", fetch)
    r = client.post("/api/settings/references/add", json={
        "name": "A", "url": URL, "token": other.token()},
        headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 200 and free == [True]


def test_nothing_stays_of_one_that_a_command_removed(refs, other, cfg):
    refs.add("A", URL, other.token(name="a"))
    refs.add("B", URL, other.token(name="b"))
    references.References(cfg).remove("A")          # without the history
    refs.diff("B")
    assert list(json.loads(refs.store.get_meta("references"))) == [
        refs.get("B")["id"]]


def test_the_command_does_the_same(deployment, cfg, capsys, other,
                                   monkeypatch):
    from smartdns_dash import __main__ as main

    def run(*args, typed=""):
        monkeypatch.setattr("sys.stdin", io.StringIO(typed))
        code = main.main(["--config", str(deployment.config), "api",
                          "reference", *args])
        out = capsys.readouterr()
        return code, out.out + out.err
    token = other.token()
    code, out = run("add", "DNS-A", URL, typed=token + "\n")
    assert code == 0 and "only there  only-there.example.net" in out
    code, out = run("list")
    assert re.search(r"DNS-A\s+" + re.escape(URL), out) and token not in out
    assert run("compare", "DNS-A")[0] == 0
    assert run("auto", "DNS-A", "off")[0] == 0
    assert systems.kept(cfg.path).get()["references"][0]["auto"] is False
    assert run("remove", "DNS-A")[0] == 0
    assert run("remove", "DNS-A")[0] == 2
    store = Store(cfg.history_path)
    text = json.dumps(store.audit_log(50))
    store.close()
    assert "reference:add" in text and token not in text
