"""Users and roles: who may sign in, what ends their sessions, and that a
dashboard of 1.9.x still finds the accounts it knows."""

from __future__ import annotations

import json
import os
import pathlib
import re
import time

import pytest

from smartdns_dash import auth, config, settings, users
from smartdns_dash.__main__ import main

PW = "a-good-password"


@pytest.fixture
def people(cfg):
    return users.Users(cfg)


def names(people) -> dict:
    return {u["name"]: u["role"] for u in people.view()}


def sign_in(c, name, password):
    c.cookies.clear()
    got = c.post("/login", data={"username": name, "password": password},
                 follow_redirects=False)
    ok = "error" not in got.headers["location"]
    if ok:
        page = c.get("/").text
        m = re.search(r'(?:data-csrf|name="csrf" value)="([^"]+)"', page)
        c.h = {"X-CSRF-Token": m.group(1) if m else ""}
    return ok


# --------------------------------------------------------------------------
# coming from 1.9.x, and going back
# --------------------------------------------------------------------------


def test_the_accounts_of_1_9_are_users_with_their_passwords(people):
    assert names(people) == {"admin": "operator", "viewer": "viewer"}
    # Nothing is written for it.
    assert not os.path.exists(people.file.path)


def test_the_update_signs_nobody_out(cfg, client):
    """A cookie made the way 1.9.x made it."""
    mark = auth.account_mark(cfg.secret_key, cfg.username, cfg.password_hash)
    token = auth.make_token(cfg.secret_key, cfg.username, 1, mark=mark)
    client.cookies.clear()
    client.cookies.set(auth.cookie_name(cfg.secret_key, False), token)
    assert client.get("/api/overview").status_code == 200


def test_1_9_finds_one_active_user_of_each_role_in_the_config(people, cfg):
    people.add("ops2", PW, "admin")
    people.add("look2", PW, "viewer")
    people.add("log1", PW, "logs")
    now = config.load(cfg.path)
    assert (now.username, now.viewer_username, now.logs_username) == (
        "admin", "viewer", "log1")
    assert auth.verify_password(PW, now.logs_password_hash)
    # The first one goes: the next active one takes the place.
    people.remove("admin")
    people.set_disabled("viewer", True)
    now = config.load(cfg.path)
    assert (now.username, now.viewer_username) == ("ops2", "look2")
    assert auth.verify_password(PW, now.password_hash)
    # A disabled user is nowhere where 1.9.x could let them in.
    assert "viewer" not in pathlib.Path(cfg.path).read_text().split(
        "[paths]")[0].replace("viewer_", "")
    assert names(people) == {"ops2": "operator", "look2": "viewer",
                             "log1": "logs", "viewer": "viewer"}


def test_a_user_is_in_one_of_the_two_files_only(people, cfg):
    people.add("ops2", PW, "admin")
    people.add("log1", PW, "logs")
    kept = {u["name"] for u in json.loads(pathlib.Path(
        people.file.path).read_text())["users"]}
    assert kept == {"ops2"}
    assert os.stat(people.file.path).st_mode & 0o777 == 0o600


def test_a_change_cut_off_between_the_two_files_is_finished(people, cfg,
                                                            monkeypatch):
    people.add("ops2", PW, "admin")

    class Killed(BaseException):
        pass

    def die(*_):
        raise Killed
    with monkeypatch.context() as m:
        m.setattr(settings, "write", die)
        # Not even the way back works: the power went.
        real, n = people.file.put, []

        def put(data):
            n.append(1)
            if len(n) > 1:
                raise Killed
            real(data)
        m.setattr(people.file, "put", put)
        with pytest.raises(Killed):
            people.remove("admin")
    after = users.Users(config.load(cfg.path))
    assert after.cfg.username == "admin"            # config.ini is as it was
    assert names(after) == {"ops2": "operator", "viewer": "viewer"}
    after.finish()
    assert config.load(cfg.path).username == "ops2"
    assert json.loads(pathlib.Path(after.file.path).read_text())[
        "moving"] is None


def test_a_change_that_cannot_be_written_changes_nothing(people, cfg,
                                                         monkeypatch):
    people.add("ops2", PW, "admin")
    before = names(people)

    def full(*_):
        raise settings.SettingsError("no space left")
    monkeypatch.setattr(settings, "write", full)
    with pytest.raises(settings.SettingsError):
        people.remove("admin")
    monkeypatch.undo()
    assert names(people) == before == names(users.Users(
        config.load(cfg.path)))


# --------------------------------------------------------------------------
# what is refused
# --------------------------------------------------------------------------


@pytest.mark.parametrize("do", [
    lambda p: p.remove("admin"), lambda p: p.set_disabled("admin", True),
    lambda p: p.set_role("admin", "viewer")])
def test_the_last_active_admin_stays(people, do):
    people.add("ops2", PW, "admin")
    people.set_disabled("ops2", True)           # does not count
    with pytest.raises(users.Refused) as exc:
        do(people)
    assert exc.value.code == "last"
    assert names(people)["admin"] == "operator"


@pytest.mark.parametrize("name,password,role,code", [
    ("Admin", PW, "viewer", "taken"),
    ("cli/root", PW, "viewer", "name"), ("api:x", PW, "viewer", "name"),
    ("", PW, "viewer", "name"), ("a b", PW, "viewer", "name"),
    ("x" * 65, PW, "viewer", "name"), ("x\n", "short", "viewer", "password"),
    ("x", PW, "root", "role"), ("x", "eleven-char", "logs", "password"),
    ("x", "y" * 2000, "viewer", "password")])
def test_what_cannot_be_a_user(people, name, password, role, code):
    with pytest.raises(users.Refused) as exc:
        people.add(name, password, role)
    assert exc.value.code == code
    assert set(names(people)) == {"admin", "viewer"}


def test_a_damaged_file_is_not_written_over_and_lets_nobody_in(cfg):
    path = pathlib.Path(users.path_of(cfg.path))
    path.write_text('{"users": [{"name": "x"')
    people = users.Users(cfg)
    assert names(people) == {"admin": "operator", "viewer": "viewer"}
    with pytest.raises(settings.SettingsError):
        people.add("ops2", PW, "admin")
    assert path.read_text() == '{"users": [{"name": "x"'


@pytest.mark.parametrize("field", ["epoch", "created", "hash", "disabled"])
def test_a_user_without_a_field_is_damage_as_well(cfg, field):
    users.Users(cfg).add("ann", PW, "admin")
    path = pathlib.Path(users.path_of(cfg.path))
    data = json.loads(path.read_text())
    del data["users"][0][field]
    path.write_text(json.dumps(data))
    people = users.Users(cfg)
    assert names(people) == {"admin": "operator", "viewer": "viewer"}
    assert people.file.trouble


def test_whoever_gets_the_role_logs_gets_a_password_long_enough(people, cfg,
                                                                client):
    people.add("ann", "8-chars!", "viewer")
    for password in ("", "8-chars!"):
        with pytest.raises(users.Refused):
            people.set_role("ann", "logs", password)
    assert names(people)["ann"] == "viewer"
    people.do("role", "ann", "a-longer-password", "logs")
    assert names(people)["ann"] == "logs"
    assert sign_in(client, "ann", "a-longer-password")
    # Any other role leaves it as it is.
    people.set_role("ann", "admin")
    assert sign_in(client, "ann", "a-longer-password")


# --------------------------------------------------------------------------
# sessions
# --------------------------------------------------------------------------


@pytest.mark.parametrize("change,again", [
    (lambda p: p.remove("ann"), False),
    (lambda p: p.set_disabled("ann", True), False),
    (lambda p: p.set_password("ann", PW + "2"), False),
    (lambda p: p.set_role("ann", "viewer"), True)])
def test_a_change_of_a_user_ends_their_sessions_at_once(client, change,
                                                        again):
    people = client.app.state.users
    people.add("ann", PW, "admin")
    assert sign_in(client, "ann", PW)
    assert client.get("/api/overview").status_code == 200
    change(people)
    assert client.get("/api/overview").status_code == 401
    assert sign_in(client, "ann", PW) is again


def test_a_session_from_before_does_not_come_back(client):
    """Disabled and enabled, another role and back: the old cookie is dead."""
    people = client.app.state.users
    people.add("ann", PW, "admin")
    assert sign_in(client, "ann", PW)
    people.set_disabled("ann", True)
    people.set_disabled("ann", False)
    assert client.get("/api/overview").status_code == 401
    assert sign_in(client, "ann", PW)
    people.set_role("ann", "viewer")
    people.set_role("ann", "admin")
    assert client.get("/api/overview").status_code == 401


def test_the_role_counts_on_every_request_and_not_the_cookie(cfg, client):
    people = client.app.state.users
    people.add("ann", PW, "viewer")
    user = people.find("ann")
    token = auth.make_token(cfg.secret_key, "ann", 1, role="operator",
                            mark=people.mark(user))
    client.cookies.clear()
    client.cookies.set(auth.cookie_name(cfg.secret_key, False), token)
    assert client.get("/api/overview").status_code == 401


def test_a_command_reaches_the_running_dashboard(cfg, client, wait_for):
    """Another process writes the files; the service looks, and the open
    pages of the user end without asking for anything."""
    app = client.app
    ended = []
    app.state.users.ended = ended.append
    other = users.Users(config.load(cfg.path))
    other.add("ops2", PW, "admin")
    other.remove("admin")
    wait_for(lambda: "admin" in ended)
    assert cfg.username == "ops2"
    assert sign_in(client, "ops2", PW)
    # The config is not "changed and waiting for a restart".
    assert not settings.staged(cfg)


def test_what_else_waits_in_the_config_still_waits(cfg, client):
    p = pathlib.Path(cfg.path)
    p.write_text(settings.set_ini(p.read_text(), "server", "port", "19555"))
    users.Users(config.load(cfg.path)).add("log1", PW, "logs")
    assert names(client.app.state.users)["log1"] == "logs"
    assert cfg.logs_username == "log1"
    assert cfg.port == 19443
    assert settings.staged(cfg)


def test_a_config_that_was_put_back_waits_for_nothing(cfg):
    """After a start with an earlier config.ini the changes of the users that
    came after it do not say that something waits, for ever."""
    p = pathlib.Path(cfg.path)
    before = p.read_bytes()
    people = users.Users(cfg)
    people.add("ops2", PW, "admin")
    people.remove("admin")              # config.ini changes with it
    assert p.read_bytes() != before
    p.write_bytes(before)
    again = config.load(cfg.path)       # the dashboard starts
    assert "admin" in users.Users(again).all()
    assert not settings.staged(again)
    # The way there is no change that waits either.
    after = users.Users(again)
    after.add("ops3", PW, "admin")
    after.remove("admin")
    assert not settings.staged(again)
    # What somebody else changes does.
    p.write_text(settings.set_ini(p.read_text(), "server", "port", "19555"))
    after.add("ops4", PW, "logs")
    assert users.Users(again).all() and settings.staged(again)


def test_only_the_users_own_streams_end():
    import asyncio

    from smartdns_dash.state import Broadcaster

    async def go():
        b = Broadcaster()
        mine = await b.subscribe("s1", user="ann")
        other = await b.subscribe("s2", user="bob")
        b.end_user("ann")
        b.end_user("")
        assert mine.get_nowait() is None and other.empty()
        assert b.count == 1
    asyncio.run(go())


# --------------------------------------------------------------------------
# signing in
# --------------------------------------------------------------------------


def test_a_disabled_user_hears_what_a_wrong_password_does(client, deployment):
    people = client.app.state.users
    people.add("ann", PW, "viewer")
    people.set_disabled("ann", True)
    client.cookies.clear()
    got = [client.post("/login", data={"username": n, "password": PW},
                       follow_redirects=False).headers["location"]
           for n in ("ann", "nobody")]
    assert got[0] == got[1] and "error=bad" in got[0]
    assert sign_in(client, "admin", deployment.password)


def test_failures_count_for_the_user_and_not_for_the_role(cfg, client):
    """Two admins: guessing at one does not slow the other down."""
    people = client.app.state.users
    people.add("ops2", PW, "admin")
    client.cookies.clear()
    addr = {"n": 0}
    # From many addresses: only the count for the account can lock.
    cfg.behind_proxy, cfg.forwarded_allow_ips = True, "testclient"

    def attempt(name, password):
        addr["n"] += 1
        return client.post("/login", data={
            "username": name, "password": password}, headers={
            "X-Forwarded-For": f"203.0.113.{addr['n']}",
            "X-Forwarded-Proto": "http"},
            follow_redirects=False).headers["location"]
    for _ in range(20):
        attempt("admin", "wrong")
    assert "error=locked" in attempt("admin", "wrong")
    assert "error" not in attempt("ops2", PW)


def test_where_a_user_signed_in_from_is_kept_by_name(cfg):
    from smartdns_dash.store import Store
    s = Store(cfg.history_path, 14)
    s.audit("ann", "login", "ok", actor_ip="192.0.2.1", detail="operator")
    s.audit("bob", "login", "ok", actor_ip="192.0.2.2", detail="operator")
    assert {(e["account"], e["ip"]) for e in s.sign_ins()} == {
        ("ann", "192.0.2.1"), ("bob", "192.0.2.2")}
    s.close()


# --------------------------------------------------------------------------
# the command
# --------------------------------------------------------------------------


def run(cfg, *args) -> int:
    return main(["-c", cfg.path, *args])


def test_the_command_makes_changes_and_writes_them_down(cfg, tmp_path,
                                                        capsys):
    f = tmp_path / "pw"
    f.write_text(PW + "\n")
    assert run(cfg, "user", "add", "ann", "--role", "admin",
               "--password-file", str(f)) == 0
    assert run(cfg, "user", "role", "ann", "viewer") == 0
    assert run(cfg, "user", "role", "ann", "logs", "--password-file",
               str(f)) == 0
    assert run(cfg, "user", "role", "ann", "viewer") == 0
    assert run(cfg, "user", "disable", "ann") == 0
    assert run(cfg, "user", "enable", "ann") == 0
    f.write_text("another-password\n")
    assert run(cfg, "user", "password", "ann", "--password-file",
               str(f)) == 0
    assert run(cfg, "user", "remove", "admin") == 2     # the last admin
    capsys.readouterr()
    assert run(cfg, "user", "list", "--json") == 0
    got = {u["name"]: u for u in json.loads(capsys.readouterr().out)}
    assert got["ann"]["role"] == "viewer" and not got["ann"]["disabled"]
    assert run(cfg, "user", "remove", "ann") == 0
    from smartdns_dash.store import Store
    s = Store(cfg.history_path, 14, read_only=True)
    rows = [(e["actor"], e["action"], e["outcome"], e["target"])
            for e in s.audit_log(50) if e["action"].startswith("user:")]
    text = json.dumps(s.audit_log(50))
    s.close()
    assert ("cli/root", "user:add", "applied", "ann") in rows
    assert ("cli/root", "user:remove", "refused", "admin") in rows
    assert ("cli/root", "user:remove", "applied", "ann") in rows
    assert len(rows) == 9
    assert PW not in text and "scrypt$" not in text


@pytest.fixture
def still(monkeypatch):
    """The dashboard does not run."""
    from smartdns_dash import identity
    monkeypatch.setattr(identity, "service_active", lambda: False)


def test_the_audit_log_says_which_role_it_was(cfg, tmp_path):
    from smartdns_dash.store import Store
    people = users.Users(cfg)
    people.add("ann", PW, "viewer")
    assert people.do("role", "ann", role="admin").startswith(
        "role viewer -> admin")
    assert people.set_disabled("ann", True)["disabled"] is False
    f = tmp_path / "pw"
    f.write_text(PW + "\n")
    assert run(cfg, "user", "role", "ann", "logs", "--password-file",
               str(f)) == 0
    s = Store(cfg.history_path)
    row = s.audit_log(1)[0]
    s.close()
    assert row["detail"].startswith("role admin -> logs, a new password")


def test_a_new_logs_account_leaves_the_one_that_is_there(cfg, tmp_path,
                                                         capsys, still):
    f = tmp_path / "pw"
    f.write_text(PW + "\n")
    users.Users(cfg).add("sara", PW, "logs")
    assert run(cfg, "logs-account", "set", "--password-file", str(f)) == 0
    now = names(users.Users(config.load(cfg.path)))
    assert now["sara"] == now["logs"] == "logs"
    assert "sara can read the activity log as well" in capsys.readouterr().out
    # The same name again: a new password, and nobody else's.
    before = users.Users(config.load(cfg.path)).all()
    f.write_text("another-good-password\n")
    assert run(cfg, "logs-account", "set", "--password-file", str(f)) == 0
    after = users.Users(config.load(cfg.path)).all()
    assert auth.verify_password("another-good-password", after["logs"]["hash"])
    assert after["sara"]["hash"] == before["sara"]["hash"]


def test_removing_a_logs_account_says_whom_and_who_is_left(cfg, capsys,
                                                           still):
    people = users.Users(cfg)
    for name in ("sara", "noc", "old"):
        people.add(name, PW, "logs")
    people.set_disabled("old", True)
    assert run(cfg, "logs-account", "remove") == 2
    err = capsys.readouterr().err
    assert "noc, old, sara" in err and "--username" in err
    assert run(cfg, "logs-account", "remove", "--username", "viewer") == 2
    assert run(cfg, "logs-account", "remove", "--username", "nobody") == 2
    capsys.readouterr()
    assert run(cfg, "logs-account", "remove", "--username", "noc") == 0
    out = capsys.readouterr().out
    assert "noc: removed" in out and "sara can read" in out
    assert "old" not in out             # is disabled, reads nothing
    now = names(users.Users(config.load(cfg.path)))
    assert "noc" not in now and {"sara", "old", "viewer", "admin"} <= set(now)


def test_a_disabled_logs_account_does_not_come_back_with_a_password(
        cfg, tmp_path, capsys, still):
    f = tmp_path / "pw"
    f.write_text(PW + "\n")
    people = users.Users(cfg)
    people.add("logs", PW, "logs")
    people.set_disabled("logs", True)
    assert run(cfg, "logs-account", "set", "--password-file", str(f)) == 2
    assert "user enable logs" in capsys.readouterr().err
    assert users.Users(config.load(cfg.path)).all()["logs"]["disabled"]


def test_a_password_of_reconfigure_says_whose_it_is(cfg, tmp_path, capsys,
                                                    still):
    from smartdns_dash.store import Store
    users.Users(cfg).add("ann", PW, "admin")
    f = tmp_path / "pw"
    f.write_text(PW + "\n")
    assert run(cfg, "reconfigure", "--password-file", str(f)) == 0
    out = capsys.readouterr().out
    assert "password_hash of 'admin'" in out
    assert "not of ann: smartdns-dashboard user password NAME" in out
    s = Store(cfg.history_path)
    row = s.audit_log(1)[0]
    s.close()
    assert "[auth] password_hash renewed (of admin)" in row["detail"]


def test_the_logs_account_command_does_not_take_a_users_name(cfg, tmp_path,
                                                             capsys):
    users.Users(cfg).add("ann", PW, "admin")
    f = tmp_path / "pw"
    f.write_text(PW + "\n")
    assert run(cfg, "logs-account", "set", "--username", "ann",
               "--password-file", str(f)) == 2
    assert "name of its own" in capsys.readouterr().err


# --------------------------------------------------------------------------
# Settings -> Users
# --------------------------------------------------------------------------


def do(c, what, **body):
    return c.post(f"/api/settings/users/{what}", json=body, headers=c.h)


def test_an_admin_manages_users_from_the_page(client):
    r = do(client, "add", name="ann", password=PW, role="viewer")
    assert r.status_code == 200, r.text
    got = {u["name"]: u for u in r.json()["users"]}
    assert got["ann"]["role"] == "viewer" and got["ann"]["created"]
    assert got["admin"]["you"] and got["admin"]["last_login"]
    assert "scrypt$" not in r.text and PW not in r.text
    assert do(client, "role", name="ann", role="admin").status_code == 200
    assert do(client, "disable", name="ann").status_code == 200
    assert do(client, "enable", name="ann").status_code == 200
    assert do(client, "password", name="ann", password="x").status_code == 400
    assert do(client, "remove", name="ann").status_code == 200
    rows = [(e["actor"], e["action"], e["outcome"], e["target"])
            for e in client.get("/api/audit").json()["entries"]
            if e["action"].startswith("user:")]
    assert rows == [("admin", "user:remove", "applied", "ann"),
                    ("admin", "user:password", "refused", "ann"),
                    ("admin", "user:enable", "applied", "ann"),
                    ("admin", "user:disable", "applied", "ann"),
                    ("admin", "user:role", "applied", "ann"),
                    ("admin", "user:add", "applied", "ann")]


def test_nobody_shuts_themselves_out(client):
    do(client, "add", name="ops2", password=PW, role="admin")
    for what, more in (("remove", {}), ("disable", {}),
                       ("role", {"role": "viewer"})):
        r = do(client, what, name="admin", **more)
        assert r.status_code == 409 and "That is you" in r.json()[
            "detail"]["en"], what
    assert client.get("/api/overview").status_code == 200


def test_the_users_are_for_admins_only(viewer_client):
    assert viewer_client.get("/api/settings/users").status_code == 403


def test_not_while_an_update_runs(client, monkeypatch):
    from smartdns_dash import i18n
    monkeypatch.setattr(client.app.state.dash, "updating",
                        lambda: i18n.M("busy", "busy"))
    r = do(client, "add", name="ann", password=PW, role="viewer")
    assert r.status_code == 409
    assert "ann" not in names(client.app.state.users)


def test_never_two_epochs_alike(monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 1.0)
    assert users._next({"epoch": 5000}) == 5001
