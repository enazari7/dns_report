"""The single-file installer: it builds, verifies itself, survives a
text-mode transfer, and refuses a damaged payload.

These used to be shell steps in CI. As tests they also run locally.
"""

from __future__ import annotations

import importlib.util
import io
import os
import pathlib
import re
import subprocess
import sys
import types
import urllib.error

import pytest

import smartdns_dash

ROOT = pathlib.Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def installer(tmp_path_factory) -> pathlib.Path:
    out = tmp_path_factory.mktemp("installer") / "install.py"
    subprocess.run([sys.executable, str(ROOT / "tools" / "build_installer.py"),
                    "--out", str(out)], check=True, cwd=ROOT,
                   capture_output=True)
    return out


def _check(path: pathlib.Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(path), "--check-only"],
                          capture_output=True, text=True, timeout=60)


def test_payload_verifies(installer):
    r = _check(installer)
    assert r.returncode == 0, r.stdout + r.stderr


def test_payload_survives_crlf_conversion(installer, tmp_path):
    crlf = tmp_path / "crlf.py"
    crlf.write_bytes(installer.read_bytes().replace(b"\n", b"\r\n"))
    r = _check(crlf)
    assert r.returncode == 0, r.stdout + r.stderr


def test_a_damaged_payload_is_refused(installer, tmp_path):
    s = installer.read_text(encoding="utf-8")
    i = s.index("PAYLOAD = ") + 400
    bad = tmp_path / "bad.py"
    bad.write_text(s[:i] + ("A" if s[i] != "A" else "B") + s[i + 1:],
                   encoding="utf-8")
    assert _check(bad).returncode != 0


def _run(path: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(path), *args],
                          capture_output=True, text=True, timeout=60)


@pytest.fixture
def installer_module(installer):
    """install.py imported rather than run, to call its steps directly."""
    spec = importlib.util.spec_from_file_location("built_installer", installer)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_unit_yields_to_dns_and_the_proxy():
    unit = (ROOT / "deploy" / "smartdns-dashboard.service").read_text()
    service = unit.split("[Service]")[1].split("[Install]")[0]
    settings = dict(re.findall(r"^(\w+)=(.*)$", service, flags=re.M))
    wanted = {"Nice": "10", "CPUWeight": "20", "IOWeight": "20",
              "MemoryMax": "512M", "CPUQuota": "60%"}
    assert {k: settings.get(k) for k in wanted} == wanted


def test_reinstalling_replaces_the_unit_and_reloads_systemd(
        installer_module, tmp_path, monkeypatch):
    live = tmp_path / "live.service"
    live.write_text("[Service]\nNice=0\n")
    monkeypatch.setattr(installer_module, "UNIT", str(live))
    seen = []

    def fake_run(cmd, **kw):
        # What systemd would read at this moment.
        seen.append((cmd, live.read_text()))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(installer_module, "run", fake_run)
    installer_module.install_unit(str(ROOT / "deploy"))
    (cmd, unit_at_reload), = seen
    assert cmd == ["systemctl", "daemon-reload"]
    assert "Nice=10" in unit_at_reload


def test_a_failed_daemon_reload_stops_the_install(
        installer_module, tmp_path, monkeypatch):
    monkeypatch.setattr(installer_module, "UNIT", str(tmp_path / "u.service"))
    monkeypatch.setattr(
        installer_module, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "no bus"))
    with pytest.raises(SystemExit):
        installer_module.install_unit(str(ROOT / "deploy"))


# --------------------------------------------------------------------------
# the app in the virtualenv
# --------------------------------------------------------------------------

def _old_layout(app_dir):
    """What 1.3.0 left: the package next to the virtualenv, not in it."""
    (app_dir / "smartdns_dash").mkdir(parents=True)
    (app_dir / "smartdns_dash" / "__init__.py").write_text(
        '__version__ = "1.3.0"\n')


@pytest.fixture
def app_dir(installer_module, tmp_path, monkeypatch):
    d = tmp_path / "opt"
    _old_layout(d)
    monkeypatch.setattr(installer_module, "APP_DIR", str(d))
    monkeypatch.setattr(installer_module, "COMMAND",
                        str(tmp_path / "bin" / "smartdns-dashboard"))
    return d


def test_an_upgraded_app_runs_from_any_directory_and_on_the_path(
        installer_module, app_dir, tmp_path):
    tree = tmp_path / "tree"
    installer_module.extract(str(tree))
    venv = app_dir / "venv"
    subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    installer_module.install_app(str(tree), str(venv))
    installer_module.link_command(str(venv))

    # The old dashboard may still be running from it at this point.
    assert (app_dir / "smartdns_dash").exists()
    installer_module.remove_leftovers()
    # The leftover copy would win over the installed one when run from there.
    assert not (app_dir / "smartdns_dash").exists()
    for cmd in ([str(venv / "bin" / "python"), "-m", "smartdns_dash"],
                [str(tmp_path / "bin" / "smartdns-dashboard")]):
        for cwd in ("/", str(app_dir)):
            r = subprocess.run([*cmd, "--version"], cwd=cwd, text=True,
                               capture_output=True, env={"PATH": "/usr/bin"})
            assert r.stdout.strip() == smartdns_dash.__version__, r.stderr
    site, = venv.glob("lib/python*/site-packages/smartdns_dash")
    shipped = {p.relative_to(tree / "smartdns_dash")
               for p in (tree / "smartdns_dash").rglob("*") if p.is_file()}
    installed = {p.relative_to(site) for p in site.rglob("*")
                 if p.is_file() and p.suffix != ".pyc"}
    assert installed == shipped


def test_a_failed_app_install_leaves_the_old_copy_in_place(
        installer_module, app_dir, tmp_path, monkeypatch):
    installer_module.extract(str(tmp_path / "tree"))
    monkeypatch.setattr(
        installer_module, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "disk full"))
    with pytest.raises(SystemExit):
        installer_module.install_app(str(tmp_path / "tree"),
                                     str(app_dir / "venv"))
    assert (app_dir / "smartdns_dash" / "__init__.py").exists()


def test_the_command_link_replaces_a_link_but_never_a_file(
        installer_module, app_dir, tmp_path):
    cmd = tmp_path / "bin" / "smartdns-dashboard"
    cmd.parent.mkdir()
    cmd.symlink_to("/nonexistent/old")
    installer_module.link_command(str(app_dir / "venv"))
    assert cmd.readlink() == app_dir / "venv" / "bin" / "smartdns-dashboard"
    cmd.unlink()
    cmd.write_text("#!/bin/sh\n")
    installer_module.link_command(str(app_dir / "venv"))
    assert not cmd.is_symlink()


def test_the_unit_starts_the_installed_command():
    """`python -m` would pick up a copy lying in the working directory."""
    unit = (ROOT / "deploy" / "smartdns-dashboard.service").read_text()
    assert "ExecStart=/opt/smartdns-dashboard/venv/bin/smartdns-dashboard run" \
        in unit


def test_the_new_password_is_passed_on_stdin_only(
        installer_module, monkeypatch):
    calls = []
    monkeypatch.setattr(
        installer_module, "run", lambda cmd, **kw: calls.append((cmd, kw))
        or subprocess.CompletedProcess(cmd, 0, "", ""))
    installer_module.new_identity("python", {}, {"password": "pass-phrase-1"})
    (cmd, kw), = calls
    assert "--new-identity" in cmd and "pass-phrase-1" not in " ".join(cmd)
    assert kw["input"] == "pass-phrase-1\n" and kw["env"] == {}


def test_new_identity_with_yes_needs_a_password_file(installer):
    r = _run(installer, "--yes", "--new-identity")
    assert r.returncode != 0
    assert "--password-file" in r.stdout + r.stderr


@pytest.mark.skipif(pathlib.Path("/etc/smartdns-dashboard/config.ini").exists(),
                    reason="a real install exists on this machine")
def test_yes_without_a_password_fails_fast_instead_of_prompting(installer):
    r = _run(installer, "--yes")
    assert r.returncode != 0
    assert "--password-file" in r.stdout + r.stderr


def test_an_empty_password_file_is_refused(installer, tmp_path):
    empty = tmp_path / "pw"
    empty.write_text("\n")
    r = _run(installer, "--yes", "--password-file", str(empty))
    assert r.returncode != 0
    assert "is empty" in r.stdout + r.stderr


def test_a_short_password_is_refused(installer, tmp_path):
    pw = tmp_path / "pw"
    pw.write_text("short\n")
    r = _run(installer, "--yes", "--password-file", str(pw))
    assert r.returncode != 0
    assert "at least 8" in r.stdout + r.stderr


@pytest.mark.parametrize("args, complaint", [
    (["--expose", "--allow-ips", "198.51.100.7"], "needs a port number"),
    (["--expose", "https", "--allow-ips", "198.51.100.7"],
     "needs a port number"),
    (["--expose", "9443", "--listen", "192.0.2.10"],
     "cannot be combined with --listen"),
    (["--expose", "9443", "--port", "9444"], "cannot be combined with --port"),
    (["--listen", "127.0.0.1", "--bind", "127.0.0.2"], "are the same"),
])
def test_a_half_specified_expose_is_refused_before_installing(
        installer, args, complaint):
    r = _run(installer, "--yes", *args)
    assert r.returncode != 0
    assert complaint in r.stdout + r.stderr


def test_a_refused_expose_stops_the_installer(installer_module, monkeypatch):
    """The service must not be restarted as if the port had been opened."""
    monkeypatch.setattr(
        installer_module, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 2, "", "refused"))
    with pytest.raises(SystemExit):
        installer_module.expose("python", {}, _opts(expose="9443"))


@pytest.mark.parametrize("opts, flags", [
    ({}, []),
    ({"allow_ips": "198.51.100.7", "trusted_proxy": "192.0.2.20",
      "tls": "/c.pem,/k.pem"},
     ["--allow-ips", "198.51.100.7", "--trusted-proxy", "192.0.2.20",
      "--tls", "/c.pem,/k.pem"]),
    # The app runs in another directory.
    ({"tls": "c.pem, k.pem"},
     ["--tls", f"{os.getcwd()}/c.pem,{os.getcwd()}/k.pem"]),
    ({"tls": "off"}, ["--tls", "off"]),
    # As they are once a new config has been written.
    ({"allow_ips": "", "trusted_proxy": "", "tls": ("", "")}, []),
])
def test_expose_hands_the_other_access_options_on(
        installer_module, monkeypatch, opts, flags):
    ran = []
    monkeypatch.setattr(installer_module, "run", lambda cmd, **kw: (
        ran.append(cmd), subprocess.CompletedProcess(cmd, 0, "", ""))[1])
    installer_module.expose("python", {}, _opts(expose="9443", **opts))
    assert ran[0][3:] == ["reconfigure", "--expose", "9443", *flags]


# --------------------------------------------------------------------------
# options
# --------------------------------------------------------------------------

@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_is_only_help(installer, flag):
    r = _run(installer, flag, "--yes")
    assert r.returncode == 0
    assert "--allow-ips" in r.stdout and "payload" not in r.stderr
    assert "Verifying" not in r.stdout


@pytest.mark.parametrize("args, complaint", [
    (["--prot", "9443"], "unknown option: --prot"),
    (["extra"], "unknown option: extra"),
    (["--yes=1"], "unknown option: --yes=1"),
    (["--allow-ips", ""], "--allow-ips needs"),
    (["--name", "--yes"], "--name needs"),
    (["--port", "94x"], "--port needs a port number"),
    (["--port=70000"], "--port needs a port number"),
    (["--language", "de"], "--language needs"),
])
def test_an_option_that_is_not_understood_stops_everything(
        installer, args, complaint):
    r = _run(installer, *args)
    assert r.returncode == 2
    assert complaint in r.stderr and "Verifying" not in r.stdout


def test_both_ways_to_give_a_value(installer_module):
    assert installer_module.parse_args(
        ["--port=9444", "--name", "A B", "--peer-host", "", "--yes"]) == {
            "--port": "9444", "--name": "A B", "--peer-host": "",
            "--yes": True}


def _opts(**kw) -> dict:
    return {"allow_ips": None, "listen": None, "trusted_proxy": None,
            "tls": None, **kw}


def test_an_allow_list_keeps_the_ssh_tunnel_open(installer_module, tmp_path):
    installer_module.extract(str(tmp_path))
    o = _opts(allow_ips="10.8.0.0/24")
    installer_module.check_access(str(tmp_path), o)
    assert o["allow_ips"] == "10.8.0.0/24, 127.0.0.1"


@pytest.mark.parametrize("opts, complaint", [
    ({"allow_ips": "10.8.0.0/24,10.9.0.300"}, "10.9.0.300"),
    ({"listen": "wg0"}, "not an IP address"),
    ({"listen": "192.0.2.77"}, "Is the VPN up?"),
    ({"trusted_proxy": "nginx"}, "not an IP address"),
    ({"tls": "/nowhere.pem,/nowhere.key"}, "cannot be used"),
])
def test_an_address_that_cannot_work_is_refused_first(
        installer_module, tmp_path, capsys, opts, complaint):
    installer_module.extract(str(tmp_path))
    with pytest.raises(SystemExit):
        installer_module.check_access(str(tmp_path), _opts(**opts))
    assert complaint in capsys.readouterr().err


@pytest.fixture
def new_config(installer_module, tmp_path, monkeypatch):
    """Writes a config the way a fresh install does. Returns its path."""
    tree = tmp_path / "tree"
    installer_module.extract(str(tree))
    path = tmp_path / "etc" / "config.ini"
    monkeypatch.setattr(installer_module, "CFG_DIR", str(path.parent))
    monkeypatch.setattr(installer_module, "CFG", str(path))

    def write(**kw):
        opts = _opts(name="dns-01", language=None, port=None, peer_host=None,
                     peer_name=None, password="a-long-demo-password",
                     viewer_password=None, yes=True, force_config=False)
        opts.update(kw)
        installer_module.check_access(str(tree), opts)
        installer_module.write_config(str(tree), opts)
    write.path = path
    return write


def test_a_vpn_address_makes_a_config_that_loads(new_config):
    from smartdns_dash.config import load
    new_config(listen="127.0.0.2", allow_ips="127.0.0.0/8")
    c = load(str(new_config.path))
    assert c.bind == ["127.0.0.2"] and c.exposed is True
    assert c.allow_ips == ["127.0.0.0/8"]


def test_a_new_config_can_listen_everywhere_behind_a_proxy(new_config):
    from smartdns_dash.config import load
    new_config(listen="0.0.0.0", port="19447", trusted_proxy="192.0.2.20")
    c = load(str(new_config.path))
    assert (c.bind, c.port, c.forwarded_allow_ips) == (
        ["0.0.0.0"], 19447, "192.0.2.20")
    assert c.behind_proxy and c.exposed and not c.serving_https
    assert c.allow_ips == []


def test_a_new_config_never_has_a_port_of_the_dns_stack(
        new_config, capsys, stack_ports):
    """The one that was asked for is refused, with what it belongs to, and
    a free one is taken in its place."""
    from smartdns_dash.config import load
    for port in stack_ports:
        new_config(port=str(port), force_config=True)
        out = capsys.readouterr()
        assert (f"port {port} rejected: port {port} belongs to"
                in out.out + out.err), port
        assert load(str(new_config.path)).port not in (*stack_ports, 0)


def test_a_config_that_does_not_load_is_not_saved(new_config, capsys):
    with pytest.raises(SystemExit):
        new_config(name="dns-01\nnot a setting")
    assert "none was saved" in capsys.readouterr().err
    assert list(new_config.path.parent.iterdir()) == []


def test_a_server_name_may_contain_a_percent_sign(new_config):
    from smartdns_dash.config import load
    new_config(name="DNS 50%")
    assert load(str(new_config.path)).name == "DNS 50%"


def test_replacing_the_config_keeps_the_old_one(new_config):
    new_config()
    first = new_config.path.read_text()
    new_config(name="dns-02", force_config=True)
    kept, = new_config.path.parent.glob("config.ini.*.bak")
    assert kept.read_text() == first != new_config.path.read_text()
    assert kept.stat().st_mode & 0o077 == 0


# --------------------------------------------------------------------------
# what a failed run must not take away
# --------------------------------------------------------------------------

def test_a_rebuild_that_fails_puts_the_virtualenv_back(
        installer_module, app_dir, monkeypatch):
    venv = app_dir / "venv"
    (venv / "lib").mkdir(parents=True)          # no pip in it

    def fill(tree, venv_dir, venv_py):
        pathlib.Path(venv_dir).mkdir()
        raise SystemExit(1)                     # what die() does
    monkeypatch.setattr(installer_module, "fill_venv", fill)
    for _ in range(2):
        with pytest.raises(SystemExit):
            installer_module.install_venv("tree", str(venv))
        assert (venv / "lib").is_dir()
        assert not (app_dir / "venv.old").exists()


def test_an_edited_unit_is_kept_and_an_untouched_one_is_not(
        installer_module, app_dir, tmp_path, monkeypatch):
    live = tmp_path / "live.service"
    monkeypatch.setattr(installer_module, "UNIT", str(live))
    monkeypatch.setattr(installer_module, "BACKUP_DIR", str(tmp_path / "bak"))
    assert installer_module.save_edited_unit() is None      # fresh install
    live.write_text("[Service]\n")
    (app_dir / "smartdns-dashboard.service").write_text("[Service]\n")
    assert installer_module.save_edited_unit() is None
    live.write_text("[Service]\nReadWritePaths=-/root/elsewhere\n")
    kept = installer_module.save_edited_unit()
    assert "elsewhere" in pathlib.Path(kept).read_text()


# --------------------------------------------------------------------------
# the dependencies
# --------------------------------------------------------------------------

def _pins(name: str) -> dict[str, str]:
    """{package: version} of requirements.txt or constraints.txt."""
    out = {}
    for line in (ROOT / name).read_text().splitlines():
        line = line.split("#")[0].strip()
        if line:
            package, version = line.split("==")
            out[_canonical(package.split("[")[0])] = version
    return out


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def test_pip_gets_the_constraints_and_is_not_upgraded(
        installer_module, tmp_path, monkeypatch):
    tree = tmp_path / "tree"
    installer_module.extract(str(tree))
    assert (tree / "constraints.txt").read_text() == \
        (ROOT / "constraints.txt").read_text()
    calls = []
    monkeypatch.setattr(installer_module, "venv_has_pip", lambda py: True)
    monkeypatch.setattr(installer_module, "install_app", lambda *a: None)
    monkeypatch.setattr(
        installer_module, "run", lambda cmd, **kw: calls.append(cmd)
        or subprocess.CompletedProcess(cmd, 0, "", ""))
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("")
    installer_module.fill_venv(str(tree), str(venv), str(venv / "bin/python"))
    pip, = calls                    # and no `pip install --upgrade pip`
    assert pip[1:4] == ["-m", "pip", "install"]
    assert "--disable-pip-version-check" in pip
    at = pip.index("-c")
    assert pip[at + 1] == str(tree / "constraints.txt")
    assert pip[pip.index("-r") + 1] == str(tree / "requirements.txt")


def test_the_constraints_pin_everything_the_requirements_pull_in():
    """With what is installed here: the same names, whatever the versions of
    a contributor's machine."""
    from importlib import metadata

    from packaging.requirements import Requirement

    constraints = _pins("constraints.txt")
    requirements = _pins("requirements.txt")
    for name, version in requirements.items():
        assert constraints.get(name) == version, name
    todo = [Requirement(line.split("#")[0]) for line in
            (ROOT / "requirements.txt").read_text().splitlines()
            if line.split("#")[0].strip()]
    seen = set()
    while todo:
        req = todo.pop()
        name = _canonical(req.name)
        assert name in constraints, f"{name} is not in constraints.txt"
        for extra in [None, *sorted(req.extras)]:
            if (name, extra) in seen:
                continue
            seen.add((name, extra))
            for line in metadata.requires(req.name) or []:
                dep = Requirement(line)
                if dep.marker is None or dep.marker.evaluate(
                        {"extra": extra or ""}):
                    todo.append(dep)
    assert len(seen) > len(requirements)     # it did look further


# --------------------------------------------------------------------------
# is it there
# --------------------------------------------------------------------------

def _waiting(installer_module, tmp_path, monkeypatch, bind, answer):
    """What wait_until_it_answers asks, and what it makes of the answer."""
    from smartdns_dash import expose
    from smartdns_dash.sources import sysinfo
    asked = []

    class Opener:
        def open(self, url, timeout):
            asked.append(url)
            if answer == 200:
                return io.BytesIO(b"ok")
            raise urllib.error.HTTPError(url, answer, "no", {}, None)
    monkeypatch.setattr(installer_module.urllib.request, "build_opener",
                        lambda *a: Opener())
    monkeypatch.setattr(installer_module.time, "sleep", lambda s: None)
    monkeypatch.setattr(expose, "own_pid", lambda: 4242)
    monkeypatch.setattr(sysinfo, "accepts_connections", lambda pid, n: True)
    cfg = types.SimpleNamespace(bind=[bind], serving_https=False, port=9499)
    tree = tmp_path / "tree"
    installer_module.extract(str(tree))
    return installer_module.wait_until_it_answers(str(tree), cfg,
                                                  seconds=0.2), asked


@pytest.mark.parametrize("bind, url", [
    ("dash.example.net", "http://dash.example.net:9499/healthz"),
    ("::", "http://[::1]:9499/healthz"),
    ("0.0.0.0", "http://127.0.0.1:9499/healthz"),
    ("2001:db8::5", "http://[2001:db8::5]:9499/healthz")])
def test_it_asks_the_dashboard_where_it_listens(installer_module, tmp_path,
                                                monkeypatch, bind, url):
    answers, asked = _waiting(installer_module, tmp_path, monkeypatch, bind,
                              200)
    assert answers and asked == [url]


@pytest.mark.parametrize("code, answers", [
    (200, True), (403, True), (404, False), (500, False), (502, False)])
def test_only_its_own_refusal_counts_as_an_answer(installer_module, tmp_path,
                                                  monkeypatch, code, answers):
    """403 is allow_ips without this machine. Anything else may be some
    other program on the port, or a dashboard that is broken."""
    got, asked = _waiting(installer_module, tmp_path, monkeypatch,
                          "127.0.0.1", code)
    assert got is answers and asked


# --------------------------------------------------------------------------
# one at a time: update, install.py, reconfigure
# --------------------------------------------------------------------------

def test_the_installer_and_the_app_use_the_same_lock(installer_module):
    from smartdns_dash import oplock, updater
    shipped = re.search(r'^LOCK = "(.+)"$', pathlib.Path(
        updater.__file__).read_text(), re.M).group(1)
    assert installer_module.LOCK == "/run/smartdns-dashboard.lock" == shipped
    assert installer_module.LOCK_FD_VAR == updater.LOCK_FD_VAR \
        == oplock.FD_VAR


@pytest.fixture
def updating(own_lock):
    """The lock as the updater holds it while it runs."""
    from smartdns_dash import updater
    updater.take_lock("99.1.0", "admin", wait=0)
    yield updater._lock_fd
    os.close(updater._lock_fd)


def test_an_install_by_hand_is_refused_during_an_update(
        installer_module, own_lock, updating, monkeypatch, capsys):
    monkeypatch.setattr(installer_module, "LOCK", own_lock)
    with pytest.raises(SystemExit):
        installer_module.take_lock()
    err = capsys.readouterr().err
    assert f"update 99.1.0 (pid {os.getpid()}, since " in err
    assert "Nothing was done" in err


def test_the_install_the_updater_starts_is_handed_its_lock(
        installer_module, own_lock, updating, monkeypatch):
    from smartdns_dash import updater
    monkeypatch.setattr(installer_module, "LOCK", own_lock)
    monkeypatch.setenv(updater.LOCK_FD_VAR, str(updating))
    installer_module.take_lock()
    assert updating == installer_module.LOCK_FD
    # ...and hands it on to `reconfigure`.
    calls = []
    monkeypatch.setattr(
        installer_module, "run", lambda cmd, **kw: calls.append(kw)
        or subprocess.CompletedProcess(cmd, 0, "", ""))
    installer_module.new_identity("python", {"A": "1"},
                                  {"password": "pass-phrase-1"})
    installer_module.expose("python", {"A": "1"}, {
        "expose": "9443", "allow_ips": "", "trusted_proxy": "", "tls": ""})
    for kw in calls:
        assert kw["pass_fds"] == (updating,)
        assert kw["env"] == {"A": "1", updater.LOCK_FD_VAR: str(updating)}


def test_an_install_holds_the_lock_and_says_what_it_is(
        installer_module, own_lock, monkeypatch):
    from smartdns_dash import oplock
    monkeypatch.setattr(installer_module, "LOCK", own_lock)
    installer_module.take_lock()
    try:
        with pytest.raises(oplock.Busy, match="install.py is running"), \
                oplock.held("reconfigure"):
            pass
    finally:
        os.close(installer_module.LOCK_FD)


def test_an_install_takes_the_lock_before_it_changes_anything(
        installer_module, tmp_path, monkeypatch):
    pw = tmp_path / "pw"
    pw.write_text("a-long-demo-password\n")

    def taken():
        raise RuntimeError("the lock")

    def changed(*a):
        raise AssertionError("it went on without the lock")
    monkeypatch.setattr(installer_module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(installer_module, "take_lock", taken)
    for step in ("check_python", "check_tools", "extract", "install"):
        monkeypatch.setattr(installer_module, step, changed)
    with pytest.raises(RuntimeError, match="the lock"):
        installer_module.main(["--yes", "--password-file", str(pw)])


# --------------------------------------------------------------------------
# 1.9.1: not in the middle of a change of the list, nor of a settings trial
# --------------------------------------------------------------------------

def test_the_installer_finds_the_lists_lock_where_the_app_does(
        installer_module, deployment, tmp_path):
    from smartdns_dash.config import Config
    from smartdns_dash.sources import domains as dom
    assert installer_module.list_lock_path(deployment.config) == \
        dom.lock_path(str(deployment.domains))
    assert installer_module.list_lock_path(str(tmp_path / "none.ini")) == \
        dom.lock_path(Config(path="").domains)


def test_an_install_is_refused_when_a_change_of_the_list_does_not_end(
        installer_module, own_lock, deployment, monkeypatch, capsys):
    from smartdns_dash.sources import domains as dom
    monkeypatch.setattr(installer_module, "LOCK", own_lock)
    monkeypatch.setattr(installer_module, "CFG", deployment.config)
    monkeypatch.setattr(installer_module, "LIST_WAIT_S", 0.3,
                        raising=False)
    with dom.writing(str(deployment.domains)) as mine:
        assert mine
        try:
            with pytest.raises(SystemExit):
                installer_module.take_lock()
        finally:
            os.close(installer_module.LOCK_FD)
    err = capsys.readouterr().err
    assert "a change of the allow-list" in err and "Nothing was done" in err
    # Free, it is held from then on.
    installer_module.take_lock()
    try:
        with dom.writing(str(deployment.domains)) as mine:
            assert not mine
    finally:
        os.close(installer_module.LOCK_FD)
        os.close(installer_module.LIST_FD)


def test_the_install_the_updater_starts_does_not_wait_for_the_list(
        installer_module, own_lock, updating, deployment, monkeypatch):
    """The updater holds it, from before it started this install."""
    from smartdns_dash import updater
    from smartdns_dash.sources import domains as dom
    monkeypatch.setattr(installer_module, "LOCK", own_lock)
    monkeypatch.setattr(installer_module, "CFG", deployment.config)
    monkeypatch.setattr(installer_module, "LIST_WAIT_S", 0,
                        raising=False)
    monkeypatch.setenv(updater.LOCK_FD_VAR, str(updating))
    with dom.writing(str(deployment.domains)) as mine:
        assert mine
        installer_module.take_lock()
    assert updating == installer_module.LOCK_FD
    assert getattr(installer_module, "LIST_FD", None) is None


def test_an_install_is_refused_during_a_settings_trial(
        installer_module, deployment, tmp_path, monkeypatch, capsys):
    from smartdns_dash import settings
    pw = tmp_path / "pw"
    pw.write_text("a-long-demo-password\n")
    monkeypatch.setattr(installer_module, "CFG", deployment.config)
    installer_module.refuse_during_trial()          # none: nothing said
    settings.begin(deployment.config, [("server", "name", "other")],
                   "access", "admin")

    def changed(*a):
        raise AssertionError("it went on during the trial")
    monkeypatch.setattr(installer_module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(installer_module, "take_lock", lambda: None)
    for step in ("check_python", "check_tools", "extract", "install"):
        monkeypatch.setattr(installer_module, step, changed)
    with pytest.raises(SystemExit):
        installer_module.main(["--yes", "--password-file", str(pw)])
    err = capsys.readouterr().err
    assert "(access, by admin) is waiting to be kept or undone" in err
    assert "Nothing was done" in err


@pytest.mark.parametrize("key", ["session_hours", "max_login_attempts"])
def test_a_config_nobody_could_sign_in_with_stops_an_update_first(
        installer_module, deployment, monkeypatch, capsys, key):
    """The new version asks before anything is replaced: the old one goes
    on, and the reason names the line's key."""
    from smartdns_dash import settings
    config = pathlib.Path(deployment.config)
    config.write_text(settings.set_ini(config.read_text(), "auth", key, "0"))
    before = config.read_bytes()
    monkeypatch.setattr(installer_module, "CFG", str(config))
    with pytest.raises(SystemExit):
        installer_module.check_current_config(str(ROOT / "src"))
    out = capsys.readouterr()
    assert "nothing was changed" in out.out + out.err
    assert f"[auth] {key} must be 1 or more" in out.out + out.err
    assert config.read_bytes() == before
