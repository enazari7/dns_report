"""The single-file installer: it builds, verifies itself, survives a
text-mode transfer, and refuses a damaged payload.

These used to be shell steps in CI. As tests they also run locally.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import time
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
    wanted = {"Nice": "10", "CPUWeight": "idle", "IOWeight": "20",
              "MemoryMax": "512M", "CPUQuota": "60%"}
    assert {k: settings.get(k) for k in wanted} == wanted
    # A systemd before 252 ignores "idle" and keeps the weight above it; there
    # the kernel is told directly, and a kernel without the switch is fine.
    assert re.findall("^CPUWeight=(.*)$", service, flags=re.M) == [
        "20", "idle"]
    post = settings["ExecStartPost"]
    assert post.startswith("-+/bin/sh -c 'if [ -e ")
    assert post.count("/sys/fs/cgroup/system.slice/%n/cpu.idle") == 2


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


# --------------------------------------------------------------------------
# 1.9.6: the config is checked first, and why it is refused is said plainly
# --------------------------------------------------------------------------

@pytest.fixture
def as_root(installer_module, deployment, monkeypatch):
    """install.py on a server that has a config."""
    monkeypatch.setattr(installer_module, "CFG", deployment.config)
    monkeypatch.setattr(installer_module.os, "geteuid", lambda: 0)
    return installer_module


def _break(deployment) -> None:
    path = pathlib.Path(deployment.config)
    path.write_text(path.read_text().replace("port = 19443", "port = many"))


def test_the_check_says_whether_this_version_takes_the_config(
        as_root, deployment, capsys, monkeypatch):
    """An update asks this before it copies or replaces anything."""
    from smartdns_dash import updater

    def changed(*a):
        raise AssertionError("a check changes nothing")
    for step in ("take_lock", "install", "write_config"):
        monkeypatch.setattr(as_root, step, changed)
    assert as_root.main(["--check-only"]) == 0
    assert "fits this version" in capsys.readouterr().out
    _break(deployment)
    before = pathlib.Path(deployment.config).read_bytes()
    with pytest.raises(SystemExit) as got:
        as_root.main(["--check-only"])
    out, err = capsys.readouterr()
    assert got.value.code == 1 and "\x1b" not in out + err
    why = updater.reason([*out.splitlines(), *err.splitlines()])
    assert why.own and "[server] port must be" in why
    assert f"version {smartdns_dash.__version__} does not take" in why
    assert "nothing was changed" in why
    # An updater before 1.9.6 shows the end of it all, 300 characters.
    assert "[server] port must be" in (out + err).strip()[-300:]
    assert pathlib.Path(deployment.config).read_bytes() == before
    # One that is about to be replaced is not asked about.
    assert as_root.main(["--check-only", "--force-config"]) == 0


def test_the_check_of_a_file_alone_needs_no_config(installer, tmp_path):
    r = _check(installer)
    assert r.returncode == 0 and "\x1b" not in r.stdout + r.stderr
    assert "fits this version" not in r.stdout


def test_an_install_asks_about_the_config_before_it_replaces_anything(
        as_root, deployment, capsys, monkeypatch):
    def changed(*a):
        raise AssertionError("it went on with a config that does not load")
    monkeypatch.setattr(as_root, "take_lock", lambda: None)
    monkeypatch.setattr(as_root, "check_tools", lambda: None)
    monkeypatch.setattr(as_root, "install", changed)
    _break(deployment)
    with pytest.raises(SystemExit):
        as_root.main(["--yes"])
    assert "nothing was changed" in capsys.readouterr().err


def test_colours_are_for_a_terminal(installer_module, monkeypatch):
    class Out(io.StringIO):
        def __init__(self, tty):
            super().__init__()
            self.isatty = lambda: tty
    for tty in (True, False):
        out = Out(tty)
        monkeypatch.setattr(installer_module.sys, "stdout", out)
        monkeypatch.setattr(installer_module.sys, "stderr", out)
        installer_module.say("a step")
        installer_module.ok("done")
        installer_module.warn("careful")
        with pytest.raises(SystemExit):
            installer_module.die("no")
        monkeypatch.undo()
        assert ("\x1b[" in out.getvalue()) is tty
        plain = re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())
        assert plain == "\n==> a step\n    + done\n    ! careful\n\n  x no\n\n"


def test_why_an_install_failed_is_in_its_first_paragraph(installer_module,
                                                         capsys, monkeypatch,
                                                         tmp_path):
    """updater.reason() takes that; the advice after it is for a person."""
    from smartdns_dash import updater
    monkeypatch.setattr(installer_module, "run", lambda cmd, **kw:
                        subprocess.CompletedProcess(
                            cmd, 1, "", "no route\n\n   to pypi.org\n"))
    monkeypatch.setattr(installer_module, "venv_has_pip", lambda p: True)
    venv = tmp_path / "venv" / "bin"
    venv.mkdir(parents=True)
    (venv / "python").write_text("")
    with pytest.raises(SystemExit):
        installer_module.fill_venv("t", str(venv.parent), str(venv / "python"))
    assert updater.reason(capsys.readouterr().err.splitlines()) == \
        "pip install failed: no route to pypi.org"
    with pytest.raises(SystemExit):
        installer_module.create_venv(str(tmp_path / "new"))
    assert updater.reason(capsys.readouterr().err.splitlines()) == \
        "virtualenv creation failed: no route to pypi.org"


# -- a settings trial that ran out while the dashboard was down --------------

@pytest.mark.parametrize("age, runs, refused", [
    (-60, False, True),         # still to be decided about
    (5, True, True), (5, False, True),
    (86400, True, True),        # the dashboard is about to undo it itself
    (86400, False, False)])
def test_a_trial_that_ran_out_does_not_stop_an_install_for_ever(
        as_root, deployment, monkeypatch, capsys, age, runs, refused):
    from smartdns_dash import settings
    settings.begin(deployment.config, [("server", "name", "other")],
                   "access", "admin")
    path = pathlib.Path(deployment.config + ".pending")
    p = json.loads(path.read_text())
    path.write_text(json.dumps({**p, "deadline": time.time() - age}))
    monkeypatch.setattr(as_root, "run", lambda cmd, **kw:
                        subprocess.CompletedProcess(cmd, 0 if runs else 3))
    if refused:
        with pytest.raises(SystemExit):
            as_root.refuse_during_trial()
        assert "waiting to be kept or undone" in capsys.readouterr().err
    else:
        as_root.refuse_during_trial()
        assert "(access, by admin) was never kept" in capsys.readouterr().out
        # The start that follows undoes it.
        cfg, undone = settings.recover(deployment.config)
        assert undone and cfg.name != "other"


def test_it_looks_where_the_dashboard_listens_after_such_a_start(
        as_root, deployment, tmp_path, monkeypatch):
    """The start puts the old port back while it is being waited for."""
    asked = []

    class Opener:
        def open(self, url, timeout):
            asked.append(url)
            if ":19443/" in url:
                path = pathlib.Path(deployment.config)
                path.write_text(path.read_text().replace(
                    "port = 19443", "port = 19555"))
                raise urllib.error.URLError("refused")
            return io.BytesIO(b"ok")
    from smartdns_dash import expose
    from smartdns_dash.config import load
    from smartdns_dash.sources import sysinfo
    monkeypatch.setattr(as_root.urllib.request, "build_opener",
                        lambda *a: Opener())
    monkeypatch.setattr(as_root.time, "sleep", lambda s: None)
    monkeypatch.setattr(expose, "own_pid", lambda: 4242)
    monkeypatch.setattr(sysinfo, "accepts_connections", lambda pid, n: True)
    tree = tmp_path / "tree"
    as_root.extract(str(tree))
    assert as_root.wait_until_it_answers(str(tree), load(deployment.config),
                                         seconds=5)
    assert asked == ["http://127.0.0.1:19443/healthz",
                     "http://127.0.0.1:19555/healthz"]


def test_a_new_config_is_not_undone_by_a_trial_of_the_old_one(new_config):
    new_config()
    pending = pathlib.Path(str(new_config.path) + ".pending")
    pending.write_text("{}")
    new_config(force_config=True, name="dns-02")
    assert not pending.exists()


# -- the allow-list's lock, under updaters that say nothing about it ---------

def _handed_by(script: pathlib.Path, installer: pathlib.Path, own_lock: str,
               config: str, before: str) -> subprocess.CompletedProcess:
    """An updater that takes the shared lock, does `before`, and starts an
    install with it. Prints whether that ends up with the list's lock."""
    install = script.with_name("install.py")
    install.write_text(f"""
import importlib.util, sys
spec = importlib.util.spec_from_file_location("i", {str(installer)!r})
i = importlib.util.module_from_spec(spec); spec.loader.exec_module(i)
i.LOCK, i.CFG, i.LIST_WAIT_S = {own_lock!r}, {config!r}, 0.3
i.take_lock()
print("the install holds it" if i.LIST_FD is not None else
      "somebody else does")
""")
    script.write_text(f"""
import fcntl, os, subprocess, sys
fd = os.open({own_lock!r}, os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
handed, env = [fd], dict(os.environ, SMARTDNS_DASH_LOCK_FD=str(fd))
{before}
r = subprocess.run([sys.executable, {str(install)!r}], pass_fds=handed,
                   env=env, timeout=30)
sys.exit(r.returncode)
""")
    return subprocess.run([sys.executable, str(script)], capture_output=True,
                          text=True, timeout=60)


@pytest.mark.parametrize("updater_of, busy", [
    ("1.9.0", False), ("1.9.0", True), ("1.9.5", False), ("1.9.6", False)])
def test_the_list_is_locked_during_an_update_whoever_started_it(
        installer, own_lock, deployment, tmp_path, updater_of, busy):
    """1.9.0 knows nothing of the list's lock: the install takes it. 1.9.1 to
    1.9.5 hold it and do not say so: no wait for what never ends. 1.9.6 hands
    it on. Those two wait themselves for a change that is going on."""
    import fcntl

    from smartdns_dash.sources import domains as dom
    lock = dom.lock_path(str(deployment.domains))
    take = (f"def take_list_lock():\n    lf = os.open({lock!r}, os.O_WRONLY | "
            "os.O_CREAT)\n    fcntl.flock(lf, fcntl.LOCK_EX)\n    return lf\n")
    before = {"1.9.0": "", "1.9.5": take + "lf = take_list_lock()",
              "1.9.6": take + "lf = take_list_lock()\nhanded.append(lf)\n"
              "env['SMARTDNS_DASH_LIST_FD'] = str(lf)"}[updater_of]
    apply = os.open(lock, os.O_WRONLY | os.O_CREAT)
    try:
        if busy:                        # a change of the list is going on
            fcntl.flock(apply, fcntl.LOCK_EX)
        r = _handed_by(tmp_path / "updater.py", installer, own_lock,
                       deployment.config, before)
    finally:
        os.close(apply)
    if busy:
        assert r.returncode == 1 and "is still running after" in r.stderr
        return
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.strip() == ("somebody else does" if updater_of == "1.9.5"
                                else "the install holds it")


# -- the same rules and names as in the app ----------------------------------

@pytest.mark.parametrize("password", ["", "x" * 7, "x" * 8, "x" * 1024,
                                      "x" * 1025])
def test_the_installer_has_the_apps_rule_for_passwords(installer_module,
                                                       password):
    from smartdns_dash import identity
    assert installer_module.password_problem(password) == \
        identity.password_problem(password)


@pytest.mark.parametrize("flag", ["--password-file", "--viewer-password-file"])
def test_a_password_that_could_never_sign_in_is_refused(installer, tmp_path,
                                                        flag):
    (tmp_path / "pw").write_text("x" * 1025 + "\n")
    (tmp_path / "good").write_text("a-long-demo-password\n")
    r = _run(installer, "--yes", "--password-file", str(tmp_path / "good"),
             flag, str(tmp_path / "pw"))
    assert r.returncode != 0 and "at most 1024" in r.stdout + r.stderr


def test_the_installer_names_the_panels_as_the_screen_does():
    app = (ROOT / "src/smartdns_dash/static/app.js").read_text("utf-8")
    text = (ROOT / "tools/installer_template.py").read_text("utf-8")
    config = (ROOT / "src/smartdns_dash/config.py").read_text("utf-8")
    for group, tab in (("grp.investigate", "tab.lookup"),
                       ("grp.tools", "tab.ports")):
        names = [re.search(rf"'{re.escape(k)}':\s*\['([^']+)'", app)[1]
                 for k in (group, tab)]
        assert " > ".join(names) in text, names
    for old in ("Lookup panel", "Port watch panel"):
        for source in (text, config):
            assert old not in re.sub(r'"\s*"', "", source)


def test_a_unit_that_cannot_be_copied_leaves_the_old_one(
        installer_module, tmp_path, monkeypatch):
    unit = tmp_path / "live.service"
    unit.write_text("old unit")

    def half(src, dst):
        pathlib.Path(dst).write_text("[Un")
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(installer_module, "UNIT", str(unit))
    monkeypatch.setattr(installer_module.shutil, "copy2", half)
    with pytest.raises(OSError):
        installer_module.install_unit(str(tmp_path))
    assert unit.read_text() == "old unit"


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


# -- a systemctl that does not answer is no "it does not run" ----------------

@pytest.mark.parametrize("says, runs", [
    ([0], True), ([3], False), ([4], False), ([1], None), ([None], None),
    ([None, 0], True), ([1, 1, 3], False)])
def test_the_installer_knows_when_it_does_not_know(
        as_root, tmp_path, monkeypatch, says, runs):
    def run(cmd, **kw):
        code = says.pop(0) if len(says) > 1 else says[0]
        if code is None:
            raise subprocess.TimeoutExpired(cmd, 1)
        return subprocess.CompletedProcess(cmd, code)
    monkeypatch.setattr(as_root, "run", run)
    monkeypatch.setattr(as_root, "SYSTEMD", str(tmp_path))
    monkeypatch.setattr(as_root.time, "sleep", lambda s: None)
    assert as_root.service_running() is runs


@pytest.mark.parametrize("code", [1, 3])
def test_an_install_does_not_take_silence_for_a_stopped_dashboard(
        as_root, deployment, tmp_path, monkeypatch, capsys, code):
    """It may be running, and undo the trial over what this writes."""
    from smartdns_dash import settings
    monkeypatch.setattr(as_root, "SYSTEMD", str(tmp_path), raising=False)
    monkeypatch.setattr(as_root.time, "sleep", lambda s: None)
    monkeypatch.setattr(as_root, "run", lambda cmd, **kw:
                        subprocess.CompletedProcess(cmd, code))
    settings.begin(deployment.config, [("server", "name", "other")],
                   "access", "admin")
    path = pathlib.Path(deployment.config + ".pending")
    path.write_text(json.dumps({**json.loads(path.read_text()),
                                "deadline": 1.0}))
    if code == 3:
        as_root.refuse_during_trial()
        return
    with pytest.raises(SystemExit):
        as_root.refuse_during_trial()
    path.unlink()

    def changed(*a):
        raise AssertionError("it went on without knowing")
    pw = tmp_path / "pw"
    pw.write_text("a-long-demo-password\n")
    monkeypatch.setattr(as_root, "take_lock", lambda: None)
    monkeypatch.setattr(as_root, "check_tools", changed)
    with pytest.raises(SystemExit):
        as_root.main(["--yes", "--force-config", "--password-file", str(pw)])
    assert "Nothing was done" in capsys.readouterr().err


@pytest.mark.parametrize("code, tidied", [(1, False), (0, False), (3, True)])
def test_what_an_old_dashboard_reads_goes_only_when_none_runs(
        as_root, installer_module, deployment, tmp_path, monkeypatch, code,
        tidied):
    from smartdns_dash import expose
    app, tree, left = tmp_path / "app", tmp_path / "tree", []
    as_root.extract(str(tree))
    monkeypatch.setattr(as_root, "APP_DIR", str(app))
    monkeypatch.setattr(as_root, "HISTORY_DIR", str(tmp_path / "history"))
    monkeypatch.setattr(as_root, "BACKUP_DIR", str(tmp_path / "backups"))
    monkeypatch.setattr(as_root, "SYSTEMD", str(tmp_path), raising=False)
    monkeypatch.setattr(as_root.time, "sleep", lambda s: None)
    monkeypatch.setattr(expose, "own_pid", lambda: 0)   # it does not say
    for step in ("ensure_venv_module", "install_venv", "link_command",
                 "write_config", "install_unit", "save_edited_unit"):
        monkeypatch.setattr(as_root, step, lambda *a: None)
    monkeypatch.setattr(as_root, "remove_leftovers", lambda: left.append(1))
    monkeypatch.setattr(as_root, "run", lambda cmd, **kw:
                        subprocess.CompletedProcess(
                            cmd, code if cmd[0] == "systemctl" else 0, "", ""))
    assert as_root.install(str(tree), [], {"new_identity": False,
                                           "expose": None}, [], False,
                           True) == 0
    assert bool(left) is tidied


# -- a mirror that does not answer, apt, the disk, and the label -------------

@pytest.fixture
def pip(installer_module, tmp_path, monkeypatch):
    """fill_venv() with a pretend pip that answers from `fails`."""
    venv = tmp_path / "app" / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("")
    monkeypatch.setattr(installer_module, "venv_has_pip", lambda p: True)
    monkeypatch.setattr(installer_module, "install_app", lambda *a: None)
    slept, tries = [], []

    def run(cmd, **kw):
        if "pip" not in cmd:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        tries.append(cmd)
        why = state.fails.pop(0) if state.fails else ""
        return subprocess.CompletedProcess(cmd, int(bool(why)), "", why)
    monkeypatch.setattr(installer_module, "run", run)
    monkeypatch.setattr(installer_module.time, "sleep", slept.append)
    state = types.SimpleNamespace(
        fails=[], slept=slept, tries=tries, venv=venv,
        go=lambda: installer_module.fill_venv("t", str(venv),
                                              str(venv / "bin" / "python")))
    return state


def _has_version(venv, version):
    pkg = venv / "lib" / "python3.10" / "site-packages" / "smartdns_dash"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(f'__version__ = "{version}"\n')


def test_pip_is_tried_again_before_an_install_gives_up(pip, capsys):
    pip.fails = ["ReadTimeoutError: pypi.org", "ReadTimeoutError: pypi.org"]
    pip.go()
    assert len(pip.tries) == 3 and len(pip.slept) == 2
    out = capsys.readouterr().out
    assert out.count("trying again") == 2 and "ReadTimeoutError" in out
    assert sum(pip.slept) <= 60                 # nobody waits for an hour
    at = pip.tries[0].index("--timeout")
    assert int(pip.tries[0][at + 1]) <= 15
    # A full disk is not better a moment later.
    pip.tries.clear()
    pip.fails = ["OSError: [Errno 28] No space left on device"]
    with pytest.raises(SystemExit):
        pip.go()
    assert len(pip.tries) == 1


@pytest.mark.parametrize("old, runs, says", [
    ("1.9.5", True, "still runs, as before: version 1.9.5"),
    ("1.9.5", False, "Version 1.9.5 is still installed, and is not running"),
    ("1.9.5", None, "Version 1.9.5 is still installed."),
    ("1.9.5", 8, "was started again: version 1.9.5 runs"),
    ("", False, "is not installed yet")])
def test_after_pip_gave_up_it_says_what_runs(
        pip, installer_module, monkeypatch, capsys, old, runs, says):
    from smartdns_dash import updater
    if old:
        _has_version(pip.venv, old)
    monkeypatch.setattr(installer_module, "service_running",
                        lambda: runs and bool(runs))
    monkeypatch.setattr(installer_module, "main_pid",
                        lambda: 8 if runs == 8 else 7)
    monkeypatch.setattr(installer_module, "BEFORE", (str(pip.venv), old, 7))
    pip.fails = ["no route to pypi.org"] * 3
    with pytest.raises(SystemExit):
        pip.go()
    err = capsys.readouterr().err
    assert says in " ".join(err.split())
    # An update has its own words for that; it takes the reason only.
    assert updater.reason(err.splitlines()) == \
        "pip install failed: no route to pypi.org"


def test_apt_restarts_nothing_and_asks_nothing(installer_module, monkeypatch):
    calls = []
    monkeypatch.setattr(installer_module, "pkg_manager", lambda: "apt-get")
    monkeypatch.setattr(installer_module, "run", lambda cmd, **kw: calls.append(
        (cmd, kw.get("env") or {})) or subprocess.CompletedProcess(
            cmd, 0, "", ""))
    assert installer_module.apt_install(["python3-venv"]) == (
        "python3-venv", "")
    assert [c[1] for c, _ in calls] == ["update", "install"]
    for _, env in calls:
        assert env["NEEDRESTART_SUSPEND"] == "1"
        assert env["NEEDRESTART_MODE"] == "l"
        assert env["DEBIAN_FRONTEND"] == "noninteractive"
        assert env["PATH"] == os.environ["PATH"]
    install = calls[1][0]
    assert "--no-install-recommends" in install
    assert "Dpkg::Options::=--force-confold" in install
    assert install[-1] == "python3-venv"


def test_why_apt_failed_is_shown(installer_module, monkeypatch, capsys):
    from smartdns_dash import updater
    why = "E: Unable to locate package python3-venv"

    def run(cmd, **kw):
        if cmd[0] == "apt-get":
            return subprocess.CompletedProcess(
                cmd, 100, "Reading package lists...\n", why + "\n")
        return subprocess.CompletedProcess(
            cmd, 1, "ensurepip is not available\n", "")
    monkeypatch.setattr(installer_module, "pkg_manager", lambda: "apt-get")
    monkeypatch.setattr(installer_module, "run", run)
    with pytest.raises(SystemExit):
        installer_module.create_venv("/nowhere/venv")
    assert why in updater.reason(capsys.readouterr().err.splitlines())
    import importlib.util
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    with pytest.raises(SystemExit):
        installer_module.ensure_venv_module()
    assert why in updater.reason(capsys.readouterr().err.splitlines())


def test_a_full_disk_is_said_before_anything_is_changed(
        installer_module, tmp_path, monkeypatch, capsys):
    app = tmp_path / "opt" / "app"
    monkeypatch.setattr(installer_module, "APP_DIR", str(app))
    free = types.SimpleNamespace(free=120 << 20)
    monkeypatch.setattr(installer_module.shutil, "disk_usage",
                        lambda p: free)
    with pytest.raises(SystemExit):
        installer_module.check_space()
    err = capsys.readouterr().err
    assert "120 MB free" in err and "Nothing was changed" in err
    # Renewing some of the packages takes less.
    _has_version(app / "venv", "1.9.5")
    installer_module.check_space()
    free.free = 10 << 20
    with pytest.raises(SystemExit):
        installer_module.check_space()


def test_the_label_follows_the_hostname_unless_one_is_given(new_config):
    new_config(name=None)
    assert re.search("^name = auto$", new_config.path.read_text(), re.M)
    new_config.path.unlink()
    new_config(name="EDGE-1")
    assert re.search("^name = EDGE-1$", new_config.path.read_text(), re.M)


def test_the_installer_takes_only_copied_values_for_copied(installer_module):
    """Other parts of doctor have rows that begin the same."""
    assert installer_module.copied_values(
        "=== paths ===\n  warning  x is missing\n\n"
        "=== values from another server ===\n"
        "  warning        name is DNS-01\n"
        "  fix            smartdns-dashboard reconfigure --name auto\n\n"
        "=== ready? ===\n  warning        something else\n") == [
        "warning        name is DNS-01",
        "fix            smartdns-dashboard reconfigure --name auto"]
    assert installer_module.copied_values("=== ready? ===\n  fix  x\n") == []


@pytest.mark.parametrize("opts, listen", [
    ({"listen": "192.0.2.11"}, ["--listen", "192.0.2.11"]),
    ({"listen": None, "expose": "9443"}, ["--expose", "9443"]),
    ({"listen": None, "expose": None}, [])])
def test_a_clones_new_listen_address_is_passed_on(installer_module,
                                                  monkeypatch, opts, listen):
    calls = []
    monkeypatch.setattr(
        installer_module, "run", lambda cmd, **kw: calls.append(cmd)
        or subprocess.CompletedProcess(cmd, 0, "", ""))
    installer_module.new_identity("python", {}, {"password": "pass-phrase-1",
                                                 **opts})
    (cmd,) = calls
    assert cmd[cmd.index("/dev/stdin") + 1:] == listen


def test_an_install_that_gives_up_later_tells_what_runs_from_what_is_there(
        installer_module, monkeypatch, tmp_path, capsys):
    """The new files are in place and the old process still runs."""
    from smartdns_dash import updater
    venv = tmp_path / "venv"
    _has_version(venv, "1.9.7")
    app = tmp_path / "app"
    app.mkdir()
    (app / "smartdns-dashboard.service").write_text("[Unit]\n")
    monkeypatch.setattr(installer_module, "UNIT", str(tmp_path / "unit"))
    monkeypatch.setattr(installer_module, "BEFORE", (str(venv), "1.9.5", 42))

    def run(cmd, **kw):
        if cmd[1] == "daemon-reload":
            return subprocess.CompletedProcess(cmd, 1, "", "no reload")
        return subprocess.CompletedProcess(cmd, 0, "MainPID=42\n", "")
    monkeypatch.setattr(installer_module, "run", run)
    with pytest.raises(SystemExit):
        installer_module.install_unit(str(app))
    err = capsys.readouterr().err
    said = " ".join(err.split())
    assert "still runs, as before: version 1.9.5" in said
    assert "Version 1.9.7 is on the disk already and not in use yet" in said
    assert "no reload" in updater.reason(err.splitlines())


def test_before_anything_is_replaced_nothing_is_said_about_versions(
        installer_module, capsys):
    with pytest.raises(SystemExit):
        installer_module.die("no")
    assert "runs" not in capsys.readouterr().err
