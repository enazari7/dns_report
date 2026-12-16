"""The single-file installer: it builds, verifies itself, survives a
text-mode transfer, and refuses a damaged payload.

These used to be shell steps in CI. As tests they also run locally.
"""

from __future__ import annotations

import importlib.util
import pathlib
import re
import subprocess
import sys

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
    (["--expose", "9443"], "needs --allow-ips"),
    (["--expose", "--allow-ips", "198.51.100.7"], "needs a port number"),
    (["--expose", "https", "--allow-ips", "198.51.100.7"],
     "needs a port number"),
    (["--expose", "9443", "--allow-ips", "198.51.100.7", "--behind-proxy"],
     "cannot be combined with --behind-proxy"),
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
        installer_module.expose("python", {}, {
            "expose": "9443", "allow_ips": "198.51.100.7"})
