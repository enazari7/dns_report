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
