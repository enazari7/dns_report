"""What the documentation tells people to type has to work.

Only what can be checked against the program: the config examples, the options
of the commands, and who may call which route.
"""

from __future__ import annotations

import pathlib
import re

import pytest

from smartdns_dash.__main__ import main
from smartdns_dash.config import ConfigError, load

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = [ROOT / n for n in ("README.md", "CONTRIBUTING.md", "SECURITY.md")] \
    + sorted((ROOT / "docs").glob("*.md"))


def _read(path) -> str:
    return path.read_text(encoding="utf-8")


def test_no_config_example_has_a_comment_after_a_value():
    """It would become part of the value: `enabled = true  ; note` is off."""
    blocks = {str(p.name): re.findall(r"```ini\n(.*?)```", _read(p), re.S)
              for p in DOCS}
    blocks["config.example.ini"] = [_read(ROOT / "config.example.ini")]
    assert sum(map(len, blocks.values())) > 5
    bad = [f"{name}: {line}" for name, found in blocks.items()
           for block in found for line in block.splitlines()
           if re.match(r"\s*[^#;\s].*=.*\s[;#]", line)]
    assert bad == []


def _options(capsys, *command) -> set[str]:
    with pytest.raises(SystemExit):
        main([*command, "--help"])
    return set(re.findall(r"--[a-z-]+", capsys.readouterr().out))


def _unknown_options(capsys, text: str) -> list[str]:
    """`smartdns-dashboard <command> --option` in a text, where the command
    has no such option."""
    bad = []
    for command, rest in re.findall(
            r"smartdns-dashboard ([a-z-]+)((?:[^\n`]|\\\n)*)", text):
        if not (used := set(re.findall(r"(?<!\S)--[a-z-]+", rest))):
            continue
        words = [command]
        # Their options are those of a subcommand.
        if command in ("peer", "logs-account", "activity", "ping"):
            words += re.findall(r"^\s*([a-z]+)", rest)[:1]
        if used - _options(capsys, *words):
            bad.append(f"{' '.join(words)} {sorted(used)}")
    return bad


def test_every_option_in_the_docs_exists(capsys):
    for path in DOCS:
        assert _unknown_options(capsys, _read(path)) == [], path.name


def test_the_way_out_of_a_config_error_exists(deployment, capsys):
    with open(deployment.config, encoding="utf-8") as fh:
        text = fh.read()
    text = re.sub(r"^(viewer_)?password_hash = .*$",
                  lambda m: f"{m.group(1) or ''}password_hash =", text,
                  flags=re.M)
    with open(deployment.config, "w", encoding="utf-8") as fh:
        fh.write(text)
    with pytest.raises(ConfigError) as e:
        load(deployment.config)
    assert str(e.value).count("smartdns-dashboard hash-password") == 2
    assert _unknown_options(capsys, str(e.value)) == []


def test_the_api_reference_lists_every_route_with_the_right_role(cfg):
    from fastapi.routing import APIRoute

    from smartdns_dash.app import create_app
    real = {}
    for r in create_app(cfg).routes:
        if isinstance(r, APIRoute):
            needs = {d.call.__name__ for d in r.dependant.dependencies}
            role = ("operator" if {"require_operator", "operator"} & needs
                    else "reader" if "reader" in needs
                    else "session" if "require_session" in needs else "—")
            for method in r.methods:
                real[method, r.path] = role
    # These look at the session themselves.
    real["GET", "/"] = "session"
    real["GET", "/metrics"] = "token"
    real["GET", "/api/triage"] = "varies"
    # The other dashboard of a pair: a signature, no session.
    for method, path in [k for k in real if k[1].startswith("/api/peer/v1/")]:
        real[method, path] = "signature"

    text = _read(ROOT / "docs/API.md")
    listed = {}
    for methods, path, role in (
            re.findall(r"^\| (\w+) \| `([^`?]+)[^`]*` \| ([^|,]+)", text, re.M)
            + re.findall(r"^### `([^\n]*?) ?(/[^`?]*)[^`]*` — (\w+)", text,
                         re.M)):
        for method in re.findall(r"GET|POST", methods):
            listed[method, path] = role.strip()
    assert listed == real


def test_the_readme_names_the_python_versions_that_ci_uses():
    ci = _read(ROOT / ".github/workflows/ci.yml")
    versions = sorted(set(re.findall(r'python-version: "([\d.]+)"', ci)),
                      key=lambda v: tuple(map(int, v.split("."))))
    assert versions
    line, = re.findall(r"^.*─ workflows/ci\.yml.*$",
                       _read(ROOT / "README.md"), re.M)
    assert f"tests on {' and '.join(versions)}," in line


def test_the_example_config_has_one_port():
    """Scripts and people read the dashboard's port as `port = ` without
    looking at the section; the pairing's port is `api_port`."""
    text = _read(ROOT / "config.example.ini")
    assert len(re.findall(r"^port = ", text, re.M)) == 1
    assert len(re.findall(r"^scheme = ", text, re.M)) <= 1
