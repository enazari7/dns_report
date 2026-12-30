"""What the documentation tells people to type has to work.

Only what can be checked against the program: the config examples, the options
of the commands, and who may call which route.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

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
        if command in ("peer", "logs-account", "activity", "ping",
                       "user", "quiet", "gametest", "groups"):
            words += re.findall(r"^\s*([a-z]+)", rest)[:1]
        if command == "api":
            words += re.findall(r"^\s*([a-z]+)\s+([a-z]+)", rest)[0]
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
                    else "account" if "anybody" in needs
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
    # Another system: a token, no session.
    for method, path in [k for k in real if k[1].startswith("/api/v1/")]:
        real[method, path] = "API token"

    text = _read(ROOT / "docs/API.md")
    listed = {}
    for methods, path, role in (
            re.findall(r"^\| (\w+) \| `([^`?]+)[^`]*` \| ([^|,]+)", text, re.M)
            + re.findall(r"^### `([^\n]*?) ?(/[^`?]*)[^`]*` — (\w+)", text,
                         re.M)):
        for method in re.findall(r"GET|POST|DELETE", methods):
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


# --------------------------------------------------------------------------
# the maps of the code
# --------------------------------------------------------------------------

FILE = r"[\w.-]+\.(?:py|js|mjs|sh)\b"


def _files_in_tree(path, root: str) -> set[str]:
    """The files that the tree drawn under `root` in a document names, as
    paths from there: a line each, or in the words beside their folder
    (`static/   app.js (panels), ping.js`)."""
    drawn, = re.findall(rf"^```\n{re.escape(root)}\n(.*?)^```", _read(path),
                        re.S | re.M)
    named, folders, inside = set(), [], None
    for line in drawn.splitlines():
        m = re.match(r"((?:│   |    )*)[├└]── (\S+)(.*)", line)
        if m:
            depth, name, words = len(m[1]) // 4, m[2], m[3]
            inside = None
            folders = folders[:depth]
            if name.endswith("/"):
                folders.append(name.rstrip("/").split("/")[-1])
                inside = "/".join(folders) + "/"
            else:
                named.add("/".join([*folders, name]))
                continue
        else:
            words = line
        if inside:                  # what a folder's own words name is in it
            named |= {inside + f for f in re.findall(FILE, words)}
    return named


def _compare(named: set[str], real: set[str], within: str = "") -> None:
    """Fails with every file that is not in the tree, and every one that the
    tree names and that is no more."""
    named = {n for n in named if n.startswith(within)
             and re.search(rf"(^|/){FILE}$", n)}
    wrong = ([f"not in the map: {n}" for n in sorted(real - named)]
             + [f"in the map, but gone: {n}" for n in sorted(named - real)])
    assert not wrong, "\n" + "\n".join(wrong)


def test_the_module_map_has_every_module_and_every_script():
    src = ROOT / "src" / "smartdns_dash"
    real = {p.relative_to(src).as_posix()
            for p in [*src.rglob("*.py"), *(src / "static").glob("*.js")]
            if p.name != "__init__.py"}
    assert {"app.py", "demo/runner.py", "static/app.js"} <= real
    named = _files_in_tree(ROOT / "docs/ARCHITECTURE.md",
                           "src/smartdns_dash/")
    _compare(named, real)


def test_the_list_of_events_is_the_one_of_the_program():
    from smartdns_dash.alertkinds import GROUPS, KINDS
    words = {3: "3 critical", 2: "2 warning", 1: "1 only History"}
    text, at = _read(ROOT / "docs/ALERTS.md"), 0
    for group, name in GROUPS.items():
        table = f"### {name['en']} (`{group}`)\n\n" + "\n".join([
            "| Event | Kind | Default |", "|---|---|---|",
            *(f"| {k.name['en']} | `{k.id}` | {words[k.grade]} |"
              for k in KINDS.values() if k.group == group)]) + "\n\n"
        assert text.find(table, at) > at, f"docs/ALERTS.md: {group}"
        at = text.find(table, at)


def _repository_tree() -> set[str]:
    # The package is drawn as `src/smartdns_dash/`, one folder in the tree.
    return _files_in_tree(ROOT / "README.md", "smartdns-dashboard/")


def test_the_readme_lists_every_file_of_the_tests():
    real = {"tests/" + p.name for p in (ROOT / "tests").iterdir()
            if re.fullmatch(FILE, p.name)}
    assert "tests/test_docs.py" in real and "tests/conftest.py" in real
    _compare(_repository_tree(), real, "tests/")


def test_the_readme_names_no_module_that_is_gone():
    src = ROOT / "src" / "smartdns_dash"
    named = {n.split("/", 1)[1] for n in _repository_tree()
             if n.startswith("smartdns_dash/") and re.search(FILE, n)}
    assert "app.py" in named
    assert sorted(n for n in named if not (src / n).is_file()) == []


def test_the_readme_does_not_name_a_wrong_number_of_tests():
    """No number at all is best: it needs an edit now and then. One that is
    there is of the test functions, and at most a tenth off."""
    here = ROOT / "tests"
    n = sum(len(re.findall(r"^(?:async )?def test_", _read(p), re.M))
            for p in here.glob("test_*.py"))
    assert n > 500
    said = [int(x.replace(",", "")) for x in re.findall(
        r"(\d[\d,]*)\+? (?:\w+ )?(?:cases|tests|test functions)\b",
        _read(ROOT / "README.md"))]
    assert [x for x in said if abs(x - n) > n / 10] == [], \
        f"there are {n} test functions"


def test_the_tables_in_the_docs_are_whole():
    """A paragraph between two rows ends the table: the rows after it are
    shown as text. Every run of rows needs its header and as many cells."""
    broken = []
    docs = [*ROOT.glob("*.md"), *(ROOT / "docs").glob("*.md")]
    assert len(docs) > 10
    for path in docs:
        fence, rows = False, []
        for n, line in enumerate([*_read(path).splitlines(), ""], 1):
            if line.lstrip().startswith("```"):
                fence = not fence
            if line.startswith("|") and not fence:
                rows.append(re.sub(r"`[^`]*`|\\\|", "", line).count("|"))
                if len(rows) == 2 and not re.fullmatch(r"\|[ :|-]+\|", line):
                    broken.append(f"{path.name}:{n - 1} has no header")
            elif rows:
                if len(rows) < 3 or len(set(rows)) > 1:
                    broken.append(f"{path.name}:{n - len(rows)}: {rows}")
                rows = []
    assert broken == []


@pytest.mark.skipif(not shutil.which("bash"), reason="the loops need bash")
@pytest.mark.parametrize("servers", [
    "192.0.2.11\n192.0.2.12\n", "192.0.2.11\n192.0.2.12",
    "192.0.2.11\r\n\r\n\n192.0.2.12\r\n"])
def test_the_loops_over_all_servers_ask_every_one_of_them(tmp_path, servers):
    """Run as they are written, with an ssh that only notes whom it is for."""
    loops = [b for b in re.findall(r"^```bash\n(.*?)^```", _read(
        ROOT / "docs" / "FLEET.md"), re.M | re.S) if "servers.txt" in b
        and "while" in b]
    assert len(loops) == 4
    (tmp_path / "servers.txt").write_bytes(servers.encode())
    fakes = ('ssh() { for a in "$@"; do case $a in root@*) '
             'echo "$a" >> asked;; esac; done; }\nscp() { :; }\n')
    for loop in loops:
        (tmp_path / "asked").unlink(missing_ok=True)
        subprocess.run(["bash", "-c", fakes + loop], cwd=tmp_path, check=True,
                       capture_output=True, timeout=30)
        assert (tmp_path / "asked").read_text().split() == [
            "root@192.0.2.11", "root@192.0.2.12"], loop


def test_the_emergency_commands_are_the_same_in_the_page_and_the_guide():
    """What gives a dashboard on a full server a share again."""
    js = (ROOT / "src/smartdns_dash/static/app.js").read_text(
        encoding="utf-8")
    guide = (ROOT / "docs/FLEET.md").read_text(encoding="utf-8")
    unit = (ROOT / "deploy/smartdns-dashboard.service").read_text(
        encoding="utf-8")
    cmds = dict(re.findall(r"const (SHARE_NOW\w*) = '([^']+)';", js))
    assert set(cmds) == {"SHARE_NOW", "SHARE_NOW_2204"}
    for cmd in cmds.values():
        text = cmd.replace("&gt;", ">").replace("&amp;", "&")
        assert f"```bash\n{text}\n```" in guide
        assert "smartdns-dashboard.service" in text
    # As much as the unit gives where systemd does not know "idle".
    assert "CPUWeight=20" in cmds["SHARE_NOW"] and "\nCPUWeight=20\n" in unit
    assert "echo 20 " in cmds["SHARE_NOW_2204"]
