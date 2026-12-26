# Contributing

## Getting set up

```bash
git clone https://github.com/enazari7/dns_report
cd dns_report
make dev          # venv + editable install with dev extras
make test
make lint
```

Or without make:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -c constraints.txt   # the versions servers run
pip install -e ".[dev]"
pytest -q                           # plain pytest; CI runs the same, four files at a time
ruff check src tests
```

### Rules for tests

- **No network, no host services.** `tests/conftest.py` blocks every
  non-loopback connection and DNS lookup and stubs `dig`. A test that needs an
  outside answer gets a stub. This keeps the suite identical on a laptop, in
  CI and on a server, and fast.
- **The installer is tested for real, separately.**
  `bash tests/installer_sandbox.sh` runs it as root in a throwaway mount
  namespace (Linux or WSL). It needs PyPI, so it is not part of `pytest`.
- **Never `from tests.conftest import ...`.** Plain `pytest` does not put the
  repo root on `sys.path`, so that import fails at collection - it silently
  broke CI for every release up to 1.2.1. Expose helpers as fixtures.
- **A test's name says what it asserts.** No hedged assertions that pass
  either way.

## Running it locally

You do not need a real Smart DNS deployment. The demo runs the real app
against a simulated one, on Linux or in WSL, without root:

```bash
make demo                                  # or: smartdns-dashboard demo
smartdns-dashboard demo --port 9460 --clients 40 --rate 25
smartdns-dashboard demo --trouble          # many failures, an open incident
```

It prints the URL and the login. Everything lives in a temporary directory that
is deleted on exit. The guarded write path works end to end: add a domain, and
its traffic starts to appear in the live feed.

The app does not know it is in a demo. Only its inputs are replaced: files in
the temporary directory, and stand-ins for `dnsdist`, `systemctl`, `dig`,
`journalctl`, `ssh` and `systemd-run` on the demo's own `PATH`
(`src/smartdns_dash/demo/`). Keep it that way - no `if demo:` in the app. The
other server is a directory, and an update goes through its steps and installs
nothing. Two panels stay real or idle: the probe makes real connections when you
click it, and port watch is off.

Updates come from the GitHub releases. `SMARTDNS_DASH_RELEASES=<directory>`
takes them from a directory instead: a file `latest` with a version, and
`v<version>/` with `install.py`, `install.py.sha256` and `CHANGELOG.md`. The demo
and the installer sandbox use that.

To run against files of your own instead:

```bash
cp config.example.ini config.ini
smartdns-dashboard -c config.ini secret          # paste into config.ini
smartdns-dashboard -c config.ini hash-password   # paste into config.ini
smartdns-dashboard -c config.ini doctor          # see what is missing
smartdns-dashboard -c config.ini run
```

Panels whose data source is absent degrade to an explanatory message rather
than an error page, which is deliberate — the same thing happens on a real box
when dnsdist is down.

## The one rule that matters

**This tool must never make a change to the allow-list that the operator did
not explicitly confirm, and must never regenerate config without restarting
the services that read it.**

Adding a domain means "route this through the proxy". For a service already
reachable directly that is a regression, and three real outages during
development came from speculative additions. So:

- Guards may be added. Guards may not be removed or made bypassable.
- Any new write path needs a backup, a diff preview, a typed confirmation, and
  a mandatory restart, in that order. The one exception is in one place,
  `domains._put_in_place`: exactly the same active names need no restart.
- sniproxy reads its config only at startup. A code path that regenerates
  without restarting will look like it worked and will not have.

Similarly, this dashboard is a guest on a box whose job is DNS. It binds one
TCP port and must never be able to take one the resolver or the proxy needs;
see `preflight.RESERVED`.

## Parsers

Every module in `src/smartdns_dash/sources/` reads a text format produced by
another program, and those formats drift between builds. Each has:

- a `selftest()` that runs against the documented reference input and then
  against live data, so a mismatch on a real server names one file to fix;
- tests in `tests/test_parsers.py` using literal lines from a real deployment.

If you change a parser, add the input that motivated the change as a test case.

## Translations

Static UI strings live in the `STR` catalog in `static/app.js`, and those of the
Logs place in `static/logs.js`, as `[english, persian]` pairs. Numbers, sizes,
dates and times go through `static/common.js`, never through a formatter of
your own. Text the server generates lives in `i18n.py` and is
returned as `{"en": ..., "fa": ...}` so the browser can switch languages without
refetching.

`node .github/scripts/check-i18n.mjs` fails the build on a missing key, an
unused key, or an empty string in either language. `make lint` runs it, and the
tests of the page's own scripts in `tests/frontend.test.mjs`; both need Node.
Run it before pushing.

## Style

- Python: ruff-clean, 88 columns, standard library preferred over a dependency.
- No JS build step, no external CDN. The target box may have no outbound HTTP
  at all, and the CSP only permits `'self'`.
- Comments explain *why*, especially where the code looks odd because reality
  is odd. The head-fingerprint logic in the tailer is a good example.

## install.py is generated, not written

`install.py` at the repo root is a build artifact: `tools/build_installer.py`
zips `src/smartdns_dash/` plus a few root files, base64-encodes the result and
substitutes it into `tools/installer_template.py`. It exists because the target
servers are sometimes reachable only through a file-transfer client that
corrupts binaries, and a single `.py` file survives that.

It is in `.gitignore`. **Never edit it directly** - change the real files and
run `make installer`. CI builds and installs it on every pull request, and a release
builds it again and attaches it, so neither depends on someone remembering to
regenerate it.

base64 is an encoding, not obfuscation. `sudo python3 install.py
--extract-only` unpacks the readable tree to `/opt/smartdns-dashboard`, and a
test asserts that a corrupted payload is
detected rather than silently installed.

## Releasing

1. Update `CHANGELOG.md`, and the version in both `pyproject.toml` and
   `src/smartdns_dash/__init__.py`.
2. `make lint test installer`
3. Tag `vX.Y.Z`, the same version: the workflow refuses any other tag, because
   the self-update trusts it. It builds `install.py` and publishes it with
   its SHA-256 checksum.
