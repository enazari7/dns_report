#!/usr/bin/env python3
"""Smart DNS Observability Dashboard - single-file installer.

Everything is embedded in this one file. Copy it to the server any way you
like (SFTP in text mode is fine - that is the point) and run:

    sudo python3 install.py

Nothing about a particular server is baked in. Identity values default to
`auto` and are discovered at runtime, so this same file installs on a cloned
VM with different addresses. To re-point an existing install instead, use
`smartdns-dashboard reconfigure`.

Options:
    --check-only     verify the payload and print what would happen
    --extract-only   unpack to /opt/smartdns-dashboard, do nothing else
    --password-file F  read the dashboard password from file F (first line)
    --password PW    non-interactive password (visible in shell history and
                     the process list - prefer --password-file)
    --name NAME      server label shown in the UI (default: hostname)
    --language fa|en default interface language (fa)
    --peer-host IP   the other server, for the two-server diff
    --peer-name NAME its label
    --behind-proxy   configure for nginx/Caddy in front (bind stays loopback)
    --viewer-password PW  also create a read-only account named "viewer"
    --viewer-password-file F  the same, read from file F
    --allow-ips A,B  only these addresses/CIDRs may reach the dashboard
    --expose PORT    reach it from outside without a proxy: every address, on
                     PORT, over HTTPS. Needs --allow-ips. Also works on an
                     existing install; `reconfigure --expose off` undoes it
    --bind ADDR      listen address (default 127.0.0.1)
    --port N         listen port (default 9443)
    --no-start       install but do not enable/start the service
    --force-config   overwrite an existing config.ini
    --new-identity   for a cloned VM: new session secret, new password (from
                     --password-file, or asked for), and the history DELETED.
                     The rest of the config is kept
    --yes            never prompt; accept every default. A new config then
                     needs --password-file or --password.

Re-running upgrades the code in place and leaves your config alone, except
for what --expose sets.
"""

import base64
import binascii
import getpass
import hashlib
import io
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import zipfile

APP_DIR = "/opt/smartdns-dashboard"
CFG_DIR = "/etc/smartdns-dashboard"
CFG = os.path.join(CFG_DIR, "config.ini")
UNIT = "/etc/systemd/system/smartdns-dashboard.service"
BACKUP_DIR = "/root/smartdns-backups"
HISTORY_DIR = "/var/lib/smartdns-dashboard"
COMMAND = "/usr/local/bin/smartdns-dashboard"

PAYLOAD_SHA256 = "@@PAYLOAD_SHA256@@"
PAYLOAD_SIZE = int("@@PAYLOAD_SIZE@@")



# ---------------------------------------------------------------- output
def say(msg):
    print("\n\033[1;34m==>\033[0m " + msg, flush=True)


def ok(msg):
    print("    \033[1;32m+\033[0m " + msg, flush=True)


def warn(msg):
    print("    \033[1;33m!\033[0m " + msg, flush=True)


def die(msg, code=1):
    print("\n\033[1;31m  x " + msg + "\033[0m\n", file=sys.stderr)
    sys.exit(code)


def run(cmd, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    return subprocess.run(cmd, **kw)


# ---------------------------------------------------------------- payload
def payload_bytes():
    # Strip every kind of whitespace first: a text-mode transfer may have
    # rewritten the line endings, and that must not matter.
    clean = re.sub(r"\s+", "", PAYLOAD)
    try:
        blob = base64.b64decode(clean, validate=True)
    except (binascii.Error, ValueError) as exc:
        die("the embedded payload could not be decoded (%s).\n"
            "      This file was damaged in transfer. Re-send install.py, and\n"
            "      make sure your SFTP client is not converting it - in WinSCP\n"
            "      that is Options > Preferences > Transfer > Binary." % exc)
    digest = hashlib.sha256(blob).hexdigest()
    if digest != PAYLOAD_SHA256 or len(blob) != PAYLOAD_SIZE:
        die("payload checksum mismatch - this file arrived damaged.\n"
            "      expected sha256 %s (%d bytes)\n"
            "      got      sha256 %s (%d bytes)\n\n"
            "      Re-send install.py. In WinSCP set the transfer mode to\n"
            "      Binary (Options > Preferences > Transfer)."
            % (PAYLOAD_SHA256, PAYLOAD_SIZE, digest, len(blob)))
    return blob


def extract(dest):
    blob = payload_bytes()
    z = zipfile.ZipFile(io.BytesIO(blob))
    root = os.path.realpath(dest)
    names = z.namelist()
    for n in names:
        target = os.path.realpath(os.path.join(dest, n))
        if not target.startswith(root + os.sep) and target != root:
            die("refusing to extract outside the destination: %r" % n)
    z.extractall(dest)
    return names


# ---------------------------------------------------------------- checks
def check_python():
    if sys.version_info < (3, 10):
        die("python 3.10+ required, found %d.%d" % sys.version_info[:2])
    ok("python %d.%d" % sys.version_info[:2])


def check_tools():
    for tool, why in [
        ("dnsdist", "required - the dnsdist console is the main data source"),
        ("systemctl", "required"),
        ("dig", "optional, for the Lookup panel (apt install dnsutils)"),
        ("tcpdump", "optional, for the Port watch panel"),
        ("ssh", "optional, for the two-server diff"),
    ]:
        if shutil.which(tool):
            ok(tool)
        elif why.startswith("required"):
            warn("%s NOT FOUND - %s" % (tool, why))
        else:
            warn("%s not found - %s" % (tool, why))


def pkg_manager():
    """The system package manager, or None.

    Only Debian/Ubuntu split `ensurepip` into a separate package; on Fedora,
    RHEL, openSUSE and Arch it ships with python3 itself. So this mostly matters
    for apt, but the others are handled for the rare minimal image that strips
    it out.
    """
    for name in ("apt-get", "dnf", "yum", "zypper", "pacman"):
        if shutil.which(name):
            return name
    return None


def venv_packages():
    """Candidate packages that provide a working `python3 -m venv`."""
    minor = sys.version_info[1]
    pm = pkg_manager()
    if pm == "apt-get":
        return ["python3.%d-venv" % minor, "python3-venv"]
    if pm in ("dnf", "yum"):
        return ["python3.%d" % minor, "python3"]
    if pm == "zypper":
        return ["python3%d" % minor, "python3"]
    if pm == "pacman":
        return ["python"]
    return []


def install_hint():
    """The command a human should run if automatic installation fails."""
    pkgs = venv_packages()
    pkg = pkgs[0] if pkgs else "your distribution's python venv package"
    return {
        "apt-get": "apt-get update && apt-get install -y %s" % pkg,
        "dnf": "dnf install -y %s" % pkg,
        "yum": "yum install -y %s" % pkg,
        "zypper": "zypper --non-interactive install %s" % pkg,
        "pacman": "pacman -S --noconfirm %s" % pkg,
    }.get(pkg_manager(), "install %s" % pkg)


def apt_install(packages):
    """Try each package in turn with whatever package manager this box has.
    Returns the first package that installed, or None.

    (Kept under its old name so the call sites read the same.)
    """
    pm = pkg_manager()
    if pm is None:
        return None
    if pm == "apt-get":
        run(["apt-get", "update", "-qq"])
    for pkg in packages:
        if pm == "apt-get":
            cmd = ["apt-get", "install", "-y", "-qq", pkg]
        elif pm in ("dnf", "yum"):
            cmd = [pm, "install", "-y", "-q", pkg]
        elif pm == "zypper":
            cmd = ["zypper", "--non-interactive", "install", pkg]
        else:
            cmd = ["pacman", "-S", "--noconfirm", "--needed", pkg]
        r = run(cmd)
        if r.returncode == 0:
            ok("installed %s" % pkg)
            return pkg
    return None


def ensure_venv_module():
    """On Debian/Ubuntu the `venv` module imports fine while `ensurepip` is
    missing, so `python3 -m venv` fails with an empty-looking error. Check
    both."""
    import importlib.util
    have_venv = importlib.util.find_spec("venv") is not None
    have_ensurepip = importlib.util.find_spec("ensurepip") is not None
    if have_venv and have_ensurepip:
        return True
    missing = []
    if not have_venv:
        missing.append("venv")
    if not have_ensurepip:
        missing.append("ensurepip")
    say("Python is missing %s - installing the venv package"
        % " and ".join(missing))
    if apt_install(venv_packages()) is None:
        die("could not install a venv package (%s).\n"
            "      Install it by hand and re-run:\n"
            "        %s\n"
            "        python3 install.py"
            % (", ".join(venv_packages()) or "none known", install_hint()))
    return True


def venv_has_pip(venv_py):
    if not os.path.exists(venv_py):
        return False
    return run([venv_py, "-m", "pip", "--version"]).returncode == 0


def create_venv(venv_dir):
    """Create the virtualenv, with a real diagnostic when it fails.

    The classic Ubuntu failure prints its complaint to stdout, not stderr, so
    surface both - an empty error message is worse than useless.
    """
    def attempt():
        return run([sys.executable, "-m", "venv", venv_dir])

    r = attempt()
    if r.returncode == 0 and venv_has_pip(os.path.join(venv_dir, "bin",
                                                       "python")):
        return
    if r.returncode == 0:
        # venv reported success but produced no pip - same root cause.
        r.stdout = ((r.stdout or "") +
                    "\nvenv was created but contains no pip - the "
                    "python3-venv package is probably missing")
        r.returncode = 1

    out = ((r.stdout or "") + (r.stderr or "")).strip()
    if "ensurepip" in out or "python3-venv" in out or "-venv" in out:
        warn("venv needs an extra apt package; installing it")
        shutil.rmtree(venv_dir, ignore_errors=True)
        if apt_install(venv_packages()) is not None:
            r = attempt()
            if r.returncode == 0:
                return
            out = ((r.stdout or "") + (r.stderr or "")).strip()

    die("virtualenv creation failed.\n\n"
        "      %s\n\n"
        "      Most often this means the venv apt package is missing and this\n"
        "      box cannot reach the apt mirrors. Fix it by hand, then re-run\n"
        "      `python3 install.py`:\n\n"
        "        %s"
        % (out.replace("\n", "\n      ") or "(no output from python -m venv)",
           install_hint()))


def local_ips():
    """Global IPv4 addresses on this host."""
    out = []
    r = run(["ip", "-4", "-o", "addr", "show", "scope", "global"])
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            addr = parts[3].split("/")[0]
            if addr and addr not in out:
                out.append(addr)
    return out


def detect_public_ip(app_dir):
    """Ask the app which public address it will use. Purely informational here
    - it is resolved at runtime, so the config can stay on `auto`."""
    sys.path.insert(0, app_dir)
    try:
        from smartdns_dash.config import Config
        found = Config(path="").public
        return found.ip, found.source
    except Exception:
        return "", "unknown"
    finally:
        sys.path.pop(0)


def prompt_password():
    print("    This protects a web app that runs as root. Use something "
          "long.\n")
    while True:
        p1 = getpass.getpass("    Password: ")
        if len(p1) < 8:
            print("    too short, try again")
            continue
        p2 = getpass.getpass("    Repeat:   ")
        if p1 != p2:
            print("    they do not match, try again")
            continue
        break
    if len(p1) < 12:
        warn("shorter than 12 characters - fine behind an SSH tunnel, "
             "weak if you expose the port")
    return p1


def ask(prompt, default, assume_yes):
    if assume_yes:
        return default
    shown = f" [{default}]" if default else ""
    try:
        got = input(f"    {prompt}{shown}: ").strip()
    except EOFError:
        return default
    return got or default


# ---------------------------------------------------------------- config
def set_ini(text, section, key, value):
    """Replace `key = ...` inside [section] only."""
    out, cur, done = [], None, False
    for line in text.split("\n"):
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1]
        elif cur == section and not done:
            m = re.match(r"^(\s*)" + re.escape(key) + r"\s*=", line)
            if m:
                out.append("%s%s = %s" % (m.group(1), key, value))
                done = True
                continue
        out.append(line)
    if not done:
        warn("config: [%s] %s not found, left unchanged" % (section, key))
    return "\n".join(out)


def write_config(app_dir, opts):
    os.makedirs(CFG_DIR, mode=0o700, exist_ok=True)
    os.chmod(CFG_DIR, 0o700)

    if os.path.exists(CFG) and not opts["force_config"]:
        ok("%s already exists - leaving it alone" % CFG)
        print("       to change addresses or the peer, use:")
        print("         smartdns-dashboard reconfigure --help")
        return False

    with open(os.path.join(app_dir, "config.example.ini"), encoding="utf-8") as fh:
        text = fh.read()

    import secrets
    text = set_ini(text, "auth", "secret_key", secrets.token_hex(32))

    ips = local_ips()
    public, public_src = detect_public_ip(app_dir)
    hostname = socket.gethostname() or "smartdns"

    print("    Detected:")
    print("      hostname       %s" % hostname)
    print("      addresses      %s" % (", ".join(ips) or "(none found)"))
    print("      public IP      %s   [%s]"
          % (public or "not found", public_src))
    if not public:
        warn("no public IP in smartdns.env, the dnsdist config or on an "
             "interface. The dashboard still works; set [server] public_ip by "
             "hand if the Lookup panel needs it.")
    print()

    name = opts["name"] or ask("Server label", hostname, opts["yes"])
    text = set_ini(text, "server", "name", name)
    # public_ip / local_ip stay on `auto`: resolved at runtime, so a clone
    # picks up its own values with no edit.
    text = set_ini(text, "server", "language", opts["language"] or "fa")
    bind = opts["bind"] or "127.0.0.1"
    text = set_ini(text, "server", "bind", bind)

    # Never write a config that would make the service refuse to start, and
    # never take a port the DNS/proxy stack needs.
    port = int(opts["port"] or 0)
    sys.path.insert(0, app_dir)
    try:
        from smartdns_dash import preflight
    except Exception:
        preflight = None
    finally:
        sys.path.pop(0)

    if preflight is not None:
        if port:
            v = preflight.check_port(port, bind)
            if v["fatal"]:
                warn("port %d rejected: %s" % (port, v["fatal"]))
                port = 0
            for w in v["warnings"]:
                warn(w)
        if not port:
            port = preflight.pick_free_port(bind) or 9443
            ok("chose port %d (free, and clear of the DNS stack)" % port)
    else:
        port = port or 9443
    text = set_ini(text, "server", "port", str(port))
    if opts["behind_proxy"]:
        text = set_ini(text, "server", "behind_proxy", "true")
        text = set_ini(text, "server", "forwarded_allow_ips", "127.0.0.1")
    if opts["allow_ips"]:
        text = set_ini(text, "server", "allow_ips", opts["allow_ips"])

    peer_host = opts["peer_host"]
    if peer_host is None and not opts["yes"]:
        hint = ("e.g. the other DNS server's internal address; blank for a "
                "single-server setup")
        print("    Two-server diff (optional). %s" % hint)
        peer_host = ask("Peer address", "", opts["yes"])
    if peer_host:
        text = set_ini(text, "peer", "enabled", "true")
        text = set_ini(text, "peer", "host", peer_host)
        peer_name = opts["peer_name"] or ask("Peer label", "peer", opts["yes"])
        text = set_ini(text, "peer", "name", peer_name)

    password = opts["password"]
    if password is None:
        say("Set the dashboard password")
        password = prompt_password()

    sys.path.insert(0, app_dir)
    try:
        from smartdns_dash import auth
    finally:
        sys.path.pop(0)
    text = set_ini(text, "auth", "password_hash", auth.hash_password(password))
    if opts.get("viewer_password"):
        text = set_ini(text, "auth", "viewer_username", "viewer")
        text = set_ini(text, "auth", "viewer_password_hash",
                       auth.hash_password(opts["viewer_password"]))
        ok("created a read-only account: viewer")

    with open(CFG, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    os.chmod(CFG, 0o600)
    ok("wrote %s (mode 600)" % CFG)
    return True


def check_expose_args(argv, opts):
    """Refuse a half-specified --expose before anything is installed. The full
    checks need the installed app and run later, in expose()."""
    if "--expose" not in argv:
        return
    if not (opts["expose"] or "").isdecimal():
        die("--expose needs a port number, e.g. --expose 9443")
    if not opts["allow_ips"]:
        die("--expose needs --allow-ips with the addresses you connect from.\n"
            "      This app runs as root. A password alone must not be all\n"
            "      that stands between it and the internet.")
    clash = [f for f in ("--bind", "--port", "--behind-proxy") if f in argv]
    if clash:
        die("--expose cannot be combined with %s" % ", ".join(clash))


def expose(venv_py, env, opts):
    """Hand over to the app, which holds the one implementation."""
    r = run([venv_py, "-m", "smartdns_dash", "reconfigure",
             "--expose", opts["expose"], "--allow-ips", opts["allow_ips"]],
            cwd="/", env=env)
    print((r.stdout or "").rstrip())
    if r.returncode != 0:
        die("not exposed, and the service was not restarted.\n      %s"
            % (r.stderr or "").strip().replace("\n", "\n      "))


def new_identity(venv_py, env, opts):
    """Hand over to the app. The password travels on stdin: not in the process
    list, not in a file."""
    r = run([venv_py, "-m", "smartdns_dash", "reconfigure", "--new-identity",
             "--password-file", "/dev/stdin"],
            cwd="/", env=env, input=opts["password"] + "\n")
    print((r.stdout or "").rstrip())
    if r.returncode != 0:
        die("no new identity, and the service was not restarted.\n      %s"
            % (r.stderr or "").strip().replace("\n", "\n      "))


# ---------------------------------------------------------------- the app
def build_wheel(tree, out_dir):
    """Pack the extracted package as a wheel, which is a zip with a manifest.

    pip could build one from the source, but that downloads a build backend
    from PyPI on every install. These servers may reach PyPI badly or not at
    all, and an upgrade with unchanged dependencies should not need it.
    """
    with open(os.path.join(tree, "smartdns_dash", "__init__.py"),
              encoding="utf-8") as fh:
        version = re.search(r'__version__ = "([^"]+)"', fh.read()).group(1)
    with open(os.path.join(tree, "requirements.txt"), encoding="utf-8") as fh:
        requires = [l.strip() for l in fh if l.strip() and l[0] != "#"]
    info = "smartdns_dashboard-%s.dist-info" % version
    files = []
    for root, dirs, names in os.walk(os.path.join(tree, "smartdns_dash")):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(names):
            path = os.path.join(root, name)
            with open(path, "rb") as fh:
                files.append((os.path.relpath(path, tree).replace(os.sep, "/"),
                              fh.read()))
    meta = ["Metadata-Version: 2.1", "Name: smartdns-dashboard",
            "Version: " + version] + ["Requires-Dist: " + r for r in requires]
    for name, lines in [
        ("METADATA", meta),
        ("WHEEL", ["Wheel-Version: 1.0", "Generator: smartdns-dashboard",
                   "Root-Is-Purelib: true", "Tag: py3-none-any"]),
        ("entry_points.txt", ["[console_scripts]",
                              "smartdns-dashboard = smartdns_dash.__main__:main"]),
    ]:
        files.append((info + "/" + name, ("\n".join(lines) + "\n").encode()))
    record = ""
    for name, data in files:
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest())
        record += "%s,sha256=%s,%d\n" % (
            name, digest.rstrip(b"=").decode(), len(data))
    files.append((info + "/RECORD",
                  (record + info + "/RECORD,,\n").encode()))
    out = os.path.join(out_dir,
                       "smartdns_dashboard-%s-py3-none-any.whl" % version)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files:
            z.writestr(name, data)
    return out, version


def install_app(tree, venv_dir):
    """Install the package into the virtualenv, so that it runs from any
    directory.

    Up to 1.3.0 it was unpacked next to the virtualenv and only found when
    that was the current directory. That copy goes away, but only once the new
    one demonstrably works: until then the old service can still start.
    """
    venv_py = os.path.join(venv_dir, "bin", "python")
    tmp = tempfile.mkdtemp(prefix="smartdns-dash-whl-")
    try:
        wheel, version = build_wheel(tree, tmp)
        r = run([venv_py, "-m", "pip", "install", "--quiet", "--no-index",
                 "--no-deps", "--force-reinstall", wheel])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if r.returncode != 0:
        die("installing the app into the virtualenv failed:\n      %s"
            % ((r.stdout or "") + (r.stderr or "")).strip())
    r = run([venv_py, "-m", "smartdns_dash", "--version"], cwd="/")
    if r.returncode != 0 or (r.stdout or "").strip() != version:
        die("the app was installed but does not start:\n      %s"
            % ((r.stdout or "") + (r.stderr or "")).strip())
    for name in ("smartdns_dash", "smartdns_dash.old"):
        shutil.rmtree(os.path.join(APP_DIR, name), ignore_errors=True)
    ok("installed version %s" % version)


def link_command(venv_dir):
    """Put `smartdns-dashboard` on the PATH. A link of ours is replaced; a
    file somebody else put there is not."""
    target = os.path.join(venv_dir, "bin", "smartdns-dashboard")
    if os.path.lexists(COMMAND) and not os.path.islink(COMMAND):
        warn("%s exists and is not a link - leaving it alone. The command is\n"
             "      %s" % (COMMAND, target))
        return
    os.makedirs(os.path.dirname(COMMAND), exist_ok=True)
    tmp = COMMAND + ".new"
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(target, tmp)
    os.replace(tmp, COMMAND)
    ok("command: %s" % COMMAND)


def install_unit(app_dir):
    """Replace the systemd unit, then make systemd re-read it.

    Without the daemon-reload a later restart would quietly keep running with
    the old unit's limits, so a failure here stops the install.
    """
    shutil.copy2(os.path.join(app_dir, "smartdns-dashboard.service"), UNIT)
    r = run(["systemctl", "daemon-reload"])
    if r.returncode != 0:
        die("systemctl daemon-reload failed, so the new unit is not in "
            "effect:\n      %s" % (r.stderr or "").strip())
    ok(UNIT)


# ---------------------------------------------------------------- main
def main(argv):
    args = set(argv)
    check_only = "--check-only" in args
    extract_only = "--extract-only" in args
    no_start = "--no-start" in args
    force_config = "--force-config" in args
    def opt(flag, default=None):
        if flag in argv:
            i = argv.index(flag)
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                return argv[i + 1]
        return default

    def secret(flag, file_flag):
        path = opt(file_flag)
        if path is None:
            return opt(flag)
        try:
            with open(path, encoding="utf-8") as fh:
                value = fh.readline().rstrip("\r\n")
        except OSError as exc:
            die("cannot read %s %s: %s" % (file_flag, path, exc))
        if not value:
            die("%s %s is empty" % (file_flag, path))
        return value

    opts = {
        "password": secret("--password", "--password-file"),
        "name": opt("--name"),
        "language": opt("--language"),
        "peer_host": opt("--peer-host"),
        "peer_name": opt("--peer-name"),
        "bind": opt("--bind"),
        "port": opt("--port"),
        "behind_proxy": "--behind-proxy" in args,
        "allow_ips": opt("--allow-ips"),
        "expose": opt("--expose"),
        "viewer_password": secret("--viewer-password",
                                  "--viewer-password-file"),
        "force_config": force_config,
        "new_identity": "--new-identity" in args,
        "yes": "--yes" in args,
    }

    print(__doc__.split("\n")[0])
    print("-" * 66)
    check_expose_args(argv, opts)

    # --yes means nobody is at the keyboard. If a new config would need a
    # password, fail now - not after the venv is built, and not by hanging on
    # a prompt nobody will answer.
    writes_config = force_config or not os.path.exists(CFG)
    if (opts["yes"] and writes_config and opts["password"] is None
            and not check_only and not extract_only):
        die("--yes needs --password-file (or --password) when writing a new "
            "config.\n      Example:  install.py --yes --password-file "
            "/root/.dash-pw")
    if (opts["yes"] and opts["new_identity"] and opts["password"] is None
            and not check_only and not extract_only):
        die("--yes --new-identity needs --password-file (or --password): the "
            "old\n      password is the original server's.")
    for key in ("password", "viewer_password"):
        if opts[key] is not None and len(opts[key]) < 8:
            die("the %s must be at least 8 characters" % key.replace("_", " "))

    say("Verifying the embedded payload")
    blob = payload_bytes()
    names = zipfile.ZipFile(io.BytesIO(blob)).namelist()
    ok("%d files, %d bytes, sha256 ok" % (len(names), len(blob)))
    need = ["smartdns_dash/app.py", "smartdns_dash/sources/domains.py",
            "smartdns_dash/templates/_panels.html",
            "smartdns_dash/static/app.js", "requirements.txt",
            "config.example.ini", "smartdns-dashboard.service"]
    missing = [n for n in need if n not in names]
    if missing:
        die("payload is incomplete, missing: " + ", ".join(missing))
    ok("all expected components present")

    if check_only:
        print("\n--check-only: payload is intact. Re-run without it to "
              "install.\n")
        return 0

    if os.geteuid() != 0:
        die("run as root:  sudo python3 install.py")

    say("Checking prerequisites")
    check_python()
    check_tools()

    tmp = tempfile.mkdtemp(prefix="smartdns-dash-")
    try:
        extract(tmp)
        return install(tmp, names, opts, extract_only, no_start)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def install(tree, names, opts, extract_only, no_start):
    say("Installing application to %s" % APP_DIR)
    os.makedirs(APP_DIR, exist_ok=True)
    for name in ("requirements.txt", "config.example.ini", "README.md",
                 "install.sh", "smartdns-dashboard.service"):
        src = os.path.join(tree, name)
        if os.path.exists(src):
            shutil.copy2(src, os.path.join(APP_DIR, name))
    os.chmod(APP_DIR, 0o750)

    if extract_only:
        pkg_dst = os.path.join(APP_DIR, "smartdns_dash")
        shutil.rmtree(pkg_dst, ignore_errors=True)
        shutil.copytree(os.path.join(tree, "smartdns_dash"), pkg_dst)
        ok("unpacked %d files" % len(names))
        print("\n--extract-only: files are in %s. Nothing else done.\n" % APP_DIR)
        return 0

    say("Creating virtualenv and installing dependencies")
    ensure_venv_module()
    venv_dir = os.path.join(APP_DIR, "venv")
    venv_py = os.path.join(venv_dir, "bin", "python")

    # A previous run that died mid-way can leave a venv with an interpreter
    # but no pip. Existing-directory is not proof of a working venv.
    if os.path.exists(venv_dir) and not venv_has_pip(venv_py):
        warn("existing virtualenv is incomplete (no pip) - rebuilding it")
        shutil.rmtree(venv_dir, ignore_errors=True)
    if not os.path.exists(venv_py):
        create_venv(venv_dir)
    if not venv_has_pip(venv_py):
        warn("venv has no pip - running ensurepip")
        run([venv_py, "-m", "ensurepip", "--upgrade"])
    if not venv_has_pip(venv_py):
        die("the virtualenv at %s has no working pip even after ensurepip.\n"
            "      Remove it and re-run:\n"
            "        rm -rf %s\n"
            "        %s\n"
            "        python3 install.py"
            % (venv_dir, venv_dir, install_hint()))
    ok("virtualenv at %s" % venv_dir)

    run([venv_py, "-m", "pip", "install", "--quiet", "--upgrade", "pip"])
    r = run([venv_py, "-m", "pip", "install", "--quiet", "-r",
             os.path.join(APP_DIR, "requirements.txt")])
    if r.returncode != 0:
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        die("pip install failed.\n\n      %s\n\n"
            "      Check that this box can reach pypi.org over HTTPS. If it\n"
            "      is behind the same restrictions as the clients, you may\n"
            "      need a proxy:  https_proxy=... python3 install.py"
            % out.replace("\n", "\n      ")[-2000:])
    ok("dependencies installed")
    install_app(tree, venv_dir)
    link_command(venv_dir)

    if opts["new_identity"] and opts["password"] is None:
        say("Set the new dashboard password")
        opts["password"] = prompt_password()

    say("Configuration")
    write_config(tree, opts)

    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    os.chmod(BACKUP_DIR, 0o700)
    ok("backup directory %s" % BACKUP_DIR)

    # Diagnostic history lives here. Mode 700: it records which addresses talked
    # to what, which is nobody else's business even though it is not an
    # accounting record.
    os.makedirs(HISTORY_DIR, mode=0o700, exist_ok=True)
    os.chmod(HISTORY_DIR, 0o700)
    ok("history directory %s" % HISTORY_DIR)

    say("Installing systemd unit")
    install_unit(APP_DIR)

    env = dict(os.environ, SMARTDNS_DASH_CONFIG=CFG)
    if opts["new_identity"]:
        say("Giving this server its own identity")
        new_identity(venv_py, env, opts)
    if opts["expose"]:
        say("Opening port %s to the listed addresses" % opts["expose"])
        expose(venv_py, env, opts)

    say("Validating configuration")
    r = run([venv_py, "-m", "smartdns_dash", "check"], cwd="/", env=env)
    print((r.stdout or "").rstrip())
    if r.returncode != 0:
        print((r.stderr or "").rstrip())
        die("config check failed. Fix %s then run:\n"
            "      systemctl enable --now smartdns-dashboard" % CFG)

    say("Environment and port-safety check")
    r = run([venv_py, "-m", "smartdns_dash", "doctor"], cwd="/", env=env)
    out = (r.stdout or "") + (r.stderr or "")
    for line in out.splitlines():
        if line.strip().startswith(("FATAL", "warning")) or "fatal," in line:
            print("    " + line.strip())
    if r.returncode != 0:
        warn("doctor reported fatal problems. Full output:")
        print("      smartdns-dashboard doctor")
    else:
        ok("no fatal problems")

    section = out.partition("=== values from another server ===")[2]
    copied = [l.strip() for l in section.splitlines()
              if l.strip().startswith(("warning ", "fix "))]

    say("Running read-only selftests")
    for what in ("logs", "domains", "status"):
        r = run([venv_py, "-m", "smartdns_dash", "selftest", what],
                cwd="/", env=env)
        out = (r.stdout or "") + (r.stderr or "")
        bad = [l for l in out.splitlines() if "FAIL" in l or "error:" in l]
        if r.returncode == 0 and not bad:
            ok("selftest %s passed" % what)
        else:
            warn("selftest %s reported problems:" % what)
            for l in bad[:6]:
                print("        " + l.strip())
            print("        (full output: smartdns-dashboard selftest %s)" % what)

    port, bind, scheme = read_bind()
    if no_start:
        say("--no-start: skipping enable/start")
    else:
        say("Enabling and starting the service")
        run(["systemctl", "enable", "smartdns-dashboard"])
        r = run(["systemctl", "restart", "smartdns-dashboard"])
        if r.returncode != 0:
            warn("start failed:\n" + (r.stderr or ""))
        else:
            import time
            time.sleep(2)
            st = run(["systemctl", "is-active", "smartdns-dashboard"])
            state = (st.stdout or "").strip()
            if state == "active":
                ok("smartdns-dashboard is active")
            else:
                warn("service state: %s" % state)
                print(run(["journalctl", "-u", "smartdns-dashboard",
                           "-n", "25", "--no-pager"]).stdout or "")

    if opts["expose"]:
        outside = ("It also answers from outside, to the addresses you listed, "
                   "once the\nMikroTik has the DNAT and filter rules printed "
                   "above.")
    else:
        outside = ("To reach it from outside, read README section 4 "
                   "(%s/README.md).\nThis app runs as root - a port alone is "
                   "not access control. Re-run with\n--expose PORT "
                   "--allow-ips YOUR-ADDRESS, and restrict the source address "
                   "on\nthe MikroTik as well." % APP_DIR)

    print("""
------------------------------------------------------------------
Installed.

  config   %s
  app      %s
  listen   %s:%s
  logs     journalctl -u smartdns-dashboard -f

Open it through an SSH tunnel from your laptop (PowerShell works):

  ssh -N -L %s:127.0.0.1:%s root@<this server's public IP>

then browse to  %s://127.0.0.1:%s

%s

Before trusting the data, run:

  smartdns-dashboard doctor
  smartdns-dashboard selftest all --client-ip <a client IP>
------------------------------------------------------------------
""" % (CFG, APP_DIR, bind, port, port, port, scheme, port, outside))
    if copied:
        # Last, so that it is what stays on the screen. Nothing was changed.
        print("!! config.ini has values that do not fit this server. If it is "
              "a clone,\n!! they are the original's:\n")
        for line in copied:
            print("  " + line)
        print()
    return 0


def read_bind():
    port, bind, scheme = "9443", "127.0.0.1", "http"
    try:
        with open(CFG, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"\s*port\s*=\s*(\S+)", line)
                if m:
                    port = m.group(1)
                m = re.match(r"\s*bind\s*=\s*(\S+)", line)
                if m:
                    bind = m.group(1)
                if re.match(r"\s*tls_cert\s*=\s*\S", line):
                    scheme = "https"
    except OSError:
        pass
    return port, bind, scheme


PAYLOAD = """
@@PAYLOAD@@
"""

if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("\ninterrupted")
        sys.exit(130)
