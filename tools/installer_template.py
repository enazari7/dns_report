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
    --check-only     verify the payload, and that this version takes the
                     config.ini that is there; change nothing
    --extract-only   unpack to /opt/smartdns-dashboard, over the program files
                     that are there, and install nothing
    --password-file F  read the dashboard password from file F (first line)
    --password PW    non-interactive password (visible in shell history and
                     the process list - prefer --password-file)
    --name NAME      server label shown in the UI (default: hostname)
    --language fa|en default interface language (fa)
    --peer-host IP   the other server, for the two-server diff
    --peer-name NAME its label
    --viewer-password PW  also create a read-only account named "viewer"
    --viewer-password-file F  the same, read from file F
    --listen ADDR    127.0.0.1: this machine only, through an SSH tunnel (the
                     default). Or one of this machine's addresses; --expose
                     is for all of them. --bind is the same
    --port N         listen port (default 9443)
    --allow-ips A,B  only these addresses/CIDRs get an answer, and the SSH
                     tunnel. Without it everybody who reaches the port gets
                     the login page
    --trusted-proxy IP  the reverse proxy in front: it is believed when it says
                     who the client is. --behind-proxy: the same with
                     127.0.0.1, for one on this machine
    --tls CERT,KEY   serve HTTPS with this certificate. Plain HTTP otherwise
    --expose PORT    listen on every address of this machine, on this port.
                     Also works on an existing install, with the three options
                     above; `reconfigure --expose off` undoes it
    --no-start       install but do not enable/start the service
    --force-config   replace an existing config.ini; the old one is kept as
                     config.ini.<time>.bak
    --new-identity   for a cloned VM: new session secret, new password (from
                     --password-file, or asked for), and the history DELETED.
                     The rest of the config is kept
    --yes            never prompt; accept every default. A new config then
                     needs --password-file or --password.
    --help           show this text and do nothing

Re-running upgrades the code in place and leaves your config alone, except
for what --expose and --new-identity set.
"""

import base64
import binascii
import configparser
import getpass
import glob
import hashlib
import importlib
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

APP_DIR = "/opt/smartdns-dashboard"
CFG_DIR = "/etc/smartdns-dashboard"
CFG = os.path.join(CFG_DIR, "config.ini")
UNIT = "/etc/systemd/system/smartdns-dashboard.service"
BACKUP_DIR = "/root/smartdns-backups"
HISTORY_DIR = "/var/lib/smartdns-dashboard"
COMMAND = "/usr/local/bin/smartdns-dashboard"
# One at a time with an update and `reconfigure`: see smartdns_dash/oplock.py.
LOCK = "/run/smartdns-dashboard.lock"
LOCK_FD_VAR = "SMARTDNS_DASH_LOCK_FD"
LOCK_FD = None
# How an updater since 1.9.6 hands on the lock below too.
LIST_FD_VAR = "SMARTDNS_DASH_LIST_FD"
# The allow-list's write lock (smartdns_dash/sources/domains.py lock_path):
# an apply holds it while update-smartdns.sh runs and the services restart,
# and restarting the dashboard then would cut that in half.
DOMAINS = "/etc/smartdns/domains.txt"
LIST_WAIT_S = 120
# A running dashboard undoes a settings change this long after its time.
TRIAL_LATE_S = 10
# There while systemd runs this machine.
SYSTEMD = "/run/systemd/system"
LIST_FD = None
# What there was when install() began to replace things: the virtualenv, the
# version in it, and the pid of the dashboard (0: none, or not known).
BEFORE = None

# pip is tried this often, after these pauses: a mirror that does not answer
# for a moment is no reason to start all over. Its own patience is cut for
# that (PIP_PATIENCE), so that no network at all is told in a few minutes.
PIP_PAUSES_S = (5, 20)
PIP_PATIENCE = ("--timeout", "15", "--retries", "2")

# apt installs the venv package and nothing else happens to this server.
# After every install needrestart may restart services that use a library
# that was renewed at some time, and dnsdist, unbound and sniproxy are such
# services. Which name it listens to depends on its version.
APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_SUSPEND": "1",
           "NEEDRESTART_MODE": "l", "APT_LISTCHANGES_FRONTEND": "none"}
APT_OPTIONS = ("-y", "-qq", "--no-install-recommends",
               "-o", "DPkg::Lock::Timeout=60",      # unattended-upgrades
               "-o", "Dpkg::Options::=--force-confdef",
               "-o", "Dpkg::Options::=--force-confold")
# Free space an install needs: all the packages, or a renewal of some. An
# update asks for more before it starts (updater.keep_previous).
SPACE_NEW, SPACE_AGAIN = 250 << 20, 100 << 20

MIN_PASSWORD = 8
MAX_PASSWORD = 1024

PAYLOAD_SHA256 = "@@PAYLOAD_SHA256@@"
PAYLOAD_SIZE = int("@@PAYLOAD_SIZE@@")

# Options that take a value, and what it is.
VALUES = {
    "--password": "a password", "--password-file": "a file name",
    "--viewer-password": "a password", "--viewer-password-file": "a file name",
    "--name": "a label", "--language": "fa or en",
    "--peer-host": "an address", "--peer-name": "a label",
    "--listen": "an address", "--bind": "an address",
    "--port": "a port number",
    "--expose": "a port number, e.g. --expose 9443",
    "--allow-ips": "the addresses you connect from",
    "--trusted-proxy": "the address the proxy connects from",
    "--tls": "two files, CERT,KEY",
}
SWITCHES = ("--check-only", "--extract-only", "--no-start", "--force-config",
            "--behind-proxy", "--new-identity", "--yes")


# ---------------------------------------------------------------- output
def paint(colour, text, stream=None):
    """In colour on a terminal. An update keeps what it reads as a log."""
    if (stream or sys.stdout).isatty():
        return "\033[1;%dm%s\033[0m" % (colour, text)
    return text


def say(msg):
    print("\n" + paint(34, "==>") + " " + msg, flush=True)


def ok(msg):
    print("    " + paint(32, "+") + " " + msg, flush=True)


def warn(msg):
    print("    " + paint(33, "!") + " " + msg, flush=True)


def die(msg, code=1):
    """An update shows the first paragraph as its reason (updater.reason),
    on one line: say why there, and what to do by hand after a blank line.
    From the moment that something is replaced it also says what runs now."""
    if BEFORE is not None:
        msg += "\n\n      " + what_runs_now()
    print("\n" + paint(31, "  x " + msg, sys.stderr) + "\n", file=sys.stderr)
    sys.exit(code)


def indented(text):
    """A program's own words as part of the paragraph above."""
    return "\n      ".join(l.rstrip() for l in str(text).splitlines()
                          if l.strip())


def run(cmd, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    return subprocess.run(cmd, **kw)


# ---------------------------------------------------------------- the lock
def take_lock():
    """Refuse while an update, another install.py or `reconfigure` runs. An
    install that the updater started is handed the updater's lock."""
    global LOCK_FD
    import fcntl
    handed = False
    try:
        fd = int(os.environ.get(LOCK_FD_VAR, ""))
        mine, there = os.fstat(fd), os.stat(LOCK, follow_symlinks=False)
        if (mine.st_dev, mine.st_ino) == (there.st_dev, there.st_ino):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # it is ours
            LOCK_FD, handed = fd, True
    except (ValueError, OSError):
        pass
    if handed:
        if not updater_holds_the_list():
            take_list_lock()
        return
    fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
                 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        die("another update, install.py or reconfigure is running:\n"
            "        %s\n      Nothing was done. Try again when it has "
            "finished." % holder(os.pread(fd, 4096, 0)))
    os.ftruncate(fd, 0)
    os.pwrite(fd, json.dumps({"op": "install", "pid": os.getpid(),
                              "since": time.time()}).encode(), 0)
    LOCK_FD = fd
    take_list_lock()


def updater_holds_the_list():
    """Does the updater that handed on the lock above hold the list's as
    well? Since 1.9.6 it hands on that one too. Those of 1.9.1 to 1.9.5 hold
    it and do not say so, and waiting for it would never end; those before
    know nothing of it. So look at the updater itself."""
    global LIST_FD
    import fcntl
    try:
        fd = int(os.environ.get(LIST_FD_VAR, ""))
        mine, there = os.fstat(fd), os.stat(list_lock_path(CFG))
        if (mine.st_dev, mine.st_ino) == (there.st_dev, there.st_ino):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            LIST_FD = fd
            return True
    except (ValueError, OSError):
        pass
    try:
        with open("/proc/%d/cmdline" % os.getppid(), "rb") as fh:
            words = fh.read().decode("utf-8", "replace").split("\0")
        script = [w for w in words if os.path.basename(w) == "updater.py"][0]
        with open(script, encoding="utf-8") as fh:
            return "def take_list_lock" in fh.read()
    except (OSError, UnicodeDecodeError, IndexError):
        return True         # not known: go on, as before 1.9.6


def list_lock_path(config):
    """The lock file of the allow-list that `config` names, or of the
    default one."""
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read(config, encoding="utf-8")
        path = cp.get("paths", "domains", fallback="").strip()
    except (OSError, UnicodeDecodeError, configparser.Error):
        path = ""
    real = os.path.realpath(path or DOMAINS)
    return os.path.join(os.path.dirname(real),
                        "." + os.path.basename(real) + ".dash.lock")


def take_list_lock(wait=None):
    """Wait a while for a change of the allow-list to finish, then hold its
    lock to the end. After the lock above, never before it."""
    global LIST_FD
    import fcntl
    wait = LIST_WAIT_S if wait is None else wait
    try:
        fd = os.open(list_lock_path(CFG),
                     os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o600)
    except OSError:
        return              # where it cannot be made, nobody writes the list
    deadline = time.monotonic() + wait
    said = False
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            LIST_FD = fd
            return
        except BlockingIOError:
            if time.monotonic() > deadline:
                os.close(fd)
                die("a change of the allow-list (update-smartdns.sh and the "
                    "restarts after it)\n      is still running after %g "
                    "minutes. Nothing was done.\n\n      Try again when it "
                    "has finished." % (wait / 60))
            if not said:
                say("Waiting for a change of the allow-list to finish (at "
                    "most %g minutes)" % (wait / 60))
                said = True
            time.sleep(0.5)


def service_running():
    """Does the dashboard run? None if systemctl does not say, as on a busy
    machine: that is no "no". The same as identity.is_active() in the app."""
    for left in (2, 1, 0):
        try:
            code = run(["systemctl", "is-active", "--quiet",
                        "smartdns-dashboard"], timeout=30).returncode
        except FileNotFoundError:
            return False
        except (OSError, subprocess.SubprocessError):
            code = -1
        if code == 0:
            return True
        if code in (3, 4) or not os.path.isdir(SYSTEMD):
            return False
        if left:
            time.sleep(1)
    return None


def refuse_during_trial():
    """A Settings change waits to be kept or undone: when it is undone, the
    config as it was before comes back, over whatever this install wrote.

    One whose time is over while the dashboard was down waits for nobody. It
    is undone the next time that the dashboard starts, which this install is
    about to do."""
    try:
        with open(CFG + ".pending", encoding="utf-8") as fh:
            p = json.load(fh)
        what, by = str(p["what"]), str(p["by"])
        deadline = float(p["deadline"])
        until = time.strftime("%H:%M:%S", time.localtime(deadline))
        if not (p["id"] and p["sha256"]):
            return
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return
    if (time.time() > deadline + TRIAL_LATE_S
            and service_running() is False):
        warn("a settings change (%s, by %s) was never kept, and its time ran "
             "out while the\n      dashboard was not running. The settings "
             "before it are back when it starts." % (what, by))
        return
    die("a settings change (%s, by %s) is waiting to be kept or undone, until "
        "%s.\n      Nothing was done. Decide about it in the Settings panel "
        "first, or wait\n      until it is undone." % (what, by, until))


def holder(raw):
    try:
        h = json.loads(raw.decode("utf-8", "replace"))
        return "%s (pid %d, since %s)" % (
            " ".join(filter(None, (h["op"], h.get("detail")))), int(h["pid"]),
            time.strftime("%Y-%m-%d %H:%M:%S",
                          time.localtime(float(h["since"]))))
    except (ValueError, KeyError, TypeError, OverflowError, OSError):
        return "(it did not say what it is)"


def handing_on_the_lock(env):
    """For `reconfigure`, which would otherwise find the lock taken."""
    if LOCK_FD is None:
        return {"env": env}
    return {"env": dict(env, **{LOCK_FD_VAR: str(LOCK_FD)}),
            "pass_fds": (LOCK_FD,)}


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


def check_tools():
    for tool, why in [
        ("dnsdist", "required - the dnsdist console is the main data source "
                    "(not on a server that is only a proxy, [health] role = "
                    "heavy-only)"),
        ("systemctl", "required"),
        ("dig", "optional, for Investigate > A name (apt install dnsutils)"),
        ("tcpdump", "optional, for Tools > Blocked ports"),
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
    Returns (the first package that installed, ""), or (None, why not).

    (Kept under its old name so the call sites read the same.)
    """
    pm = pkg_manager()
    if pm is None:
        return None, "no package manager was found"
    env = dict(os.environ, **APT_ENV)
    said = []
    if pm == "apt-get":
        said.append(run([pm, "update", "-qq", *APT_OPTIONS[3:5]], env=env))
    for pkg in packages:
        if pm == "apt-get":
            cmd = [pm, "install", *APT_OPTIONS, pkg]
        elif pm in ("dnf", "yum"):
            cmd = [pm, "install", "-y", "-q", pkg]
        elif pm == "zypper":
            cmd = ["zypper", "--non-interactive", "install", pkg]
        else:
            cmd = ["pacman", "-S", "--noconfirm", "--needed", pkg]
        r = run(cmd, env=env)
        if r.returncode == 0:
            ok("installed %s" % pkg)
            return pkg, ""
        said.append(r)
    return None, complaints(said)


def complaints(said):
    """What the package manager had against it: its errors (`E:` of apt), or
    the end of what it said."""
    lines = [l.strip() for r in said if r.returncode != 0
             for l in ((r.stdout or "") + "\n" + (r.stderr or "")).splitlines()
             if l.strip()]
    errors = [l for l in lines if re.match(r"(E|Err|Error|dpkg)\b", l)]
    return "\n".join(list(dict.fromkeys(errors or lines[-4:]))[:6])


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
    done, why = apt_install(venv_packages())
    if done is None:
        die("could not install a venv package (%s):\n      %s\n\n"
            "      Install it by hand and re-run:\n"
            "        %s\n"
            "        python3 install.py"
            % (", ".join(venv_packages()) or "none known",
               indented(why) or "(it did not say why)", install_hint()))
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
        done, why = apt_install(venv_packages())
        if done is not None:
            r = attempt()
            if r.returncode == 0:
                return
            out = ((r.stdout or "") + (r.stderr or "")).strip()
        else:
            out = "the venv package could not be installed: %s\n%s" % (
                why, out)

    die("virtualenv creation failed:\n"
        "      %s\n\n"
        "      Most often this means the venv apt package is missing and this\n"
        "      box cannot reach the apt mirrors. Fix it by hand, then re-run\n"
        "      `python3 install.py`:\n\n"
        "        %s"
        % (indented(out) or "(no output from python -m venv)",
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


def password_problem(password):
    """The rule of the app (identity.password_problem), before it is there."""
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        return "must be at least %d characters, and at most %d" % (
            MIN_PASSWORD, MAX_PASSWORD)
    return None


def prompt_password():
    print("    This protects a web app that runs as root. Use something "
          "long.\n")
    while True:
        p1 = getpass.getpass("    Password: ")
        if problem := password_problem(p1):
            print("    the password %s, try again" % problem)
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


def parse_args(argv):
    """{option: value}. Anything unknown is refused: a typo must not turn
    into an install that quietly lacks the option."""
    given = {}
    rest = list(argv)
    while rest:
        flag, eq, value = rest.pop(0).partition("=")
        if flag in SWITCHES and not eq:
            given[flag] = True
        elif flag in VALUES:
            if not eq and rest and not rest[0].startswith("--"):
                value = rest.pop(0)
            # A blank peer is how a script says "single server". Any other
            # blank is most likely a variable that was not set.
            if not value.strip() and flag not in ("--peer-host",
                                                  "--peer-name"):
                die("%s needs %s" % (flag, VALUES[flag]), 2)
            given[flag] = value
        else:
            die("unknown option: %s\n      Nothing was done. "
                "--help lists the options." % (flag + eq + value), 2)
    for flag in ("--port", "--expose"):
        if flag in given and not (given[flag].isdecimal()
                                  and 0 < int(given[flag]) < 65536):
            die("%s needs %s" % (flag, VALUES[flag]), 2)
    if given.get("--language", "fa") not in ("fa", "en"):
        die("--language needs fa or en", 2)
    return given


def app_module(tree, name):
    """A module of the app being installed. Only the standard library is there
    for it at this point, which the ones used here can do with."""
    sys.path.insert(0, tree)
    try:
        return importlib.import_module("smartdns_dash." + name)
    finally:
        sys.path.remove(tree)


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


def check_access(tree, opts):
    """Where it listens and who may connect, before anything is installed. The
    rules are the app's own."""
    expose = app_module(tree, "expose")
    try:
        opts["listen"] = expose.check_listen(opts["listen"] or "127.0.0.1")
        opts["trusted_proxy"] = expose.check_proxy(opts["trusted_proxy"] or "")
        opts["allow_ips"] = ", ".join(expose.parse_allow_ips(
            opts["allow_ips"] or "", bool(opts["trusted_proxy"])))
        opts["tls"] = expose.check_tls(opts["tls"] or "")
    except expose.ExposeError as exc:
        die("%s" % exc)


def check_current_config(tree):
    """Would the new version start with the config that is there? Ask before
    replacing anything, while the old version still runs."""
    try:
        app_module(tree, "config").load(CFG)
    except Exception as exc:
        die("version %s does not take the config that is there, so nothing was "
            "changed:\n      %s" % (sys.modules["smartdns_dash"].__version__,
                                    indented(exc)))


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
             "hand if Investigate > A name needs it.")
    print()

    name = opts["name"] or ask("Server label", hostname, opts["yes"])
    # name / public_ip / local_ip stay on `auto`: resolved at runtime, so a
    # clone picks up its own values with no edit.
    if opts["name"] or name != hostname:
        text = set_ini(text, "server", "name", name)
    text = set_ini(text, "server", "language", opts["language"] or "fa")
    listen = opts["listen"]
    text = set_ini(text, "server", "bind", listen)
    if listen not in app_module(app_dir, "config").LOOPBACK:
        text = set_ini(text, "server", "exposed", "true")

    # Never write a config that would make the service refuse to start, and
    # never take a port the DNS/proxy stack needs. With --force-config the
    # dashboard may be running; the port it holds itself is free to use.
    preflight = app_module(app_dir, "preflight")
    own = app_module(app_dir, "expose").own_pid()
    port = int(opts["port"] or 0)
    if port:
        v = preflight.check_port(port, listen, own)
        if v["fatal"]:
            warn("port %d rejected: %s" % (port, v["fatal"]))
            port = 0
        for w in v["warnings"]:
            warn(w)
    if not port:
        port = preflight.pick_free_port(listen, ignore_pid=own) or 9443
        ok("chose port %d (free, and clear of the DNS stack)" % port)
    text = set_ini(text, "server", "port", str(port))
    if opts["trusted_proxy"]:
        text = set_ini(text, "server", "behind_proxy", "true")
        text = set_ini(text, "server", "forwarded_allow_ips",
                       opts["trusted_proxy"])
    text = set_ini(text, "server", "allow_ips", opts["allow_ips"])
    for key, path in zip(("tls_cert", "tls_key"), opts["tls"]):
        text = set_ini(text, "server", key, path)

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

    auth = app_module(app_dir, "auth")
    text = set_ini(text, "auth", "password_hash", auth.hash_password(password))
    if opts.get("viewer_password"):
        text = set_ini(text, "auth", "viewer_username", "viewer")
        text = set_ini(text, "auth", "viewer_password_hash",
                       auth.hash_password(opts["viewer_password"]))
        ok("created a read-only account: viewer")

    # Written next to it and loaded first. A config that does not work must
    # not be left behind: the next run would keep it.
    new = CFG + ".new"
    fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with open(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    try:
        app_module(app_dir, "config").load(new)
    except Exception as exc:
        os.unlink(new)
        die("these options do not make a valid config, so none was saved:\n"
            "      %s" % indented(exc))
    if os.path.exists(CFG):
        old = "%s.%s.bak" % (CFG, time.strftime("%Y%m%d-%H%M%S"))
        os.rename(CFG, old)
        ok("the old config is now %s" % old)
    os.replace(new, CFG)
    try:                # a change of the old config that nobody kept
        os.unlink(CFG + ".pending")
    except FileNotFoundError:
        pass
    ok("wrote %s (mode 600)" % CFG)
    return True


def check_expose_args(argv):
    clash = [f for f in ("--listen", "--bind", "--port") if f in argv]
    if "--expose" in argv and clash:
        die("--expose cannot be combined with %s" % ", ".join(clash))
    if "--listen" in argv and "--bind" in argv:
        die("--listen and --bind are the same; give one of them")


def expose(venv_py, env, opts):
    """Hand over to the app, which holds the one implementation."""
    cmd = [venv_py, "-m", "smartdns_dash", "reconfigure",
           "--expose", opts["expose"]]
    for key in ("allow_ips", "trusted_proxy", "tls"):
        # Already checked and split up, if a new config has been written.
        value = opts[key] if isinstance(opts[key], str) else ",".join(
            opts[key] or ())
        if key == "tls" and "," in value.strip(","):   # it runs elsewhere
            value = ",".join(os.path.abspath(p.strip())
                             for p in value.split(","))
        if value.strip(","):
            cmd += ["--" + key.replace("_", "-"), value]
    r = run(cmd, cwd="/", **handing_on_the_lock(env))
    print((r.stdout or "").rstrip())
    if r.returncode != 0:
        die("not exposed, and the service was not restarted.\n      %s"
            % (r.stderr or "").strip().replace("\n", "\n      "))


def new_identity(venv_py, env, opts):
    """Hand over to the app. The password travels on stdin: not in the process
    list, not in a file."""
    cmd = [venv_py, "-m", "smartdns_dash", "reconfigure", "--new-identity",
           "--password-file", "/dev/stdin"]
    # A clone may have to listen on another address than its original.
    if opts.get("expose"):
        cmd += ["--expose", opts["expose"]]
    elif opts.get("listen"):
        cmd += ["--listen", opts["listen"]]
    r = run(cmd, cwd="/", input=opts["password"] + "\n",
            **handing_on_the_lock(env))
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
    that was the current directory. remove_leftovers() deletes that copy once
    the new version runs.
    """
    venv_py = os.path.join(venv_dir, "bin", "python")
    tmp = tempfile.mkdtemp(prefix="smartdns-dash-whl-")
    try:
        wheel, version = build_wheel(tree, tmp)
        r = run([venv_py, "-m", "pip", "install", "--quiet",
                 "--disable-pip-version-check", "--no-index", "--no-deps",
                 "--force-reinstall", wheel])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if r.returncode != 0:
        die("installing the app into the virtualenv failed:\n      %s"
            % indented((r.stdout or "") + (r.stderr or "")))
    r = run([venv_py, "-m", "smartdns_dash", "--version"], cwd="/")
    if r.returncode != 0 or (r.stdout or "").strip() != version:
        die("the app was installed but does not start:\n      %s"
            % indented((r.stdout or "") + (r.stderr or "")))
    ok("installed version %s" % version)


def remove_leftovers():
    """What an older version ran from. Not before the new one has taken over:
    until then a running dashboard still reads its pages from there."""
    for name in ("smartdns_dash", "smartdns_dash.old", "venv.old"):
        shutil.rmtree(os.path.join(APP_DIR, name), ignore_errors=True)


def install_venv(tree, venv_dir):
    """The virtualenv with the dependencies and the app in it.

    One that does not work (an OS upgrade replaced its Python, or a run died
    half-way) is rebuilt. That needs PyPI, so the old one is only moved aside
    and comes back if the new one cannot be finished: the running dashboard
    still uses it.
    """
    venv_py = os.path.join(venv_dir, "bin", "python")
    old = venv_dir + ".old"
    if os.path.exists(venv_dir) and not venv_has_pip(venv_py):
        warn("existing virtualenv is incomplete (no pip) - rebuilding it")
        if os.path.exists(old):     # from a rebuild that was killed
            shutil.rmtree(venv_dir, ignore_errors=True)
        else:
            os.rename(venv_dir, old)
    rebuilding = os.path.exists(old) and not os.path.exists(venv_dir)
    try:
        fill_venv(tree, venv_dir, venv_py)
    except BaseException:
        if rebuilding:
            shutil.rmtree(venv_dir, ignore_errors=True)
            os.rename(old, venv_dir)
            warn("put the previous virtualenv back")
        raise


def fill_venv(tree, venv_dir, venv_py):
    if not os.path.exists(venv_py):
        create_venv(venv_dir)
    if not venv_has_pip(venv_py):
        warn("venv has no pip - running ensurepip")
        run([venv_py, "-m", "ensurepip", "--upgrade"])
    if not venv_has_pip(venv_py):
        die("the virtualenv at %s has no working pip even after ensurepip.\n\n"
            "      Remove it and re-run:\n"
            "        rm -rf %s\n"
            "        %s\n"
            "        python3 install.py"
            % (venv_dir, venv_dir, install_hint()))
    ok("virtualenv at %s" % venv_dir)

    # The pip that came with the virtualenv: an upgrade of it would need PyPI
    # even when the dependencies are there already. constraints.txt pins
    # what they pull in, so every server runs the same versions.
    for pause in (*PIP_PAUSES_S, None):
        r = run([venv_py, "-m", "pip", "install", "--quiet",
                 "--disable-pip-version-check", *PIP_PATIENCE,
                 "-r", os.path.join(tree, "requirements.txt"),
                 "-c", os.path.join(tree, "constraints.txt")])
        out = indented((r.stdout or "") + (r.stderr or ""))
        if r.returncode == 0:
            break
        # What was downloaded is kept by pip, so the next try is shorter.
        if pause is None or "No space left" in out:
            die("pip install failed:\n      %s\n\n"
                "      Check that this box can reach pypi.org over HTTPS. If "
                "it\n"
                "      is behind the same restrictions as the clients, you "
                "may\n"
                "      need a proxy:  https_proxy=... python3 install.py"
                % out[-2000:])
        warn("pip could not install the packages; trying again in %d s:\n"
             "      %s" % (pause, (out.splitlines() or ["(it did not say "
                                                        "why)"])[-1].strip()))
        time.sleep(pause)
    ok("dependencies installed")
    install_app(tree, venv_dir)


def version_in(venv_dir):
    """The version of the dashboard that is installed there, or "". Also from
    a virtualenv that is being rebuilt."""
    for path in [p for d in (venv_dir, venv_dir + ".old")
                 for p in sorted(glob.glob(os.path.join(
                     glob.escape(d), "lib", "python3*", "site-packages",
                     "smartdns_dash", "__init__.py")))]:
        try:
            with open(path, encoding="utf-8") as fh:
                if m := re.search(r'^__version__ = "([^"]+)"', fh.read(),
                                  re.M):
                    return m[1]
        except (OSError, UnicodeDecodeError):
            pass
    return ""


def main_pid():
    """Of the running dashboard. 0: it does not run, or that is not known."""
    try:
        said = run(["systemctl", "show", "-p", "MainPID",
                    "smartdns-dashboard"], timeout=30).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return 0
    m = re.search(r"^MainPID=(\d+)$", said, re.M)
    return int(m[1]) if m else 0


def what_runs_now():
    """After an install that gave up before it came to the service. What is
    on the disk may be newer than what runs."""
    venv_dir, old, pid = BEFORE
    disk, runs = version_in(venv_dir), service_running()
    if runs:
        now = main_pid()
        if old and pid and now == pid:
            return ("The dashboard still runs, as before: version %s. This "
                    "install did not stop it." % old) + (
                "\n      Version %s is on the disk already and not in use yet. "
                "Run this again\n      when the cause is gone." % disk
                if disk != old else "")
        if pid and now:
            return "The dashboard was started again: version %s runs." % disk
        return ("The dashboard runs. Which version, says: "
                "smartdns-dashboard doctor --ready")
    if disk:
        return "Version %s is %s%s." % (
            disk, "still installed" if disk == old else "on the disk now",
            "" if runs is None else ", and is not running")
    return ("The dashboard is not installed yet. dnsdist, unbound and "
            "sniproxy were not touched.")


def check_space():
    """Before anything is changed: pip on a full disk ends half way."""
    there = APP_DIR
    while not os.path.isdir(there):
        there = os.path.dirname(there)
    need = SPACE_AGAIN if version_in(os.path.join(APP_DIR, "venv")) \
        else SPACE_NEW
    free = shutil.disk_usage(there).free
    if free < need:
        die("not enough disk space: %s has %d MB free, and this needs %d MB. "
            "Nothing was changed." % (there, free >> 20, need >> 20))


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


def save_edited_unit():
    """Keep a copy of a unit that somebody edited, because install_unit()
    replaces it. Returns its path, or None. Call this before APP_DIR gets the
    new files: its copy of the unit is the one the last install shipped."""
    try:
        with open(UNIT, encoding="utf-8") as fh:
            live = fh.read()
        with open(os.path.join(APP_DIR, "smartdns-dashboard.service"),
                  encoding="utf-8") as fh:
            shipped = fh.read()
    except OSError:
        return None
    if live == shipped:
        return None
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    kept = os.path.join(BACKUP_DIR, "smartdns-dashboard.service.%s"
                        % time.strftime("%Y%m%d-%H%M%S"))
    shutil.copy2(UNIT, kept)
    return kept


def install_unit(app_dir):
    """Replace the systemd unit, then make systemd re-read it.

    Without the daemon-reload a later restart would quietly keep running with
    the old unit's limits, so a failure here stops the install.
    """
    new = UNIT + ".new"         # in one step: half a unit does not start
    shutil.copy2(os.path.join(app_dir, "smartdns-dashboard.service"), new)
    with open(new, "rb") as fh:
        os.fsync(fh.fileno())
    os.replace(new, UNIT)
    r = run(["systemctl", "daemon-reload"])
    if r.returncode != 0:
        die("systemctl daemon-reload failed, so the new unit is not in "
            "effect:\n      %s" % (r.stderr or "").strip())
    ok(UNIT)


def health_url(cfg):
    host = cfg.bind[0]
    try:
        unspecified = ipaddress.ip_address(host).is_unspecified
    except ValueError:
        unspecified = False             # a name, which is asked as it is
    if unspecified:
        host = "::1" if ":" in host else "127.0.0.1"
    return "%s://%s:%d/healthz" % (
        "https" if cfg.serving_https else "http",
        "[%s]" % host if ":" in host else host, cfg.port)


def wait_until_it_answers(tree, cfg, seconds=60):
    """Has the service come up? systemd calls it active the moment its process
    exists, so ask the dashboard itself, and make sure that it is ours and not
    something else on the port. Where, config.ini says each time: a start
    may undo a settings change that nobody kept."""
    # No proxy from the environment, and the certificate is our own.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    sysinfo = app_module(tree, "sources.sysinfo")
    own_pid = app_module(tree, "expose").own_pid
    deadline = time.time() + seconds
    while time.time() < deadline:
        pid = own_pid()
        if pid and sysinfo.accepts_connections(pid, 0) is not False:
            try:
                opener.open(health_url(config_now(tree, cfg)),
                            timeout=5).close()
                return True
            except urllib.error.HTTPError as exc:
                if exc.code == 403:     # allow_ips without this machine
                    return True
            except OSError:
                pass
        time.sleep(1)
    return False


def config_now(tree, before):
    try:
        return app_module(tree, "config").load(CFG)
    except Exception:
        return before


# ---------------------------------------------------------------- main
def main(argv):
    if "--help" in argv or "-h" in argv:
        print(__doc__)
        return 0
    args = parse_args(argv)
    check_only = "--check-only" in args
    extract_only = "--extract-only" in args
    no_start = "--no-start" in args
    force_config = "--force-config" in args
    opt = args.get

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
        "listen": opt("--listen") or opt("--bind"),
        "port": opt("--port"),
        "trusted_proxy": opt("--trusted-proxy") or (
            "127.0.0.1" if "--behind-proxy" in args else None),
        "allow_ips": opt("--allow-ips"),
        "tls": opt("--tls"),
        "expose": opt("--expose"),
        "viewer_password": secret("--viewer-password",
                                  "--viewer-password-file"),
        "force_config": force_config,
        "new_identity": "--new-identity" in args,
        "yes": "--yes" in args,
    }

    print(__doc__.split("\n")[0])
    print("-" * 66)
    check_expose_args(args)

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
        if opts[key] is not None and (problem := password_problem(opts[key])):
            die("the %s %s" % (key.replace("_", " "), problem))

    # Options that only go into a new config.
    ignored = []
    if not writes_config:
        ignored = [f for f in args if f in VALUES or f == "--behind-proxy"]
        used = []
        if opts["expose"]:
            used += ["--expose", "--allow-ips", "--trusted-proxy",
                     "--behind-proxy", "--tls"]
        if opts["new_identity"]:
            used += ["--password", "--password-file", "--listen", "--bind"]
        ignored = [f for f in ignored if f not in used]

    say("Verifying the embedded payload")
    blob = payload_bytes()
    names = zipfile.ZipFile(io.BytesIO(blob)).namelist()
    ok("%d files, %d bytes, sha256 ok" % (len(names), len(blob)))
    need = ["smartdns_dash/app.py", "smartdns_dash/sources/domains.py",
            "smartdns_dash/templates/_panels.html",
            "smartdns_dash/static/app.js", "requirements.txt",
            "constraints.txt", "config.example.ini",
            "smartdns-dashboard.service"]
    missing = [n for n in need if n not in names]
    if missing:
        die("payload is incomplete, missing: " + ", ".join(missing))
    ok("all expected components present")

    if check_only:
        # An update asks this before it copies or replaces anything, also
        # one that an older version runs. Root only: nobody else can read it.
        if not writes_config and os.access(CFG, os.R_OK):
            tmp = tempfile.mkdtemp(prefix="smartdns-dash-")
            try:
                check_python()
                extract(tmp)
                check_current_config(tmp)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            ok("%s fits this version" % CFG)
        print("\n--check-only: payload is intact. Re-run without it to "
              "install.\n")
        return 0

    if os.geteuid() != 0:
        die("run as root:  sudo python3 install.py")
    take_lock()
    if not extract_only:
        refuse_during_trial()
        if (force_config and os.path.exists(CFG)
                and service_running() is None):
            # Its own port would look like somebody else's, and the new
            # config would get another one.
            die("systemctl does not answer, so it is not known whether the "
                "dashboard runs.\n      Nothing was done. Try again when the "
                "machine is less busy.")

    say("Checking prerequisites")
    check_python()
    ok("python %d.%d" % sys.version_info[:2])
    check_tools()
    if not extract_only:
        check_space()

    tmp = tempfile.mkdtemp(prefix="smartdns-dash-")
    try:
        extract(tmp)
        if not extract_only:
            if writes_config:
                check_access(tmp, opts)
            else:
                check_current_config(tmp)
        return install(tmp, names, opts, ignored, extract_only, no_start)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def copied_values(doctor):
    """What doctor says about values of another server, and what to do. Only
    that part: others have rows that begin with the same words."""
    part = doctor.partition("=== values from another server ===")[2]
    return [l.strip() for l in part.partition("\n===")[0].splitlines()
            if l.strip().startswith(("warning ", "fix "))]


def install(tree, names, opts, ignored, extract_only, no_start):
    global BEFORE
    say("Installing application to %s" % APP_DIR)
    edited_unit = None if extract_only else save_edited_unit()
    os.makedirs(APP_DIR, exist_ok=True)
    for name in ("requirements.txt", "constraints.txt", "config.example.ini",
                 "README.md", "install.sh", "smartdns-dashboard.service"):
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
    before = version_in(venv_dir)
    BEFORE = (venv_dir, before, main_pid())
    install_venv(tree, venv_dir)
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
        say("Listening on every address, port %s" % opts["expose"])
        expose(venv_py, env, opts)

    say("Validating configuration")
    r = run([venv_py, "-m", "smartdns_dash", "check"], cwd="/", env=env)
    print((r.stdout or "").rstrip())
    if r.returncode != 0:
        die("the config check failed: %s\n\n      Fix %s then run:\n"
            "      systemctl enable --now smartdns-dashboard"
            % (indented(r.stderr), CFG))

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

    copied = copied_values(out)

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

    cfg = app_module(tree, "config").load(CFG)
    port, bind = cfg.port, cfg.bind[0]
    scheme = "https" if cfg.serving_https else "http"
    if no_start:
        say("--no-start: skipping enable/start")
        if service_running() is False:
            remove_leftovers()
    else:
        say("Enabling and starting the service")
        r = run(["systemctl", "enable", "smartdns-dashboard"])
        if r.returncode != 0:
            warn("it will not start at boot:\n      " + (r.stderr or ""))
        BEFORE = None           # from here on it is the new one
        r = run(["systemctl", "restart", "smartdns-dashboard"])
        if r.returncode != 0 or not wait_until_it_answers(tree, cfg):
            print(r.stderr or "")
            print(run(["journalctl", "-u", "smartdns-dashboard",
                       "-n", "25", "--no-pager"]).stdout or "")
            die("the new version was started, but does not answer on %s:%s\n\n"
                "      The log above says why; more with:\n"
                "        smartdns-dashboard doctor%s" % (
                    bind, port, "" if not before else "\n\n"
                    "      The version before was %s. To go back to it, run "
                    "the install.py of\n      that release: python3 "
                    "install.py --yes. config.ini stays." % before))
        ok("smartdns-dashboard is running and answers")
        remove_leftovers()
        cfg = config_now(tree, cfg)
        port, bind = cfg.port, cfg.bind[0]
        scheme = "https" if cfg.serving_https else "http"
        say("Is this server ready?")
        r = run([venv_py, "-m", "smartdns_dash", "doctor", "--ready"],
                cwd="/", env=env)
        print((r.stdout or r.stderr or "").strip("\n"))

    tunnel = ("ssh -N -L %s:127.0.0.1:%s root@<this server's public IP>\n\n"
              "then browse to  %s://127.0.0.1:%s" % (port, port, scheme, port))
    if not cfg.is_public_bind:
        way_in = ("Open it through an SSH tunnel from your laptop (PowerShell "
                  "works):\n\n  %s\n\nTo open it to other machines: "
                  "smartdns-dashboard reconfigure --expose %s\n(README "
                  "section 4, %s/README.md)" % (tunnel, port, APP_DIR))
    else:
        everywhere = bind == app_module(tree, "expose").EVERYWHERE
        way_in = "Open  %s://%s:%s" % (
            scheme, "<this server>" if everywhere else bind, port)
        if not cfg.serving_https:
            way_in += "\n\n" + app_module(tree, "config").PLAIN_HTTP["en"]

    print("""
------------------------------------------------------------------
Installed.

  config   %s
  app      %s
  listen   %s:%s
  logs     journalctl -u smartdns-dashboard -f

%s

Before trusting the data, run:

  smartdns-dashboard doctor
  smartdns-dashboard selftest all --client-ip <a client IP>
------------------------------------------------------------------
""" % (CFG, APP_DIR, bind, port, way_in))
    if ignored:
        print("!! Not used, because config.ini already exists and was left "
              "alone:\n!!   %s\n!! To change it: smartdns-dashboard "
              "reconfigure --help\n" % " ".join(ignored))
    if edited_unit:
        print("!! The systemd unit had local changes. It was replaced; the "
              "old one is\n!!   %s\n!! Put your changes in a drop-in, which "
              "upgrades leave alone:\n!!   systemctl edit smartdns-dashboard\n"
              % edited_unit)
    if copied:
        # Last, so that it is what stays on the screen. Nothing was changed.
        print("!! config.ini has values that do not fit this server. If it is "
              "a clone,\n!! they are the original's:\n")
        for line in copied:
            print("  " + line)
        print()
    return 0


PAYLOAD = """
@@PAYLOAD@@
"""

if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        print("\ninterrupted")
        sys.exit(130)
