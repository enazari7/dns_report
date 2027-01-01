"""Fetching the other server's allow-list for the two-server diff.

Both servers must carry an identical list. Clients alternate between the two
nameservers, so any divergence shows up as intermittent behaviour - a game
that works every other launch. That is miserable to diagnose by hand, which is
why the diff is a first-class panel.

Two modes:

* **ssh** - requires key auth to the peer. The brief notes SSH is currently
  root+password with no key between the servers, so the README has the
  three commands to set that up.
* **paste** - no connectivity needed. You run one command on the other box and
  paste the output. Slower, but always available.

Three fixed remote commands are run over SSH, always with BatchMode so none
can hang on a password prompt: ``cat`` of the list (read-only), the peer's
``smartdns-dashboard --version`` (read-only), and REMOTE_APPLY below, which
replaces the peer's list and restarts its services - only from "apply to
both", behind the same guards as a change here.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
from collections.abc import Sequence

from .. import i18n
from ..i18n import M, Msg
from . import domains as dom


class PeerError(Exception):
    pass


def ssh_command(host: str, user: str, port: int, key: str, timeout: int,
                remote_cmd: str) -> list[str]:
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",                 # never prompt for a password
        "-o", f"ConnectTimeout={max(1, timeout)}",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(port),
    ]
    if key:
        cmd += ["-i", key, "-o", "IdentitiesOnly=yes"]
    cmd += [f"{user}@{host}", remote_cmd]
    return cmd


def fetch_via_ssh(host: str, user: str = "root", port: int = 22,
                  key: str = "", timeout: int = 8,
                  path: str = "/etc/smartdns/domains.txt") -> str:
    if shutil.which("ssh") is None:
        raise PeerError("ssh client not installed")
    if not host:
        raise PeerError("no peer host configured")
    # Fixed remote command, no interpolation of user input beyond the
    # configured path.
    remote = f"cat -- {_shquote(path)}"
    cmd = ssh_command(host, user, port, key, timeout, remote)
    try:
        # Bytes: text mode would make a line of every lone "\r", which
        # parse() does not, and the same file would differ from itself.
        proc = subprocess.run(cmd, capture_output=True,
                              timeout=timeout + 10)
    except subprocess.TimeoutExpired:
        raise PeerError(f"ssh to {host} timed out")
    if proc.returncode != 0:
        err = (proc.stderr or b"").decode("utf-8", "replace").strip() \
            .splitlines()
        hint = ""
        joined = " ".join(err).lower()
        if "permission denied" in joined or "publickey" in joined:
            hint = (" - key auth is not set up yet. See README section 5, or "
                    "use paste mode.")
        elif "connection refused" in joined or "timed out" in joined:
            hint = " - is the peer reachable from this box?"
        raise PeerError((err[-1] if err else f"ssh exited {proc.returncode}")
                        + hint)
    # As parse() reads a file: dom.to_bytes() gives the bytes back.
    return proc.stdout.decode("utf-8", "surrogateescape")


def _shquote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def check_ssh(host: str, user: str, port: int, key: str,
              timeout: int) -> tuple[bool, str]:
    """Cheap reachability probe so the UI can say why the diff is unavailable
    before the user clicks anything."""
    if not host:
        return False, "no peer host configured"
    if shutil.which("ssh") is None:
        return False, "ssh client not installed"
    if key and not os.path.exists(key):
        return False, f"key file not found: {key}"
    cmd = ssh_command(host, user, port, key, timeout, "true")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout + 5)
    except subprocess.TimeoutExpired:
        return False, "timed out"
    if proc.returncode == 0:
        return True, "ok"
    msg = (proc.stderr or "").strip().splitlines()
    return False, (msg[-1] if msg else f"exit {proc.returncode}")


# Applying one change to both servers was unsafe before this version.
MIN_VERSION = "1.3.3"
# Not every login shell has /usr/local/bin on its PATH.
REMOTE_VERSION = 'PATH="$PATH:/usr/local/bin" smartdns-dashboard --version'


def version_tuple(text: str) -> tuple[int, ...]:
    """(1, 3, 3) for "1.3.3". () for anything else."""
    m = re.fullmatch(r"(\d{1,6})\.(\d{1,6})\.(\d{1,6})", text.strip())
    return tuple(map(int, m.groups())) if m else ()


def valid_host(host: str) -> bool:
    """An address or a hostname. Nothing that ssh could read as an option or
    as a user name."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # All digits and dots, but no address: a typo, not a name.
    return (bool(dom.HOSTNAME_RE.match(host))
            and not re.fullmatch(r"[\d.]+", host))


def test(host: str, user: str, port: int, key: str, timeout: int) -> dict:
    """Is the peer reachable, and may a change be applied to it from here?

    {ok, ssh, version, reason}. `reason` says what is in the way.
    """
    def result(ssh: bool, version: str | None, reason: Msg | None) -> dict:
        return {"ok": reason is None, "ssh": ssh, "version": version,
                "reason": reason}

    def no_ssh(why: str) -> dict:
        return result(False, None, M(f"SSH to the peer failed: {why}",
                                     f"اتصال SSH به سرور دوم ناموفق بود: {why}"))

    if shutil.which("ssh") is None:
        return no_ssh("ssh client not installed")
    if key and not os.path.exists(key):
        return no_ssh(f"key file not found: {key}")
    cmd = ssh_command(host, user, port, key, timeout, REMOTE_VERSION)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              errors="replace", stdin=subprocess.DEVNULL,
                              timeout=timeout + 5)
    except subprocess.TimeoutExpired:
        return no_ssh("timed out")
    if proc.returncode == 255:              # ssh's own failure
        err = proc.stderr.strip().splitlines()
        return no_ssh(err[-1][:300] if err else "exit 255")
    version = (proc.stdout.strip().splitlines() or [""])[-1]
    if proc.returncode != 0 or not version_tuple(version):
        return result(True, None, M(
            "SSH works, but the peer has no `smartdns-dashboard` command. "
            f"Install the dashboard there, version {MIN_VERSION} or newer.",
            "SSH کار می‌کند، ولی دستور `smartdns-dashboard` روی سرور دوم نیست. "
            f"داشبورد را آن‌جا نصب کن، نسخه‌ی {MIN_VERSION} یا جدیدتر."))
    if version_tuple(version) < version_tuple(MIN_VERSION):
        return result(True, version, M(
            f"The peer runs version {version}. Changing both servers at once "
            f"needs {MIN_VERSION} or newer there: update it first.",
            f"سرور دوم نسخه‌ی {version} را اجرا می‌کند. تغییر هم‌زمان دو سرور "
            f"به نسخه‌ی {MIN_VERSION} یا جدیدتر نیاز دارد: اول آن را به‌روز "
            "کن."))
    return result(True, version, None)


def compare(local_path: str, peer_text: str, my_name: str,
            their_name: str) -> dict:
    mine = dom.parse(local_path)
    if mine.error:
        raise PeerError(mine.error)
    theirs = dom.normalize_text(peer_text)
    result = dom.diff_lists(mine.normalized(), theirs, my_name, their_name)
    result["my_count"] = len(mine.normalized())
    result["their_count"] = len(theirs)
    # Names that both have, in another group there.
    there = {e.suffix: e.group for e in dom.parse_bytes(
        dom.to_bytes(peer_text)).entries}
    result["regrouped"] = sorted(
        e.suffix for e in mine.entries
        if e.suffix in there and (there[e.suffix] or "") != (e.group or ""))
    # Which file each one has: for the alert, when they differ.
    result["my_sha256"], result["my_lines"] = mine.sha256, len(mine.lines)
    result["their_sha256"], result["their_lines"] = text_sha256_lines(
        peer_text)
    # The same names, and every other line too.
    result["same_file"] = bool(result["in_sync"] and result["my_sha256"]
                               == result["their_sha256"])
    # diff_lists already supplies a bilingual message.
    return result


def text_sha256_lines(text: str) -> tuple[str, int]:
    """Checksum and number of lines of a list read as parse() reads one."""
    data = dom.to_bytes(text)
    return (hashlib.sha256(data).hexdigest(),
            data.count(b"\n") + (not data.endswith(b"\n") and bool(data)))


PASTE_HINT = i18n.PASTE_HINT


def selftest(host: str, user: str, port: int, key: str, timeout: int,
             local_path: str, my_name: str, their_name: str) -> int:
    print(f"--- ssh probe {user}@{host}:{port} ---")
    ok, msg = check_ssh(host, user, port, key, timeout)
    print(f"  reachable = {ok}  ({msg})")
    if not ok:
        print("\n  Falling back to paste mode is fine. To set up key auth:")
        print("    ssh-keygen -t ed25519 -N '' -f " + (key or "/root/.ssh/id_ed25519_smartdns"))
        print(f"    ssh-copy-id -i {(key or '/root/.ssh/id_ed25519_smartdns')}.pub {user}@{host}")
        return 0
    try:
        text = fetch_via_ssh(host, user, port, key, timeout)
    except PeerError as exc:
        print(f"  FAIL fetch: {exc}")
        return 1
    res = compare(local_path, text, my_name, their_name)
    print(f"\n  {my_name}: {res['my_count']} entries")
    print(f"  {their_name}: {res['their_count']} entries")
    print(f"  in sync: {res['in_sync']}")
    for s in res["only_mine"][:20]:
        print(f"    only on {my_name}:  {s}")
    for s in res["only_theirs"][:20]:
        print(f"    only on {their_name}: {s}")
    return 0


# ---------------------------------------------------------------------------
# Mirrored writes
# ---------------------------------------------------------------------------
#
# Applying a change to one server and forgetting the other is the commonest way
# the pair drifts apart, and the resulting symptom - a game that works every
# other launch - is miserable to diagnose. So the dashboard can do both in one
# action.
#
# The ordering is deliberate: peer first, local second. If the peer fails you
# still have a matched pair (both old) rather than a mismatched one. Applying
# locally first and then failing on the peer would leave exactly the divergence
# this feature exists to prevent.

REMOTE_APPLY = r"""
set -eu
DOMAINS="$1"; BACKUP_DIR="$2"; UPDATE="$3"; RESTART="$4"; OLD="$5"; NEW="$6"
NAME=$(basename "$DOMAINS")
# A symlink stays one: the file it points to is the one to replace.
DOMAINS=$(readlink -f "$DOMAINS")
TMP="$DOMAINS.dash.tmp"
# The old list's second name while this runs: taking it back needs no space.
KEPT="$DOMAINS.dash.old"
# While a restart with the new list is due (domains.unread_path).
UNREAD="$(dirname "$DOMAINS")/.$(basename "$DOMAINS").dash.unread"
sum() { sha256sum < "$1" | cut -d' ' -f1; }
# The list without its comments, as domains._said has it: the names that are
# active, in their order. "|": a last line that does not end is not the same.
names() {
  { cat "$1" && echo "|"; } | LC_ALL=C sed -e 's/#.*$//' \
    -e 's/^[[:blank:]]*//' -e 's/[[:blank:]]*$//' -e '/^$/d' -e '/^|$/d'
}
# In a subshell, so that a lost connection cannot stop the rest half-way.
say() { (echo "$1") 2>/dev/null || :; }
# The lock the dashboard over here takes for its own changes of the list
# (domains.lock_path): one writer at a time, and nobody waits. Held until the
# end; the update script and systemctl do not get it.
if command -v flock >/dev/null 2>&1; then
  exec 9>>"$(dirname "$DOMAINS")/.$(basename "$DOMAINS").dash.lock"
  if ! flock -n 9; then cat >/dev/null || :; say "LOCKED=1"; exit 7; fi
fi
HALF="$BACKUP_DIR/.$NAME.backup.tmp"
trap 'rm -f "$TMP" "$KEPT" "$HALF"' EXIT
# The old list again. Never written over the live one: a full disk would cut
# it short.
put_back() {
  # Edited by hand meanwhile: that is not lost (domains._keep_edit).
  if [ "$(sum "$DOMAINS")" != "$NEW" ]; then
    if cp -p "$DOMAINS" "$BAK.edited" 2>/dev/null
    then say "EDITED=$(basename "$BAK").edited"; else say "EDITED="; fi
  fi
  { [ -e "$KEPT" ] && mv -f "$KEPT" "$DOMAINS"; } || {
      cp -p "$BAK" "$TMP" && [ "$(sum "$TMP")" = "$OLD" ] \
      && { sync "$TMP" 2>/dev/null || true; } && mv -f "$TMP" "$DOMAINS"; }
}

cat > "$TMP"
if [ "$(sum "$TMP")" != "$NEW" ]; then say "RECEIVED=incomplete"; exit 5; fi
if [ "$(sum "$DOMAINS")" != "$OLD" ]; then say "SAME_FILE=no"; exit 6; fi
STAMP=$(date +%Y%m%d-%H%M%S)
mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR" 2>/dev/null || true
BAK="$BACKUP_DIR/$NAME.$STAMP.peer"; N=0
while [ -e "$BAK" ]; do     # another one in this second
  N=$((N + 1)); BAK="$BACKUP_DIR/$NAME.$STAMP.$N.peer"
done
# Under its name only when it is whole, like the list itself.
cp -p "$DOMAINS" "$HALF"
sync "$HALF" 2>/dev/null || true
mv -f "$HALF" "$BAK"
say "BACKUP=$BAK"
chown --reference="$DOMAINS" "$TMP" 2>/dev/null || true
chmod --reference="$DOMAINS" "$TMP" 2>/dev/null || true
# The same names in the same order: only written, with the time of the old
# file, as over here (domains._put_in_place).
SAME=
if WAS=$(names "$DOMAINS") && NOW=$(names "$TMP") && [ -n "$NOW" ] \
    && [ "$WAS" = "$NOW" ] && touch -r "$DOMAINS" "$TMP"; then SAME=1; fi
sync "$TMP" 2>/dev/null || true
# Changed by hand while the backup was made?
if [ "$(sum "$DOMAINS")" != "$OLD" ]; then say "SAME_FILE=no"; exit 6; fi
ln -f "$DOMAINS" "$KEPT" 2>/dev/null || rm -f "$KEPT"
mv -f "$TMP" "$DOMAINS"
say "WROTE=ok"
if [ -n "$SAME" ]; then say "SAME_NAMES=ok"; say "DONE=1"; exit 0; fi
if ! OUT=$("$UPDATE" 2>&1 </dev/null 9>&-); then
  say "UPDATE=failed"
  if put_back; then
    "$UPDATE" >/dev/null 2>&1 </dev/null 9>&- || true
    say "ROLLED_BACK=1"
  else say "ROLLBACK=failed"; fi
  # Who is down now is down since this (domains._put_in_place).
  if [ ! -e "$UNREAD" ]; then
    (: > "$UNREAD" && touch -d @0 "$UNREAD") 2>/dev/null || :
  fi
  (echo "$OUT" | tail -n 5 >&2) || :; exit 3
fi
say "UPDATE=ok"
rm -f "$UNREAD"
if [ -n "$RESTART" ]; then : > "$UNREAD" || :; fi
for unit in $RESTART; do
  if systemctl restart "$unit" >/dev/null 2>&1 9>&-; then
    say "RESTART_$unit=ok";
  else
    # Once more with the old list, as over here (domains._roll_back).
    say "RESTART_$unit=failed"
    if ! put_back; then say "ROLLBACK=failed"; exit 4; fi
    say "ROLLED_BACK=1"
    LEFT=; AGAIN="$RESTART"
    if "$UPDATE" >/dev/null 2>&1 </dev/null 9>&-; then
      say "ROLLBACK_UPDATE=ok"
    else say "ROLLBACK_UPDATE=failed"; LEFT=1; AGAIN="$unit"; fi
    rm -f "$UNREAD"; : > "$UNREAD" || :
    for u in $AGAIN; do
      if systemctl restart "$u" >/dev/null 2>&1 9>&-; then
        say "ROLLBACK_RESTART_$u=ok"
      else say "ROLLBACK_RESTART_$u=failed"; LEFT=1; fi
    done
    if [ -z "$LEFT" ]; then rm -f "$UNREAD"
    elif [ "$AGAIN" = "$unit" ]; then
      # Nor has this one read a list that could be named (_roll_back).
      touch -d "@$(($(date +%s) + 2))" "$UNREAD" 2>/dev/null || :
    fi
    exit 4
  fi
done
rm -f "$UNREAD"
say "DONE=1"
"""


def apply_remote(host: str, user: str, port: int, key: str, timeout: int,
                 domains_path: str, backup_dir: str, update_script: str,
                 restart_units: Sequence[str], content: str,
                 old_sha256: str) -> dict:
    """Write `content` to the peer's allow-list, regenerate and restart there.

    One shell script in a single round trip, and the remote side does its own
    backup and its own rollback if the generator or a restart fails, by the
    rules of a change made here (domains._put_in_place). Splitting it into
    several SSH calls would leave windows where the peer is half-changed.

    The script is the ssh command and only the list is on stdin. Both on stdin
    does not work: the shell reads ahead and swallows part of the list. The
    peer replaces its file only if it got the whole list, and only if its
    current file still has the checksum `old_sha256`.

    `state` says which list the peer has afterwards: `changed`, `unchanged`,
    or `unknown` when the connection ended first. `differs` is True when the
    peer refused because its file is not the expected one.
    """
    result = {"ok": False, "host": host, "steps": [], "backup": None,
              "error": None, "raw": "", "state": "unchanged",
              "differs": False}
    if shutil.which("ssh") is None:
        result["error"] = "ssh client not installed"
        return result
    if not host:
        result["error"] = "no peer host configured"
        return result

    data = dom.to_bytes(content)
    words = [REMOTE_APPLY, "sh", domains_path, backup_dir, update_script,
             " ".join(restart_units), old_sha256,
             hashlib.sha256(data).hexdigest()]
    cmd = ssh_command(host, user, port, key, timeout,
                      "sh -c " + " ".join(_shquote(w) for w in words))
    try:
        proc = subprocess.run(cmd, input=data, capture_output=True,
                              timeout=max(timeout, 20) + 120
                              + dom.RESTART_TIMEOUT_S * 2
                              * len(restart_units))
    except subprocess.TimeoutExpired:
        result["error"] = f"ssh to {host} timed out during apply"
        result["state"] = "unknown"
        return result

    out = proc.stdout.decode("utf-8", "replace")
    stderr = proc.stderr.decode("utf-8", "replace")
    result["raw"] = (out + stderr)[-4000:]
    said = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if not sep:
            continue
        said[k] = v
        if k == "BACKUP":
            result["backup"] = v
        else:
            result["steps"].append({"name": k.lower().replace("_", " "),
                                    "ok": v == "ok" or v == "1",
                                    "detail": v})
    if proc.returncode == 0 and "DONE" in said:
        result["ok"], result["state"] = True, "changed"
        result["names_same"] = "SAME_NAMES" in said
        return result

    result["differs"] = "SAME_FILE" in said
    if proc.returncode == 255 or proc.returncode < 0:    # ssh's own failure
        result["state"] = "unknown"
    elif "WROTE" in said and "ROLLED_BACK" not in said:
        result["state"] = "changed"
    err = stderr.strip().splitlines()
    hint = ""
    joined = " ".join(err).lower()
    if "permission denied" in joined or "publickey" in joined:
        hint = " - key auth to the peer is not set up (README section 5)"
    elif "ROLLED_BACK" in said:
        hint = " - the peer rolled its own change back, so it is unchanged"
    elif "ROLLBACK" in said:
        hint = (" - the peer could not put its old list back either: the new "
                "one is still in place there, and the old one is in its "
                "backup")
    if "LOCKED" in said:
        result["error"] = ("another change of the list is being written "
                           "over there; nothing was changed")
    elif "RECEIVED" in said:
        result["error"] = "the list did not arrive completely"
    elif result["differs"]:
        result["error"] = "the peer's file is not the one expected"
    elif failed := next((u for u in restart_units
                         if proc.returncode == 4
                         and said.get(f"RESTART_{u}") == "failed"), None):
        if "ROLLED_BACK" in said:
            result["rolled_back"] = True
            result["error"] = i18n.rolled_back(
                restart_units, failed, update_script,
                said.get("ROLLBACK_UPDATE") == "ok",
                {u: said[f"ROLLBACK_RESTART_{u}"] == "ok"
                 for u in restart_units if f"ROLLBACK_RESTART_{u}" in said})
        else:
            result["error"] = i18n.and_running(i18n.not_restored(
                i18n.restart_failed(failed), "the disk there refused it",
                os.path.basename(result["backup"] or "")), restart_units,
                failed)
    else:
        result["error"] = ((err[-1] if err
                            else f"ssh exited {proc.returncode}") + hint)
    if "EDITED" in said:
        result["error"] = i18n.edit_kept(result["error"], said["EDITED"])
    return result

