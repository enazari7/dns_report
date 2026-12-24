#!/usr/bin/env bash
#
# The activity log's capture, for real: the collector opens it on a veth
# interface of this machine (not in a network namespace of its own), under
# the same systemd settings as the dashboard's unit, and records the DNS
# answers that leave by it. As root, on a machine with systemd:
#
#   sudo bash tests/capture_sandbox.sh
#
# What it shows:
#   - `activity on` tests the capture first: it names the interface it found
#     from the address the "dnsdist" here answers on, or refuses with the
#     operating system's reason and changes nothing;
#   - the collector, started by systemd-run with every setting of the
#     [Service] section of deploy/smartdns-dashboard.service (PrivateTmp,
#     ProtectHome, MemoryMax, CPUQuota, Nice, ...), finds that interface,
#     reports every minute with no traffic at all, and records answers;
#   - the ping monitor may ping, and connect, from inside those settings;
#   - an interface that goes down costs no CPU; made again under the same
#     name it is recorded again, without the recorder ending; an answer that
#     leaves by a VLAN, a VLAN on that one or a macvlan is recorded once; with
#     no interface left it ends with exit code 3, says so and sees it come back;
#   - of two interfaces that are named, the one that is there is recorded;
#   - on an interface that does not exist it ends with exit code 3 and says
#     why in its status file, without a traceback.
#
# The "dnsdist" is a few lines of Python answering on 198.51.100.1:53; the
# client asks from a network namespace at the other end of the veth pair.
# Nothing reaches the internet. Everything is removed at the end.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root: it makes interfaces and units"; exit 2; }
[ -d /run/systemd/system ] || { echo "needs systemd (systemd-run)"; exit 2; }
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="$(command -v "${PYTHON:-python3}")"
case "$PY" in /tmp/*|/var/tmp/*)
  echo "the unit has PrivateTmp: use a Python that is not under /tmp ($PY)"; exit 2;;
esac
n=$$; NS=capns$n; VA=capa$n; VB=capb$n
HERE=198.51.100.1; THERE=198.51.100.2; SPOOF=203.0.113.80
W=/var/lib/smartdns-capsandbox-$n           # not /tmp: PrivateTmp hides it
VL=capv$n
UNIT=smartdns-capsandbox-$n
RESP=""; RESP2=""

cleanup() {
  systemctl stop "$UNIT.service" "$UNIT-bad.service" "$UNIT-ping.service" "$UNIT-card.service" 2>/dev/null || true
  systemctl reset-failed "$UNIT.service" "$UNIT-bad.service" "$UNIT-ping.service" "$UNIT-card.service" 2>/dev/null || true
  [ -n "$RESP" ] && kill "$RESP" 2>/dev/null || true
  [ -n "$RESP2" ] && kill $RESP2 2>/dev/null || true
  ip link del "$VL" 2>/dev/null || true
  ip link del "$VA" 2>/dev/null || true
  ip netns del "$NS" 2>/dev/null || true
  rm -rf "$W" "/var/lib/$UNIT" "/run/$UNIT"
}
trap cleanup EXIT
fail() { echo "FAILED: $*"; [ -f "$W/collect.log" ] && { echo "--- collector output"; cat "$W/collect.log"; }; echo "CAPTURE SANDBOX FAILED"; exit 1; }

mkdir -p "$W/etc" "$W/log" "$W/backups"
cp -r "$REPO/src" "$W/src"
export PYTHONPATH="$W/src" PYTHONDONTWRITEBYTECODE=1

# -- the network: a veth pair, our end here, the client's in a namespace ----
ip netns add "$NS"
ip link add "$VA" type veth peer name "$VB" netns "$NS"
ip addr add "$HERE/30" dev "$VA"; ip link set "$VA" up
ip -n "$NS" addr add "$THERE/30" dev "$VB"
ip -n "$NS" link set "$VB" up; ip -n "$NS" link set lo up

# -- "dnsdist": one A answer per question; proxied.example gets our address --
cat > "$W/answer.py" <<EOF
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("$HERE", 53))
while True:
    q, peer = s.recvfrom(512)
    i = 12
    while q[i]:
        i += 1 + q[i]
    ip = "$SPOOF" if b"\x07proxied" in q[12:i] else "203.0.113.20"
    s.sendto(q[:2] + b"\x81\x80" + q[4:6] + b"\x00\x01\x00\x00\x00\x00"
             + q[12:i + 5] + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04"
             + socket.inet_aton(ip), peer)
EOF
"$PY" "$W/answer.py" & RESP=$!
for _ in $(seq 50); do grep -q ":0035 " /proc/net/udp && break; sleep 0.1; done

# -- a config like an installed one, everything under $W ---------------------
cat > "$W/etc/domains.txt" <<'EOF'
# proxied
proxied.example
EOF
echo "SMARTDNS_PUBLIC_IP=$SPOOF" > "$W/etc/smartdns.env"
: > "$W/log/https_access.log"; : > "$W/log/http_access.log"
"$PY" - "$REPO/config.example.ini" "$W" <<'EOF'
import sys
from smartdns_dash import auth, settings
src, w = sys.argv[1], sys.argv[2]
text = open(src).read()
for s, k, v in [
        ("server", "port", "19555"),
        ("auth", "password_hash", auth.hash_password("a-long-sandbox-password")),
        ("auth", "secret_key", auth.new_secret_key()),
        ("paths", "domains", f"{w}/etc/domains.txt"),
        ("paths", "generated_proxy", f"{w}/etc/domains.proxy"),
        ("paths", "dnsdist_conf", f"{w}/etc/dnsdist.conf"),
        ("paths", "env_file", f"{w}/etc/smartdns.env"),
        ("paths", "backup_dir", f"{w}/backups"),
        ("paths", "https_log", f"{w}/log/https_access.log"),
        ("paths", "http_log", f"{w}/log/http_access.log"),
        ("paths", "error_log", f"{w}/log/error.log"),
        ("paths", "update_log", f"{w}/log/update.log"),
        ("history", "path", f"{w}/history.db"),
        ("activity", "dir", f"{w}/activity")]:
    text = settings.set_ini(text, s, k, v)
open(f"{w}/config.ini", "w").write(text)
text = settings.set_ini(text, "activity", "interfaces", "nosuch0")
text = settings.set_ini(text, "activity", "enabled", "true")
text = settings.set_ini(text, "activity", "dir", f"{w}/activity-bad")
text = settings.set_ini(text, "history", "path", f"{w}/history-bad.db")
open(f"{w}/bad.ini", "w").write(text)
EOF
chmod 600 "$W/config.ini" "$W/bad.ini"
dash() { "$PY" -m smartdns_dash "$@"; }

echo "== activity on: the self-test"
dash -c "$W/bad.ini" activity on > "$W/on-bad.out" 2>&1 && fail "accepted a missing interface"
cat "$W/on-bad.out"
grep -q "refused, nothing was changed: cannot open the network capture on nosuch0: \[Errno 19\] No such device" "$W/on-bad.out" \
  || fail "the refusal does not give the reason"
dash -c "$W/config.ini" activity on > "$W/on.out" 2>&1 || { cat "$W/on.out"; fail "activity on"; }
cat "$W/on.out"
grep -qE "self-test: the network capture opens on ([a-z0-9]+, )*$VA[ ,].*found from the addresses dnsdist listens on: .*$HERE" "$W/on.out" \
  || fail "the self-test did not find $VA from $HERE"
grep -q "^enabled = true" "$W/config.ini" || fail "not switched on"

# -- the unit's settings, from the unit file itself --------------------------
props=()
while IFS= read -r line; do
  case "$line" in ''|'#'*|'['*) continue ;; esac
  key=${line%%=*}
  case "$key" in
    Type|ExecStart|ExecStartPost|Restart|RestartSec|WorkingDirectory|StandardOutput|StandardError|SyslogIdentifier) continue ;;
    StateDirectory|RuntimeDirectory) line="$key=$UNIT" ;;
    Environment) case "$line" in *SMARTDNS_DASH_CONFIG*) continue ;; esac ;;
  esac
  props+=(-p "$line")
done < <(sed -n '/^\[Service\]/,/^\[Install\]/p' "$REPO/deploy/smartdns-dashboard.service")
props+=(-p "WorkingDirectory=$W" -p "Environment=PYTHONPATH=$W/src"
        -p "StandardOutput=append:$W/collect.log" -p "StandardError=append:$W/collect.log")
echo "== the unit's settings: ${props[*]}"

status() { "$PY" -c "import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2]))" "$1" "$2" 2>/dev/null || true; }

echo "== the collector under systemd"
systemd-run --quiet --unit="$UNIT" "${props[@]}" "$PY" -m smartdns_dash -c "$W/config.ini" collect
ST="$W/activity/status.json"
for _ in $(seq 150); do [ "$(status "$ST" state)" = recording ] && break; sleep 0.2; done
[ "$(status "$ST" state)" = recording ] || fail "the collector did not start recording"
systemctl show "$UNIT.service" -p PrivateTmp -p ProtectHome -p MemoryMax -p CPUQuotaPerSecUSec -p Nice -p CPUWeight -p ProtectKernelTunables
"$PY" -c "import json,sys; i=json.load(open(sys.argv[1]))['interfaces']; print('captures on', i['interfaces'], 'from', i['source'], i['addresses']); sys.exit('$VA' not in i['interfaces'])" "$ST" \
  || fail "$VA is not among the interfaces"

echo "== no traffic: it still reports every minute"
u0=$(status "$ST" updated)
for i in $(seq 80); do
  sleep 1
  u=$(status "$ST" updated)
  [ "$u" != "$u0" ] && [ "$(status "$ST" state)" = recording ] && { echo "reported again after ${i}s, with no packet"; break; }
done
[ "$u" != "$u0" ] || fail "no report in 80 s with no traffic"
[ "$(status "$ST" last_answer)" = None ] || fail "an answer was seen before any was sent"

echo "== traffic: questions from the namespace, answers out of $VA"
ip netns exec "$NS" "$PY" - "$HERE" <<'EOF'
import os, socket, struct, sys
got = 0
for name in ["a.sandbox.example", "proxied.example", "proxied.example",
             "www.proxied.example"]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    q = struct.pack(">HHHHHH", int.from_bytes(os.urandom(2), "big"), 0x0100,
                    1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    q += b"\x00\x00\x01\x00\x01"
    s.sendto(q, (sys.argv[1], 53))
    s.recvfrom(512)
    got += 1
print(f"{got} answers came back")
EOF
sleep 2
systemctl stop "$UNIT.service"
[ "$(status "$ST" state)" = stopped ] || fail "the collector did not stop cleanly"
"$PY" - "$W/activity" "$THERE" <<'EOF' || fail "the answers were not recorded"
import json, sys, time
from smartdns_dash.activity import search, store
base, client = sys.argv[1], sys.argv[2]
now = int(time.time())
res = search.search(base, store.Query(now - 600, now + 60, ip=client))
got = {(r["name"], r["proxied"]) for r in res["rows"] if r["kind"] == "dns"}
st = json.load(open(f"{base}/status.json"))
print("recorded:", sorted(got), "packets:", st["packets"],
      "kernel drops:", st.get("kernel_drops"))
want = {("a.sandbox.example", False), ("proxied.example", True),
        ("www.proxied.example", True)}
sys.exit(0 if got == want and st["packets"] == 4
         and st.get("kernel_drops") == 0 else 1)
EOF
grep -q Traceback "$W/collect.log" && fail "a traceback in the collector's output"

echo "== the ping monitor, under the same unit settings"
for how in "--method icmp" "--method icmp --source $HERE" "--method tcp --port 9"; do
  rm -f "$W/ping.log"
  # shellcheck disable=SC2086 - the words of $how are options
  systemd-run --quiet --wait --unit="$UNIT-ping" "${props[@]}" -p "StandardOutput=append:$W/ping.log" \
    -p "StandardError=append:$W/ping.log" "$PY" -m smartdns_dash -c "$W/config.ini" \
    ping test --host "$THERE" $how || { cat "$W/ping.log"; fail "ping $how"; }
  cat "$W/ping.log"
  grep -q "4 of 4 answered" "$W/ping.log" || fail "not every ping was answered ($how)"
done

echo "== an interface that goes down, and one made again under its name"
# The recorder's minute is five seconds here; all else is as it is.
"$PY" - "$W" <<'EOF'
import sys
from smartdns_dash import settings
w = sys.argv[1]
text = open(f"{w}/config.ini").read()
text = settings.set_ini(text, "activity", "dir", f"{w}/activity-card")
text = settings.set_ini(text, "history", "path", f"{w}/history-card.db")
open(f"{w}/card.ini", "w").write(text)
EOF
chmod 600 "$W/card.ini"
card() {
  ip link add "$VA" type veth peer name "$VB" netns "$NS"
  ip addr add "$HERE/30" dev "$VA"; ip link set "$VA" up
  ip -n "$NS" addr add "$THERE/30" dev "$VB"; ip -n "$NS" link set "$VB" up
}
cat > "$W/ask.py" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
q = b"\x12\x34\x01\x00\x00\x01" + bytes(6) + b"".join(
    bytes([len(p)]) + p.encode() for p in sys.argv[2].split(".")) + b"\0\0\1\0\1"
s.sendto(q, (sys.argv[1], 53))
s.recvfrom(512)
EOF
ask() { ip netns exec "$NS" ping -c 3 -i 0.3 -W 3 -q "$1" > /dev/null || fail "$1 is not reached"
        ip netns exec "$NS" "$PY" "$W/ask.py" "$1" "$2" || fail "no answer for $2"; }
within() {   # $1: seconds, then the command that is to succeed
  local i s=$1; shift
  for i in $(seq $((s * 5))); do "$@" && return 0; sleep 0.2; done; return 1
}
cpu() { systemctl show "$UNIT-card.service" -p CPUUsageNSec --value; }
ST="$W/activity-card/status.json"; LOG="$W/card.log"
state_is() { [ "$(status "$ST" state)" = "$1" ]; }
broke() { cat "$LOG"; fail "$*"; }
systemd-run --quiet --unit="$UNIT-card" "${props[@]}" -p "StandardOutput=append:$LOG" \
  -p "StandardError=append:$LOG" "$PY" -c "import sys
from smartdns_dash.activity import collector
collector.FLUSH_S = 5
from smartdns_dash.__main__ import main
sys.exit(main(['-c', '$W/card.ini', 'collect']))"
within 30 state_is recording || broke "the collector did not start"
ask "$HERE" before.example
ip link set "$VA" down; sleep 1
c0=$(cpu); sleep 5; used=$(( ($(cpu) - c0) / 50000000 ))
echo "while it is down: $used% of a core"
[ "$used" -lt 20 ] || broke "an interface that is down costs CPU"
ip link set "$VA" up
ask "$HERE" upagain.example
sleep 1; ip link del "$VA"; card
within 30 grep -q "records on $VA again" "$LOG" || broke "the new interface is not recorded"
ask "$HERE" madeagain.example
names="before.example upagain.example madeagain.example"
if ip link add link "$VA" name "$VL" type vlan id 100 2>/dev/null; then
  ip addr add 203.0.113.93/30 dev "$VL"; ip link set "$VL" up
  ip -n "$NS" link add link "$VB" name "$VL" type vlan id 100
  ip -n "$NS" addr add 203.0.113.94/30 dev "$VL"; ip -n "$NS" link set "$VL" up
  sed "s/$HERE/203.0.113.93/" "$W/answer.py" > "$W/answer2.py"
  "$PY" "$W/answer2.py" & RESP2=$!
  # A VLAN on the VLAN, and a macvlan.
  ip link add link "$VL" name "${VL}q" type vlan id 7
  ip addr add 203.0.113.97/30 dev "${VL}q"; ip link set "${VL}q" up
  ip -n "$NS" link add link "$VL" name "${VL}q" type vlan id 7
  ip -n "$NS" addr add 203.0.113.98/30 dev "${VL}q"; ip -n "$NS" link set "${VL}q" up
  ip link add link "$VA" name "${VL}m" type macvlan mode bridge
  ip addr add 203.0.113.101/30 dev "${VL}m"; ip link set "${VL}m" up
  ip -n "$NS" addr add 203.0.113.102/30 dev "$VB"
  sed "s/$HERE/203.0.113.97/" "$W/answer.py" > "$W/answer3.py"
  sed "s/$HERE/203.0.113.101/" "$W/answer.py" > "$W/answer4.py"
  "$PY" "$W/answer3.py" & RESP2="$RESP2 $!"
  "$PY" "$W/answer4.py" & RESP2="$RESP2 $!"
  for i in "$VL" "${VL}q" "${VL}m"; do
    within 40 grep -q "records on $i too" "$LOG" || broke "$i is not recorded"
  done
  ask 203.0.113.93 vlan.example; ask "$HERE" parent.example
  ask 203.0.113.97 nested.example; ask 203.0.113.101 macvlan.example
  names="$names vlan.example parent.example nested.example macvlan.example"
else
  echo "(no VLANs in this kernel: that part is left out)"
fi
sleep 7
"$PY" - "$W/activity-card" $names <<'EOF' || broke "not every answer was recorded once"
import sys, time
from smartdns_dash.activity import search, store
now = int(time.time())
got = {}
for r in search.rows(sys.argv[1], store.Query(now - 900, now + 60)):
    got[r["name"]] = got.get(r["name"], 0) + r["count"]
print("recorded:", got)
sys.exit(got != dict.fromkeys(sys.argv[2:], 1))
EOF
ip link del "$VA"
within 40 state_is failed || broke "with no interface left it goes on"
echo "with none left: $(status "$ST" error)"
ended() { systemctl show "$UNIT-card.service" -p ExecMainStatus --value | grep -qx 3; }
within 10 ended || broke "it did not end with exit code 3"
grep -q Traceback "$LOG" && broke "a traceback in the collector's output"
echo "--- its output"; cat "$LOG"
# What the dashboard asks every minute then.
back() { "$PY" -c "import sys
from smartdns_dash.activity import collector
from smartdns_dash.config import load
sys.exit(not collector.is_card_back(load('$W/card.ini')))"; }
back && fail "an interface that is gone counts as back"
card
back || fail "an interface that is back is not seen"

echo "== two named interfaces, one of them not there"
"$PY" - "$W" "$VA" <<'EOF'
import sys
from smartdns_dash import settings
w = sys.argv[1]
text = open(f"{w}/card.ini").read()
text = settings.set_ini(text, "activity", "interfaces", f"nosuch1, {sys.argv[2]}")
open(f"{w}/card.ini", "w").write(text)
EOF
systemctl reset-failed "$UNIT-card.service" 2>/dev/null || true
systemd-run --quiet --unit="$UNIT-card" "${props[@]}" -p "StandardOutput=append:$LOG" \
  -p "StandardError=append:$LOG" "$PY" -m smartdns_dash -c "$W/card.ini" collect
within 30 state_is recording || broke "the interface that is there is not recorded"
grep "cannot record on nosuch1" "$LOG" || broke "nothing is said of the other"
systemctl stop "$UNIT-card.service"

echo "== an interface that does not exist, under the same unit settings"
set +e
systemd-run --quiet --wait --unit="$UNIT-bad" "${props[@]}" "$PY" -m smartdns_dash -c "$W/bad.ini" collect
rc=$?
set -e
echo "exit code $rc"
[ "$rc" = 3 ] || fail "expected exit code 3, got $rc"
err=$(status "$W/activity-bad/status.json" error)
echo "status: $(status "$W/activity-bad/status.json" state): $err"
[ "$err" = "cannot open the network capture on nosuch0: [Errno 19] No such device" ] \
  || fail "the status file does not say why"
grep -q Traceback "$W/collect.log" && fail "a traceback in the collector's output"
echo "--- collector output"; cat "$W/collect.log"

echo "CAPTURE SANDBOX OK"
