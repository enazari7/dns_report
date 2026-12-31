#!/usr/bin/env bash
#
# Two dashboards, installed by the real installer, paired with each other,
# applying one change to both, then making one's file identical to the
# other's, then keeping their accounts the same. As root, on a machine that
# is not there:
#
#   sudo bash tests/peer_sandbox.sh
#
# Each server has a network namespace of its own (192.0.2.1 and 192.0.2.2 on
# a veth pair, nothing else) and the throwaway layers of installer_sandbox.sh
# for /etc, /opt, /var/lib and /root. The Python packages are fetched once,
# before, from PyPI; inside, nothing reaches the internet. `systemctl` is the
# same stub as there: it really starts the dashboard, and restarting dnsdist or
# sniproxy works without them.
#
# Between the restarts of the two there are 10 seconds in here instead of 3
# minutes (WAIT below); the 3 minutes themselves are in test_turns.py.
set -euo pipefail

A=192.0.2.1; B=192.0.2.2; PORT=9443; WAIT=10

if [ "${1:-}" != --inside ]; then
  [ "$(id -u)" = 0 ] || { echo "run as root: it makes network namespaces"; exit 2; }
  REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  PY="${PYTHON:-python3}"
  W="$(mktemp -d)"; ns=sdp$$
  cleanup() {
    for s in a b; do
      [ -f "$W/$s.pid" ] && kill "$(cat "$W/$s.pid")" 2>/dev/null || true
      ip netns del "$ns$s" 2>/dev/null || true
    done
    rm -rf "$W"
  }
  trap cleanup EXIT
  cp "$0" "$W/self.sh"
  "$PY" "$REPO/tools/build_installer.py" --out "$W/install.py" >/dev/null
  echo "fetching the packages once"
  "$PY" -m venv "$W/fetch"
  "$W/fetch/bin/python" -m pip download --quiet --disable-pip-version-check -d "$W/wheels" \
    -r "$REPO/requirements.txt" -c "$REPO/constraints.txt"
  ip netns add "${ns}a"; ip netns add "${ns}b"
  ip link add "${ns}va" type veth peer name "${ns}vb"
  ip link set "${ns}va" netns "${ns}a"; ip link set "${ns}vb" netns "${ns}b"
  ip -n "${ns}a" addr add "$A/24" dev "${ns}va"
  ip -n "${ns}b" addr add "$B/24" dev "${ns}vb"
  ip -n "${ns}a" link set lo up; ip -n "${ns}b" link set lo up
  ip -n "${ns}a" link set "${ns}va" up; ip -n "${ns}b" link set "${ns}vb" up
  for s in a b; do
    ip netns exec "$ns$s" unshare --mount --uts --pid --fork --mount-proc \
      bash "$W/self.sh" --inside "$W" "$s" > "$W/$s.log" 2>&1 &
    echo $! > "$W/$s.pid"
  done
  rc=0
  for s in a b; do wait "$(cat "$W/$s.pid")" || rc=1; rm -f "$W/$s.pid"; done
  for s in a b; do echo "==== server $s"; cat "$W/$s.log"; done
  [ $rc = 0 ] && grep -q "^ALL OK" "$W/b.log" && grep -q "^ALL OK" "$W/a.log" \
    && { echo "PEER SANDBOX OK"; exit 0; }
  echo "PEER SANDBOX FAILED"; exit 1
fi

W="$2"; ME="$3"; PY="${PYTHON:-python3}"
if [ "$ME" = a ]; then MY=$A; OTHER=$B; NAME=ALPHA; PUB=203.0.113.51
else MY=$B; OTHER=$A; NAME=BRAVO; PUB=203.0.113.52; fi
mount --make-rprivate / 2>/dev/null || true
mount -t tmpfs none /run
L="$W/layers-$ME"; mkdir "$L"; mount -t tmpfs none "$L"
for d in etc opt var/lib; do
  n="$L/${d//\//_}"; mkdir "$n.u" "$n.w"
  mount -t overlay overlay -o "lowerdir=/$d,upperdir=$n.u,workdir=$n.w" "/$d"
done
for d in /root /etc/systemd/system /usr/local/bin; do mount -t tmpfs none $d; done
rm -rf /etc/smartdns* /opt/smartdns-dashboard /var/lib/smartdns-dashboard
mkdir -p /etc/smartdns /etc/dnsdist
printf '# the list of both\nexample.com\n' > /etc/smartdns/domains.txt
echo "SMARTDNS_PUBLIC_IP=$PUB" > /etc/smartdns/smartdns.env
echo "a-long-demo-password" > /root/.dash-pw
hostname "dns-$ME"

B_="$W/bin-$ME"; mkdir "$B_"
cat > "$B_/systemctl" <<'EOF'
#!/bin/bash
unit=/etc/systemd/system/smartdns-dashboard.service; pidf=@W@/pid
pid() { p=$(cat $pidf 2>/dev/null) && kill -0 "$p" 2>/dev/null && echo "$p"; }
stop() { p=$(pid) && { kill "$p"; while kill -0 "$p" 2>/dev/null; do sleep .1; done; }; rm -f $pidf; }
start() {
  cd "$(sed -n 's/^WorkingDirectory=//p' $unit)" || exit 1
  SMARTDNS_DASH_CONFIG=/etc/smartdns-dashboard/config.ini setsid \
    $(sed -n 's/^ExecStart=//p' $unit) >>@W@/service.log 2>&1 </dev/null &
  echo $! > $pidf; sleep 3; pid >/dev/null
}
case "$1 $*" in
  *dnsdist*|*sniproxy*) echo "$*" >> @W@/units.log; [ "$1" = show ] && echo ActiveState=active; exit 0 ;;
  show*) if p=$(pid); then printf 'ActiveState=active\nSubState=running\nMainPID=%s\n' "$p"; else echo ActiveState=inactive; fi ;;
  is-active*) p=$(pid) && { [[ "$*" = *--quiet* ]] || echo active; } || exit 3 ;;
  stop*) stop ;;
  start*) start ;;
  restart*) stop; start ;;
esac
EOF
sed -i "s#@W@#$B_#g" "$B_/systemctl"
# ufw as far as the dashboard uses it: on, with a list of rules.
cat > "$B_/ufw" <<'EOF'
#!/bin/bash
rules=@W@/ufw.rules; touch $rules
case "$*" in
  "status numbered")
    printf 'Status: active\n\n'
    n=0; while IFS='|' read -r to from why; do
      n=$((n + 1)); printf '[%2d] %-26s ALLOW IN    %-26s # %s\n' $n "$to" "$from" "$why"
    done < $rules ;;
  "allow from "*) echo "$7/tcp|$3|${11}" >> $rules ;;
  "--force delete "*) sed -i "$3d" $rules ;;
  *) echo "the dashboard must not run: ufw $*" >&2; exit 1 ;;
esac
EOF
sed -i "s#@W@#$B_#g" "$B_/ufw"
printf '#!/bin/sh\nexit 0\n' > "$B_/dnsdist"; chmod +x "$B_"/*
export PATH="$B_:/usr/local/bin:$PATH" HOME=/root
# Nothing from the internet in here: the packages fetched before.
export PIP_NO_INDEX=1 PIP_FIND_LINKS="$W/wheels"

CFG=/etc/smartdns-dashboard/config.ini
say()  { printf '\n######## %s\n' "$*"; }
is()   { if [ "$2" = "$3" ]; then echo "ok    $1: $2"; else echo "FAIL  $1: got '$2', want '$3'"; exit 1; fi; }
has()  { case "$2" in *"$3"*) echo "ok    $1" ;; *) echo "FAIL  $1: '$3' not in: $2"; exit 1 ;; esac; }
opened() { cut -d'|' -f1,2 "$B_/ufw.rules" | sort | xargs; }     # by ufw
ready() { (smartdns-dashboard doctor --ready --json || true) | "$PY" -c "import json,sys; d=json.load(sys.stdin); r={i['id']: i for i in d['items']}; print($1)"; }
conf() { sed -n "/^\[$1\]/,/^\[/s/^$2 = //p" $CFG; }
wait_for() { for _ in $(seq 240); do [ -e "$W/$1" ] && return 0; [ -e "$W/failed" ] && exit 1; sleep .5; done
             echo "FAIL  waited for $1"; touch "$W/failed"; exit 1; }
# Nothing in here answers DNS, and without it no list is changed. So this does:
# "no such name", whatever is asked.
"$PY" - <<'EOF' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 53))
while True:
    q, who = s.recvfrom(1500)
    if len(q) > 12:
        s.sendto(q[:2] + b"\x81\x83" + q[4:6] + bytes(6) + q[12:], who)
EOF
trap '[ $? = 0 ] || touch "$W/failed"; systemctl stop 2>/dev/null || true' EXIT
post() { web "$1" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' -d "$2"; }
# What a change of the other list, or of both, came to: it goes on after its
# request has been answered, and the page asks for the rest like this.
ended() {
  local got="$1"
  for _ in $(seq 120); do
    got="$("$PY" -c 'import json,sys
d = json.loads(sys.argv[1]); d = d.get("job") or d
print("" if d.get("running") else json.dumps(d.get("result") or d))' "$got")"
    [ -n "$got" ] && { echo "$got"; return 0; }
    sleep 1; got="$(web /api/pair/job)"
  done
  echo '{"ok": "it did not end"}'
}
web()  { curl -s -b "$W/jar-$ME" -c "$W/jar-$ME" "http://$MY:$PORT$1" "${@:2}"; }
audit() {
  "$PY" - <<'EOF'
import sqlite3
db = sqlite3.connect("/var/lib/smartdns-dashboard/history.db")
for r in db.execute("select actor, action, outcome, target, detail, diff from audit order by id"):
    print(" | ".join(str(x) for x in r))
EOF
}

say "install $NAME at $MY"
"$PY" "$W/install.py" --yes --password-file /root/.dash-pw --name "$NAME" \
  --listen "$MY" --port $PORT --allow-ips "$MY" > "$W/out-$ME" 2>&1 \
  || { tail -40 "$W/out-$ME"; exit 1; }
# A stand-in for the generator; the units are the stub's.
printf '#!/bin/sh\necho regenerated >> %s\n' "$W/regen-$ME" > /usr/local/bin/update-smartdns.sh
chmod +x /usr/local/bin/update-smartdns.sh
turns="$(find /opt/smartdns-dashboard/ -name turns.py -path '*smartdns_dash*' | head -1)"
sed -i "s/^WAIT_S = 180 /WAIT_S = $WAIT /" "$turns"
is "a short wait in here" "$(grep -c "^WAIT_S = $WAIT " "$turns")" 1
systemctl restart
is "running" "$(smartdns-dashboard status --json | "$PY" -c 'import json,sys; d=json.load(sys.stdin); print(d["service"], d["peer"]["method"])')" "active none"
ALLOW="$(conf server allow_ips)"
has "only itself on the allow-list" "$ALLOW" "$MY"
touch "$W/$ME.installed"

if [ "$ME" = a ]; then
  wait_for b.installed
  say "offer to pair"
  # By hand, as docs/FLEET.md says; it has to outlive a restart.
  ufw allow from "$OTHER" to any port $PORT proto tcp comment smartdns-dashboard-peer
  systemctl restart
  has "a rule made before pairing stays" "$(opened)" "$PORT/tcp|$OTHER"
  is "and is not forgotten" "$(ready 'r["firewall"]["state"]')" look
  smartdns-dashboard peer pair --show > "$W/offer" 2>&1 || { cat "$W/offer"; exit 1; }
  has "it shows the address and port" "$(cat "$W/offer")" "port     $PORT"
  ( umask 077; sed -n 's/^  secret   //p' "$W/offer" > "$W/secret" )
  is "a secret of 64 hex digits" "$(grep -cE '^[0-9a-f]{64}$' "$W/secret")" 1
  is "not in the config yet" "$(grep -c "$(cat "$W/secret")" $CFG || true)" 0
  touch "$W/a.offered"
  wait_for b.paired
  say "paired by the hello of $OTHER"
  is "the other server" "$(conf peer host) $(conf peer api_port) $(conf peer name)" "$OTHER $PORT BRAVO"
  is "the secret is kept (not shown)" "$([ "$(conf peer api_secret)" = "$(cat "$W/secret")" ] && echo same)" same
  is "config mode" "$(stat -c %a $CFG)" 600
  is "on the allow-list" "$(conf server allow_ips)" "$ALLOW, $OTHER"
  is "ufw lets it in, once" "$(opened)" "$PORT/tcp|$MY $PORT/tcp|$OTHER"
  is "the offer is used up" "$(ls /etc/smartdns-dashboard/config.ini.peer-offer 2>/dev/null || true)" ""
  has "in the audit log by the other's name" "$(audit)" "peer:BRAVO | peer:pair | applied"
  is "no secret in the audit log" "$(audit | grep -c "$(cat "$W/secret")" || true)" 0
  is "no secret in the service log" "$(grep -c "$(cat "$W/secret")" "$B_/service.log" || true)" 0
  touch "$W/a.checked"
  wait_for b.applied
  say "the change from $OTHER"
  has "the list has it" "$(cat /etc/smartdns/domains.txt)" "dl.newgame.net"
  is "a backup of its own" "$(ls /root/smartdns-backups/ | grep -c '\.peer$')" 1
  has "regenerated" "$(cat "$W/regen-$ME")" "regenerated"
  has "and restarted" "$(cat "$B_/units.log")" "restart sniproxy"
  has "in the audit log" "$(audit)" "peer:BRAVO | mirror:add | applied | dl.newgame.net"
  restarts="$(grep -c 'restart sniproxy' "$B_/units.log")"
  touch "$W/a.done"
  wait_for b.synced
  say "made identical to $OTHER's file"
  is "byte for byte, comments and all" "$(cmp -s /etc/smartdns/domains.txt "$W/b-domains" && echo same)" same
  is "a backup of its own" "$(ls /root/smartdns-backups/ | grep -c '\.sync$')" 1
  is "and restarted" "$(grep -c 'restart sniproxy' "$B_/units.log")" "$((restarts + 1))"
  has "in the audit log" "$(audit)" "peer:BRAVO | mirror:sync | applied | ALPHA"
  touch "$W/a.synced"
  wait_for b.same
  say "the accounts of $OTHER"
  is "one that was added there" "$(smartdns-dashboard user list | grep -c '^ *helper ')" 1
  web /login -d "username=helper&password=made-up-for-the-sandbox" >/dev/null
  is "signs in here with the password from there" "$(web /api/overview -o /dev/null -w '%{http_code}')" 200
  touch "$W/a.signed-in"
  wait_for b.removed
  is "removed there, signed out here" "$(web /api/overview -o /dev/null -w '%{http_code}')" 401
  is "and gone" "$(smartdns-dashboard user list | grep -c '^ *helper ' || true)" 0
  is "no password hash in the service log" "$(grep -cE 'scrypt|argon2|pbkdf2|\$2[aby]\$' "$B_/service.log" || true)" 0
  touch "$W/a.same"
  wait_for b.done
else
  wait_for a.offered
  say "pair with $OTHER"
  out="$(smartdns-dashboard peer pair --host "$OTHER" --port $PORT --secret-file "$W/secret" 2>&1)" \
    || { echo "$out"; exit 1; }
  has "paired" "$out" "paired with ALPHA"
  is "no secret in the output" "$(grep -c "$(cat "$W/secret")" <<<"$out" || true)" 0
  is "the other server" "$(conf peer host) $(conf peer api_port) $(conf peer name)" "$OTHER $PORT ALPHA"
  is "on the allow-list" "$(conf server allow_ips)" "$ALLOW, $OTHER"
  has "ufw lets it in" "$(opened)" "$PORT/tcp|$OTHER"
  touch "$W/b.paired"
  wait_for a.checked
  has "the test goes through the API" "$(smartdns-dashboard peer test)" "signed API"
  is "the readiness check has the pair and ufw" "$(ready 'r["pairing"]["state"], r["firewall"]["state"]')" "ready ready"
  is "status says so" "$(smartdns-dashboard status --json | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["peer"]["method"])')" api

  say "apply to both, from the web page"
  web /login -d "username=admin&password=a-long-demo-password" >/dev/null
  csrf="$(web / | sed -n 's/.*data-csrf="\([^"]*\)".*/\1/p' | head -1)"
  has "the diff, through the API" "$(web /api/peer/diff)" '"in_sync":true'
  has "ready" "$(web /api/peer/ready)" '"method":"api"'
  plan="$(web /api/domains/preview -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
          -d '{"action": "add", "domain": "dl.newgame.net"}')"
  token="$("$PY" -c 'import json,sys; print(json.loads(sys.argv[1])["token"])' "$plan")"
  got="$(web /api/domains/apply-both -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
         -d "{\"token\": \"$token\", \"confirm\": \"dl.newgame.net\"}")"
  got="$(ended "$got")"
  is "both applied" "$("$PY" -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["ok"], d["peer"]["method"], d["peer"]["state"], d["local"]["ok"])' "$got")" \
     "True api changed True"
  between=$(( $(stat -c %Y "$W/regen-b") - $(stat -c %Y "$W/regen-a") ))
  is "the other one first, and this one after the wait" "$([ $between -ge $((WAIT - 1)) ] && echo yes || echo "after $between s")" yes
  has "the list here has it" "$(cat /etc/smartdns/domains.txt)" "dl.newgame.net"
  has "in the audit log" "$(audit)" "admin | mirror:add | applied | dl.newgame.net"
  touch "$W/b.applied"
  wait_for a.done
  has "the two are the same" "$(web /api/peer/diff)" '"in_sync":true'

  say "make $OTHER's file identical to this one"
  cp /etc/smartdns/domains.txt "$W/b-before"
  : > /etc/smartdns/domains.txt
  has "an empty file is never sent" "$(web /api/peer/sync/preview -H "X-CSRF-Token: $csrf" \
      -H 'Content-Type: application/json' -d '{"direction": "push"}')" "never emptied"
  cp "$W/b-before" /etc/smartdns/domains.txt
  printf '# kept only here\n#- old.example.net\nsync.example.org\n' >> /etc/smartdns/domains.txt
  plan="$(web /api/peer/sync/preview -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
          -d '{"direction": "push"}')"
  is "what changes there" "$("$PY" -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["ok"], d["target"], d["start"], d["stop"], d["other"])' "$plan")" \
     "True ALPHA ['sync.example.org'] [] 2"
  token="$("$PY" -c 'import json,sys; print(json.loads(sys.argv[1])["token"])' "$plan")"
  is "a wrong name is refused" "$(web /api/peer/sync/apply -o /dev/null -w '%{http_code}' -H "X-CSRF-Token: $csrf" \
     -H 'Content-Type: application/json' -d "{\"token\": \"$token\", \"confirm\": \"BRAVO\"}")" 400
  got="$(web /api/peer/sync/apply -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' \
         -d "{\"token\": \"$token\", \"confirm\": \"ALPHA\"}")"
  got="$(ended "$got")"
  is "applied there" "$("$PY" -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["ok"], d["outcome"], d["state"])' "$got")" \
     "True applied changed"
  has "in the audit log here" "$(audit)" "admin | sync:push | applied | ALPHA"
  cp /etc/smartdns/domains.txt "$W/b-domains"
  touch "$W/b.synced"
  wait_for a.synced
  has "the two are the same again" "$(web /api/peer/diff)" '"in_sync":true'

  say "the same accounts on both"
  got="$(post /api/same/look '{"parts": ["accounts"]}')"
  token="$("$PY" -c 'import json,sys; print(json.loads(sys.argv[1])["token"])' "$got")"
  got="$(post /api/same/choose "{\"token\": \"$token\", \"how\": {\"accounts\": \"both\"}, \"skip\": []}")"
  has "ticked" "$got" '"ok":true'
  has "one more account" "$(post /api/settings/users/add \
      '{"name": "helper", "password": "made-up-for-the-sandbox", "role": "support"}')" '"name":"helper"'
  sleep 12                          # it goes over by itself
  touch "$W/b.same"
  wait_for a.signed-in
  is "and away again" "$(post /api/settings/users/remove '{"name": "helper"}' | grep -c '"name":"helper"' || true)" 0
  sleep 12
  touch "$W/b.removed"
  wait_for a.same

  say "a signature opens nothing else"
  is "a session cannot call the peer API" "$(web /api/peer/v1/version -o /dev/null -w '%{http_code}')" 401
  is "a forged signature is refused" "$(curl -s -o /dev/null -w '%{http_code}' \
     -H 'X-Peer-Key: 0000000000000000' -H "X-Peer-Time: $(date +%s)" \
     -H 'X-Peer-Nonce: 00000000000000000000000000000000' \
     -H "X-Peer-Signature: $(printf '0%.0s' $(seq 64))" "http://$OTHER:$PORT/api/peer/v1/version")" 403

  say "unpair"
  smartdns-dashboard peer unpair >/dev/null
  is "the allow-list as before" "$(conf server allow_ips)" "$ALLOW"
  is "ufw as before" "$(opened)" "$PORT/tcp|$MY"
  is "the secret is gone" "$(conf peer api_secret)" ""
  is "status" "$(smartdns-dashboard status --json | "$PY" -c 'import json,sys; print(json.load(sys.stdin)["peer"]["method"])')" ssh
  touch "$W/b.done"
fi
echo "ALL OK"
