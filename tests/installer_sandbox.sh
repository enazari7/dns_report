#!/usr/bin/env bash
#
# The real installer, as root, on a machine that is not there.
#
#   bash tests/installer_sandbox.sh                     # fresh install, clone
#   bash tests/installer_sandbox.sh old-install.py      # ...and upgrade from it
#
# /etc, /opt, /usr/local/bin, /var/lib and /root are throwaway layers in a private
# mount namespace, so nothing on this machine changes. `systemctl` is a stub
# that really starts and stops the unit's ExecStart; everything else is the
# shipped code, down to pip. It therefore needs PyPI, unlike the pytest suite.
set -euo pipefail

if [ "${1:-}" != --inside ]; then
  REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  OLD="${1:+$(realpath "$1")}"
  W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
  cp "$0" "$W/self.sh"
  "${PYTHON:-python3}" "$REPO/tools/build_installer.py" --out "$W/install.py" >/dev/null
  [ -z "$OLD" ] || cp "$OLD" "$W/old.py"
  # Where a start is meant to fail, 10 s of waiting for it say what 60 do.
  impatient() {
    sed -i 's/^def wait_until_it_answers(tree, cfg, seconds=60):$/def wait_until_it_answers(tree, cfg, seconds=10):/' "$1"
    grep -q 'cfg, seconds=10):$' "$1" || { echo "FAIL  the wait of $1 was not found"; exit 1; }
  }
  cp "$W/install.py" "$W/impatient.py"; impatient "$W/impatient.py"
  # Two later releases for the self-update. The second one cannot start.
  release() {
    local t="$W/tree-$1" d="$W/releases/v$1"
    mkdir -p "$t" "$d"
    cp -r "$REPO"/{src,tools,deploy,requirements.txt,constraints.txt,config.example.ini,README.md,LICENSE,pyproject.toml} "$t"
    sed -i "s/^__version__ = .*/__version__ = \"$1\"/" "$t/src/smartdns_dash/__init__.py"
    [ -z "${2:-}" ] || sed -i "s/^def _serve(.*/&\n    raise SystemExit('broken on purpose')/" "$t/src/smartdns_dash/__main__.py"
    "${PYTHON:-python3}" "$t/tools/build_installer.py" --out "$d/install.py" >/dev/null
    [ -z "${2:-}" ] || impatient "$d/install.py"
    (cd "$d" && sha256sum install.py > install.py.sha256)
    printf '# Changelog\n\n## [%s]\n\n- what is new in %s\n' "$1" "$1" > "$d/CHANGELOG.md"
  }
  release 99.0.0; release 99.0.1 broken
  map=(--map-root-user); [ "$(id -u)" != 0 ] || map=()
  unshare "${map[@]}" --mount --uts --pid --fork --mount-proc \
    bash "$W/self.sh" --inside "$W"
  exit
fi

W="$2"; PY="${PYTHON:-python3}"
# What fails is explained by the service's own log, and that goes with $W.
trap '[ $? = 0 ] || { echo "-- the end of the log of the service"; tail -40 "$W/service.log"; } 2>/dev/null' EXIT
mount --make-rprivate / 2>/dev/null || true
# A /run of its own, for the lock that an update, install.py and reconfigure
# share. The name server setting may live there; it is kept.
dns="$(readlink -f /etc/resolv.conf)"; cp "$dns" "$W/resolv.conf"
mount -t tmpfs none /run
case "$dns" in /run/*) mkdir -p "$(dirname "$dns")"; cp "$W/resolv.conf" "$dns" ;; esac
layers() {            # a fresh machine
  mkdir "$W/$1"; mount -t tmpfs none "$W/$1"
  local d n
  for d in etc opt var/lib; do
    n="$W/$1/${d//\//_}"; mkdir "$n.u" "$n.w"
    mount -t overlay overlay \
      -o "lowerdir=/$d,upperdir=$n.u,workdir=$n.w${2:+,$2}" "/$d"
  done
  for d in /root /etc/systemd/system /usr/local/bin; do mount -t tmpfs none $d; done
  rm -rf /etc/smartdns* /opt/smartdns-dashboard /var/lib/smartdns-dashboard
  mkdir -p /etc/smartdns /etc/dnsdist
  echo "example.com" > /etc/smartdns/domains.txt
  echo "SMARTDNS_PUBLIC_IP=203.0.113.50" > /etc/smartdns/smartdns.env
  # As on a clone: the first machine's address is still in here.
  echo 'addAction(x, SpoofAction("198.51.100.10"))' > /etc/dnsdist/dnsdist.conf
  echo "a-long-demo-password" > /root/.dash-pw
}
uninstall() {         # a third layer does not work: overlays nest only twice
  systemctl stop
  rm -rf /etc/smartdns-dashboard /opt/smartdns-dashboard* \
    /var/lib/smartdns-dashboard /etc/systemd/system/smartdns-dashboard.service
}
extra=""; [ "$(cat /proc/self/uid_map | awk '{print $2}')" = 0 ] || extra=userxattr

mkdir "$W/bin"
cat > "$W/bin/systemctl" <<'EOF'
#!/bin/bash
# Just enough systemd for one unit.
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
  *-update*) kill -0 "$(cat $pidf-update 2>/dev/null)" 2>/dev/null || exit 3 ;;
  *dnsdist*|*sniproxy*) [ "$1" = show ] && echo ActiveState=active ;;
  show*) if p=$(pid); then printf 'ActiveState=active\nSubState=running\nMainPID=%s\n' "$p"; else echo ActiveState=inactive; fi ;;
  is-active*) p=$(pid) && { [[ "$*" = *--quiet* ]] || echo active; } || exit 3 ;;
  stop*) stop ;;
  start*) start ;;
  restart*) stop; start ;;
esac
EOF
cat > "$W/bin/systemd-run" <<'EOF'
#!/bin/bash
# Not a child of the caller, which is about to be stopped.
while [[ "$1" = --* ]]; do shift; done
setsid "$@" >>@W@/update.log 2>&1 </dev/null &
echo $! > @W@/pid-update
EOF
sed -i "s#@W@#$W#g" "$W/bin/systemctl" "$W/bin/systemd-run"
printf '#!/bin/sh\nexit 0\n' > "$W/bin/dnsdist"; chmod +x "$W"/bin/*
export PATH="$W/bin:/usr/local/bin:$PATH" HOME=/root
export SMARTDNS_DASH_RELEASES="$W/releases"

CFG=/etc/smartdns-dashboard/config.ini
LONG="/opt/smartdns-dashboard/venv/bin/python -m smartdns_dash"
say()  { printf '\n######## %s\n' "$*"; }
is()   { if [ "$2" = "$3" ]; then echo "ok    $1: $2"; else echo "FAIL  $1: got '$2', want '$3'"; exit 1; fi; }
has()  { case "$2" in *"$3"*) echo "ok    $1" ;; *) echo "FAIL  $1: '$3' not in: $2"; exit 1 ;; esac; }
conf() { sed -n "s/^$1 = //p" $CFG; }
json() { smartdns-dashboard status --json | "$PY" -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
install() { "$PY" "$1" "${@:2}" > "$W/out" 2>&1 || { tail -50 "$W/out"; exit 1; }; }
refuses() { if "$PY" "${BY:-$W/install.py}" "$@" > "$W/out" 2>&1; then echo "FAIL  this should not have worked: $*"; exit 1; fi; }
ready() { (smartdns-dashboard doctor --ready --json || true) | "$PY" -c "import json,sys; d=json.load(sys.stdin); r={i['id']: i for i in d['items']}; print($1)"; }
# A busy machine may need more than the 3 s of a start until it listens.
login() { curl -s --retry 30 --retry-delay 1 --retry-connrefused -o /dev/null -w '%{redirect_url}' -d "username=admin&password=$1" "http://${2:-127.0.0.1}:$port/login"; }
works() {
  cd /root
  is "long form from $PWD" "$($LONG --version)" "$VERSION"
  is "smartdns-dashboard from $PWD" "$(smartdns-dashboard --version)" "$VERSION"
  cd /
  is "service" "$(json 'd["service"]')" active
  is "public IP" "$(json 'd["public_ip"]+" "+d["public_ip_source"]')" \
     "203.0.113.50 smartdns.env (SMARTDNS_PUBLIC_IP)"
  has "doctor names the disagreement" "$(smartdns-dashboard doctor || true)" \
      "dnsdist.conf sends clients to 198.51.100.10"
}

hostname dns-01
"$PY" "$W/install.py" --check-only >/dev/null
VERSION="$("$PY" - "$W/install.py" <<'EOF'
import base64, io, re, sys, zipfile
text = open(sys.argv[1], encoding="utf-8").read()
blob = base64.b64decode(re.sub(r"\s", "", text.rsplit('PAYLOAD = """', 1)[1].split('"""')[0]))
init = zipfile.ZipFile(io.BytesIO(blob)).read("smartdns_dash/__init__.py").decode()
print(re.search(r'__version__ = "(.+?)"', init).group(1))
EOF
)"

if [ -f "$W/old.py" ]; then
  say "upgrade over an existing install"
  layers old $extra
  install "$W/old.py" --yes --password-file /root/.dash-pw
  cd /root; echo "before: $($LONG --version 2>&1 | tail -1)"
  cp $CFG "$W/before.ini"

  # An upgrade that fails must leave the running dashboard alone.
  echo "broken" >> $CFG
  refuses --yes
  has "a config that does not load stops it" "$(cat "$W/out")" "nothing was changed"
  cp "$W/before.ini" $CFG
  mv /opt/smartdns-dashboard/venv/lib/python3*/site-packages/pip "$W/pip"
  PIP_INDEX_URL=http://127.0.0.1:9/ PIP_RETRIES=0 refuses --yes
  has "a virtualenv that cannot be rebuilt comes back" "$(cat "$W/out")" "put the previous virtualenv back"
  port="$(conf port)"
  is "the old dashboard still works" "$(login a-long-demo-password)" "http://127.0.0.1:$port/"
  is "and starts again" "$(systemctl restart && login a-long-demo-password)" "http://127.0.0.1:$port/"
  echo "# a local change" >> /etc/systemd/system/smartdns-dashboard.service

  install "$W/install.py" --yes --name other
  has "unused options are named" "$(tail -20 "$W/out")" "--name"
  has "a changed unit is kept" "$(cat /root/smartdns-backups/smartdns-dashboard.service.*)" "a local change"
  is "nothing left over" "$(ls -d /opt/smartdns-dashboard/venv.old 2>/dev/null)" ""
  is "no alarm about its own port" "$(grep -c 'already in use' "$W/out" || true)" 0
  is "config unchanged" "$(cmp $CFG "$W/before.ini" && echo same)" same
  is "old copy removed" "$(ls -d /opt/smartdns-dashboard/smartdns_dash 2>/dev/null)" ""
  works
  systemctl stop
fi

say "fresh install"
layers new $extra
install "$W/install.py" --yes --password-file /root/.dash-pw
works
is "no clone warning" "$(json 'd["clone_warning"]')" None
is "the label follows the hostname" "$(conf name | head -1)" auto
has "the installer ends with the readiness check" "$(cat "$W/out")" "=== ready? ==="
is "which says that the service runs" "$(ready 'r["service"]["state"], r["config"]["state"], r["port"]["state"]')" "ready ready ready"
is "and that dnsdist sends clients elsewhere" "$(ready 'd["ready"], r["identity"]["state"]')" "not not"
init="$(ls /opt/smartdns-dashboard/venv/lib/python3*/site-packages/smartdns_dash/__init__.py)"
cp -p "$init" "$W/init.py"; sed -i 's/^__version__ = .*/__version__ = "99.9.9"/' "$init"
has "nor is a server on which an older version still runs" "$(ready 'r["service"]["state"], r["service"]["text"]')" "not version $VERSION runs"
cp -p "$W/init.py" "$init"

say "the dashboard updates itself"
# The new version is watched for 10 s here instead of 60, in this copy only.
upd="$(ls /opt/smartdns-dashboard/venv/lib/python3*/site-packages/smartdns_dash/updater.py)"
sed -i 's/^WATCH_S = 60$/WATCH_S = 10/' "$upd"
is "the watch is shorter here" "$(grep -c '^WATCH_S = 10$' "$upd")" 1
port="$(conf port)"; cp $CFG "$W/before.ini"
is "logged in, for the history" "$(login a-long-demo-password)" "http://127.0.0.1:$port/"
echo 99.0.0 > "$W/releases/latest"
has "the check says what is new" "$(smartdns-dashboard update --check)" "what is new in 99.0.0"
is "and installs nothing" "$(json 'd["version"]')" "$VERSION"
smartdns-dashboard update > "$W/out" 2>&1 || { cat "$W/out"; exit 1; }
is "the new version runs" "$(json 'd["version"]+" "+d["service"]')" "99.0.0 active"
has "after it was watched" "$(cat "$W/out")" "watching the new version for 10 s"
is "the old one is kept" "$(cd / && /opt/smartdns-dashboard.previous/venv/bin/python -c 'import smartdns_dash as s; print(s.__version__)')" "$VERSION"

say "the web page updates to a version that cannot start"
echo 99.0.1 > "$W/releases/latest"
cat > "$W/audit.py" <<'EOF'
import sqlite3
db = sqlite3.connect("/var/lib/smartdns-dashboard/history.db")
print("; ".join(" ".join(r).strip() for r in db.execute(
    "select actor, action, outcome, target from audit "
    "where action in ('login', 'update') order by ts")))
EOF
web() { curl -s -b "$W/jar" -c "$W/jar" "http://127.0.0.1:$port$1" "${@:2}"; }
web /login -d "username=admin&password=a-long-demo-password"
csrf="$(web / | sed -n 's/.*data-csrf="\([^"]*\)".*/\1/p' | head -1)"
start() { web /api/update/start -H "X-CSRF-Token: $csrf" -d '{"version": "99.0.1", "confirm": "99.0.1"}'; }
echo broken >> $CFG
has "with a config that it does not take" "$(start)" '"running":true'
for _ in $(seq 60); do
  sleep 1; now="$(web /api/update || true)"; [[ "$now" = *'"running":false'* ]] && break
done
has "nothing is changed" "$now" '"result":"failed"'
has "and the page says why" "$now" "version 99.0.1 does not take the config that is there"
is "not even a copy was made of this version" "$(cd / && /opt/smartdns-dashboard.previous/venv/bin/python -c 'import smartdns_dash as s; print(s.__version__)')" "$VERSION"
cp "$W/before.ini" $CFG
has "it starts" "$(start)" '"running":true'
for _ in $(seq 40); do grep -q '"op": "update"' /run/smartdns-dashboard.lock && break; sleep .5; done
refuses --yes
has "an install by hand waits for the update" "$(cat "$W/out")" "update 99.0.1 (pid"
has "and so does reconfigure" "$(smartdns-dashboard reconfigure --name other 2>&1 || true)" "an update to 99.0.1 is running (pid"
for _ in $(seq 120); do
  sleep 1; now="$(web /api/update || true)"; [[ "$now" = *'"running":false'* ]] && break
done
has "the page says what happened" "$now" '"result":"rolled-back"'
has "and why" "$now" "does not answer on"
is "the version before is back" "$(json 'd["version"]+" "+d["service"]')" "99.0.0 active"
is "config unchanged" "$(cmp $CFG "$W/before.ini" && echo same)" same
is "the session is still valid" "$(web /api/settings | grep -c '"you"')" 1
is "nothing left over" "$(ls -d /opt/smartdns-dashboard.* 2>/dev/null || true)" ""
for _ in $(seq 40); do [[ "$("$PY" "$W/audit.py")" = *rolled-back* ]] && break; sleep 1; done
is "history kept, and both updates in the audit log" "$("$PY" "$W/audit.py")" \
   "admin login ok; root (command line) update applied 99.0.0; admin login ok; admin update started 99.0.1; admin update failed 99.0.1; admin update started 99.0.1; admin update rolled-back 99.0.1"
install "$W/install.py" --yes

say "the service cannot start"
systemctl stop
"$PY" -m http.server --bind 127.0.0.1 "$(conf port)" >/dev/null 2>&1 & other=$!
sleep 1
BY="$W/impatient.py" refuses --yes
has "the installer says so" "$(cat "$W/out")" "does not answer"
is "and not that it is installed" "$(grep -c '^Installed' "$W/out" || true)" 0
kill $other; wait $other 2>/dev/null || true
install "$W/install.py" --yes
is "service" "$(json 'd["service"]')" active

say "a settings change that nobody kept, while the service is down"
systemctl stop; name="$(conf name | head -1)"
(cd / && /opt/smartdns-dashboard/venv/bin/python - $CFG) <<'EOF'
import json, sys, time
from smartdns_dash import settings
settings.begin(sys.argv[1], [("server", "name", "on-trial")], "access", "admin")
with open(sys.argv[1] + ".pending") as fh:
    p = json.load(fh)
with open(sys.argv[1] + ".pending", "w") as fh:
    json.dump({**p, "deadline": time.time() - 3600}, fh)
EOF
is "it is in the config" "$(conf name | head -1)" on-trial
install "$W/install.py" --yes
has "the installer says so and goes on" "$(cat "$W/out")" "was never kept"
is "the start undid it" "$(conf name | head -1)" "$name"
is "service" "$(json 'd["service"]')" active

say "an allow-list, and a VPN address"
uninstall
install "$W/install.py" --yes --password-file /root/.dash-pw --allow-ips 10.8.0.0/24
port="$(conf port)"
is "the SSH tunnel still works" "$(login a-long-demo-password)" "http://127.0.0.1:$port/"
# 127.0.0.2 stands in for it: every machine has it, and the app does not count
# it as loopback.
install "$W/install.py" --yes --password-file /root/.dash-pw --force-config --port "$port" --bind 127.0.0.2 --allow-ips 127.0.0.0/8
is "the port it held itself is kept" "$(conf port)" "$port"
is "the VPN address works" "$(login a-long-demo-password 127.0.0.2)" "http://127.0.0.2:$port/"
is "the old config is kept" "$(ls /etc/smartdns-dashboard/config.ini.*.bak | wc -l)" 1

say "every address over plain HTTP, behind a proxy on another machine"
install "$W/install.py" --yes --password-file /root/.dash-pw --force-config --port "$port" --listen 0.0.0.0 --trusted-proxy 192.0.2.20
is "how it can be reached" "$(json '(d["listen"], d["scheme"], d["proxy_trusted"], d["service"])')" "('0.0.0.0', 'http', True, 'active')"
is "a login straight to the port" "$(login a-long-demo-password 127.0.0.2)" "http://127.0.0.2:$port/"
smartdns-dashboard reconfigure --listen 127.0.0.1 --trusted-proxy off >/dev/null
is "back to this machine" "$(conf bind) $(conf behind_proxy)" "127.0.0.1 false"
install "$W/install.py" --yes --expose "$port"
is "--expose needs nothing else" "$(json '(d["listen"], d["scheme"], d["service"])')" "('0.0.0.0', 'http', 'active')"

say "the same disk on another machine"
uninstall
install "$W/install.py" --yes --password-file /root/.dash-pw
port="$(conf port)"
systemctl stop; hostname dns-02
sed -i 's/203.0.113.50/203.0.113.60/' /etc/smartdns/smartdns.env
systemctl start
has "the clone is noticed" "$(json 'd["clone_warning"]')" "dns-01 / 203.0.113.50 and is now dns-02 / 203.0.113.60"
sed -i '/^\[server\]/,/^\[auth\]/s/^name = .*/name = dns-01/; s/^public_ip = .*/public_ip = 203.0.113.50/' $CFG
install "$W/install.py" --yes
FIX="smartdns-dashboard reconfigure --name auto --public-ip auto --local-ip auto"
has "an upgrade names the copied values" "$(tail -9 "$W/out")" "name is dns-01, but this machine is called dns-02"
has "and the fix" "$(tail -4 "$W/out")" "$FIX"
is "and changes nothing" "$(conf name | head -1) $(conf public_ip)" "dns-01 203.0.113.50"
is "status has them" "$(json '[c["option"] for c in d["copied_values"]]')" "['name', 'public_ip']"
$FIX >/dev/null
is "the fix works" "$(json 'd["copied_values"]')" "[]"
secret="$(conf secret_key)"; hash="$(conf password_hash)"
echo "another-long-password" > /root/.dash-pw2
install "$W/install.py" --yes --new-identity --password-file /root/.dash-pw2
is "session secret" "$([ "$secret" = "$(conf secret_key)" ] && echo old || echo new)" new
is "password hash" "$([ "$hash" = "$(conf password_hash)" ] && echo old || echo new)" new
has "history deleted" "$(cat "$W/out")" "deleted /var/lib/smartdns-dashboard/history.db"
is "password printed or stored" "$(cat "$W/out" $CFG | grep -c another-long-password || true)" 0
is "port kept" "$(conf port)" "$port"
is "no clone warning" "$(json 'd["clone_warning"]')" None
is "service" "$(json 'd["service"]')" active
is "the new password works" "$(login another-long-password)" "http://127.0.0.1:$port/"
has "the old password does not" "$(login a-long-demo-password)" "error="

say "a clone of a server with an address of its own, and another server"
systemctl stop
sed -i "s/^bind = .*/bind = 192.0.2.77/; s/^exposed = .*/exposed = true/; s/^allow_ips =.*/allow_ips = 127.0.0.1/; /^\[peer\]/,/^\[poll\]/{s/^enabled = .*/enabled = true/; s/^host =.*/host = 192.0.2.2/}" $CFG
cp $CFG "$W/before.ini"
has "the readiness check names the address" "$(ready 'r["port"]["text"]')" "192.0.2.77"
renew() { smartdns-dashboard reconfigure --new-identity --password-file /root/.dash-pw2 "$@" 2>&1 </dev/null; }
has "a new identity wants another one first" "$(renew || true)" "--listen"
is "and changes nothing" "$(cmp $CFG "$W/before.ini" && echo same)" same
renew --listen 127.0.0.1 > "$W/out" || { cat "$W/out"; exit 1; }
is "with one it goes on" "$(conf bind)" 127.0.0.1
is "the other server is off, its address kept" "$(sed -n '/^\[peer\]/,/^\[poll\]/s/^\(enabled\|host\) = //p' $CFG | xargs)" "false 192.0.2.2"
systemctl start
is "service" "$(json 'd["service"]')" active
systemctl stop
say "ALL OK"
