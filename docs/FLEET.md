# Many servers: install, pair, clone, update, check

Each server runs its own dashboard. This page has the steps to copy, with what
you should see:

- [Install on a new server](#install-on-a-new-server)
- [Pair two servers](#pair-two-servers)
- [Clone a server](#clone-a-server)
- [Update all servers](#update-all-servers)
- [Are they ready?](#are-they-ready)
- [Check every server](#check-every-server)
- [A dashboard that does not answer on a full server](#a-dashboard-that-does-not-answer-on-a-full-server)

The addresses are examples. Put your own in: `192.0.2.11` and `192.0.2.12` are
two servers on their local network, `192.0.2.50` is your own computer.

The loops run over SSH, from a Linux or WSL shell that can log in to every
server as root with a key. Put one address or SSH alias per line in
`servers.txt`.

---

## Install on a new server

All of it as root, on the server. It takes a few minutes. DNS is not touched.

**1. Look at the server first.**

```bash
python3 -V          # 3.10 or newer
hostname            # its own name: the dashboard is called like this
hostname -I         # its addresses
```

An older Python: see the table in
[DEPLOYMENT.md](DEPLOYMENT.md#step-0--prerequisites).

**2. Download the release and check it.**

```bash
V=1.9.7
cd /root
curl -fLO https://github.com/enazari7/dns_report/releases/download/v$V/install.py
curl -fLO https://github.com/enazari7/dns_report/releases/download/v$V/install.py.sha256
sha256sum -c install.py.sha256
```

```
install.py: OK
```

Anything else: download it again. If the server cannot reach github.com, do this
on another machine and copy `install.py` over with `scp`. The installer needs
PyPI too (pypi.org and files.pythonhosted.org).

**3. Choose the password.** It does not show on the screen and is not kept in
the shell's history. 8 characters or more.

```bash
( umask 077; read -rsp 'Password: ' p; printf '%s\n' "$p" > /root/.dash-pw )
```

**4. Install.** `--listen` is this server's own local address. `--allow-ips` is
who may open the dashboard: your computer, or a network such as `192.0.2.0/24`.

```bash
python3 install.py --yes --password-file /root/.dash-pw \
  --listen 192.0.2.11 --allow-ips 192.0.2.50
rm /root/.dash-pw
```

Leave both options out to listen on this machine only; then you open it through
an SSH tunnel ([README, section 3](../README.md#3-opening-it--ssh-tunnel-safest)).
With ufw on, the dashboard opens its port for the allowed addresses itself.

**5. Read the end of the output.** It asks the server whether everything works:

```
==> Is this server ready?
=== ready? ===
  ready          version and service  version 1.9.7, running since 2026-08-04 18:26, answers on http://192.0.2.11:9443
  ready          config in use        the running dashboard uses config.ini as it is
  ready          address and port     192.0.2.11:9443, clear of the ports that DNS needs
  [...]
  look at this   known problems       the health checks have not run yet. The first ones run half a minute after a start
                 do                   wait a minute, then: smartdns-dashboard doctor --ready

  ready, with 1 item to look at. Nothing was changed.
```

The last item is right on a new server: the dashboard has just started. Wait a
minute, then ask again:

```bash
smartdns-dashboard doctor --ready
```

```
  READY. Nothing was changed.
```

`NOT READY` or `look at this` is followed by a line `do`, with what helps. Do
that, then ask again. With ufw off and no other firewall, `firewall` stays at
`look at this`: only you know whether a router in front keeps others away.

**6. Open it:** `http://192.0.2.11:9443`, user `admin`.

If the installer stops, its last lines say why, and which version runs now. On a
new server that is none: run it again when the cause is gone.

---

<a id="pair-the-two-servers-of-each-pair-160"></a>

## Pair two servers

Two servers that share one list. Paired, the dashboards compare their lists and
apply a change to both, through a small signed API
([SECURITY.md](../SECURITY.md#the-two-servers-of-a-pair-the-peer-api)). Both
need version 1.6.0 or newer, and both must listen on the local network.
Here: first server `192.0.2.11`, second server `192.0.2.12`.

**1. On both: does it listen on its local address?**

```bash
smartdns-dashboard status --json | grep -o '"listen": "[^"]*"'
```

`127.0.0.1` is not enough. Then, with this server's own address:

```bash
smartdns-dashboard reconfigure --listen 192.0.2.11
systemctl restart smartdns-dashboard
```

**2. On the first server, if ufw is on:** let the second one in. Only this once:
when the two are paired, the dashboard looks after this rule. If you do not pair
them after all, delete it; until then `doctor --ready` reminds you.

```bash
ufw allow from 192.0.2.12 to any port 9443 proto tcp comment smartdns-dashboard-peer
```

**3. On the first server:** ask for a secret. It can be used once, for 15
minutes, and is shown only now.

```bash
smartdns-dashboard peer pair --show
```

```
On the other server, pair with this one (until 18:41; it is shown only now):

  address  192.0.2.11
  port     9443
  secret   (64 characters)
```

If it says that the dashboard does not answer on that address, restart the
dashboard and ask again. No secret was made.

**4. On the second server:** paste the secret (it does not show), then pair.

```bash
( umask 077; read -rsp 'Secret: ' s; printf '%s\n' "$s" > /root/pair-secret )
smartdns-dashboard peer pair --host 192.0.2.11 --port 9443 --secret-file /root/pair-secret
rm /root/pair-secret
```

```
  [server] allow_ips = 192.0.2.50, 192.0.2.11
  paired with dns-01 (dns-01, 203.0.113.11, version 1.9.7) over http; [peer] api_secret stored
  backup: /etc/smartdns-dashboard/config.ini.20260804-182637.bak
  ufw: allowed from 192.0.2.11 port 9443
  the dashboard was restarted to use it
```

"The other server could not be reached": nothing was changed. The lines below it
have the ufw command for the first server, with the address it has to let in.

**5. On both: test it.**

```bash
smartdns-dashboard peer test
```

```
  other server  dns-01 @ 192.0.2.11
  through       signed API
  version       1.9.7
  identity      dns-01, 203.0.113.11
  ok: a change can be applied to both
```

The same works in the panel: **Settings > The other server** on each.

What pairing changes on each server:

- The other server's address is added to the allow-list, if there is one. An
  empty allow-list lets everybody in and stays empty.
- With ufw on, the other server's address gets a rule for the dashboard's port
  and for nothing else, also with an empty allow-list or behind a proxy. Its
  comment is `smartdns-dashboard-peer`.
- `smartdns-dashboard peer unpair`, on each, takes both away again. Rules that
  you made yourself stay.

An SSH key between the two is not needed any more:
[SECURITY.md](../SECURITY.md#removing-the-ssh-key-once-both-are-paired).

A change of one server's list alone restarts its DNS services too. Since 1.20.1 it waits for the other server in the same way:
not while that one changes its own list, and not within three minutes after a restart there.

### The same settings on both

Since 1.19.0, with that version or a newer one on both: **Settings > The other server > Same on both
servers**. Tick what both should have: groups, accounts, decisions, game tests, Telegram,
the user system, limits. For each part it shows first what is here, what is there and what would come out, and you choose:
this server's, the other's, or both put together. From then on a change on either server is on the other one within seconds.

- **The later change wins**, for one group or one account at a time. What gave way is in the audit log of
  both, and in the card with **Put back**.
- What is deleted on one server is deleted on the other too, also if that one was off for a week.
- A user who is removed or switched off is signed out on both. No server is ever left without an admin who can sign in.
- The limits are in `config.ini`. Each one that differs is shown, and single ones can be left out. A new limit makes
  the other dashboard start again (a few seconds, DNS has nothing to do with it).
- Either server can tick a part, so with the accounts an admin of one is an admin of the other. A server stays out with
  `accept_same = no` in `[peer]`, or without the tick **This server takes part** in the card.
- A server that comes back from a backup, or a copy of a machine, takes the settings of the other one and does not
  give it its old ones. After `reconfigure --new-identity` nothing is the same any more until you tick it again.
- Never carried over: name and addresses, who may connect, firewall, TLS, the pairing, session keys, API tokens,
  ping targets, the neighbour, planned work, history, logs, backups.

### Both servers in one view

Since 1.20.0, with that version or a newer one on both: **This server | Both servers** stands beside the search box. The choice holds for every
page and is kept in the browser and in the address line. A line under the search box always says what is shown:
"Both servers ALPHA + BRAVO", "BRAVO is still coming", "BRAVO is missing: ..." or "Health: only this server".

| Page | With "Both servers" |
|---|---|
| Overview | one picture: numbers, games, traffic, busiest users, latest connections, failing destinations. The three states are the worse of the two. Ping, network speed and components of each beside each other |
| Traffic: Live, By client, DNS queries, By group, Unusual use | the rows of both; a row that is a sum opens to each server's share |
| What if there were a limit? | a user has one limit over both servers |
| Investigate: Client; a user's page; the search box | what either server knows |
| Logs: search, complaint, CSV | one list by time, each row with its server |
| History: Problems | both; the same trouble at the same time is one row |
| Settings: tests of the games | the results of both beside each other |
| Domains, Health, Tools, Domain lookup, Settings, History: changes | this server only, and the page says so |

How the numbers come about:

- **Added up:** connections, data, queries, failures.
- **Counted anew, not added up:** users and addresses (one that is on both servers is one), percentages, and tops of any kind: these are
  the first of the sum, not of either.
- **Beside each other, never added up:** ping, network speed now, components.
- **About:** DNS queries a minute (two different minutes), the busiest minute of a user of both servers (a server keeps single
  minutes only from 20 queries on; below that it is at least this number), a limit per minute (for the same reason), and how many addresses asked for a
  name in Logs (at least).
- **Whose traffic it was** each server says from its own record of names, at the time of the traffic. Where the two contradict each other, the traffic is
  nobody's for certain. The two compare what they know at most every 5 minutes while somebody looks.
- **Logs of a user** are of one user. If a part of a name means somebody else on the other server, that part is left out, and a note says so.
- **Times** are by the clock of the server you look at. If the clocks are more than 2 seconds apart, the line says so.
- **Groups** are those of this server's list. If the two lists differ, the line says so.

The other server is asked when somebody looks, and stores nothing here. What would take it long (7 or 14 days, a limit, Logs over more than 30 days or
from the archive) is asked for with a button and can be cancelled. A server stays out with `accept_view = no` in `[peer]`, or without the tick
**The other dashboard may show this server's data**. Who sees what: [SECURITY.md](../SECURITY.md#both-servers-in-one-view).

### The domain list on both

It never goes over by itself: a change of the list restarts DNS. **Domains** says at the top when the two lists
differ, and **Make them the same...** shows what would change, in the direction that you choose. This button and "Apply
to both" never touch both servers at once: the second one is changed when the first has answered DNS after its restart and has run for three minutes.
So "Apply to both" takes a little over three minutes when names change.

### Update the other dashboard

When the other dashboard is older than this one, **Settings > The other server** has a button that brings it to this
version, by its own update with its checks and its way back. Both must have 1.19.0 already: the first time, update each on its
own. A server refuses it with `accept_updates = no` in `[peer]`, or with the tick in its card.

---

## Clone a server

A copy of a virtual machine has everything of its original: its name, address,
password, history and other server. Do this on the **clone**, before it does any
work. The original needs nothing.

**1. Give the machine its own network address, then its own name.** Until it has
an address of its own, do not connect it to the network of the original. Use the
console of the virtual machine.

```bash
hostnamectl set-hostname dns-03
```

**2. Give the DNS setup its own addresses.** Change `SMARTDNS_PUBLIC_IP` in
`/etc/smartdns/smartdns.env`, and `SMARTDNS_BIND_IPS` if it is there. Then make
the dnsdist config anew and restart dnsdist. The dashboard does not do this.

**3. Give the dashboard a new identity.** `--listen` is the clone's own address.

```bash
smartdns-dashboard reconfigure --new-identity --listen 192.0.2.13 \
  --name auto --public-ip auto --local-ip auto
```

It asks for a new password, twice. After that there is no way back: the history
copied from the original is deleted. You see, among other lines:

```
  [server] bind = 192.0.2.13
  [auth] secret_key = (new - all sessions invalidated)
  [auth] password_hash = (new - this user has to log in again)
  [peer] pairing = (removed - it was the original server's; pair this one: smartdns-dashboard peer pair)
  [peer] enabled = false  (dns-02 @ 192.0.2.12 is the original's other server. Its address is kept; nothing is sent there until you turn it on or pair again)
  deleted /var/lib/smartdns-dashboard/history.db
```

Then make sure that it runs. The command above starts the dashboard only if it
was running, or trying to:

```bash
systemctl restart smartdns-dashboard
```

Without `--listen` it asks for the address, if the one in the config is not an
address of this machine. Without a terminal it refuses instead, and changes
nothing.

**4. Remove the original's SSH key,** if this pair ever used one. It opens the
original's other server as root.

```bash
rm -f /root/.ssh/id_ed25519_smartdns /root/.ssh/id_ed25519_smartdns.pub
```

Only on the clone: the original may still use its own copy.

**5. Is it ready?**

```bash
smartdns-dashboard doctor --ready
```

`which server it is` must say `ready`, with the clone's own name and public
address. Then [pair it](#pair-two-servers) with its own other server, if it has
one.

The lines that begin with `note:` in step 3 name what was kept and may still be
the original's, such as the token of `/metrics` or where alerts are sent. Give the
clone its own if they should differ.

More about what is kept and what is deleted: [CLONING.md](CLONING.md).

---

## Update all servers

From 1.4.0 on a server updates itself to a published release. It downloads the
release's `install.py`, compares its checksum, keeps a copy of the version that
runs, and installs the new one. If the new version does not answer within a
minute, or stops or restarts in the minute after that, the version before comes
back by itself. The config, the password, the identity and the history are not
touched, and DNS is not interrupted.

**1. Read what is new.**

```bash
smartdns-dashboard update --check
```

**2. Update one server, and look at it.**

```bash
V=1.9.7
smartdns-dashboard update --version $V
smartdns-dashboard doctor --ready
```

```
updating to 1.9.7. It goes on if this connection ends; more: journalctl -u smartdns-dashboard-update

downloading v1.9.7
keeping a copy of the version that runs now
installing v1.9.7
  [...]
waiting for the new version to answer
watching the new version for 60 s: the same process, no restart, answering
ok
```

**3. Then the rest,** one after the other. The loop stops at the first server
that fails, and says which. Name the version, so that all get the same.

```bash
V=1.9.7
while read -r host || [ -n "$host" ]; do
  host=${host%$'\r'}; [ -n "$host" ] || continue
  echo "== $host"
  ssh -n -o BatchMode=yes -o ConnectTimeout=5 "root@$host" \
      /usr/local/bin/smartdns-dashboard update --version $V \
    || { echo "STOPPED at $host"; break; }
done < servers.txt
```

A server that has this version already says `1.9.7 is installed already` and the
loop goes on. So after a stop: solve the problem and start the same loop again.

**4. Ask all of them** with the loop in [Are they ready?](#are-they-ready)

- Exit code 0 of `update` means: the wanted version runs. Any other: it does not,
  and the last lines say why and which version runs.
- `update` never goes back to an older version. After an update that worked,
  the version before stays in `/opt/smartdns-dashboard.previous`. After a
  rollback that copy is what runs again, so there is none.
- The two servers of a pair may have different versions for a while. The order
  does not matter.
- A server without access to github.com says so, and nothing happens. Update it
  with an `install.py` that you copy there (below). A release that pins other
  versions of the Python packages also needs PyPI (pypi.org and
  files.pythonhosted.org); with the same packages it is not contacted.
- An interrupted update (a reboot, a kill): see "An update that was
  interrupted" in [DEPLOYMENT.md](DEPLOYMENT.md#an-update-that-was-interrupted).
- What an update did: `journalctl -u smartdns-dashboard-update`, and the audit
  log.

### With a copied install.py

For servers without github.com, and for those older than 1.4.0. Download and
check `install.py` as in [step 2 above](#install-on-a-new-server), then:

```bash
while read -r host || [ -n "$host" ]; do
  host=${host%$'\r'}; [ -n "$host" ] || continue
  echo "== $host"
  scp -q -o BatchMode=yes install.py "root@$host:/root/install.py" < /dev/null \
    && ssh -n -o BatchMode=yes "root@$host" python3 /root/install.py --yes \
    || { echo "STOPPED at $host"; break; }
done < servers.txt
```

It keeps the config, the password and the history. It looks for room on the disk
first. But it is not an update by the dashboard: it keeps no copy of the version
before and does not go back by itself. If the new version does not answer, it
says so; run the `install.py` of the version before the same way.

---

## Are they ready?

`doctor --ready` (since 1.9.7) looks at everything a server needs, in at most 10
seconds, and changes nothing. All servers, one line each:

```bash
while read -r host || [ -n "$host" ]; do
  host=${host%$'\r'}; [ -n "$host" ] || continue
  line=$(ssh -n -o BatchMode=yes -o ConnectTimeout=5 "root@$host" \
         /usr/local/bin/smartdns-dashboard doctor --ready --json 2>/dev/null)
  [ -n "$line" ] || line='{"ready": "not", "items": [], "error": "unreachable, or older than 1.9.7"}'
  printf '%s\t%s\n' "$host" "$line"
done < servers.txt > ready.txt
```

Only those that are not ready, and what to do about it (needs `jq`):

```bash
jq -Rr 'split("\t") | .[0] as $host | .[1] | fromjson
  | if .error then "\($host)\t\(.error)" else
      (.items[] | select(.state != "ready")
       | "\($host)\t\(.state)\t\(.name): \(.text)") end' ready.txt
```

```
dns-02	look	clock: not synchronised
dns-03	not	firewall: ufw is on and does not let in 192.0.2.50 to port 9443
```

No line: all are ready. The exit code of `doctor --ready` says the same for one
server: 0 ready, 1 something to look at, 2 not ready. Plain `doctor` keeps its
own exit code.

Some things stay at `look` because only you can judge them: a label of your own
instead of the host name, or a server with no firewall at all.

---

## Check every server

```bash
while read -r host || [ -n "$host" ]; do
  host=${host%$'\r'}; [ -n "$host" ] || continue
  line=$(ssh -n -o BatchMode=yes -o ConnectTimeout=5 "root@$host" \
         /usr/local/bin/smartdns-dashboard status --json 2>/dev/null)
  [ -n "$line" ] || line='{"error": "unreachable, or older than 1.3.1"}'
  printf '%s\t%s\n' "$host" "$line"
done < servers.txt | tee fleet.txt
```

`status` only reads: it changes nothing and does not touch the service. One
server is one line (wrapped here):

```json
{"version": "1.9.7", "hostname": "dns-01", "service": "active",
 "health": {"level": "warn", "server": "warn", "proxy": "ok",
            "problems": ["health:relay"],
            "checks": {"relay": {"level": "warn", "ran_at": 1785785400,
                       "summary": "2 rule(s) are wrong or missing."}}},
 "role": "dns", "public_ip": "203.0.113.7",
 "public_ip_source": "smartdns.env (SMARTDNS_PUBLIC_IP)",
 "exit_ip": "198.51.100.40", "exit_ip_google": "198.51.100.41",
 "exposed": false, "listen": "127.0.0.1", "port": 9443, "scheme": "http",
 "proxy_trusted": false, "clone_warning": null, "copied_values": [],
 "peer": {"method": "api", "name": "dns-02"}}
```

| Field | Meaning |
|---|---|
| `service` | systemd's state of the dashboard itself. Anything but `active` means nobody is watching that server |
| `health.level` | the worst current problem: `ok`, `warn` or `bad`. The same verdict as the strip at the top of every page; a ping target's problem is in `problems` but not in the level |
| `health.server`, `health.proxy` | the strip's first two answers. `idle` means no connections to judge the proxy by |
| `health.problems` | the ids behind it, one per check that found something; **History → Problems** explains each. Up to 1.5.0 they named the single finding, e.g. `health:relay:wrong` |
| `health.checks` | the last result of each [health check](HEALTH.md), and when it ran. `level` is also `idle` (does not apply here) or `unknown` |
| `role` | `dns`, `dns-psn-direct` or `heavy-only` |
| `exit_ip`, `exit_ip_google` | the address this server's traffic comes from, in general and at Google. `null` if the last check got no answer |
| `public_ip`, `public_ip_source` | the address clients are sent to, and which file it came from |
| `listen`, `port`, `scheme` | where it listens, and `http` or `https` |
| `proxy_trusted` | a reverse proxy may say who the client is (`--trusted-proxy`) |
| `exposed` | listens beyond this machine on purpose |
| `clone_warning` | `null`, or what changed. See [CLONING.md](CLONING.md) |
| `copied_values` | `bind` (since 1.9.7), `name`, `public_ip`, `local_ip` or `peer.host` in the config that do not fit this machine, each with the command that fixes it |
| `peer` | the other server of its pair: `method` is `api` (paired, the signed API), `ssh` (not paired yet) or `none`, and its `name`. Since 1.6.0 |
| `logs` | the activity log: `enabled`, `recording`, `state` (`recording`, `capped`, `failed`, `stopped`, `starting` or `off`) and what is wrong with it. Since 1.8.0 |
| `ping` | the ping targets, each with its last hour, `level` and `why`, and since 1.9.6 the `value` that is judged and the `error` of one that cannot be reached; `history` is false when nothing is kept, and then only the panel knows. Since 1.9.0 |
| `error` | the config does not load; run `smartdns-dashboard check` there |

Only the servers that need attention (needs `jq`):

```bash
jq -Rc 'split("\t") | .[0] as $host | .[1] | fromjson
  | select(.error or .service != "active" or .health.level != "ok" or .clone_warning
           or (.copied_values // [] | length > 0))
  | [$host, .error // .service, .health.problems, [.copied_values[]?.option]]' fleet.txt
```

Two servers with the same `public_ip` are a clone whose `smartdns.env` was not
updated:

```bash
cut -f2 fleet.txt | jq -r '.public_ip // empty' | sort | uniq -d
```

Servers that share an exit address (a line each, with `public` or `google`).
Those lose it together, and a site that blocks it blocks them all:

```bash
jq -Rrs '[split("\n")[] | select(length > 0) | split("\t") as [$host, $line]
    | $line | fromjson | {ip: .exit_ip, at: "public"}, {ip: .exit_ip_google, at: "google"}
    | select(.ip) | . + {host: $host}]
  | group_by([.at, .ip])[] | select(length > 1)
  | "\(.[0].at)\t\(.[0].ip)\t\(map(.host) | join(" "))"' fleet.txt
```

Pairs that still talk over SSH ([pair them](#pair-two-servers)):

```bash
jq -Rr 'split("\t") | .[0] as $host | .[1] | fromjson
  | select(.peer.method == "ssh") | "\($host)\t\(.peer.name)"' fleet.txt
```

---

## A dashboard that does not answer on a full server

DNS comes first. Since 1.10.0 the dashboard gets only the processor time that
nothing else wants, so while other programs keep every processor busy it answers
slowly or not at all, and its webhook heartbeats may stop. DNS and the proxy are
not affected by that, and the dashboard comes back by itself when there is time
again.

If you need it right then, give it a small share, as root. dnsdist and sniproxy
still have five times as much, and `CPUQuota=60%` still holds:

```bash
systemctl set-property --runtime smartdns-dashboard.service CPUWeight=20
```

On Ubuntu 22.04, whose systemd (249) does not know `idle`, the kernel's switch is
set directly:

```bash
cd /sys/fs/cgroup/system.slice/smartdns-dashboard.service && echo 0 > cpu.idle && echo 20 > cpu.weight
```

Both hold until the dashboard or the server restarts. To go back before that:

```bash
systemctl set-property --runtime smartdns-dashboard.service CPUWeight=idle
```

or, on Ubuntu 22.04:

```bash
echo 1 > /sys/fs/cgroup/system.slice/smartdns-dashboard.service/cpu.idle
```

What fills the processors: `top`, or **Health → Server resources** once the
dashboard answers.

---

## Servers cloned before 1.3.1

The first run of 1.3.1 records the hostname and address a server has *then*.
It cannot know that a server was cloned earlier, so run `--new-identity` once
on every server you know to be a clone.
