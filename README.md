# Smart DNS Observability Dashboard

[![CI](https://github.com/enazari7/dns_report/actions/workflows/ci.yml/badge.svg)](https://github.com/enazari7/dns_report/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A small self-hosted dashboard for a Smart DNS / SNI-proxy deployment. It
collapses the manual debugging loop — two terminals, a `grepq | awk` pipeline,
and eyeballing the difference — into one screen, and turns "edit domains.txt,
regenerate, remember to restart, repeat on the other server" into a guarded
button.

FastAPI + plain HTML. No JS build step, no external fonts or CDNs. Persian and
English interface, right to left and left to right, dark and light themes.

**It binds exactly one TCP port and never touches the DNS machinery's.** Ports
belonging to the resolver/proxy stack are refused outright; see section 4.

**Nothing about a particular server is compiled in.** Identity values default
to `auto` and are resolved at runtime, so the same installer works on one
server, two, or a cloned VM at a new address. See section 6.

### Documentation

| Document | For |
|---|---|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Installing it, step by step, with the check that proves each step worked |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | How the pieces fit, and **§4: the parts that look wrong but are not** |
| [docs/DATA-FORMATS.md](docs/DATA-FORMATS.md) | Every external text format parsed, with reference samples. The file that goes stale first |
| [docs/API-v1.md](docs/API-v1.md) | For developers of other systems: the read-only API with tokens, and the signed webhook |
| [docs/API.md](docs/API.md) | Every HTTP route, its role requirement and its response shape |
| [docs/CLONING.md](docs/CLONING.md) | Moving it, cloning a VM, changing addresses |
| [docs/ALERTS.md](docs/ALERTS.md) | Alerts by Telegram: setting it up, every kind of event, when a message is sent, and the neighbour |
| [docs/HEALTH.md](docs/HEALTH.md) | Every health check: what it reads, what it expects, and why it is safe |
| [docs/FLEET.md](docs/FLEET.md) | Checking and upgrading many servers over SSH |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Known limitations, deliberate non-goals, candidate next work |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development setup, and the one rule that matters |
| [SECURITY.md](SECURITY.md) | Threat model — it runs as root — and the hardening checklist |

**Picking this up cold?** README → ARCHITECTURE → DATA-FORMATS → CONTRIBUTING,
then `make dev && make test` and read `tests/test_guards.py`: it is the
shortest description of what this tool promises not to do.

---

## 1. What each panel is for

The menu has nine places. Where a place holds more than one
panel, a row of tabs above the panel moves between them. Each card's longer
explanation sits behind the **?** beside its title.

| Menu | Panel | What it answers |
|---|---|---|
| **Overview** | | The first screen: what is failing now, the state of every component, network quality and speed, traffic, the latest connections and the busiest clients. |
| **Traffic** | Live | Merged tail of `https_access.log` and `http_access.log`, streamed over SSE. Rows flagged when the origin is `NONE` or the SNI is empty. |
| | By client | Bandwidth and connection counts over time, top clients and top destinations. Inline SVG, no chart library. |
| | By group | What the network is used for: each group's data, connections and users, over time; and how much of it is games, downloads or something else, once an admin has said which group is what. |
| | DNS queries | How much each user or address asks, its busiest minute, hour and day, what failed, the spread over all, and "what if there were a limit". It only counts. |
| | Unusual use | Addresses that look like abuse or a broken device, with the numbers, and those that no user is known for. Nobody is blocked. |
| **Domains** | Domain list | Every active suffix in its group (or as a flat list), with one search over names, groups and comments, plus duplicates, unparsable lines, and entries already covered by a broader suffix. Adding, disabling, removing duplicates and commenting out covered entries go through the guarded flow. Admins can export the file as it is, or only the active names, rename or merge groups, undo the last change, and get groups suggested for names without one. |
| | Maybe missing | Names that users ask for, that do not go through this server, and that lie beside names of a group. An admin adds one through the guarded flow, or says "not this". |
| | Compare servers | Normalized active list from both boxes, showing what exists on only one; through the paired API, SSH or paste. When paired, it can also make the other server's file identical to this one (or this one to the other's), comments and groups included. The list can also be compared with that of a reference server, which only reads. |
| | Backups | Everything in `/root/smartdns-backups/`, the last made first, diffed against current. Admins can make one at any time, with a note, and download each. Restoring one is a change like any other: preview, the backup's name typed, a backup of the current list first. |
| **Investigate** | A client, live | Pick a client IP. One side: what sniproxy actually routed. Other side: what that client asked for that went upstream, i.e. **not** proxied. The candidate list when a game breaks. |
| | A name | Does this hostname match an active suffix, which one, and what does `dig` return from this server right now. |
| **History** | Problems | Conditions currently true, with durations, plus history. A check that finds several things wrong is one event with a list. A service down for an hour is one event, not one row per poll. A service that was restarted 3 times within an hour is reported too. |
| | Changes | Every attempt to change something, successful or refused, and every hostname the server has ever seen with its real first-seen time. |
| **Health** | | Is the DNS setup as it should be: services, DNS answers, relay rules, timers, unbound, exit addresses, sniproxy errors, resources. Charts of what the server and this dashboard use on top, one tile per check below; what is wrong comes first and is open. Checks only read and show the command for a fix. See [docs/HEALTH.md](docs/HEALTH.md). |
| **Tools** | Blocked ports | TCP SYNs to ports other than 53/80/443 that never got a SYN-ACK. Opt-in; runs a live capture. |
| | Service logs | `sniproxy` error log, `update.log`, and journals for sniproxy / dnsdist / unbound. |
| **Settings** | This server | Where the dashboard listens and who may open it, what this server is called and which addresses it has, what it is for, which places it pings, and updates. |
| | Users and API | Who may sign in and with which role, and the tokens of other systems. For admins only. |
| | The other server | The pair: pairing, what stays the same on both, the version over there, and the neighbour. |
| | Alerts | Telegram and the webhook. For admins only. |
| | Other systems | Where the names of the users come from, and the reference servers. |

Old links to a panel (`#feed`, `#allow`, `#audit` …) still open it. Since 1.9.0
`#logs` is the Logs place, and the service logs are `#service-logs`.

**Logs** (since 1.8.0, after Investigate) is the activity log: "which address
asked for which name, and when" for the last months, with its recording
switch and its settings. Support searches in it and changes nothing there; a
viewer does not see it; see
[The activity log](#the-activity-log) below.

At the end of the menu, on every panel, stand **four numbers** (who is active now,
the connections of 15 minutes and how many failed, DNS queries a minute, the
network's speed now) and under them **three states**: is this server healthy, is the
proxy working, and what is failing right now. The states come from the same rules that
raise alerts, so they cannot disagree with **History → Problems**. If the browser loses
the server, all three become "unknown" instead of staying green. The small controls
(language, theme, motion, sign out) are the last row. On a phone the numbers and the
states stand at the top of the page, and the controls in the menu.

A **search box** is at the top of every panel: type a user, an address or a domain
(`/` puts the cursor there) and Enter opens it. Beside it, on the Overview, stands one
time window (1 hour to 7 days) for all of its charts: network quality, traffic and
network speed. The browser remembers it.

A **staleness banner** appears when needed. sniproxy reads its config only at
startup, so a regenerate-without-restart leaves the stale routing table live in
memory while the file on disk looks correct. The banner compares `domains.txt`
mtime against the sniproxy process start time and shouts when the process is
older.

**Domains → Domain list** also carries groups and the probe. A group is a
`# @group name` comment inside `domains.txt`, so the file stays the single
source of truth; switching one off comments out every member in one guarded
change — the fast way back out when a whole game got worse. A new name can be put
into a group, an existing or a new one, when it is added, and any number of names can
be moved to another group, or out of theirs, in one step; that restarts nothing. The probe answers
"can sniproxy actually route this?" from the server before you add anything.

The language and theme switches are at the foot of the sidebar (the menu, on a
phone) and remembered per browser. New installs start in Persian; `--language
en` changes that. Text the server generates — guard warnings, lookup verdicts,
staleness messages — ships in both languages, so switching is instant. The
layout works on a phone and installs to a home screen.

### Users and roles

Any number of users (since 1.10.0), each with a password and one role:

| Role | Sees | Changes |
|---|---|---|
| **admin** | everything | everything, through the guards |
| **support** (since 1.15.0) | what a viewer sees, and the names of the users and Logs: for whoever answers customers | nothing |
| **viewer** | every place but Logs, with the addresses of clients and servers; not who may open the dashboard, the users, the tokens, the webhook, Telegram, or what was searched in Logs | nothing |
| **logs** | Logs only | nothing |

Who sees and does what:

| | admin | support | viewer | logs |
|---|---|---|---|---|
| Overview, Traffic, Domains, Health, History, Tools | yes | yes | yes | no |
| Names of the users of the service, where they are set up | yes | yes | only if an admin allows it | yes |
| Logs: search, a user's page, a complaint | yes | yes | no | yes |
| Logs as CSV | yes | yes, unless an admin switches it off | no | yes |
| Investigate, and watching one client live | yes | yes | yes | no |
| Who may open the dashboard, its users, tokens, the webhook, Telegram | yes | no | no | no |
| What was searched in Logs, in the change log | yes | no | no | no |
| Hide a known destination, note on a problem, planned work | yes | no | no | no |
| Domain list, restarts, port capture | yes | no | no | no |
| Settings, users, updates, pairing | yes | no | no | no |
| Least length of the password | 8 | 12 | 8 | 12 |

The server refuses what a role may not do, whatever the page shows, and writes the try into
the change log.

An admin manages them in **Settings → Users and API**, or root on the server:

```sh
smartdns-dashboard user list
smartdns-dashboard user add sara --role support     # asks for the password
smartdns-dashboard user password sara
smartdns-dashboard user role sara admin
smartdns-dashboard user disable sara                # enable, remove
```

A user who is removed or disabled, or gets another password or role, is signed
out at once. There is always an active admin: the last one cannot be removed.
The accounts of `[auth]` in config.ini go on as users, with their passwords.

### When you work on the server

```sh
smartdns-dashboard quiet begin 30 --reason "new kernel, one restart"
smartdns-dashboard quiet end
```

Or **History → Problems → Planned work**. Problems are recorded and shown, but no
message is sent. It ends by itself, after 4 hours at the latest, stands on every
page, and what is still wrong then is told. Under each problem there is also what
happened in the hour before it, and room for notes that come back with it.

### Other systems: API, webhook, Telegram, reference servers, the other server

Since 1.10.0. All of it is off until an admin sets it up.

- **API** (`/api/v1`): another system reads health, alerts, traffic by address or
  the activity log with a token. Each token opens only what was ticked, only
  from its own addresses, and ends by itself after a year. The dashboard reports
  a problem about 14 days before, and an admin can extend it. The API changes nothing
  on the server. The guide is [docs/API-v1.md](docs/API-v1.md).
- **Webhook**: this server tells one address when a problem begins, gets worse or
  is over, signed, and says every 5 minutes that it is alive.
- **Telegram** (since 1.18.0): messages into a group of yours, with topics, in three
  grades, and one message instead of many after an outage. The server beside this one can be
  watched as well. See [docs/ALERTS.md](docs/ALERTS.md).
- **Reference servers**: other servers with this dashboard that are not the pair.
  The domain list is compared with theirs, on demand and once a night. Nothing
  is copied, and a difference is information, not a problem.
- **User names** (since 1.13.0): a system that manages the users can say which one had
  which address, and when. The name then stands beside the address, as it was at the
  time of the row. A switch (since 1.14.0) shows users instead of addresses: lists count
  users, and Logs and live watching follow a user over all addresses. See [User names](docs/DEPLOYMENT.md#user-names-beside-addresses-1130).

```sh
smartdns-dashboard api token add central --scopes monitor,alerts --from 192.0.2.50
smartdns-dashboard api token extend central --days 365
smartdns-dashboard api webhook set https://central.example.com/hook
smartdns-dashboard api telegram set --group -1001234567890
smartdns-dashboard api reference add DNS-A https://192.0.2.10:9443
smartdns-dashboard api names set https://panel.example.com
```

The dashboard answers other systems slowly rather than disturb the DNS service:
it uses only the processor time that nothing else wants, limits each token,
and runs heavy questions one at a time.

### One thing to be clear about

The history database is **not an accounting source**, and the UI, the config and
the API payloads all say so. Its rows are keyed by client IP address, and
addresses change hands: a figure there describes an address over a window of
time, not a person. Accounting belongs in a system that knows about accounts.
Retention is short for the same reason, and `/metrics` deliberately exposes no
per-client counters — Prometheus would keep them far longer than the retention
window.

### The activity log

Off by default. When root switches it on (`smartdns-dashboard activity on`),
the dashboard records, per client address, every DNS answer the server sends
(name, type, and whether it was answered with our address or passed upstream)
and every proxied connection (time, name, bytes, duration, result). It reads
these passively: nothing in dnsdist, unbound or sniproxy is configured for it.

An admin switches it on in **Logs → Settings** (or `sudo
smartdns-dashboard activity on`; the same self-test first, either way). A user
with the role **logs** sees the Logs place and nothing else, one with the role
**support** Logs besides the rest of the dashboard; a viewer never
sees it.

```sh
sudo smartdns-dashboard activity on       # tests the capture first
sudo smartdns-dashboard activity status   # where it records, and whether
sudo smartdns-dashboard user add noc --role logs --password-file /root/logs-password
```

It reads the interfaces that carry the addresses dnsdist answers on, found by
itself (`[activity] interfaces` names them instead). If the capture cannot
open, `activity on` refuses with the reason; on a running server, Health shows
one critical condition with the reason and the dashboard tries again after 1,
5 and 15 minutes, then every hour.

Its head says whether it records, where, the last answer seen, today's
counts, how much disk it takes and how many days that keeps, with any problem
first and its fix. Before a search it shows today's busiest addresses, the
names asked most and the newest rows. One search box takes an address, a domain (and everything
under it), both, or a time; it opens an address's profile (a day × hour map
and the names it used), a domain's (which addresses asked), a time slice, or
the rows, with a CSV of exactly what is shown. **Check a complaint** takes an
address and a time and marks what went wrong ten minutes either side: names
answered upstream although the site goes through us, failed connections,
connections without a name, failed DNS answers, or silence. Every address in
the live feed, Traffic, Tools and History opens it. Searches run in the
background at the lowest priority and can be stopped; every search, export
and change is in the audit log, so History shows who looked at what.

The recent 30 days are fast to search; older days are kept compressed on the
same server until 183 days, then deleted. A size limit (20 GB or 15% of the
disk, the smaller) deletes the oldest archived days, or stops, as set; days
still fast to search are never deleted to make room (`[activity]` in
`config.example.ini`).

**An address is not a person.** Addresses change hands, so a row says what an
address did at a time, nothing more.

### Tests of the games

An admin sets which names are tested, twelve at most (since 1.16.0). A test goes the way a user goes: ask this server's DNS for the name, connect
to this server's proxy with it, and complete the handshake with the game's server behind it. One attempt every 5 minutes
(`[tests] minutes`), no sign-in and no request after the handshake. When one fails twice in a row, the first page says so,
and at which step: DNS, proxy, tunnel or destination. Set them in **Settings → Tests of the games**, which offers
the busiest names of a group, or from a shell:

```sh
sudo smartdns-dashboard gametest try login.example.com       # changes nothing
sudo smartdns-dashboard gametest add login.example.com --label "Login" --port 443 --kind tls
sudo smartdns-dashboard gametest list
```

A test of the kind `tcp` cannot tell the proxy a name: it proves the DNS and the proxy, and
connects to the destination directly from this server.

### Groups: what they are, and play or download

**Settings → Groups** (since 1.17.0) says what each group of the domain list is: its kind (games, downloads and
updates, something else, or up to 12 kinds of your own), its platforms, a name for people in Persian and in English, and
whether it is important. An important group stands first on the Overview, also without traffic. Several groups
can be changed at once. It is kept beside the dashboard's settings; the domain list is not touched.

One group of a game holds both playing and downloading. **Traffic → By group** tells them apart by name: a
name with 1 MB or more for each connection is a download, under 0.25 MB it is play, and in between
its name decides ("cdn", "patch") or it is unclear (`[groups]` in `config.example.ini`). This is an estimate. An
admin can say of a name that it is always one or the other. "Biggest downloads through this server" lists what is worth
thinking about; it changes nothing.

Set up one server, save the file, and import it on the others. An import shows what would change first, and leaves
out groups that are not on that server's list. From a shell:

```sh
sudo smartdns-dashboard groups list
sudo smartdns-dashboard groups set codm clash --kind game --platforms mobile --important yes
sudo smartdns-dashboard groups export /root/dashboard-groups.json
sudo smartdns-dashboard groups import /root/dashboard-groups.json         # only shows it; --yes keeps it
```

### Network quality (ping)

Up to three places this server pings all the time (since 1.9.0): the exit of a
tunnel, an upstream DNS server, a game server. Set them in **Settings →
Network quality**; until then nothing is pinged. Each has its own limits, and a
lane of its own on the Overview: green, yellow or orange by
latency, red where packets were lost.

A packet every 10 seconds to each (5 to 60 can be set), ICMP or a TCP connect,
from the address you choose if the server has several. It costs the dashboard
about 13 seconds of CPU time and 0.1 MB of disk a day for three targets.

**Network speed** (since 1.9.8), beside Traffic, shows what the server's network cards
receive and send, in megabits per second. Rates are always in Mb/s; amounts of data
are in KB, MB or GB.

The badge, the big number and the event say the same thing: the median of the
last three finished minutes, and a level changes only once it has lasted three
minutes. Loss is judged over the last 15 minutes, whatever the interval, and
only when more packets are lost than chance would lose; "no answer" needs three
minutes and at least six packets, all lost. A longer interval therefore finds
small losses later: at 60 seconds there are only 15 packets in that window.

A loss is over once less than half of its limit was lost in the last 15 minutes,
so a loss near the limit does not open and close an alert all day. When a slow
target stops answering, that is told as well. A grey band in the ping, resource
and traffic charts is a time when the dashboard itself was off: nothing was
measured, it is no outage (since 1.9.5).

The same from a shell, for several servers in a loop:

```sh
sudo smartdns-dashboard ping test --host 198.51.100.40      # changes nothing
sudo smartdns-dashboard ping set --slot 1 --host 198.51.100.40 --label "Tunnel exit" --ok-ms 80 --warn-ms 150
sudo smartdns-dashboard ping show
```

---

## 2. Install

To look at it first, without a server: `make demo` in a checkout on Linux or
WSL runs the real app against simulated traffic. See
[CONTRIBUTING.md](CONTRIBUTING.md#running-it-locally).

Runs on any systemd Linux with Python 3.10+: Ubuntu 22.04, Debian 12,
RHEL/Alma/Rocky 9 (with its `python3.11` package), Fedora, openSUSE, Arch. See
the table in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#step-0--prerequisites).

As root, on the server:

```bash
V=1.9.7
curl -fLO https://github.com/enazari7/dns_report/releases/download/v$V/install.py
curl -fLO https://github.com/enazari7/dns_report/releases/download/v$V/install.py.sha256
sha256sum -c install.py.sha256       # install.py: OK
python3 install.py                   # asks for a password
```

It ends with the answer to "is this server ready?" Step by step, with every
output, also for a pair, a clone, and updating all servers:
[docs/FLEET.md](docs/FLEET.md).

### From a git checkout

```bash
V=1.9.7
git clone --branch v$V https://github.com/enazari7/dns_report
cd dns_report
sudo bash deploy/install.sh
```

Without `--branch` you get `main`, which may hold changes that are not released
yet.

`deploy/install.sh` builds `install.py` from the checkout and runs it, so a git
install and a single-file install go through exactly the same steps and take
the same flags (`--yes`, `--name`, `--peer-host`, `--allow-ips`, …).

Or as a normal Python package, if you would rather manage the environment
yourself:

```bash
python3 -m venv /opt/smartdns-dashboard/venv
/opt/smartdns-dashboard/venv/bin/pip install .
/opt/smartdns-dashboard/venv/bin/smartdns-dashboard --help
```

### The single file

`install.py` is a **build artifact, not the source.** It is the repository
zipped, base64-encoded and pasted into a Python file, so that one text file can
be copied to a server whose only transfer method mangles binaries. base64 is an
encoding, not encryption or obfuscation - nothing is hidden, and you can prove
that:

```bash
sudo python3 install.py --extract-only    # unpacks the readable tree, installs nothing
```

It unpacks to `/opt/smartdns-dashboard` and replaces the program files that are
there.

Because it is generated, it is in `.gitignore`. Edit the repository, then
regenerate it:

```bash
python3 tools/build_installer.py     # rebuilds ./install.py from src/
python3 install.py --check-only      # verify the payload
```

Copy `install.py` to the server — that one file contains everything, and it is
built to survive an SFTP client in text mode. Then:

```bash
python3 install.py --check-only     # verify it arrived intact
sudo python3 install.py
```

All releases: [github.com](https://github.com/enazari7/dns_report/releases).

Either installer creates a virtualenv at `/opt/smartdns-dashboard/venv`, puts
the `smartdns-dashboard` command on the `PATH` (run it as root), writes
`/etc/smartdns-dashboard/config.ini` (mode 600), generates a `secret_key`, asks
for a label / peer / password, picks a port that is free and clear of the DNS
stack, installs the systemd unit, runs `doctor` and the read-only selftests,
starts the service, and says whether the server is ready. Re-running upgrades
the code and leaves the config alone. On a cloned VM add `--new-identity` and
`--listen` with its own address.

Non-interactive, e.g. for a provisioning script:

```bash
sudo python3 install.py --yes \
  --language fa \
  --password-file /root/.dash-pw \
  --listen 192.0.2.11 --allow-ips 192.0.2.0/24
```

The label is the host name, unless you give one with `--name`. A second server
is paired afterwards ([section 5](#5-two-servers-pairing-for-the-diff-and-apply-to-both));
without one, **Compare servers** works by pasting.

### Verify before trusting anything

```bash
smartdns-dashboard doctor --ready
smartdns-dashboard doctor
smartdns-dashboard selftest all --client-ip <a client IP>
```

They work from any directory and change nothing. `doctor --ready` is the one to
run first (since 1.9.7): 15 lines, each `ready`, `look at this` or `NOT READY`
with what to do. Its exit code is 0, 1 or 2 for those; `--json` is for scripts.
`doctor` has the details. It reports the listen port's safety, what
else is listening on the host, whether the DNS machinery still owns its ports,
which paths are readable or writable, which optional tools are missing, and
whether the dnsdist console key resolved, and every public address it found with
its source. It exits non-zero on anything fatal.

`selftest` runs each parser against the documented reference input first, then
against your real data, and prints what it got. If a parser is wrong, this is
where it shows up — and it names the one file to fix.

### What carried the traffic

```bash
smartdns-dashboard report            # last 14 days, top 30
smartdns-dashboard report --days 3 --all
```

Read-only, from the history database: games and vendors (a name-based
heuristic), hostnames by connections and by volume, which allow-list line
carries how much, your `@group` totals, and hostnames the current list no
longer matches. Connections are sniproxy TCP connections, not requests, and
client addresses change — this is diagnostics, not accounting.

---

## 3. Opening it — SSH tunnel (safest)

Leave `bind = 127.0.0.1` and tunnel from your laptop:

```bash
ssh -N -L 9443:127.0.0.1:9443 root@<server-1>
ssh -N -L 9444:127.0.0.1:9443 root@<server-2>
```

Then open `http://127.0.0.1:9443` and `http://127.0.0.1:9444` — both servers in
two tabs, nothing exposed, no firewall change.

Over an existing WireGuard interface instead, install with the tunnel address
and the tunnel's network: `--bind 10.8.0.1 --allow-ips 10.8.0.0/24`. Any device
already on the tunnel, phone included, reaches it directly.

---

## 4. Reaching it from outside

**The dashboard runs as root.** It writes `domains.txt`, runs the update script
and calls `systemctl restart`. Anyone who reaches it and gets past the login has
root on the box. An unusual port is not access control — scanners sweep the
whole range in hours.

### Port safety comes first

This dashboard is a guest on a machine whose job is answering DNS. It binds
**one** TCP port and never listens on 53/80/443. Three things look at or send
packets below that, all of them optional, and none opens a listener:

- the activity log, while it is on, reads the DNS answers this server sends
  with a packet socket and a kernel filter;
- the ping of Settings → Network quality, while a target is set, uses the
  kernel's ping socket, or a raw ICMP one where the kernel does not allow that;
- the port watcher, off unless enabled, runs `tcpdump` in capture mode.

Ports belonging to the DNS/proxy stack are **refused**, not warned about — at
config load and again before the server starts:

| Port | Owner |
|---|---|
| 22 | SSH — you would lock yourself out |
| 53, 853, 5353 | DNS / DoT / mDNS |
| 80, 443 | sniproxy's listeners |
| 5199 | dnsdist control socket |
| 8083 | dnsdist web/API (localhost-only by design) |
| 9100, 9153 | node_exporter, CoreDNS metrics |
| 67, 68, 123 | DHCP, NTP |

Ranges that are merely risky get a warning instead: the privileged range below
1024, `8000–8100` (game and CDN backends, including the CODM downloader on
8080/8085/8013), and common game/voice ranges.

The default is **9443**, deliberately far from all of it. Check any host with:

```bash
smartdns-dashboard doctor
```

which lists everything currently listening, confirms dnsdist still owns :53,
and suggests a free safe port if yours is taken.

### The four settings

Settings → Access in the dashboard, or on the command line:

| Setting | Command line | |
|---|---|---|
| **Listen on** | `--listen ADDR` | `127.0.0.1`: only this machine, through an SSH tunnel (the default). `0.0.0.0`: every address. Or one of this machine's addresses, e.g. the WireGuard one |
| **Port** | `--port N` | 9443 unless you say otherwise. Refused if the DNS stack owns it or something else listens there |
| **Allowed addresses** | `--allow-ips A,B` | Optional. Addresses or networks that may connect at all; everybody else is refused before the login page. Without it, everybody who reaches the port gets the login page. `127.0.0.1` is added to any list, so the SSH tunnel keeps working |
| **Trusted proxy** | `--trusted-proxy IP` | Optional. The address of your nginx server. It is believed when it says who the client is, so the allowed addresses, the login lockout and the audit log see the real client |

```bash
smartdns-dashboard reconfigure --listen 0.0.0.0 --port 9443
systemctl restart smartdns-dashboard

smartdns-dashboard reconfigure --listen 127.0.0.1     # back to the SSH tunnel
smartdns-dashboard reconfigure --allow-ips "" --trusted-proxy off
```

The installer takes the same options. `--expose 9443` is short for
`--listen 0.0.0.0 --port 9443`, and `--expose off` goes back.

**It is plain HTTP.** On anything but `127.0.0.1` the password then crosses the
network unencrypted, and the dashboard says so. Use it behind your own proxy or
on a private network. What does not change: the login, its lockout after
repeated failures, and the refused ports.

A new address, port or list of allowed addresses that is saved in the Settings
panel is on trial, and so is a new trusted proxy while there is a list of allowed
addresses: press **Keep** within 2 minutes, or the old settings come back by
themselves. So a typo cannot lock you out for good.

### The firewall (ufw)

With ufw on, a port that nobody opened stays closed, whatever the allowed
addresses say. So when ufw is active, the dashboard opens its own port for the
addresses that may connect, each time the access settings change (in the panel,
with `reconfigure`, or at a start, the one after the installer included):

```bash
ufw allow from 192.0.2.5 to any port 9443 proto tcp comment 'smartdns-dashboard'
```

- One rule for every allowed address or network except `127.0.0.1`, IPv4 and
  IPv6. Behind a trusted proxy only the proxy's address: the firewall sees the
  proxy, not the client.
- No allowed addresses and no trusted proxy: the port is **not** opened for
  everybody. The panel and `reconfigure` show the command to do it yourself
  (`ufw allow 9443/tcp`), which is then your rule.
- Listening on `127.0.0.1` only: the dashboard's rules are removed. Its rules
  for an old address or port are removed once the new ones are in place.
- A paired server's address always gets a rule for this port, also when nobody is
  on the allow-list or a proxy is trusted. Its comment is
  `smartdns-dashboard-peer`; it goes when you unpair (since 1.9.7).
- So do the addresses of API tokens, with the comment `smartdns-dashboard-token`:
  such a rule goes with the last token that names the address (since 1.10.1). One
  that 1.10.0 made has the plain comment, and stays while there is no allow-list.
- ufw takes the first rule that fits. If a rule of yours above the dashboard's
  refuses somebody who may connect, that is said, with the command, and the rule
  stays (since 1.9.7).
- Only rules with one of these three comments are ever added or removed.
  ufw is never turned on or off, its default policy is never changed, and every
  other rule stays, also one for the same port that you added yourself.
- ufw not installed or off: nothing is changed, and that is said. If iptables
  would still drop the port, the command to open it for the allowed addresses is
  shown; iptables is never changed. If firewalld or nftables decides here, that
  is said, but their rules are not read (since 1.9.7).
- The 2-minute revert puts the old rules back with the old settings. Every rule
  that is added or removed is in the audit log.

Settings → Access shows the dashboard's rules and the addresses it should open
at: this machine's address in the network, and the public one, which needs a
port forward (DNAT) on the router in front of it.

### Behind nginx on another server

The proxy provides HTTPS and the access control, and the DNS server needs no
certificate:

```bash
# on the DNS server; 192.0.2.20 is the address nginx connects from
smartdns-dashboard reconfigure --listen 0.0.0.0 --trusted-proxy 192.0.2.20
systemctl restart smartdns-dashboard
```

On the proxy, start from [`deploy/nginx.conf.example`](deploy/nginx.conf.example).
Two things in it must stay: `X-Forwarded-For`, or everybody is the proxy, and

```nginx
proxy_buffering off;   # the live feed is SSE, and must not be buffered
```

The port itself still answers everybody who reaches it. Let only the proxy
through in the firewall or the router. The allowed addresses cannot do that: for
whoever comes through the proxy they are compared with the real client.

`--trusted-proxy` takes addresses, not networks or `*`: whoever is trusted can
claim to be any client, and so get a fresh login lockout per guess.

### HTTPS without a proxy

Optional, with a certificate of your own or a self-signed one:

```bash
smartdns-dashboard reconfigure --tls /path/fullchain.pem,/path/key.pem
smartdns-dashboard make-cert --write-config     # self-signed; the browser warns once
smartdns-dashboard reconfigure --tls off
```

A browser that has seen a certificate it trusts insists on HTTPS for that
hostname for a year. After `--tls off` use the address, or another name.

### If it does not answer

`smartdns-dashboard status` shows the listen address, HTTP or HTTPS, and
whether a proxy is trusted; so does `/healthz` when it is asked from this
machine or with a session (anybody else is told only that it is up).

- **"forbidden"**: your address is not among the allowed ones. The page says
  which address the server saw. Behind NAT the
  router may be rewriting the source address (masquerade), so the dashboard sees
  the router. Fix the NAT rule rather than listing the router: that would admit
  everyone behind it.
- **Nothing at all**: on a MikroTik/DNAT topology the router has to let the port
  through: a `dstnat` rule to the server, and an `accept` in the forward chain
  above any `drop`. Give both a `src-address-list`, so that only you get in.

Then verify nothing else got opened. `8083` and `9100` must stay on loopback:

```bash
ss -tlnp | grep -E '9443|8083|9100|:53'
```

## 5. Two servers: pairing (for the diff and "Apply to both")

From 1.6.0 the two dashboards of a pair talk to each other through a small
signed API on the port they already use, instead of SSH as root
([SECURITY.md](SECURITY.md#the-two-servers-of-a-pair-the-peer-api)). Both
must listen on the local network (`--listen`), and both must run 1.6.0. If the
first server has ufw on, let the second one in before you start
([every step with its output](docs/FLEET.md#pair-two-servers)). Then, once:

1. On the first server, **Settings > The other server > Pair the two
   dashboards > Show a pairing secret**. It shows this server's address, port
   and a secret, once; the secret can be used for 15 minutes.
2. On the second server, the same box: enter that address, port and secret,
   and **Pair**. Both keep the pairing. Each puts the other on its allow-list
   (if it has one), and lets it in to the dashboard's port in ufw (if ufw is on).

From a shell it is the same:

```bash
smartdns-dashboard peer pair --show                    # on the first server
smartdns-dashboard peer pair --host 192.0.2.10 --port 9443 \
    --secret-file /root/pair-secret                    # on the second
smartdns-dashboard peer test
smartdns-dashboard peer unpair                         # on each, to undo it
```

Paired servers compare their two lists about once an hour, so a change made by
hand on one of them shows as a problem (since 1.9.6).

Since 1.19.0 the two can also have the same **settings**: groups, accounts, decisions, game
tests, Telegram, the user system and limits, each if you tick it in **Same on both servers**.
Since 1.20.0 either dashboard can show **both servers in one view**: Overview, Traffic, Logs and
Problems, with the numbers of the two put together. The other server is asked at the moment somebody looks.
The domain list never goes over by itself: **Domains** says when the two differ and has a
button for it. The older dashboard of the two can be updated from the newer one.
All of it is in [docs/FLEET.md](docs/FLEET.md#the-same-settings-on-both).

The settings panel says whether a pair talks through the signed API or still
over SSH. Once both are paired, the SSH key below can go:
[SECURITY.md](SECURITY.md#removing-the-ssh-key-once-both-are-paired).

### Without pairing: an SSH key

Up to 1.5, and while only one of the two runs 1.6.0, the dashboard reaches
the other server over SSH. The two-server diff falls back to paste mode until
key auth exists between the boxes. On the first server:

```bash
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519_smartdns \
  -C "smartdns-dashboard"
ssh-copy-id -i /root/.ssh/id_ed25519_smartdns.pub root@<other-server>

# must succeed with no prompt
ssh -i /root/.ssh/id_ed25519_smartdns -o BatchMode=yes \
    root@<other-server> 'head -3 /etc/smartdns/domains.txt'
```

Mirror it on the second server, then in both configs:

```ini
[peer]
enabled = true
host = <other-server>
ssh_key = /root/.ssh/id_ed25519_smartdns
```

The address can also be entered in the **Settings** panel, which tests the
connection too. Over it the dashboard reads the other server's `domains.txt` and
the version of its dashboard, and writes the list only when you press "Apply to
both servers". `BatchMode=yes` keeps it from hanging on a password prompt.

Paste mode needs nothing: run `cat /etc/smartdns/domains.txt` on the other box
and paste the output into the panel.

---

## 6. Moving it, cloning it, changing addresses

Nothing is hard-coded. Three values could in principle tie an install to one
machine, and all three are discovered:

| Value | How it is resolved when set to `auto` |
|---|---|
| `name` | the system hostname |
| `local_ip` | the first address in `SMARTDNS_BIND_IPS` (`smartdns.env`), else the first global IPv4 on an interface |
| `public_ip` — the address listed domains are spoofed to | see below |

That last one matters. On a MikroTik/DNAT topology the public address lives on
the router, not on the server, so usually no interface carries it. It is looked
up in this order, and the first usable answer wins:

1. `[server] public_ip`, if it is not `auto`;
2. `SMARTDNS_PUBLIC_IP` in `/etc/smartdns/smartdns.env` (another name:
   `[server] public_ip_var`);
3. the spoof target in the generated `dnsdist.conf`;
4. a public address on one of this machine's interfaces.

`check`, `doctor` and the Overview show the address and where it came from.
`doctor` lists every candidate:

```
=== this server's addresses ===
  ok             public IP 203.0.113.50   [smartdns.env (SMARTDNS_PUBLIC_IP)]
  ok             local address 10.0.0.5
  candidates, most trusted first:
    -> 203.0.113.50     smartdns.env (SMARTDNS_PUBLIC_IP)
       198.51.100.10    /etc/dnsdist/dnsdist.conf (spoof)
       10.0.0.5         interface   (private: not reachable from outside)
  warning        dnsdist.conf sends clients to 198.51.100.10, but
                 SMARTDNS_PUBLIC_IP is 203.0.113.50. [...]
```

**Take that warning seriously.** The dashboard shows the right address, but
dnsdist itself may still be sending clients to another server. The dashboard
never edits `dnsdist.conf`: regenerate it and restart dnsdist.

### After cloning

```bash
smartdns-dashboard doctor                          # which address, from where
smartdns-dashboard reconfigure --new-identity --name auto --listen 192.0.2.13
smartdns-dashboard doctor --ready
```

A clone carries its source's session key, password and history.
`--new-identity` replaces the first two, **deletes the history** and the
original's activity log and logs account, removes the pairing, turns the
original's other server off, restarts the service and keeps everything else.
`--listen` is the clone's own address; without it you are asked, if the one in
the config is not this machine's. The dashboard warns when a server looks like
a clone, and never acts on it by itself. Details:
[docs/CLONING.md](docs/CLONING.md). Checking and updating many servers:
[docs/FLEET.md](docs/FLEET.md).

`--name auto --public-ip auto --local-ip auto` and `--accept-identity` are
buttons in the **Settings** panel as well. `--new-identity` is not, because it
deletes the history and changes the password.

`reconfigure` backs up the config first, writes only the keys you name,
re-validates the result, and restores the backup automatically if the result
does not load. Other options: `--bind`, `--port`, `--behind-proxy`,
`--forwarded-allow-ips`, `--root-path`, `--exposed`, `--language`,
`--password-file`. Run `reconfigure --help` for the full list.

### Adapting to a different layout

Every path lives in `[paths]`. A deployment with different filenames — a
different sniproxy log location, a different generator script — needs no code
change, only that section. The dashboard also runs happily with `[peer]
enabled = false` as a single-server tool.

---

## 7. The workflow this replaces

A user reports a game does not work.

1. Open **Investigate → A client, live**, type the client IP, press Watch.
2. One column is what sniproxy routed. The other is what went upstream — the
   unproxied names, with a first-seen time each.
3. Have them reproduce the failure. Watch which names appear at that moment.
4. **Decide which of those genuinely need proxying. This stays manual.** Most
   do not. Adding domains speculatively is what broke Clash of Clans, the CODM
   downloader, and CODM voice chat during development.
5. If one qualifies, click *add…* next to it. Review the guards, type the
   domain to confirm, apply. The dashboard backs up, writes, regenerates and
   **restarts** — never one without the other.
6. With two servers, use **Apply to both**, or check **Domains → Compare
   servers** afterwards.
7. Re-test on the device.

### Step 4 is the whole job

Click **Test first** before **Preview change**. The probe answers, from this
server:

- does a TLS handshake complete with that name as the SNI on 443? That is
  exactly the mechanism sniproxy routes on, so a completed handshake is proof it
  can;
- does HTTP on 80 answer a Host header? The other thing it can route on;
- is the host reachable directly right now? If it is, adding it may be a
  regression rather than a fix;
- are 8080/8085/8013 open? That is the Tencent GCloud downloader signature —
  proxying the domain will make the game open and never download.

It never adds anything. It makes the answer to the questions below evidence
instead of memory.

Before adding anything, ask:

- **Is it TLS or HTTP?** sniproxy routes on the SNI or the Host header. A raw
  binary protocol has neither, so proxying it makes the connection hang. The
  CODM downloader is exactly this: Tencent GCloud on TCP 8080/8085/8013. The
  game opens and never downloads.
- **Is it UDP?** sniproxy is TCP-only. Proxying `*.west-gvoice.codmwest.com`
  killed voice chat entirely.
- **Does it already work directly?** Then adding it is a regression, not a fix.
- **Is it a root or an FQDN?** A root captures every subdomain, now and in
  future, including services you have not seen yet. There is no exclude
  syntax. Prefer the exact FQDN you saw failing.

**Tools → Blocked ports** answers the first question directly: unanswered SYNs
to a non-80/443 port mean the traffic never reaches sniproxy at all, so no
allow-list entry can help.

If something breaks after an addition, use *Disable…* in **Domains → Domain
list** (comments the line out, regenerates, restarts) or restore a backup. Faster than
deleting the line and safer than editing by hand. If a whole game got worse,
put its hostnames in a group and switch the group off in one change.

With two servers, **Apply to both** does the change on the peer and here in one
action. The peer goes first on purpose: if it fails, this server is left
untouched and the pair stays matched rather than diverging — which is the state
this feature exists to prevent. Since 1.19.0 this server follows only when DNS has
answered on the peer again and three minutes have passed: never both at once. The peer replaces its file only once the whole
new list has arrived, and puts the old one back if its update script fails. It
refuses outright if the two files already differ, comments and groups included.
The button stays off until a test shows that the peer can be reached and runs
version 1.6.0 or newer through the signed API (1.3.3 or newer over SSH, for a
pair that is not paired yet). Through the API the peer also puts its old list
back if one of its restarts fails, so the two stay the same.

---

## 8. Guards on the write path

Nothing is written without all of these:

- **Already covered** → refused outright, naming the suffix that covers it.
  A suffix matches every subdomain, so the line would change nothing.
- **Bare root** → loud warning, listing the subdomains already observed under
  it (from both the proxy log and the dnsdist ring), or saying plainly that
  none have been observed and you cannot see what you are about to capture.
- **Subsumes existing entries** → lists which ones become redundant.
- **Backup first** → timestamped copy in `/root/smartdns-backups/` before any
  write. If the write or the update script fails, the backup is restored
  automatically.
- **Diff preview** → the exact unified diff of the change, and what gets
  written is byte-for-byte what you reviewed.
- **Typed confirmation** → you must type the domain itself (or
  `remove-duplicates` for that action), not click OK.
- **File changed since preview** → refused; re-run the preview.
- **Single-use, 5-minute plan token** → a stale browser tab cannot replay a
  write, and a token works only for the kind of change it was made for. One change at a time, enforced by a lock.
- **Restart is mandatory** → the update script and `systemctl restart` run as
  one unit. There is no path that regenerates without restarting. Only a change that
  leaves exactly the same names active, in the same order (a comment, a name moved to
  another group), is written without either; the server decides that from the two
  files, and the preview says so.

Restoring a backup goes through the same steps, with the backup's name typed.

Candidates are presented with evidence. Nothing is ever added automatically.

---

## 9. Configuration notes

`/etc/smartdns-dashboard/config.ini`, mode 600. After editing:
`systemctl restart smartdns-dashboard`.

A comment has to be on a line of its own. `port = 9450 ; test` is not 9450 with
a comment: everything after `=` is the value. A number, a `true`/`false` or an
allowed address that is not one stops the start, with the line named
(`smartdns-dashboard check` says the same); nothing falls back to a default
without a word. Text values (a name, a URL) are taken as they are.

Another file is used if a command is given `--config F` (before the command:
`smartdns-dashboard --config F check`), else if the environment variable
`SMARTDNS_DASH_CONFIG` names one. The systemd unit sets that variable to the
default path; a command typed in a shell does not see it. The installer always
uses the default path.

Poll intervals default to conservative values because these are often modest
VMs carrying live traffic:

```ini
[poll]
# log tail - incremental, never re-reads the file
log_ms = 1000
# only polls while a client is selected
grepq_ms = 5000
status_ms = 15000
```

`grepq` only runs while a client is watched in **Investigate → A client,
live**, and
`grepq_limit` bounds how much of the ring it scans. Log tailing is incremental
and rotation-aware (inode tracking, plus truncation-in-place), so logrotate
causes neither a re-read nor a silent stall.

The dnsdist console key is read from `smartdns.env` on every use, not cached,
so rotating it does not need a dashboard restart. It is never echoed into an
error message or a log line.

---

## 10. Troubleshooting

**Login succeeds then bounces back to the login page.** The cookie is being
dropped. A proxy that serves plain HTTP has to say so with `X-Forwarded-Proto`;
without that header the dashboard takes it for HTTPS and marks the cookie
`Secure`, which a browser keeps from plain HTTP.

**Live feed updates in clumps, or not at all, behind a proxy.** Something on
the way buffers it. The feed is SSE; the dashboard sends `X-Accel-Buffering: no`
with it, which turns nginx's buffering off for the feed unless the header is
dropped (`proxy_ignore_headers`). Other proxies do not know that header: turn
buffering off there (`proxy_buffering off;` in an nginx-style config).

**Everyone gets locked out of login at once behind a proxy.** `behind_proxy` is
false, so every request looks like it comes from the proxy and they share one
rate-limit bucket.

**"dnsdist console" chip is red.** Run `smartdns-dashboard check` — it reports
whether the key is readable. Usually `smartdns.env` is unreadable or `key_var`
does not match the variable name in the file.

**"dnsdist is running and its console answers, but a DNS query got no answer."**
Every status poll sends dnsdist one query from this server. If clients are fine,
dnsdist's ACL does not include the server's own address: add it, or set
`[dnsdist] dns_check = off`.

**"... restarted N times in the last hour."** Open **Log before the last stop**
next to the service in the Overview. The lines before "Stopping" usually show the
timer, cron job or login that asked for it. Set the limit with
`[alerts] restarts_per_hour`; 0 switches the warning off.

**The public address is unknown or wrong.** Run `smartdns-dashboard doctor`: it
lists every address it found and the file each came from. Normally the fix is
`SMARTDNS_PUBLIC_IP` in `smartdns.env`. While it is unknown, everything works
except confirming a spoofed answer in **Investigate → A name**.

**Unproxied panel is empty but the client is clearly active.** The ring buffer
window may be shorter than the gap since the last query. Reproduce the failure
while watching, or raise `grepq_limit`.

**Client has working DNS but nothing appears in the proxy feed.** On a MikroTik
setup, check that its IP is in the `Permited` address-list. Port 53 is open to
all, but the DNAT for 80/443 is gated on that list — so DNS resolves and spoofs
correctly while every proxy connection silently fails. **Investigate → A
client, live** raises this hint automatically when it sees DNS activity with no proxied connections.

**A name matches a suffix but `dig` does not return the expected address.**
Either the running config is stale (check the banner), or you queried a
resolver that is not this server. **Investigate → A name** flags both cases.

**Byte direction looks wrong.** `tx` is origin→client and `rx` is
client→origin, and this was misread once during debugging. If `ss -ti` proves
otherwise, flip `TX_IS_FROM_ORIGIN` at the top of
`smartdns_dash/sources/sniproxy_log.py`. The UI labels derive from it.

**A parser returns nothing.** Run the matching selftest. It prints the
reference case first, so you can see immediately whether the format itself
differs on your build:

```bash
smartdns-dashboard selftest logs
smartdns-dashboard selftest dnsdist --client-ip <client>
smartdns-dashboard selftest domains
smartdns-dashboard selftest status
smartdns-dashboard selftest peer
smartdns-dashboard selftest portwatch --client-ip <client> --seconds 20
```

**Service refuses to start with "port ... belongs to ...".** That port is owned
by the DNS/proxy stack. Run `doctor` for a suggested free port, then
`reconfigure --port <n>` and restart.

**403 forbidden on every request, even the login page.** `allow_ips` is set and
your source address is not in it. The page says what the server sees — behind a
proxy that is not trusted (`--trusted-proxy`) it sees the proxy, not you.

**Traffic panel is empty.** Either `[history] enabled = false`, or nothing has
been logged since the dashboard first started: the chart begins then. After a
later restart the proxy's logs are read on from where the dashboard stopped, up
to 24 hours back, so the connections of that time are added a little later.

**Events badge never clears.** Events close themselves when the condition
clears, so a stuck one means the condition is still true. See **History →
Problems** for what it actually says.

**Probe says NOT PROXYABLE for a host that clearly works.** The probe resolves
through `[probe] resolver`, which must not be this server: the local resolver
returns the spoof address for a listed name, and the probe would end up testing
the proxy against itself.

**`/metrics` returns 403.** It needs the token from `[metrics] token`, as
`?token=...` or an `Authorization: Bearer ...` header. With no token set it
refuses every request. A scraper cannot log in,
so the token is the access control.

**Service logs:** `journalctl -u smartdns-dashboard -f`

---

## 11. Repository layout

```
smartdns-dashboard/
├── pyproject.toml              packaging; `smartdns-dashboard` console script
├── README.md  CHANGELOG.md  CONTRIBUTING.md  LICENSE
├── Makefile                    dev / test / lint / installer shortcuts
├── config.example.ini          every option, commented
├── requirements.txt            pinned set for the deployed venv
├── .github/
│   ├── workflows/ci.yml        tests on 3.10 and 3.12, lint, frontend, installer sandbox
│   └── scripts/check-i18n.mjs  fails the build on a missing translation
├── deploy/
│   ├── smartdns-dashboard.service
│   ├── install.sh              install from a git checkout
│   └── nginx.conf.example      only if you have a proxy to put in front
├── tools/
│   ├── build_installer.py      builds the single-file install.py
│   ├── installer_template.py
│   └── check_tag.py            a release's tag is the version in the code
├── tests/                      the pytest suite, offline
│   ├── conftest.py             a throwaway deployment per test
│   ├── test_parsers.py         reference inputs for every text format
│   ├── test_guards.py          the write path, one test per guard
│   ├── test_whole_list.py      the list is the old one or the new one, whenever
│   │                           a write is cut off
│   ├── test_core_paths.py      apply, both servers, restore: what is refused
│   ├── test_restore_plan.py    restoring a backup through a preview
│   ├── test_app.py             HTTP surface, auth, CSRF, i18n
│   ├── test_routes.py          every changing route: its CSRF token and its role
│   ├── test_sessions.py        signing in and out, and the sign-in limit
│   ├── test_viewer_view.py     what a viewer is shown
│   ├── test_reads.py           the same answers from the shared reading functions
│   ├── test_odd_input.py       input that no page sends: 400, not 500
│   ├── test_process_calls.py   how many processes a page load starts
│   ├── test_config_and_ports.py  port safety, proxy handling, allow-list
│   ├── test_store_and_alerts.py  history, retention, rules, notifiers
│   ├── test_overview.py        the first screen, and what a page may load
│   ├── test_features.py        roles, groups, charts, probe, metrics, triage
│   ├── test_probe_decide.py    probe verdicts from canned measurements
│   ├── test_report.py          the `report` command
│   ├── test_ready.py           `doctor --ready`: every row, and that it only reads
│   ├── test_demo.py            the demo feeds the app and cleans up
│   ├── test_expose.py          outside access: every refusal, on and off
│   ├── test_firewall.py        the dashboard's own ufw rules
│   ├── test_identity.py        public address, clones, the fleet line
│   ├── test_services.py        service states, restarts, the DNS check
│   ├── test_mirror.py          one change on both servers, duplicate names
│   ├── test_peer_api.py        the signed API of a pair, and pairing
│   ├── pair.py                 two whole dashboards in one test, paired
│   ├── test_same.py            the same settings on both: both ways, both at once,
│   │                           deleted, off for a week, clocks, backups, the last admin
│   ├── test_same_random.py     the same with random changes, cut lines and restarts
│   ├── test_sealed.py          what goes between them cannot be read on the line
│   ├── twins.py                a pair with traffic, and one server that saw all of it
│   ├── test_both.py            both servers in one view: what it shows is what the
│   │                           two show alone, added up
│   ├── test_both_live.py       the same for the first page, Live, problems and tests
│   ├── test_both_line.py       the other one slow, gone, older or cut off; every role
│   │                           on both sides; clocks; nothing readable on the line
│   ├── test_both_wrong.py      wrong answers, answers without end, a thousand questions,
│   │                           files that end early: what two readers found
│   ├── test_today.py           the day is counted once, and then only what is new
│   ├── test_turns.py           the two servers never restart DNS at the same time
│   ├── test_peerupdate.py      updating the other dashboard, and its refusals
│   ├── test_settings.py        the Settings panel, the trial and the way back
│   ├── test_update.py          updating, and coming back from a bad release
│   ├── test_users.py           users and roles, and what ends their sessions
│   ├── test_api_v1.py          the API for other systems: tokens, limits, and
│   │                           every answer against the OpenAPI document
│   ├── test_references.py      comparing with a server that is not the pair
│   ├── test_webhooks.py        the signed webhook: order, retries, heartbeat,
│   │                           and where it may not go
│   ├── test_telegram.py        alerts by Telegram, against a made-up one: grades,
│   │                           rules, words, topics, outages, no double
│   ├── test_telegram_settings.py  its card and commands, and that the token is
│   │                           nowhere
│   ├── test_wayout.py          is the tunnel down, or only a target?
│   ├── test_redgames.py        a red game as an event
│   ├── test_neighbour.py       the server beside this one, and two dashboards
│   │                           with one, both or no way out
│   ├── test_names.py           user names beside addresses: the right one at each
│   │                           second, the fetching, and who may see them
│   ├── test_users_first.py     users instead of addresses: lists that count them,
│   │                           the log by user, and the same sums as by address
│   ├── test_first_page.py      the first page: the numbers, the games, what
│   │                           fails and what is hidden, and "only this user?"
│   ├── test_usage.py           DNS queries of each user, against a count by hand
│   ├── test_unusual.py         what is unusual use, and that a game's start is not
│   ├── test_groupuse.py        what each group uses, and what kind it is
│   ├── test_groupinfo.py       what admins say of the groups: kinds, names,
│   │                           play or download, export and import
│   ├── test_gametests.py       the tests of the games: each step that can fail,
│   │                           and that they leave no trace in the traffic
│   ├── test_missing.py         names that may be missing from the list
│   ├── test_support.py         the role support: what it sees, and that it
│   │                           changes nothing
│   ├── test_problems.py        planned work, notes, the hour before a problem,
│   │                           and what is said before something ends
│   ├── test_failed_restart.py  a restart that fails with a new list: the
│   │                           same end, however the change came
│   ├── test_activate.py       "Activate again": offered only when a service
│   │                          needs it, and only that one restarted, once
│   ├── test_old_config.py     since when a service runs an old config, and which
│   │                          restarts are somebody's work on the list
│   ├── test_rename_group.py   another name for a group, and two made one
│   ├── test_undo.py           the last change taken back, on one server or both
│   ├── test_suggest.py        suggested groups, and what gets none
│   ├── test_move_names.py     names moved between groups, and writes that
│   │                          restart nothing
│   ├── test_domain_groups.py   the list in its groups, a name put into one,
│   │                           exports, and backups by hand
│   ├── test_health.py          the health checks, their schedule and alert rules
│   ├── test_state_poll.py      the status poll when a part of it fails, after a
│   │                           restart, and with a wrong clock
│   ├── test_resources.py       what is used: reading it, keeping a week of it
│   ├── test_live.py            what open pages are sent
│   ├── test_ping.py            the ping monitor: numbers, verdicts, settings
│   ├── test_activity.py        the activity log: recording, keeping, searching
│   ├── test_read_on.py         a restart neither loses nor doubles a connection
│   ├── test_recorded.py        what the log says it did not record, and cards
│   │                           that go, come back or change
│   ├── test_docs.py            examples, commands and routes in the docs are real
│   ├── test_installer.py       install.py integrity and non-interactive flags
│   ├── frontend.test.mjs       the page's scripts, with a pretend page (node)
│   ├── dom.mjs                 the small document that pretend page is made of
│   ├── installer_sandbox.sh    the real installer, as root, in a throwaway box
│   ├── peer_sandbox.sh         two real installs, paired, one change on both
│   └── capture_sandbox.sh      the activity log's capture opened for real
└── src/smartdns_dash/          the program: `app.py` has the routes, `sources/`
                                one module per external text format, `static/`
                                and `templates/` the page
```

What each module does is in the
[module map of ARCHITECTURE.md](docs/ARCHITECTURE.md#2-module-map).

Each module under `sources/` has a `selftest()` that runs against the
documented reference input and then against live data. When something parses
wrong, that is the one file to change.

### Development

```bash
make dev        # venv + editable install with dev extras
make demo       # run locally against a simulated server, no root needed
make test       # pytest
make lint       # ruff + JS syntax + translation catalog completeness
make installer  # build and verify install.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md). The short version: guards on the write
path may be added but never removed, and the dashboard must never be able to
take a port the resolver needs.
