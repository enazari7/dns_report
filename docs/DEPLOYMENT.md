# Deployment — step by step

From a bare server to a working dashboard, in order, with the check that proves
each step worked. The README covers the same ground more briefly; this is the
runbook. Only the commands, for one new server, a pair, a clone, or an update of
all servers: [FLEET.md](FLEET.md).

**The dashboard runs as root.** It writes `domains.txt`, runs the update script
and calls `systemctl restart`. Anyone who reaches it and passes the login has
root on the box. Steps 5 and 6 are not optional decoration.

---

## Step 0 — Prerequisites

### Where it runs

Any Linux with **systemd** and **Python 3.10+**. Nothing about a particular
server is baked in, so the same checkout installs unchanged on any of them.

| Distribution | Default python3 | Notes |
|---|---|---|
| Ubuntu 22.04, 24.04 | 3.10, 3.12 | works as is; the venv package is installed automatically |
| Debian 12 | 3.11 | works as is |
| Debian 11, Ubuntu 20.04 | 3.9, 3.8 | their repositories have no newer Python: upgrade the system to Debian 12 or Ubuntu 22.04, or newer |
| RHEL / Alma / Rocky 9 | 3.9 | `dnf install python3.11` — the installer finds it |
| Fedora 38+ | 3.11+ | works as is |
| openSUSE Leap 15.5+ | 3.6 | `zypper install python311` |
| Arch | current | works as is |

`deploy/install.sh` picks the newest `python3.X` ≥ 3.10 on `PATH` by itself, so
where a newer Python is a package you install that and re-run. With the single
file, name it: `python3.11 install.py`.

What it **observes** is a dnsdist + sniproxy deployment. On a box without
those, it installs and starts, `doctor` reports what is missing, and the panels
that depend on them explain why they are empty.

### On the target server

| Need | Why | Check |
|---|---|---|
| Ubuntu 22.04+ (or any systemd distro) | `systemctl`, `/proc` | `systemctl --version` |
| Python 3.10+ | the app | `python3 -V` |
| `python3.X-venv` | `ensurepip`; the installer adds it if missing | `python3 -m venv /tmp/t && rm -rf /tmp/t` |
| `dnsdist` with a control socket | the main data source | `dnsdist --version` |
| `sniproxy` writing access logs | the live feed | `ls /var/log/sniproxy/` |
| `dnsutils` (optional) | Investigate → A name | `dig -v` |
| `tcpdump` (optional) | Tools → Blocked ports | `tcpdump --version` |
| Outbound HTTPS to pypi.org and files.pythonhosted.org | installing dependencies | `curl -sI https://pypi.org \| head -1` |

The dashboard needs `/etc/smartdns/smartdns.env` to contain the dnsdist console
key, and that key to work:

```bash
. /etc/smartdns/smartdns.env
dnsdist -c 127.0.0.1:5199 -C <(printf 'setKey("%s")\n' "$SMARTDNS_DNSDIST_KEY") -e 'showServers()'
```

If that fails, fix it first — half the panels depend on it. The key goes in
through `-C` and a pipe, as the dashboard does it, and not with `-k`: an
argument is visible to every user in the process list.

---

## Step 1 — Get the code onto the server

### Option A — the release's install.py (one file, no git)

```bash
V=1.9.7
cd /root
curl -fLO https://github.com/enazari7/dns_report/releases/download/v$V/install.py
curl -fLO https://github.com/enazari7/dns_report/releases/download/v$V/install.py.sha256
sha256sum -c install.py.sha256       # install.py: OK
```

A server without github.com: do this elsewhere and copy `install.py` to the
server by any means — it is designed to survive an SFTP client in text mode,
which corrupts archives. Then verify it arrived intact **before** running it:

```bash
python3 install.py --check-only      # as root also: does it take the config.ini here
```

> `install.py` is a build artifact: the repo zipped, base64-encoded and
> substituted into a template. base64 is an encoding, not obfuscation —
> `sudo python3 install.py --extract-only` unpacks the readable tree to
> `/opt/smartdns-dashboard`, over the program files that are there, and installs
> nothing. `install.py` is in `.gitignore`; every release has a fresh one, with
> its checksum. To build it from a checkout: `python3 tools/build_installer.py`.

### Option B — git

Name the release. Without `--branch` you get `main`, which may hold changes that
are not released yet.

```bash
V=1.9.7
cd /root
git clone --branch v$V https://github.com/enazari7/dns_report
cd dns_report
```

git says that this is a "detached HEAD": that is right for a release.

---

## Step 2 — Install

```bash
sudo python3 install.py            # from the single file
# or
sudo bash deploy/install.sh        # from a git checkout
```

Either one:

1. checks prerequisites and the room on the disk, and reports what is missing;
2. creates a virtualenv at `/opt/smartdns-dashboard/venv`;
3. installs the dependencies from `requirements.txt` and the app into it, and
   links `/usr/local/bin/smartdns-dashboard`;
4. writes `/etc/smartdns-dashboard/config.ini`, mode 600, with a generated
   `secret_key`;
5. asks for the dashboard password, 8 to 1024 characters (and a label, and the
   peer, if interactive);
6. **picks a port that is free and clear of the DNS stack**;
7. creates `/root/smartdns-backups` and `/var/lib/smartdns-dashboard`, both 700;
8. installs the systemd unit;
9. runs `doctor` and the read-only selftests;
10. enables and starts the service;
11. asks `doctor --ready` whether the server is ready, and prints the answer
    (since 1.9.7).

Re-running upgrades the code and leaves the config alone.

- **A slow network.** Fetching the Python packages is tried three times, with a
  pause in between. If it still fails, the installer says which version runs
  now: none on a new server, else the one from before.
- **apt.** If the venv package is missing it is installed with apt. apt is told to
  restart no service for it, so dnsdist and unbound run on. If apt fails, its
  own reason is shown.
- **The label** is `auto`, the host name, unless you give one with `--name`.

- `--no-start` does all of it except step 10: the service is neither enabled
  nor started.
- `--force-config` writes a new config even though there is one; the old one
  is kept as `config.ini.<time>.bak`. The new one is made from the options and
  the defaults alone: a new password, a new `secret_key` (everyone is logged
  out), the port chosen again unless `--port` is given.
- `python3 install.py --help` lists every option.

Non-interactive, for a provisioning script:

```bash
sudo python3 install.py --yes \
  --language fa \
  --password-file /root/.dash-pw \
  --viewer-password-file /root/.dash-viewer-pw \
  --allow-ips 10.8.0.0/24
```

**Check:** the installer ends with `READY`, or with what to do. And:

```bash
systemctl is-active smartdns-dashboard      # active
journalctl -u smartdns-dashboard -n 20
```

---

## Step 3 — Verify the environment, then the data

`doctor --ready` is the short answer (since 1.9.7): 15 lines, each `ready`,
`look at this` or `NOT READY`, with what to do. It asks the running service, DNS,
the firewall, the disk, the clock and the other server, takes at most 10 seconds
and changes nothing.

```bash
smartdns-dashboard doctor --ready           # --json for a script
```

Its exit code: 0 ready, 1 only things to look at, 2 something is not ready.

`doctor` is the long one, with the same 15 lines at its end. Its exit code is
about its own checks: non-zero on anything fatal.

```bash
smartdns-dashboard doctor
```

It reports the listen port's safety, everything else listening on the host,
whether dnsdist holds `:53` for clients (a resolver that listens on loopback
only does not count, and a `heavy-only` server needs none), which paths are readable or
writable, which optional tools are missing, and whether the console key and
spoof target resolved.

Then the parsers, against your real data:

```bash
smartdns-dashboard selftest all --client-ip <an active client>
```

Each one prints the documented reference sample first. If the reference passes
and live data does not, the format on your build differs — see
[DATA-FORMATS.md](DATA-FORMATS.md), which names the single file to change.

**Do not skip this.** Every panel is a parser over someone else's text format.

---

## Step 4 — Open it over an SSH tunnel

The safest access path, and the one to confirm it works with before exposing
anything.

```bash
# from your laptop
ssh -N -L 9443:127.0.0.1:9443 root@<server>
```

Then `http://127.0.0.1:9443`. The terminal stays silent — that is normal.

Two servers, two tunnels, two tabs:

```bash
ssh -N -L 9443:127.0.0.1:9443 root@<server-1>
ssh -N -L 9444:127.0.0.1:9443 root@<server-2>
```

**Check:** the strip at the top says the server is healthy, the sidebar shows
the correct spoof address, and there is no stale-config banner.

---

## Step 5 — Decide how it is reached, and lock that down

Pick exactly one of these.

### 5a — SSH tunnel only (default, safest)

Nothing to do. `bind = 127.0.0.1`, no port exposed.

### 5b — A private address

```bash
sudo python3 install.py --listen 10.8.0.1
# or on a server that already has it
smartdns-dashboard reconfigure --listen 10.8.0.1 && systemctl restart smartdns-dashboard
```

`--listen` is an address of this machine, such as the WireGuard one. Any device
on the tunnel reaches the dashboard, phone included, with no port open to the
internet. `--allow-ips 10.8.0.0/24` limits it further, if you want.

### 5c — Behind nginx on another server

The proxy provides HTTPS and decides who gets in.

```bash
# on the DNS server; 192.0.2.20 is the address nginx connects from
smartdns-dashboard reconfigure --listen 0.0.0.0 --port 9443 --trusted-proxy 192.0.2.20
systemctl restart smartdns-dashboard
```

1. On the proxy, adapt [`../deploy/nginx.conf.example`](../deploy/nginx.conf.example).
   `proxy_buffering off` and `X-Forwarded-For` must stay.
2. In the firewall or router, let only the proxy reach port 9443 of this server.
3. Check that the dashboard sees you and not the proxy: Settings → Access says
   which address you are connected from.

### 5d — Directly, on every address

```bash
sudo bash deploy/install.sh --expose 9443
# or on a server that already has it
smartdns-dashboard reconfigure --listen 0.0.0.0 --port 9443
systemctl restart smartdns-dashboard
```

This is plain HTTP, so the password crosses the network unencrypted. Use it on a
private network, or add a certificate (`--tls CERT,KEY`). `--allow-ips A,B` limits
who may connect at all.

The **Settings** panel does the same for the address, port, allowed addresses and
trusted proxy, without a restart by hand; a certificate is set on the command
line only (`reconfigure --tls`, or `make-cert --write-config`). A new address,
port or allow-list goes back after 2 minutes unless you press Keep. Back to the
SSH tunnel: `reconfigure --listen 127.0.0.1`, then restart.

Every option and refusal is in
[README section 4](../README.md#4-reaching-it-from-outside), also what a router
in front needs.

Check from outside, and on the server that nothing else got opened:

```bash
curl -s http://<address>:9443/healthz
ss -tlnp | grep -E '9443|8083|9100|:53'
```

---

## Step 6 — Apply the config and confirm

```bash
systemctl restart smartdns-dashboard
smartdns-dashboard check
```

`check` prints the effective configuration and any non-fatal warnings. Read the
warnings; they are the things that will bite later.

---

## Step 7 — The second server

Repeat steps 1–6. Identity is auto-detected, so the same installer works
unchanged — see [CLONING.md](CLONING.md) if you are copying a VM image rather
than installing fresh.

### Pairing the two (1.6.0 and newer)

Once both run 1.6.0, pair them instead of setting up SSH: on one server
**Settings > Other systems > The other server > Show a pairing secret**, on the other enter
its address, port and secret and **Pair** (or `smartdns-dashboard peer pair`,
see the README, section 5). The key below is then not needed; how to remove it
is in [SECURITY.md](../SECURITY.md#removing-the-ssh-key-once-both-are-paired).

### Key auth between the pair (without pairing)

Needed for the two-server diff and for **Apply to both** while the two are not
paired. Until it exists, the diff falls back to paste mode.

On server 1:

```bash
ssh-keygen -t ed25519 -N '' -f /root/.ssh/id_ed25519_smartdns -C smartdns-dashboard
ssh-copy-id -i /root/.ssh/id_ed25519_smartdns.pub root@<server-2>

# must succeed with no prompt
ssh -i /root/.ssh/id_ed25519_smartdns -o BatchMode=yes \
    root@<server-2> 'head -3 /etc/smartdns/domains.txt'
```

Mirror it on server 2, then in both configs:

```ini
[peer]
enabled = true
host = <the other server>
ssh_key = /root/.ssh/id_ed25519_smartdns
```

Or enter the address under "The other server" in the **Settings** panel, which
also has a button to test the connection. The key is set in the config only.

**Apply to both** needs version 1.3.3 or newer on the other server.

**Check:** Domains → Compare servers says the two lists are identical.

---

## Step 8 — Optional features

All off or conservative by default. Turn on what you want, then restart. A
comment needs a line of its own: after a value it becomes part of the value.

```ini
[auth]
; More users, with the role admin, support, viewer or logs, are added in the panel
; (Settings → Users and API) or with `smartdns-dashboard user add`, not here.

[history]
; diagnostic history: events, audit, domain registry, traffic charts
; NOT an accounting source — see the config comments
enabled = true
retention_days = 14

[health]
; checks of the DNS setup, and resource charts: docs/HEALTH.md
enabled = true
; dns, dns-psn-direct or heavy-only: what is expected of this server
role = dns

[alerts]
; in-app and in the journal, unless a transport is set below
enabled = true
; webhook_url =
; Telegram: Settings -> Other systems, or `api telegram set` (docs/ALERTS.md)

[metrics]
; Prometheus at /metrics. Without a token it refuses every request.
enabled = false
token =

[triage]
; unauthenticated /triage page for players
enabled = false

[portwatch]
; runs a continuous tcpdump; turn on while debugging
enabled = false
```

The installer can create the viewer for you: `--viewer-password-file F` writes
both lines into a **new** config (Step 2). On a server that already has one it
leaves the config alone and says which options it ignored; there, use
`hash-password` and the two lines above.

### The activity log: Logs (1.7.0, in the panel since 1.8.0)

Which address asked for which name, and when, kept for months. Off by
default. An admin switches it on in **Logs → Settings**, or root from a
shell; both are the same code and do the same thing:

```sh
sudo smartdns-dashboard activity on        # tests the capture, then restarts the dashboard
sudo smartdns-dashboard activity status    # recording? where? days kept? disk?
sudo smartdns-dashboard activity set --hot-days 30 --keep-days 183 --max-gb 20
# optional: a user who sees Logs and nothing else; the password, 12 characters or more, from a file
sudo smartdns-dashboard user add noc --role logs --password-file /root/logs-password
```

Switching on first opens the capture once, where the recorder would, and
says `self-test: the network capture opens on eth0 (found from the
addresses dnsdist listens on: …)`. If it cannot, it says the reason and
changes nothing. Switching off in the panel takes the server's name typed,
and so does a settings change that deletes days at once.

Nothing in dnsdist, unbound or sniproxy changes. The recorder is a child
process of the dashboard, inside the same systemd unit and its limits. It
reads DNS answers leaving the machine with a packet socket and a kernel
filter, and the sniproxy access logs. Its files are under
`/var/lib/smartdns-dashboard/activity` (mode 0700): `hot/` for the recent
days, `archive/` for the compressed ones. An archive day is a `.tsv.gz`, which
`zcat` reads, with an index (`.idx`) and a list of its names
(`.names.json.gz`) beside it; copy the three together.

```ini
[activity]
enabled = false
; days fast to search (kept one more: a log day is a UTC day)
hot_days = 30
; compressed after hot_days, deleted after this
keep_days = 183
; size limit: the smaller of these (0 switches one off)
max_gb = 20
max_share = 15
; at the limit: delete-oldest (archived days) or stop
at_limit = delete-oldest
; stop recording when the disk is this full
max_disk_percent = 85
; how long a sign-in of the logs account lasts
session_hours = 2
; where to read the answers; empty: found by itself (below)
interfaces =
```

**Where it reads.** The interfaces that carry the addresses dnsdist answers
on: the sockets on UDP port 53 outside loopback, or `SMARTDNS_BIND_IPS` while
dnsdist is stopped. A wildcard (`0.0.0.0`, `::`) means every interface with an
address of that kind. On a server whose answers leave by another interface
than the one holding the address (two NICs, policy routing), name them:
`interfaces = eth0, eth1`.

It looks again every minute (since 1.9.7). An interface that was deleted and made
again, or one that has the addresses now, is recorded within about a minute,
without a restart; the others go on untouched. Logs says for which minutes some
answers are missing, and which address no interface has at the moment. Of several
interfaces named in the config those that are there are recorded, and the others
are said and looked for. At most 16 are recorded at the same time.

An answer that leaves by a VLAN or a macvlan is counted once, not again on the
interface under it. That is not so for interfaces named in the config (name the one
or the other), nor for an ipvlan, or a bond or bridge whose member has a DNS address
of its own.

**When it cannot.** If the capture does not open (no such interface, no
permission), the recorder writes why and stops; the dashboard tries again
after 1, 5 and 15 minutes, then every hour. With no interface to record on it
looks for one every minute instead (since 1.9.7). One critical condition says so in
Health and History, with the reason, and `activity status` shows
`NOT RECORDING since …: cannot open the network capture on …`. A server with
no DNS traffic at all is not an error: the recorder reports every minute
regardless.

**At the size limit** (the smaller of `max_gb` and `max_share` percent of
the disk; default 20 GB or 15%): days that wait for the quietest hour to be
archived are archived at once. If that is not enough, with `delete-oldest` the oldest archived
days are deleted until it fits; with `stop` none are. Then, either way, the
oldest fast-search days are archived early (never today); they are never
deleted to make room. If it still does not fit, recording stops and a
critical event says which limit and what to change. A warning comes first, at
90% of the limit. Logs → Settings shows, before you save, how many days the
settings keep at today's rate and which days they would delete.

A config from 1.7 that says `max_gb = 0` keeps no GB limit, but the new
`max_share` (15% of the disk, when the line is absent) now applies; set
`max_share = 0` too for no size limit at all. Removing the users with the role
logs or switching off keeps the files until they expire.

### User names beside addresses (1.13.0)

If another system manages the users and knows which one has which address, the
dashboard can show the name beside the address. It is off until an admin sets it up,
on each server by itself: Settings → Other systems → **User names**, or

```sh
smartdns-dashboard api names set https://panel.example.com   # asks for the token
smartdns-dashboard api names show
smartdns-dashboard api names test       # asks it now, step by step
smartdns-dashboard api names viewers on    # read-only accounts see them, too
smartdns-dashboard api names off && smartdns-dashboard api names forget
```

The token is typed without being shown, or comes on standard input. It is kept in
`systems.json`, for root only, and is not shown again anywhere.

**What the other system has to answer.** If it keeps a list of allowed addresses, the one
with which this server reaches it has to be on it. That can be a private address, when both
are in one network; the other system's own log shows it. https (or http to a private
address), GET only, with `Authorization: Bearer <token>`, below the base address. Every
time is UTC as ISO 8601 with its zone (`2026-12-27T10:15:00Z`).

| Path | When | Answer |
|---|---|---|
| `/api/ip-assignments/health` | every 30 minutes, and for the test | `{"server_time_utc": "...", "retention_days": 180, "oldest_record_utc": "..."}`. Without a time of its own the clock is compared by the `Date` header of the answer |
| `/api/ip-assignments/changes?since=<cursor>&limit=1000` | every minute | `{"items": [...], "next_cursor": "...", "has_more": false}`. The first time it is `since=0`, for all that is kept there; instead of a cursor it may be a time |
| `/api/ip-assignments/current?page=1&per_page=5000` | every 30 minutes | `{"items": [...], "total": 1234}`: everything that is open now. If a row comes twice, `total` may count it once or twice, and one more page is asked for |

An item is `{"ip": "198.51.100.7", "username": "sara", "start": "...", "end": null}`,
and comes again with its `end`. A `subscription_id` (a number) tells two of them apart
when one user has the same address twice. `display_name` may be there and is shown beside the
user while users are shown instead of addresses; `user_id` is not used. What does not fit is left out, and nothing is guessed: the test then names the
fields that are missing and those that came instead, without their values.

**What is shown.** The name at the time of the row, not today's: a connection belongs
to whoever had the address when it began. DNS answers are recorded by the minute, so in
the minute in which an address changes hands both users are named, with a `?`. So are
two users who had it at once. A span of time names all of them with their times, and
where nobody is known nothing is shown. When the last good answer is older than 10
minutes, new rows say how old the names are. A change of hands is known here about a
minute after the other system knows it.

**Searching.** In Logs type `user:sara`, or the name alone; in Traffic → By client and
in Investigate the name goes into the field for the address. Each address is searched
only for the time in which it was that user's. By client counts a connection when it ends,
so there the first hour after another user is left out; Logs is exact.

**Who sees them.** Admins and the roles logs and support. Viewers do not, until an admin switches that
on: names are often mobile numbers. Names are
not in alerts, messages, the webhook, `/metrics`, the page for the public, the API for
the other server or `/api/v1`, and never in the log files. The CSV of Logs has them in
its last column.

**Users instead of addresses** (since 1.14.0). The switch *Show users instead of addresses* in
the same place, or `smartdns-dashboard api names users-first on`, is off until an admin sets it,
and can be set once names have come. The user of that time then stands where the address stood,
the lists count users, and Logs, live watching, the complaint and the CSV are about a user.
Nothing else changes: not what is stored, and not who may see names. Whoever may not goes on
seeing addresses.

- One click on a user shows the address of that row and copies it.
- An address without a known user stays an address. One that is not certain has a `?`, and in
  lists it goes to the row "Not certain", never to somebody by a guess. The history counts in
  steps of five minutes and a connection when it ends, so what an address did in the two hours
  and a quarter after it changed hands is in that row: so late the kernel gives up a connection
  whose user is gone (since 1.14.1; one hour before, which gave some to the wrong user). The log knows the second: there an address that changed hands
  is split by its rows, of the hundred biggest of them in a day. While the other system is not heard for more than 10 minutes, rows keep
  their names with the age of these, and what came in since then is "Not certain", too.
- Since 1.14.1 a time without an assignment is that of the user before and after it, if that is
  the same one, nobody else is known in between and it is not longer than an hour; so are up to
  five minutes at the edge of what is asked. Such a name has a small `≈`, in the CSV
  `(inferred)`. This holds where the firewall lets an address in only while it is assigned to a
  user. Where anybody may use the server, set `only_assigned = false` in `[names]` and restart
  the dashboard: such times are "Not certain" again.
- A user who gets another address is followed there after the next fetch, so within about a minute.
- Users are known in full since the first end of an assignment that the other system has kept:
  older rows mostly show addresses, and a search that goes back further says so.

**What the lists of users cost.** Measured with 10,000 addresses that all change hands once a
day, in processor time: the list of an open Overview 0.8 s a minute (0.3 s by address), "Top
users" over 7 days 7.8 s (5.6 s) and 220 MB of memory, the first page of Logs 1.3 s at most
once a minute. A user with a new address every day is searched over 30 days in 1 s and over 6
months in 18 s (one address: 0.2 s and 8 s), with progress, and it stops when the page is left.

**What the names cost.** With 10,000 users whose address changes once a week, 6 months are
13 MB on the disk; once a day, about 130 MB. A minute costs about 4 ms of processor time, the
full list of 10,000 every 30 minutes about 0.8 s, all at the lowest priority. Nothing on
a page waits for the other system: every answer comes from the copy on this server.

**After `--new-identity`** (a cloned server) the address, the token and the names are
gone; set it up again there, best with a token of its own.

---

## Step 9 — Know the daily workflow

A user reports a game does not work:

1. **Investigate → A client, live** → type their IP → Watch.
2. One column is what sniproxy routed; the other is what went upstream, i.e.
   **not** proxied, with a first-seen time each.
3. Have them reproduce the failure. Watch which names appear.
4. **Decide which genuinely need proxying — this stays manual.** Click **Test
   first** to get the evidence: can sniproxy actually route it, is it already
   reachable directly, are 8080/8085/8013 open.
5. If one qualifies: *add…* → review the guards → type the domain → apply. With
   two servers, **Apply to both**.
6. Re-test on the device.

If something breaks after an addition, *disable* it, or switch off its whole
group, or restore a backup.

---

## Upgrading

In the **Settings** panel, under Version: it shows what is new and updates to
the latest release after you type its number. On the command line:

```bash
smartdns-dashboard update --check
smartdns-dashboard update
```

Both check the download, keep the version that runs now, and put it back if the
new one does not answer. Since 1.9.2 the new one is kept only after it has run
for a minute without being restarted and kept answering (the Settings panel
says it is watching), and a whole update has 30 minutes: past that the old
version is put back and the update ends. That needs version 1.4.0 and access to github.com, and
to PyPI (pypi.org and files.pythonhosted.org) whenever the release pins other
versions of the Python packages (`requirements.txt`, `constraints.txt`), or
when the virtualenv has to be rebuilt (an OS upgrade replaced its Python).
Otherwise PyPI is not contacted.

**Without github.com:** download the release's `install.py` on another machine
(Step 1, Option A), copy it to the server and run it:

```bash
sudo python3 install.py --yes
```

**From a git checkout:** fetch the release, not `main`:

```bash
V=1.9.7
cd /root/dns_report && git fetch --tags && git checkout v$V
sudo bash deploy/install.sh --yes
```

**These two do not go back by themselves.** They look for room on the disk, and
keep the version before if the Python packages cannot be fetched. But they make
no copy of the whole program, and nobody watches the new version. If it does not
answer, the installer says which version was there and how to go back: run that
release's `install.py` the same way. The config stays as it is.

The config is left alone; the systemd unit is replaced. Read `CHANGELOG.md`
for anything that needs an action, then run `smartdns-dashboard doctor --ready`.

An update, `install.py` and `smartdns-dashboard reconfigure` run one at a time:
while one runs, the others refuse and say which one runs, since when, and its
pid. While a settings change is on trial, `update`, the Settings panel and
`install.py` refuse too, until it is kept or undone, unless its time ran out
while the dashboard was down: the next start undoes it.

Since 1.9.1 so do the other commands that change the config and restart the
dashboard: `activity on/off/set`, `ping set/remove`, `logs-account set/remove`
and `peer pair/unpair`. Each of them, and the update and `install.py`, also
waits up to two minutes for a change of the allow-list that is being applied
(the panel's apply runs `update-smartdns.sh`, which restarts dnsdist), so that
no restart of the dashboard cuts it in half; after that it refuses and says
so. `logs-account` is from before 1.10.0, when there was one such account: since
1.10.1 `set` makes the user `--username` (default `logs`) with the role logs, or
gives that user a new password, and leaves the others as they are; `remove`
removes one, asks for `--username` if there are several, and says who is left.
Without a logs account it changes nothing and exits 2.

### An update that was interrupted

A reboot or a killed update leaves it half-way; the Settings panel then says
*interrupted*. How far it came is the `stage` in
`/var/lib/smartdns-dashboard/update/state.json`, the log is in
`journalctl -u smartdns-dashboard-update`.

- `download` or `backup`: nothing was replaced. Delete a half copy, if there is
  one: `rm -rf /opt/smartdns-dashboard.previous.new`.
- `watch`: the new version is in place, runs and has answered; only the minute in
  which it is watched was cut off. If `smartdns-dashboard status` shows it
  running, there is nothing to do.
- `install`, `check` or `rollback`: the simplest way back is to run an
  `install.py` again, of the version you want: `sudo python3 install.py --yes`.
  It keeps the config, the password and the history. Or put the version
  before back by hand, from the complete copy the update made before it
  replaced anything:

```bash
systemctl stop smartdns-dashboard
rm -rf /opt/smartdns-dashboard.failed
mv /opt/smartdns-dashboard /opt/smartdns-dashboard.failed
mv /opt/smartdns-dashboard.previous /opt/smartdns-dashboard
cp /var/lib/smartdns-dashboard/update/previous.service \
   /etc/systemd/system/smartdns-dashboard.service
systemctl daemon-reload
systemctl start smartdns-dashboard
rm -rf /opt/smartdns-dashboard.failed
```

If `/opt/smartdns-dashboard.previous` is not there any more, the rollback had
moved it back already: only the `cp`, `daemon-reload` and `start` are left.
(`/var/lib/smartdns-dashboard` is the folder of `[history] path`, if you moved
that.)

Several servers at once: [FLEET.md](FLEET.md). A cloned VM:
[CLONING.md](CLONING.md).

After upgrading, prove the write path works under systemd — not just from
your shell, where the service's sandboxing does not apply:

```bash
journalctl -u smartdns-dashboard -n 50 | grep -i "backup_dir" \
  && echo "PROBLEM: backups are not writable" || echo "backups writable"
```

`/api/doctor`, opened in the browser you are signed in with, runs inside the
service and shows the same check as "backup dir".

---

## Uninstalling

```bash
systemctl disable --now smartdns-dashboard
rm /etc/systemd/system/smartdns-dashboard.service /usr/local/bin/smartdns-dashboard
systemctl daemon-reload
rm -rf /opt/smartdns-dashboard /opt/smartdns-dashboard.previous
# keep these if you want the history and the backups:
rm -rf /etc/smartdns-dashboard /var/lib/smartdns-dashboard
# /root/smartdns-backups holds your allow-list backups — probably keep it
```

The dashboard never modified anything in the DNS deployment except
`domains.txt`, and every change it made there is in `/root/smartdns-backups`.

---

## Troubleshooting index

| Symptom | Look at |
|---|---|
| Is everything in order? | `doctor --ready` |
| Service refuses to start, "port belongs to …" | `doctor`, then `reconfigure --port` |
| Service does not start, the listen address is not this machine's (a clone) | `reconfigure --listen ADDRESS`; [CLONING.md](CLONING.md#values-written-out-in-the-config) |
| The two servers cannot be paired | ufw on the first one: [FLEET.md](FLEET.md#pair-two-servers) |
| 403 on every request including the login page | `allow_ips` vs what the server sees |
| Login loops back to the login page | the browser dropped the cookie: the proxy serves plain HTTP and does not send `X-Forwarded-Proto` |
| Live feed arrives in clumps | `proxy_buffering off;` missing in nginx |
| Everyone locked out of login at once | behind a proxy that is not trusted: `reconfigure --trusted-proxy IP` |
| A panel is empty | the matching `selftest`, then DATA-FORMATS.md |
| "dnsdist console" chip red | `check` — console key readable? |
| Wrong or unknown public address | `doctor` lists every candidate; normally `SMARTDNS_PUBLIC_IP` in `smartdns.env` |
| "Cloned server" warning | [CLONING.md](CLONING.md#the-clone-warning) |
| DNS works but no proxy connections for a client | the router's `Permited` address-list |
| Traffic panel empty | `[history] enabled`; counting begins with the first start |
| Every apply fails with "backup failed … read-only file system" | the unit's `ReadWritePaths` must include `backup_dir` (fixed in 1.2.2 — re-run the installer). For a `backup_dir` of your own, add it with `systemctl edit smartdns-dashboard`; an upgrade replaces the unit file itself |

Full explanations in the README's troubleshooting section.
