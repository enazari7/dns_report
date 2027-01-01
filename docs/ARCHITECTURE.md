# Architecture

Read this before changing anything. It explains not just what the pieces are,
but why several of them look odd — most of the odd parts are odd because
reality is, and a "tidy-up" that removes them reintroduces a bug that has
already been hit once.

---

## 1. The system being observed

The dashboard does not route any traffic. It watches a Smart DNS / SNI-proxy
deployment and can edit one file in it.

```
   Phone / console (restricted network)
        │  DNS query :53
        ▼
   Router (DNAT 53/80/443, source-gated address-list)
        │
        ▼
   Ubuntu server
     ├─ dnsdist    :53        DNS edge. Spoofs A records for listed names,
     │                        suppresses AAAA/HTTPS/SVCB, answers everything
     │                        else from upstream. Keeps a query ring buffer.
     ├─ sniproxy   :80 :443   Reads the TLS SNI or the HTTP Host header and
     │                        connects out to the real destination.
     ├─ unbound    127.0.0.1  local cache
     └─ dashboard  :9443      ← this project
```

### The routing model, in one paragraph

One file drives everything: `/etc/smartdns/domains.txt`. Every active line is a
**domain suffix** matching the root and all subdomains — `example.com` matches
`a.b.example.com`. For a listed name dnsdist answers A with the deployment's own
public address, so the client connects to the proxy, which then reads the SNI to
learn the real destination. Unlisted names resolve normally. **Matching is on
the query name only; CNAME targets are not matched.** There is no exclude
syntax: to proxy `a.example.com` but not `b.example.com`, you list the exact
FQDN and never the root.

### Two failure modes that shape the whole design

Adding a line is **not** free. It means "send this through the proxy", and for a
service already reachable directly it is a regression. Two cases cannot be fixed
by proxying at all:

1. **No SNI and no Host header.** sniproxy routes on one or the other. The Call
   of Duty Mobile downloader speaks a binary Tencent GCloud protocol on TCP
   8080/8085/8013 with neither. Proxying its domain makes the game open and
   never download.
2. **UDP.** sniproxy is TCP-only. Proxying a voice-chat host
   (`*.west-gvoice.codmwest.com`) killed voice entirely.

Three real outages during development came from speculative additions. That is
why the write path is built the way it is (§5) and why the probe (§6) exists.

---

## 2. Module map

```
src/smartdns_dash/
├── __main__.py      CLI: run / check / doctor / status / make-cert /
│                    reconfigure / update / hash-password / secret / report /
│                    selftest / demo, and the commands of the *_cli modules
├── app.py           FastAPI routes; with settings_api.py, peer_routes.py and
│                    activity_routes.py the only modules that know about HTTP
├── state.py         in-memory feed ring, background pollers, SSE fan-out
├── config.py        INI parsing, env-file parsing, identity auto-detection
├── preflight.py     port safety and environment checks
├── ready.py         is this server ready: the last part of doctor
├── i18n.py          bilingual server-generated messages
│
├── auth.py          scrypt hashing, signed session token, sign-out, CSRF, throttle
├── viewer.py        what a viewer is shown: one filter for every
│                    route and the live stream
├── bodylimit.py     how large a request may be, counted before it is read
├── shortcache.py    the last answer of a call that starts a process, for seconds
│
├── settings.py      writing config.ini; a change of access is on trial and
│                    goes back by itself, after a restart too
├── settings_api.py  the Settings panel's routes
├── expose.py        where it listens, who may connect, which proxy is trusted:
│                    what `reconfigure`, the installer and Settings change
├── firewall.py      the ufw rules for the dashboard's own port, and what ufw and
│                    iptables do with it (read in order)
├── addresses.py     which public and local address is ours
├── identity.py      noticing a clone, and giving it its own identity
├── oplock.py        one at a time: updates, install.py and the commands that
│                    change the config and restart the dashboard
├── update.py        the latest release, and starting an update
├── updater.py       the update: fetch, keep the old version, install, check,
│                    watch, put back. Runs as a copy, outside the virtualenv it
│                    replaces, so it imports nothing from the package
│
├── store.py         SQLite diagnostic history (NOT an accounting source)
├── alerts.py        rules → findings → reconcile → notifiers
├── alertkinds.py    every kind of event, its grade, and what may be in a message
├── alertrules.py    when somebody is told: delay, flood, quiet hours, an outage
├── alerttext.py     the words of a message
├── telegram.py      the way there: one line, the queue, what Telegram refuses
├── wayout.py        is the tunnel open? From the ping targets and connections
├── redgames.py      a red game is a problem of its own
├── neighbour.py     the server beside this one, and what the two tell each other
├── planned.py       planned work: until when nobody is told
├── certs.py         when the dashboard's own certificate ends
├── timeline.py      what happened in the hour before a problem
├── problems_api.py  the routes of these and of the notes on a problem
├── quiet_cli.py     `quiet begin|end|show`
├── lists_api.py     the domain list and its backups as files, and a backup
│                    now: for admins, and none of it writes to the list
├── lastchange.py    the last change of the list, kept in a file beside the
│                    history, and taking it back
├── health.py        the first screen's verdicts, from the alert rules
├── firstpage.py     what stands beside them: the four numbers, the games, the
│                    destinations that fail (§8)
├── usage_api.py     how much each user asks: the routes, one heavy reading at a time
├── unusual_api.py   the list of unusual use, and what an admin knows of
├── groupuse.py      what the network is used for, by group
├── groupuse_api.py  its routes, and what kind of thing a group is
├── parts.py         is a name a download or play? The rule, and nothing else
├── groupinfo.py     what admins say of the groups: kind, important, platforms,
│                    names for people, overruled names; export and import
├── groupinfo_api.py their routes
├── groups_cli.py    `groups list|set|kind|kind-remove|part|export|import`
├── gametests.py     the tests of the games, the way a user goes
├── gametests_api.py their routes
├── gametests_cli.py `gametest list|add|try|remove`
├── missing.py       names that may be missing from the list
├── missing_api.py   their routes; adding is not one of them
├── window.py        who used what in the last 15 minutes, in memory only
├── games.py         which group a name belongs to, and how each group does
├── choices.py       what admins chose for the dashboard: hidden destinations,
│                    whether support may export, the kinds of groups, the
│                    tests of the games, "known" and "not this"
├── checks.py        the health checks; each reads and returns a result
├── healthcenter.py  their schedule, lock and memory, and what becomes a finding
├── resources.py     one sample a minute from /proc and the own cgroup
├── ping.py          the ping targets: probing in the event loop, the numbers
│                    and the verdict
├── pingset.py       checking and changing them: one implementation for
│                    Settings and `ping show|set|remove|test`
├── probe.py         active "can sniproxy route this?" test
├── report.py        `report`: what carried the traffic, from the history
│
├── reads.py         what the read routes give, as functions without a request,
│                    a session or an account; before the read-only filter
│
├── peerapi.py       the signed API of a pair: signing, checking, calling
├── comparisons.py   how the last comparisons of the two lists went, kept in
│                    a file beside the history
├── peer_routes.py   its receiving side
├── sealed.py        what nobody on the line may read: TLS 1.3 in memory, inside
│                    two signed requests
├── same.py          what two paired servers have the same: which change is the
│                    later one, and the talk between the two (§8)
├── sameparts.py     the parts of it, each as single things: groups, accounts,
│                    decisions, game tests, Telegram, user system, limits
├── same_api.py      the routes of its card
├── both/            both servers in one view: the other one is asked at the
│   │                moment somebody looks, and nothing is copied (§8)
│   ├── questions.py      what a question of a page is: what each server
│   │                     reads, and how the parts become one answer
│   ├── together.py       what the adding up of all of them needs
│   ├── lane.py           one heavy reading at a time, at the lowest priority
│   ├── answer.py         the side that is asked: rights, limits, reading
│   ├── ask.py            the side that asks: the line, how the other one is,
│   │                     and when it is asked again
│   ├── agree.py          addresses for which the two know different users
│   ├── desk.py           what a page gets, at once and when the rest is there
│   ├── api.py            its routes
│   └── parts/            the questions, a module for each kind of page
│       ├── first.py          the first page
│       ├── history.py        traffic, one user, an opened game
│       ├── groups.py         by group
│       ├── queries.py        DNS queries, "what if", unusual use
│       ├── logs.py           the Logs, and their CSV
│       └── pages.py          Live, one address, problems, tests, users
├── turns.py         one after the other: whose DNS services may restart, and
│                    the steps of a change on the other server or on both
├── peerupdate.py    bringing the other dashboard to this one's version
├── peer_cli.py      `peer pair|unpair|test`
│
├── users.py         who may sign in, and as what: [auth] of the config and
│                    users.json; what ends a session
├── user_cli.py      `user list|add|remove|disable|enable|password|role`
├── users_api.py     the routes of the users, in Settings
│
├── systems.py       other systems that may read this server: their tokens,
│                    kept in systems.json beside the config
├── api_cli.py       `api token|webhook|telegram|neighbour|reference|names ...`
├── systems_api.py   the routes of tokens, webhook, Telegram, neighbour and
│                    references
├── webhooks.py      telling one of them what goes wrong: signed, in order,
│                    tried again for a day; the heartbeat
├── references.py    comparing the domain list with another server's, now or
│                    once a night; reading only
├── ipnames/         which user had which address, and when (§8)
│   ├── adapter.py        the one place that knows what the other system's
│   │                     answers look like; strict, and rows come out
│   ├── table.py          ip-names.db: the rows, and who had an address at a
│   │                     time, or that this is not certain
│   ├── shares.py         whose each five minutes of the history are
│   └── source.py         the settings, the fetching, and which role sees names
├── names_api.py     the names for the pages, the CSV and a search by user,
│                    and their Settings
├── outbound.py      a request to an address that an admin typed in: what it
│                    may be pointed at, and one time limit for all of it
├── apiv1.py         /api/v1: who gets in, how often, and every answer
├── apidoc.py        its OpenAPI document
│
├── keptfile.py      a small JSON file that the service and the commands
│                    both read and change, one at a time
│
├── activity_routes.py  the Logs place's routes: admins, support and the role
│                    logs read, admins change; never a viewer
├── activity_cli.py  `activity on|off|set|status`, `logs-account set|remove`
├── activity/        the per-address activity log (§8)
│   ├── capture.py        DNS answers leaving the machine, read passively:
│   │                     a packet ring per interface with a kernel filter,
│   │                     and the parser
│   ├── interfaces.py     which interfaces: the ones carrying the addresses
│   │                     dnsdist answers on (or [activity] interfaces)
│   ├── collector.py      the recorder: its own process (`collect`), a child
│   │                     of the dashboard, in the same cgroup; one thread
│   │                     reads, one writes
│   ├── store.py          day files: SQLite for recent days, gzip after;
│   │                     the size policy and housekeeping
│   ├── lately.py         whom the DNS answered in the last minutes: from the
│   │                     recorder to the first page, while somebody looks
│   ├── asked.py          DNS queries per address and minute, packed by the hour
│   ├── usage.py          reading them: the table, the spread, "what if"
│   ├── unusual.py        what looks like abuse or a broken device
│   ├── compare.py        only this user, or everybody: the line of a complaint
│   ├── search.py         searches and CSV: jobs in a thread, cancellable
│   ├── views.py          what Logs shows: an address, a name, a time
│   │                     slice, a complaint
│   ├── overview.py       the place's head: state, disk, days left, problems
│   ├── today.py          the numbers of the first page of the Logs, each row counted once
│   ├── reads.py          what can be read of it, as plain functions without
│   │                     a request: the routes call them
│   └── control.py        on/off and the settings: one implementation for
│                         the panel and the command line
├── sources/         one module per external text format (see docs/DATA-FORMATS)
│   ├── sniproxy_log.py   access-log parser + rotation-safe tailer
│   ├── dnsdist.py        console wrapper, grepq classifier, dig, and the DNS
│   │                     client of the checks and the probe
│   ├── domains.py        suffix matching + the guarded write path
│   ├── sysinfo.py        service state, config-staleness check
│   ├── quiet.py          runs a command at the lowest priority, with a time limit
│   ├── peer.py           two-server diff and mirrored write over SSH
│   ├── activation.py     which list each service runs, and "Activate again"
│   ├── listchanges.py    when the list was changed, by whomever
│   ├── suggest.py        groups for names without one, from the list alone
│   └── portwatch.py      tcpdump SYN watcher
├── demo/            simulated deployment for `demo`. Replaces the app's
│   │                inputs only; nothing in the app imports or checks for it
│   ├── runner.py         builds a throwaway deployment, runs the normal app
│   ├── world.py          the simulated traffic
│   ├── use.py            queries, unusual use, tests and missing names of 1.16.0
│   ├── people.py         a made-up system that knows made-up users
│   └── stubs.py          stand-ins for the programs the dashboard runs
├── templates/       index.html (with _head, _icons, _panels), activity.html
│                    (the page of the role logs), login.html, triage.html
└── static/          no build step; each file is loaded as it is
    ├── theme.js          the theme, before anything is painted
    ├── common.js         shared by both pages, first: t(), and the one way
    │                     numbers, sizes, times and states are shown
    ├── both.js           "This server | Both servers": the choice, asking for
    │                     both, and what the page says of the two
    ├── names.js          the user beside an address, for both pages
    ├── search.js         the search box on top of both pages
    ├── app.js            the panels, their strings, the live stream
    ├── domains.js        the domain list in its groups or flat, its export,
    │                     and "Back up now"
    ├── overview.js       the first screen; the numbers and states of the menu
    ├── games.js          the games: their tiles, and one opened
    ├── gametests.js      the tests of the games: tiles, the chart, Settings
    ├── groups.js         Traffic by group
    ├── groupset.js       Settings: what the admins say of the groups
    ├── usage.js          DNS queries of each user, and unusual use
    ├── asked.js          one user's queries beside the others', for both pages
    ├── missing.js        names that may be missing from the list
    ├── chart.js          the charts, plain SVG
    ├── motion.js         drawing a panel again in place, and what may move
    ├── ping.js           the ping lanes, and their Settings card
    ├── health.js         the Health panel
    ├── settings.js       Settings: this server, and its pair
    ├── pair.js           the two lists: the line above the domain list, "Make
    │                     them the same", the steps while it runs, and the
    │                     update of the other dashboard
    ├── same.js           Settings: "Same on both servers"
    ├── telegram.js       Settings: Telegram, its topics and its grades
    ├── systems.js        Settings: users, tokens, webhook, neighbour,
    │                     references, names
    ├── problems.js       under a problem: the hour before it, its notes; and
    │                     planned work
    ├── logs.js           the Logs place, in the panel and on its own page
    ├── sw.js             service worker: the shell only, never an answer
    └── style.css, manifest, icon, font
```

### Dependency direction

```
app.py ──► state.py ──► sources/*  ──► (external programs and files)
   │           │            │
   │           ├──────► store.py
   │           ├──────► alerts.py ◄── health.py
   │           └──────► healthcenter.py ──► checks.py ──► sources/*, resources.py
   └──► probe.py, preflight.py, auth.py, config.py, i18n.py
```

Nothing in `sources/` imports `app.py` or `state.py`. Each source module is
independently runnable, which is what makes `selftest` possible: on a real
server you run one command, get the parser's view of live data, and know
immediately which single file to fix.

---

## 3. Data flow

### Reads

Background tasks in `state.py`, each on its own interval:

| Poller | Interval | What it does |
|---|---|---|
| `_poll_logs` | `log_ms` (1s) | Incremental tail of both access logs → feed ring → SSE, plus traffic rollups and the domain registry |
| `_poll_grepq` | `grepq_ms` (5s) | Only while a client is selected: `grepq()` over the dnsdist ring → classify proxied vs upstream |
| `_poll_status` | `status_ms` (15s) | Service state (one `systemctl show` for all units), staleness, allow-list health → alert evaluation → SSE. No answer from systemctl is "not known", never "down": the last known state stands for three looks, then a warning says that it could not be checked |
| `_poll_peer` | 300 s | While the two servers' lists were last seen to differ: reads the other server's list again (signed API, or SSH without a pairing), so a difference fixed by hand clears. While they agree, a paired server asks about once an hour (since 1.9.6), so that a change made by hand on either is noticed |
| `_poll_peer_moved` | 60 s | Only after this dashboard's own port or scheme changed: tells the paired server until it has heard it |
| `_poll_resources` | 60 s | One sample from `/proc` and the own cgroup. Starts no process |
| `_poll_health` | 5 min, 10 min, 1 h | Runs the health checks that are due, in a thread. See [HEALTH.md](HEALTH.md) |

Besides them run the ping targets (§8, in the event loop), the activity log's
recorder (a child process) and, while it is started, the port watch.

Everything else serves from memory. **No endpoint ever re-reads a whole log
file**, and N browser tabs cost the same as one. This matters because the box
also carries live traffic.

### Writes

Of the DNS setup, one file is written: `domains.txt`, with a copy in the
backups directory first; on **Apply to both** also the other server's, through
the signed API (or SSH without a pairing).
Everything else in it changes only through the operator's own update script
and the restarts after it.

The dashboard's own files are written too: `config.ini` (from Settings and
`reconfigure`, with a `.bak` copy each time, and a `.pending` note while a change
is on trial), the history database, `identity.json`, the state of an update
and, during an update, the program in `/opt/smartdns-dashboard` and its systemd
unit. The full list is in [DATA-FORMATS.md §11](DATA-FORMATS.md#11-formats-this-project-writes).

---

## 4. Things that look wrong but are not

Each of these has a comment at the site explaining it. Summarised here so a
reviewer sees them before "simplifying" one.

**`sniproxy_log.Tailer` compares a hash of the file's head.** Inode and size
both look unchanged when logrotate uses `copytruncate` and the replacement
content happens to be the same length, so the tailer silently stalled. Appends
never rewrite existing bytes; a replacement does. So the common prefix is
compared. (Fixed in 1.1.0, with a test.)

**The file handle is held open across calls** (`# noqa: SIM115`). The read
offset has to survive between polls; a context manager cannot express that.

**`from_end=True` deliberately skips pre-existing log content.** This is a live
feed, not a backfill. `tail_last()` is the history path. What it reads goes
to the feed, and to the domain registry only when the logs are not read on.
Counting is another matter: see the next one.

**The proxy logs are read on after a restart, each line counted once** (since
1.9.6). Two readers do it, each for itself: the recorder for the activity log,
and `state.py` for the traffic rollups and the domain registry. Where a reader
is (which file, by inode and a hash of its head, and the offset after the last
whole line) is stored **in the same transaction as the rows it covers**: in the
history's `meta`, and in each day file's, with `position.json` following once
every day is written. So a kill at any moment loses nothing and doubles nothing;
do not "simplify" the position into a file of its own. New lines are read at
once and the backlog beside them, with about a fifth of one CPU, at most 24 hours
and 1 GiB per log back; what is left out is said in the Logs place. With no
position (the first start), after a version before 1.9.6 ran in between, after
recording was off on purpose, after a new identity or with another log path the
reading starts at the end. After a power cut a log may be shorter than it was
read, or hold other bytes there: the position keeps a hash of the bytes before it,
and the reading goes on at the first line newer than the last one counted. DNS answers are read off the network, so those from
while the dashboard was off are gone. The log keeps when that was, from a minute
on, so that a check over such a time concludes nothing from missing DNS answers.

**`grepq` output is parsed positionally with a shape guard.** Field 3 is the
upstream server only when it looks like `ip:port`; otherwise it is the query id
and everything shifts left by one. A name is *unproxied* if it appears in at
least one row with an upstream populated — not from a single row, because the
same query produces both a Question row and a response row.

**The disable marker uses `|`, not `:`.** The timestamp and the reason both
contain colons, so a colon delimiter cannot be unambiguously undone.
`DISABLED_LEGACY_RE` still parses markers written before 1.2.0.

**The probe resolves through an explicit upstream, never the local resolver.**
The local resolver returns the spoof address for an already-listed name, so the
probe would end up testing the proxy against itself.

**TLS cert names are scraped out of the DER by hand.** With
`verify_mode = CERT_NONE` — which the probe needs, since it is asking "does the
handshake complete", not "do I trust this host" — Python leaves
`getpeercert()` empty. `_cert_covers` returns `None` for "unknown", so a parse
miss never produces a wrong verdict.

**`public_ip = auto` asks `smartdns.env` before `dnsdist.conf`.** On a DNAT
topology the public address lives on the router, not on any interface here. The
generated `dnsdist.conf` names it, and up to 1.3.0 that was the only source —
but on a cloned VM it can still hold the original's address. So the operator's
own file wins, and a difference is shown instead of hidden: it means dnsdist is
sending clients to another server.

**Peer-first ordering in the mirrored write.** If the peer fails, this server is
left untouched and the pair stays matched (both old). Local-first would risk
exactly the divergence the feature exists to prevent.

---

## 5. The guarded write path

This is the part to be most careful with. The invariant:

> **No change to the allow-list without explicit confirmation, and never a
> regenerate without a restart of the services that read the result.**

sniproxy reads its config only at startup. Regenerating without restarting
leaves the stale routing table live in memory while the file on disk looks
correct — a failure mode that once cost an entire debugging session.

### Two phases

```
POST /api/domains/preview   → build_*_plan()  → Plan (token, diff, guards)
POST /api/domains/apply     → apply_plan()    → backup, write, regenerate, restart
```

The same two phases for a restore (`/api/backups/restore/preview` and
`/api/backups/restore`) and for making the two files identical
(`/api/peer/sync/preview` and `/apply`). A token works only on the route it was
made for.

`Plan.rendered` holds the exact file content the preview was generated from, and
`apply_plan` writes that verbatim — so what was confirmed in the diff is
byte-for-byte what lands on disk.

**When nothing is restarted** (since 1.11.0). A restart of dnsdist gives users wrong
answers for up to a minute, so a change of comments, groups or empty lines must not
cause one. `_put_in_place`, where every write ends, compares the file as it is with
what it is about to write (`same_names`): each line up to its `#`, without the spaces
and tabs around it, in order, a repeated one once. If the two are the same, it backs up
and writes, and stops there. Anything else, a line that the dashboard cannot read or
another spelling included, takes the whole way. So do line ends of Windows and a last
line without an end, which another program may read as other names. The kind of action and what the
preview said play no part. The other server decides the same from its own two files,
over SSH in the script `peer.REMOTE_APPLY`.

Such a write keeps the file's time. "Is the running config stale?" compares that time
with the start of the services, so the time has to stand for the last change of the
names: after sorting there is no false alarm, and a change that never reached the
services is still told after any number of sortings.

The time alone does not tell when a restart failed after the write. For that there is a
mark, the hidden file `.<name of the list>.dash.unread` beside the list. It is made just
before the restarts and removed when all of them succeeded, or a rollback did. As long
as it is there, each unit that started before it has not read the list, and the status
says so. A write with the same names does not restart it either; its preview warns
(`i18n.STILL_UNREAD`). Since 1.12.0 the mark may name units, one on a line: then only
these have yet to read the list. An empty one means all, as before. The line
`!update-script` says that the script failed at that time, so a restart alone does not
bring the list into effect. After an update script that failed, the mark has the time 0:
who runs is not behind, but who is down is down since that change.

**When a restart fails** (since 1.11.1 one rule for all). `_put_in_place` calls
`_roll_back`: the old list back, the update script, every unit restarted, once. A change
made here, a restore and one received through the signed API all end there; over SSH
`peer.REMOTE_APPLY` does the same in the other server's shell. If the update script
fails with the old list, only the unit that did not start is tried again: what it left
is not to be trusted, and what runs goes on. `i18n.rolled_back` makes the message for
all of them from the same facts, and `tests/test_failed_restart.py` runs each case all
four ways.

**"Activate again"** (since 1.12.0, `sources/activation.py`) is for what is left then: a
unit that did not start after a change, or one that runs an older list. `look()` finds
out from the start of each unit, the time of the list and the mark; a unit that is down
without a mark that names it only crashed, and is not offered. `run()` makes a backup,
runs the update script and restarts what still needs it, each once. If one does not
start, the others that run are not touched. The update script writes its table anew
every time; if the names in it are the same it gets its old time back
(`domains.keep_time`), or a service that has read it would be called out of date. When
every unit has started since the mark, also by hand, the regular look at the status
removes it.

Only a write that restarted something here counts as the reason of a dnsdist start in the
health check (`AppState.restarted_at`), not every change (`last_change`).

### Guards, and what each one is for

| Guard | Why |
|---|---|
| already covered by a suffix | the line would change nothing; names the covering suffix |
| bare root | lists the subdomains already observed under it, or says plainly that none have been, so you can see what you are about to capture |
| subsumes existing entries | tells you which become redundant |
| timestamped backup first | if the write, the generator or a restart fails, it is restored automatically |
| diff preview | the exact unified diff |
| typed confirmation | the domain itself, not an OK button |
| file changed since preview | refused; re-run the preview |
| single-use 5-minute plan token | a stale browser tab cannot replay a write |
| write lock | one change at a time |
| mandatory restart | the update script and `systemctl restart` run as one unit, unless exactly the same names stay active |

Adding a guard is welcome. **Removing one, or adding a code path that bypasses
them, is the one change this project should refuse.**

### Actions

`add`, `disable`, `enable`, `tag`, `move`, `group-disable`, `group-enable`,
`group-rename`, `dedupe`, `redundant`, `undo`. All of them produce a `Plan` and go through the same apply path. Two cannot be
applied to both servers: `dedupe`, because each file has its own duplicates, and an
`undo` of a change that only this server got.

`undo` (since 1.12.0, `lastchange.py`) writes the backup from before the last change. The
file `last-change.json` has the SHA-256 of the list before and after it; both must still
fit, so a later edit is never overwritten. What only this server got is undone here only.

`activate` has a plan too, but writes nothing to the list (above).

Suggested groups (since 1.12.0, `sources/suggest.py`) are no action: they come from the
list alone, each with its reason, and go through `move` when somebody has ticked them. A
name on a host that many services share gets none.

Two more have plans of their own, with the same guards: restoring a backup
(`build_restore_plan`, since 1.9.2; confirmed with the backup's name) and
`sync`, one server's whole file onto the other (confirmed with that server's
name).

---

## 6. The one decision left to a human

Choosing *what* to add is deliberately not automated. The dashboard presents
candidates and evidence; the operator decides.

`probe.py` exists to make that evidence real rather than remembered. From the
server it answers:

1. does a TLS handshake complete with this name as the SNI on 443? (that is
   exactly the mechanism sniproxy routes on, so a completed handshake is proof
   it *can*)
2. does HTTP on 80 answer a Host header?
3. is the host reachable directly right now? (if so, adding it may be a
   regression)
4. are 8080/8085/8013 open? (the GCloud downloader signature)

It never adds anything. If you extend it, keep that property.

---

## 7. Security model

The dashboard **runs as root**. It writes `domains.txt`, runs the update script
and calls `systemctl restart`. Anyone who reaches it and passes the login has
root on the box. Everything below follows from that.

- **Bind loopback by default.** SSH tunnel or a VPN address are the intended
  access paths.
- **Listening further is a plain setting, and plain HTTP** (`expose.py`). The
  intended place for HTTPS and access control is a proxy on another server. The
  dashboard warns about the unencrypted password and does not block. Refused is
  what would hurt the server or cannot work: a port of the DNS stack or in use,
  an address this machine does not have, a list so wide that it means nothing.
- **What can lock an admin out is on trial** when it is changed in the
  panel: address, port and allow-list go back after 2 minutes without a Keep.
- **`allow_ips`** is optional and enforced in middleware before authentication.
- **Password**: scrypt (n=16384), never stored or logged in plaintext.
- **Session**: HMAC-SHA256-signed token in an HttpOnly cookie. The **role is
  inside the signed payload**, so a viewer cannot become an admin by editing
  a cookie; and it is compared with the user's role on every request.
- **Users** (`users.py`, since 1.10.0): up to three stay in `[auth]` of
  config.ini, where 1.9.x reads them, and the others are in `users.json`
  beside it. So going back to an older version keeps those three working.
- **Other systems** (since 1.10.0): tokens, the webhook, the reference
  servers and where the user names come from are in `systems.json` beside the config. `/api/v1` takes a token and
  nothing else, and no other route takes one. What this server asks or tells
  other machines goes through `outbound.py`, which decides where it may go.
- **Telegram** (since 1.18.0) gets what is written in the history, by rules of
  its own ([ALERTS.md](ALERTS.md)). An event keeps its severity; the grade is
  only for the message. Four parts that do not know of each other: the kind and
  grade, when somebody is told, the words, and the way there. What waits is kept
  in the history's `meta`, so a restart loses nothing and tells nothing twice.
  Sending has two threads of its own and never holds up a poll or a page.
- **The same on both** (since 1.19.0): between two paired servers, for the parts
  that an admin ticked. Every single thing has a version (when, on which of the two),
  so the later change wins for one group or one account and not for a whole file, and
  what was deleted stays deleted. Neither server leads. A change is found by comparing
  with what the two last agreed on, so a command or another version may have made it.
  Nothing is asked while nothing changes, but one short question every ten minutes, and it all runs in
  a thread of its own. The domain list is not in it: that costs a restart, so
  a person presses a button.
- **Never both DNS at once** (`turns.py`; for a change of one list alone since 1.20.1): whoever writes a list that
  restarts services has the turn of the pair, and the services of the other one have been up for three minutes. Only what may
  repair this server is never held up, and a server that cannot be asked holds up nobody.
- **Both servers in one view** (since 1.20.0, `both/`): the other dashboard is asked at the moment somebody
  looks, and nothing of it is stored. Each question is read in two steps, *read* (the numbers behind an answer, on each server) and
  *join* (today's answer from the numbers of any number of servers). Both sides run the same code, and a page of one server is a join
  of one. `ask.py` asks one server, `together.py` and `parts/` put together, and neither knows of pages. Who looks
  at the same thing at the same time shares one question. On the answering side there is one lane for
  heavy questions, a time limit for each, and an answer that nobody asks further for ends after some seconds.
- **DNS first**: the service is in the kernel's idle class (`CPUWeight=idle`):
  a small weight still let a query wait milliseconds behind the dashboard.
  Besides, `/api/v1` keeps its answers for a short time, limits each token and
  runs the heavy questions one at a time.
- **CSRF**: a token bound to the session's `jti`, required on every
  state-changing POST.
- **Signing out** ends the session on the server too: its id is refused until
  the token would have expired, also after a restart.
- **A viewer** gets the same routes with some fields taken out, by one filter
  (`viewer.py`) for every route and the live stream: who may open the dashboard,
  the users, tokens and webhook, and where the reference servers are. It keeps
  the addresses of clients and servers, because it is used to help clients.
- **An API token** gets its texts through the same filter; in what people write
  (comments of the list, the reason of planned work) without the names of users and
  tokens too (`Filter.free`).
- **Login throttle**: per source address, per account from that source (so one
  account's sign-in does not clear another's failures), and per account from
  anywhere. Behind a proxy, `X-Forwarded-For` is
  trusted *only* when `behind_proxy` is set and the immediate peer is in
  `forwarded_allow_ips` — otherwise a client could mint a fresh bucket per
  guess. For the same reason the last address in it counts that is not a proxy:
  the ones before it are the client's own words.
- **CSP**: `default-src 'none'` with everything else `'self'`. No external
  origin anywhere, no CDN; the one font is served from `static/`. The target box may have no outbound
  HTTP at all, and a dashboard that needs a CDN to render is useless there.
- **The dnsdist console key** is read from `smartdns.env` on every use, never
  cached, and never echoed into an error message or a log line.
- **Port safety**: ports belonging to the DNS/proxy stack are refused at config
  load and again before the server starts. See `preflight.RESERVED`.
- **Support** (since 1.15.0) is a viewer who also sees the names of the users and Logs. For
  the routes it is one that reads only: `require_operator` refuses it, and the filter of a
  viewer is applied to its answers, with the names left in.
- **The activity log (Logs) is for admins, support and the role logs**, never for a
  viewer: no menu item, every route refuses (and the refusal
  is audited), and the viewer's status, its live stream included, says only
  whether it records. The role logs sees Logs and nothing else; its sessions are short. Every search,
  export, download and change is in the audit log with what was asked.
  Switching on runs the capture self-test and refuses with its reason;
  switching off, and settings that delete days, take the server's name
  typed; every change is a config write with a backup and a restart, the same
  code as `activity on|off|set`.
- **`/metrics`** exposes aggregate series only. Per-client byte counters there
  would be an accounting record by the back door, since Prometheus retains data
  far longer than the history window.

---

## 8. The history database is not an accounting source

Stated in the module docstring, in the `meta` table inside the database, in
`config.example.ini`, in every API payload that returns figures, and above the
Traffic panel.

Rows are keyed by client IP, and addresses change hands: a user gets a new
address, another user inherits the old one, and the two are indistinguishable
from here. A figure in that database describes **an address over a window of
time**, not a person. Accounting belongs in a system that knows about accounts.

The schema makes the misuse structurally harder: there is no per-connection
table, only time buckets, and retention is short by default. If you extend the
history, keep both properties.

The resource samples are in the same file and are about the machine only: a
minute's values for a day, averages over 5 minutes for a week.

Rows go by age, so a clock that is wrong must not make them old: when it moved by
more than ten minutes against the time that passed, or after more than a day off,
nothing is deleted by age for a day (`resources.ClockGuard`, since 1.9.6). The
activity log has the same rule for its days (`activity.store.Clock`).

### The activity log (since 1.7.0)

Up to 1.6 the rule was "no per-client log". The owner changed that on purpose
in 1.7.0: an operator must be able to answer "this client says it opened that
site at about 14:20 on the 5th". The history database above stays as it was;
the activity log is a separate thing, off by default, with its own account.

What it keeps, per client address: every DNS answer the server sends out (the
name, the type, the result, and whether the answer was our address), collapsed
to one row per minute with a count; and every proxied connection from the
sniproxy access logs, to the second, with bytes and duration. It is read
passively. Nothing in the DNS stack is configured for it: a packet socket with
a kernel filter sees only DNS answers leaving the machine, so its cost is
small and it adds nothing to the path of a query.

An address is still not a person, and the page, the CSV and the archive files
all say so. The files are per day: SQLite for the recent days (30 by default),
fast to search; then gzip, sorted by address, with an index beside it, until
they are deleted (after 183 days by default). An archive day is plain text
after `zcat`, so it can be copied to another server and read there. Beside
it, a name index says which gzip members hold which names, so a domain on an
archived day reads only those. Archiving reads 64 addresses at a time, so its
memory does not grow with the day.

The size limit is the smaller of `max_gb` and `max_share` of the disk. The
recorder's hourly housekeeping deletes days past `keep_days` and archives days
past `hot_days` and one more: one of them at the quietest hour of the server's
own day (04:00 until a whole day is known), one every five minutes while more
than three wait, one is two days late or the disk gets full (since 1.9.6). Over
the limit it does not wait: it archives the days that are due, then deletes the
oldest archived days (`at_limit = delete-oldest`) and archives the oldest fast
days early (never today, never a day still being written). Fast days are never deleted to make
room; if it still does not fit, recording stops with a critical event. Since
1.9.1, crossing the limit runs that housekeeping at once instead of at the next
hour, so with `delete-oldest` recording stops only when no archived day is left
to delete. The settings preview runs the same arithmetic forward at today's rate, so it says
how many days a setting keeps before it is saved.

The capture is one packet socket per interface, bound to it by name (Python
looks the name up before binding, so there is no "every interface" form).
The interfaces are found, not assumed: those holding the addresses on which
something answers UDP port 53, outside loopback, read from /proc/net/udp and
udp6, or `SMARTDNS_BIND_IPS` when nothing is listening. The recorder writes a
status file at least once a minute, with no traffic too. When the capture
cannot open it writes the reason instead and ends with exit code 3; the
dashboard starts it again after 1, 5 and 15 minutes, then every hour, or, when
there was no card to record on, as soon as one is there and up (it looks every
minute, since 1.9.7), and
turns that status into one condition (`activity:capture`) for as long as it
lasts. `activity on` opens the capture once before it switches anything on.
`tests/capture_sandbox.sh` opens it for real, on a veth interface, under the
unit's own systemd settings.

Since 1.9.7 the writer thread asks once a minute where the answers leave, and the
capture thread compares the kernel's number of each interface with the one it bound
to: a socket on an interface that was made anew under its old name hears nothing any
more, so that one is opened again and the others are not. When both a VLAN's
interface and the one under it are recorded, the filter of the lower one leaves out
what carries that VLAN's tag, so that an answer is counted once.

Since 1.9.1 the recorder has two threads. The capture thread only reads: the
kernel's ring holds about eight seconds of answers, so it must never wait for a
disk. It hands what it read to the writer thread under a lock held only for
that, and writes the status file. The writer thread, at the lowest CPU
priority, writes every minute, merges the hours and does the housekeeping,
which for a busy day takes a minute or more. Only one recorder runs at a time:
it holds a lock on `recorder.lock`, and a second one ends at once with exit
code 2. Each fast day also keeps counts and the addresses and names seen per
half hour (UTC), so the head of the place can count the server's own day from
local midnight across two log days; the archive is written to the disk
(`fsync`) before the fast day is removed, and is never replaced by a late
row of its day.

A connection is filed in the hour in which it ended, which is when sniproxy
writes its line; the readers compute its start, and every day is shown, sorted
and searched by it (since 1.9.5; the days 1.9.2 to 1.9.4 began keep the start
itself). So no finished hour is ever opened again, and a search reads up to 24
hours further for connections that ended later. The writer also writes every
minute while it archives, and a stop gives the archiving up. One damaged day
never ends the recording: it is left as it is and named; if it is today's, it is
set aside as `<day>.db.damaged-<time>` and a new file is begun.

The history also notes the dashboard's own runs, one row each in
`service_starts` under `@dashboard`, with the last sign of life once a minute.
The time between two runs is what the charts mark as "dashboard restarted" or
"was off"; the traffic chart only where the connections of that time could not be
counted afterwards.

---

### User names beside addresses (since 1.13.0)

An address is still not a person. Another system may know whose it was, and when; that
is what is fetched and kept, as spans of time, and every name is looked up for the time
of the row it stands beside. The rule is that a wrong name is worse than none:

- `table.judge` is the only place that decides. A user is *certain* only if that one
  alone had the address for all of the time asked for. A connection is asked about at
  the second it began, a DNS answer for its whole minute.
- The names are never put into the lists, the live stream or the logs. Those also feed
  the viewer's filter, `/api/v1`, the alerts and the public page. The page asks for them
  separately (`names_api.py`, `static/names.js`), so what must not have a name cannot
  get one by mistake.
- `adapter.py` takes only what has the agreed shape and names the fields that do not
  fit. A second kind of system would be a second class in `KINDS`; nothing else knows
  what an answer looks like.
- Rows and cursor are written together, so a restart goes on where it was. The list of
  open ones closes an absent one only after it came whole twice, or once with nothing
  missing, and never when it is empty or less than half of what is known.
- Until the first fetch has caught up, nothing is said: an end that is still to come
  could be the next row.

The fetching has a thread of its own at the lowest priority. No request of a page waits
for it, or for the other system.

**Users in place of addresses (since 1.14.0)** is only a way to show the same rows.
`Names.brief()["first"]` says to the page whether it is on, and `static/names.js` has the one
cell (`whoCell`) and the one list (`userRows`) that every page uses. Lists that count users are
added up on the server:

- Nothing is counted for a user after the other system was last heard, once that is more than
  10 minutes ago: rows keep the name with its age, sums have *not certain*.
- `ipnames/shares.py` cuts the time of each address into pieces, each one user's, nobody's or
  *not certain*, without a gap and without an overlap. The history is then summed by address
  *and* piece in one query (`store.traffic_in`), so nothing can be lost or counted twice, and
  the rows come to what the addresses come to.
- In a piece only one user may be known, in the step and in the 8,100 seconds before it
  (`CARRY_S`: keepalive ends a dead connection after 7,875). With `[names] only_assigned` the
  user's assignment need not fill the step (`Times.infer`); `Times.whose` then says `INFERRED`
  for a gap between two times of one user, which the page marks.
- The log's lists do the same with what they have: a row by its second or minute, the lists of
  a name and of today by the hours, and where these leave it open by the rows (`views.split`).
- A search by user is one query of parts (address, from, to): `store.Query.of_parts`.
- Lists by user are in answers of their own, or only in the answer to an account that may see
  names (`names_api.whom`): the caches that everybody shares have none.

### The first page (since 1.15.0)

`GET /api/overview` is what every open page asks for every ten seconds, so the numbers, the
games and the failing destinations come with it: no request of their own, no new command
against dnsdist, unbound or sniproxy, and nothing at all while no page is open but the
counting itself.

- **The history does not know which address used which name**, only how much each did. How
  many clients a game or a failing name has is therefore counted in memory, as the lines of the proxy's
  logs come (`window.py`): a few entries in a dict for each connection, for twenty minutes, and
  never on disk. After a restart it reads the last 2 MiB of each log; what is older is not known, and the page
  says since when it counts.
- **Active users** also needs whom the DNS answered. Only the recorder of the activity log
  sees that. While a page is open the dashboard touches `lately.asked`, and as long as that file
  is fresh the recorder writes `lately.json` once a minute. Without the activity log only connections count, and
  the page says so.
- **A game** is a group of the domain list; the most specific entry that covers a name says
  which (`games.py`). It is red when its share of failures is at the limit of the failure
  warning and more than one client is behind it, counted without the one that failed most.
- **Hidden destinations** (`choices.py`) are left out of the list, the games, the failure
  rate and its warning. They stay in the history, in Traffic and in Logs.
- **Only this user, or everybody?** (`activity/compare.py`) takes this user's connections from
  what the search has read, and everybody's from the history, in whole steps of five minutes.
- **One time window** (`OV_HOURS` in `static/overview.js`) for network quality, traffic, the
  busiest clients and network speed, set beside the search box and kept in the browser. The
  numbers, the games and the failing destinations are always of the last minutes.

### Use, unusual use and tests (since 1.16.0)

None of this limits or changes anything, and none of it asks dnsdist, unbound or sniproxy for more.

- **Queries per user** (`activity/asked.py`). The recorder sees each DNS answer anyway; for this it
  adds to three counters of the address and the minute, in memory, and writes them once a minute. An hour that
  is over becomes one packed row: of each address the sums, its busiest minute, and every minute with 20
  queries or more. Smaller minutes are only in the sum, which is what keeps it small: with
  10,000 users about 0.5 to 1.5 MB a day, for as long as the fast days are kept.
- **Whose they were** is worked out when somebody looks, from the assignment at that hour.
- **Unusual use** (`activity/unusual.py`) runs in the recorder, once a minute, on the same counters.
  The names of an address are looked at only once its count is over `look_from`. It begins after `minutes`
  minutes over a limit and ends under `end_share` percent of it. It is a line in "Needs attention", and
  does not make the server "not healthy".
- **By group** (`groupuse.py`) reads what the history and the activity log have. Nothing new is stored.
- **Play or download** (`parts.py`, since 1.17.0) is decided for each name when somebody looks, from the data and the connections that
  the history has: data from the destination, divided by the connections that worked. From `[groups] download_mb` on it is a
  download, under `play_mb` it is play. In between a word in the name decides ("cdn", "patch"), and
  otherwise it is not clear. It is an estimate: a launcher that keeps one connection open for hours looks like a download, and
  a download in many small pieces looks like play. What an admin said goes before it. A name with no connection that worked
  is not clear.
- **Users and addresses** are two numbers since 1.17.1 wherever users are counted: an address that nobody is known for is no user,
  since one user may have had many of them.
- **What is said of a group** (`groupinfo.py`) is in `choices.json` and never in the domain list. A renamed group takes it
  along. A group put into another one leaves that one as it was, and fills in what nobody had said of it. Every page has it
  from `GET /api/groups/said` and reads it again when the overview tells of another version.
- **Tests of the games** (`gametests.py`): ask this server's DNS for the name and expect this server's own
  address; then connect to it with that name, so that the list, sniproxy and the tunnel are in the
  way. Both start from a loopback address, which is how the counts leave them out. A plain TCP test cannot tell the
  proxy a name; there the destination is connected to directly, and the page says so. When every test fails at
  once it is one problem.
- **Maybe missing** (`missing.py`): once a day at the quietest hour, at the lowest priority, and it stops when the
  server is busy. It reads the names that got no address of this server and lie beside names of the list. "Add…" fills in the
  form of the domain list and asks for its preview; there is no other way from here into the list.

### Network quality (since 1.9.0)

`ping.Prober` runs in the dashboard's own event loop: no thread, no `ping`
process. ICMP goes through the kernel's ping socket, or a raw one that is given
echo replies only. The time of an answer is the kernel's (`SO_TIMESTAMPNS`, and
`TCP_INFO` for a TCP target), so a busy dashboard does not look like a slow
network. Targets are spread over the interval, and a target that is down is not
asked more often.

A minute is one row per target holding every answer (`ping_minutes`, 16 bits
each, `0xFFFF` for a lost one), not an average: with six answers a minute, a
95th percentile made from averages would be wrong, and all of them are 0.1 MB a
day. They go with the history's retention.

`ping.judge` decides, and everything shows its verdict (`ping.state_of`: the
Overview's badge and number, the Health check, the events): latency by the
median of each finished minute, over three answered minutes in a row, coming and
going (a minute without an answer says nothing about it); loss over the last 15
minutes whatever the interval, once 10 probes were sent, with four or more lost
in three or more minutes and more than chance would lose at half the warning
share, and over again once less than half of its own limit was lost in them;
"no answer" after three minutes and six probes, all lost, until the first
answer. Minutes on both sides of a pause of two minutes or more are not in a
row. It goes through the two hours kept, oldest first, so a restart does not
change the verdict. The Health check is run at once when a verdict or its reason
changes, and judges the prober's own minutes when the history is off. A worse
reason (slow, lost packets, no answer) is told again, a better one is not. Settings are taken over without a restart
(`settings.LIVE`).

A hostname that leads to this server itself, as every proxied name does when
the server uses its own DNS, is asked at `[probe] resolver` instead. The
viewer gets labels and numbers, not addresses.

## 9. Internationalisation

Two mechanisms, for two different kinds of string.

**Static UI labels** live in the `STR` catalog in `static/app.js` (the Logs
place has its own in `logs.js`) as `[english, persian]` pairs, applied to `data-i18n` attributes. Switching
language re-renders from memory; nothing is refetched.

**Server-generated text** — guard warnings, lookup verdicts, staleness
messages, probe reasoning — is built in `i18n.py` and returned as
`{"en": ..., "fa": ...}`. The browser picks. This is why switching language is
instant even for a warning that was computed server-side ten minutes ago.

`.github/scripts/check-i18n.mjs` fails CI on a missing key, an unused key, or
an empty string in either language. A dynamic key (`t('groups.' + state)`)
defeats that check, so use an explicit map instead — there is a comment at the
one place this came up.

Numbers, sizes, durations, dates and times are written by `common.js` alone,
for both pages: Persian digits in Persian, Gregorian dates and the server's
clock in both languages.

RTL is a `dir="rtl"` flip on `<html>`, not a second stylesheet. Identifiers,
addresses, log lines and diffs are forced back to LTR, because an IP rendered
right-to-left is unreadable.

---

## 10. Extending it

### Adding a data source

1. New module in `sources/`. Parse into plain dicts; no HTTP, no app imports.
2. Give it a `selftest()` that runs against a documented reference sample first,
   then against live data. Record the sample in `docs/DATA-FORMATS.md`.
3. Tests in `tests/test_parsers.py` using literal lines from a real deployment.
4. Wire it into `state.py` as a poller, or call it on demand from `app.py`.

### Adding a panel

1. Markup in `templates/_panels.html` with `data-i18n` attributes, a button
   for it in the sidebar (`index.html`) and an icon in `_icons.html`.
2. `STR` entries for every label, both languages.
3. A render function in `app.js`, added to `redrawAll()` so a language switch
   re-renders it, and to `TAB_LOADERS` if it fetches when opened. Put
   `${WRITES}` on every button that changes something.
4. A read-only endpoint in `app.py` behind `require_session`. If it carries an
   address of this server or of the other one, pass it through `viewer.Filter`
   for a viewer and for support.
5. Its loading, empty and error states with `stateHtml`, and its numbers with
   the formatters of `common.js`.

### Adding a write action

1. A `build_*_plan()` in `sources/domains.py` returning a `Plan`.
2. Accept the action name in `api_preview` **and** in `domains.LOCAL_ACTIONS`.
3. Gate the route with `require_operator`, not `require_session`.
4. Audit the attempt — refusals too.
5. A test per guard in `tests/test_guards.py`.

### Adding a notifier

Subclass `alerts.Notifier`, implement `enabled()` and `send()`, add it to
`build_notifiers()` behind its own config keys. Call `super().__init__()`: the
dispatcher keeps track of what each notifier accepted. An event is marked
notified only when every enabled notifier has it. One that failed gets it again
after a minute, for as long as the condition is open; the others do not.

---

## 11. Deliberate non-goals

- **No database for the allow-list.** `domains.txt` is the single source of
  truth, including for groups, which are a comment convention inside it. A
  second store would drift.
- **No automatic domain addition.** Ever. See §6.
- **No JS build step, no CDN, no external fonts.** See §7.
- **No per-connection figures in the history database or `/metrics`.** See
  §8. The activity log is the one place that has them, never for a
  viewer.
- **No agent on the clients.** Everything is inferred from what the server can
  already see.
- **It does not read the router.** The `Permited` address-list gates the DNAT
  for 80/443 and is not reachable from here. Where that matters — the triage
  page — the wording is a likelihood with its evidence, never a claim of fact.
