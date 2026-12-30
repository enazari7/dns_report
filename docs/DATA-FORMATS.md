# Data formats

Every external text format this project parses, with a real reference sample
and the traps in each. **This is the file that goes stale first**, because the
formats belong to other programs and drift between versions.

If a panel is empty on a real server, start here, then run the matching
`selftest` — each one prints the reference case before touching live data, so a
format change is obvious immediately:

```bash
smartdns-dashboard selftest logs
smartdns-dashboard selftest dnsdist --client-ip <a client>
smartdns-dashboard selftest domains
smartdns-dashboard selftest status
smartdns-dashboard selftest peer
smartdns-dashboard selftest portwatch --client-ip <a client>
```

---

## 1. sniproxy access log

**Files:** `/var/log/sniproxy/https_access.log`, `.../http_access.log`
**Parser:** `sources/sniproxy_log.py` → `LINE_RE`, `parse_line()`
**Tests:** `tests/test_parsers.py::test_reference_line_fields` and neighbours

### Reference line

```
2026-08-02 15:17:14 198.51.100.20:39460 -> 192.0.2.46:443 -> 203.0.113.156:443 [sg.msdkfaas.com] 4363/4363 bytes tx 1628/1628 bytes rx 0.751 seconds
```

### Fields

| Position | Meaning | Notes |
|---|---|---|
| 1–2 | date, time | local time, **no zone** — parsed as local |
| 3 | client `ip:port` | |
| 4 | `->` | literal |
| 5 | listener `ip:port` | tells you 80 vs 443 |
| 6 | `->` | literal |
| 7 | origin `ip:port` | **can be the literal `NONE`** |
| 8 | `[SNI]` | **can be empty: `[]`** |
| 9–11 | `written/total bytes tx` | two numbers; a divergence means a truncated transfer |
| 12–14 | `written/total bytes rx` | |
| 15–16 | duration `seconds` | |

### Traps

- **`NONE` origin** means sniproxy could not resolve or connect. A routing
  failure; the UI flags the row.
- **Empty SNI** means the client sent none, so sniproxy had nothing to route
  on. Also flagged.
- **Byte direction.** `tx` is origin → client; `rx` is client → origin. This was
  misread once during debugging. The parser exposes `from_origin` / `to_origin`
  aliases derived from a single constant, `TX_IS_FROM_ORIGIN`. If `ss -ti` ever
  proves the opposite, flip that one constant and both aliases follow.
- **Log rotation.** Three variants, all handled; see `ARCHITECTURE.md` §4.
- **Partial lines.** A record read mid-write is buffered until the newline
  arrives, never parsed truncated and never counted as a bad line.

### Edge samples kept as tests

```
2026-08-02 15:17:14 1.2.3.4:1 -> 192.0.2.46:443 -> NONE [x.example.com] 0/0 bytes tx 517/517 bytes rx 0.004 seconds
2026-08-02 15:17:14 1.2.3.4:1 -> 192.0.2.46:443 -> NONE [] 0/0 bytes tx 0/0 bytes rx 0.001 seconds
2026-08-02 15:17:14 1.2.3.4:1 -> 192.0.2.46:80 -> 5.6.7.8:80 [api.example.com] 120/120 bytes tx 90/90 bytes rx 0.030 seconds
```

---

## 2. dnsdist console — `grepq()`

**Invocation:**

```bash
. /etc/smartdns/smartdns.env
dnsdist -c 127.0.0.1:5199 -C <(printf 'setKey("%s")\n' "$SMARTDNS_DNSDIST_KEY") \
  -e 'grepq("CLIENT_IP", 500)'
```

The key goes in as a one-line config through a pipe, never as `-k KEY`, which
would show it in the process list.

**Parser:** `sources/dnsdist.py` → `parse_grepq()`, `classify()`
**Tests:** `tests/test_parsers.py::test_grepq_column_shift` and neighbours

This is the single most useful data source in the system: it answers *what did
this client ask for that we are not proxying?*

### Reference output

Two shapes, and the same query usually produces both:

```
-407.8  198.51.100.20:60004                   32951 west-tdm.codmwest.com.  A   RD  Question
-407.8  198.51.100.20:60004   8.8.4.4:53      32951 west-tdm.codmwest.com.  A   41.7  RD  No Error. 4 answers
```

### Traps

- **Column shift.** Field 3 is the upstream server **only when it looks like
  `ip:port`**. In a Question row it is the query id and everything after shifts
  left by one. The parser checks the shape rather than counting fields.
- **An upstream means NOT proxied.** If the upstream column is populated the
  query went upstream, so dnsdist did not spoof it.
- **One row is not enough to decide.** A name is unproxied if it appears in *at
  least one* row with an upstream; it is proxied only if it never does. Judging
  from the Question row alone would classify everything as proxied.
- **Timestamps are negative seconds relative to now**, so absolute time is
  `now + offset`.
- **Query names carry a trailing dot**, stripped on parse.
- **The ring forgets.** A name's apparent first-seen time walks forward as
  entries age out, which is why `store.py` keeps a registry whose `first_seen`
  only ever moves backwards.

### The derived view, as a shell one-liner

Useful for checking the parser against the shell:

```bash
. /etc/smartdns/smartdns.env
dnsdist -c 127.0.0.1:5199 -C <(printf 'setKey("%s")\n' "$SMARTDNS_DNSDIST_KEY") \
  -e 'grepq("198.51.100.20", 600)' \
  | awk '$3 ~ /:53$/ {print tolower($5)}' | sed 's/\.$//' | sort -u
```

### Other console commands used

| Command | Parser | Used for |
|---|---|---|
| `showVersion()` | none, any answer will do | is the console alive |
| `showServers()` | `parse_show_servers()` | upstream health; parsed loosely by header name |

---

## 3. The allow-list

**File:** `/etc/smartdns/domains.txt`
**Parser:** `sources/domains.py` → `parse()`
**Tests:** `tests/test_parsers.py`, `tests/test_guards.py`

### Format

One domain suffix per line. `#` starts a comment; a line whose code part is
empty is inactive. Inline comments are preserved for display and survive a
disable/enable round trip.

```
# allow-list
sg.msdkfaas.com
west-tdm.codmwest.com   # tdm matchmaking

# @group codm
west-chat.codmwest.com
# @endgroup

api.other.example   # @group misc
```

### Conventions this project adds

Both are comments, so `domains.txt` remains the single source of truth and
nothing else has to be kept in sync.

**Groups.** A `# @group <name>` line opens a group that runs until `# @endgroup`
or the next `@group`; `# @group <name>` in a line's own comment tags just that
line. Names: `[A-Za-z0-9._-]`, up to 40 characters.

**Disabled entries.**

```
# DISABLED via dashboard 2026-08-03 22:49:22 - reason | west-tdm.codmwest.com   # matchmaking
```

The delimiter is ` | `, **not** `:`, because the timestamp and the reason both
contain colons and a colon delimiter cannot be unambiguously undone. `|` is
stripped from reasons on the way in, so it only ever appears as the delimiter.
`DISABLED_LEGACY_RE` still parses the colon form written before 1.2.0.

"Remove duplicates" uses the same marker with the reason `duplicate`, and
entries commented out because a broader one covers them the reason `covered by
<suffix>`. A disabled
line only counts as a switched-off name if no active line has that name, and only
the first of several counts.

### Matching rules

- A suffix matches its own root **and every subdomain**: `example.com` matches
  `a.b.example.com`.
- The **most specific** (longest) matching suffix wins when several match.
- **CNAME targets are never matched** — matching is on the query name only.
- **No exclude syntax.** List the exact FQDN; never the root.
- `registrable_depth()` decides "is this a bare root" using a small
  multi-label-TLD set (`co.uk`, `co.ir`, …). Not a full Public Suffix List; a
  miss costs an extra warning, never a wrong write.

---

## 4. `smartdns.env`

**File:** `/etc/smartdns/smartdns.env`
**Parser:** `config.py` → `read_env_file()`

Shell-style `KEY=VALUE`. Handles `export `, single and double quotes, and
inline comments on unquoted values. **Nothing is executed.** Read fresh on every
use so a key rotation needs no restart. The key is never logged or echoed into
an error message.

Variables used: `SMARTDNS_DNSDIST_KEY`, `SMARTDNS_DNSDIST_API_KEY`,
`SMARTDNS_PUBLIC_IP` (the first choice for `public_ip = auto`) and
`SMARTDNS_BIND_IPS` (this server's own addresses; commas, spaces, quotes and
`:port` are all tolerated). The values of variables whose names contain `KEY`,
`PASS`, `TOKEN` or `SECRET` are read as well, only to take them out of what
the health checks store and show ([HEALTH.md](HEALTH.md)). Nothing else in the
file is looked at.

```bash
# comment
export SMARTDNS_DNSDIST_KEY="abc+def/ghi="
PLAIN=value with spaces # trailing comment
SINGLE='quoted value'
```

---

## 5. Generated dnsdist config

**File:** `/etc/dnsdist/dnsdist.conf` (read-only, never written)
**Parser:** `addresses.py` → `scan_dnsdist()`

Read for one purpose: to find the address dnsdist sends clients to. It is
compared with `SMARTDNS_PUBLIC_IP`, and a difference is reported; without that
variable it is the public address. It is not the first choice because a cloned
VM can still have the original's address in here.

```lua
addAction(SuffixMatchNodeRule(proxyNames), SpoofAction("203.0.113.7"))
```

Lua comments are ignored, so an old address left in one does not count. A
variable used in the directive is followed to its assignment, and
`os.getenv("SMARTDNS_PUBLIC_IP")` counts as agreement.

An explicit `Spoof*(...)` directive is believed as written: only
loopback, unspecified and multicast are rejected, so lab and documentation
ranges work. The fallback inferred scan is stricter and skips known public
resolvers and our own interface addresses.

`check` and `doctor` both print where the value came from:

```
public IP      203.0.113.7   [/etc/dnsdist/dnsdist.conf (spoof)]
```

---

## 6. systemd and `/proc`

**Parser:** `sources/sysinfo.py`

Service state comes from `systemctl show <unit> -p ActiveState,SubState,MainPID,…`.

Process start time is read from **`/proc/<pid>/stat` field 22 plus
`/proc/stat` btime**, not from systemd's `ActiveEnterTimestamp`, because that
string is locale- and timezone-dependent. `comm` can contain spaces and
parentheses, so parsing starts after the last `)`.

Restarts are counted from `ExecMainStartTimestampMonotonic`, and the log before
the last stop is found with `ActiveExitTimestampMonotonic`: plain microseconds
since boot, with neither problem. `NRestarts` is no use for this, because it only
counts systemd's own `Restart=`.

`activating/start-post` with a main PID means the service is up and its
`ExecStartPost` scripts are still running. The states are in
`sysinfo.unit_state`. Whether sniproxy accepts connections is read from
`/proc/net/tcp` and `tcp6` (state `0A` is LISTEN, and the kernel lists those
first), because a test connection would show up in its log as a failed one.

This feeds the **staleness check**: if `domains.txt` is newer than the running
sniproxy process, the file on disk looks correct while the process still serves
the old routing table. Invisible from the shell, and it once cost a whole
debugging session — so it is a banner above every panel.

---

## 7. tcpdump

**Invocation:**

```bash
tcpdump -l -n -i any '(tcp[tcpflags] & tcp-syn != 0 or (ip6 and ip6[6] == 6 and ip6[53] & 0x02 != 0)) and host <ip> and not port 53 and not port 80 and not port 443'
```

**Parser:** `sources/portwatch.py` → `LINE_RE`
**Tests:** `tests/test_parsers.py::test_tcpdump_line_shapes`

### Two shapes

Older tcpdump, and newer with `-i any` adding an interface/direction prefix:

```
15:17:14.123456 IP 198.51.100.20.39460 > 192.0.2.46.8080: Flags [S], seq 1, win 64240, length 0
15:17:14.323456 eth0  In  IP 198.51.100.20.39461 > 1.2.3.4.8085: Flags [S], seq 1, win 64240, length 0
```

### Traps

- **Ports are separated by a dot, not a colon:** `1.2.3.4.8080`.
- **`tcp[…]` is IPv4 only** in libpcap, so IPv6 has a clause of its own: the
  flags at 40 + 13, right after the fixed header.
- **Flags:** `[S]` is a SYN, `[S.]` is a SYN-ACK — the `.` *is* the ACK.
- **The BPF filter is built from a validated IP only**, never free text, so
  there is no filter-injection surface. `build_filter()` raises on anything
  that is not an address.
- Capture is bounded by `max_runtime_s` so a forgotten watcher cannot run
  forever on a box carrying live traffic.

The signature being hunted: SYNs to a non-80/443 port with no SYN-ACK back.
That is how the CODM downloader problem was found, after hours of manual
tcpdump.

---

## 8. `dig`

**Parser:** `sources/dnsdist.py` → `dig()`

`dig +short @<resolver> <name> <type>`, parsed as one answer per line. Requires
`dnsutils`; degrades to an explanatory message if absent. Used by Investigate →
A name for A, AAAA and HTTPS — AAAA answers for a proxied name are flagged,
because a client that follows IPv6 bypasses the proxy entirely.

---

## 9. DNS wire format (the probe)

**Parser:** `sources/dnsdist.py` → `ask()`, also used by `probe.resolve_via()`
and the DNS health check

A hand-built A query with a random id and a minimal response walk, rather than a
dependency. Only an answer from the server that was asked, with that id, counts.
Handles compression pointers (`0xC0`-prefixed labels). Deliberately does **not**
use `getaddrinfo`, which would hit this server's own dnsdist and return the
spoof address for a listed name — the probe would be testing the proxy against
itself.

---

## 10. X.509 DER (the probe)

**Parser:** `probe.py` → `_names_from_der()`

A targeted scan for the subjectAltName OID (`2.5.29.17`) reading dNSName
entries, with commonName (`2.5.4.3`) as a fallback. Not a real ASN.1 parser.

It exists because the probe must use `verify_mode = CERT_NONE` — it is asking
"does the handshake complete for this SNI", not "do I trust this host" — and
Python then leaves `getpeercert()` empty. `_cert_covers()` returns `None` for
"unknown" rather than `False`, so a parse miss never produces a wrong verdict.

---

## 11. Formats this project *writes*

| File | Format | Notes |
|---|---|---|
| `domains.txt` | as above | atomic write: temp file, mode/owner copied, `os.replace` |
| `/root/smartdns-backups/domains.txt.<stamp>` | verbatim copy | `shutil.copy2`, before every write and before a restore |
| `/root/smartdns-backups/domains.txt.<stamp>.manual` | verbatim copy | since 1.10.4: **Back up now**. Its note, if it has one, is beside it in `.domains.txt.<stamp>.manual.note` (UTF-8, one line, mode 600) |
| the other server's `domains.txt`, and its backup `<backup_dir>/domains.txt.<stamp>.peer` | as above | only on **Apply to both** without a pairing, over SSH (`peer.py` → `REMOTE_APPLY`). A paired server writes its own file and its own backup |
| `config.ini` | INI, comments kept | `settings.py`: from the Settings panel and `reconfigure`; temp file, mode 600, `os.replace` |
| `config.ini.<stamp>.bak` | verbatim copy | before every change of `config.ini`; the last 20 are kept |
| `config.ini.pending` | JSON | the change on trial, until it is kept or undone |
| `/var/lib/smartdns-dashboard/history.db` | SQLite, see `store.py` | mode 600, WAL. Events, audit, domain registry, traffic, service starts (since 1.9.5 also the dashboard's own runs, as `@dashboard`), health results, resource samples and, since 1.9.0, the ping minutes. Since 1.9.6 `meta` also has `log_position`, where the counting is in the proxy's logs. Since 1.10.3 also the notes on problems (`problem_notes`, kept for a year), and planned work in `meta` (`planned_work`; `held` is where the silence began, if one work followed another). `events.told_as` is how a problem was when it was told, while it has got worse and that is not told yet. Since 1.16.0 `game_tests`: each run of a test of the games |
| `/var/lib/smartdns-dashboard/ip-names.db` | SQLite, see `ipnames/table.py` | mode 600, WAL. Since 1.13.0, and only where user names are set up: `users(id, name, shown)` (`shown`, the display name, since 1.14.0; a file of 1.13.0 gets the column at the first write, and that version does not mind it), `spans(ip, start, ref, user, end, ours)` with the times in UTC seconds (`ref` is the other system's number of the assignment, or 0; `end` is null while the user has the address; `ours` is 1 where the end is not the other system's word), and in `meta` how the fetching goes. Kept as many days as the activity log keeps, at most 183, and at most 1 GB. No name is written into any other file |
| `systems.json` beside `config.ini` | JSON, mode 600 | since 1.10.0: the API tokens (hashed), the webhook, the reference servers and, since 1.13.0, `names`: address, token and switches of the system that knows the users. Since 1.18.0 also `telegram` (the bot's token, the group and the topics), `alerting` (grades, quiet hours, zone, language, link) and `neighbour`; older versions leave these three as they are |
| `users.json` beside `config.ini` | JSON, mode 600 | since 1.10.0: the users that are not in `[auth]`, with the hash of their password. Those with the role support are in a list of their own, `support` (since 1.15.0): older versions leave it alone, and there these users cannot sign in |
| `choices.json` beside `config.ini` | JSON, mode 600 | since 1.15.0: `hidden`, the destinations that an admin has hidden, each with `by` and `at`, and whether support may export; since 1.16.0 also `kinds` (group to `game`, `download` or `other`), `tests` (the tests of the games), `known` (addresses to leave out of unusual use) and `not_missing` (names that are not suggested). 1.15.0 leaves these as they are. Since 1.17.0 also `own_kinds` (kinds of the admins' own), `groups` (each group's own kind, `pin`, `platforms`, `en`, `fa`) and `parts` (names that are always `download` or `play`); 1.16.0 leaves them as they are, and shows a group of an own kind as "not said yet" |
| `dashboard-groups.json` (wherever it was saved) | JSON | since 1.17.0, the export of what is said of the groups: `format` `dns-report-groups`, `version` 1, `kinds`, `groups`, `names`. No secret, user or address |
| `/var/lib/smartdns-dashboard/peer-test.json` | JSON | the last test of the other server, for the Settings card (since 1.9.5) |
| `/var/lib/smartdns-dashboard/last-change.json` | JSON, mode 600 | the last change of the list: who, when, what, the SHA-256 before and after, and the backup from before it, to take it back (since 1.12.0) |
| `/var/lib/smartdns-dashboard/signed-out.json` | JSON | session ids that signed out, until they would have expired (since 1.9.2) |
| `/var/lib/smartdns-dashboard/identity.json` | JSON | which machine this is, to notice a clone (`identity.py`) |
| `/var/lib/smartdns-dashboard/update/` | JSON, the downloaded installer, a copy of `updater.py` and of the unit | state of an update (`update.py`, `updater.py`) |
| `/opt/smartdns-dashboard`, `.previous`, the systemd unit | the program | only during an update, by the installer of the new release (`updater.py`) |
| `/etc/smartdns-dashboard/cert.pem`, `key.pem` | PEM | only `make-cert`; key mode 600 |
| `/run/smartdns-dashboard/health.lock` | empty | keeps two rounds of health checks apart |
| `<activity dir>/hot/<day>.db` | SQLite, see `activity/store.py` | a fast day. Since 1.9.1 also the tables `active(ip, slots)` and `active_name(name, slots)` (a 48-bit mask of the half hours, UTC), and in `meta` the keys `writer` (the version that began the file), `slot_minutes` and `slot_counts` (the day's counts per half hour). Since 1.9.5 the table `seen_before(name, ip, back, hours, n)`: connections that ended on this day and began `back` days before, in those hours. Since 1.16.0 the table `asked(hour, part, data)`: the DNS queries of each address, packed by the hour (`activity/asked.py`). It goes when the day is archived. In days begun by 1.9.2 to 1.9.4 `conn_time = start`: a connection's time is when it began; in all others (`end`, or without it) when it ended. The page and the CSV always show the start, computed from the duration. A file that turned out damaged while it was written is set aside as `<day>.db.damaged-<time>`, at most three a day, and deleted with its day (since 1.9.5). A file begun by 1.9.0 or older has none of them; the page then counts the log's own day |
| `<activity dir>/archive/<day>.tsv.gz` | gzip of tab-separated text, sorted by address | an older day. Its header names the columns; an address is not a person |
| `<activity dir>/archive/<day>.idx` | JSON | where each address begins in it, and `conn_time` as above: it says what the `time` of a connection in the `.tsv.gz` is |
| `<activity dir>/archive/<day>.names.json.gz` | JSON | which part of it holds which name |
| `<activity dir>/status.json` | JSON | the recorder's status, at least once a minute; since 1.9.1 also `late` (rows of a day already archived, not written), since 1.9.6 `written_until`, and `kernel_packets_total`, `kernel_drops_total` (since the recorder started); since 1.9.7 `no_card` (`{interface: why}`, of those it cannot record on now) and, while `state` is `failed`, `away` (there is no interface to record on; it is looked for every minute) |
| `<activity dir>/unusual.json` | JSON, mode 600 | what looks like abuse or a broken device: `on`, `ended`, written by the recorder once a minute (since 1.16.0) |
| `<activity dir>/missing.json` | JSON, mode 600 | names that may be missing from the list, looked for once a day: names and numbers, no user (since 1.16.0) |
| `<activity dir>/lately.json`, `lately.asked` | JSON, mode 600; empty | whom the DNS answered in the last five minutes, and how many answers it gave. Written once a minute, and only while somebody has the dashboard open: that is what the time of `lately.asked` says (since 1.15.0) |
| `<activity dir>/recorder.lock` | the recorder's pid | held while the recorder runs (since 1.9.1) |
| `<activity dir>/position.json` | JSON | where the recorder is in the proxy's logs, once every day file is written; the day files have it too, as `log_position` in `meta` (since 1.9.6) |
| `<activity dir>/unrecorded.json` | JSON, `[[from, to, "dns", "some" or "all"], ...]` | when for a minute or more no DNS answers, some of them not (`some`, since 1.9.7), or nothing at all, were recorded (since 1.9.6) |
| `<activity dir>/clock.json` | JSON | the last time that the recorder trusted, and whether the clock jumped since (since 1.9.6) |
| `<activity dir>/.housekeeping.lock` | empty | keeps two rounds of archiving and deleting apart |
| `<activity dir>/notes.json` | JSON | since 1.9.1: when this server first ran a version that names itself in the day files, and whether the notice about older days was dismissed; since 1.9.7 `began`: `{ts, sure}`, when the recording began here |
| `/metrics` | Prometheus text format | `_render_metrics` in `app.py`; an answer, not a file |

---

## When a format has changed

1. Run the matching `selftest`. The reference case prints first; if that passes
   and live data fails, the format on your build differs.
2. Capture three real lines.
3. Add them to `tests/test_parsers.py` as a new case — **before** changing the
   regex, so the new behaviour is pinned.
4. Adjust the parser. Keep the old sample passing if the two shapes can coexist;
   tcpdump and the disable marker are both handled that way.
5. Update the section above with the new sample.
