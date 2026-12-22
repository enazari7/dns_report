# Roadmap and known limitations

Honest list of what is missing, what is deliberately absent, and where the
rough edges are — so whoever picks this up next does not rediscover them.

## Known limitations

**It cannot read the router.** The `Permited` address-list gates the DNAT for
80/443 and is not reachable from the server. Where that matters — the triage
page — the wording is a likelihood with its evidence, never a claim of fact. A
read-only RouterOS API client would close this; it was considered and left out
because it needs credentials for a device the dashboard otherwise never
touches.

**The dnsdist ring buffer is the only window on DNS queries.** It holds the
recent past only. `grepq_limit` bounds how much is scanned, and a name's
apparent first-seen time would walk forward as entries age out — which is why
the domain registry exists. Since 1.7.0 the activity log keeps every DNS
answer and proxied connection per address, when it is switched on, by root or
by the operator in the Logs place: that was a privacy decision, and the owner
made it (ARCHITECTURE §8). It has its own account, and an address is not a person.

**The activity log stays on the server.** Days older than the fast window are
kept compressed on the same disk until they expire. Moving them to a storage
server is planned; the files are made to be copied as they are.

**The port watcher runs a continuous `tcpdump`.** Opt-in, time-bounded, and not
something to leave on. A permanent version would want eBPF or conntrack rather
than parsing text.

**`registrable_depth()` is not a real Public Suffix List.** A small table of
multi-label TLDs decides "is this a bare root". A miss costs an extra warning,
never a wrong write. Shipping the PSL would be more correct and a dependency.

**The X.509 parser in `probe.py` and the DNS one in `sources/dnsdist.py` are
targeted scans, not real parsers.** Both are documented as such, and both fail to "unknown" rather than
to a wrong answer. They exist to avoid a crypto dependency on a box that may
have no outbound HTTP.

**What the proxy logged while the dashboard was off is counted afterwards, up to
a point.** Since 1.9.6 the logs are read on after a restart, up to 24 hours and
1 GiB per log, also in the file that was rotated last. Of compressed copies only a
`.gz` of up to 8 MB is read. Logs says what is missing; Traffic does not.
The first start begins at the end of the log.

**No IPv6 story for the proxy path.** The parsers handle IPv6 addresses, and
AAAA answers for a proxied name are flagged, but the deployment model assumes
A-record spoofing.

**One time zone offset for all times on a page.** The page shows the server's
local time with the offset the server has now. In a zone with summer time, times
from before the last change are an hour off on the charts and lists for as long
as they are shown. The rows of the Logs place are right, because the server writes
their times. A server in UTC, or in a zone without summer time, never has this.

**The two-server diff compares the allow-list only.** Not the generated files,
not the service state, not the router.

## Deliberately not done

These are decisions, not gaps. Changing one is a design change.

- **No automatic domain addition, ever.** Three real outages came from
  speculative additions. The tool presents candidates and evidence; a human
  decides and types the domain to confirm.
- **No database for the allow-list.** `domains.txt` is the single source of
  truth, including for groups, which are a comment convention inside it.
- **No per-connection figures in the history database.** Its schema has only
  time buckets, which makes the misuse structurally harder. The activity log is
  the one place with single connections: off by default, with an account of its
  own. See ARCHITECTURE.md §8.
- **No JS build step, no CDN, no external fonts.** The target box may have no
  outbound HTTP, and the CSP forbids external origins.
- **No agent on the clients.** Everything is inferred from what the server can
  already see.
- **No multi-tenant model.** Three fixed accounts at most — the operator, a
  read-only one and one for the activity log alone — and that is the whole of
  it.

## Planned by the owner (next phase)

Decided, not started. Keep current changes compatible with these.

- **Machine API for other programs.** A token-authenticated, versioned JSON
  API (e.g. `/api/v1/...`) separate from the browser session + CSRF flow, so a
  billing panel, a bot or another server can read status/traffic and, with a
  separate scope, request changes through the same guarded write path.
- **Viewing without SSH, from a web page or a proxy on another server.**
  Today: an SSH tunnel, or nginx on another server (README §4). Next:
  possibly a central page that aggregates
  several servers through the machine API. Note FastAPI has deprecated the
  `root_path=` constructor argument used for sub-path proxying; move to the
  server-level setting when upgrading FastAPI.
- **Easy install on any server with the same DNS layout, straight from git.**
  `deploy/install.sh` already works on any systemd distribution; the goal is a
  one-liner (`git clone … && sudo bash deploy/install.sh --yes
  --password-file …`) plus auto-detection of non-default paths.
- **An SSH key to the other server that can do only what the dashboard needs.**
  Pairing (since 1.6.0) needs no key at all. For servers that are not paired
  the key logs in as root and could run anything there (SECURITY.md). Next: on the other server, the key is restricted to the fixed commands the
  dashboard uses.

## Candidate next work

Roughly in the order that would pay off.

1. **Scheduled health snapshot.** A periodic record of allow-list diff, service
   state and error rates, so "when did this change?" is answerable without
   anyone watching. Partly there since 1.5.0: the health checks run on a
   schedule, what they find becomes an event with its time, a difference
   between the two lists is an event too, and resource use is kept for a week
   ([HEALTH.md](HEALTH.md)). Still missing: only the last result of each check
   is kept, so there is no record of the runs in between.
2. **RouterOS read-only client**, to turn the triage page's inference into a
   fact and to show the `Permited` list in the UI. Needs a credential story.
3. **More than two servers.** `[peer]` assumes exactly one. A list of peers
   would want a different diff presentation, and `apply-both` becomes
   `apply-all` with partial-failure semantics.
4. **Per-group probe sweep.** Run the probe over every member of a group and
   flag the ones that are no longer proxyable — allow-list rot is invisible
   today.
5. **Alert rule for "an entry stopped being used".** A suffix that nothing has
   queried for weeks is a candidate for removal, and the registry already has
   the data.
6. **`notified_at` per notifier** in the history. What each notifier accepted
   is only remembered in memory, so after a restart an alert that one of them
   missed goes to all of them again, and a late-added transport cannot backfill.
7. **Structured log output** (JSON to the journal) for the deployments that
   ship logs somewhere central.
8. **Signed releases.** A release publishes `install.py` with a SHA-256
   checksum. Neither is signed, so the checksum shows that the file arrived
   intact, not who made it.

## If you are picking this up cold

Read in this order:

1. `README.md` — what it does and how to run it
2. `docs/ARCHITECTURE.md` — how it fits together, and §4 for the parts that
   look wrong but are not
3. `docs/DATA-FORMATS.md` — every external format, with samples
4. `CONTRIBUTING.md` — the one rule that matters

Then run `make dev && make test` and read `tests/test_guards.py`. It is the
shortest description of what this tool promises not to do.
