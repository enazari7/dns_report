# The health checks

The **Health** panel shows whether the DNS server does what it should, and what
the server and this dashboard use. The checks run by themselves; "Check now"
runs all of them at once, at most once a minute, for a viewer too.

---

## What they may do

- **They only read.** Nothing is changed, applied, reloaded or restarted. A
  failing check shows the command that would fix it; running it is up to you.
- Every command has a time limit and runs at the lowest CPU and disk priority,
  outside the part of the dashboard that answers browsers.
- Two runs never overlap. A scheduled run that finds another one going runs
  right after it, within a few seconds. The lock is
  `/run/smartdns-dashboard/health.lock`.
- Secrets are replaced by `***` in every text before it is stored, shown or
  sent as an alert: the values of `smartdns.env` variables whose names contain
  `KEY`, `PASS`, `TOKEN` or `SECRET`, and from the config `secret_key`, the
  metrics `token`, the Telegram token and the webhook URL. Values shorter than 6
  characters are left alone.
- `smartdns-dashboard status` runs no check. It reports what the service found.

## When something becomes an event

| What | When |
|---|---|
| a service is down, dnsdist was restarted | at once |
| a DNS query or the relay check fails | after two runs in a row |
| the relay check was not run because its list files are missing | at once |
| the Google exit address is not known | never; shown on the panel only |
| an exit address changed | once for each change; shown for a day, or until it is again the one it was before (since 1.20.1) |
| the sites that tell the public exit address are silent, and ping targets outside answer | never; shown on the panel only, as the way out is open (since 1.20.1) |
| anything that comes and goes (CPU, memory, connection table, sniproxy errors, dropped queries) | after two runs in a row |
| everything else | at once |

One check is one event, whatever it finds: several deviations are a list inside
it. If another one joins, the event is reported again.

The panel shows a failure from its first run on. Events go through the same
delivery as all others ([alerts] in the config).

The dashboard's own HTTPS certificate is watched outside the checks (since 1.10.3):
a warning 14 days before it ends, for a short one in the last quarter of its life,
and once more when it has ended. It is the one that is being served: a newer file
helps only after a restart of the dashboard, and the warning says so.

During **planned work** (since 1.10.3; **History → Problems**, or
`smartdns-dashboard quiet begin MINUTES --reason TEXT`) all of this goes on and is
recorded, but no message is sent. It ends by itself after 4 hours at the latest.
What is still wrong then is told. Restarts of the time of the work do not count any
more, the checks that found something run again first, and the share of failed
connections is judged from 10 minutes after it on, without those of the work.

---

## The checks

### Every 5 minutes (`fast_minutes`)

**Services.** `systemctl show` for dnsdist, unbound, sniproxy and
sniproxy-extra; a unit that does not exist is skipped. A unit that is not
running is looked at again after 3 seconds. The starts in the last 24 hours come
from the journal, found by systemd's message id, so restarts by a script count
too. An admin can see the last journal lines from before a stop. A restart of
dnsdist that came from a change made in this dashboard, or within five minutes after
`domains.txt` or the config made of it was changed by somebody else, is shown, but is
no warning. A file that is written again with the same content is no change. If systemctl itself does not answer, as on a very busy machine, that is
not "not running": after four looks in a row it is a warning that the service
could not be checked. A service that is really down is critical at once anyway:
the kernel says that none of its processes is left, or it does not answer. A unit
that is masked is off on purpose: it is mentioned in the details and is no problem,
unless it is one the dashboard restarts or watches ([services] in config.ini).

**unbound: load.** `unbound-control stats_noreset`, which leaves the counters
alone, and `get_option` for `num-queries-per-thread` and `num-threads`. Two
separate problems:

- *Late or dropped answers*: how much `total.requestlist.exceeded` grew in about
  ten minutes, as a share of `total.num.queries`. A warning above
  `unbound_late_percent`, from `unbound_late_min` on, in two looks in a row, if it
  also went on since the last look. After a restart of unbound nothing is judged
  before there are two looks at least ten minutes apart.
- *The queue is filling up*: `total.requestlist.current.user`, the queries of
  clients that wait now, above `unbound_queue_percent` of `num-queries-per-thread`
  x `num-threads`. If unbound does not say how large that is, nothing is judged.
  (`requestlist.current.all` also has unbound's own questions, which do not count
  for its limit. It is in the details.)

What `requestlist.exceeded` counts depends on the version. Up to 1.19 it is queries
that found no room. From 1.20 to 1.22, and in older packages of distributions with
the same security fix, also answers that came later than `discard-timeout` and
queries over `wait-limit`. unbound 1.23 counts those two on their own
(`num.queries_discard_timeout`, `num.queries_wait_limit`), and the details show them.

**DNS.** Five queries for random names under `example.com`, to the address
dnsdist listens on ([dnsdist] `dns_check`). No cache can know them, so they take
the whole way through unbound to the public resolvers. "No such name" is an
answer. Then `spoof_name`, which has to get this server's own address. It must
be on the allow-list; if it is not, the check says so. If names go unanswered,
`showServers()` is asked as well, the one use of the dnsdist console here.

**PSN directly.** Only for the role `dns-psn-direct`: `psn_name` must get some
address, but not this server's.

**sniproxy errors.** The new lines in the error logs of both instances. The
paths come from `/etc/sniproxy.conf` and `/etc/sniproxy-extra.conf`. Each line is
read once; the first run only notes where the file ends.

| Line | Counted as |
|---|---|
| `recv(server)`: refused or timed out | the destination or the tunnel. Warning from `sniproxy_errors` in 5 minutes on |
| `recv(client)`: reset | the client hung up, normal on a busy server |
| `did not include a hostname` | a client that sends no name |
| `waitpid: No child processes` | nothing, it is harmless |

**Server resources.** CPU, memory, the disks of `/` and `/var/log`, and the
kernel's connection table, all from `/proc` and `statvfs`. Memory, disk and the
connection table are critical from 97% on. Since 1.10.3 a disk below its limit is a
warning too when it grew on each of the last three days and would be full in 14
days at the slowest of these three. Under four days of measurements nothing is
said. Since 1.11.1 logs that are rotated once a week are no such growth: nothing is
said if the disk fell within the last week by about what the week before had brought,
as it did a week earlier, and the next fall comes before the disk is full. It takes
two weeks of measurements to know that; until then the warning may come without need.
If the rotation does not come, the warning does, half a day later.
The activity log is left out while it is still filling the days it keeps and
there is room for them, and for four days after that.

**This dashboard.** A warning if it used more than 30% of its CPU quota or held
more than 70% of its memory limit for 10 minutes. Copies of files that the
kernel can drop at any time do not count for that; the chart shows them.

**Activity log.** Only when it is on: the same problems as the head of the
Logs place, none of its rows. It is critical when the recorder cannot capture,
is not running, has not reported within five minutes of the start, or cannot write
(with the reason and since when), or has stopped at
its size limit, and a warning when a day's file is damaged or could not be
archived (it is left as it is, everything else goes on), when the clock moved far
ahead (nothing is deleted or archived by age for a day then, since 1.9.6), when the
disk will not hold the days it should, when it is near its limit (not with
`delete-oldest` while that is making room as meant, since 1.9.2), and since
1.9.2 when the recorder lost answers lately: 100 or more in the last 15
minutes and at least 1% of those the kernel saw.

**Games** (since 1.16.0). The tests of the games, if any are set: a test that failed twice in a row and has not
come back twice. If all of them fail at once it is one problem: the tunnel, or this server. It is run
again when that changes, does not count for the verdict on the server, and is not sent to the webhook. Telegram gets it (since 1.18.0): see [ALERTS.md](ALERTS.md).

**Telegram** (since 1.18.0). Only while it is on: whether the messages arrive. A topic that is
gone, a group with a new ID, a refused token and a Telegram that has not been reached for 15 minutes are
warnings. It sends nothing itself, and does not count for the verdict on the server. See [ALERTS.md](ALERTS.md).

**Network quality.** The ping targets of Settings, if there are any: slow, losing
packets or not answering for three minutes or more (and for six packets or
more, so at a 60-second interval six minutes; until then the target is shown as
waiting for an answer, which is no problem yet). It is the same verdict as the
Overview's. It is also run at once when that changes, and works without the
history too. It does not count for the verdict on the server, nor for
`health.level` in `status --json`. A target that cannot be pinged at all, for
example a name that does not resolve, is a warning.

A loss is over once less than half of its limit was lost in the last 15 minutes.
If a slow target starts to lose packets or stops answering, the event is told
again, because it got worse; the way back is not. A restart of the dashboard does
not end an event: until enough has been measured, the target keeps the problem it
had.

**User names.** Only where they are set up. How many addresses have a user now, and
when they were last fetched. 30 minutes without a good answer is a warning, with the
reason: until then a name may be the user of before. So is a clock of the other system
that is more than 60 seconds from this one's: around a change of hands the wrong user
could be shown. It asks nothing itself, and names no user.

### Every 10 minutes (`relay_minutes`)

**Relay and direct rules.** Runs `setup-udp-relay.sh --check`, never without
that argument. It compares the rules, applies none, and passes only with exit
code 0 and `OK` as its last line. `WRONG` and `MISSING` lines are shown; the line
about the MikroTik is a reminder it always prints. The script creates its two
list files if they are missing, and that would trigger an apply. So without both
files it is not run, and the check warns instead.

### Every hour (`slow_minutes`)

**Timers.** `systemctl list-unit-files` and `show`. Of the timers that have to do
with this DNS setup, only those in `allowed_timers` may be on.
`provider-downloads.timer` is critical: it restarts unbound again and again.

**unbound: settings.** Asks unbound itself what it uses now: `unbound-control
list_forwards` and `get_option`, which only read. The root zone must forward to
exactly the addresses in `forwarders`. A zone of its own may have others, but
none may use Google. `serve-expired-client-timeout` must be
`expired_client_timeout`. Two things are read from the files, that is
`/etc/unbound/unbound.conf` and what it includes: `quad9_file` must be there and
`35-provider-downloads.conf` must not. If unbound does not answer, everything is
read from the files. It also runs again when one of the files changed.

**Exit addresses.** Asks `api.ipify.org`, or else `icanhazip.com`, and
`ifconfig.me`, which is at Google, from which address this server comes. Each
gets 8 seconds. They see the address of the server and nothing else. No answer
from both public sites is critical, because proxied connections leave through
the same tunnel.

**Kernel log.** `journalctl -k` for lack of memory and a full connection table in
the last 24 hours.

**Log files.** `du /var/log`, and how much it has grown since the last run.

**dnsdist and unbound warnings.** The journal of the last hour. The same warning
`repeated_warnings` times or more is reported. SERVFAIL, which unbound logs with
`log-servfail: yes`, is counted differently: by the domain that somebody registered,
so `a.x.example` and `_ldap._tcp.x.example` are one. A few dead domains are
information in the details. `servfail_domains` different ones within
`servfail_minutes` are a warning: that points at the DNS servers that unbound asks,
or at the tunnel to them. Any such stretch of the hour counts. This costs one reading
of the journal an hour; reading it every five minutes would start twelve programs for
the same lines. So this warning can come up to an hour late; the DNS check, every five
minutes, sees names that are not answered at once. SERVFAILs for TYPE65, HTTPS or PTR
queries are ignored.

---

## Settings

All in the `[health]` section; `config.example.ini` explains each option and has
the defaults. A server upgraded from an older version needs none of them.

The role can also be set in the Settings panel:

| `role` | For |
|---|---|
| `dns` | clients use this server as their DNS |
| `dns-psn-direct` | the same, but PlayStation names go directly |
| `heavy-only` | only the proxy is used. DNS is not checked, dnsdist need not run, and nothing about it raises an alert |

---

## The charts

Once a minute the dashboard notes what the server and it itself use. It reads
`/proc` and its own systemd cgroup, and starts no process. Five samples are
written at once. The history database keeps them for 24 hours; after that,
averages over 5 minutes until they are 7 days old. The highest value of each day
is kept, so the "7-day peak" is a real one and not an average.

- The dashboard's CPU and memory include whatever it started, the checks for
  example. The CPU is a share of its quota (`CPUQuota`).
- Network is the traffic of the real network cards. What goes through a tunnel
  crosses one of them too and is not counted twice. It is a rate, in megabits per
  second (Mb/s); amounts of data are in bytes (KB, MB, GB) everywhere.
- Without the history database there are only the last 3 hours, gone after a
  restart.
