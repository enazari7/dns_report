# Security policy

## The threat model in one line

**This dashboard runs as root.** It writes `/etc/smartdns/domains.txt`, runs
the deployment's update script and calls `systemctl restart`. Anyone who
reaches it and gets past the login has root on the box.

Deploy it accordingly: loopback-bound behind an SSH tunnel or a VPN by default,
and if you publish the port, both a long password and a source restriction.

## Reporting a vulnerability

Open a [private security advisory][advisory] on the repository, or email the
maintainer listed in `pyproject.toml`. Please do not open a public issue for
anything that lets someone reach the write path without the password.

[advisory]: https://github.com/enazari7/dns_report/security/advisories/new

Include: what you did, what happened, and the configuration — particularly
`bind`, `behind_proxy`, `allow_ips` and whether TLS is terminated by the app or
a proxy. There is no bounty; this is a small self-hosted tool.

## What is in scope

- Reaching any `/api/*` route, `/metrics`, or the write path without valid
  credentials.
- Escalating from the **viewer**, the **support** or the **logs** role to an admin,
  or reading what a role is not shown: the activity log, the users or the access
  settings as a viewer, the users or the access settings as support, anything but Logs
  with the role logs.
- Reading with an API token what its scopes do not name, or from an address
  that is not in its list; changing anything at all with one.
- Bypassing the guarded write path: writing `domains.txt` without a plan
  token, replaying a used plan, or regenerating config without the restart.
- Writing or reading a file outside the configured paths — the backup-restore
  and log endpoints take names from the user, and both are constrained.
- Defeating the login rate limiter, for example by forging `X-Forwarded-For`.
- Command injection through any value that reaches a subprocess: the dnsdist
  console, `dig`, `tcpdump`'s BPF filter, or the SSH call to the peer.
- Leaking the dnsdist console key, or the peer API's shared secret, into a
  response, a log line or an error.
- Calling a route under `/api/peer/v1/` without the shared secret, getting a
  signed request run twice, or reaching any other route with a peer
  signature.
- Stored or reflected XSS in a panel. The CSP is `default-src 'none'` with
  everything else `'self'`, so a bypass of that is interesting on its own.

## What is out of scope

- **Anything reachable only after authenticating as an admin.** That
  role is intended to have root-equivalent power; that is the design, not a
  bug.
- Exposing the port to the internet with no `allow_ips`, no TLS and a weak
  password. `check`, the Settings panel and the login page warn about plain HTTP.
- Running with `forwarded_allow_ips = *`. A startup warning covers it.
- Self-signed certificate warnings from `make-cert`. Expected; a browser
  warning once is a far smaller problem than a plaintext password.
- The `/triage` page revealing whether the dashboard has seen the **caller's
  own** address. That is its purpose, it is off by default, and it reports
  nothing about any other address to an unauthenticated caller.
- Denial of service by pointing `grepq_limit` or the port watcher at a busy
  box. Both are configurable and documented as costing CPU.

## What the project already does

| Area | Measure |
|---|---|
| Password | scrypt, n=16384; never stored or logged in plaintext |
| Session | HMAC-SHA256-signed token, HttpOnly, `SameSite=Lax`, `Secure` when the browser's connection is HTTPS. Ends when the user's password changes, and (since 1.9.2) when the user signs out: the token is refused from then on, also after a restart, and its live stream ends |
| Role | inside the signed payload, and compared with the user's role on every request, so neither an edited cookie nor an old one grants more. A viewer is not shown the addresses allowed to open the dashboard, the trusted proxy, the users, tokens and webhook, where the reference servers are, or the audit log's rows about these and about the activity log |
| Users | (since 1.10.0) removing or disabling one, a new password or another role ends that user's sessions and live pages at once. Passwords have at least 8 characters, 12 for the roles logs and support; whoever is given one of these gets a new password. Only admins manage users, never themselves out of the last admin; a viewer sees no more of them than the names of those who made a change |
| API tokens | (since 1.10.0) 256 bits of randomness, shown once, kept as a SHA-256. A token needs a list of addresses, has an end, and works over plain HTTP only from a private address. It opens `/api/v1` and nothing else, to read; a session or a pairing does not open `/api/v1`. Requests are limited per token and answered only when the server has time |
| Addresses that an admin types in | (since 1.10.0: webhook, reference servers) https, or http to a private address; never this machine itself, checked on the address that is connected to; redirects are not followed; a self-signed certificate is pinned by its SHA-256. Webhook messages are signed with HMAC-SHA256 over the time and the body |
| CSRF | token bound to the session `jti`, required on every state-changing POST |
| Login throttle | per source address (an IPv6 address by its /64), per name from that source, which only a sign-in of that same account clears, and per account from anywhere: many failures for one account slow it to one try a minute, except from where it signed in within the last 30 days (after a restart, as far back as the audit log goes); a clock that is set does not change a lockout; memory bounded. `X-Forwarded-For` trusted only from an allowed proxy. Failed logins and sign-outs are in the audit log |
| Pre-auth gate | `allow_ips` enforced in middleware before authentication |
| Request size | counted as the bytes arrive, before anything is authenticated: 16 KiB for sign-in, 16 KiB for the API between two servers (16 MiB for a list to be applied, at most two at a time, and only with headers that fit the pair), 8 MiB for everything else; over it the answer is 413 and the rest is not read. A password longer than 1024 characters is refused before it is hashed |
| Repeated refusals | refusals that anyone can repeat without signing in (a sign-in during a lockout, a signed request outside the peer API, one inside it without the pair's key) are written down at most once a minute per address (an IPv6 address by its /64) and kind |
| Firewall | with ufw active, the dashboard's port is opened only for the allowed addresses or the trusted proxy, by rules with the comment `smartdns-dashboard`, and for the paired server by one with `smartdns-dashboard-peer` (since 1.9.7), for the addresses of API tokens by ones with `smartdns-dashboard-token` (since 1.10.1), which go with the token; never for everybody, never another rule, never ufw's state or default policy |
| Audit | every change and every refusal, from the panel and from `reconfigure` (actor `cli/root`), and every firewall rule added or removed; never a secret's value |
| CSP | `default-src 'none'`; no external origin, no CDN; the one font is served by the dashboard itself |
| Other headers | `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, HSTS when serving TLS |
| Secrets | the dnsdist key is read fresh from `smartdns.env`, never cached, never echoed |
| Subprocesses | argument lists, never a shell; the BPF filter is built from a validated IP only |
| Path handling | only a name from the backup list or the list of logs is accepted |
| Port safety | ports owned by the DNS/proxy stack are refused at config load and at startup |
| Write path | backup, diff, typed confirmation, single-use 5-minute token, mtime check, write lock, mandatory restart; since 1.9.2 a restore of a backup too |
| Peer API | between the two dashboards of a pair, on the dashboard's own port: HMAC-SHA256 over method, path, time, nonce and body, with a 256-bit secret that never crosses the network; ±60 s, nonces used once, answers signed, 120 requests a minute per address; no session, no CSRF, and no other route takes a signature. Details below |
| Peer SSH | only until the two are paired: `BatchMode=yes`, `IdentitiesOnly=yes`; only the commands listed below |
| Metrics | aggregate series only; no per-client counters; refused without a token |
| File modes | config 600, users.json and systems.json beside it 600, backups 700, history 700 and 600. Of config.ini the last 20 copies are kept (600); `--new-identity` deletes them all |
| Support | (since 1.15.0) is shown what a viewer is shown, and the names of the users and the activity log; every route that changes something refuses it |
| Activity log | off by default; admins and the roles **logs** and **support** read it, never a viewer. An admin can switch the CSV off for support. The role logs sees nothing else, and its sessions last 2 hours. An API token with the scope `logs` reads it too. The files are mode 600 in a folder of mode 700. Every search, export, download and change is in the audit log with what was asked |

Tests for most of these live in `tests/test_app.py`, `tests/test_sessions.py`,
`tests/test_viewer_view.py`, `tests/test_support.py`, `tests/test_peer_api.py`, `tests/test_activity.py`
and `tests/test_config_and_ports.py`.

## The two servers of a pair: the peer API

From 1.6.0 the two dashboards of a pair talk to each other through a small
API on the port the dashboard already listens on, in the same process. There
is no new port and no new listener. It allows these calls and no others:

- `hello`, once, to pair (see below);
- `version`: the version, host name, public address and role;
- `domains`: the raw `domains.txt` and its SHA-256, for the two-server diff;
- `apply`: the other server's half of **Apply to both**. It goes through the
  same write path as a change made there: the list's write lock, a backup,
  the file checked against the SHA-256 the caller read, write, the update
  script, the restarts, and the old list back if they fail. It is refused while
  another change runs there. Since 1.7.0 also with the whole file, to make the
  two identical;
- `event`: tells the other server that this one made its list identical to it,
  for its audit log;
- `moved`: tells it that this dashboard answers on another port or scheme now;
- `way` (since 1.18.0): whether the way out of each of the two works;
- `turn` (since 1.19.0): whose DNS services may restart, so that never both do;
- `update` (since 1.19.0): starts the other dashboard's own update, only to the
  version that the asking one runs. `[peer] accept_updates = no` refuses it;
- `same` and `sealed` (since 1.19.0): the settings that an admin has ticked to be
  the same on both, in "Same on both servers". **An admin of either server can
  tick**, and with "Accounts" ticked an admin of one is an admin of the other. The
  comparison before that choice reads the other server's settings, and stands in
  its audit log. `[peer] accept_same = no` (or the tick in the card) keeps a server
  out: nothing is given and nothing is taken.

**Pairing** happens once, in Settings > The other server (or with
`smartdns-dashboard peer pair`). The first server makes a random secret of
256 bits and shows it once, with its address and port; it can be taken up
once, within 15 minutes. The second server's admin types it in there, and
that server says hello with it. Then both keep the pairing in `config.ini`
(mode 600): the other's address, port, name and identity, and the secret,
which is never shown again and never logged. Each puts the other's address on
its own `allow_ips` (if it has an allow-list) and gives it a ufw rule of its own
for the dashboard's port; unpairing takes away what pairing added, and never
leaves an empty allow-list where there was one (it would let everybody in). A cloned VM does not
keep a copied pairing after `reconfigure --new-identity`.

**Every request** is signed: HMAC-SHA256 with the shared secret over the
method, the path, the time, a random nonce and the SHA-256 of the body, in
headers. The secret itself never crosses the network. A request more than 60 s
off the server's clock is refused with a message that the clocks differ; a
nonce is never accepted twice; a request that is signed but not from the paired
server's address is refused. The answers are signed too, so the caller knows
they are the other server's. Every refused call and every write is in the audit
log, with `peer:<name>` as the actor.

**Separate from the rest**: the peer routes, under `/api/peer/v1/`, know no
session and no CSRF token, so a browser cannot call them; a signature opens
nothing else, even together with a session.

Plain HTTP between the two is accepted on the local network, because every
request and answer is signed and the domain list is not secret. If the other
server serves HTTPS, it is used.

**What is secret is encrypted on the way**, also over plain HTTP (since 1.19.0).
The ticked settings hold password hashes, the bot token of Telegram and the token of the
user system. They go only through `sealed`: a TLS 1.3 connection of Python's own
`ssl`, whose records are the bodies of two ordinary signed requests. The certificate is made
by each dashboard at its start and is named in an answer signed with the pairing's secret, so nobody in
between can put another one in its place. The keys are made anew for each connection: whoever
records the line and learns the pairing's secret later still cannot read it. If it
cannot be sealed, it is not sent.

### Both servers in one view

Since 1.20.0 a page can show both servers. The dashboard that somebody looks at asks the other one at that moment and
keeps nothing of the answer on its disk.

- **Everything goes through `sealed`**, the questions too: rows of the Logs, users' names and addresses are not readable on
  the line. One such connection stays open for a while between questions, so that not every one begins a new one.
- **Both sides check the account.** The question carries its name and role. The server that a person is signed in to
  answers only what that role may see, and the other one checks again by its own rules: an account that is switched
  off there gets nothing from there, and one with a lesser role there gets what that lesser role may see.
  A page cannot say who it is; the dashboard fills that in from the session.
- **Viewers** get no Logs from either, and names of users only if *both* servers allow viewers to see them. The other
  server's answers go through the filter for viewers on both sides.
- **In the audit log of both:** each search and export of the Logs, with the account's name and which dashboard it came from.
  A user's name that was searched for is not in it, as before.
- **It can be refused:** `accept_view = no` in `[peer]`, or the tick **The other dashboard may show this server's data** in Settings
  → The other server. On unless switched off.
- What the other server has to do for it runs at the lowest priority, one heavy question at a time, each with a time limit, and stops
  when nobody waits for it.

What it does not do: whoever controls one of the two dashboards as root can ask the other one with any role, because the two
trust each other's signature. If the other server's admins must not see this one's data, switch it off here.

**An admin on one is an admin on the other** once the accounts are ticked, and whoever
controls one of the two dashboards can then change the ticked parts of both. Leave accounts
unticked if the two have different admins.

## The SSH key between the two servers

Only until the two are paired. Since 1.6.0 the signed API is used whenever
there is a pairing, and SSH only where there is none yet: while only one of the
two runs 1.6.0. Settings > The other server says which of the two a pair uses.

Without a pairing the dashboard runs these commands on the other server over
SSH, and no others:

- `true`, to test the connection;
- `cat` of its `domains.txt`, for the two-server diff;
- `smartdns-dashboard --version`, before a change goes to both servers;
- on **Apply to both**, one script that replaces its `domains.txt` with the new
  list (after a backup, and only if the file is still the one expected), runs
  its update script and restarts its services.

The other server does not limit what the key may do. It logs in as `root` (the
default `[peer] ssh_user`), so **whoever holds the key is root on the other
server**. Make a key for this purpose alone and keep it mode 600.

### Removing the SSH key once both are paired

When both servers run 1.6.0, are paired, and the test in Settings > The other
server says "signed API", the key is not used any more. On **each** server:

```sh
# The key's line on the other server: take it out of root's authorized_keys.
ssh root@<other-server> "sed -i '/smartdns-dashboard/d' /root/.ssh/authorized_keys"
# The key here, and the setting that names it.
rm /root/.ssh/id_ed25519_smartdns /root/.ssh/id_ed25519_smartdns.pub
sed -i 's|^ssh_key = .*|ssh_key =|' /etc/smartdns-dashboard/config.ini
systemctl restart smartdns-dashboard
```

The first command only matches a key made with `-C smartdns-dashboard`, as the
README says; look at the file first if yours was made otherwise. Taking SSH out
of the dashboard altogether is for a later release.

## Hardening checklist

- [ ] `bind = 127.0.0.1` unless you have a reason
- [ ] a long random password; a user of their own for everyone, as viewer for anyone
      who only needs to look
- [ ] if the port is reachable from anywhere but loopback: a firewall or
      `allow_ips` decides who reaches it
- [ ] HTTPS: a proxy in front that terminates it (`--trusted-proxy`), or
      `tls_cert`/`tls_key`. Plain HTTP only on a private network
- [ ] `forwarded_allow_ips` is the proxy's address, not `*`
- [ ] `/metrics` disabled, unless something really scrapes it
- [ ] `/triage` disabled unless you want players using it
- [ ] `doctor --ready` says READY, or you know why not, and `ss -tlnp` shows `8083`/`9100` on loopback only
- [ ] `reconfigure --new-identity` run on any cloned VM
- [ ] two servers that share a list: paired (Settings > The other server), and
      the SSH key between them removed

## Supported versions

The latest release on `main`. This is a single-deployment tool; there are no
backported branches.
