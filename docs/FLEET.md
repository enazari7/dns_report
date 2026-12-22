# Looking after many servers

Each server runs its own dashboard. These two loops check and upgrade all of
them over SSH. Run them from a Linux or WSL shell that can log in to every
server as root with a key.

Put one address or SSH alias per line in `servers.txt`.

---

## Check every server

```bash
while read -r host; do
  line=$(ssh -n -o BatchMode=yes -o ConnectTimeout=5 "root@$host" \
         /usr/local/bin/smartdns-dashboard status --json 2>/dev/null)
  [ -n "$line" ] || line='{"error": "unreachable, or older than 1.3.1"}'
  printf '%s\t%s\n' "$host" "$line"
done < servers.txt | tee fleet.txt
```

`status` only reads: it changes nothing and does not touch the service. One
server is one line (wrapped here):

```json
{"version": "1.6.0", "hostname": "dns-01", "service": "active",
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
| `copied_values` | `name`, `public_ip`, `local_ip` or `peer.host` in the config that do not fit this machine, each with the command that fixes it |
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

Pairs that still talk over SSH (pair them once both run 1.6.0):

```bash
jq -Rr 'split("\t") | .[0] as $host | .[1] | fromjson
  | select(.peer.method == "ssh") | "\($host)\t\(.peer.name)"' fleet.txt
```

---

## Pair the two servers of each pair (1.6.0)

Up to 1.5 the two servers that share a list reached each other over SSH, as
root. From 1.6.0 their dashboards talk through a small signed API instead
([SECURITY.md](../SECURITY.md#the-two-servers-of-a-pair-the-peer-api)).
Until a pair is paired it keeps using SSH, so it does not matter which of the
two is updated first.

After **both** of a pair run 1.6.0, pair them once. The dashboard of each must
listen on the local network. On the first server:

```bash
smartdns-dashboard peer pair --show
```

It prints its address, port and a secret that can be used once, within 15
minutes. On the second server, put the secret in a root-only file and:

```bash
smartdns-dashboard peer pair --host 192.0.2.10 --port 9443 --secret-file /root/pair-secret
rm /root/pair-secret
smartdns-dashboard peer test
```

Or the same in **Settings > The other server** on each. Each puts the other on
its allow-list (if it has one) and its ufw rules for the dashboard's port. Then
`status --json` says `"method": "api"` on both, and the SSH key between them can
go: [SECURITY.md](../SECURITY.md#removing-the-ssh-key-once-both-are-paired).

---

## Update every server

From 1.4.0 on a server updates itself to a published release:

```bash
smartdns-dashboard update --check        # what is new, and nothing else
smartdns-dashboard update                # to the latest release
smartdns-dashboard update --version 1.4.1
```

It downloads the release's `install.py`, compares its checksum, keeps a copy of
the version that runs, and installs the new one in a systemd unit of its own, so
it goes on if your connection ends. If the new version does not answer within a
minute, or stops or restarts in the minute after that, the version before comes
back by itself. The config, the password, the
identity and the history are not touched, and DNS is not interrupted. The exit
code is 0 only if the wanted version runs afterwards.

Update one server and look at it. Then the rest, one after the other, stopping
at the first that fails. Name the version, so that all get the same:

```bash
while read -r host; do
  echo "== $host"
  ssh -n -o BatchMode=yes "root@$host" \
      /usr/local/bin/smartdns-dashboard update --version 1.4.1 || break
done < servers.txt
```

- `update` never goes back to an older version. After an update that worked,
  the version before stays in `/opt/smartdns-dashboard.previous`. After a
  rollback that copy is what runs again, so there is none.
- A server without access to github.com says so, and nothing happens. Update it
  as below, with an `install.py` you copy there. A release that pins other
  versions of the Python packages also needs PyPI (pypi.org and
  files.pythonhosted.org); with the same packages it is not contacted.
- An interrupted update (a reboot, a kill): see "An update that was
  interrupted" in [DEPLOYMENT.md](DEPLOYMENT.md#an-update-that-was-interrupted).
- What an update did: `journalctl -u smartdns-dashboard-update`, and the audit
  log.

## Install a server, or upgrade one older than 1.4.0

The same command whether or not `/root/dns_report` exists, so it also covers
servers first installed with `install.py`. It keeps the config, the password
and the history.

```bash
ssh -n "root@$host" 'set -e
  if [ -d /root/dns_report/.git ]; then git -C /root/dns_report pull --ff-only
  else git clone https://github.com/enazari7/dns_report.git /root/dns_report; fi
  bash /root/dns_report/deploy/install.sh --yes
  smartdns-dashboard doctor'
```

Do one server first and look at it. Then run the same command in the loop above
for the rest.

- **No dashboard yet:** there is no config, so the installer needs a password.
  Put one in a root-only file on the server and add
  `--password-file /root/.dash-pw`.
- **A fresh clone of another server:** add
  `--new-identity --password-file /root/.dash-pw`. That deletes the history and
  the activity log it was cloned with; see [CLONING.md](CLONING.md).

`git pull` alone changes nothing that runs: the installer puts the new version
in place, replaces the systemd unit and restarts the service.

### Servers cloned before 1.3.1

The first run of 1.3.1 records the hostname and address a server has *then*.
It cannot know that a server was cloned earlier, so run `--new-identity` once
on every server you know to be a clone.
