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
{"version": "1.3.2", "hostname": "dns-01", "service": "active",
 "health": {"level": "warn", "server": "warn", "proxy": "ok",
            "problems": ["identity:public_ip"]},
 "public_ip": "203.0.113.7",
 "public_ip_source": "smartdns.env (SMARTDNS_PUBLIC_IP)",
 "exposed": false, "port": 9443, "clone_warning": null, "copied_values": []}
```

| Field | Meaning |
|---|---|
| `service` | systemd's state of the dashboard itself. Anything but `active` means nobody is watching that server |
| `health.level` | the worst current problem: `ok`, `warn` or `bad`. The same verdict as the strip at the top of every page |
| `health.server`, `health.proxy` | the strip's first two answers. `idle` means no connections to judge the proxy by |
| `health.problems` | the ids behind it; the Events panel explains each |
| `public_ip`, `public_ip_source` | the address clients are sent to, and which file it came from |
| `exposed` | reachable from outside without a proxy (`--expose`) |
| `clone_warning` | `null`, or what changed. See [CLONING.md](CLONING.md) |
| `copied_values` | `name`, `public_ip`, `local_ip` or `peer.host` in the config that do not fit this machine, each with the command that fixes it |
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

---

## Install or upgrade a server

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
  `--new-identity --password-file /root/.dash-pw`. That deletes the history it
  was cloned with; see [CLONING.md](CLONING.md).

`git pull` alone changes nothing that runs: the installer puts the new version
in place, replaces the systemd unit and restarts the service.

### Servers cloned before 1.3.1

The first run of 1.3.1 records the hostname and address a server has *then*.
It cannot know that a server was cloned earlier, so run `--new-identity` once
on every server you know to be a clone.
