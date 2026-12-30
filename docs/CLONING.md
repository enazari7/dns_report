# Cloning, moving, changing addresses

Nothing about a particular server is compiled in. Three values could tie an
install to one machine, and all three are discovered at runtime:

| Value | When set to `auto` |
|---|---|
| `name` | the system hostname |
| `local_ip` | the first address in `SMARTDNS_BIND_IPS` (`smartdns.env`), else the first global IPv4 on an interface |
| `public_ip` — the address listed domains are spoofed to | see below |

That last one matters. On a DNAT topology the public address lives on the
router, not on the server, so usually no interface carries it. It is looked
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

---

## After cloning a VM image

All steps with what you should see: [FLEET.md](FLEET.md#clone-a-server). In
short: change the clone's address, hostname and `SMARTDNS_PUBLIC_IP` first, and
regenerate the dnsdist config. Then, with the clone's own address:

```bash
smartdns-dashboard doctor                       # is the public address right?
smartdns-dashboard reconfigure --new-identity --name auto --listen 192.0.2.13
smartdns-dashboard doctor --ready               # does everything work now?
```

The second command asks for a new password. Or, while installing or upgrading on
the clone:

```bash
sudo python3 install.py --new-identity --listen 192.0.2.13 --password-file /root/.dash-pw
```

### What `--new-identity` does

| | |
|---|---|
| **New** | `secret_key`, so no session from the original is valid here; the password |
| **Deleted** | `/var/lib/smartdns-dashboard/history.db`: traffic, events and the audit log. They describe the original server; so does the record of its last update. Since 1.10.0 also every other user, the API tokens, the webhook and the reference servers; since 1.18.0 the Telegram bot and the neighbour; since 1.13.0 also the address and the token of the system that the user names come from, and the names that were fetched. Since 1.9.2 also the original's activity log (who asked for what) and its logs account. There is no undo |
| **Deleted from the config** | the pairing with the original's other server, with what pairing had added to the allow-list and to ufw; an offer to pair that is still open; and every earlier `config.ini` backup: they hold the original's secrets |
| **Turned off** (since 1.9.7) | the other server: `[peer] enabled = false`. It is the original's, and "Apply to both" on the clone would write there. Its address stays in the config, unused, until you turn it on or pair again |
| **Asked for** (since 1.9.7) | the listen address, if the one in the config is not an address of this machine: with it the dashboard would not start. `--listen` gives it at once |
| **Kept** | everything else, including the port, the allow-list, the trusted proxy and the destinations that are hidden on the first page |

The service is stopped while this happens, and started again afterwards if it
was running or trying to start. Without
a password, from `--password-file` or typed in, it refuses and changes nothing.
The same without a listen address that this machine has, where nobody can be
asked. Both are settled before the service is stopped.

To keep an other server that is right for the clone too, name it in the same
command: `--peer-host 192.0.2.14`, or `--peer-enabled true` for the one that is
there.

It prints what it kept that may still belong to the original: the label, the
viewer's password, the TLS certificate and key, the token of
`/metrics` and where alerts are sent (only the names of these options, never
what is in them).

**The SSH key.** One more is not the dashboard's to change: if the original
reached its other server over SSH, the clone has a copy of that key, and with it
root on that server. Delete it on the clone, and only there:

```bash
rm -f /root/.ssh/id_ed25519_smartdns /root/.ssh/id_ed25519_smartdns.pub
```

However the command ends, also with Ctrl-C or a lost connection, the dashboard is
started again if it was running. The clone warning stays until everything of the
original is gone; run the command again to finish. If the folder of the activity
log is a link, it refuses before it changes anything, and says what to do.

### The clone warning

The first time the service runs it records the hostname and the public IP in
`/var/lib/smartdns-dashboard/identity.json`. When either is different later,
`doctor`, `status` and the strip at the top of every page say so. Nothing else
happens by itself. `/etc/machine-id` is not used, because clones usually share
it.

- **It is a clone:** `reconfigure --new-identity`.
- **It was only renamed or moved:** `reconfigure --accept-identity`. That
  records the new values and changes nothing else.

A server that was cloned *before* it first ran 1.3.1 is not noticed: there was
no record to compare with. Run `--new-identity` once on those.

### Values written out in the config

`auto` finds a clone's own values. A `name` or an address that was written out
stays the original's, and an upgrade leaves it alone, because it may be meant.
The installer, `doctor`, `check` and `status` point it out when

- `bind` is not an address of this machine (since 1.9.7): the dashboard cannot
  start; `reconfigure --listen ADDRESS`. It is the same when a VPN that has the
  address is not up yet,
- `name` is not this machine's hostname,
- `public_ip` is not `SMARTDNS_PUBLIC_IP`,
- `local_ip` is not an address of this machine,
- `[peer] host` is this machine.

```bash
smartdns-dashboard reconfigure --name auto --public-ip auto --local-ip auto
systemctl restart smartdns-dashboard
```

A name you chose yourself is reported too. Leave it if it is right. The installer
writes `name = auto` unless you give it a name (since 1.9.7).

`reconfigure` backs the config up first, writes only the keys you name,
re-validates the result, and restores the backup automatically if the result
does not load.

Other options: `--listen`, `--port`, `--allow-ips`, `--trusted-proxy`, `--tls`,
`--root-path`, `--language`, `--password-file`. Run `reconfigure --help` for the full list.

---

## Changing a port

```bash
smartdns-dashboard doctor               # suggests a free safe port
smartdns-dashboard reconfigure --port 9450
systemctl restart smartdns-dashboard
```

Ports belonging to the DNS/proxy stack are refused outright — at config load
and again before the server starts. See `preflight.RESERVED`.

---

## A different deployment layout

Every path lives in `[paths]`. A deployment with different filenames — another
sniproxy log location, another generator script — needs no code change, only
that section:

```ini
[paths]
domains = /etc/smartdns/domains.txt
generated_proxy = /etc/smartdns/generated/domains.proxy
dnsdist_conf = /etc/dnsdist/dnsdist.conf
sniproxy_conf = /etc/sniproxy.conf
env_file = /etc/smartdns/smartdns.env
update_script = /usr/local/bin/update-smartdns.sh
backup_dir = /root/smartdns-backups
https_log = /var/log/sniproxy/https_access.log
http_log = /var/log/sniproxy/http_access.log
error_log = /var/log/sniproxy/error.log
update_log = /var/log/smartdns/update.log
```

Which units get restarted after a change is `[services] restart`. Set it to
`none` only if something else handles restarts — a regenerate without a restart
leaves sniproxy serving the old table while the file on disk looks correct,
which is the exact trap the staleness banner exists to catch.

---

## Single-server use

`[peer] enabled = false` is fully supported. **Compare servers** falls back
to paste mode and **Apply to both** is refused with a clear message.
