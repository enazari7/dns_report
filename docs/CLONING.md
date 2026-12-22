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

Change the clone's hostname and `SMARTDNS_PUBLIC_IP` first, and regenerate the
dnsdist config. Then:

```bash
smartdns-dashboard doctor                                  # is the address right?
smartdns-dashboard reconfigure --new-identity --name auto  # asks for a password
```

or, while installing or upgrading on the clone:

```bash
sudo bash deploy/install.sh --new-identity --password-file /root/.dash-pw
```

### What `--new-identity` does

| | |
|---|---|
| **New** | `secret_key`, so no session from the original is valid here; the password |
| **Deleted** | `/var/lib/smartdns-dashboard/history.db`: traffic, events and the audit log. They describe the original server. Since 1.9.2 also the original's activity log (who asked for what) and its logs account. There is no undo |
| **Deleted from the config** | the pairing with the original's other server, and every earlier `config.ini` backup: they hold the original's secrets |
| **Kept** | everything else, including the listen address, the port, the allow-list, the trusted proxy and the other server's address |

The service is stopped while this happens and started again afterwards. Without
a password, from `--password-file` or typed in, it refuses and changes nothing.

It prints what it kept that may still belong to the original: the label, the
read-only account's password, the TLS certificate and key, and the other
server's address. One more is not the dashboard's to change: an SSH key to the
other server, if this pair was not paired.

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

- `name` is not this machine's hostname,
- `public_ip` is not `SMARTDNS_PUBLIC_IP`,
- `local_ip` is not an address of this machine,
- `[peer] host` is this machine.

```bash
smartdns-dashboard reconfigure --name auto --public-ip auto --local-ip auto
systemctl restart smartdns-dashboard
```

A name you chose yourself is reported too. Leave it if it is right.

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
