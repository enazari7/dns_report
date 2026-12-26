# Smart DNS dashboard: API v1

Since 1.10.0. For developers of other systems. One server answers for itself; a
central system asks each server. Everything here is **read-only**. The exact
fields are in the OpenAPI document that every server serves at
`/api/v1/openapi.json`.

## Start here

1. An admin makes a token for your system: **Settings → Users and API**, or on the
   server:

   ```
   smartdns-dashboard api token add billing --scopes monitor,alerts --from 192.0.2.50 --days 365
   ```

   It is shown once. One token for each system, so that one can be revoked
   without the others noticing. Before it expires an admin can extend it; the
   token itself stays the same.
2. Ask:

   ```
   curl -H "Authorization: Bearer $TOKEN" https://192.0.2.10:9443/api/v1/status
   ```

3. For problems, do not poll: let the server call you ([webhooks](#webhooks)).

| Scope | What it opens |
|---|---|
| `monitor` | `/server` `/status` `/health` `/ping` `/resources` |
| `alerts` | `/alerts`, and webhooks |
| `traffic` | `/traffic` `/traffic/clients` `/traffic/clients/{ip}` |
| `logs` | `/logs/search` `/logs/complaint`; each query is written down in the server's audit log |
| `domains:read` | `/domains`, to compare the domain list with another server's |

**HTTPS.** Over plain HTTP the server takes a token only from a private address
(a LAN or a tunnel). A server's own certificate may be self-signed: pin its
SHA-256 fingerprint (shown in Settings → Users and API) instead of switching the
check off.

**Addresses.** A token works only from the addresses it was made for. They open
`/api/v1/` and nothing else of the dashboard.

## The rules that keep DNS fast

The server's first job is DNS. The API gives way to it.

- **Ask `/status` once a minute.** It has everything a monitoring page needs in
  one answer of about 3 KB. Asking more often than every 5 seconds only returns
  the same answer.
- **Send `If-None-Match`** with the last `ETag`. What has not changed costs an
  empty `304`. It pays most for `/domains`, `/server` and past traffic.
- **60 requests a minute** for a token; after a pause, 30 in quick succession.
  **Not more than 5 at the same moment.** Another system's token has its own
  count.
- **Long queries** (the activity log, more than 24 hours of traffic): 6 a
  minute, 3 of them in quick succession. **One runs at a time** on the whole
  server; each token may have one running and one waiting, all tokens together
  four waiting.
- **`429` means wait.** `Retry-After` says how many seconds. It also comes, with
  the code `server_busy`, when the server itself is short of processor time;
  short questions are still answered then. A `401`, `403` or `429` usually comes a
  second late, on purpose.
- Spread your servers over the minute. Do not ask all of them at second 0.

### A long query that takes a while

You get `200` with the answer if it is ready within 10 seconds. Otherwise `202`:

```
HTTP/1.1 202 Accepted
Location: /api/v1/jobs/4f6c0a1be2d39c77
Retry-After: 2
```

Ask there until it is `200`; the answer is kept for 5 minutes, and for each token
only the last 4. `DELETE` it if you
no longer need it: it stops at once. If you close the connection before the `202`,
that cancels it too. After 60 seconds of work it is given up with `422` and the
code `too_long`: ask for a shorter range.

## What `/status` says for a page about many servers

Since 1.10.3 one `/status` a minute is enough for it:

- `health.problems`: each problem with its `severity`, `subject`, `count` (how many
  things were found) and a few words in `text.en` and `text.fa`.
- `domains`: `sha256` of the domain list as `/domains` gives it, `names`, and `names_sha256` of
  the names alone (sorted, one on a line). Two servers with the same
  `names_sha256` serve the same names, whatever the order and the comments.
- `planned_work`: `since`, `until` and `reason`, or `null`.

## `•••` in a text

Since 1.11.1 a text does not say who may open the dashboard, nor who its users and
the other systems are: that part reads `•••`. It can be in the `reason` of planned
work, in a comment of the domain list, and in the texts of `/health`, `/alerts` and
`/ping`. The addresses in `/traffic` and `/logs` are not touched, and neither are the
names and groups of the domain list.

`sha256` of the domain list is of the text as you get it. Without a `•••` that is
the file itself. With one, two servers with the same file can differ in it: compare
`names_sha256`, or the names.

## Traffic is counted by address, not by user

`"counted_by": "ip"` is in every traffic answer. An address can have another
user an hour later. **This is for diagnosis, not for billing.** It is also not
every byte: only what went through the proxy. Usernames come with a later version.

**Read `gaps`.** It says for which part of your range nothing was counted: the
dashboard was off, the time is longer ago than the history is kept (14 days,
unless the admin has set something else), the server was not there yet, or it is
still to come. No
traffic in a gap means "not known", not zero. If the history is switched off or
cannot be read, you get `503` with the code `history`.

Traffic is counted in steps of 5 minutes. The range is widened to whole steps;
`start` and `end` in the answer are what was counted.

## The activity log

```
GET /api/v1/logs/search?ip=192.0.2.77&start=2026-12-23T00:00:00Z&end=2026-12-24T00:00:00Z
GET /api/v1/logs/search?ip=192.0.2.77&domain=example.com
GET /api/v1/logs/complaint?ip=192.0.2.77&at=2026-12-23T20:15:00Z
```

- Give an `ip`, a `domain`, or both. At most 31 days; with a domain alone, 24
  hours.
- A page has 500 rows at most. Send `next` back as `cursor`, with the same
  question, until it is `null`.
- `notes` says what of your range the log does not have. An empty `rows` with a
  note is not "they did nothing".

## Webhooks

An admin sets your address, in **Settings → Other systems** or with
`smartdns-dashboard api webhook set https://central.example.com/hook`, and gets a
secret, which is shown once. The address is `https`, or `http` to a private
address. An IP address with the certificate's fingerprint is safer than a name:
if this server asks its own DNS, it cannot find your name while DNS is down, which
is just when it has something to tell. The server then sends a `POST` when a problem
begins, gets worse (a higher severity, or one more part of it) or is over, and a
`heartbeat` every 5 minutes. **If the heartbeats stop, the server or its network is
down, or its processors are full:** no other message can tell you that. The dashboard gets only the processor time
that nothing else wants, so on a full server heartbeats can come late or stop
while DNS still answers. Ask the server's DNS itself before you call it down.

```json
{"id": "018f5c1e-7a53-7c1b-9f0a-3f1f5a2f8a10",
 "event": "alert.opened",
 "server": {"name": "DNS-01", "public_ip": "203.0.113.7", "version": "1.10.0"},
 "sent_at": "2026-12-24T16:20:05Z",
 "planned_work_until": null,
 "alert": {"id": 412, "fingerprint": "service:sniproxy.service:down",
           "severity": "critical", "kind": "service", "subject": "sniproxy.service",
           "detail": "sniproxy.service is not running (failed/failed). ...",
           "started_at": "2026-12-24T16:19:58Z", "resolved_at": null,
           "acknowledged_at": null}}
```

- **Answer `2xx` within 5 seconds**, then do your work. Anything else is tried
  again after 10 s, 30 s, 1 min, 5 min, 15 min, then every hour for 24 hours. A
  restart of the server does not lose what was not delivered.
- **The same `id` can come twice.** Keep the ids of the last day and drop
  repeats.
- Redirects are not followed.
- **Planned work** (since 1.10.3): while an admin works on the server, no problem is
  told, and `planned_work_until` in the heartbeats says until when. Heartbeats may
  stop during a restart then. What is still wrong at its end is told as
  `alert.opened`.
- `alert.resolved` has the same `alert.id` and `fingerprint` as its
  `alert.opened`, and never comes before it.
- What could not be delivered for 24 hours is dropped. A problem that is still
  there then is told anew as `alert.opened`, with the same `fingerprint`. The end of
  one can be missing, so after a longer time away compare with the server:
  `GET /alerts?since=<next of your last answer>`, and its `open` list.
- At most 200 messages wait. What else is wrong is told when there is room, if it is
  still wrong then: a short problem in between is only in `GET /alerts`.
- The webhook needs the server's history and alerts. It cannot be set while one of
  them is switched off; if that happens later, only heartbeats come, and Settings
  and `api webhook show` say so.

**Check the signature**, over the body exactly as it came, before you read it:

```python
import hashlib, hmac, time

def genuine(secret: str, headers, body: bytes) -> bool:
    sent = headers.get("X-SmartDNS-Timestamp", "0")
    if not sent.isdigit() or abs(time.time() - int(sent)) > 300:
        return False            # old: somebody may be replaying it
    mine = "v1=" + hmac.new(secret.encode(), sent.encode() + b"." + body,
                            hashlib.sha256).hexdigest()
    return hmac.compare_digest(mine, headers.get("X-SmartDNS-Signature", ""))
```

## Errors

```json
{"code": "scope", "message": "This token has no scope 'logs'."}
```

| Status | `code` | What to do |
|---|---|---|
| 401 | `token` | The token is wrong, revoked or expired (`message` says when): ask the admin |
| 403 | `address`, `https`, `scope` | The token may not do this, not from here, or not over plain HTTP. `address` also comes when a token expired more than 30 days ago |
| 404 | `job` | The query is not yours, or its answer is older than 5 minutes |
| 422 | `query`, `time`, `range`, `too_long` | Correct the question |
| 429 | `rate`, `busy`, `server_busy` | Wait `Retry-After` seconds |
| 500 | `failed` | Something went wrong on the server; its journal says what |
| 503 | `history` | The server's history is off or cannot be read: the traffic, or what is wrong (`/alerts`), is not known. That is not "nothing". `open_alerts` in `/status` is `null` then |

Programs should use `code`; `message` may change.

**No answer at all** can also mean an expired token: where the server's firewall
(ufw) is on, it closes the port to an address when its last token expires. The
server warns its admin 14 days before, or in the last quarter of a shorter life.

## Versions

Within `v1`, fields are added, never removed or given another meaning. Ignore
what you do not know. A breaking change would be `/api/v2/`, beside `v1` for at
least two feature releases.
