# Alerts by Telegram

Since 1.18.0. The dashboard writes into a Telegram group of yours when something is
wrong, and changes the same message when it is over. Off until an admin sets it up.

It only sends. It never asks Telegram for updates, sets no webhook there and has no
commands or buttons, so several dashboards can share one bot and one group. Each message
begins with the server's name and ends with a tag made of it, such as `#DNS_01`: tap the tag
to see one server only.

## Setting it up

1. In Telegram, ask `@BotFather` for a new bot and copy its token.
2. Add the bot to the group. If the group has topics, it must be allowed to write in them.
3. In the group: right-click or hold any message, **Copy link**. Paste it into the field of the group:
   `https://t.me/c/1234567890/5/678` is the group `-1001234567890` and its topic 5. The same works in the
   field of a topic (since 1.19.0). A group ID may be typed in too; it begins with `-100`.
4. **Settings → Alerts → Telegram** leads through it in five steps, or on the server:

```sh
smartdns-dashboard api telegram set --group -1001234567890 --topic 2   # asks for the token
smartdns-dashboard api telegram test
```

The token is typed into a hidden field, or read from standard input. It is kept in
`systems.json` beside the config, for root only, and is never shown, logged or put into an
error text. It is no option of the command, because those are visible to everybody on the machine.

**Send a test message** writes one message to every place that is set and says for each
whether it arrived: a wrong token, a bot that is not in the group or may not write there, a
topic that does not exist.

The two keys of older versions, `telegram_token` and `telegram_chat_id` in `[alerts]`, are
taken over once at the first start. They stay in `config.ini` for a way back and are not read again.

## Topics

There can be one topic for each kind of alert. **Create the missing topics** (since 1.19.0) lets the bot make them,
with names in the chosen language, after a list of what it would make. The bot has to be an
admin of the group who may manage topics. A topic whose number is known is never made a second time; two paired
servers that have Telegram the same share the numbers. Where the two are not paired, make the topics on one server and
paste their links on the other: a bot cannot see which topics are there already.

## Which place wins

1. What is **critical** goes to the topic for critical alerts, if there is one.
2. Otherwise to the topic (and the group) of its **kind**.
3. Otherwise to the **default topic**, or to the group without a topic.

If a topic is deleted, its messages go to the group without a topic, and Health says so. If
the group becomes a supergroup, it gets another ID: the card and Health show the new one, and an admin
confirms it. It is not changed by itself.

## Three grades

| Grade | What happens |
|---|---|
| 3 critical | sent at once, with sound |
| 2 warning | sent without sound, once it has lasted 3 minutes (`warn_after` in `[alerts]`) |
| 1 only History | not sent |
| 0 never send | not sent; an admin said so |

An admin can change the grade of each kind of event, on the card or with
`api telegram grade KIND 0-3`. **History has every event, whatever is chosen here**, and with
the severity it always had. The webhook and the API do not look at these grades either.

## Every kind of event

The same list, with the grades of this server: `api telegram grades`.

### Services (`services`)

| Event | Kind | Default |
|---|---|---|
| A service is not running | `service_down` | 3 critical |
| A service runs and does not answer | `service_mute` | 3 critical |
| DNS answers no new name | `dns_dead` | 3 critical |
| Names of the list go past the proxy | `dns_spoof` | 3 critical |
| DNS answers only some new names | `dns_some` | 2 warning |
| A DNS query of this server got no answer | `dns_query` | 2 warning |
| The test name of the DNS check is not on the list | `dns_test_name` | 2 warning |
| It is not known whether a service runs | `service_unknown` | 2 warning |
| A service was started by hand | `service_by_hand` | 2 warning |
| A service restarts again and again | `service_restarts` | 2 warning |
| dnsdist was restarted, and nobody here did it | `dnsdist_restart` | 2 warning |
| A restart after a change of the list | `list_restart` | 1 only History |
| A service runs with an old config | `old_config` | 2 warning |
| The console of dnsdist does not answer | `console` | 2 warning |
| A name that should go directly does not | `psn` | 2 warning |
| The relay rules are not right | `relay` | 2 warning |
| The timer is on that keeps restarting DNS | `timer_provider` | 3 critical |
| A timer that is not allowed is on | `timer` | 2 warning |
| unbound is not set as it should be | `unbound_config` | 2 warning |
| unbound answers late or its queue fills up | `unbound_slow` | 2 warning |
| Many names cannot be resolved | `servfail` | 2 warning |
| The DNS services repeat a warning | `log_warnings` | 2 warning |

### Network and tunnel (`network`)

| Event | Kind | Default |
|---|---|---|
| The tunnel is down | `tunnel` | 3 critical |
| The neighbour does not answer | `neighbour_down` | 3 critical |
| The way out of the neighbour is down | `neighbour_way` | 3 critical |
| Many connections fail | `failures` | 2 warning |
| Bad ping: over the red limit, or no answer | `ping_bad` | 2 warning |
| The ping is a little high | `ping_high` | 1 only History |
| Many destinations refuse or do not answer | `destinations` | 2 warning |
| The exit address has changed | `exit_changed` | 2 warning |

### Games (`games`)

| Event | Kind | Default |
|---|---|---|
| All tests of the games fail | `games_all` | 3 critical |
| A pinned game is red | `game_pinned` | 3 critical |
| A game that is not pinned is red | `game_red` | 2 warning |
| The test of one game fails | `game_test` | 2 warning |

### Unusual use (`usage`)

| Event | Kind | Default |
|---|---|---|
| Unusual use | `unusual` | 2 warning |

### The server itself (`server`)

| Event | Kind | Default |
|---|---|---|
| Disk, memory or connection table almost full (97%) | `full` | 3 critical |
| A disk is filling up | `disk` | 2 warning |
| Processor, memory or connection table over the limit | `busy` | 2 warning |
| The kernel was short of memory or connections | `kernel` | 2 warning |
| The logs grow fast | `log_growth` | 2 warning |
| A log cannot be read | `log_unreadable` | 2 warning |
| The activity log does not record | `recorder` | 2 warning |
| The activity log needs a look | `recorder_near` | 2 warning |
| A clock is wrong | `clock` | 2 warning |
| The public address is not this server's | `address` | 2 warning |
| This server looks like a copy of another one | `clone` | 2 warning |

### The dashboard and the rest (`dashboard`)

| Event | Kind | Default |
|---|---|---|
| The domain list cannot be read | `list_unreadable` | 2 warning |
| Lines of the list are not valid | `list_lines` | 1 only History |
| The lists of the two servers differ | `lists_differ` | 2 warning |
| The two lists could not be compared | `not_compared` | 1 only History |
| The state of this server cannot be read | `status` | 2 warning |
| The dashboard is near its own limits | `dashboard_busy` | 2 warning |
| The certificate of the dashboard ends | `certificate` | 2 warning |
| An API token ends | `tokens` | 2 warning |
| The webhook is not received | `webhook` | 2 warning |
| Telegram refuses the messages, or a topic is gone | `telegram` | 1 only History |
| The names of the users do not come | `names` | 2 warning |
| A health check could not find out | `not_known` | 1 only History |
| Anything else | `other` | 2 warning |

The two red games use the numbers of the tiles
on the first page: enough connections, and failures of at least two clients
(`games_clients`). Both hold for two looks, a minute apart.

## The messages

```
🔴 DNS-01 · Critical
sniproxy is not running
since 14:05 (Tehran)
#DNS_01
```

🔴 critical, 🟠 warning, ✅ over. They are in the language and the time zone of the card. A
link to the dashboard is in them only if its public address is set.

When it is over, the same message is changed to ✅ with how long it took. A change makes no
sound, so after a critical alert there is also a short silent reply.

**Never in a message:** a user's name or display name, a phone number, an address, a token,
or a line of a log. The words are all the program's own; the only names in them are those of
services, games, destinations and servers, and what looks like a number of a person, an address or a mention is taken out of these.

## Not a nuisance

- **Flood:** more than 4 new alerts within a minute are one message with a list. It is
  changed as they end.
- **Reminder:** a critical alert that is still open is repeated every 30 minutes, 3 times at
  most. Not once somebody has acknowledged it.
- **Quiet hours:** warnings are held back, and one summary at the end lists those that are
  still there. Critical alerts always go.
- **Coming and going:** something that is there for the third time within an hour is one
  message, with the number of times.
- **Planned work** (`quiet begin`) holds alerts back as before.
- After a restart or an update nothing is sent again that was sent before. A new bot or group is not told what was told already,
  and a clock that is set back holds nothing up.
- **Both servers have the same trouble:** two messages, one from each, with its own name. They can begin and end at different times,
  and one server must not depend on the other to be heard. The one exception is the tunnel of a pair (below).
- At most 5 calls a minute from each server, so that four of them stay within what Telegram
  allows for one group (about 20), and it waits as long as Telegram asks.

## When the tunnel is down

Telegram is reached through the same tunnel as the games. While that is down, messages wait
on the server's disk (200 at most, 24 hours). When it is open again **one** message says from when to when
it was down, what is still open and what is over by now. One small request is tried again after
10 seconds, then after ever longer pauses up to 10 minutes.

"The tunnel is down" is decided from what the dashboard measures anyway: the ping targets
outside and the connections of the users. If Telegram alone is silent, the message says that.

- With two or more ping targets outside, all of them have to be silent for a minute, and the
  connections must not say otherwise.
- With one target, failing connections or a silent Telegram have to confirm it.
- With none, almost all connections of at least three clients have to fail.

Set at least two ping targets outside (**Settings → This server**): then it is noticed soonest.

Once in a while Telegram takes a message and its answer is lost on the way back. If the way out is open
otherwise, the message counts as sent, so there is no double. If the connection was cut in the
middle, it is sent again: a double is better than an alert that nobody got.

## The neighbour

The server that stands beside this one, in **Settings → The other server → Neighbour** or with
`api neighbour set 10.20.0.2 9443 --name DNS-02`. Every 60 seconds it gets one ping over the
private network; if that is not answered, its dashboard is asked (`/healthz`). After 3 failures in a row:
"DNS-02 does not answer". For a pair without a neighbour, the first page and the card offer the other server as one, in one click.

This tells that the neighbour is off or cut from the private network. **It does not tell that
its tunnel is down**: a server without a tunnel still answers inside. For that the two
dashboards have to be [paired](DEPLOYMENT.md). Then each tells the other over the private network when its
way out is down, and the other one sends it, marked "told by DNS-02". If both were down, one
of them sends one message for both; if that one cannot, the other does. Nothing is paired by itself.

**What this cannot do:** when both servers share one tunnel and it fails, nobody can send. The
message comes when it is open again. If both go out with the same address, they probably share one: the card says so.

## What it costs

Messages go through the tunnel of the players, so they are small: 100 messages with all that belongs
to them take 0.3 to 0.8 MB, both directions together. Without an alert nothing is sent and Telegram is not contacted.

The dear part is a new connection, not the message. On a day with very many warnings (after about 20 new
connections, or 40 that could resume an earlier one) warnings and their ends go together once an hour, or along with
the next critical alert. So the day stays at about 1 MB. A critical alert never waits.

## For whoever changes the code

Four parts, each of which knows nothing of the next:

| Part | File |
|---|---|
| an event with its grade, kind and server | `alertkinds.py` |
| when somebody is told | `alertrules.py` |
| the words | `alerttext.py` |
| the way there | `telegram.py` |

Another way of sending needs only a file like the last one. `wayout.py` decides whether the
tunnel is open, `redgames.py` which games are red, and `neighbour.py` asks the server beside this one.
