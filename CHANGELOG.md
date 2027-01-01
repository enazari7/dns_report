# Changelog

All notable changes to this project. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions follow
[Semantic Versioning](https://semver.org/).

## [1.20.1]

What the first real pair showed. Repairs only.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`, or the other dashboard from this one. Nothing changes in the configuration of
dnsdist, unbound or sniproxy, or in the domain list, there is no new port and no new key. Going back to 1.20.0 works with the same files. The two
servers may run 1.20.0 and 1.20.1 side by side.

### Fixed
- **The first page of the Logs was dear on a busy day.** With users in place of addresses, every look read all rows of the addresses that
  changed hands, one by one. Now a day is counted once and only what is new is added: see the numbers below.
- **"The exit address changed"** ends when the address is the one it was before the change. History says what it was meanwhile, and from when to when.
- **The same trouble on both servers** is one problem on the first page and in the number beside "Needs attention", with both servers beside it, as it was in History.
- **The network speed in the side menu** has a line for each server.
- **Names in DNS queries and beside the pings** are whole with "Both servers"; the button of the shares is a number now.
- **After a pairing** the first page and Settings offer to watch the other server as the neighbour, in one click, and say when no alerts are
  sent anywhere. Either line can be dismissed.
- **Two servers of a pair could restart their DNS at the same time,** when somebody changed the list on each of them within a few minutes. A change of one server's list
  takes the same turn now as a change of both, and waits for the other server's last restart. Its text says how long.
- **The domain list:** a file that somebody edited while a change was being applied is kept beside the backup when the old list is put back, and the message says so.
  Commands that are ended for taking too long are ended with everything they started.
- **Telegram:** a reply to a message in another group or topic, a clock that is set back, a new bot or group, a message whose answer was cut off, very long texts, a way out with half an IPv6
  and a long pause asked for by Telegram could lose, repeat or hold up alerts. Of the five calls a minute one is kept for critical alerts.
- **The tunnel and the neighbour:** a start in the middle of an outage ends no alert. The way out is open again when connections work, also if pings get no answer. Two silent sites alone are no longer
  a critical "the tunnel is down" while ping targets outside answer.
- **Red games:** the trouble of one user is no red game after a start of the dashboard. A game stays red when nobody tries any more, and History names every game of that time.
- **Both servers in one view:** the other server's part could stay the same for minutes while the sum said "now". A history that cannot be read there counted as nothing; it is "missing" now.
  When the two knew different users for some sixty addresses or more, they sent each other all names, and with many users a week failed
  altogether: only what differs is sent now. An answer that is too long, or a short break of the line, no longer takes the whole view away for minutes. An open page of the Logs is in the audit log once a day, not every 15 seconds.
  "It is being updated" ends, and a clock that was set is noticed at once.
- **Same on both servers:** what the other server says of itself is marked as such, above all what to do with a copied machine. An answer from before a new pairing counts for nothing. Telegram that
  was switched off on one server stays off when the bot is replaced. What was said of a group after it was renamed stays.
- **Small ones:** the help and the button of "Blocked ports" had the words of planned work. A refused "always download" does not stay shown. A Telegram link can be typed by hand.
  `config.ini` may be a link, and may have values over several lines.
- Hardening: what read-only accounts see of the sync, and how much memory and time one request can take.

### What it costs
Seconds of processor for each refresh of the first page of the Logs, on a day with 74 users, 206 addresses and 344,000 rows, 157,000 of them one
user's: 1.25 before and 0.05 now for one server, 1.35 and 0.06 to 0.08 for both; the first look after a quiet quarter of an hour takes 0.55. It does not grow with the
day. A server that is paired asks the other one whether it may restart its DNS before a change of its own list: one short request.

## [1.20.0]

Both servers in one view. How it works is in [docs/FLEET.md](docs/FLEET.md#both-servers-in-one-view), who may see what in
[SECURITY.md](SECURITY.md#both-servers-in-one-view).

**This release contains 1.19.0**, which was not released by itself: the same settings on both servers, updating the other dashboard from this one,
and the tidy Telegram card. All of it is under [1.19.0](#1190) below, and new for whoever comes from 1.18.0.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`; each of the two servers on its own this once. Nothing changes in the configuration of dnsdist, unbound or
sniproxy, or in the domain list, and there is no new port. The choice appears when both servers of a pair run 1.20.0. Three new
keys in `[peer]` have a default: `accept_view`, `accept_same` and `accept_updates` (yes). Going back to 1.18.0 works with the same files.

### Added
- **"This server | Both servers"** beside the search box, on either dashboard. Overview, Live, By client, DNS queries, By group,
  Unusual use, Investigate, Logs, Problems and the tests of the games then show the two servers together, and a row that is a sum opens to each server's
  share. A page that shows one server says so. The choice stays in the browser and in the address line.
- **The numbers are those of one server that had all of the traffic:** users on both are counted once, tops are the first of the sum, and a user has
  one limit, not two. What is an estimate says so, like the busiest minute, which is "at least". Ping, network speed and components are beside each other and never added up.
- **Logs of both in one list** by time, each row with its server: search, complaint, "only this user, or everybody?" and the CSV.
- **This server's part is there at once**, the other one's joins it. If it does not come, a line says why and since when, and no half is shown as if it were
  the sum. What takes the other server long is asked for with a button and can be cancelled on both.
- **A line on the first page about the other server:** whether it answers, its version, and whether settings and domain list are the same.
- The tick **The other dashboard may show this server's data**, in Settings → The other server.

### Changed
- **Traffic by user takes less** on one server as well: it reads only the addresses that were there in the chosen time, a part after the other.

### Fixed
- **Same on both servers:** a change that the other server could not write for a passing reason is tried again, and is not called the same until then.
  An older file that is put back brings back nothing that the pair no longer has. A full list takes an entry that replaces another. One value that the other server cannot take keeps the
  rest of Telegram's settings going. A server that is busy says so instead of an error.
- **Telegram:** a topic is not made twice when the line breaks, saving sends only what was changed, what is typed meanwhile stays, "all" changes only the
  rows that are shown, and the reason of a failed test can be read on a phone.
- **Logs, a domain over several days:** an address that asked on two days was counted twice beside a name under it. It is "at least" now.

### What it costs
Two servers with 10,000 users and 50 connections a second each, one Overview left open on "Both servers" (6 hours), against the same page on
"This server": 0.4 seconds of processor a minute more on this server and 0.6 on the other, 5 and 19 MB of memory at the peak, and about 0.5 MB a minute between
the two. Nobody on "Both servers": nothing, but one question for the version every 5 minutes while a page is open. Five people on the same page
cost the other server hardly more than one.

## [1.19.0]

Not released by itself: it came with 1.20.0.

Two servers that know the same, and a tidy Telegram card. How it works is in
[docs/FLEET.md](docs/FLEET.md#the-same-settings-on-both).

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`; each of the two on its own this once. Nothing
changes in the configuration of dnsdist, unbound or sniproxy, or in the domain list, and there is no new port. Nothing is the same
on both until an admin ticks it. Two new keys have a default: `accept_updates` and `accept_same` (yes) in `[peer]`. Going back to 1.18.0
works with the same files.

### Added
- **Same on both servers**, in Settings → The other server: groups, accounts, decisions, game tests, Telegram, the user
  system and limits, each with a tick. A change on either of two paired servers is on the other within seconds. The first time it shows what is here,
  what is there and what would come out. The later change wins, for one thing at a time, and what gave way can be put back.
  Either server can tick a part; one that should take no part has a switch for that.
- What is secret (password hashes, tokens) is encrypted between the two, also over plain HTTP.
- **Domains** says when the lists of the two servers differ, and has a button that makes them the same.
- **Updating the other dashboard** from this one, to the version that runs here. It can be refused.
- **Telegram:** a link to a message may be pasted in place of a group or a topic, the bot can make the missing topics, each
  topic can be tested by itself, and a message can be looked at before anything is sent.

### Changed
- **"Apply to both" and making the lists the same never touch both servers at once.** The second one is changed only after the
  first has answered DNS again and three minutes have passed. The steps are shown while it runs. Before, the second one
  followed at once.
- **The Telegram card** is a path of five steps, then a summary. Topics are a table with headings, grades a compact table with a
  filter, and one button saves all of it. Opened out it is less than half as high.
- **Settings → Other systems** is three places now: The other server, Alerts, and Other systems.
- Every field has a heading that stays when it is filled in, and several words that only we understood are plain ones now:
  "through us" and "direct" in Logs, "Changes since the dashboard started" in Domains.

### Fixed
- The table of the last changes in Domains was cut at the side.
- After a comparison the two lists were called the same, or different, for up to an hour although this one had been edited in the file since.
  Now it says that the list was changed after the comparison.

### What it costs
- With 10,000 users, 50 connections a second and every part ticked: no more processor or memory than 1.18.0 that could be measured. While nothing
  changes, the two exchange one short question every ten minutes.

## [1.18.0]

Alerts by Telegram, with three grades and topics. Everything about them is in [docs/ALERTS.md](docs/ALERTS.md).

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`. Nothing changes in the
configuration of dnsdist, unbound or sniproxy, or in the domain list, and there is no new port. Whoever had `telegram_token` and
`telegram_chat_id` in `[alerts]`: they are taken over once at the first start, and what is open then is not sent again. They stay in the file, so
going back to 1.17.1 works with the same files. One new key has a default: `warn_after` (3 minutes) in `[alerts]`.

### Added
- **Telegram**, in Settings → Other systems and as `api telegram`: the bot, the group, a topic for each kind of alert and one for all critical
  ones, the grade of each kind of event, language, time zone, quiet hours, and a test that says for each place whether the message arrived.
- **Three grades:** critical is sent at once and with sound, a warning without sound once it has lasted 3 minutes, and the rest stays in
  History. History shows everything as before, whatever is chosen.
- **One message instead of many:** when a problem is over its message is changed; many at once are one list; what comes and goes is counted; a
  critical one that stays open is repeated three times at most.
- **After an outage of the tunnel** one message says from when to when, what is still open and what is over. What waits is kept over a restart.
- **New events:** the tunnel is down, a game is red (critical if it is pinned), the neighbour does not answer, its way out is down.
- **The neighbour**, in Settings → Other systems and as `api neighbour`: a ping every minute to the server beside this one. Where the two are
  paired, each tells the other when its way out is down, and the other one sends the message.
- Health has a check for Telegram.

### Changed
- Telegram gets unusual use and the game tests too. The webhook and the API stay as they were.
- The sender of before waited up to 8 seconds inside the status poll. The new one has a thread of its own.

### What it costs
- 100 messages with their changes and answers: 0.33 to 0.79 MB, both directions together. The day stays at about 1 MB also with very many
  warnings: they go together once an hour then.
- With 10,000 users and 50 connections a second: 2.6 MB more memory and 0.04 seconds of processor a minute more than 1.17.1.

## [1.17.1]

Repairs only: what was seen on real servers, and what a review of 1.17.0 found.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`. Nothing changes in the
configuration of dnsdist, unbound or sniproxy, or in the domain list, and there is no new setting. Going back to
1.17.0 works with the same files.

### Changed
- **Maybe missing** begins with the list. The entries that could stand in place of several names come after it, one line each,
  with the names when a line is opened. Those that would cover a whole site are the last, under a warning that is
  always in sight. From 821 to 1100 px wide each name is a card, so its buttons are in reach.
- **Users and addresses are counted apart** where names are known: "12 + 5 IPs" are 12 users and 5
  addresses that nobody is known for. Before, each such address counted as one more user. In Maybe missing, By group and DNS queries.
- The second lines of the three boxes in the menu are shorter; the whole sentence is their hover text.

### Fixed
- Names in a row of names could break in the middle in Persian. Each is a piece of its own now.
- In Persian, names in tables stood at the left end while everything else stood at the right.
- "(null)" in History, By group, an opened game and Debug is shown as "client sent no name". What is stored stays as it is.
- The address of a ping target was cut at every width. An IPv4 address always fits now.
- Every text that is cut has its whole form on hover, on every page.
- In a low window: icon and text of the three boxes stay together, the change beside a number is shown whole or not at all, and
  the language, theme and sign-out buttons are always in sight.
- The list of open assignments: if one row came twice and the other system counts it once, the list was never called
  whole, or an assignment that was still open could be ended. One more page is read then, and decides.
- A damaged day of the activity log is left out of By group, DNS queries and Maybe missing. It was an error of the whole page.
- An export of the groups is refused when the file it comes from cannot be read. It was an empty export.
- An import is refused if the domain list or the file changed after the preview, and shows the preview again. Kinds that exchange
  their names in a file are taken over right.
- A group that is renamed while one of its names is removed keeps what was said of it.
- A choice that was refused no longer stays in the box, and a second press during a change sends nothing.
- A name without a single working connection is "unclear" instead of "play".
- A tile said "only one user has failures" also with a higher `games_clients`.
- A new group is there right after the list was changed, also without traffic.
- While one person looked at Traffic over several days on a busy server, every other page waited until that was read: up to 5
  seconds with 10,000 users. It has a connection of its own now, and who asks for the same meanwhile gets the same answer.
- After a change the page could show the server's state from before it for up to 15 seconds, if a look at the services had begun
  before the change and ended after it.
- Hardening of several routes against very large and very many questions.

## [1.17.0]

Groups that say more, and repairs after a review of 1.15.0 and 1.16.0.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`. Nothing changes in the
configuration of dnsdist, unbound or sniproxy, or in the domain list. New config keys have defaults: `failing_clients` and
`games_clients` (2) in `[overview]`, `download_mb` (1) and `play_mb` (0.25) in `[groups]`. Going back to
1.16.0 works with the same files: it leaves what was said here as it is, and it is there again after the next update.

### Added
- **Play and download, told apart** in Traffic → By group: the top says how much is playing and how much is game downloads, as an
  estimate, made for each name from its data per connection. An opened group lists its names with the part each
  was put in, and an admin can overrule it.
- **Biggest downloads through this server**: names, data and users. It only informs.
- **Settings → Groups**: for each group its kind, platforms, a name for people in Persian and in English, and whether it is
  important; for several at once, too. Up to 12 kinds of your own, with a colour. Important groups come first on the
  Overview, also without traffic. The tiles and "By group" can be filtered by platform, and the search box finds a group by each of its names.
- **Export and import** of all of that as one file, to set up one server and copy it to the others. An import shows what would
  change first. Also as `smartdns-dashboard groups`.

### Changed
- A tile is amber, like red, only if at least two clients had failures. With one it stays neutral and says so.
- "Destinations that fail" lists what failed for at least two clients, and says how many others were left out.
- The words of the tiles and of the connections' number say that playing and downloading are counted together there.

### Fixed
- The list of open assignments was called "not whole" when one row came twice on the same page. When it is not
  whole, the reason is said with its numbers.
- An address that appeared while a table of 14 days was being read could end it with an error.
- The failure rate of an hour ago was taken from a time that was up to five minutes longer.
- After a failed write of the activity log, some rows were counted twice in unusual use and queries.
- A clock that was set back could leave numbers of "now" standing.
- "Maybe missing" could suggest a wider entry over a name that was switched off or dismissed, and counted
  users that were not certain.
- Who hid or marked something is shown to admins only, and the CSV button only to who may use it.
- The tests of the games are left out of the counts on a server with IPv6 addresses, too.
- An opened group could keep the numbers of the window before. The peaks in Health were cut on a phone. A connection
  for which the proxy writes "(null)" is shown as one without a name.
- Hardening of a route that counts.

## [1.16.0]

What the server is used for, whether the games work, and what may be missing from the list. Everything here
reads and shows: nothing limits, blocks or changes what a user gets.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`. Nothing changes in the
configuration of dnsdist, unbound or sniproxy. Two new config sections have defaults: `[unusual]` and
`[tests]`. The counts of DNS queries begin with this version. Going back to 1.15.0 works with the same files; what
admins chose here waits in `choices.json`.

### Added
- **Traffic → DNS queries**: how much each user or address asks, its busiest minute, hour and day, how much failed, and names that
  do not exist. The spread over all users, and "what if there were a limit": who would have been over it
  in the last 7 days. It only counts. The pages of a user and an address show their queries beside the others'.
- **Traffic → Unusual use**: floods, masses of names that do not exist, data hidden in DNS, queries for
  large answers, and addresses that no user is known for. Each with its numbers. An admin can mark an address
  as known. One line in "Needs attention"; nobody is blocked.
- **Traffic → By group**: what each group of the list uses, over time, with its biggest names and users. An admin
  says which groups are games, downloads or something else.
- **Tests of the games**: up to 12, through this server's own DNS and proxy, every 5 minutes. They say which
  step fails. In Settings, on the tiles of the first page, in Health, and as `smartdns-dashboard gametest`.
- **Domains → Maybe missing**: names that users ask for beside names of a group. Adding one goes
  through the usual preview and confirmation.

### Changed
- "State of the games" is called "Games and other groups": games come first, unless something else is in trouble.

## [1.15.0]

A new first page, and help for whoever answers the users.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`. Nothing changes in
the configuration of dnsdist, unbound or sniproxy. Three new config keys have defaults:
`problem_ends` in `[alerts]`, `failing_least` (5) and `games_least` (20) in `[overview]`. Users keep
their roles. Going back to 1.14.1 works with the same files; there a user with the role support
cannot sign in, and can again after the next update. Hidden destinations count again there.

### Added
- **Four numbers at the end of the menu, on every page**: who is active now, the connections of 15
  minutes and how many failed, DNS queries a minute, the network's speed now with its peak of 7 days. Each
  leads to the page that explains it. The three states (server, proxy, open problems) stand
  under them, and the bar at the top is gone. The small controls (language, theme, motion, sign
  out) are the last row of the menu.
- **State of the games.** Every group of the domain list with traffic in the last 15 minutes has a tile: its connections, the
  share that failed, how many users. Red is only what fails for more than one user. A click
  opens the names that fail, the users that it hits, and the last hours. The latest connections and
  Logs show the group beside the name.
- **Only this user, or everybody?** A complaint, and the page of a user or an address, say in
  one line how many of this one's connections failed and how many of everybody else's. A complaint
  also shows the games of this user alone.
- **The role support**, for whoever answers customers: it sees what a viewer sees, the names of the users
  and Logs, and it changes nothing. An admin can switch the CSV off for it.
- **A search box on every page** for a user, an address or a domain; `/` puts the cursor there.
- **"Known, hide"** for a destination that always fails: it leaves the list, the failure rate and the warning
  until an admin shows it again. The domain list is not touched.

### Changed
- "Destinations that fail" lists a name from 5 connections on, those that hit the most clients first.
- The warning of failed connections ends only when the share is well below the limit
  (`problem_ends`), so it does not come and go.
- **One time window for the Overview**, beside the search box, sets network quality, traffic and
  network speed together, where two controls did before. The browser remembers it now.
- In the components of the Overview the two lines about logs are one, and "User names" stands there where names are set up.

## [1.14.1]

Fixes only: what a real server with many users showed.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`. Nothing changes in
the configuration of dnsdist, unbound or sniproxy. Three new config keys have defaults:
`problem_clients` (3) and `problem_names` (2) in `[alerts]`, `only_assigned` (true) in `[names]`.
**If anybody may use the server, not only addresses that are assigned to a user, set
`only_assigned = false`.** Going back to 1.14.0 works with the same files; there the connections
that were never used are failures again, and those written down by this version have the result "3".

### Fixed
- **False warnings of failed connections, mostly at night.** A connection without a name and
  without a byte is one that a browser opened in advance and never used; the proxy writes it down
  two hours later, when it ends. It is counted apart now ("opened, never used") and is in no
  failure rate, no chart of failures, no "problems" of a client and no red row. Without a name
  but with bytes it stays a failure. What is stored from before cannot be told apart and stays as
  it is, until it is too old to be kept; the Traffic page says from when on it is.
- The warning needs failures of at least 3 clients and 2 names, and its text says how many clients
  it is and which destinations are the worst, in place of a guess.
- **"Not certain" where only one user was ever known.** A five-minute step of the history is that
  user's also when the assignment covers a part of it, and so is a gap of up to an hour between two
  assignments of the same user. In a row such a name has a small ≈. With two users around it stays
  "Not certain".
- **A connection could be counted for the next user of an address.** One whose user is gone ends up
  to 7,875 seconds later, and only one hour was left for that: now it is two hours and a quarter.
- A viewer who may not see user names does not see one either that an admin typed into a note, the
  reason of planned work or a comment of the domain list: it reads •••. Other systems with an API
  token get the same.
- Persian: sentences that begin with a Latin word were laid out from left to right in History, port
  capture and Lookup; numbers are «هزار» and «میلیون» in full; the server's texts have Persian
  digits and the Persian decimal sign everywhere.
- The change log says in words what was done with user names and accounts.
- Lengths of time and sizes in warnings are readable (5.6 days, not 8059 minutes).
- "Check a complaint" lists what is bad first, folds long lists of names, and does not offer to
  probe a name that is none.
- The failures on a client's or user's page add up; in the list of recent clients there are words in
  place of "25!".
- On a phone the latest connections fit the page and the users of an address are not cut; on a wide
  screen names have more room, and what is cut is in the hover text.

## [1.14.0]

Users in place of addresses, by a switch. With everything of 1.13.0 and 1.12.1 below, which
were not released by themselves: user names beside the addresses, and fewer false warnings.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in the configuration of dnsdist, unbound or sniproxy, there are no new config
keys but the five limits of 1.12.1, which have defaults. User names are off until an admin sets
them up, and without the switch they stand beside the addresses. **Going back to 1.12.0** works,
also with the switch on; what to delete before is under 1.13.0.

### Added
- **Show users instead of addresses** (Settings → User names, or `smartdns-dashboard api names
  users-first on`): off until an admin switches it on, on each server by itself, and only once
  names have come. It changes what is shown, never what is stored, and shows a name to nobody
  who may not see names.
- With it the user **at the time of the row** stands where the address stood, with the display
  name small beside it; the address is on hover and in the menu, which copies it. Where nobody
  is known the address stays, in its own letters, and where it is not certain it has a `?` and
  both names in the menu.
- **Lists count users.** "Busiest users" adds up all addresses one had in the window, each only
  for its own time, and a row opens to them. An address that changed hands is split. What cannot
  be given to one user for certain is a row of its own, so the rows always come to the same sum
  as by address.
- **Logs by user:** part of a name or of a display name is enough, with suggestions. The page of
  a user has what an address's profile has, over all addresses of that one, with their times;
  "check a complaint" takes a user, too. The CSV has the user before the address.
- **Watching live follows the user** to the next address, and leaves out what the old one does
  from the second in which it belongs to somebody else.

## [1.13.0]

User names beside the addresses, from the system that manages the users. With everything
of 1.12.1 below, which was not released by itself.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in the configuration of dnsdist, unbound or sniproxy, and there are no new
config keys. User names are off until an admin sets them up, on each server by itself.
**Going back to 1.12.0** works. It does not know the names: before going back for good, delete
them in Settings, or `systems.json` and `ip-names.db` keep the token and the names.

### Added
- **User names** (Settings → Other systems, or `smartdns-dashboard api names`): the base
  address and the token of a system that knows which user had which address, and when. It
  is tested first, step by step; when its answers have another shape, the test names the
  fields that are missing and those that came instead.
- **The name at the time of the row**, not today's, wherever a client's address is shown:
  Overview, Traffic, By client, Investigate, the menu of an address, Logs with its
  profiles and complaints. If the address changed hands, a row from before shows the old
  user and one from after it the new one, to the second. Where that is not certain there
  is a `?` and everybody it can be; where nobody is known there is nothing.
- **Search by user**: `user:name`, or the name alone, in Logs; the name in the field for the
  address in By client and Investigate. Each address is searched only for the time in
  which it was that user's.
- The CSV of Logs has the user as its last column.
- Viewers do not see names until an admin switches that on: names are often mobile
  numbers. No name is in alerts, messages,
  the webhook, the metrics, the public page, the API for the other server, `/api/v1` or
  the log files.
- Health has a line for it: a warning when no names have come for 30 minutes, or when the
  clocks are more than 60 seconds apart.
- A cloned server that is given an identity of its own forgets the address, the token and
  the names.

Pages never wait for the other system: names are fetched once a minute at the lowest
priority into a file of this server, and are read from there. 10,000 users over 6 months
are 13 to 84 MB, depending on how often addresses change hands.

## [1.12.1]

Fewer false warnings.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in the configuration of dnsdist, unbound or sniproxy. There are five new
limits in `[health]`; a config without them works with the defaults. Open warnings of the
old kind close by themselves. **Going back to 1.12.0** works.

### Changed
- **unbound load.** A few dropped queries are no warning any more. There are two separate
  ones now: more than 0.5% of the answers late or dropped (and at least 100, in two looks
  in a row), and the queue more than half full. It is looked at every 5 minutes and
  compared over 10. The text no longer claims that the queue was full: depending on its
  version, unbound also counts answers that came too late. The card shows the share, the
  queue and its size, and the average time for a new name.
- **Names that could not be resolved (SERVFAIL).** One client that keeps asking for its
  own dead domain is information. A warning comes when 10 different domains fail within
  10 minutes, which points at the DNS servers that unbound asks, or at the tunnel. Domains
  are counted, not names.
- The limits are in `[health]` of the config: `unbound_late_percent`, `unbound_late_min`,
  `unbound_queue_percent`, `servfail_domains` and `servfail_minutes`.
- A change of the list that is made outside the dashboard is a warning only when the
  services still run the old one after 5 minutes. The Domain list shows it at once.
- A restart of dnsdist within five minutes after the list or the config made of it was
  changed is information, also when it was done outside the dashboard. Such restarts do
  not count for "restarted 3 times in an hour" either.
- When nothing is critical, the list on the first screen is called "Needs attention" and
  not "Failing now".
- A problem in History that was measured, such as a packet loss, says how bad it was at
  its worst, and not only how it ended.
- The sniproxy check shows the most frequent errors behind "something else", without
  addresses or names of clients.
- `doctor --ready` waits a moment for the activity log to start, and says that this is
  normal right after an update.

### Fixed
- "Serving an old config for 1563 minutes" was the time from the start of the service to
  the change of the file. It is the time since the change now. The metric
  `smartdns_config_stale_seconds` had the same number and **changes with it**: an alert
  on it may need another limit.
- unbound load forgot what it had counted when unbound did not answer once.

## [1.12.0]

Domains: activate again after a failed restart, rename or merge groups, undo the last
change, and suggested groups.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in the configuration of dnsdist, unbound or sniproxy, in the format of
`domains.txt` or its group markers, and there are no new config keys.
**Going back to 1.11.2** works.

All four are for admins, are in the history, and go through the usual steps: preview,
typed word, backup, one change at a time.

### Added
- **Activate again.** When a service did not start after a change, or runs an older list
  than the one on the disk, a message at the top of every page says which, with a
  button. It runs the update script, and then restarts only what still needs it, once.
  The preview says what will restart, that the script may restart services itself, and
  that users notice a restart of dnsdist; the result says
  which list is on the disk and which one each service runs. A service that stopped for
  another reason does not bring the button up.
- **Rename or merge a group**, from the group itself: one step for its blocks, the tags
  on single lines and the names that are switched off. A name that another group has
  makes one group of the two; that is said before, with both counts. Nothing restarts.
- **Undo the last change.** The Domain list shows the last change with who, when and
  what it changed, and takes it back as long as the file is exactly what that change
  wrote. After a later edit it refuses and points to Backups. An undo is a change
  itself, so it can be undone. If the change went to both servers, it can be undone on
  both, and the page says what happens if you undo it only here.
- **Suggested groups** for names that have none, under "No group". They come from the
  list alone: names under the same domain, or neighbours of one group. Each says why.
  Names on hosts that many services share get none. Nothing is ticked beforehand, and
  the names you tick go through the usual move.

### Fixed
- After an update script that failed with a new list and worked with the old one, the
  proxy was said to run an old config, although it ran the right one. (Not yet for a
  change that comes over SSH.)
- A list that was edited by hand was said to be in effect when sniproxy had started since
  and dnsdist had not. The first screen and the alerts look at each service now.
- After a failed restart whose update script failed with the old list too, the service
  that was tried again was taken for one that runs the list on the disk. It counts as
  not up to date now.
- The mark that a restart is due stayed when somebody restarted the services by hand.
- After a change, the message at the top of the page about a list that is not in effect
  waited for the next look at the status. It follows at once now.

## [1.11.2]

One fix: stopping the dashboard while a page is open.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, in the format of `domains.txt`, and
there are no new config keys.
**Going back to 1.11.1** works.

### Fixed
- Stopping or restarting the dashboard rarely took up to 15 seconds longer when a page
  was open: a signal that came just as the page's live connection began to wait was
  noticed only at its next look. Nothing was lost by it, and DNS and the proxy never
  waited for it.

## [1.11.1]

Fixes only: a failed restart, the disk warning, and what other systems read.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, in the format of `domains.txt` or
its group markers, and there are no new config keys.
**Going back to 1.11.0** works.

### Changed: after a failed restart
- When a service does not start with a new list, the old list comes back and the
  services are restarted with it. Until now only a change received through the signed
  API did that; a change made here, a restored backup and a change over SSH left the
  new list on the disk.
- It is tried once. If that does not work either, the message says which list is on
  the disk, which service runs with which list, and what to do.
- If the update script fails with the old list too, no service that runs is restarted
  with what it left; only the one that did not start is tried again.
- With "apply to both", a restart that fails here now leaves the old list here and the
  new one on the other server, as a failing update script already did. The page and the
  alert say so.

### Fixed
- A disk with logs that are rotated once a week was said to be full soon, every week
  again. The warning now waits when the disk fell a week ago and last week by about
  what a week brings, and the next rotation comes before it is full. A disk that fills
  faster than that, a rotation that did not come and any other growth are told as
  before.
- A name taken out of its group left a lone `#` at the end of a line with a comment of
  its own. The line is now what it was before the marker. A `#` that an earlier version
  left stays: nothing tells it from one that you wrote.
- Hardening of what API tokens can read. In texts that people write, what is private
  reads `•••`; [the guide](docs/API-v1.md) says what that means for the domain list.
  A comparison with a reference server does not take it for a difference.

## [1.11.0]

Domains: names move between groups, and sorting them restarts nothing.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, in the format of `domains.txt` or
its group markers, and there are no new config keys.
**Going back to 1.10.4** works. There, every change restarts the services again.

### The domain list (admins)
- **Move names**: tick one name or many, in any group or in none, also switched-off
  ones, and move them into a group that is there, into a new one, or out of theirs.
  One preview, one confirmation, one backup, one write. No line changes its place and
  no other name its group; otherwise it is refused.
- **Add here** in each group opens the form for a new name with that group chosen.

### No restart when nothing changes for the services
- When exactly the same names are active before and after a change, in the same order,
  the file is backed up and written, and **the update script does not run and nothing
  is restarted**: a name moved to another group, a changed comment. The server
  decides that from the two files; any other difference restarts as before.
- The preview says which of the two will happen.
- The same for a restored backup, for "apply to both" and for making the two files
  identical, on each server for itself. A paired server before 1.11.0 still restarts
  with every change; the preview says that too.
- "The running config is older than the list" is not told after such a write, and
  still is when an earlier change has not reached the services.

### Fixed: the domain list
- "The running config is older than the list" looked at one service only. A failed restart
  of another one, or a rollback that did not reach all of them, is told now too, until
  every service has read the list.
- An edit of the file by hand in the moment of the backup was overwritten. The change is
  refused then, here and on the other server.
- Two changes on the other server over SSH within one second shared one backup.
- The preview joined the last two lines of a list that does not end with a line break,
  and cut a very long difference without a word.
- A name with an unusual space beside it could not be moved or grouped.

### Fixed: health, webhook, API
- For two minutes after any change, a dnsdist that restarted by itself was reported as
  the dashboard's own doing, also after a change on the other server only. Now only after
  a change that did restart it.
- `GET /api/v1/alerts` answered "nothing is open" when the history could not be read or
  is off. It is `503 history` now, and `open_alerts` in `/status` is `null`. A `since`
  from when the server's clock was ahead no longer hides what changes until that day.
- Heartbeats and second tries of the webhook paused for up to an hour when the clock was
  put back by less than an hour.
- A token for 0 days became one for a year. It is refused.
- An update, a check or a change of the list that came right after another one could be
  refused as "running already", when the dashboard happened to start a program then.
- "What happened before?" showed exports and downloads of backups as changes.
- A malformed request header gave an error page of the server.
- Hardening of what accounts without admin rights can read.

## [1.10.4]

Domains: the list in its groups, exports, and backups by hand.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, in `domains.txt` or its group
markers, and there are no new config keys.
**Going back to 1.10.3** works. Backups made by hand stay in the list there, without
their notes.

### The domain list
- **In groups**, each with its count, folded until you open it; all of them open or
  close with one press. A group that is in several places of the file is shown once,
  and the names without a group stand first, in a section of their own. The flat list
  is one press away, and the browser remembers which one you use.
- **One search** over names, groups and comments. It opens only the groups where
  something fits, and marks it.
- `call-of-duty` is shown as "call of duty". The file keeps its own spelling.
- The separate Groups card is gone: switching a whole group off or on is in the group
  itself, with the same preview and confirmation. "Only switched off" shows what is
  switched off, each with its way back.
- **Adding a name** asks for its group: an existing one, a new one, or none. The
  preview shows where the line goes. If the name was switched off somewhere in the
  list, the new line takes the place of that one.

### Export (admins)
- `domains.txt` exactly as it is, or only the active names, one on a line: of the
  whole list or of one group. The server's name and the date are in the file's name.

### Backups (admins)
- **Back up now**, in Domains and in Backups, with an optional note. It is marked as
  manual, and never replaces another backup.
- Every backup can be downloaded.

Exports, downloads and backups by hand are in the audit log, refused tries included.

## [1.10.3]

What to do with a problem: what happened before it, what was written about it, and
quiet while somebody works on the server.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config keys.
**Going back to 1.10.2** works; the history file gets one table and one column that
it ignores.
End planned work first: 1.10.2 does not know it and sends its messages at once.

### Problems
- **"What happened before?"** under each problem shows the hour before it in one
  list: what was changed on this dashboard, services that were started, other
  problems, lost pings, and when the dashboard itself was off. It costs nothing until
  somebody opens it.
- **Notes** on a problem: who looks at it, what it was, what helped. They are shown
  again when the same problem comes back. Admins write and remove them, viewers read
  them.
- **Planned work:** for 30 minutes to 4 hours problems are recorded and shown, but no
  message is sent (the journal still says what begins). It needs a reason, ends by
  itself, stands on every page and is in the audit log. What is still wrong when it
  ends is told then, and so is the end of a problem that was told before. What the
  work itself left behind, such as three restarts, is not. Also as
  `smartdns-dashboard quiet begin 30 --reason "new kernel"`, `quiet end`, `quiet show`.

### Warnings before something ends
- The dashboard's own HTTPS certificate: 14 days before it ends (a short one: in the
  last quarter of its life), and once more when it has. It also says when a newer one
  is in the file already and only a restart is missing.
- A disk that has grown every day for three days and will be full in about 14 days.
  The activity log is left out while it is still filling the days it keeps.

### API
- `/status` says more, so that one question a minute is enough for a page about many
  servers: the problems in words (English and Persian), a fingerprint of the domain
  list and of its names, and planned work.
- Every webhook message has `planned_work_until`.

### Messages
- A problem that gets worse and is over before that could be told still has its end
  told, if its beginning was. One that is as before again is not told a second time.

## [1.10.2]

The API, the webhook and the reference servers, before other systems depend on
them.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config keys.
**Going back to 1.10.1** works; the history file gets one column that it ignores.

### Tokens
- **Extend** a token, also one that has expired: in Settings -> Users and API, or
  with `smartdns-dashboard api token extend NAME`. The token itself stays the same.
- The dashboard reports a problem 14 days before a token expires (for a shorter
  one: in the last quarter of its life), and once more when it has.
- Whoever sends an expired token is told that it has expired, and when.

### API
- **`gaps` in every answer about traffic:** when nothing was counted, or it is no
  longer kept. Before, that looked like no traffic.
- `503` with the code `history` when the history is switched off or cannot be read,
  not an empty answer.
- The last 24 hours are never a long query.
- A long question about traffic no longer holds up the pages. It can be cancelled,
  and it ends after 60 seconds, as the guide says.
- Not more than 5 requests at the same moment for one token, so that one system
  does not take the places of another.
- Closing the connection cancels a long query.
- `/alerts?since=` also has the problems that got worse.
- Old answers do not stay in memory.
- An error of the server is JSON with the code `failed` too.
- Hardening of the allow-list.

### Webhook
- What was not received for 24 hours is dropped as before, but a problem that is
  still there is then told anew.
- With 200 messages waiting nothing of them is dropped: what else is wrong is told
  when there is room.
- A problem that gets worse without a higher severity, such as one more address, is
  told too, as it is under History.
- When its own notes cannot be read for a moment after a start, it asks again and
  does not begin anew.
- A failed read of the history no longer reports that a problem is over.
- It cannot be set while the history or the alerts are off, and says so if they
  are switched off later. Before, it said "alive" and nothing else.
- Looking up the receiver's name has a time limit too.

### Reference servers
- On a full disk they are still asked only once a night.

### Documentation
- `docs/API-v1.md`: the limits as they are, gaps, extending a token, and what the
  webhook does after a long time without a receiver.

## [1.10.1]

Fixes for what 1.10.0 added: users, tokens and the new parts of Settings.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config keys.
Made an API token with 1.10.0, and nobody is on the allow-list? Its ufw rule stays
when the token goes, as the dashboard's earlier rules do without a list. Look with
`ufw status numbered`, and delete what is not needed with `ufw delete NUMBER`.
**Going back to 1.10.0** works. It leaves the ufw rules with the comment
`smartdns-dashboard-token` alone: delete those you do not need by hand.

### Fixed
- **Users:** the audit log says which role a user had before, not twice the new
  one.
- "The config file has changes that are not active yet" no longer stays for ever
  after an earlier config.ini was put back.
- `logs-account set` and `logs-account remove` leave the other users with the role
  logs as they are, and say who else can read the activity log. With several,
  `remove` asks which one (`--username`).
- `reconfigure --password-file` says whose password it changed, and which other
  admins it did not change.
- **Settings:** after a user's role was changed, the list shows the new role, and
  the box "every night" of a reference server stays with its own row.
- A password typed for one user is not in the box for the next one.
- A new token or secret stays on the page until it is closed or the place is
  left, also when something else is done in that card.
- When the settings cannot be read, the card of the other server says so instead
  of looking switched off.
- On a phone, a long webhook address and its fingerprint wrap.
- What is said about a name or an address that a token cannot have is right, and
  the keyboard goes back to where a question was asked from.

### Changed
- ufw rules for the addresses of API tokens have a comment of their own,
  `smartdns-dashboard-token`, and go with the token.
- Hardening of the firewall rules and of what a viewer is shown.

### Documentation
- **DNS first:** what to do when a server is so full that its dashboard does not
  answer, in `docs/FLEET.md` and in Health, under "This dashboard".

## [1.10.0]

Users with roles, an API and a webhook for other systems, and comparing the
domain list with a reference server.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config keys.
Your accounts go on as users with the same passwords, and nobody is signed out.
The API, the webhook and the reference servers are off until you set them up.
**Going back to 1.9.8** works: the accounts of config.ini sign in as before, with
the passwords they have now. Users added since then cannot sign in there, tokens
do not work, and nothing is sent; all of it is back after the next upgrade.

### Users
- Any number of users, each with a password and a role: **admin** (before: the
  operator), **viewer** or **logs**. Add, remove, disable, a new password or
  another role: in Settings -> Users and API, or with `smartdns-dashboard user`.
- A user who is removed, disabled or changed is signed out at once, live pages too.
- **A viewer sees more:** the addresses of both servers, the ping targets and how
  the pair is connected. Still not: Logs, who may open the dashboard, users,
  tokens and the webhook.

### For other systems
- **API** `/api/v1`, for reading only: health, alerts, traffic by address and the
  activity log. One token for each system, with what it may read, from which
  addresses and until when. `docs/API-v1.md` is the guide for developers, and the
  dashboard serves the OpenAPI document.
- **Webhook:** one address is told, signed, when a problem begins, gets worse or
  is over, and every 5 minutes that this server is alive. What does not arrive is
  tried again for 24 hours.

### Reference servers
- The domain list can be compared with that of another server with this dashboard
  that is not the pair: names on one side only, and the same names on another
  line. On demand, and once a night. It only reads; a difference is shown in Health
  and is never a problem. That server needs 1.10.0 too.

### DNS first
- The dashboard now gets only the processor time that nothing else wants
  (`CPUWeight=idle`). In a load test with a stand-in for the DNS server, another
  system asking the API did not make DNS answers slower.

### Settings
- Settings has three parts: **This server**, **Users and API** and **Other
  systems**.
- `smartdns-dashboard api` and `smartdns-dashboard user` do the same from the
  command line.

## [1.9.8]

The Overview shows how fast the network is, beside how good it is, and every rate
is in megabits per second.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config keys.
Going back to 1.9.7 works.

### Overview
- **Network quality** (ping) is in the column of "Failing now" and "Traffic", with
  the same width and edges, so its time axis stands exactly over the one of Traffic.
- **Network speed** is new beside it, in the column of "Components" and "Busiest
  clients": received and sent now, on average over the chosen time, and the 7-day
  peak, with a chart. The two cards are equally high, with one ping target or with
  three, and on a laptop (1366x768) both are on the first screen.
- One range (1 h, 6 h, 24 h, 7 d) for the two and for Traffic; it can be chosen on
  either card. Pointing at a moment in one chart marks it in the others.
- Without a ping target the card stays in its place and leads to Settings, instead
  of leaving a gap.
- On a phone the two stand under each other, ping first, and the page moves less
  while it loads.

### Units
- **Rates are in megabits per second** (Mb/s, bytes x 8 / 1,000,000) on the
  Overview and in Health: values, axis, peaks, tooltips and the table. Before, they
  were in bytes per second.
- **Amounts stay in bytes** (KB, MB, GB): what a client or a connection moved,
  files, the disk. They are now labelled "data volume".

### Under the hood
- Nothing new is measured: the card reads the samples that are taken once a minute
  anyway, and only their two network fields. `/api/resources` also takes `hours=1`
  and `hours=6`, and `fields=`; its numbers are bytes per second as before.
- The demo simulates the server's network traffic too.

## [1.9.7]

The release before every server gets the dashboard: a new look, a page that moves
where it helps, everything the third full review found, and what a roll-out over
many servers needs.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config keys.
Going back to 1.9.6 works.

### A new look
- **One design for everything:** panels, tables, charts, forms and the login page,
  in both themes. Colour says something: blue is what can be pressed or is chosen,
  green, yellow and red are states. Field borders, hints and tags are readable in
  both themes, and Persian text has the room it needs.
- **It moves where that helps.** Panels fade in when they are opened, a changed
  number rolls to its new value, charts draw in once and then change in place, new
  rows of the live feed slide in, a state that changes glows once, a finished
  change gets a tick, a wrong confirmation word a small shake. Nothing loops, and
  no text or state waits for a movement.
- **"Reduce motion"** beside the theme button switches all of it off in this
  browser. So does the system's own setting, and nothing moves in a tab that is not
  in view.
- **A refresh no longer disturbs.** Only what changed is written, so the page does
  not jump, the keyboard and a selection stay where they are, an open tooltip and a
  scrolled list stay too, and a page left open all day no longer grows in memory.
- The first paint is in the language and theme of this browser, the login page
  too. Empty lists say what to do next.

### Fleet
- **"Is this server ready?"** `smartdns-dashboard doctor` ends with fifteen lines:
  ready, look at this, or not ready, each with what to do. `doctor --ready` prints
  only that, `--json` in one line for a loop over many servers. It only reads. It
  asks the running dashboard for its version, reads firewall rules in their order,
  and says so when something cannot be judged. The installer shows it at the end.
- **Clones:** `reconfigure --new-identity` asks for this machine's address when the
  copied one is not here, cleans up the copied pairing, and turns the original's
  other server off (its address is kept). It also stops a dashboard that is between
  two tries to start.
- **Pairing says what the firewall needs,** and gives the paired server a ufw rule
  of its own, for the dashboard's port only. It goes when the pair is undone. A
  rule somebody else made is never changed.
- The installer tries pip three times, looks at the free disk space first, keeps
  apt from restarting services, and says which version runs when it gives up.
- `docs/FLEET.md` goes through a roll-out step by step.

### Health and alerts
- **What is not known is neither fine nor over.** The Overview says that a state
  could not be read instead of "Healthy"; a restart of the dashboard no longer sends
  "Resolved" for a problem that is still there, nor the alert again.
- **When two paired servers could not compare their lists** for a day, or three
  times in a row, Health says so (without a message). The pair's card says when they
  were last compared by themselves, over a restart too, and when they will be again.
- A clock that is wrong at boot no longer deletes the newest days of the charts.
  Ping loss, log growth and a changed exit address are right again after a clock is
  corrected.
- Role heavy-only: no alerts about dnsdist. A service masked on purpose is only
  mentioned, unless it is watched.
- A problem stays in History for 60 days from its end.

### Activity log
- **A network card that goes away and comes back** (a VLAN, a bond, a tunnel) is
  recorded again within about a minute, without a restart, also when it was the only
  one. One that is down costs no CPU. Of several cards named in the settings those
  that are there are recorded, and the missing one is said.
- A DNS answer that leaves by a VLAN, a VLAN on a VLAN or a macvlan is counted once.
- At most 16 network cards are recorded at the same time; Logs says when there are
  more.
- Reading what was logged while the dashboard was off no longer stops after one slow
  step.
- Profiles, searches and the CSV say what the log does not have: time before the
  recording began, time stopped at a limit, and answers of a card that was not
  recorded.
- On a full disk old days are still deleted.

### Corrected
- After a refused word both ways to apply are possible again; the direction of a
  sync cannot be changed while it is written; a refused Acknowledge says why; saving
  the other server keeps what is typed in the other cards.
- "A client, live" links to when this client asked for the name; the column is
  "first seen (by anyone)".
- "Compare" says when two files have the same names but other lines.
- `/metrics` says nothing of a state that could not be read.
- On a full disk an alert and its end are still told, each once, and written to
  History when there is room again (after a start on a full disk only told).
- History lists events by when they ended, the open ones first.
- Right after a start the Overview does not call a service fine before anybody could
  ask about it.
- New settings that cannot start, or that nobody kept, are undone in the same start.
  Before, that start could end with an error (rarely on Python 3.10, always when the
  dashboard could not listen, and always on 3.14): only the next one worked, and
  the audit log did not say that they were undone.

### Hardening
- The allow-list and `config.ini` are the old file or the new one at every moment,
  also when the disk is full or the power goes; so are their backups.
- What the read-only account is shown, and input that no page sends.
- Undoing a pairing, or pairing anew, never leaves an empty allow-list.

## [1.9.6]

A patch release: the smaller findings of the second full review, and a few
things that save time every day.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config
keys. **Before updating a server whose config you edited by hand:** `[auth]
session_hours` and `max_login_attempts` below 1, and numbers written as `nan` or
`inf`, are refused now; the update stops before it replaces anything and names the
line. Going back to 1.9.5 works.

### New for every day
- **A restart no longer loses connections.** What sniproxy logged while the
  dashboard was restarted, updated or off is read afterwards and added to Logs
  and Traffic, each connection once, up to 24 hours back. DNS answers from that
  time cannot be added, and Logs says so. The traffic chart marks a pause only
  where the connections could not be added.
- **Click a time to open Logs at that moment:** in Live, Latest connections, A
  client live, Problems, Changes and the traffic table. With an address it is the
  complaint check, filled in. The Logs box takes any time the page shows.
- **Two paired servers compare their lists about once an hour,** and the card says
  when and with what result. After a restore or a change of one server alone, the
  page offers to make the other one the same, with the usual preview.
- **A failed update says why,** in one line, and whether anything was changed.
  This works fully from the next update on, because the running version does the
  updating.
- Lists that do not refresh say "updated 14:20", and are read again when you come
  back to the page after a few minutes.
- Old days of the activity log are archived one at a time, at the server's
  quietest hour.

### Health and alerts
- **"Could not be checked" is not "not running".** When systemctl does not answer
  on a busy machine, the last known state stands for a minute, then a warning says
  that it could not be checked. A service that is down is told as fast as before:
  then the dashboard sees for itself that it has no process or does not answer.
  The same care for the dnsdist console, dig, unbound-control and the journal.
- About 15,800 fewer short processes a day with the default settings.
- `ping show` and `status` say what the panel says, with the reason. "Test now"
  says that a port is closed. A target given by name is pinged on while its name is
  looked up again, and a restart keeps the minute that is being measured.
- A server clock that is wrong for a while deletes nothing at once, neither the
  history nor the activity log. One failed write no longer marks the history as
  unreadable until a restart.

### The page
- Changes is readable in Persian; the stored text is on hover.
- Backups shows and sorts by when a backup was made.
- Errors are sentences, a failed range shows no old data, Enter pressed twice is
  one change, a language switch keeps what you typed, two more cards have Discard,
  and the keyboard stays where it is when something refreshes.
- "(no site name)" lists only rows without a name, a new search no longer cancels
  a CSV export, and no row is on two pages.
- A complaint check about the last minute says that it is not in the log yet,
  instead of "nothing failed" or "nothing from this address". One about a time when
  nothing was recorded (the dashboard was off, the capture could not open, the size
  limit was reached) says that too.

### Hardening and command line
- Sign-out, sessions, request bodies, repeated refusals, links among the backups.
- Passwords have 8 to 1024 characters however they are set, 12 or more for the
  logs account.
- An expired settings trial no longer blocks an install, pairing keeps an address
  that was allowed meanwhile, and an update waits for a change of the list also
  when an older version started it.

## [1.9.5]

A patch release from a second full review: what the logs say about an address,
a recorder that keeps recording, alerts that mean something, and hardening.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config
keys. 1.9.4 reads what 1.9.5 writes and the other way round. Going back to 1.9.4
sends an open ping alert once more.

### Logs
- **Search and Check a complaint each remember their own.** After a complaint,
  the buttons of the search view acted on the complaint: a click on a name could
  list the rows of another address, and Copy and Export too.
- **A complaint finds every connection that was on in its window,** also one that
  began hours before. Since 1.9.2 those were missing. Its CSV has the same rows,
  its result names the day, and it says that a connection still open is not in
  the log yet.
- A connection is shown at the time it began on every day, also on days recorded
  before 1.9.2. One that ended more than 24 hours after the range is not found.
- When a day of the log cannot be read, searches, complaints, the newest rows and
  the CSV say which one, and a complaint gives no all-clear.
- A filtered profile of a name says that its numbers are not filtered, and when
  they are of whole log days. A connection that crossed midnight UTC counts in
  the hour in which it began, and an address once per hour.
- An export that cannot be read to the end writes out what came before, says so in
  its last line, and is a failure in the audit log.

### Recording
- One damaged day, a full disk or a failed write no longer ends the recording.
  Health and Logs name the day and what to do. If today's own file is damaged it
  is set aside and a new one is begun; what it held is not searchable.
- The recorder no longer rewrites past hours every minute (since 1.9.2): with
  5,000 users about 0.2 instead of 3.9 seconds of CPU a minute.
- It goes on writing while old days are archived, and a restart in the middle
  loses nothing that was recorded. Long connections are no longer dropped when
  the day they began on is archived.
- When it is not running, or never reported since the dashboard started, Health,
  Logs and `activity status` say since when and why, instead of "Recording".
- Setting the server's clock back no longer pauses the recording.
- The network buffer holds about eight seconds instead of 1.6, so a short stall
  loses no answers.

### Network quality and Health
- **The charts mark when the dashboard itself was off or restarted:** a grey band
  in ping, resources and traffic, with the times. Known from this version on.
- The grey area of a ping lane has a name: from the fastest to the slowest answer.
- **Far fewer alerts for a steady packet loss near a limit:** a loss is over once
  less than half of its limit was lost in the last 15 minutes. Alerts come as fast
  as before; a real outage is over 15 minutes after it ended.
- A slow target that stops answering is told again, at once; Health and the event
  follow the reason. Slow, silent and slow again is one problem, and a restart of
  the dashboard no longer ends an open one.
- The ping lanes turn grey with "last known" when no data came for 45 seconds.
  They stayed green.

### Settings and the other server
- **The other server** shows its last test and how old it is, also after a restart,
  and tests by itself when the card is opened after 10 minutes.
- Restoring a backup on one of a pair says that the other server is not changed.
  After any change of one server alone the two lists are compared by themselves.

### The page
- One rule for times: today only the time, older days with the date, everywhere,
  also past midnight. The full time is on hover. Search results, copied rows and
  CSV keep it in full.
- Long explanations are behind "?", on a phone too, and one you opened stays open.
- The domain list says that it is loading or could not be read, not that it is
  empty.

### Hardening
- Failed sign-ins are counted for each account.
- The API between two servers: limits for the size, number and time of requests.
- The read-only account: details of the other server are left out everywhere; the
  names of both servers are always shown, unless a name is an address. A
  difference from a server that is no longer the other one is not kept.
- The names of ping problems.

### Update and command line
- An update is undone only after three missed checks in a row, not one, and an
  installer stopped at the time limit ends completely. Both work from the next
  update on, because the running version does the updating.
- Logs settings cannot be changed while an update runs.
- `reconfigure --new-identity` can be interrupted: the dashboard is started again,
  the clone warning stays until everything of the original is gone, and the
  command can be run again. The password is asked for before anything is locked.

## [1.9.4]

A patch release for the ping of Network quality.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound, sniproxy, the config or the stored data,
and going back to 1.9.3 works. When an alert comes has not changed.

### Fixed
- A target that stopped answering is shown as **Waiting for an answer** until
  there are enough packets for a verdict, on the Overview, in Health and in
  `ping show`. It said "Normal", without a number: for a minute or more at a
  60-second interval, and in the first minutes after a start at any interval.
- A slow target that then stopped answering at a 60-second interval stays a
  problem until it answers normally. Its event closed for a minute, and another
  one opened for the packet loss.
- On a phone, in Persian, the label of the last number under a lane ran over the
  margin.

## [1.9.3]

A patch release: docs that match the program, and tests that prove what they
say. The program itself changes in words only.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound, sniproxy, the config or the stored data,
and going back to 1.9.2 works.

### Fixed
- **Logs:** the warning that the fast-search days do not fit the limit names the
  number of days its size is for: one more than the setting, because a log day
  is a UTC day.
- `doctor` names the panels as the menu does.

### Docs
- Every doc was read against the code. Corrected among others: which optional
  parts open a packet or raw socket (the activity log, ping, the port watch),
  the six calls of the signed API between two servers, what `--new-identity`
  deletes, who sees the activity log, and the names of the panels.
- New: what each of the three accounts sees, and a module map with every file.

### Tests
- Every route that can change something is found in the app itself and checked
  for its CSRF token and its role, so a new one cannot be forgotten.
- The ports the dashboard must never take are written out, and checked where the
  config is loaded, at the start, in Settings, in the installer and in the demo.
- More of what can go on trial, of the review of covered entries and of ping at
  every interval.
- No test depends on the time of day, the time zone or the speed of the machine.
- The docs' module map, list of tests and tables are checked.

## [1.9.2]

A patch release: one standard for the whole page, what the read-only account
sees, and the rest of the fixes found in the review of 1.9.0. No new features.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy. No new config keys; `[dnsdist]
api_url` and `api_key_var` are no longer used and still accepted. A config
with a value out of range (a port of 0, a `feed_ring` below 100, a
`problem_threshold` above 1) is now refused at start with the reason: run
`smartdns-dashboard check` before updating if you edited those. Going back to
1.9.1 works and reads the activity log 1.9.2 wrote; days that 1.9.1 then
extends keep its connection times, which are when a connection ended.

### Changed
- **One standard for the page:** one shared formatter for the dashboard and
  the Logs page. Sizes in KB, MB and GB the same everywhere, also in Health
  and `report`; Gregorian dates and the server's own time on every chart; in
  Persian, Persian digits for every number, while addresses, names and the
  times in tables and log lines stay as they are written.
- Every view says when it is loading, when there is nothing to show (and what
  would be there), and why it failed, instead of waiting forever.
- Nothing in English is left in the Persian page: audit actions, outcomes,
  tags and the server's messages are in both languages, and arrows point the
  way the text reads.
- The page asks the server only for what is on screen: polling stops while a
  panel or the browser tab is hidden, and catches up when it is shown again.
- **Settings → role** has Save and Discard like every other card.
- **The read-only account** no longer sees the addresses allowed to open the
  dashboard, the trusted proxy, the other server's connection details or this
  server's own addresses: it sees that they are set. It keeps the client
  addresses it needs to help a client, in Live feed, Traffic and Investigate.
- **Restoring a backup** is previewed and confirmed like every other change of
  the list: the diff first, then the backup's name typed.
- **Logs:** a connection's time is when it began, on days begun by 1.9.2; on
  older days it is when it ended, says so, and a complaint check reads further
  for them. Long result lists page forward and back without counting again.
  The operator sees the answers the recorder could not keep, and Health warns
  when it lost many lately.
- **Self-update** keeps a new version only after it has run for a minute
  without being restarted, and gives up, putting the old one back, after 30
  minutes.
- `reconfigure --new-identity` also deletes the original server's activity
  log and its logs account.
- The port watch sees IPv6 too.
- CI runs the tests on Python 3.12 as well, the version the servers run.

### Fixed
- Hardening of the sign-in rate limit, and signing out now ends the session
  on the server.
- Fewer processes per page load: the results of firewall, address, lookup,
  doctor and journal calls are reused for a few seconds.
- dnsdist's statistics are no longer fetched every 15 seconds for nothing; two
  unused routes are gone.
- **Logs:** the domain timeline is in the server's time, and a short range is
  drawn as bars; switching the language keeps an address's profile; copying
  works over plain HTTP; the DNS and connection filters apply to every day of a
  name's profile; archived days no longer include connections from before the
  range; very long result lists no longer use a lot of memory; searches stay
  within SQLite's old limits; `activity on` when it is on changes nothing.
- **Logs:** no permanent "near the limit" warning while `delete-oldest` keeps
  the size as meant, and a limit that was reached is named as the limit.
- Lines written to a log just before it is rotated are no longer lost.
- The probe asks only its configured resolver, through one DNS client that
  takes only that resolver's answer.
- The sign-in lockout says "1 minute" and the right number of minutes.
- `hash-password` refuses a password shorter than 8 characters; `report` says
  when the allow-list cannot be read, and an empty window is not an error.
- A Health round that finds a ping re-run in progress runs right after it.
- The "disable" buttons in the domain list are no longer cut; on a phone a last
  odd tile spans the row; Port watch cannot be started before its state is
  known; form labels follow one pattern.
- Dead code, styles and icons removed.

## [1.9.1]

A patch release: fixes, no new features. The ping numbers on the Overview,
the Health tile and the events now say the same thing, and the activity log
no longer loses answers while it archives a day.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and there are no new config
keys. Log days begun by 1.9.1 keep a little more (counts and who was seen per
half hour); days begun earlier are read as before. Going back to 1.9.0
works: it reads and extends the days 1.9.1 began. Its rows are then not in
1.9.1's half-hour counts, so after coming forward again "Today" reads a little
low for that day only.

### Changed
- **Network quality, one verdict:** the badge, the big number and its colour,
  the Health tile and the events all come from the same judgement: the median
  of the last three finished minutes. The newest single answer is in the
  number's tooltip. The line is drawn on the median, and "Lost" is the loss
  over the last 15 minutes, the one that is judged.
- **Ping rules that do not depend on the interval:** loss is judged over the
  last 15 minutes, once 10 packets were sent, and only when more are lost than
  chance would lose; "no answer" needs three minutes and six packets. A long
  interval therefore finds small losses later, as Settings now says.
- **Ping, on the page:** a target is titled by its label, else by its address,
  with the address readable beside a label. One palette, the bands clearly
  green, yellow and orange in both themes, and the top of a lane capped so one
  slow answer does not fill it. The legend says how often each is pinged.
- **Settings → Network quality:** "Ping every … seconds" comes first, as a
  number from 5 to 60, with its daily cost and what it means for detection.
  Typing in the form no longer loses the field.
- **Overview:** a component that is fine takes one line (its detail is on
  hover), and "Destinations with failures" shows the five worst with a link to
  the rest, so all three ping lanes fit at 1366×768.
- **Logs:** "Today" is the server's own day, counted from local midnight. A
  day begun before 1.9.1 is still counted from the log's own day, and says so.
- **Logs:** a one-time notice for the operator, on servers that recorded
  before 1.9.0, that those days may miss rows. "Got it" hides it for good.
- **Logs:** a new search, or a new range, stops the one the page no longer
  waits for. A CSV export is a job like a search, and is in the audit log when
  it starts.
- `status --json`: a ping target's problem is listed in `health.problems` but
  no longer raises `health.level`, as HEALTH.md said.
- The page asks less when it opens: the other server is asked only when
  Compare servers is opened, the Settings only when their tab is.

### Fixed
- **Activity log:** the recorder stopped reading while it archived a day, and
  the kernel dropped answers meanwhile. Reading now goes on in its own thread.
- **Activity log:** a CSV export held a whole day in memory; it now holds no
  more than its limit.
- **Activity log:** with `delete-oldest`, recording stopped for up to an hour
  at the size limit; room is now made at once.
- **Activity log:** a late row for a day that was already archived could hide
  that archive and then replace it. Such rows are now counted, not written.
  Archives are on the disk before the fast day is removed, and leftovers of an
  interrupted archiving are cleaned up.
- **Activity log:** "before a search" no longer reads a whole hour into memory,
  and only one recorder runs at a time.
- **Logs:** "Check a complaint, around now" from an address uses the server's
  time, not the browser's. The logs account's Settings link shows the search.
- **Ping:** a target that cannot be asked is a warning, not "Waiting" forever.
  Test now works on a switched-off target. Without a history, Health still
  judges the targets. A clock set back, a resolver that does not answer, a
  changed interval and a stop no longer lose or mislabel minutes. An unnamed
  target is named in Persian too.
- Hardening of what the read-only account sees in History → Changes.
- A size limit for request bodies, counted before anyone is signed in.
- Refusals that anyone can repeat are written down at most once a minute per
  address.
- More refusals are in the audit log, and a body that is not what a route
  expects is answered 400 instead of 500.
- A preview is applied only through the route it was made for.
- Pairing waits until a change of who may connect, on trial, is kept or undone.
- The commands that restart the dashboard (`update`, `install.py`, `activity`,
  `ping`, `logs-account`, `peer pair/unpair`) wait for a change of the
  allow-list that is being applied, and for each other. `install.py` refuses
  while a Settings change is on trial. `logs-account remove` without one
  changes nothing.

## [1.9.0]

**Network quality:** the dashboard pings up to three places and shows, above
Traffic on the Overview, how well this server reaches them.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing is pinged until a target is set in Settings. Nothing changes in
dnsdist, unbound or sniproxy. 1.8 ignores the new config sections and the two
new tables of the history, so going back works.

### Added
- **Settings → Network quality (Ping):** up to three targets, an IPv4 address
  or a hostname each, with a label, ICMP or a TCP connect to a port, one of
  this server's own addresses to send from, and limits of its own for latency
  and loss. **Test now** sends four packets before anything is saved and
  offers limits that fit the distance. Saving takes effect at once, without a
  restart, and is in the audit log with a backup of the config.
- **A chart above Traffic,** on the same time axis and with the same range: a
  lane per target with its own limits. The line is green, yellow or orange by
  its height; lost packets are red, a minute without any answer red from top
  to bottom. Beside it: now, average, 95% under, jitter and loss over the
  range. Pointing at a time marks it in every chart of the Overview.
- **A Health tile,** an event when a target is slow, loses packets or stops
  answering for three minutes or more, and one when that is over, through the
  notifiers that are set up already. It does not make the server itself look
  unhealthy.
- `smartdns-dashboard ping show|set|remove|test`, with the same checks as the
  panel, to give several servers the same targets. `status` lists them, and
  `status --json` has a `ping` block.
- **Domains:** the entries that a broader one covers can be reviewed, each
  with what covers it, and the chosen ones commented out through the usual
  preview, typed confirmation and backup. Nothing is chosen for you, and a
  name that would stop being proxied stops the whole change.
- **Logs** shows something before a search: today's busiest addresses, the
  names asked most, and the newest rows. Seeing it is in the audit log.

### Changed
- The Logs place is now at `#logs`, and Tools → Service logs at
  `#service-logs`. Links to `#activity` still open Logs. An old `#logs` link
  opens the Logs place too, and the service logs for the read-only account.
- A fast-search day is archived one day later. A log day is a UTC day, so
  east of UTC "30 days" reached into a day that was archived already. It
  takes the space of one more fast day instead of an archived one.
- Sizes are written as KB, MB and GB everywhere.

### Fixed
- **Activity log:** after a restart of the recorder, what it had written
  earlier in the same hour was replaced, address by address, by what came
  after. Rows lost that way (since 1.7.0) cannot be brought back.
- The numbers at the head of Logs are all of the same log day, which is named
  with its time zone. On a day begun by 1.7 the answers and connections were
  counted from the update on only; they are now counted once from the start of
  the day. The last answer is known after a restart.
- A Persian placeholder in a left-to-right box had its full stop on the wrong
  side. On a phone, rows of the activity log now show the address and are not
  cut off.
- The tests no longer depend on the proxy settings of the machine.

## [1.8.0]

The activity log is a place of its own in the panel: **Logs**, after
Investigate. Search it, check a complaint, see what it keeps and switch it on
or off without a shell.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and recording stays off
where it is off. Where it is on, the new size limit applies at once: the
smaller of 20 GB and 15% of the disk. A config from 1.7 that says
`max_gb = 0` keeps no GB limit, but the 15% does apply; add `max_share = 0`
for no size limit at all.

### Added
- **Logs** in the menu, for the operator. Its head says whether it records
  (with a switch), on which interface and why there, the last answer seen,
  the recorder's heartbeat, today's counts, a disk gauge, how many days the
  disk keeps at today's rate, and a chart of the last 30 days' sizes. A
  problem comes first, with its fix.
- **One search box** for an address, a domain, both, or a time, with time
  chips (last hour, today, yesterday, 7 days, 30 days, from–to) and filters
  (DNS or connections, ours or upstream, failed only). Recent searches are
  kept in the browser only.
- **Views:** an address's profile (a day × hour map, the sites and names it
  used, ours against upstream), a domain's profile (the addresses that asked,
  per day), a time slice, and the rows, paged, with copy and a CSV of exactly
  what the filter shows.
- **Check a complaint:** an address and a time; ten minutes either side (or
  five, or thirty), it marks names answered upstream although the same site
  goes through us, connections through us that failed, connections without a
  name, failed DNS answers, a site that was never asked for, or silence (with
  when the address was seen before and after). Each finding links to the
  probe, the lookup or Domains.
- **Links into Logs** from every address in the live feed, Traffic, Tools →
  Blocked ports and the Overview, from Investigate (watch a client, look up a
  name), from Health and from History (an audited search opens again).
- **Settings in the panel:** recording on (the same capture self-test as
  `activity on`, refused with its exact reason) and off (the server's name
  typed); fast-search days, days kept, a size limit in GB and/or percent of
  the disk, and what happens at the limit, with a live preview of how many
  days that keeps and what it deletes. A change that deletes days takes the
  server's name typed. An archived day can be downloaded.
- `smartdns-dashboard activity set` changes the same settings from a shell,
  with the same checks. The panel and the command line share one
  implementation.
- **At the size limit:** delete the oldest archived days (default), or
  delete nothing; then, either way, the oldest fast-search days are archived
  early. Fast-search days are never deleted to make room. If it still does
  not fit, recording stops with a critical event that says which limit.
- A **Health** tile for the activity log, an Overview line, and an
  `activity` block in `/api/status` (`logs` in `status --json`).

### Changed
- The operator sees the activity log; the read-only account never does: no
  menu item, every route refuses and the refusal is audited, and its status
  says only whether it records. The `logs` account keeps working, Logs only.
- Searches run in the background at the lowest CPU priority, at most two per
  session, and can be stopped.
- Audit actions for the place are `logs:search`, `logs:export`,
  `logs:download`, `activity:on`, `activity:off` and `activity:settings`.
- Archiving a day reads 64 addresses at a time, so its memory no longer grows
  with the day; a name index beside each archived day lets a domain search
  read only the parts that hold it.

### Fixed
- With recording off, or a capture that could not open, nothing expired:
  days past `keep_days` were kept for ever. The dashboard now does the same
  housekeeping at start and every hour while nothing records, one at a time
  with the recorder.

## [1.7.1]

The activity log records. In 1.7.0 it could not start on any server.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy, and nothing to do on a server
where the activity log is off. Where it is on, it starts recording after the
update; `smartdns-dashboard activity status` says on which interface.

### Fixed
- **The activity log recorded nothing.** Its recorder asked the kernel for
  the network interface with an empty name, which no machine has, so it ended
  at once (`OSError: [Errno 19] No such device`) and was started again every
  few minutes, on every server. It now opens one capture per interface, by
  name.
- **Which interfaces, found rather than assumed:** the ones carrying the
  addresses dnsdist answers on (the sockets on UDP port 53, or
  `SMARTDNS_BIND_IPS` while dnsdist is stopped). `[activity] interfaces`
  names them instead, for a server whose answers leave by another interface.
- **A capture that cannot open is said once, with the reason**
  ("cannot open the network capture on eth1: …"), as one critical condition
  in Health and History, and in `activity status`. The recorder is no longer
  started again every few minutes: after 1, 5 and 15 minutes, then every
  hour.
- **Domains > Compare servers** on a paired server compares through the
  signed API by itself, and no longer offers "Fetch & diff over SSH" or the
  paste box; those stay for servers that are not paired.

### Added
- `activity on` opens the capture once before switching on, and says where
  it opened or refuses with the exact error, changing nothing.
- `activity status` says where it captures and why there, when it last saw an
  answer, and since when it has not been recording, if it is not.
- A sandbox test that opens the capture on a real interface under the same
  systemd settings as the service, records answers through it, and checks the
  report every minute with no traffic at all (`tests/capture_sandbox.sh`, also
  in CI).

## [1.7.0]

Paired servers can make their domain files identical, the menu is shorter,
and an optional activity log answers "which address opened which site, when".

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing changes in dnsdist, unbound or sniproxy. The activity log is off until
root switches it on (below). Making the two files identical needs both servers
of a pair on 1.7.0; until then the panel says so and nothing is
written. Going back to 1.6.0 works; it ignores the new `[activity]` and
`logs_*` settings.

### Added
- **Make the other server's file identical to this one** (Domains > Compare
  servers, when paired), or this one to the other's. It shows the whole diff,
  comments, groups and disabled lines included, with the names that would
  start or stop being proxied apart from the lines that change only text. It
  asks for the other server's name typed in full, and goes through the signed
  peer API to the same guarded write as every other change there: backup,
  check that the file is still the one that was read, write, regenerate,
  restart, and the old file back if that fails. A file is never emptied; one
  that would lose more than half of its lines or names needs a second typed
  word. Both servers record it in their audit logs.
- **The other server learns a new dashboard port.** When one side's port or
  scheme changes, it tells the other over the signed API, so the pairing goes
  on working without pairing again. It retries once a minute until heard.
- **The activity log** (off by default): every DNS answer the server sends and
  every proxied connection, per client address, with real times. It is read
  passively; nothing in the DNS stack is configured for it, and the recorder
  runs as a child of the dashboard within its limits. Search by address, by
  domain (and everything under it) and by date and time; export as CSV. The
  last 30 days are fast to search, older days are kept compressed on the same
  server up to 183 days, then deleted; the files can simply be copied
  elsewhere. A disk limit stops the recording, with a critical event, before
  the disk fills up; nothing is deleted early.
- **The logs account**, the only one that sees the activity log, and it sees
  nothing else: `smartdns-dashboard logs-account set --password-file F`, then
  `smartdns-dashboard activity on`. The operator and the read-only account
  cannot open it. Its sessions are short (2 hours by default), and every
  search and export is in the audit log with what was searched for.
- The demo has a logs account and made-up activity rows.

### Changed
- **The menu has eight places instead of fourteen:** Overview, Traffic (Live,
  By client), Domains (Domain list, Compare servers, Backups), Investigate (A
  client live, A name), History (Problems, Changes), Health, Tools (Blocked
  ports, Service logs), Settings. A row of tabs moves between the panels of a
  place, and a place opens the panel last used there. Old `#links` still
  open their panel.
- The longer explanation under a card's title folds behind a **?** next to
  the title.
- Panel names in plainer words, in English and Persian.
- "Apply to both", refused because the two files differ, says in yellow that
  nothing was changed on either server and why, with a button to make the
  files identical.
- Once paired, the box that shows a pairing secret is folded away.
- The ARCHITECTURE and ROADMAP "no per-client log" rule is replaced by the
  activity log's own rules (ARCHITECTURE §8): an address is not a person.

### Security
- Hardening of the receiving side of the peer API for whole-file writes, and
  of what the activity log's account can reach.

## [1.6.0]

The two servers of a pair talk through the dashboard's own API, not SSH.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Then, **once both servers of a pair run 1.6.0, pair them**: on one, Settings >
The other server > Show a pairing secret; on the other, enter its address,
port and secret and Pair (or `smartdns-dashboard peer pair`, see
[FLEET.md](docs/FLEET.md#pair-the-two-servers-of-each-pair-160)). Until a pair
is paired it keeps using SSH as before, so the order of the updates does not
matter. Once both are paired, the SSH key between them is not used any more;
[SECURITY.md](SECURITY.md#removing-the-ssh-key-once-both-are-paired) says how
to remove it. Going back to 1.5.3 works; it ignores the pairing and uses SSH.

### Added
- **Pairing.** Settings > The other server can pair the two dashboards: one
  shows a secret once, the other takes it up. Both keep the pairing in their
  config, and each puts the other on its allow-list (if it has one) and on its
  ufw rules for the dashboard's port; unpairing takes that away again.
  `smartdns-dashboard peer pair --show`, `peer pair --host --port
  --secret-file`, `peer unpair` and `peer test` do the same from a shell.
- **A signed API between the two dashboards**, on the port and in the process
  the dashboard already has: no new port and no new listener. It answers only
  the other server of the pair, and only four things: the version, the domain
  list for the diff, "Apply to both", and the pairing itself. Each request is
  signed and used once, the answers too; refusals and writes are in the audit
  log under the other server's name. HTTPS is used if the other server serves
  it.
- The settings panel says whether a pair talks through the API or over SSH,
  with a hint to pair. `status --json` has `peer.method`.

### Changed
- When two servers are paired, the two-server diff, the version check and
  "Apply to both" go through the API; SSH is used only where there is no
  pairing yet.
- "Apply to both" through the API needs 1.6.0 or newer on the other server
  (over SSH still 1.3.3), and a successful test, as before. The other server
  writes its half through its own guarded write path, with its own paths and
  services, and refuses if its list changed since it was read or another change
  is running there. If one of its restarts fails it now puts its old list back,
  so the two stay the same.
- `reconfigure --new-identity` removes a pairing copied from another server.
- The address of the other server cannot be changed in Settings while the two
  are paired: unpair first.

## [1.5.3]

Small fixes seen on a test server. No new features.

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Nothing to do: the event history gets one column, with a default, so going back
to 1.5.2 still works. An event that is open while you update counts on from
the number it has.

### Changed
- Plain HTTP is no longer a banner on every page. It is said in Settings >
  Access, in `check` and now also in `doctor`, and never was part of the strip
  or the health level.
- Duplicate and invalid lines of the domain list are no longer a banner on
  every page: the Domain list panel shows them beside Remove duplicates, and its
  menu item shows how many. A list that cannot be read is still a banner.
- Every list shows a time the same way: today the time, before that the date
  and the time, and how long ago on hover. Backups, the Registry, the Debug table
  and the Health checks did it differently.
- The Health checks fill their last row: 13 tiles in four columns no longer
  leave one alone. The page still fits one screen at 1366×768.

### Fixed
- An event's `occurrences` counted every status poll, so an hourly health check
  reached thousands. It now counts what the source found again: one run of a
  check (one that could not tell is none), one change or start of a service, one
  restart, one new version of a file, one comparison with the other server.
- A dnsdist restart said that clients get no DNS answer while it starts. While
  its post-start scripts run, dnsdist answers before its runtime rules are in
  place, so clients can get wrong answers; the text says so now, in both
  languages.

## [1.5.2]

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`.
Read these two first:

- **ufw.** If ufw is active, the dashboard now opens its own port for the
  addresses that may connect, at the first start after the update and whenever
  the access settings change: one rule per allowed address (not `127.0.0.1`), or
  only the trusted proxy's address, each with the comment `smartdns-dashboard`.
  With no allowed addresses and no trusted proxy nothing is opened; the panel and
  `reconfigure` show the command to open it yourself. Rules you added yourself,
  ufw's state and its default policy are never touched. Without ufw, or with it
  off, nothing changes. Every rule added or removed is in the audit log.
- **A comment after a value in config.ini stops the start.** `port = 9450 ; x`
  used to fall back to the default without a word; now a number, a `true`/`false`
  or an allowed address that is not one is refused, with the line named. Put
  comments on a line of their own. `smartdns-dashboard check` shows it before a
  restart; an update that cannot start rolls back to the old version.

Also:

- `/healthz` tells only this machine, or a signed-in browser, how it is set up;
  everybody else gets `{"status": "ok"}`.
- `/logout` needs the CSRF token: a tab left open from before the update has to
  be reloaded to sign out.
- Of the copies of config.ini that are made before each change, the last 20 are
  kept; `reconfigure --new-identity` deletes them all.
- Every server now gets the same versions of every Python package, also the
  indirect ones (`constraints.txt`). On a server whose indirect versions differ,
  this update downloads them from PyPI once.
- An update, `install.py` and `reconfigure` run one at a time; the others are
  refused, saying what runs. `smartdns-dashboard update` waits until a change on
  trial in the Settings panel is kept or undone.

### Added
- **Firewall rules for the dashboard's port** (see above). Settings → Access
  shows them, and the addresses it should open at: the local one, and the public
  one, which needs a port forward (DNAT) on the router.
- Telegram and the webhook are told when a problem has ended ("Resolved after
  10 min."), once.
- A check that cannot tell for three runs in a row is an event of its own.
- Open pages say when the server was updated, and offer a reload.
- `reconfigure` is in the audit log (actor `cli/root`), refusals included; so is
  a change on trial that it ends.
- CPU steal time is shown beside the processor use.
- After an "Apply to both" that changed one server but not the other, the alert
  "the two servers' lists differ" opens at once, with which list each server now
  has, and stays open until the lists match again.

### Changed
- The unbound check asks unbound itself (`unbound-control get_option`,
  `list_forwards`, read-only, with a timeout) and reads the files only when it
  cannot: `unbound.conf`, its `include:` files and folders, as unbound does,
  `*.conf` only. It runs again as soon as an unbound config file changes. Its
  short titles say what is wrong, e.g. "unbound settings: client timeout".
- A check that cannot tell (a timeout, an error) no longer closes or re-opens an
  event, so a problem is not reported twice.
- Times in check messages name their time zone, and are in Persian digits in
  Persian.
- Every tab hears how a change on trial ended; Keep after the time is up is
  refused.
- The 403 page says which address the server saw.
- More changes ask for the typed lock-out confirmation: removing the trusted
  proxy that brings you, and listening on another address than the one you came
  in on.
- Every refused action is in the audit log, as the docs say: domain changes
  and restores, "Apply to both" that stops early, a missing CSRF token, a login
  during the lockout, Check now, the probe and the port watch.
- Long history reads (14-day traffic, top talkers) no longer hold up writing it,
  and the pollers have threads of their own: a slow SSH call or apply cannot
  stall the live feed.
- About 25 more server messages are in Persian too.
- The login page shows only its own messages; signing out needs the page's
  token.
- Charts end at the server's time, not the browser's.

### Fixed
- With alerts off, events that were open stayed open.
- "Check now" could be swallowed by a run that was just starting.
- A program that a check started, and whose child kept its output open, could
  hang all checks.
- A clock that jumped ahead could delete the resource history; a newer version's
  extra column could stop an older one from writing it.
- On cgroup hybrid hosts the dashboard check said it was not the systemd
  service.
- A restart from the Settings panel took every change waiting in config.ini, not
  only those of the form; now it asks to restart first.
- A revert after new settings did not start was recorded as "not confirmed in
  time"; a revert that failed left the change on trial for ever.
- The panel and `reconfigure` could overwrite each other's change of config.ini;
  a key written in capitals got a second line.
- The webhook URL could appear in a check's details.
- Control characters in a comment or a disable reason could make the two
  readings of the domain list disagree; the list from the other server arrives
  byte for byte.
- Dedupe kept CRLF line ends and other bytes only in some actions; a list that
  is not UTF-8 near a duplicate gave an error 500.
- An IPv6 address with a scope id was accepted as a client address.
- A change on this server and one arriving from the other server could write
  the list at the same time.
- A plan was lost when the list was busy; it stays for the next try.
- Acknowledging an event with something that is no id gave an error 500.
- Web UI: an older answer no longer overwrites a newer one (Logs, Registry,
  Audit, Lookup); Logs and backup diff go to the login page when the session has
  ended; the Debug client table no longer grows without end; a reconnect asks
  the server only for what changed; an unknown health check no longer empties the
  Health page; the change history shows the date; paths and addresses stay in
  order in Persian sentences; typed confirmations have labels.

- The self-update works for every listen address, IPv6 included; it no longer
  rolled back every time on an IPv6 bind. The installer copes with a host name
  as listen address and counts only the dashboard's own answer as "it answers".
- A copy of the old version that failed half-way on a full disk is removed.
- Install and update no longer upgrade pip itself from PyPI.

### Release
- Releases are built only from main, after every CI check (frontend and the
  installer sandbox included); the actions used are pinned by commit.

### Docs
- The dnsdist console examples keep the key out of the process list; the viewer
  example starts; the installer options, the config path, the commands the
  dashboard runs on the other server, and the files it writes are listed as they
  are. What an update needs (GitHub, and PyPI when packages change) and how to
  come back from an interrupted one.

## [1.5.1]

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`. The
config is left alone: a server that uses HTTPS, a list of allowed addresses or a
proxy keeps them, and one behind an SSH tunnel stays there.

- **Outside access is simpler.** Listening on another address needs neither a
  certificate nor a list of allowed addresses any more. It is plain HTTP unless
  you configure a certificate, meant for your own proxy or a private network, and
  the dashboard warns about it. `--expose PORT` still works and is now short for
  `--listen 0.0.0.0 --port PORT`: it creates no certificate, and
  `--expose off` leaves one that is configured in place (`--tls off`).
- For scripts: `/healthz` answers with JSON instead of the word `ok`. In
  `status --json` the problem ids of health checks name the check only
  (`health:unbound`, not one id per finding).
- The first health checks run again after the update, so a problem that was open
  before may be reported once more, as one event.

### Changed
- **The Health page fits one screen.** Charts first, as small cards with the
  current value and the 7-day peak and one span for all; below them one tile per
  check. What is wrong comes first and is open, the rest is closed.
- **Settings → Access is one form:** listen on, port, allowed addresses, trusted
  proxy. Only what can lock you out (address, port, allowed addresses, and the
  trusted proxy while there are allowed addresses) asks "Keep these settings?"
  for 2 minutes.
- **Trusted proxy**, e.g. nginx on another server: the allowed addresses, the
  login lockout and the audit log then see the real client. You can log in
  through the proxy and directly.
- New options for `reconfigure` and the installer: `--listen`, `--trusted-proxy`,
  `--tls CERT,KEY`. The older ones still work.
- `/healthz` and `status --json` show the listen address, HTTP or HTTPS, and
  whether a proxy is trusted.
- All other panels: Settings and the allow-list in two columns, titles and
  controls in one row, controls of one height, long names cut only where the
  space ends and shown in full in a tooltip, fewer empty boxes, and tables that
  fit a phone.
- `deploy/nginx.conf.example` is an nginx on another server; README section 4
  and step 5 of `docs/DEPLOYMENT.md` are rewritten.

### Fixed
- A health check that finds several things wrong is one problem with a list,
  no longer one card, one event and one count for each of them.
- The unbound check no longer says "Google DNS is used for: ." with nothing after
  it, nor that an option that is not set "is none".
- The strip at the top shows a short title per problem instead of half a
  sentence.
- Behind a proxy on the same machine, every change to the allowed addresses
  claimed to lock you out.
- Somebody who had logged in over HTTPS can log in over plain HTTP at the same
  address afterwards; the browser's old cookie no longer blocks it.
- The Settings panel does not save over changes in the config file that are not
  active yet; it says to restart first. Undoing a change never leaves a config
  that does not load.
- In Persian, file names and dates that begin with a number were turned around.
- Hardening of how a client's address is read behind a proxy.
- Persian: "IP" in a table label was on the wrong side.

## [1.5.0]

**Upgrading:** from the Settings panel, or with `smartdns-dashboard update`. The
config is left alone, and nobody has to log in again.

- New checks start by themselves. They expect what is normal for a server that
  clients use as their DNS. If this one is something else, set its role in the
  Settings panel.
- They may well find something on the first day. Each result says what was
  expected; the expectations are in the new `[health]` section of the config.
- Once an hour the server asks `api.ipify.org` (or `icanhazip.com`) and
  `ifconfig.me` for its own address. `[health] enabled = false` switches all
  checks off.

### Added
- **A Health panel** with up to 14 checks: services, DNS, relay rules, timers,
  unbound's settings and load, exit addresses, sniproxy errors, resources, the
  kernel log, log files, and warnings that keep coming. They run every 5 minutes,
  every 10 minutes or once an hour, and only read. A failing check shows the
  command that would fix it, and never runs it. See `docs/HEALTH.md`.
- **"Check now"**, once a minute, for the read-only account too.
- Failing checks appear in the status strip, in Events and in the alerts. A
  failed DNS query or relay check has to happen twice in a row first; a changed
  exit address is reported once.
- **Charts of what the server and the dashboard use**, for 3 hours, 24 hours or 7
  days, with the current value and the highest of the week. There is a warning if
  the dashboard itself uses too much.
- **The role of a server** in the Settings panel: DNS, DNS with PSN direct, or
  proxy only.
- `status --json` has the result of each check, the role and both exit
  addresses. `docs/FLEET.md` shows how to find servers that share one.

## [1.4.0]

**Upgrading:** re-run the installer (`git pull && sudo bash deploy/install.sh`)
one last time. The config is left alone, and nobody has to log in again. From
this version on the dashboard can update itself, from its new Settings panel or
with `smartdns-dashboard update`.

- "Apply to both servers" now needs version 1.3.3 or newer on the other server,
  and says so if it is older.
- If you read the `/events` stream yourself: the event `error` is now called
  `trouble`, and there is a new one, `again`.
- If your `domains.txt` is a symlink, it stays one from now on.

### Added
- **A Settings panel.** Only an operator can change something there; the
  read-only account sees it. Every attempt goes into the audit log.
  - **Who may open the dashboard:** edit the list of addresses, or switch
    access from outside on and off. A change is on trial for 2 minutes: without
    a "Keep" the old settings come back by themselves, even if the dashboard
    restarts in between. Locking out your own address takes a typed
    confirmation.
  - **This server:** its name and addresses, where each comes from, and one
    button to detect them again. A server that looks like a copy can be accepted
    there.
  - **The other server:** its address and name, and a button that tests SSH.
  - **Updates:** what is new in each version since the installed one, and an
    update after a typed confirmation.
- **`smartdns-dashboard update [--check] [--version X]`** does the same on the
  command line, for many servers see `docs/FLEET.md`. Only published releases are
  installed, after a check of their checksum. The version before is kept, and
  comes back by itself if the new one does not answer.

### Fixed
- **Apply to both** is possible only while the other server can be reached and
  is new enough. "Servers differ" is checked again every 5 minutes, so it closes
  after a fix by hand.
- **Changing one line of `domains.txt` changes one line.** Windows line ends and
  bytes that are not UTF-8 stayed only by luck, and a symlink became a plain
  file.
- **The restart of a service may take longer than 2 minutes** without being
  reported as failed.
- **Port watch found nothing**, because it asked tcpdump for lines without the
  part it looks at. Its time limit now works on a quiet network too.
- **Names and types were mixed up with dnsdist 1.7 or newer**, whose console
  prints one more column.
- **Live feed:** rows that arrive during a pause or a lost connection are no
  longer missing. A problem with reading the logs is shown as that, and no
  longer as a lost connection. A browser tab that has stopped reading no longer
  takes up memory on the server.
- **Debug client:** the field is filled in again after a reload, and "proxied
  too" no longer disappears after a few seconds.
- **The event history shows the date**, not only the time.
- **On a phone** the bar with the menu button stays at the top.
- An occasional error 500 from the live feed.
- `deploy/nginx.conf.example` works with the nginx of Ubuntu 24.04 and
  Debian 12.

### Changed
- A release is published only if its tag is the version in the code.

## [1.3.3]

**Upgrading:** re-run the installer (`git pull && sudo bash deploy/install.sh`).
The config is left alone. Everyone has to log in again, once.

- If you use `[metrics]`, make sure that it has a token. Without one `/metrics`
  refuses every request.
- A `%` in `config.ini` is an ordinary character now. If you wrote `%%` to get
  one, write `%`.
- With a webhook or Telegram set up, alerts that could not be delivered are now
  really sent again.

### Security
Hardening of the session, login, probe, backup, metrics and dnsdist console
handling.

### Fixed
- **A failed webhook or Telegram alert was never sent again**, because the
  journal had accepted it. Each one is now tried again every minute while the
  condition is open, without sending it twice to the others.
- **A `%` or a repeated key in `config.ini` crashed every command** with a
  traceback. `%` is allowed now, the rest is an ordinary config error with its
  line number, and `reconfigure` always puts the old config back.
- **"Stale config" after an apply that was quick.** The start of a process is now
  known to a fraction of a second instead of a whole one.
- **An update script that could not be run**, or whose output was not UTF-8, left
  the new list in place with no rollback and no audit entry.
- **A failed restore of a backup is rolled back**, like any other change, and a
  restored file counts as changed for the stale check.
- **Long history queries no longer stop everything else**, the live feed
  included.
- **The "already covered" check** took longer and longer with a long allow-list.
- **Debug client:** every user has their own client, and dnsdist is no longer
  asked about it once the page is closed.
- **Two dashboards in one browser**, opened through two SSH tunnels, logged each
  other out.
- **An expired session** looked like a lost connection. The page now goes to the
  login.
- **A slow answer could replace a newer one** in Debug client, Traffic and the
  Overview, so one client's data could appear under another's address.

### Documentation
- Config examples no longer have a comment after a value: it became part of the
  value, and one of them switched alerts off.
- Corrected what the docs say about releases, tested Python versions,
  `--extract-only`, `doctor`, cloned servers and several API routes.

## [1.3.2]

**Upgrading:** re-run the installer (`git pull && sudo bash deploy/install.sh`).
The config is left alone. If the installer ends with a list of values that do not
fit this server, its config came along from another one: check the list, then run
`smartdns-dashboard reconfigure --name auto --public-ip auto --local-ip auto` and
restart the dashboard. Counting restarts starts with this version.

The installer now exits with an error when the dashboard does not come up, and
refuses options it does not know. A script that calls it may have relied on
either. Changes made to the systemd unit file are moved to the backup directory;
keep them in `systemctl edit smartdns-dashboard` instead.

### Fixed
- **The sidebar scrolled away** after the first screen on every long panel.
- **"dnsdist is not running, clients are failing right now" while it was
  serving.** systemd calls a unit "activating" until its `ExecStartPost` scripts
  have finished. Such a unit is now shown as "up, still starting" and raises no
  event.
- **"Apply to both servers" damaged the other server's allow-list**: it arrived
  empty or cut off. The other server now checks that it received the whole list
  before it replaces anything. It also refuses if the two files differ in
  comments or groups, which it used to overwrite, and this server's file is
  checked before the other one is written. If it fails, the message says which
  list the other server has.
- **Disabling a name that is in the list twice left it proxied.** Every copy is
  switched off now, for a group too. If a broader suffix still covers the name,
  the preview says so.
- **Lookup** takes only valid host names, and a read-only account can only ask
  the server's own resolver.
- **`doctor` called the dashboard's own port a fatal conflict** while it was
  running, after every healthy upgrade.
- **Installer:**
  - `--allow-ips` without `--expose` locked everyone out, the SSH tunnel
    included. Invalid networks are refused.
  - `--bind` with a VPN address made a config that could not start. It now needs
    `--allow-ips` and works. A config that does not load is never saved.
  - An unknown option, even `--help`, ran a full install.
  - It said "Installed." when the dashboard had not started.
  - A failed upgrade could break the dashboard that was still running: a config
    the new version cannot load now stops it before anything is replaced, files
    of the old version go last, and a virtualenv that cannot be rebuilt comes
    back.
  - `--force-config` keeps the old config as a `.bak` file and the port the
    dashboard already has.
  - Options that an existing config makes useless, and local changes to the
    systemd unit, are named at the end instead of being dropped silently.

### Added
- **Services are asked, not just looked up.** With every status poll dnsdist gets
  one small DNS query on its own address, and its console is asked once a minute,
  or at once when something is wrong. sniproxy is checked for a listening socket,
  without connecting. A process that runs but answers nothing is now a critical
  event, which systemd's state alone never showed. `[dnsdist] dns_check` changes
  the address or switches the query off.
- **A warning when a service keeps being restarted**: "dnsdist restarted 7 times
  in the last hour", with the times, from 3 an hour
  (`[alerts] restarts_per_hour`). The Overview shows each service's last start
  and its restarts in the last hour and day.
- **Log before the last stop**: up to 10 lines of the system journal from just
  before a service was last stopped, where whatever asked for it shows up. For
  operators only, and only read on request.
- **Config values copied from another server** are named, with the command that
  fixes them, by the installer, `doctor`, `check` and `status`: a `name`,
  `public_ip` or `local_ip` that does not fit this machine, and a `[peer] host`
  that is this machine. Nothing is changed by itself.
- **Remove duplicates** in the allow-list, through the same preview, typed
  confirmation, backup and restart as every change. The first line of a name
  stays; later ones are commented out, not deleted.

### Changed
- A commented-out copy of a name that is still listed no longer counts as
  switched off.
- `smartdns_service_healthy` in `/metrics` is 1 only for a service that also
  answers, where that can be checked.

## [1.3.1]

**Upgrading:** re-run the installer (`git pull && sudo bash deploy/install.sh`),
then run `smartdns-dashboard doctor`. The config is left alone. On a server that
was cloned from another one, also run
`smartdns-dashboard reconfigure --new-identity` once.

### Fixed
- **The wrong public IP on a cloned server.** The address was read from
  `dnsdist.conf` only, which on a clone can still name the original. With
  `public_ip = auto` the order is now `SMARTDNS_PUBLIC_IP` in `smartdns.env`,
  then `dnsdist.conf`, then the interfaces. Existing configs need no edit; the
  variable's name is `[server] public_ip_var`.
- An old address in a comment in `dnsdist.conf` was taken for the live one.
- **`No module named smartdns_dash`** outside `/opt/smartdns-dashboard`. The app
  is now installed into its virtualenv, without needing more from PyPI than the
  dependencies.

### Added
- **The `smartdns-dashboard` command**, linked in `/usr/local/bin`. All
  documented commands use it.
- A warning in `doctor` and the interface when `dnsdist.conf` sends clients to
  another address than `SMARTDNS_PUBLIC_IP`. `dnsdist.conf` is never changed.
- `doctor` lists every public address it found and where; `check` and the
  Overview name the source of the one in use.
- `SMARTDNS_BIND_IPS`, when set, gives this server's own addresses, including
  the default resolver of the Lookup panel.
- **`--new-identity`** for a cloned VM, in the installer and in `reconfigure`: a
  new session key and password, and the history deleted.
- A warning when the hostname or public IP is no longer the recorded one, which
  is what a clone looks like. `reconfigure --accept-identity` ends it on a
  server that was only renamed or moved.
- **`smartdns-dashboard status --json`**: version, health, address and clone
  warning in one line, for checking many servers. See `docs/FLEET.md`.
- `reconfigure --password-file`.

### Maintenance
- The release workflow uses `action-gh-release` v3 (Node 24).
- CI runs the real installer in a sandbox: over 1.3.0, fresh, and as a clone.

## [1.3.0]

**Upgrading:** re-run the installer, which also replaces the systemd unit. The
config is left alone, including its language.

### Added
- **A new interface.** A sidebar instead of a row of tabs, and an **Overview**
  as the first screen: what is failing, the state of every component, traffic,
  the latest connections and the busiest clients. A strip on every panel says
  whether the server is healthy, whether the proxy is working and what is
  failing, using the same rules as the alerts. If the browser loses the server
  the strip says "unknown" instead of staying green.
- Persian comes first: right-to-left layout, the Vazirmatn font (OFL, served
  from the dashboard itself), Persian digits in sentences. English stays one
  click away. Dark and light themes, now on the login page too, and a layout
  for phones.
- `GET /api/overview`: the same answers as JSON.
- `smartdns-dashboard demo` (or `make demo`): the real app against a simulated
  Smart DNS server. Needs no root, dnsdist or sniproxy. `--trouble` makes the
  proxy fail.
- `--expose PORT --allow-ips ...` in the installer and in `reconfigure`:
  outside access without a reverse proxy. Sets the port, HTTPS and the
  allow-list together, and refuses without an allow-list, for a range wider
  than a /8, for a DNS-stack or occupied port, and where `behind_proxy` is set.
  `reconfigure --expose off` undoes it.

### Changed
- The service runs at low priority (`Nice=10`, `CPUWeight=20`, `IOWeight=20`),
  so DNS and the proxy win when the server is busy.
- New installs start in Persian; `--language en` changes that.
- `reconfigure --allow-ips ""` is refused while the dashboard listens on all
  addresses without a proxy.
- In the Traffic tables only clients and destinations with an unusual share of
  failures are highlighted, not every row with one failure.

### Fixed
- **A restart stalled while a dashboard tab was open**, until systemd killed
  the process. The live feeds are now ended first; a change being applied still
  completes.
- **After an update a browser could run the old script against the new page.**
  Static files are now revalidated on every load and carry the version.
- The read-only account is shown every write button as disabled. Several looked
  usable, although the server always refused them.
- The home-screen app opened a page that does not exist, and its service worker
  never registered.
- The installer stops if systemd cannot reload the unit, instead of carrying on
  with the old limits.
- Examples and tests no longer contain real, routable addresses.

### Maintenance
- `actions/checkout` and `actions/setup-python` v7 (Node 24); Dependabot
  watches GitHub Actions as well as pip.

## [1.2.2]

### Fixed
- **CI had never run a single test.** `tests/test_features.py` imported
  helpers with `from tests.conftest import ...`, which fails at collection
  under plain `pytest` (the repo root is not on `sys.path`). Every CI run
  failed in about a second, before any test ran. Helpers are now fixtures.
- **Every apply from the dashboard failed on a real server.** The systemd
  unit sets `ProtectHome=read-only`, which makes `/root` read-only for the
  service - including `backup_dir` (`/root/smartdns-backups`). The backup step
  failed, so nothing was ever written. The unit now has
  `ReadWritePaths=-/root/smartdns-backups -/root/.ssh`, and the service logs a
  warning at startup if `backup_dir` is not writable. **Re-run the installer
  to replace the unit.**
- **The replay guard on the write path checked only the file's mtime.** Two
  writes inside one timestamp tick (or a tool that preserves mtime) looked
  unchanged. A plan now also pins the file's SHA-256.
- `install.py --yes` with no password no longer hangs on a prompt nobody will
  answer; it fails immediately and says what to pass.
- The Traffic window offers 14 days, matching the default retention.
- Removed a stray parameter on `/api/triage` and dead code in
  `/api/domains/apply`.

### Added
- `smartdns-dashboard report [--days N] [--all]`: games/vendors, hostnames,
  allow-list entries, `@group` totals and unmatched hostnames from the
  history. Read-only.
- `install.py --password-file F` and `--viewer-password-file F`, so a
  password stays out of shell history and the process list.
- `tools/build_installer.py --out PATH`.

### Changed
- **CI is one job of about a minute** on Python 3.10 with the exact versions
  in `requirements.txt`: lint, plain `pytest`, frontend checks, shell
  installer checks. No matrix, no coverage. Installer integrity checks moved
  into the test suite (`tests/test_installer.py`).
- **The test suite cannot reach the network.** `conftest.py` blocks
  non-loopback sockets and DNS lookups and stubs `dig`; passwords are hashed
  once per session; the failed-login delay is zero in tests. Misleading or
  tautological tests were rewritten - the IP allow-list is now tested from an
  allowed address, not just a refused one.
- Dependabot: pip only, monthly, one grouped PR.

## [1.2.1]

### Fixed
- **`deploy/install.sh` still carried a hard-coded table of the original two
  servers**, and none of the installer fixes from 1.1.0 onward: it trusted a
  half-built virtualenv, missed the Ubuntu `ensurepip` split, wrote a fixed
  port without checking it against the DNS stack, and skipped `doctor`. It is
  now a thin wrapper that builds `install.py` from the checkout and runs it, so
  the git and single-file installs share one implementation and cannot drift
  apart again. It takes the same flags.

### Added
- **Runs on any systemd distribution, not just Debian/Ubuntu.** The installer
  detects apt, dnf, yum, zypper or pacman for the venv package and gives the
  right command for each when it cannot install it itself.
- **Picks the newest Python 3.10+ on `PATH`** automatically, so on
  distributions whose default `python3` is older (Debian 11, Ubuntu 20.04,
  RHEL 9) you install one package alongside and re-run.
- A supported-platforms table in `docs/DEPLOYMENT.md`.

## [1.2.0]

### Added
- **"Is it safe to proxy?" probe.** For a candidate domain, tested from the
  server: does a TLS handshake complete with that name as the SNI on 443, does
  HTTP answer with a Host header on 80, is it reachable directly, and are
  8080/8085/8013 open (the Tencent GCloud downloader signature). Turns the one
  decision the tool leaves to a human from a guess into a judgement with
  evidence. It never adds anything.
- **Apply to both servers in one action.** The peer is written first: if it
  fails, this server is left untouched and the pair stays matched rather than
  drifting. Refused outright when the two lists already differ, so a mirrored
  write cannot silently overwrite someone else's change. The peer does its own
  backup and its own rollback.
- **Domain groups / per-game profiles.** A group is a `# @group name` comment
  inside `domains.txt`, so the file stays the single source of truth. Switching
  a group off comments out every member through the same guarded flow as a
  single domain - the fast way back out when a whole game got worse after a
  change. Round-trips without losing inline comments.
- **`enable` action**, the inverse of `disable`, so a change made in a hurry
  during an outage can be undone in a hurry too.
- **Persistent diagnostic history** (SQLite): events, audit trail, domain
  first-seen registry, and time-bucketed traffic totals. Explicitly **not an
  accounting source** - rows are keyed by IP address and addresses change
  hands, which is stated in the module, in the config, in the API payloads and
  in the UI. Retention is deliberately short for the same reason.
- **Bandwidth and top-talkers charts**, drawn as inline SVG. No chart library:
  the CSP allows no external origins and the box may have no outbound HTTP.
- **Events and alert rules** with a badge in the header: service down, stale
  config, unreachable dnsdist console, a spike in origin-NONE/no-SNI failures,
  peer divergence, unreadable allow-list. A condition that stays true is one
  event with a duration, not one row per poll, and events close themselves when
  the condition clears. Notifiers are pluggable and in-app only by default;
  webhook and Telegram transports are written and disabled.
- **Audit log on disk.** Every attempt to change something, successful or not -
  a refusal is recorded too, because who tried to add a bare root and was
  stopped is as interesting as what went through.
- **Read-only role.** A second credential that can see everything and change
  nothing. The role travels inside the signed session token, and the
  restriction is enforced server-side rather than by hiding buttons.
- **Prometheus endpoint** at `/metrics`, off by default, token-protected.
  Aggregate series only: no per-client byte counters, because Prometheus keeps
  data far longer than the retention window and that would be an accounting
  record by the back door.
- **Client triage page** at `/triage`, off by default. Reports only what the
  dashboard has observed about the caller's own address. It cannot read the
  MikroTik's `Permited` list, so when DNS clearly works and no proxy connection
  arrives it says that *points at* the Permited list rather than claiming it as
  fact.
- **Mobile layout and PWA**: stacked panels, touch-sized controls, 16px inputs
  so iOS does not zoom, a manifest and an icon, and a service worker that
  caches the shell only - never an API response, because a stale "sniproxy is
  running" is a lie rather than a convenience.

### Fixed
- The disable marker used `:` as its delimiter, which is ambiguous because the
  timestamp and the reason both contain colons - re-enabling could recover the
  wrong text. Now `|`, with a fallback that still parses markers written by the
  previous version.
- The `[services] restart` list could not be set to empty; an empty value fell
  back to the default. `restart = none` is now respected, for a deployment that
  manages restarts elsewhere.

## [1.1.0]

### Added
- **Port safety.** `doctor` reports what is listening, whether the chosen port
  is free and bindable, path and tool availability, and whether the DNS
  machinery still owns its ports. Ports belonging to the DNS/proxy stack
  (53, 80, 443, 5199, 8083, 9100, 22, ...) are refused at config load and again
  before the server starts; `pick_free_port()` suggests a safe alternative and
  the installer uses it rather than writing a config that cannot start.
- **Persian interface** with an EN/فا switch in the header, RTL layout, and a
  Persian font stack. Server-generated text (guard warnings, lookup verdicts,
  staleness messages) ships in both languages, so switching is instant.
- **Light/dark theme** toggle, both remembered per browser.
- **Standalone exposure without a reverse proxy**: `allow_ips` (addresses or
  CIDRs, enforced before authentication) and `make-cert` for a self-signed
  TLS pair with sensible SANs.
- **Reverse-proxy support**: `behind_proxy`, `forwarded_allow_ips`, and
  `root_path` for serving under a sub-path. The login rate limiter sees real
  client addresses instead of the proxy's, and only trusts `X-Forwarded-For`
  from an allowed proxy.
- **`reconfigure`** command to re-point an install after cloning a VM or
  changing an address, with a config backup and automatic rollback if the
  result does not validate.
- **`disable`** action on the allow-list: comments an entry out, regenerates
  and restarts. The fast recovery path when an addition breaks something.
- Standard repository layout: `src/` package, `pyproject.toml` with a console
  script, pytest suite, ruff config, GitHub Actions CI, MIT licence.

### Changed
- **Nothing is hard-coded to a particular server.** `name`, `local_ip` and
  `public_ip` all accept `auto`. The spoof target is read out of the generated
  dnsdist config, which is the authoritative source, so a clone at a new
  address needs no edit.
- The single-file `install.py` no longer contains a table of known servers; it
  detects, prompts, or takes flags, and runs `doctor` before finishing.

### Fixed
- **Log rotation with `copytruncate` and identical size.** Inode and size both
  look unchanged in that case, so the tailer silently stalled. It now also
  compares the common prefix of the file head — appends never rewrite existing
  bytes, a replacement does.
- Partial trailing lines are no longer counted as unparsable.
- A typo in the apply confirmation no longer burns the plan token.
- A virtualenv left half-built by an interrupted install is detected and
  rebuilt instead of being trusted because its directory exists.
- `python3 -m venv` failures are diagnosed properly: the usual Ubuntu
  `ensurepip` complaint goes to stdout, which was not being surfaced.
- The comment typed in the add-domain form now reaches the file; the applied
  content is byte-for-byte what the diff preview showed.

## [1.0.0]

Initial release: live proxy feed over SSE, unproxied-domains panel from the
dnsdist ring buffer, combined per-client debugging view, domain lookup with
suffix explanation, two-server diff, config staleness detection, guarded
add-domain with backups, backup browser, and the tcpdump port watcher.
