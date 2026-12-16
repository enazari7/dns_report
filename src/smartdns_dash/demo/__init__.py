"""A local demo: the real app, fed by a pretend Smart DNS server.

Nothing in the app knows this package exists. The demo changes only what the
app reads from the outside:

* `runner.py`  builds a throwaway deployment on disk and starts the normal
  `run` command against it;
* `world.py`   simulates clients, and writes the sniproxy access log and the
  dnsdist query ring;
* `stubs.py`   stands in for the external programs the app runs (`dnsdist`,
  `systemctl`, `dig`, `journalctl`), found through PATH.

So a bug seen in the demo is a bug in the app, and a new app feature shows up
in the demo without touching it.

Addresses are documentation ranges (RFC 5737) and 10.x clients. The hostnames
are real game services because the report groups traffic by vendor; the demo
only ever writes them to a log file and never contacts them.
"""
