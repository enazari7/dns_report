"""The per-address activity log (since 1.7.0): which address asked for which
name, and which connections it made through the proxy, and when.

Off by default; switched on by root from the command line
(`smartdns-dashboard activity on`). Only the `logs` account sees it, and
every search and export is in the audit log.

An address is not a person: addresses change hands. What is in here says
what an address did, at a time.

    capture    our DNS answers, read off the network interface
    store      the files: one per day, hot (SQLite) then archived (gzip)
    collector  the child process that writes them
    search     searching them, as jobs that can be cancelled
"""
