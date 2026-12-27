"""User names next to IP addresses (1.13.0): who had an address, and when.

Another system, the one that manages the users, says it over a read-only API.

    adapter   the one module that knows that API: its addresses, parameters,
              field names and pages. The rest knows rows of address, user
              name, start and end.
    table     what was fetched, in a file of its own, and who had an address
              at a time
    source    where it is fetched from (systems.json), fetching it, and how
              that goes

Nothing is asked for while a page is shown: a name comes from the table, or
there is none. A name is shown only where exactly one user is known for that
time. Names are never written into the activity log or any other file.
"""
