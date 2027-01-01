"""The page that the Logs place opens with (1.20.1): what today's file holds is
counted once, and each look adds what is new since the one before."""

from __future__ import annotations

import contextlib
import os
import random
import shutil
import sqlite3
from collections import Counter, defaultdict

import pytest

from smartdns_dash import names_api
from smartdns_dash.activity import overview, today, views
from smartdns_dash.activity import store as log
from smartdns_dash.ipnames import table

HOUR, DAY = 3600, 86400
T0 = 1_790_000_000 // DAY * DAY
IPS = [f"198.51.100.{i}" for i in range(1, 15)]
NAMES = ["", *(f"n{i}.example.com" for i in range(9))]


class Log:
    """A log that is being written, and the page that looks at it."""

    def __init__(self, cfg, names, clock):
        self.base, self.names, self.clock = cfg.activity_dir, names, clock
        self.w = log.Writer(self.base)
        self.page = overview.Now(cfg)
        self.whom = names_api.whom_known(names)

    def rows(self, *rows, seconds=0.0):
        for t, ip, name, kind in rows:
            if kind == "dns":
                self.w.add_dns(t, ip, name or "x.example.com", 1, 0, True)
            else:
                self.w.add_conn(t, ip, name, 1, 1, seconds, 0, True)
        self.w.flush()

    def look(self, top=None):
        out, by = self.page.read_all(self.whom, self.clock.now, top)
        assert out["warnings"] == []
        return (dict(map(tuple, out["ips"])), dict(map(tuple, out["names"])),
                shares(by)) if top is None else (out, by)

    def truth(self):
        """From each row, one at a time, with nothing kept."""
        day = log.day_of(self.clock.now)
        first = log._utc_midnight(day)
        hd = log.HotDay(log.hot_path(self.base, day), day)
        ips, names, by = Counter(), Counter(), defaultdict(Counter)
        try:
            with self.whom(first - 2 * DAY, self.clock.now) as key:
                for r in hd.rows(log.Query(first - 2 * DAY, first + DAY)):
                    if r["name"]:
                        n = r.get("count", 1)
                        ips[r["ip"]] += n
                        names[r["name"]] += n
                        by[key(r["ip"], *views.row_times(r))][r["ip"]] += n
        finally:
            hd.close()
        return dict(ips), dict(names), {k: dict(v) for k, v in by.items()}


def shares(by):
    return {who: {ip: n for ip, (n,) in of.items()}
            for who, of in by.by.items()} if by else {}


@pytest.fixture
def written(site, monkeypatch):
    class Clock:
        now = T0
    monkeypatch.setattr(names_api.time, "time", lambda: Clock.now)
    made = []

    def make():
        made.append(Log(site.cfg, site.names, Clock))
        return made[-1]
    site.now = T0 + 2 * DAY         # the names are fresh all the time
    yield make
    for x in made:
        x.w.close()


@pytest.mark.parametrize("seed", range(6))
def test_what_is_added_up_is_what_the_rows_say(written, site, seed):
    """Hours that are merged, rows for an hour long over, connections that
    began hours or a day ago, and users that are heard of late: after each
    look the numbers are those of all rows, read anew."""
    rng = random.Random(seed)
    had = defaultdict(list)
    for ip in IPS[:10]:
        t, k = T0 - DAY, 0
        while t < T0 + DAY:
            end = t + rng.randrange(HOUR, 14 * HOUR)
            had[ip].append((t, end, f"user-{(k + len(had)) % 5}"))
            t, k = end + rng.choice((0, 1, 40, 3000)), k + 1
    for ip in IPS[:6]:
        for a, b, user in had.pop(ip):
            site.had(ip, user, a, b)
    it = written()
    it.clock.now = T0 + rng.randrange(1, 5) * HOUR
    open_ = 0
    for step in range(60):
        now = it.clock.now
        for _ in range(rng.randrange(1, 4)):
            old = rng.random() < .08
            at = T0 + rng.randrange(now - T0) if old else \
                max(T0, now - rng.randrange(400))
            it.rows(*[(max(T0, at - rng.randrange(60)), rng.choice(IPS),
                       rng.choice(NAMES), rng.choice(("dns", "conn")))
                      for _ in range(rng.randrange(1, 25))],
                    seconds=rng.choice((0.0, 3.5, 700.0, 9000.0, 1e5)))
        if rng.random() < .5:
            it.w.compact((now - 300) // HOUR)
        if had and rng.random() < .15:  # only now it is known whose it was
            ip, rows = had.popitem()
            for a, b, user in rows:
                site.had(ip, user, a, b)
        if rng.random() < .8:
            assert it.look() == it.truth(), step
            open_ = max(open_, len(it.page.counted._open))
        it.clock.now += rng.choice((60, 60, 60, 900, 2400))
    assert open_ >= 5 and it.clock.now < T0 + DAY


def test_a_look_reads_what_is_new_and_not_the_day(written, site, monkeypatch):
    """One very busy address that changes hands: what a look costs is what
    came since the last one, in the evening as in the morning."""
    ip, other = IPS[0], IPS[1]
    site.had(ip, "ali", T0 - DAY, T0 + HOUR)
    site.had(ip, "sara", T0 + HOUR)
    it, read, real = written(), [], today._read

    def count(*a):
        got = real(*a)
        read.append(got[0])
        return got
    monkeypatch.setattr(today, "_read", count)
    monkeypatch.setattr(log.HotDay, "rows", None)   # nor the old way
    cost = {}
    for h in range(20):
        it.rows(*[(T0 + h * HOUR + i % HOUR, ip, NAMES[1 + i % 9], "conn")
                  for i in range(1500)])
        it.w.compact(T0 // HOUR + h)
        it.clock.now = T0 + h * HOUR + 3000
        it.look(8)
        read.clear()
        for _ in range(3):
            it.clock.now += 60
            it.rows(*[(it.clock.now - 9, x, NAMES[2], "conn")
                      for x in (ip, ip, other)])
            out, by = it.look(8)
        cost[h] = sum(read)
    assert set(cost.values()) == {9}        # 3 looks, 3 rows each
    assert out["ips"] == [{"ip": ip, "n": 20 * 1506}, {"ip": other, "n": 60}]
    assert shares(by) == {("user", "ali"): {ip: 1506},
                          ("user", "sara"): {ip: 19 * 1506},
                          ("ip", other): {other: 60}}
    # Nothing new: nothing is read, and the same is said.
    read.clear()
    assert shares(it.look(8)[1]) == shares(by) and read == []


def test_a_long_connection_counts_from_when_it_began(written, site):
    """What is kept by the half hour is when they ended. The address had been
    somebody else's when it began."""
    ip = IPS[0]
    site.had(ip, "ali", T0 - DAY, T0 + 14 * HOUR)
    site.had(ip, "sara", T0 + 14 * HOUR)
    it = written()
    it.clock.now = T0 + 15 * HOUR
    it.rows((T0 + 15 * HOUR, ip, NAMES[1], "conn"), seconds=7200.0)
    want = {("user", "ali"): {ip: 1}}
    assert it.look()[2] == want == it.truth()[2]
    # The same when it comes while the page is open, and from the day before.
    it.rows((T0 + 15 * HOUR, IPS[1], NAMES[1], "conn"), seconds=16.0 * HOUR)
    site.had(IPS[1], "omid", T0 - DAY, T0)
    site.had(IPS[1], "sara", T0)
    assert it.look()[2] == {**want, ("user", "omid"): {IPS[1]: 1}
                            } == it.truth()[2]


def test_another_file_or_day_is_counted_anew(written, site):
    it = written()
    it.clock.now = T0 + HOUR
    it.rows(*[(T0 + 60, IPS[0], NAMES[1], "dns")] * 3)
    assert it.look()[0] == {IPS[0]: 3}
    # Set aside as damaged, and begun again, with as many rows.
    it.w.close()
    path = log.hot_path(it.base, log.day_of(T0))
    for end in ("", "-wal", "-shm"):
        if os.path.exists(path + end):
            shutil.move(path + end, path + ".aside" + end)
    it.w = log.Writer(it.base)
    it.rows(*[(T0 + 60, IPS[1], NAMES[2], "dns")] * 3)
    assert it.look()[:2] == ({IPS[1]: 3}, {NAMES[2]: 3})
    it.clock.now = T0 + DAY + HOUR
    assert it.look()[:2] == ({}, {})
    it.rows((T0 + DAY + 60, IPS[2], NAMES[3], "conn"))
    assert it.look()[:2] == ({IPS[2]: 1}, {NAMES[3]: 1})


def test_a_look_that_broke_off_leaves_nothing_half_counted(written, site,
                                                           monkeypatch):
    it = written()
    it.clock.now = T0 + HOUR
    it.rows((T0 + 60, IPS[0], NAMES[1], "dns"))
    it.look()
    it.rows(*[(T0 + 90 + i, IPS[i], NAMES[1], "dns") for i in range(5)])
    real, left = today._read, [3]

    def breaks(*a):
        left[0] -= 1
        if left[0] == 0:
            raise sqlite3.DatabaseError("damaged")
        return real(*a)
    monkeypatch.setattr(today, "_read", breaks)
    out, _ = it.page.read_all(it.whom, it.clock.now, None)
    assert len(out["warnings"]) == 1
    assert it.look() == it.truth()


def test_what_nobody_asks_for_goes_out_of_memory(written, monkeypatch):
    it = written()
    it.clock.now = T0 + HOUR
    it.rows((T0 + 60, IPS[0], NAMES[1], "dns"))
    it.look()
    kept = it.page.counted
    assert kept._ips and kept._timer.daemon
    kept._timer.cancel()
    kept._tick()
    assert kept._ips                        # somebody did, just now
    kept._timer.cancel()
    monkeypatch.setattr(today, "KEPT_S", 0)
    kept._tick()
    assert not kept._ips and not kept._names and kept._timer is None
    assert it.look() == it.truth()
    kept._timer.cancel()


def test_the_page_of_both_servers_asks_the_same_counts(as_role):
    """One of them for the process, not one for every question."""
    state = as_role("operator").app.state.dash
    assert isinstance(state.logs_now, overview.Now)
    assert isinstance(state.logs_now.counted, today.Today)


def test_what_is_known_of_an_address_says_when_to_judge_again(site):
    ip = IPS[0]
    site.had(ip, "ali", T0 - DAY, T0)
    whom = names_api.whom_known(site.names)

    @contextlib.contextmanager
    def asked():
        with whom(T0 - DAY, T0) as key:
            yield key
    with asked() as key:
        was = key.known(ip), key.known(IPS[1])
    with asked() as key:
        assert was == (key.known(ip), key.known(IPS[1]))
    site.had(ip, "sara", T0 - 60, None)
    with asked() as key:
        assert key.known(ip) != was[0] and key.known(IPS[1]) == was[1]
    assert was[0][0] in (table.FOR_EVER, site.names.certain_to())
