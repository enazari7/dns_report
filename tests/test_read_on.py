"""After a restart the proxy's logs are read on from where they stopped, by
the recorder of the activity log and by the dashboard's own history: every
connection once, none lost and none twice, whenever the process was killed.

The processes here are real ones: the recorder's and the dashboard's own code
in a child of its own, killed with SIGKILL. Only the network capture is a
stand-in."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import os
import pathlib
import random
import select
import shutil
import signal
import sqlite3
import time
from collections import Counter

import pytest

from smartdns_dash import settings
from smartdns_dash.activity import collector as coll
from smartdns_dash.activity import interfaces, search, store, views
from smartdns_dash.sources import sniproxy_log as slog
from smartdns_dash.state import AppState
from smartdns_dash.store import Store

DAY = 86400
# A quarter of an hour before a UTC midnight to come: what is written goes into
# two day files.
T0 = (int(time.time()) // DAY + 2) * DAY - 900
CLIENTS = ("198.51.100.20", "198.51.100.21", "2001:db8::7")


class NoPackets:
    """Stands in for the network capture."""
    def __init__(self, ours, names=("eth-test",)):
        self.interfaces, self.packets = list(names), 0

    def read(self, sink, wait_ms=500):
        time.sleep(0.005)
        return 0

    def close(self):
        pass


def here(cfg):
    return interfaces.Choice(["eth-test"], interfaces.FROM_SOCKETS,
                             ["192.0.2.10"])


@pytest.fixture
def cfg(deployment, tmp_path):
    p = pathlib.Path(deployment.config)
    text = p.read_text()
    # From 85 % on it records nothing: that is about the disk of whoever runs
    # this, and not about the tests.
    for s, k, v in (("activity", "dir", str(tmp_path / "activity")),
                    ("activity", "max_disk_percent", "99"),
                    ("history", "path", str(tmp_path / "history.db"))):
        text = settings.set_ini(text, s, k, v)
    p.write_text(text)
    pathlib.Path(deployment.https_log).write_text("")
    from smartdns_dash.config import load
    return load(str(p))


class Proxy:
    """Writes the access logs as sniproxy does, every connection to a name of
    its own, and knows which there were."""

    def __init__(self, cfg, t=T0):
        self.paths = {"https": cfg.https_log, "http": cfg.http_log}
        self.t, self.names = float(t), []

    def line(self, seconds=1.0, name=None):
        n = len(self.names)
        name = name or f"c{n:06d}.example.com"
        self.names.append(name)
        self.t += seconds
        at = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.t))
        ip = CLIENTS[n % 3]
        client = f"[{ip}]" if ":" in ip else ip
        return (f"{at} {client}:{40000 + n % 20000} -> 192.0.2.46:443 -> "
                f"203.0.113.156:443 [{name}] 1000/1000 bytes tx 10/10 bytes "
                "rx 0.700 seconds\n")

    def log(self, n=1, seconds=1.0, to=None):
        for _ in range(n):
            path = self.paths["http" if len(self.names) % 5 == 4 else "https"]
            with open(to or path, "a") as fh:
                fh.write(self.line(seconds))


def in_the_logs(cfg) -> Counter:
    return Counter(
        line.split("[")[-1].split("]")[0]
        for p in (cfg.https_log, cfg.http_log)
        for line in pathlib.Path(p).read_text().splitlines())


def recorded(cfg) -> Counter:
    """How often each connection is in the activity log."""
    base = cfg.activity_dir
    got = search.rows(base, store.Query(T0 - 40 * DAY, T0 + 40 * DAY))
    return Counter(r["name"] for r in got if r["kind"] == "conn")


def counted(cfg) -> tuple[int, int, int, Counter]:
    """The connections in Traffic, by address and by name, and the names."""
    db = sqlite3.connect(cfg.history_path)
    try:
        by_ip, = db.execute("SELECT sum(conns) FROM traffic").fetchone()
        down, = db.execute("SELECT sum(from_origin) FROM traffic").fetchone()
        names = Counter(dict(db.execute(
            "SELECT sni, sum(conns) FROM sni_traffic GROUP BY sni")))
        seen, = db.execute(
            "SELECT count(*) FROM domain_registry WHERE times_seen = 1 AND "
            "was_proxied = 1").fetchone()
        return by_ip or 0, down or 0, seen, names
    finally:
        db.close()


def each_once(proxy) -> Counter:
    return Counter(proxy.names)


def recorder(cfg, t=None) -> coll.Collector:
    return coll.Collector(cfg, capture=NoPackets, where=here,
                          clock=(lambda: t) if t else time.time)


def record(cfg, t=T0 + 3600, more=None) -> coll.Collector:
    """A recorder from its start to an orderly end, without its threads."""
    c = recorder(cfg, t)
    c.write_status()
    if more:
        more()
    c.read_log()
    while c.tail.behind:
        assert c._step_back()
    c.minute()
    c.writer.close()
    return c


def dashboard(cfg, more=None) -> AppState:
    """The same for the dashboard's own counting."""
    st = AppState(cfg)
    st.store.begin_run()
    st.resume_logs()
    if more:
        more()
    st._count_logs(st.tailer.read_new())
    while st.tailer.behind:
        st._read_logs_back(5)
    st.store.end_run()
    st.store.close()
    return st


def all_counted(cfg, proxy) -> None:
    n = len(proxy.names)
    assert counted(cfg) == (n, 1000 * n, n, each_once(proxy))


# --------------------------------------------------------------------------
# killed at every step
# --------------------------------------------------------------------------

def killed_at(step: int, work) -> bool:
    """`work` in a child process, killed before (and so after the one before)
    its step number `step`: each transaction's begin and end and some of the
    statements in it, each file put in place or written through to the disk.
    False: it had no so many steps."""
    pid = os.fork()
    if pid == 0:
        left = [step]

        def at(*_a):
            if left[0] == 0:
                os.kill(os.getpid(), signal.SIGKILL)
            left[0] -= 1
        for name in ("replace", "fsync"):
            real = getattr(os, name)

            def wrapped(*a, _real=real):
                at()
                _real(*a)
                at()
            setattr(os, name, wrapped)
        connect = sqlite3.connect
        many = [0]

        def statement(sql):
            many[0] += 1
            if sql.startswith(("BEGIN", "COMMIT")) or many[0] % 97 == 0:
                at()

        def traced(*a, **kw):
            db = connect(*a, **kw)
            db.set_trace_callback(statement)
            return db
        sqlite3.connect = traced
        try:
            work()
        except BaseException:  # noqa: BLE001 - the parent asks for the code
            import traceback
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    assert os.WIFSIGNALED(status) or os.WEXITSTATUS(status) == 0
    return os.WIFSIGNALED(status)


def every_step(tmp_path, cfg, work, check) -> int:
    """The same start, killed at each of its steps in turn; what is on the
    disk is put back before each."""
    keep = tmp_path / "kept"
    folders = [pathlib.Path(cfg.activity_dir),
               pathlib.Path(cfg.https_log).parent]
    files = [pathlib.Path(cfg.history_path + end)
             for end in ("", "-wal", "-shm")]

    def copy(back: bool) -> None:
        for i, p in enumerate(folders + files):
            a, b = (keep / str(i), p) if back else (p, keep / str(i))
            if b.is_dir():
                shutil.rmtree(b)
            elif b.exists():
                b.unlink()
            if a.is_dir():
                shutil.copytree(a, b)
            elif a.exists():
                shutil.copy2(a, b)
    keep.mkdir()
    copy(False)
    step = 0
    while True:
        killed = killed_at(step, work)
        check(step)
        if not killed:
            return step
        copy(True)
        step += 1


def test_a_recorder_killed_at_any_step_loses_and_doubles_nothing(cfg,
                                                                 tmp_path):
    proxy = Proxy(cfg)
    record(cfg)                             # it knows where the logs end
    proxy.log(60)
    record(cfg)
    proxy.log(1400)                         # while none ran, over midnight
    late = Proxy(cfg)
    late.names, late.t = list(proxy.names), proxy.t

    def work():
        c = recorder(cfg, proxy.t)
        c.write_status()
        c.writer.max_pending = 10_000
        late.log(20)
        c.read_log()
        while c.tail.behind:
            c.tail.read_back = lambda limit=0, read=type(
                c.tail).read_back, tail=c.tail: read(tail, 40_000)
            c._step_back()
            c.minute()
        late.log(20)
        c.read_log()
        c.minute()
        c.writer.close()

    def check(step):
        # What the child had logged when it was killed is on the disk.
        logged = in_the_logs(cfg)
        c = record(cfg, proxy.t)
        got = recorded(cfg)
        assert got == logged, step
        assert max(got.values()) == 1 and len(got) >= 1460
        assert c.writer.late == c.writer.unwritten == c.writer.dropped == 0
    steps = every_step(tmp_path, cfg, work, check)
    assert steps > 60


def test_a_dashboard_killed_at_any_step_counts_every_connection_once(
        cfg, tmp_path):
    proxy = Proxy(cfg)
    dashboard(cfg)
    proxy.log(60)
    dashboard(cfg)
    proxy.log(900)                          # while it was off
    late = Proxy(cfg)
    late.names, late.t = list(proxy.names), proxy.t

    def work():
        st = AppState(cfg)
        st.store.begin_run()
        st.resume_logs()
        for _ in range(3):
            late.log(20)
            st._count_logs(st.tailer.read_new())
            st._count_logs(st.tailer.read_back(40_000), old=True)
        while st.tailer.behind:
            st._read_logs_back(5)
        st.store.end_run()
        st.store.close()

    def check(step):
        logged = in_the_logs(cfg)
        dashboard(cfg)
        n = sum(logged.values())
        assert n >= 960
        assert counted(cfg) == (n, 1000 * n, n, logged), step
    assert every_step(tmp_path, cfg, work, check) > 20


def test_reading_back_goes_on_beside_the_minutes(cfg, monkeypatch):
    """Pieces so slow that a minute's work always comes before the next."""
    monkeypatch.setattr(coll, "FLUSH_S", 0.05)
    c = recorder(cfg)
    pieces = []

    def piece():
        time.sleep(0.05)                        # and so 0.2 s of rest
        pieces.append(time.monotonic())
        return True
    c._step_back = piece
    end = time.monotonic() + 20
    c.run(until=lambda: len(pieces) > 3 or time.monotonic() > end)
    assert len(pieces) > 3


def test_killed_again_and_again_while_the_logs_turn(cfg):
    """Recorder and dashboard as they run, with their threads and tasks,
    killed at any moment, some of the time not running at all, while the
    proxy goes on and its logs are renamed and truncated.

    logrotate keeps three files here, so what nobody read for four turns is
    gone for good. Two rounds of three are therefore killed only some time
    after both have read all there was, however long a busy machine takes to
    start them; the third wherever they are, start-up included."""
    rnd = random.Random(7)
    now = time.time()
    proxy = Proxy(cfg, now)

    def telling(write, tail, ready):
        """`write`, and a byte into `ready` once it kept all there was."""
        def f(*a, **kw):
            got = write(*a, **kw)
            if not tail().behind:
                os.write(ready, b"1")
            return got
        return f

    def record_on(ready):
        coll.FLUSH_S = 0.1
        coll.HOUSEKEEPING_S = 0.3
        # Not behind everything else a busy machine does, nor resting much.
        search.low_priority = lambda: None
        coll.BACK_SHARE = 0.8
        c = recorder(cfg)
        c.writer.flush = telling(c.writer.flush, lambda: c.tail, ready)
        c.run()

    def count_on(ready):
        async def go():
            cfg.log_ms = 200
            st = AppState(cfg)
            st.store.begin_run()
            st.resume_logs()
            st.store.add_traffic = telling(st.store.add_traffic,
                                           lambda: st.tailer, ready)
            await st._poll_logs()
        asyncio.run(go())

    def start(work) -> tuple[int, int]:
        r, w = os.pipe()
        os.set_blocking(w, False)               # nobody reads it all
        pid = os.fork()
        if pid == 0:
            with contextlib.suppress(BaseException):
                work(w)
            os._exit(1)
        os.close(w)
        return pid, r

    def turn(n):
        """logrotate, both ways, the second file of it not compressed yet."""
        for path in proxy.paths.values():
            for i in (2, 1):
                if os.path.exists(f"{path}.{i}"):
                    os.replace(f"{path}.{i}", f"{path}.{i + 1}")
            if n % 2:
                os.rename(path, path + ".1")
                proxy.log(2, 0, to=path + ".1")     # before it reopens
                open(path, "w").close()
            else:
                shutil.copyfile(path, path + ".1")
                os.truncate(path, 0)
    record(cfg, now)
    dashboard(cfg)
    for n in range(12):
        pids = dict(start(w) for w in (record_on, count_on))
        wait = set(pids.values()) if n % 3 else set()
        limit = time.monotonic() + 120
        while wait:
            wait -= set(select.select(wait, [], [], 0.1)[0])
            proxy.log(1, 0.3)
            assert time.monotonic() < limit, "they do not begin to read"
        end = time.monotonic() + 0.35 + rnd.random() * 0.4
        turned = False
        while time.monotonic() < end:
            proxy.log(rnd.randrange(30), 0.3)
            if n % 3 == 1 and not turned and rnd.random() < 0.2:
                turn(n)
                turned = True
            time.sleep(rnd.random() * 0.05)
        for pid, r in pids.items():
            os.kill(pid, signal.SIGKILL)
            _, status = os.waitpid(pid, 0)
            os.close(r)
            assert os.WIFSIGNALED(status)       # it was still running
        proxy.log(rnd.randrange(200), 0.3)
        if n % 3 == 2:
            turn(n)
            proxy.log(rnd.randrange(1, 50), 0.3)
    c = record(cfg, now + 60)
    dashboard(cfg)
    base = cfg.activity_dir
    got = Counter(r["name"] for r in search.rows(base, store.Query(
        int(now) - DAY, int(now) + DAY)) if r["kind"] == "conn")
    assert got == each_once(proxy) and len(proxy.names) > 400
    assert c.left == []
    all_counted(cfg, proxy)
    # And so says a complaint, about any address.
    for ip in CLIENTS:
        at = int(proxy.t) - 300
        res = views.complaint(base, ip, at, 1800)
        want = [n for i, n in enumerate(proxy.names) if CLIENTS[i % 3] == ip]
        assert res["totals"]["conn"] == len(want)
        assert Counter(r["name"] for r in res["rows"]) == Counter(want)


# --------------------------------------------------------------------------
# what logrotate, and people, do to the files meanwhile
# --------------------------------------------------------------------------

def renamed(path):
    os.rename(path, path + ".1")
    open(path, "w").close()


def truncated(path):
    shutil.copyfile(path, path + ".1")
    os.truncate(path, 0)


def dated(path):
    os.rename(path, path + "-20261130")
    open(path, "w").close()


@pytest.mark.parametrize("turn", [renamed, truncated, dated])
@pytest.mark.parametrize("on", [True, False])
def test_the_rest_of_a_turned_log_is_read(cfg, turn, on):
    """`on`: the logs turn while both run; else while they do not."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(20)

    def go():
        for p in proxy.paths.values():
            turn(p)
        proxy.log(7)
    if on:
        c = recorder(cfg, T0 + 3600)
        st = AppState(cfg)
        st.resume_logs()
        c.read_log()
        st._count_logs(st.tailer.read_new())
        proxy.log(10)                       # not read before it turns
        go()
        c.read_log()
        st._count_logs(st.tailer.read_new())
        c.minute()
        # Killed here: nothing is closed, and nothing more is written.
        st.store.close()
    else:
        record(cfg)
        dashboard(cfg)
        proxy.log(10)
        go()
    proxy.log(5)
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy)
    all_counted(cfg, proxy)


@pytest.mark.parametrize("turn", [renamed, truncated])
def test_two_turns_while_it_was_off(cfg, turn):
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(20)
    record(cfg)
    dashboard(cfg)
    for _ in range(2):
        # In the same second as the last line read: not older than it.
        proxy.log(15, 0)
        for p in proxy.paths.values():
            if os.path.exists(p + ".1"):
                os.rename(p + ".1", p + ".2")
            turn(p)
    proxy.log(5)
    c = record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy) and c.left == []
    all_counted(cfg, proxy)
    # The files are still there at the next start, and are read no more.
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy)
    all_counted(cfg, proxy)


@pytest.mark.parametrize("turn", [renamed, truncated])
def test_the_logs_turn_in_the_middle_of_the_start(cfg, turn, monkeypatch):
    """At any moment of it: before each file it opens or looks at."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    left = [None]
    real = {n: getattr(os, n) for n in ("open", "listdir", "fstat")}

    def hook(name):
        def call(*a, **kw):
            if left[0] is not None:
                left[0] -= 1
                if left[0] < 0:
                    left[0] = None
                    path = cfg.https_log
                    if os.path.exists(path + ".1"):
                        os.rename(path + ".1", path + ".2")
                    turn(path)
                    proxy.log(9)
            return real[name](*a, **kw)
        return call
    for name in real:
        monkeypatch.setattr(os, name, hook(name))
    at = 0
    while True:
        proxy.log(9)
        left[0] = at
        c = recorder(cfg, T0 + 3600)
        ended, left[0] = left[0] is not None, None
        c.read_log()
        while c.tail.behind:
            c._step_back()
        c.minute()
        c.writer.close()
        assert recorded(cfg) == each_once(proxy), at
        proxy.log(9)
        left[0] = at
        st = AppState(cfg)
        st.resume_logs()
        ended, left[0] = ended and left[0] is not None, None
        while st._count_logs(st.tailer.read_new()) and st.tailer.behind:
            st._read_logs_back(5)
        st.store.close()
        assert counted(cfg)[3] == each_once(proxy), at
        if ended:
            break
        at += 1
    assert at > 20


def test_a_file_compressed_meanwhile_is_said_to_be_left_out(cfg):
    from smartdns_dash.activity import overview
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(20)
    record(cfg)
    dashboard(cfg)
    kept = len(proxy.names)
    proxy.log(10)
    for p in proxy.paths.values():
        renamed(p)
        os.rename(p + ".1", p + ".1.gz")    # its content is out of reach
    gone = proxy.names[kept:]
    del proxy.names[kept:]
    proxy.names += [f"x{i}" for i in range(10)]
    proxy.log(8)
    c = record(cfg)
    dashboard(cfg)
    assert not set(gone) & set(recorded(cfg))
    assert recorded(cfg) == Counter(n for n in proxy.names if n[0] == "c")
    assert {e["why"] for e in c.left} == {"gone"}
    c.write_status()
    cfg.activity_enabled = True
    found = {p["code"]: p for p in overview.header(cfg, T0 + 3600)["problems"]}
    assert "left_out" in found and "DNS" in found["left_out"]["fix"]["en"]
    # Also after the next start, which has nothing to say of its own.
    c = record(cfg)
    assert {e["why"] for e in c.left} == {"gone"}


@pytest.mark.parametrize("size", ["shorter", "equal"])
def test_an_older_file_put_in_its_place_is_not_read(cfg, size):
    """Not a turn of the log: what is in it was written before, and may have
    been recorded."""
    proxy = Proxy(cfg)
    proxy.log(40)
    old = pathlib.Path(cfg.https_log).read_text().splitlines(True)
    record(cfg)
    dashboard(cfg)
    before = len(proxy.names)
    proxy.log(20, 60)
    record(cfg)
    dashboard(cfg)
    new = pathlib.Path(cfg.https_log).read_text()
    text = "".join(old[2:12])
    if size == "equal":
        text = text.ljust(len(new) - 1, "#") + "\n"
    pathlib.Path(cfg.https_log).write_text(text)
    want = Counter(proxy.names[before:])
    record(cfg)
    assert recorded(cfg) == want
    dashboard(cfg)
    assert counted(cfg)[3] == want
    proxy.log(5, 60)
    want.update(proxy.names[-5:])
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == want and counted(cfg)[3] == want


def test_a_log_that_is_missing_or_moved(cfg, tmp_path):
    proxy = Proxy(cfg)
    os.unlink(cfg.http_log)                 # no such log at the first start
    record(cfg)
    dashboard(cfg)
    proxy.log(20)                           # and there it is, all of it new
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy)
    all_counted(cfg, proxy)
    # Another path in the config: that file is read from its end.
    n = len(proxy.names)
    cfg.https_log = proxy.paths["https"] = str(tmp_path / "other.log")
    proxy.log(20)
    skipped = {x for i, x in enumerate(proxy.names) if i >= n and i % 5 != 4}
    record(cfg)
    dashboard(cfg)
    want = Counter(x for x in proxy.names if x not in skipped)
    assert recorded(cfg) == want and counted(cfg)[3] == want
    proxy.log(10)
    want.update(proxy.names[-10:])
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == want and counted(cfg)[3] == want


def test_half_a_line_at_the_start_and_at_the_end(cfg):
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    line = proxy.line()
    with open(cfg.https_log, "a") as fh:
        fh.write(line[:50])
    record(cfg)
    dashboard(cfg)
    with open(cfg.https_log, "a") as fh:
        fh.write(line[50:])
        fh.write(proxy.line())
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy)
    all_counted(cfg, proxy)


# --------------------------------------------------------------------------
# when not to read on
# --------------------------------------------------------------------------

def an_older_version(cfg, proxy, n=5):
    """What 1.9.5 does: begins at the ends of the logs, and records and
    counts without a word about how far."""
    t = slog.MultiTailer(cfg.log_files)
    t.read_new()
    proxy.log(n)
    recs = t.read_new()
    w = store.Writer(cfg.activity_dir)
    for r in recs:
        w.add_conn(r["ts"], r["client_ip"], r["sni"], r["from_origin"],
                   r["to_origin"], r["duration"], 0, ended=True)
    w.flush()
    w.close()
    s = Store(cfg.history_path)
    s.add_traffic(recs)
    s.note_domains([{"name": r["sni"], "upstream": False} for r in recs])
    s.close()


@pytest.mark.parametrize("told", [True, False])
def test_after_an_older_version_it_begins_at_the_end(cfg, told):
    """`told`: the older recorder also wrote its status file."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(10)
    record(cfg)
    dashboard(cfg)
    an_older_version(cfg, proxy)
    if told:
        pathlib.Path(coll.status_path(cfg)).write_text(
            json.dumps({"state": "stopped", "updated": T0}))
    n = len(proxy.names)
    proxy.log(4)                            # nobody's
    record(cfg)
    dashboard(cfg)
    want = Counter(proxy.names[:n])
    assert recorded(cfg) == want and counted(cfg)[3] == want
    # From here on it knows again.
    proxy.log(6)
    record(cfg)
    dashboard(cfg)
    want.update(proxy.names[-6:])
    assert recorded(cfg) == want and counted(cfg)[3] == want


def test_an_older_recorder_that_recorded_nothing_was_there_all_the_same(cfg):
    """It may have been switched off then, and on again, on purpose: only
    its status file tells that it ran."""
    proxy = Proxy(cfg)
    record(cfg)
    pathlib.Path(coll.status_path(cfg)).write_text(
        json.dumps({"state": "stopped", "updated": T0}))
    proxy.log(5)
    record(cfg)
    assert recorded(cfg) == Counter()


def test_an_older_version_that_counted_nothing_leaves_nothing_out(cfg):
    proxy = Proxy(cfg)
    dashboard(cfg)
    proxy.log(10)
    Store(cfg.history_path).close()         # 1.9.4, for a moment
    dashboard(cfg)
    all_counted(cfg, proxy)


def test_the_first_start_begins_at_the_end(cfg):
    proxy = Proxy(cfg)
    proxy.log(10)
    record(cfg)
    st = dashboard(cfg)
    assert recorded(cfg) == Counter() and counted(cfg)[0] == 0
    assert not st.tailer.behind


def test_what_came_while_it_was_off_on_purpose_is_not_read(cfg, monkeypatch):
    """Recording switched off, the history switched off, a new identity."""
    from smartdns_dash import identity
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    path = store.position_path(cfg.activity_dir)
    assert os.path.exists(path)

    async def on_and_off():
        st = AppState(cfg)
        monkeypatch.setattr(st, "HEALTH_TICK_S", 60)
        await st.start()
        await st.stop()
    cfg.health_enabled = cfg.history_enabled = False
    cfg.ping_targets = []
    asyncio.run(on_and_off())
    assert not os.path.exists(path)
    proxy.log(10)
    cfg.history_enabled = True
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == Counter() and counted(cfg)[0] == 0
    # The original's position is not the clone's.
    assert os.path.exists(path)
    left = identity.forget_activity(cfg)[1]
    assert left == [] and not os.path.exists(path)


# --------------------------------------------------------------------------
# a long time off
# --------------------------------------------------------------------------

def test_no_more_than_a_day_and_so_many_bytes_are_read_back(cfg, monkeypatch):
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(400, 900)                     # 100 hours
    end = proxy.t
    c = record(cfg, end)
    got = recorded(cfg)
    assert max(got.values()) == 1
    # The https log's last line, and each log's own day before its end.
    assert got.keys() == set(proxy.names[-len(got):])
    assert abs(len(got) - 96) <= 5
    assert {e["why"] for e in c.left} == {"long"}
    assert all(end - DAY - 5000 < e["to"] < end - DAY + 5000 for e in c.left)
    monkeypatch.setattr(slog, "BACK_MAX_BYTES", 3000)
    st = dashboard(cfg)
    got = counted(cfg)[3]
    assert 0 < len(got) <= 2 * 3000 // 150 and max(got.values()) == 1
    # Of each log, its last lines.
    for log in (lambda i: i % 5 == 4, lambda i: i % 5 != 4):
        names = [x for i, x in enumerate(proxy.names) if log(i)]
        n = len(got.keys() & set(names))
        assert n > 10 and got.keys() >= set(names[-n:])
    assert not st.tailer.behind


def test_what_comes_now_does_not_wait_for_what_was(cfg):
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(3000)
    c = recorder(cfg, proxy.t)
    st = AppState(cfg)
    st.resume_logs()
    proxy.log(5)
    assert c.read_log() == 5
    rows = st.tailer.read_new()
    assert [r["sni"] for r in rows] == proxy.names[-5:]
    assert c.tail.behind > 100_000 and st.tailer.behind > 100_000
    st.store.close()


def test_an_hour_read_back_is_merged_once_when_it_is_whole(cfg, monkeypatch):
    proxy = Proxy(cfg, T0 - 3 * 3600)
    record(cfg)
    proxy.log(3 * 360, 10)                  # three hours
    merged = []
    real = store._merge_hour
    monkeypatch.setattr(store, "_merge_hour", lambda db, hour: (
        merged.append(hour), real(db, hour)))
    c = recorder(cfg, proxy.t + 7200)
    while c.tail.behind:
        c.tail.read_back = lambda limit=0: slog.MultiTailer.read_back(
            c.tail, 20_000)
        c._step_back()
        c.minute()
    c.minute()
    c.writer.close()
    assert len(merged) == len(set(merged)) >= 3
    assert recorded(cfg) == each_once(proxy)


def test_stopped_at_its_limit_it_waits_with_what_was(cfg, monkeypatch):
    proxy = Proxy(cfg)
    record(cfg)
    proxy.log(50)
    c = recorder(cfg, T0 + 3600)
    c.capped = True
    assert not c._step_back()
    c.capped = False
    while c.tail.behind:
        c._step_back()
    c.minute()
    c.writer.close()
    assert recorded(cfg) == each_once(proxy)


# --------------------------------------------------------------------------
# a write that fails
# --------------------------------------------------------------------------

def test_a_history_that_cannot_be_written_for_a_while(cfg, monkeypatch):
    proxy = Proxy(cfg)
    dashboard(cfg)
    proxy.log(40)
    st = AppState(cfg)
    st.resume_logs()
    real = Store._keep_position
    monkeypatch.setattr(Store, "_keep_position", lambda *a: (
        _ for _ in ()).throw(sqlite3.OperationalError("disk is full")))
    for _ in range(4):
        proxy.log(6)
        assert not st._count_logs(st.tailer.read_new())
        st._read_logs_back(1)
    assert counted(cfg)[0] == 0
    monkeypatch.setattr(Store, "_keep_position", real)
    proxy.log(6)
    assert st._count_logs(st.tailer.read_new())
    while st.tailer.behind:
        st._read_logs_back(5)
    st.store.close()
    all_counted(cfg, proxy)


@pytest.mark.parametrize("done", [True, False])
def test_a_day_whose_write_fails(cfg, monkeypatch, done):
    """The last step of the transaction says it failed; `done`: it is on
    the disk all the same."""
    proxy = Proxy(cfg)
    record(cfg)
    c = recorder(cfg, T0 + 3600)
    proxy.log(30)
    c.read_log()
    real = store.open_day
    broken = [1]

    class Db:
        def __init__(self, db):
            self.db = db

        def __getattr__(self, name):
            return getattr(self.db, name)

        def execute(self, sql, *a):
            if sql == "COMMIT" and broken[0]:
                broken[0] -= 1
                if done:
                    self.db.execute(sql)
                raise sqlite3.OperationalError("disk I/O error")
            return self.db.execute(sql, *a)
    monkeypatch.setattr(store, "open_day", lambda path, write: Db(
        real(path, write)) if write else real(path, write))
    c.minute()
    proxy.log(3)
    c.read_log()
    c.minute()
    c.writer.close()
    assert recorded(cfg) == each_once(proxy)
    assert c.writer.written["conn"] == len(proxy.names)


def test_killed_while_a_day_could_not_be_written(cfg, monkeypatch):
    """Two days in one flush, and one of them fails: its rows are only in
    memory, and the logs still have them."""
    proxy = Proxy(cfg)
    record(cfg)
    proxy.log(1200)                         # over midnight
    c = recorder(cfg, proxy.t)
    real = store.Writer._write_day
    first = store.day_of(T0)

    def fails(self, day, items, state):
        if day == first:
            raise sqlite3.OperationalError("disk is full")
        return real(self, day, items, state)
    monkeypatch.setattr(store.Writer, "_write_day", fails)
    while c.tail.behind:
        c._step_back()
        c.minute()
    assert c.writer.pending and c.writer.written["conn"]
    # Killed here.
    monkeypatch.setattr(store.Writer, "_write_day", real)
    record(cfg, proxy.t)
    assert recorded(cfg) == each_once(proxy)


def test_a_day_file_older_than_the_position_says(cfg):
    """After a power cut the last writes to a day may be gone, and the
    position, a file of its own, not."""
    proxy = Proxy(cfg)
    record(cfg)
    proxy.log(20)
    record(cfg)
    day = store.hot_path(cfg.activity_dir, store.day_of(T0))
    kept = pathlib.Path(day).read_bytes()
    proxy.log(20)
    record(cfg)
    pathlib.Path(day).write_bytes(kept)
    proxy.log(5)
    record(cfg)
    assert recorded(cfg) == each_once(proxy)


# --------------------------------------------------------------------------
# what is said
# --------------------------------------------------------------------------

def test_a_pause_is_not_drawn_over_traffic_that_was_read_back(cfg,
                                                              monkeypatch):
    from smartdns_dash import store as history
    monkeypatch.setattr(history, "PAUSE_LEAST_S", 1)
    now = time.time()
    proxy = Proxy(cfg, now - 60)
    dashboard(cfg)
    time.sleep(2.1)
    # The first one after the update: where the last run ended is not known.
    s = Store(cfg.history_path)
    s._exec("DELETE FROM meta WHERE key = 'log_position'")
    s.close()
    proxy.log(5)
    dashboard(cfg)
    time.sleep(2.1)
    proxy.log(5)
    st = AppState(cfg)
    st.store.begin_run()
    st.resume_logs()
    both = st.store.pauses(now - 60, now + 60)
    assert len(both) == 2
    # Not before all of it is read.
    assert st.store.traffic_pauses(now - 60, now + 60) == both
    st._read_logs_back(5)
    assert st.store.traffic_pauses(now - 60, now + 60) == both[:1]
    assert counted(cfg)[3] == Counter(proxy.names[5:])
    st.store.close()


def test_the_traffic_answer_has_the_pauses_of_the_traffic(client,
                                                          monkeypatch):
    monkeypatch.setattr(Store, "traffic_pauses", lambda *a: [[1, 2]])
    monkeypatch.setattr(Store, "pauses", lambda *a: [[1, 2], [3, 9]])
    assert client.get("/api/traffic").json()["down"] == [[1, 2]]


def test_no_file_is_left_open(cfg):
    """A dashboard that starts again within its process, and a log that
    turns, leave no file descriptor behind."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)

    def files():
        gc.collect()            # an AppState refers to itself
        return len(os.listdir("/proc/self/fd"))
    before = files()
    for n in range(6):
        proxy.log(20)
        for p in proxy.paths.values():
            (renamed if n % 2 else truncated)(p)
        proxy.log(20)
        record(cfg)
        dashboard(cfg)
    assert files() <= before
    all_counted(cfg, proxy)


def test_a_log_that_cannot_be_read_for_a_moment(cfg, monkeypatch):
    """It goes on in the same place, not at the end."""
    proxy = Proxy(cfg)
    dashboard(cfg)
    st = AppState(cfg)
    st.resume_logs()
    proxy.log(10)
    st._count_logs(st.tailer.read_new())
    proxy.log(10)
    real = slog._File.read
    monkeypatch.setattr(slog._File, "read", lambda self: (
        _ for _ in ()).throw(OSError(5, "Input/output error")))
    assert st.tailer.read_new() == [] and st.tailer.stats()[0]["error"]
    st._count_logs([])
    monkeypatch.setattr(slog._File, "read", real)
    proxy.log(10)
    st._count_logs(st.tailer.read_new())
    assert st.tailer.stats()[0]["error"] is None
    st.store.close()
    all_counted(cfg, proxy)


def test_nothing_that_resuming_meets_stops_the_recording(cfg, monkeypatch,
                                                         capsys):
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(5)
    real = slog.MultiTailer.resume

    def broken(self, state):
        if state:
            raise KeyError("a state nobody understands")
        return real(self, state)
    monkeypatch.setattr(slog.MultiTailer, "resume", broken)
    n = len(proxy.names)
    record(cfg, more=lambda: proxy.log(3))
    dashboard(cfg, more=lambda: proxy.log(3))
    assert "cannot go on" in capsys.readouterr().out
    monkeypatch.undo()
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == Counter(proxy.names[n:])
    assert counted(cfg)[3] == Counter(proxy.names[n + 3:])


# --------------------------------------------------------------------------
# after a power cut, and other rare ends
# --------------------------------------------------------------------------

@pytest.mark.parametrize("after", [2, 3, 60])
@pytest.mark.parametrize("nuls", [0, 700, 9000, 300_000])
def test_a_log_that_a_power_cut_made_shorter(cfg, after, nuls):
    """How far it was read was on the disk, its last lines were not. It is
    shorter then, or longer again with other lines; both readers go on with
    the first line that is newer."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(100)
    record(cfg)
    dashboard(cfg)
    p = pathlib.Path(cfg.https_log)
    p.write_text("".join(p.read_text().splitlines(True)[:-30])
                 + "\0" * nuls)
    proxy.log(after)
    c = record(cfg, proxy.t)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy) and c.left == []
    all_counted(cfg, proxy)
    proxy.log(5)
    record(cfg, proxy.t)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy)
    all_counted(cfg, proxy)


def test_a_power_cut_with_rows_still_to_be_read_back(cfg):
    """The logs were being read back when it came: what is still there of
    that is read, and what is new, each once."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(300)
    c = recorder(cfg, proxy.t)
    st = AppState(cfg)
    st.resume_logs()
    proxy.log(20)
    c.read_log()
    c.tail.read_back = lambda limit=0: slog.MultiTailer.read_back(
        c.tail, 20_000)
    c._step_back()
    c.minute()
    st._count_logs(st.tailer.read_new())
    st._count_logs(st.tailer.read_back(20_000), old=True)
    assert c.tail.behind and st.tailer.behind
    st.store.close()
    c.writer.close()
    had = recorded(cfg) + Counter()
    p = pathlib.Path(cfg.https_log)
    lines = p.read_text().splitlines(True)
    p.write_text("".join(lines[:200]))      # 56 lines are gone for good
    proxy.log(90)
    there = in_the_logs(cfg)
    record(cfg, proxy.t)
    dashboard(cfg)
    got = recorded(cfg)
    assert max(got.values()) == 1
    assert got.keys() == there.keys() | had.keys()
    assert max(counted(cfg)[3].values()) == 1
    assert counted(cfg)[3].keys() >= there.keys()


def test_the_same_log_put_back_shorter_while_it_is_read(cfg):
    proxy = Proxy(cfg)
    record(cfg)
    proxy.log(40)
    c = recorder(cfg, T0 + 3600)
    while c.tail.behind:
        c._step_back()
    p = pathlib.Path(cfg.https_log)
    text = p.read_text()
    p.write_text("".join(text.splitlines(True)[:-9]))
    c.read_log()
    proxy.log(5)
    c.read_log()
    c.minute()
    c.writer.close()
    assert recorded(cfg) == each_once(proxy)


def test_a_line_in_a_log_that_was_renamed_empty(cfg, monkeypatch):
    """Its head was not known when it was renamed, and is when it is let
    go: to the next start it is no new file."""
    proxy = Proxy(cfg)
    c = recorder(cfg, T0 + 3600)
    st = AppState(cfg)
    st.resume_logs()

    def read():
        c.read_log()
        st._count_logs(st.tailer.read_new())
    renamed(cfg.https_log)
    read()
    with open(cfg.https_log + ".1", "a") as fh:
        fh.write(proxy.line())
    read()
    monkeypatch.setattr(slog.Tailer, "OLD_QUIET_S", 0)
    read()
    read()
    assert c.tail.tailers[0]._old is None
    c.minute()
    c.writer.close()
    st.store.close()
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy)
    all_counted(cfg, proxy)


@pytest.mark.parametrize("size", ["small", "big"])
def test_a_truncated_log_whose_copy_is_compressed_already(cfg, monkeypatch,
                                                          size):
    """Between two looks: its last lines are in the .gz. If that is too big
    to be read, it is said."""
    import gzip

    from smartdns_dash.activity import overview
    if size == "big":
        monkeypatch.setattr(slog, "GZ_MAX_BYTES", 10)
    proxy = Proxy(cfg)
    c = recorder(cfg, T0 + 3600)
    proxy.log(20)
    c.read_log()
    n = len(proxy.names)
    proxy.log(4)
    for p in proxy.paths.values():
        data = pathlib.Path(p).read_bytes()
        pathlib.Path(p + ".1.gz").write_bytes(gzip.compress(data))
        os.truncate(p, 0)
    c.read_log()
    proxy.log(4)
    c.read_log()
    c.minute()
    c.write_status()
    c.writer.close()
    cfg.activity_enabled = True
    codes = [p["code"] for p in overview.header(cfg, T0 + 3600)["problems"]]
    if size == "small":
        assert recorded(cfg) == each_once(proxy) and c.left == []
        assert "left_out" not in codes
    else:
        assert recorded(cfg) == Counter(proxy.names[:n] + proxy.names[n + 4:])
        assert {e["why"] for e in c.left} == {"gone"} and "left_out" in codes
        # Also to the recorder after this one.
        assert record(cfg).left == c.left


def test_yesterday_is_not_archived_before_it_is_read_back(cfg):
    """Off over midnight, with the log over its size limit."""
    proxy = Proxy(cfg)
    record(cfg)
    proxy.log(400)
    record(cfg, proxy.t)
    proxy.log(900)
    cfg.activity_max_gb, cfg.activity_max_share = 1e-5, 0
    c = recorder(cfg, proxy.t + 5)
    c.check_disk()                          # as it starts
    c.hour()
    assert c.capped and c.disk["why"] == "limit"
    while c.tail.behind:
        assert c._step_back()               # it does not wait for room
    c.minute()
    assert store.days(cfg.activity_dir)[store.day_of(T0)]["kind"] == "archive"
    c.writer.close()
    assert c.writer.late == 0 and recorded(cfg) == each_once(proxy)


def test_nor_while_the_capture_does_not_open(cfg):
    """No recorder runs, the dashboard tidies: the next one still has to
    read it back."""
    proxy = Proxy(cfg)
    proxy.log(5)
    record(cfg)
    proxy.log(400)
    record(cfg, proxy.t)
    proxy.log(900)
    cfg.activity_max_gb, cfg.activity_max_share = 1e-5, 0
    store.tidy(cfg, proxy.t + 5)
    cfg.activity_max_gb = 0
    record(cfg, proxy.t)
    got = recorded(cfg)
    assert got == Counter(proxy.names[5:])
    # Switched off, nothing waits for it.
    cfg.activity_max_gb = 1e-5
    store.forget_position(cfg.activity_dir)
    store.tidy(cfg, proxy.t + 5)
    assert store.days(cfg.activity_dir)[store.day_of(T0)]["kind"] == "archive"


def test_a_disk_full_as_a_day_is_begun(cfg, monkeypatch):
    """A file with its tables and nothing else is a new one: nobody else
    began it, and what does not fit stays in memory."""
    base, day = cfg.activity_dir, store.day_of(T0)
    proxy = Proxy(cfg)
    record(cfg)
    proxy.log(20)
    path = store.hot_path(base, day)
    db = sqlite3.connect(path)
    db.executescript(store.SCHEMA)
    db.close()
    c = recorder(cfg, T0 + 3600)
    real, full = store.open_day, [2]

    class Db:
        def __init__(self, db):
            self.db = db

        def __getattr__(self, name):
            return getattr(self.db, name)

        def execute(self, sql, *a):
            if full[0] and sql.startswith(("DELETE FROM meta", "BEGIN")):
                full[0] -= 1
                raise sqlite3.OperationalError("database or disk is full")
            return self.db.execute(sql, *a)
    monkeypatch.setattr(store, "open_day", lambda p, write: Db(
        real(p, write)) if write else real(p, write))
    while c.tail.behind:
        c._step_back()
    for _ in range(3):
        c.minute()                          # and never an error of its own
    c.writer.close()
    assert store.meta(path, "writer") and store.meta(path, "counted")
    proxy.log(5)
    record(cfg)
    assert recorded(cfg) == each_once(proxy)


def test_a_recount_that_never_began_is_no_error(tmp_path, monkeypatch):
    """A day of 1.7 is counted beside the writer; the disk is full."""
    w = store.Writer(str(tmp_path))
    w.add_conn(T0, CLIENTS[0], "a.example.com", 1, 1, 1, 0, ended=True)
    w.flush()
    w.close()
    path = store.hot_path(str(tmp_path), store.day_of(T0))
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM meta WHERE k IN ('counted', 'writer')")
    monkeypatch.setattr(store._Recount, "start", lambda self: (
        _ for _ in ()).throw(sqlite3.OperationalError("disk is full")))
    w = store.Writer(str(tmp_path))
    w.add_conn(T0, CLIENTS[0], "b.example.com", 1, 1, 1, 0, ended=True)
    with pytest.raises(sqlite3.OperationalError):
        w.flush()
    assert w.pending == 1 and w.open_days() == []


def test_a_day_of_17_that_is_counted_is_not_somebody_elses(cfg,
                                                           monkeypatch):
    # The day is over and closed within the minute, and that cuts a count
    # short that is not done yet: the next opening would do it.
    start = store._Recount.start
    monkeypatch.setattr(store._Recount, "start",
                        lambda self: (start(self), self.join()))
    base = cfg.activity_dir
    proxy = Proxy(cfg)
    w = store.Writer(base)
    w.add_conn(T0, CLIENTS[0], "old.example.com", 1, 1, 1, 0, ended=True)
    w.flush()
    w.close()
    path = store.hot_path(base, store.day_of(T0))
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM meta WHERE k IN ('counted', 'counts')")
    c = recorder(cfg, T0 + 3600)
    proxy.log(5)
    c.read_log()
    c.minute()
    c.writer.close()
    assert store.day_counts(path)["conns"] == 6
    proxy.log(5)
    record(cfg)
    got = recorded(cfg)
    assert got == each_once(proxy) + Counter(["old.example.com"])


def test_what_was_left_out_is_said_for_a_week_and_gap_by_gap(cfg):
    from smartdns_dash.activity import overview
    t = [T0]
    c = coll.Collector(cfg, capture=NoPackets, where=here,
                       clock=lambda: t[0])
    c._note_left([
        {"log": "https", "from": T0 - 9000, "to": T0 - 8000, "why": "gone"},
        {"log": "http", "from": T0 - 8500, "to": T0 - 7900, "why": "gone"},
        {"log": "https", "from": T0 - 500, "to": T0 - 400, "why": "long"}])
    cfg.activity_enabled = True

    def said():
        c.write_status()
        h = overview.header(cfg, t[0])
        return [p["text"]["en"] for p in h["problems"]
                if p["code"] == "left_out"]
    two = said()
    assert len(two) == 2 and "compressed" in two[0] and "longer" in two[1]
    t[0] += coll.LEFT_KEPT_S - 450          # it never stopped meanwhile
    assert len(said()) == 1
    t[0] += 100
    assert said() == []
    c.writer.close()


def test_newest_rows_while_older_ones_are_read_back(cfg):
    first = (T0 // 3600) * 3600
    w = store.Writer(cfg.activity_dir)
    ip = CLIENTS[0]
    for i in range(8):
        w.add_dns(first + 1805, ip, f"dns{i}.example.com", 1, 0, True)
    w.add_conns([(first + 1800 + i, ip, f"now{i}.example.com", 1, 1, 0.1, 0)
                 for i in range(30)], live={})
    w.flush()
    w.add_conns([(first + 300 + i, ip, f"old{i}.example.com", 1, 1, 0.1, 0)
                 for i in range(300)], back={})
    w.flush()
    w.close()
    day = store.day_of(first)
    hd = store.HotDay(store.hot_path(cfg.activity_dir, day), day)
    assert [r["name"] for r in hd.newest(5)] == [
        f"now{i}.example.com" for i in range(29, 24, -1)]
    hd.close()


def test_the_position_outlives_the_rows_that_were_pruned(cfg):
    """A quiet server: its newest row gets too old for the history."""
    proxy = Proxy(cfg, time.time() - 20 * DAY)
    dashboard(cfg)
    proxy.log(5)
    st = dashboard(cfg)
    st = AppState(cfg)
    st.store.begin_run()
    assert st.resume_logs()
    assert st.store.prune(force=True)["traffic"] > 0
    st.store.close()
    proxy.t = time.time() - 5
    proxy.log(4, 1)
    st = AppState(cfg)
    st.store.begin_run()
    assert st.resume_logs() and st.tailer.behind
    st._read_logs_back(5)
    st.store.close()
    assert counted(cfg)[3] == Counter(proxy.names[-4:])
    # One that did not fit does not begin to: an older version counted.
    an_older_version(cfg, proxy, 2)
    s = Store(cfg.history_path)
    s.prune(force=True)
    assert s.log_position() is None
    s.close()


def test_a_check_says_what_is_not_in_the_log_yet(cfg, monkeypatch):
    """No all-clear and no "nothing" about a time that is not written yet,
    was not recorded, or is still being read back."""
    from smartdns_dash.activity import overview
    now = T0 + 600
    proxy = Proxy(cfg, T0 - 3600)
    record(cfg, now - 60)
    proxy.log(600)
    c = recorder(cfg, now)
    c.minute()
    c.write_status()
    cfg.activity_enabled = True

    def check(at, ip=CLIENTS[0], **kw):
        gaps = overview.gaps_in(overview.log_gaps(cfg, now), at - 300,
                                at + 301)
        return [(f["code"], f["text"]["en"] + f["fix"]["en"])
                for f in views.complaint(cfg.activity_dir, ip, at, 300,
                                         gaps=gaps, **kw)["findings"]]
    # Now: written until a moment ago. An hour ago: still being read back.
    for ip in (CLIENTS[0], "192.0.2.99"):
        got = check(now, ip)
        assert {code for code, _ in got} == {"gap"}
        assert any("again in a minute" in text for _, text in got)
        (code, text), = check(T0 - 3000, ip)
        assert code == "gap" and "read from" in text
    while c.tail.behind:
        c._step_back()
    c.minute()
    c.write_status()
    assert [f for f, _ in check(T0 - 3000)] == ["clean"]
    assert [f for f, _ in check(T0 - 3000, "192.0.2.99")] == ["silent"]
    # What it did find stays.
    c.writer.add_conn(now - 5, CLIENTS[0], "bad.example.com", 1, 1, 1, 1)
    c.minute()
    assert [f for f, _ in check(now)] == ["gap", "gap", "conn_failed"]
    # Nothing is recorded any more.
    c.writer.close()
    coll.write_stopped(cfg, c.status(), "it broke", clock=lambda: now)
    assert "log ends at" in check(now)[1][1]
    # No word of a recorder: the log alone. And a status file of 1.9.5.
    os.unlink(coll.status_path(cfg))
    os.unlink(os.path.join(cfg.activity_dir, store.UNRECORDED))
    assert overview.gaps_in(overview.log_gaps(cfg, now), T0 - 3600, now) == []
    pathlib.Path(coll.status_path(cfg)).write_text(json.dumps(
        {"state": "recording", "updated": now - 20, "pid": os.getpid()}))
    assert overview.log_gaps(cfg, now)[-1].t0 == now - 140


def test_a_torn_line_does_not_hide_what_is_before_it(cfg):
    """A log that ends in the middle of a line, after a power cut: what was
    still to be read back of it is no longer time ago for that. And the next
    line, in the same line of the file, is read."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(200)
    c = recorder(cfg, proxy.t)              # it reads nothing back
    proxy.log(5)
    c.read_log()
    c.minute()
    c.writer.close()
    p = pathlib.Path(cfg.https_log)
    lines = p.read_text().splitlines(True)
    # Cut in the name, which so looks like one that goes on.
    p.write_text("".join(lines[:-1]) + lines[-1].split(".example")[0])
    proxy.log(1, 30, to=cfg.https_log)
    proxy.log(1, 30, to=cfg.https_log)
    c = record(cfg, proxy.t)
    assert c.left == [] and recorded(cfg) == each_once(proxy)
    dashboard(cfg)
    torn = lines[-1].split("[")[-1].split("]")[0]        # nobody had read it
    assert counted(cfg)[3] == each_once(proxy) - Counter([torn])


def test_a_log_that_begins_with_zeroes_is_known_by_what_follows(cfg):
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    for path in proxy.paths.values():
        pathlib.Path(path).write_bytes(b"\0" * 3000)
    proxy.log(30)
    record(cfg)
    dashboard(cfg)
    proxy.log(5)
    for path in proxy.paths.values():
        truncated(path)
    proxy.log(5)
    c = record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy) and c.left == []
    all_counted(cfg, proxy)


def test_a_log_that_was_empty_then_turned_and_compressed(cfg):
    """While nothing ran: the file at the path is the same, and empty again.
    Only the .gz beside it says that there was more."""
    import gzip
    proxy = Proxy(cfg)
    record(cfg)
    proxy.log(20)
    for p in proxy.paths.values():
        data = pathlib.Path(p).read_bytes()
        pathlib.Path(p + ".1.gz").write_bytes(gzip.compress(data))
        os.truncate(p, 0)
    n = len(proxy.names)
    proxy.log(5)
    c = record(cfg)
    assert {e["why"] for e in c.left} == {"gone"}
    assert recorded(cfg) == Counter(proxy.names[n:])
    # One that was read before it was compressed is no news.
    left = c.left
    for p in proxy.paths.values():
        data = pathlib.Path(p).read_bytes()
        os.rename(p + ".1.gz", p + ".2.gz")
        pathlib.Path(p + ".1.gz").write_bytes(gzip.compress(data))
    assert record(cfg).left == left


def test_a_log_turned_when_half_a_line_of_it_was_read(cfg):
    """Every log begins like that half line: the copy is told from the ones
    before it, and is not read again at the next start."""
    proxy = Proxy(cfg)
    proxy.log(5)
    truncated(cfg.https_log)
    c = recorder(cfg, T0 + 3600)
    n = len(proxy.names)
    line = proxy.line()
    with open(cfg.https_log, "a") as fh:
        fh.write(line[:11])
    c.read_log()
    with open(cfg.https_log, "a") as fh:
        fh.write(line[11:])
    os.rename(cfg.https_log + ".1", cfg.https_log + ".2")
    truncated(cfg.https_log)
    c.read_log()
    c.minute()
    c.writer.close()
    record(cfg)
    assert recorded(cfg) == Counter(proxy.names[n:])


def test_a_stretch_that_cannot_be_read_is_not_tried_for_ever(cfg,
                                                             monkeypatch):
    proxy = Proxy(cfg)
    record(cfg)
    proxy.log(20)
    c = recorder(cfg, T0 + 3600)
    monkeypatch.setattr(slog._Piece, "read", lambda self, limit: None)
    steps = 0
    while c.tail.behind:
        c._step_back()
        steps += 1
        assert steps < 10
    assert {e["why"] for e in c.left} == {"gone"}
    c.writer.close()


def test_zeroes_alone_are_nothing_to_read_back(cfg):
    """A log that a power cut made all zeroes, more than are looked past in
    one go: the next file in its place is read once, not once more for
    them."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    for path in proxy.paths.values():
        pathlib.Path(path).write_bytes(b"\0" * 300_000)
    c = recorder(cfg, T0 + 3600)            # killed before it reads back
    st = AppState(cfg)
    st.resume_logs()
    assert not c.tail.behind and not st.tailer.behind
    c.writer.close()
    st.store.close()
    for path in proxy.paths.values():
        os.truncate(path, 0)
    proxy.log(40)
    record(cfg)
    dashboard(cfg)
    assert recorded(cfg) == each_once(proxy)
    all_counted(cfg, proxy)


# --------------------------------------------------------------------------
# when nothing was recorded
# --------------------------------------------------------------------------

def verdicts(cfg, at, now, ip="192.0.2.99", site=""):
    """A check, as the page asks for it: [(code, text)]."""
    from smartdns_dash.activity import overview
    cfg.activity_enabled = True
    gaps = overview.gaps_in(overview.log_gaps(cfg, now), at - 300, at + 301)
    return [(f["code"], f["text"]["en"]) for f in views.complaint(
        cfg.activity_dir, ip, int(at), 300, site, gaps=gaps)["findings"]]


def test_a_capture_that_fails_for_hours_does_not_move_the_log_on(cfg):
    now = time.time()
    c = recorder(cfg, now - 3 * 3600)
    c.minute()
    c.write_status()
    c.writer.close()
    until = coll.read_status(cfg)["written_until"]
    for ago in (3 * 3600 - 60, 3600, 60):       # tried again and again
        coll.write_failed(cfg, "no permission", {},
                          clock=lambda ago=ago: now - ago)
    assert coll.read_status(cfg)["written_until"] == until
    (code, text), = verdicts(cfg, now - 1800, now)
    assert code == "gap" and "log ends at" in text
    # One that ends with an error at each start says nothing newer either.
    coll.write_stopped(cfg, {"pid": 1}, "it broke", clock=lambda: now)
    assert coll.read_status(cfg)["written_until"] == until
    # It works again: that time stays one of which nothing is known.
    c = recorder(cfg, now)
    c.minute()
    c.write_status()
    c.writer.close()
    (code, text), = verdicts(cfg, now - 1800, now + 5)
    assert code == "gap" and "no DNS answers were recorded" in text
    assert verdicts(cfg, now - 4 * 3600, now + 5)[0][0] == "silent"


@pytest.mark.parametrize("state, at", [
    ({"state": "recording", "updated": 1000}, 880),
    ({"state": "stopped", "updated": 1000}, 1000),
    ({"state": "stopped", "updated": 1000, "stopped_since": 700}, 700),
    ({"state": "failed", "updated": 1000, "failed_since": 400}, 400),
    ({"state": "capped", "updated": 1000}, None), (None, None), ({}, None)])
def test_until_when_an_older_status_file_has_everything(state, at):
    assert coll.written_until(state) == at


def test_stopped_at_a_limit_the_log_does_not_go_on(cfg, monkeypatch):
    now = [time.time() - 7200]
    c = coll.Collector(cfg, capture=NoPackets, where=here,
                       clock=lambda: now[0])
    c.minute()
    capped = {"why": "disk", "percent": 95, "max_percent": 85, "warn": True,
              "near": "disk", "capped": True, "total_bytes": 1, "bytes": 1,
              "max_bytes": 0, "free_bytes": 1}
    real = store.disk
    monkeypatch.setattr(store, "disk", lambda *a: capped)
    for _ in range(3):
        c.minute()
        now[0] += 1800
    c.write_status()
    (code, text), = verdicts(cfg, now[0] - 1800, now[0])
    assert code == "gap" and "log ends at" in text
    monkeypatch.setattr(store, "disk", real)
    c.minute()                                  # there is room again
    c.minute()
    c.write_status()
    c.writer.close()
    (code, text), = verdicts(cfg, now[0] - 1800, now[0] + 400)
    assert code == "gap" and "nothing was recorded" in text


def test_a_time_off_is_said_when_its_connections_are_read_back(cfg):
    """Off for ten minutes yesterday. The connections are there, the DNS
    answers are not: that a name was not asked for means nothing."""
    now = time.time()
    store.ensure_dirs(cfg.activity_dir)
    w = store.Writer(cfg.activity_dir)      # it has recorded for days
    w.add_dns(int(now - 2 * DAY), CLIENTS[0], "a.example.com", 1, 0, True)
    w.flush()
    w.close()
    proxy = Proxy(cfg, now - DAY)
    record(cfg, proxy.t)
    proxy.log(100, 6)
    record(cfg, now).write_status()
    at = now - DAY + 300
    got = verdicts(cfg, at, now, CLIENTS[0], "google.com")
    assert [code for code, _ in got] == ["gap"]
    assert "no DNS answers were recorded" in got[0][1]
    assert [code for code, _ in verdicts(cfg, at, now)] == ["gap"]
    # An hour before that, all of it is known.
    assert [code for code, _ in verdicts(cfg, at - 3600, now)] == ["silent"]


def test_what_did_work_is_still_said_beside_a_time_off(cfg):
    now = T0
    record(cfg, now - 700)
    c = recorder(cfg, now - 500)
    c.writer.add_dns(now - 300, CLIENTS[0], "a.example.com", 1, 0, True)
    c.writer.add_conn(now - 299, CLIENTS[0], "a.example.com", 1, 1, 1, 0)
    c.minute()
    c.clock = lambda: now
    c.minute()
    c.write_status()
    c.writer.close()
    got = verdicts(cfg, now - 400, now, CLIENTS[0], "a.example.com")
    assert [code for code, _ in got] == ["gap", "site_ok"]


def test_times_off_are_kept_with_their_days(cfg):
    base = cfg.activity_dir
    store.ensure_dirs(base)
    note = store.note_unrecorded
    note(base, T0, T0 + 50, "dns")              # a restart
    assert store.unrecorded(base) == []
    note(base, T0, T0 + 100, "dns")
    note(base, T0 + 130, T0 + 200, "dns")       # a neighbour
    note(base, T0 + 1000, T0 + 1100, "dns")
    assert store.unrecorded(base) == [[T0, T0 + 200, "dns"],
                                      [T0 + 1000, T0 + 1100, "dns"]]
    note(base, T0 + 900, T0 + 1200, "all")
    assert store.unrecorded(base)[1:] == [[T0 + 900, T0 + 1200, "all"]]
    for n in range(store.UNRECORDED_MAX + 5):
        note(base, T0 + 5000 + n * 500, T0 + 5100 + n * 500, "dns")
    assert len(store.unrecorded(base)) == store.UNRECORDED_MAX
    # Gone with the days, and with the server it is of.
    w = store.Writer(base)
    w.add_dns(T0 + 40 * DAY, CLIENTS[0], "a.example.com", 1, 0, True)
    w.flush()
    w.close()
    note(base, T0 + 41 * DAY, T0 + 41 * DAY + 500, "all")
    assert store.unrecorded(base) == [
        [T0 + 41 * DAY, T0 + 41 * DAY + 500, "all"]]
    from smartdns_dash import identity
    assert identity.forget_activity(cfg)[1] == []
    pathlib.Path(base).mkdir(exist_ok=True)
    pathlib.Path(base, store.UNRECORDED).write_text('{"x": 1}')
    assert store.unrecorded(base) == []


def test_many_times_off_in_a_long_range_are_one_sentence(cfg):
    from smartdns_dash.activity import overview
    store.ensure_dirs(cfg.activity_dir)
    for n in range(5):
        store.note_unrecorded(cfg.activity_dir, T0 + n * 1000,
                              T0 + n * 1000 + 100, "dns")
    gaps = overview.log_gaps(cfg, T0 + DAY)
    assert len(overview.gaps_in(gaps, T0, T0 + 2500)) == 3
    one, = overview.gaps_in(gaps, T0, T0 + DAY)
    assert "At 5 times" in one.text["en"] and one.dns_only


# --------------------------------------------------------------------------
# quiet logs, and clocks
# --------------------------------------------------------------------------

@pytest.mark.parametrize("dated", [True, False])
@pytest.mark.parametrize("files", [7, 9, 14, 70])
def test_a_quiet_log_with_many_turned_files(cfg, files, dated):
    """One line a day, a file each, none compressed: no restart reads one of
    them again, however many there are."""
    now = time.time() - 3600
    proxy = Proxy(cfg)
    path = cfg.http_log
    for n in range(files, 0, -1):
        proxy.t = now - n * DAY
        p = path + (time.strftime("-%Y%m%d", time.localtime(now - n * DAY))
                    if dated else f".{n}")
        pathlib.Path(p).write_text(proxy.line())
        os.utime(p, (proxy.t, proxy.t))
    t = slog.MultiTailer({"http": path})
    t.resume(None)
    state = t.state()
    # As a run left it that read the newest while it was the log.
    state["live"]["http"]["ts"] = proxy.t
    for _ in range(4):
        t = slog.MultiTailer({"http": path})
        t.resume(json.loads(json.dumps(state)))
        assert not t.behind
        state = t.state()


def test_days_recorded_by_an_older_version_are_a_sign_of_life(cfg):
    """1.9.6, then ten days of 1.9.5, then 1.9.6: the clock did not jump."""
    from smartdns_dash.activity import overview
    now, base, pol = time.time(), cfg.activity_dir, store.Policy.of(cfg)
    w = store.Writer(base)
    for back in range(46):
        w.add_conn(now - back * DAY, CLIENTS[0], "a.example.com", 1, 1, 1, 0)
    w.flush()
    w.close()
    store.Clock(base).now(now - 10 * DAY)
    clock = store.Clock(base)
    assert clock.now(now, store.days(base)) == now
    assert overview._held_back(base, store.days(base), pol, now) is None


def test_a_day_begun_by_a_wrong_clock_is_no_sign_of_life(cfg):
    """It jumps ahead while the recorder runs, which is restarted before the
    hour is over: the day it has written meanwhile proves nothing."""
    base, now = cfg.activity_dir, time.time()
    ahead, t = [0], [0.0]
    c = coll.Collector(cfg, capture=NoPackets, where=here,
                       clock=lambda: now + t[0] + ahead[0],
                       timer=lambda: t[0])
    ahead[0] = 400 * DAY
    t[0] += 60
    c.writer.add_dns(int(c.clock()), CLIENTS[0], "a.example.com", 1, 0, True)
    c.minute()
    c.writer.close()
    assert max(store.days(base)) == store.day_of(now + 400 * DAY)
    again = store.Clock(base)
    assert again.now(c.clock() + 60, store.days(base)) < now + DAY


def test_a_quiet_log_keeps_no_days_from_the_archive(cfg):
    """While the capture cannot open: only what is really not read yet."""
    now, base = time.time(), cfg.activity_dir
    old = Proxy(cfg, now - 60 * DAY)
    pathlib.Path(cfg.http_log).write_text(old.line())
    proxy = Proxy(cfg, now - 60)
    pathlib.Path(cfg.https_log).write_text(proxy.line())
    w = store.Writer(base)
    for back in range(46):
        w.add_conn(now - back * DAY, CLIENTS[0], "a.example.com", 1, 1, 1, 0)
    w.flush()
    w.close()
    recorder(cfg, now).writer.close()
    assert store.unread_days(base, cfg.log_files) == []
    proxy.t = now
    with open(cfg.https_log, "a") as fh:
        fh.write(proxy.line())
    assert store.unread_days(base, cfg.log_files) == [
        d for d in sorted(store.days(base)) if d >= store.day_of(proxy.t)]


@pytest.mark.parametrize("set_right", [True, False])
def test_a_clock_behind_after_a_power_cut_is_said(cfg, set_right):
    """The proxy's lines until NTP has set it are not newer than what was
    read, and look as if they had been."""
    proxy = Proxy(cfg)
    record(cfg)
    dashboard(cfg)
    proxy.log(100)
    record(cfg, proxy.t)
    p = pathlib.Path(cfg.https_log)
    p.write_text("".join(p.read_text().splitlines(True)[:-3]))
    real = proxy.t
    proxy.t -= 300
    for _ in range(20):
        with open(p, "a") as fh:
            fh.write(proxy.line(2))
    n = len(proxy.names)
    if set_right:
        proxy.t = real + 100
        for _ in range(5):
            with open(p, "a") as fh:
                fh.write(proxy.line(1))
    c = record(cfg, real + 200)
    assert recorded(cfg) == Counter(proxy.names[:100] + proxy.names[n:])
    left, = c.left
    assert left["why"] == "clock" and left["from"] < left["to"] <= real
    from smartdns_dash.activity import overview
    c.write_status()
    cfg.activity_enabled = True
    said, = [x["text"]["en"] for x in overview.header(
        cfg, real + 200)["problems"] if x["code"] == "left_out"]
    assert "clock was behind" in said
