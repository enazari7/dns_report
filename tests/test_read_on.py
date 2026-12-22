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
    for s, k, v in (("activity", "dir", str(tmp_path / "activity")),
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


def test_killed_again_and_again_while_the_logs_turn(cfg):
    """Recorder and dashboard as they run, with their threads and tasks,
    killed at any moment, some of the time not running at all, while the
    proxy goes on and its logs are renamed and truncated."""
    rnd = random.Random(int(os.environ.get("SEED", "7")))
    now = time.time()
    proxy = Proxy(cfg, now)

    def record_on():
        coll.FLUSH_S = 0.1
        coll.HOUSEKEEPING_S = 0.3
        recorder(cfg).run()

    def count_on():
        async def go():
            cfg.log_ms = 200
            st = AppState(cfg)
            st.store.begin_run()
            st.resume_logs()
            await st._poll_logs()
        asyncio.run(go())

    def start(work) -> int:
        pid = os.fork()
        if pid == 0:
            with contextlib.suppress(BaseException):
                work()
            os._exit(1)
        return pid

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
        pids = [start(w) for w in (record_on, count_on)]
        end = time.monotonic() + 0.35 + rnd.random() * 0.4
        turned = False
        while time.monotonic() < end:
            proxy.log(rnd.randrange(30), 0.3)
            if n % 3 == 1 and not turned and rnd.random() < 0.2:
                turn(n)
                turned = True
            time.sleep(rnd.random() * 0.05)
        for pid in pids:
            os.kill(pid, signal.SIGKILL)
            _, status = os.waitpid(pid, 0)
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
