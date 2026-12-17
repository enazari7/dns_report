"""What the background tasks send to open pages, and what they look at again."""

from __future__ import annotations

import asyncio
import pathlib
import re
import threading
import time

import pytest

from smartdns_dash.sources import peer
from smartdns_dash.state import AppState, Broadcaster

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_a_tab_that_takes_nothing_does_not_fill_the_memory():
    async def go():
        b = Broadcaster(max_rows=2000)
        stalled, good = await b.subscribe(), await b.subscribe()
        got = 0
        for _ in range(100):
            await b.publish("feed", [{}] * 500)
            got += len((await good.get())[1])
        assert got == 50_000                # the others miss nothing
        assert stalled.qsize() == 1 and stalled.get_nowait() is None
        assert b.count == 1
        # One big batch alone is no reason to cut a tab off.
        await b.publish("feed", [{}] * 5000)
        assert len((await good.get())[1]) == 5000
    asyncio.run(go())


def test_reading_the_feed_while_it_grows(cfg):
    state = AppState(cfg)
    row = {"client_ip": "198.51.100.1", "sni": "a", "problem": False}
    for i in range(cfg.feed_ring):
        state.feed.append({**row, "seq": i})
    stop, errors = threading.Event(), []

    def read():
        while not stop.is_set():
            try:
                state.recent(limit=cfg.feed_ring, sni="b")
            except RuntimeError as exc:
                errors.append(exc)
                return
    t = threading.Thread(target=read)
    t.start()
    end = time.monotonic() + 0.5
    while time.monotonic() < end and t.is_alive():
        state.feed.append({**row, "seq": 0})
    stop.set()
    t.join()
    assert errors == []


def test_trouble_has_a_name_that_is_not_the_browsers(cfg, monkeypatch):
    """`error` is what an EventSource calls a lost connection."""
    async def go():
        state = AppState(cfg)
        sub = await state.broadcaster.subscribe()

        def broken():
            raise OSError("no space left")
        monkeypatch.setattr(state.tailer, "read_new", broken)
        task = asyncio.create_task(state._poll_logs())
        event, data = await asyncio.wait_for(sub.get(), 5)
        task.cancel()
        assert event == "trouble" and "no space left" in data["message"]
    asyncio.run(go())
    events = set(re.findall(r"publish\(\s*\"(\w+)\"", (
        ROOT / "src/smartdns_dash/state.py").read_text()))
    assert "trouble" in events and not events & {"error", "open", "message"}


def test_live_data_says_which_names_were_proxied_too(cfg, monkeypatch):
    state = AppState(cfg)
    state.feed.append({"seq": 1, "client_ip": "198.51.100.1",
                       "sni": "a.example.com", "problem": False})
    monkeypatch.setattr(state.console, "grepq", lambda ip, n: [
        {"name": name, "upstream": "192.0.2.9:53", "qtype": "A", "ts": 1.0,
         "client_ip": ip, "is_question": False, "latency_ms": 1.0,
         "result": "", "offset": -1.0}
        for name in ("a.example.com", "b.example.com")])
    got = state.grepq("198.51.100.1")
    assert got["error"] is None
    assert {e["name"]: e["seen_in_proxy_log"] for e in got["unproxied"]} == {
        "a.example.com": True, "b.example.com": False}


@pytest.fixture
def with_peer(cfg, monkeypatch):
    cfg.peer_enabled, cfg.peer_host = True, "192.0.2.2"
    asked = []
    theirs = {"text": "other.example.com\n"}
    monkeypatch.setattr(peer, "fetch_via_ssh", lambda *a:
                        asked.append(a) or theirs["text"])
    return AppState(cfg), theirs, asked


def test_servers_that_differ_are_compared_again(with_peer, cfg):
    state, theirs, asked = with_peer
    state.peer_diff()
    assert state.last_peer_diff["in_sync"] is False
    theirs["text"] = pathlib.Path(cfg.domains).read_text()   # fixed by hand
    state._recheck_peer()
    assert state.last_peer_diff["in_sync"] is True
    n = len(asked)
    state._recheck_peer()               # nothing to ask while they agree
    assert len(asked) == n


def test_nothing_is_asked_of_a_peer_that_never_differed(with_peer):
    state, _, asked = with_peer
    state._recheck_peer()
    assert asked == []


def test_nginx_of_ubuntu_and_debian_reads_the_example():
    """`http2 on;` needs 1.25.1; Ubuntu 24.04 has 1.24, Debian 12 has 1.22."""
    text = (ROOT / "deploy/nginx.conf.example").read_text()
    lines = [line.strip() for line in text.splitlines()]
    assert not any(line.startswith("http2 ") for line in lines)
    assert "listen 443 ssl http2;" in lines
