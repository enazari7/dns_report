"""Telling one other system what goes wrong, as it happens.

A signed POST when a problem begins, gets worse or is over, and a heartbeat
every five minutes: when those stop, the server or its network is gone, which
no message could say. What is not received is tried again for a day, the
beginning of a problem always before its end.

This is not `[alerts] webhook_url`, which sends a text to a chat and forgets
it. The address and the secret are in systems.json (systems.py). What was told
and what still waits is one small value in the history database, written after
every change. When it cannot be written (the disk is full: a thing to be told)
the one in memory goes on.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import secrets
import threading
import time
import uuid
from collections.abc import Callable

from . import __version__, outbound, systems
from .alerts import SEVERITIES, UNTOLD
from .config import Config
from .i18n import M, Msg
from .settings import SettingsError
from .store import Store

KEY = "webhook"                 # in the history's meta table
HEARTBEAT_S = 300
WAITS = (10, 30, 60, 300, 900, 3600)
GIVE_UP_S = 86400
MOST = 200                      # that wait; beyond it the oldest is dropped
AT_ONCE = 20                    # sent in one go
TIMEOUT_S = 5
FAILING = "webhook:failing"     # the event about itself is not sent
FAILING_S = 900


def sign(secret: str, stamp: str, body: bytes) -> str:
    return "v1=" + hmac.new(secret.encode(), stamp.encode() + b"." + body,
                            hashlib.sha256).hexdigest()


def iso(ts: float | None) -> str | None:
    if not ts:
        return None
    return dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def alert(e: dict) -> dict:
    """An event, as other systems get it: here and from /api/v1/alerts."""
    return {"id": e["id"], "fingerprint": e["fingerprint"],
            "severity": e["severity"], "kind": e["kind"],
            "subject": e["subject"], "detail": e["detail_en"],
            "started_at": iso(e["started_at"]),
            "resolved_at": iso(e["resolved_at"]),
            "acknowledged_at": iso(e["acked_at"])}


def _of(event: dict) -> str:
    """Names an event; its id may change (see Store._change)."""
    return f"{event['started_at']:.3f} {event['fingerprint']}"


def _is(at: float, now: float) -> bool:
    """Has it come? Also when the clock was put back since."""
    return now >= at or at - now > WAITS[-1]


def _worse(a: str, than: str) -> bool:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return order.get(a, 9) < order.get(than, 9)


class Webhook:
    def __init__(self, cfg: Config, store: Store | None = None):
        self.cfg, self.store = cfg, store
        self.file = systems.kept(cfg.path)
        self._lock = threading.Lock()
        self._state: dict | None = None
        self._written = True
        self._beat = 0.0            # when the next heartbeat is due
        self._hold = 0.0            # nothing is sent before this
        self._down = False          # nobody was there the last time
        self.stopping = False

    # -- what is set -----------------------------------------------------
    def current(self) -> dict | None:
        return self.file.get()["webhook"]

    def set(self, url: str, pin: str, by: str) -> str:
        """The secret, which is shown this once. What waited for another
        address is dropped, and what is open now is told anew."""
        url, pin = outbound.check_url(url), outbound.check_pin(pin)
        secret = secrets.token_urlsafe(32)
        with self.file.changing() as d:
            d["webhook"] = {"id": secrets.token_hex(4), "url": url,
                            "pin": pin, "secret": secret, "by": by,
                            "created": int(time.time())}
        return secret

    def new_secret(self) -> str:
        """What waits is signed with it when it is sent."""
        secret = secrets.token_urlsafe(32)
        with self.file.changing() as d:
            if not d["webhook"]:
                raise _none()
            d["webhook"]["secret"] = secret
        return secret

    def remove(self) -> str:
        """Which host it was."""
        with self.file.changing() as d:
            if not d["webhook"]:
                raise _none()
            host = outbound.host_of(d["webhook"]["url"])
            d["webhook"] = None
        return host

    def view(self) -> dict:
        """For admins. The state is the running service's, or, from a
        command, what that has written down."""
        hook = self.current()
        if not hook:
            return {"set": False, "every_s": HEARTBEAT_S}
        with self._lock:
            st = self._load(hook)
            return {"set": True, "every_s": HEARTBEAT_S,
                    **{k: hook[k] for k in ("url", "pin", "by", "created")},
                    "waiting": len(st["out"]), "last_ok": st["last_ok"],
                    "failed": st["failed"], "since": st["since"]}

    # -- what there is to tell --------------------------------------------
    def _load(self, hook: dict) -> dict:
        """What is known of this webhook. Called with the lock."""
        if self._state is None:
            try:
                self._state = json.loads(
                    (self.store and self.store.get_meta(KEY)) or "null")
                self._state["out"], self._state["told"]  # noqa: B018
                # It may have been down when the dashboard was stopped.
                self._down = bool(self._state["since"])
            except (ValueError, TypeError, KeyError):
                self._state = None
        if not self._state or self._state["for"] != hook["id"]:
            self._state = {"for": hook["id"], "told": {}, "out": [],
                           "last_ok": None, "failed": None, "since": None}
            self._beat = self._hold = 0.0
        return self._state

    def _save(self) -> None:
        """Called with the lock."""
        self._written = bool(self.store and self.store.set_meta(
            KEY, json.dumps(self._state, ensure_ascii=False)))

    def _delivery(self, event: str, alert: dict | None, now: float) -> dict:
        return {"id": str(uuid.uuid4()), "event": event,
                "server": {"name": self.cfg.display_name,
                           "public_ip": self.cfg.spoof_ip,
                           "version": __version__},
                "sent_at": iso(now),
                "alert": alert}

    def note(self, open_events: list[dict],
             ended: Callable[[str, float], dict | None],
             now: float | None = None) -> None:
        """After every look at what is wrong: what began, got worse or is
        over since the last one. `ended(fingerprint, started_at)` is an
        event that is not open."""
        hook = self.current()
        if not hook:
            return
        now = now or time.time()
        with self._lock:
            st = self._load(hook)
            told, out = st["told"], []
            here = {_of(e): e for e in open_events
                    if e["fingerprint"] not in UNTOLD | {FAILING}}
            for key in [k for k in told if k not in here]:
                was = told.pop(key)
                began, _, fingerprint = key.partition(" ")
                if ev := ended(fingerprint, float(began)):
                    out.append((key, "alert.resolved", {
                        **ev, "id": was["id"],
                        "resolved_at": ev["resolved_at"] or now}))
            for key, ev in here.items():
                was = told.get(key)
                if was and was["severity"] == ev["severity"]:
                    continue
                told[key] = {"id": was["id"] if was else ev["id"],
                             "severity": ev["severity"]}
                if was is None or _worse(ev["severity"], was["severity"]):
                    out.append((key, "alert.escalated" if was
                                else "alert.opened",
                                {**ev, "id": told[key]["id"]}))
                else:
                    self._written = False
            for key, event, ev in out:
                st["out"].append({
                    "of": key, "tries": 0, "next": now, "at": now,
                    "body": self._delivery(event, alert(ev), now)})
            del st["out"][:-MOST]
            if out or not self._written:
                self._save()

    # -- sending -----------------------------------------------------------
    def _post(self, hook: dict, body: dict) -> Msg | None:
        """None: received. Else why not; raises Failed if nobody was there."""
        raw = json.dumps(body, ensure_ascii=False,
                         separators=(",", ":")).encode()
        stamp = str(int(time.time()))
        got = outbound.ask("POST", hook["url"], {
            "Content-Type": "application/json",
            "X-SmartDNS-Delivery": body["id"],
            "X-SmartDNS-Timestamp": stamp,
            "X-SmartDNS-Signature": sign(hook["secret"], stamp, raw)},
            raw, hook["pin"], TIMEOUT_S)
        if 200 <= got.status < 300:
            return None
        why = M(f"It answered {got.status}.", f"جواب داد {got.status}.")
        if got.status >= 500:
            raise outbound.Failed(why["en"], why["fa"])
        return why

    def test(self) -> dict:
        """Sent now, by whoever asks, and not tried again."""
        hook = self.current()
        if not hook:
            raise _none()
        t = time.monotonic()
        why = self._post(hook, self._delivery("test", None, time.time()))
        if why:
            raise SettingsError(why["en"], why["fa"])
        return {"ok": True, "ms": round((time.monotonic() - t) * 1000)}

    def due(self, now: float | None = None) -> bool:
        """Is there anything to send? Asked every second: it costs a stat."""
        if not self.current():
            return False
        now = now or time.time()
        with self._lock:
            st = self._state
            return st is None or st["for"] != self.current()["id"] or (
                _is(self._hold, now) and (_is(self._beat, now) or any(
                    _is(d["next"], now) for d in st["out"])))

    def step(self, now: float | None = None) -> None:
        """Send what is due, one after the other."""
        for _ in range(AT_ONCE):
            # Each time: it may be removed by now, or have another secret.
            hook = self.current()
            if self.stopping or not hook:
                return
            at = now or time.time()
            with self._lock:
                st = self._load(hook)
                self._drop_old(st, at)
                one = self._next(st, at)
                beat = (one is None and _is(self._beat, at)
                        and _is(self._hold, at))
            if one is None and not beat:
                return
            if beat:
                body = self._delivery("heartbeat", None, at)
                with self._lock:
                    # Not all servers at the same second: from its own start.
                    self._beat = at + HEARTBEAT_S
            else:
                body = one["body"]
            down = False
            try:
                why = self._post(hook, body)
            except SettingsError as exc:
                why, down = exc.msg, getattr(exc, "down", True)
            except Exception as exc:  # noqa: BLE001 - said, and tried again
                why, down = M(type(exc).__name__, type(exc).__name__), True
            with self._lock:
                if st is not self._state:
                    return                      # another address by now
                self._went(st, one, why, down, at)

    def _next(self, st: dict, now: float) -> dict | None:
        """The first that is due and has nothing of the same event before
        it."""
        if not _is(self._hold, now):
            return None
        before = set()
        for d in st["out"]:
            if d["of"] not in before and _is(d["next"], now):
                return d
            before.add(d["of"])
        return None

    def _drop_old(self, st: dict, now: float) -> None:
        old = [d for d in st["out"] if now - d["at"] > GIVE_UP_S]
        if old:
            st["out"] = [d for d in st["out"] if d not in old]
            print(f"webhook: {len(old)} message(s) were not received within "
                  "24 hours and are dropped", flush=True)
            self._save()

    def _went(self, st: dict, one: dict | None, why: Msg | None, down: bool,
              now: float) -> None:
        if why is None:
            if one:
                st["out"].remove(one)
            if self._down:
                # It is back: what waits, perhaps for an hour, goes now.
                for d in st["out"]:
                    d["next"] = now
            self._down = False
            st["last_ok"] = now
            # One that is refused each time is still trouble, whatever else
            # is received.
            if not any(d["tries"] for d in st["out"]):
                st.update(failed=None, since=None)
            if one or not self._written:
                self._save()
            return
        if not st["since"]:
            print(f"webhook: {why['en']}", flush=True)
        st.update(failed={"at": now, "why": why}, since=st["since"] or now)
        if down:
            self._hold = now + WAITS[0]
        if down or not one:         # a heartbeat refused: all of them are
            self._down = True
        if one:
            one["next"] = now + WAITS[min(one["tries"], len(WAITS) - 1)]
            one["tries"] += 1
            self._save()

    def failing(self, now: float | None = None) -> dict | None:
        """{host, since, why} once nothing has been received for a while."""
        hook = self.current()
        if not hook:
            return None
        with self._lock:
            st = self._load(hook)
            if not st["since"] or (now or time.time()) - st[
                    "since"] < FAILING_S:
                return None
            return {"host": outbound.host_of(hook["url"]),
                    "since": st["since"], "why": st["failed"]["why"]}


def _none() -> SettingsError:
    return SettingsError("No webhook is set.", "وب‌هوکی تنظیم نشده است.")
