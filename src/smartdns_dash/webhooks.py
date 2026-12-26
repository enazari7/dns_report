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
from .store import Store, Unreadable, graded, worse_than

KEY = "webhook"                 # in the history's meta table
HEARTBEAT_S = 300
WAITS = (10, 30, 60, 300, 900, 3600)
GIVE_UP_S = 86400
MOST = 200                      # that wait; what else there is, is told later
LOST_S = 3600                   # so long an event may not be found
UNREAD_S = 600                  # so long its own state may not be read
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


def _is(at: float, now: float, wait: float) -> bool:
    """Has it come? It was at most `wait` away when it was set: if it is
    further now, the clock was put back since."""
    return now >= at or at - now > wait


def _due(d: dict, now: float) -> bool:
    """The next try of a message."""
    tried = d["tries"]
    return _is(d["next"], now,
               WAITS[min(tried, len(WAITS)) - 1] if tried else 0)


def _worse(a: str, than: str) -> bool:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return order.get(a, 9) < order.get(than, 9)


class NotYet(Exception):
    """What is known of the webhook cannot be read just now."""


class Webhook:
    def __init__(self, cfg: Config, store: Store | None = None,
                 planned: Callable[[], dict | None] = lambda: None):
        self.cfg, self.store, self.planned = cfg, store, planned
        self.file = systems.kept(cfg.path)
        self._lock = threading.Lock()
        self._state: dict | None = None
        self._written = True
        self._beat = 0.0            # when the next heartbeat is due
        self._hold = 0.0            # nothing is sent before this
        self._down = False          # nobody was there the last time
        self._full = False          # MOST wait, and there is more to tell
        self._unread = 0.0          # since when its state cannot be read
        self.stopping = False

    # -- what is set -----------------------------------------------------
    def current(self) -> dict | None:
        return self.file.get()["webhook"]

    def set(self, url: str, pin: str, by: str) -> str:
        """The secret, which is shown this once. What waited for another
        address is dropped, and what is open now is told anew."""
        if why := self.blind():
            raise SettingsError(why["en"], why["fa"])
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

    def blind(self) -> Msg | None:
        """Why it would tell of no problem, and yet say every five minutes
        that this server is alive."""
        if not self.cfg.history_enabled:
            return M(
                "The history is switched off ([history] enabled in "
                "config.ini): this server remembers no problems, so the "
                "webhook would tell of none and still say that all is well.",
                "تاریخچه خاموش است (enabled در بخش [history] فایل config.ini): "
                "این سرور هیچ مشکلی را به یاد نمی‌آورد، پس وب‌هوک از هیچ مشکلی "
                "خبر نمی‌دهد و باز هم می‌گوید همه چیز خوب است.")
        if not self.cfg.alerts_enabled:
            return M(
                "Alerts are switched off ([alerts] enabled in config.ini): "
                "the webhook would tell of no new problem and still say that "
                "all is well.",
                "هشدارها خاموش‌اند (enabled در بخش [alerts] فایل config.ini): "
                "وب‌هوک از هیچ مشکل تازه‌ای خبر نمی‌دهد و باز هم می‌گوید همه "
                "چیز خوب است.")
        return None

    def view(self) -> dict:
        """For admins. The state is the running service's, or, from a
        command, what that has written down."""
        hook = self.current()
        if not hook:
            return {"set": False, "every_s": HEARTBEAT_S}
        with self._lock:
            try:
                st = self._load(hook)
            except NotYet:
                return {"set": True, "every_s": HEARTBEAT_S,
                        "blind": self.blind(), "waiting": None,
                        "last_ok": None, "failed": None, "since": None,
                        **{k: hook[k] for k in ("url", "pin", "by",
                                                "created")}}
            return {"set": True, "every_s": HEARTBEAT_S,
                    "blind": self.blind(),
                    **{k: hook[k] for k in ("url", "pin", "by", "created")},
                    "waiting": len(st["out"]), "last_ok": st["last_ok"],
                    "failed": st["failed"], "since": st["since"]}

    # -- what there is to tell --------------------------------------------
    def _load(self, hook: dict) -> dict:
        """What is known of this webhook. Called with the lock. NotYet: that
        cannot be read just now, and is not to be taken for nothing."""
        if self._state is None:
            kept = self._kept()
            try:
                self._state = json.loads(kept or "null")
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

    def _kept(self) -> str | None:
        """What was written down. A history that is off or broken has
        nothing; one that is only busy is asked again, for UNREAD_S."""
        if not self.store or not self.store.enabled:
            return None
        try:
            with self.store.reading() as read:
                got = read("SELECT value FROM meta WHERE key = ?", (KEY,))
            return got[0]["value"] if got else None
        except Unreadable:
            self._unread = self._unread or time.monotonic()
            if time.monotonic() - self._unread < UNREAD_S:
                raise NotYet from None
            return None

    def _save(self) -> None:
        """Called with the lock."""
        self._written = bool(self.store and self.store.set_meta(
            KEY, json.dumps(self._state, ensure_ascii=False)))

    def _delivery(self, event: str, alert: dict | None, now: float) -> dict:
        work = self.planned()
        return {"id": str(uuid.uuid4()), "event": event,
                "server": {"name": self.cfg.display_name,
                           "public_ip": self.cfg.spoof_ip,
                           "version": __version__},
                "sent_at": iso(now),
                # Until then no problem is told: somebody works on it.
                "planned_work_until": iso(work["until"]) if work else None,
                "alert": alert}

    def note(self, open_events: list[dict],
             ended: Callable[[str, float], dict | None],
             now: float | None = None,
             hold: Callable[[dict], bool] = lambda _ev: False) -> None:
        """After every look at what is wrong: what began, got worse or is
        over since the last one. `ended(fingerprint, started_at)` is an event
        that is not among the open ones.

        `told` has what was told or waits. A problem that is not in it is told
        at the next look, for as long as it is true: so what there is no room
        for now, or was given up, is not forgotten. `hold(event)`: not to be
        told yet, see alerts.dispatch()."""
        hook = self.current()
        if not hook:
            return
        now = now or time.time()
        with self._lock:
            try:
                st = self._load(hook)
            except NotYet:
                return
            told, out = st["told"], []
            here = {_of(e): e for e in open_events
                    if e["fingerprint"] not in UNTOLD | {FAILING}}
            room = MOST - len(st["out"])
            full = False
            for key in [k for k in told if k not in here]:
                if len(out) >= room:
                    full = True
                    break
                was = told[key]
                began, _, fingerprint = key.partition(" ")
                ev = ended(fingerprint, float(began))
                if ev is None or not ev["resolved_at"]:
                    # Not found, or open after all: a read did not work, and
                    # the next may. After an hour it is not there any more.
                    if now - was.setdefault("lost", now) > LOST_S:
                        del told[key]
                        self._written = False
                    continue
                del told[key]
                out.append((key, "alert.resolved", {**ev, "id": was["id"]}))
            for key, ev in here.items():
                was = told.get(key)
                # Worse in its severity, or in what the store takes for worse
                # and has told again: one more address, say, or a token that
                # has not only little time left but none.
                at = ev.get("worse_at")
                # While nobody was told, it may have got better again.
                state = graded(ev)
                worse = was is not None and (
                    _worse(ev["severity"], was["severity"])
                    or (at or 0) > (was.get("worse_at") or 0)
                    and ("as" not in was or worse_than(was["as"], state)))
                if (was is None or worse) and hold(ev):
                    continue
                if was and not worse and was["severity"] == ev["severity"]:
                    was.pop("lost", None)
                    if was.get("as") != state:
                        was.update(worse_at=at, **{"as": state})
                        self._written = False
                    continue
                if len(out) >= room and (was is None or worse):
                    full = True
                    continue
                told[key] = {"id": was["id"] if was else ev["id"],
                             "severity": ev["severity"], "worse_at": at,
                             "as": state}
                if was is None or worse:
                    out.append((key, "alert.escalated" if was
                                else "alert.opened",
                                {**ev, "id": told[key]["id"]}))
                else:
                    self._written = False
            for key, event, ev in out:
                st["out"].append({
                    "of": key, "tries": 0, "next": now, "at": now,
                    "body": self._delivery(event, alert(ev), now)})
            if full and not self._full:
                print(f"webhook: {MOST} messages wait; what else there is to "
                      "tell is told when there is room", flush=True)
            self._full = full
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
                self._may(now) and (_is(self._beat, now, HEARTBEAT_S) or any(
                    _due(d, now) for d in st["out"])))

    def _may(self, now: float) -> bool:
        return _is(self._hold, now, WAITS[0])

    def step(self, now: float | None = None) -> None:
        """Send what is due, one after the other."""
        for _ in range(AT_ONCE):
            # Each time: it may be removed by now, or have another secret.
            hook = self.current()
            if self.stopping or not hook:
                return
            at = now or time.time()
            with self._lock:
                try:
                    st = self._load(hook)
                    self._drop_old(st, at)
                    one = self._next(st, at)
                except NotYet:          # it is alive all the same
                    st = one = None
                beat = (one is None and _is(self._beat, at, HEARTBEAT_S)
                        and self._may(at))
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
                if st is None and down:
                    self._hold = at + WAITS[0]
                if st is None or st is not self._state:
                    return                      # another address by now
                self._went(st, one, why, down, at)

    def _next(self, st: dict, now: float) -> dict | None:
        """The first that is due and has nothing of the same event before
        it."""
        if not self._may(now):
            return None
        before = set()
        for d in st["out"]:
            if d["of"] not in before and _due(d, now):
                return d
            before.add(d["of"])
        return None

    def _drop_old(self, st: dict, now: float) -> None:
        """What is still wrong then is told anew (note()); and an end whose
        beginning goes, goes with it."""
        old = [d for d in st["out"] if now - d["at"] > GIVE_UP_S]
        if not old:
            return
        never = {d["of"] for d in old if d["body"]["event"] == "alert.opened"}
        for d in old:
            st["told"].pop(d["of"], None)
        gone = {d["body"]["id"] for d in old}
        before = len(st["out"])
        st["out"] = [d for d in st["out"] if d["of"] not in never
                     and d["body"]["id"] not in gone]
        print(f"webhook: {before - len(st['out'])} message(s) were not "
              "received within 24 hours and are dropped; what is still wrong "
              "is told anew", flush=True)
        self._save()

    def _went(self, st: dict, one: dict | None, why: Msg | None, down: bool,
              now: float) -> None:
        if why is None:
            if one:
                st["out"] = [d for d in st["out"] if d is not one]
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
            try:
                st = self._load(hook)
            except NotYet:
                return None
            if not st["since"] or (now or time.time()) - st[
                    "since"] < FAILING_S:
                return None
            return {"host": outbound.host_of(hook["url"]),
                    "since": st["since"], "why": st["failed"]["why"]}


def _none() -> SettingsError:
    return SettingsError("No webhook is set.", "وب‌هوکی تنظیم نشده است.")
