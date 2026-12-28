"""Switching the activity log on and off, and how much of it is kept: one
implementation for `smartdns-dashboard activity on|off|set` and for the
Logs place's settings.

Each function decides and checks; it writes nothing. The CLI writes the
changes with `settings.write` and restarts the service; the panel writes
them through the running service's `trial.change`. Both keep a backup of
the config and say what changed in the audit log.

    switch(cfg, on)                   the change, after the capture test
    policy_from(values)               a Policy, or a Refusal saying why not
    interfaces_from(value)            the interface names, checked
    changes(cfg, pol, names)          only what differs from now
    preview(cfg, pol, now)            what it keeps, and deletes at once
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from ..config import Config
from ..i18n import M, Msg, fa
from . import collector, overview, store
from .capture import CaptureError


class Refusal(Exception):
    """Nothing was changed, and this is why."""

    def __init__(self, en: str, fa: str):
        super().__init__(en)
        self.msg: Msg = M(en, fa)


@dataclass
class Change:
    """What to write, and what the audit log says about it."""
    changes: list[tuple[str, str, str]]
    action: str
    detail: str
    said: list[str] = field(default_factory=list)


def self_test(cfg: Config) -> tuple[bool, str]:
    """Open the capture once, where the collector would, and close it."""
    try:
        cap, choice = collector.open_capture(cfg)
    except CaptureError as exc:
        return False, str(exc)
    cap.close()
    return True, (f"the network capture opens on "
                  f"{', '.join(n for n in choice.interfaces if n not in choice.missing)}"
                  f" ({choice.why()})" + "".join(
                      f"; not on {n}: {why}" for n, why in
                      choice.missing.items()))


def switch(cfg: Config, on: bool) -> Change:
    """Recording on, after the same self-test as `activity on`, or off."""
    said = []
    if on:
        ok, why = self_test(cfg)
        if not ok:
            # The capture's own words, as `activity on` has always said.
            raise Refusal(why, f"ضبط شبکه باز نمی‌شود: {why}")
        said.append(f"self-test: {why}")
    return Change(
        [("activity", "enabled", "true" if on else "false")],
        "activity:" + ("on" if on else "off"),
        "the activity log is " + ("on: recording starts with the dashboard"
                                  if on else "off: nothing new is recorded"),
        said)


def _number(values: dict, key: str, kind: type, lo: float, hi: float):
    v = values.get(key)
    if isinstance(v, str):
        try:
            v = kind(v.strip())
        except ValueError:
            v = None
    if isinstance(v, bool) or not isinstance(v, int | float):
        raise Refusal(f"{key} is not a number.", f"{key} عدد نیست.")
    if kind is int and v != int(v):
        raise Refusal(f"{key} must be a whole number.",
                      f"{key} باید عدد صحیح باشد.")
    if not lo <= v <= hi:
        raise Refusal(f"{key} must be {lo:g} to {hi:g}.",
                      f"{key} باید از {fa(f'{lo:g}')} تا {fa(f'{hi:g}')} باشد.")
    return kind(v)


def policy_from(values: dict) -> store.Policy:
    """The same limits as the config file's own check."""
    hot = _number(values, "hot_days", int, 1, 3660)
    keep = _number(values, "keep_days", int, 1, 3660)
    if keep < hot:
        raise Refusal("The days kept in all cannot be fewer than the "
                      "fast-search days.",
                      "روزهای نگه‌داری نمی‌تواند از روزهای جست‌وجوی سریع کمتر "
                      "باشد.")
    at = values.get("at_limit")
    if at not in store.AT_LIMIT:
        raise Refusal("At the limit: delete-oldest or stop.",
                      "در حد: delete-oldest یا stop.")
    return store.Policy(hot, keep, _number(values, "max_gb", float, 0, 100000),
                        _number(values, "max_share", float, 0, 90), at)


def interfaces_from(value) -> list[str]:
    """`eth0, ens192`, or a list; empty: find them by itself."""
    if value is None:
        return []
    items = value if isinstance(value, list) else str(value).replace(
        ",", " ").split()
    out = []
    for name in items:
        name = str(name).strip()
        if not name:
            continue
        if (len(name) > 15 or name in (".", "..") or name == "lo"
                or not all(ch.isalnum() or ch in "-_." for ch in name)):
            raise Refusal(f"{name!r} is not an interface name that can be "
                          "recorded.",
                          f"{name!r} نام رابطی نیست که بشود ثبتش کرد.")
        if name not in out:
            out.append(name)
    if len(out) > 8:
        raise Refusal("At most 8 interfaces.", "حداکثر ۸ رابط.")
    return out


def _text(v) -> str:
    if isinstance(v, float):
        return f"{v:g}"
    return str(v)


def changes(cfg: Config, pol: store.Policy,
            names: list[str] | None = None) -> Change:
    """The keys that differ from what runs now."""
    now = store.Policy.of(cfg)
    out = [("activity", k, _text(getattr(pol, k)))
           for k in ("hot_days", "keep_days", "max_gb", "max_share",
                     "at_limit")
           if getattr(pol, k) != getattr(now, k)]
    if names is not None and names != cfg.activity_interfaces:
        out.append(("activity", "interfaces", ", ".join(names)))
    if not out:
        raise Refusal("Nothing to change: that is how it is set already.",
                      "چیزی برای تغییر نیست: همین حالا همین‌طور تنظیم است.")
    return Change(out, "activity:settings",
                  "how the activity log is kept: "
                  + ", ".join(f"{k} = {v}" for _, k, v in out))


def preview(cfg: Config, pol: store.Policy, now: float | None = None
            ) -> dict:
    """What `pol` keeps from now on, and what it deletes at once."""
    now = time.time() if now is None else now
    base = cfg.activity_dir
    have = store.days(base) if os.path.isdir(base) else {}
    total, _free = overview._disk(base)
    # By the server's clock, also while housekeeping does not believe it yet
    # (store.Clock): it will tomorrow, and what goes then is confirmed now.
    p = overview.plan(have, store.day_of(now), pol, total)
    gone = sum(have[d]["bytes"] for d in p["delete_now"] if d in have)
    return {**p, "delete_bytes": gone, "needs_confirm": bool(p["delete_now"])}


def current(cfg: Config, section: str, key: str) -> str:
    """What runs now, the way the file would say it (for the diff)."""
    value = getattr(cfg, f"activity_{key}" if section == "activity"
                    else key)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return ", ".join(value)
    return _text(value)


def confirmed(cfg: Config, typed: str | None) -> bool:
    """A deletion, or switching recording off, is confirmed by typing the
    server's name."""
    return (typed or "").strip() == cfg.display_name
