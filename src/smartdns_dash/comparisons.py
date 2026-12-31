"""How the comparisons of the two servers' lists went that the dashboard made
by itself: the last one that worked, and the tries since then that did not.

In a small file beside the history, so that a restart changes neither what
the page shows nor when the warning about it opens and ends. The file is of
one other server: one of another server, or that cannot be read, counts as
none. A comparison somebody asked for is not kept here; that it worked is.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time

# So many tries in a row that did not work, each about an hour after the one
# before; one made sooner (while the two differ it is every few minutes)
# belongs to the same try.
TRIES = 3
TRY_S = 2700
# And so long without any that worked.
LATE_S = 86400

_COUNTS = ("only_here", "only_there", "regrouped")


def brief(diff: dict) -> dict:
    """What is shown of a comparison (sources.peer.compare)."""
    return {"in_sync": diff.get("in_sync") is True,
            # The same names; other lines (comments, groups) may not be.
            "same_file": (diff.get("in_sync") is True and
                          diff.get("my_sha256") == diff.get("their_sha256")),
            "only_here": len(diff.get("only_mine") or []),
            "only_there": len(diff.get("only_theirs") or []),
            # Since 1.19.0: names that both have, in another group there.
            "regrouped": len(diff.get("regrouped") or [])}


def age(ts: float, now: float) -> float:
    """In seconds. None below zero: the clock may have been set back."""
    return max(0.0, now - ts)


def _time(x: object) -> float:
    ts = float(x)                                   # type: ignore[arg-type]
    if isinstance(x, bool) or not math.isfinite(ts):
        raise ValueError("not a time")
    return ts


def _reason(x: object) -> dict | str:
    if isinstance(x, dict):
        return {"en": str(x["en"]), "fa": str(x["fa"])}
    return str(x)


class Comparisons:
    def __init__(self, path: str, read_only: bool = False):
        self.path = path
        self.read_only = read_only
        self._lock = threading.Lock()
        self._kept = self._read()

    def _read(self) -> dict | None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                got = json.load(fh)
            good, failed = got.get("good"), got.get("failed")
            return {
                "args": tuple(got["args"]), "since": _time(got["since"]),
                "worked": (None if got.get("worked") is None
                           else _time(got["worked"])),
                "tries": int(got.get("tries") or 0),
                "counted": (None if got.get("counted") is None
                            else _time(got["counted"])),
                "outdated": got.get("outdated") is True,
                "good": good and {
                    "ts": _time(good["ts"]),
                    "in_sync": good["in_sync"] is True,
                    "same_file": good["same_file"] is True,
                    **{k: int(good.get(k) or 0) for k in _COUNTS},
                    "sha256": str(good.get("sha256") or "")},
                "failed": failed and {"ts": _time(failed["ts"]),
                                      "reason": _reason(failed["reason"])},
            }
        except (OSError, ValueError, KeyError, TypeError, AttributeError,
                OverflowError):
            return None

    def _write(self) -> None:
        """A file that cannot be written is no matter: until the next start
        this process knows it all the same."""
        if self.read_only:
            return
        tmp = self.path + ".tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with open(fd, "w", encoding="utf-8") as fh:
                json.dump(self._kept, fh)
            os.replace(tmp, self.path)
        except OSError as exc:
            print("could not keep how the two lists compared in "
                  f"{self.path}: {exc}", flush=True)

    def _of(self, args: tuple) -> dict:
        """The record of this other server, a new one if there is none."""
        if self._kept is None or self._kept["args"] != args:
            self._kept = {"args": args, "since": time.time(), "worked": None,
                          "tries": 0, "counted": None, "outdated": False,
                          "good": None, "failed": None}
        return self._kept

    def begin(self, args: tuple) -> None:
        """From now on this other server's list is compared."""
        with self._lock:
            if self._kept is None or self._kept["args"] != args:
                self._of(args)
                self._write()

    def drop_other(self, args: tuple) -> None:
        """The settings changed: what is kept of another server goes."""
        with self._lock:
            if self._kept is None or self._kept["args"] == args:
                return
            self._kept = None
            if not self.read_only:
                try:
                    os.unlink(self.path)
                except OSError:
                    pass                # it says itself which one it is of

    def worked(self, args: tuple, diff: dict, by_itself: bool) -> None:
        now = time.time()
        with self._lock:
            kept = self._of(args)
            kept.update(worked=now, tries=0, counted=None)
            if by_itself:
                kept.update(failed=None, outdated=False, good={
                    "ts": now, **brief(diff),
                    "sha256": str(diff.get("my_sha256") or "")})
            self._write()

    def did_not(self, args: tuple, reason: dict | str) -> None:
        now = time.time()
        with self._lock:
            kept = self._of(args)
            kept["failed"] = {"ts": now, "reason": reason}
            if (kept["counted"] is None
                    or not 0 <= now - kept["counted"] < TRY_S):
                kept.update(tries=kept["tries"] + 1, counted=now)
            self._write()

    def outdated(self, args: tuple) -> None:
        """The other server's list was written since, or may have been."""
        with self._lock:
            kept = self._kept
            if (kept and kept["args"] == args and kept["good"]
                    and not kept["outdated"]):
                kept["outdated"] = True
                self._write()

    def shown(self, args: tuple, sha256: str | None) -> dict | None:
        """The last one for the page. `sha256`: of this server's list as it
        is now. `stale`: one of the two lists is another one by now."""
        with self._lock:
            kept = dict(self._kept or {})
        if kept.get("args") != args:
            return None
        now, good, failed = time.time(), kept["good"], kept["failed"]
        if not good and not failed:
            return None
        out: dict = {"ts": None, "age_s": None}
        if good:
            out = {"ts": good["ts"], "age_s": age(good["ts"], now),
                   **{k: good[k] for k in ("in_sync", "same_file", *_COUNTS)},
                   "stale": kept["outdated"] or good["sha256"] != sha256}
        if failed:
            out["failed"] = {**failed, "age_s": age(failed["ts"], now)}
        return out

    def trouble(self, args: tuple, up_s: float) -> tuple[str, str] | None:
        """Why this is worth a warning, and since which try: `late` (none
        worked for a day) or `tries` (several in a row did not). Not only
        because the dashboard was off for a day: a try must have failed
        since, or this process (up for `up_s`) have made none all day."""
        with self._lock:
            kept = dict(self._kept or {})
        if kept.get("args") != args:
            return None
        seen = str((kept["failed"] or {}).get("ts") or "")
        last = kept["since"] if kept["worked"] is None else kept["worked"]
        if (time.time() - last > LATE_S
                and (kept["tries"] or up_s > LATE_S)):
            return "late", seen
        return ("tries", seen) if kept["tries"] >= TRIES else None
