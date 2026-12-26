"""The last change that the dashboard made in this server's list, and taking
it back.

What it was is kept in a small file beside the history: who, when, what, the
SHA-256 of the list before and after, and the backup that holds the one
before. Taking it back writes that backup, by the same way as every change,
and only while the list is still, to the byte, what the change had written:
an edit since then, by anybody, is never overwritten. It is a change itself
and the last one then, so it can be taken back too.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import secrets
import time

from . import i18n
from .sources import domains as dom

ACTION = "undo"
_FIELDS = {"ts": (int, float), "by": str, "action": str, "target": str,
           "of": str, "both": bool, "path": str, "before": str, "after": str,
           "backup": str}


class LastChange:
    def __init__(self, path: str):
        self.path = path

    def keep(self, change: dict, result: dict, domains: str) -> None:
        """`change`: action, target, by, both, and `of`, what an undo took
        back. `result`: what the write came to; if the list is the old one
        again, or was never touched, the last change is still the one before.
        Blocking for a moment."""
        wrote = result.get("wrote")
        if not wrote or not result.get("backup"):
            return
        data = {"ts": time.time(), "of": "", "both": False, **change,
                "path": os.path.realpath(domains), **wrote,
                "backup": os.path.basename(result["backup"])}
        try:
            fd = os.open(self.path + ".tmp",
                         os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with open(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
            os.replace(self.path + ".tmp", self.path)
        except OSError as exc:
            # The one before does not fit the list any more: it is refused.
            print(f"could not keep the last change in {self.path}: {exc}",
                  flush=True)

    def read(self) -> dict | None:
        try:
            with open(self.path, encoding="utf-8") as fh:
                got = json.load(fh)
            if all(isinstance(got[k], t) for k, t in _FIELDS.items()):
                return {k: got[k] for k in _FIELDS}
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return None

    def look(self, domains: str, backup_dir: str
             ) -> tuple[dict | None, dict | None, bytes, bytes]:
        """(the change, why it cannot be taken back or None, the list now,
        the list before it)."""
        change = self.read()
        if not change or change["path"] != os.path.realpath(domains):
            return None, i18n.UNDO_NONE, b"", b""
        try:
            with open(domains, "rb") as fh:
                now = fh.read()
        except OSError as exc:
            return change, i18n.failed_with(
                "The domain list cannot be read",
                "لیست دامنه‌ها خوانده نمی‌شود", exc), b"", b""
        if _sha(now) != change["after"]:
            return change, i18n.UNDO_CHANGED_SINCE, now, b""
        try:
            with open(os.path.join(
                    backup_dir, os.path.basename(change["backup"])),
                    "rb") as fh:
                before = fh.read()
        except OSError:
            before = b""
        if _sha(before) != change["before"]:
            return change, i18n.undo_no_backup(change["backup"]), now, b""
        if dom.sync_guard(before, now)["empty"]:
            return change, i18n.UNDO_EMPTY, now, before
        return change, None, now, before

    def shown(self, domains: str, backup_dir: str) -> dict:
        """For the page: the change with its diff, and whether it can be
        taken back."""
        change, why, now, before = self.look(domains, backup_dir)
        out: dict = {"change": None, "can": change is not None and not why,
                     "why": why, "diff": "", "names_same": False}
        if change:
            out["change"] = {k: change[k] for k in (
                "ts", "by", "action", "target", "of", "both", "backup")}
        if before:
            out["diff"] = _diff(before, now, "before", "after")[0]
            out["names_same"] = dom.same_names(before, now)
        return out

    def plan(self, domains: str, backup_dir: str, peer_name: str = ""
             ) -> dom.Plan:
        """`peer_name`: the other server, if there is one."""
        change, why, now, before = self.look(domains, backup_dir)
        plan = dom.Plan(token=secrets.token_urlsafe(18), action=ACTION,
                        target=(change or {}).get("target") or ACTION,
                        ok=False)
        if why or not change:
            plan.blockers.append(why or i18n.UNDO_NONE)
            return plan
        try:
            plan.file_mtime = os.path.getmtime(domains)
        except OSError as exc:
            plan.blockers.append(i18n.failed_with(
                "The domain list cannot be read",
                "لیست دامنه‌ها خوانده نمی‌شود", exc))
            return plan
        plan.file_sha256 = _sha(now)
        plan.rendered = before.decode("utf-8", "surrogateescape")
        plan.names_same = dom.same_names(now, before)
        plan.diff, more = _diff(now, before, "the list now",
                                "before the change")
        plan.undoes = change["action"]
        plan.about = f"undone: {change['action']} by {change['by']}"
        # What only one server got is taken back on that one only: the other
        # one never had the list from before it.
        plan.only_here = not change["both"]
        plan.notes.append(i18n.undo_what(
            change["action"], change["target"], change["by"], change["ts"]))
        guard = dom.sync_guard(before, now)
        if guard["shrink"]:
            plan.warnings.append(i18n.undo_shrink(guard))
        if more:
            plan.warnings.append(i18n.diff_cut(more))
        if peer_name:
            plan.warnings.append(
                i18n.undo_both(peer_name) if change["both"]
                else i18n.undo_only_here(peer_name))
        plan.ok = True
        return plan


def _sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _diff(a: bytes, b: bytes, of: str, to: str) -> tuple[str, int]:
    """The diff to look at, and how many lines of it are left out."""
    rows = list(difflib.unified_diff(
        *(dom._for_diff(x.decode("utf-8", "replace")) for x in (a, b)),
        fromfile=of, tofile=to, n=2))
    return ("".join(rows[:dom.DIFF_ROWS]),
            max(0, len(rows) - dom.DIFF_ROWS))
