"""Which list each service runs with, and "Activate again".

A service reads the list when it starts, so its start says which one it runs:
after the last change of the names in the file (its time, see
domains._put_in_place) and after the mark of a restart that is due
(domains.unread_path), or before.

"Activate again" is for when those do not agree: a service did not start
after a change, or one that runs is older than the list. It is no button to
restart things with. The list is not changed; the update script runs, and
then only the services that need it are restarted, each once. What still does
not work after that is said, and left to a person.
"""

from __future__ import annotations

import os
import secrets
from collections.abc import Callable, Sequence

from .. import i18n
from . import domains as dom
from .sysinfo import STALE_TOLERANCE_S

ACTION = "activate"
# What the operator types: there is no name to repeat.
TARGET = "activate-again"


def _time(path: str) -> float | None:
    try:
        return os.path.getmtime(path) if path else None
    except OSError:
        return None


def look(domains: str, restart: Sequence[str], staleness_unit: str,
         table: str, services: Sequence[dict]) -> dict:
    """{needed, units, services: [{unit, runs}], message}.

    `runs`: `this` list, an `older` one, `down`, or `unknown`. `units` need
    it: they run an older list, or are down since a change of it. A service
    that is down for another reason is not among them. `table`: the file that
    the update script makes for `staleness_unit`."""
    mark = dom.unread(domains)
    listed, made = _time(domains), _time(table)
    # The update script failed, and has not worked since.
    unmade = bool(mark and mark.unmade and made and made <= mark.at)
    rows, need = [], []
    for sv in services:
        unit, started = sv["unit"], sv.get("started_at")
        marked = mark is not None and mark.covers(unit)
        if started:
            newer = (listed, mark.at if mark and marked else None,
                     made if unit == staleness_unit else None)
            runs = "older" if (unmade and marked) or any(
                t and t > started + STALE_TOLERANCE_S
                for t in newer) else "this"
        else:
            runs = "down" if sv.get("state") == "down" else "unknown"
        rows.append({"unit": unit, "runs": runs})
        if runs == "older" or (runs == "down" and marked):
            need.append(unit)
    return {"needed": bool(need), "units": need, "services": rows,
            "message": i18n.runs_now(rows) if need else None}


def settled(mark: dom.Unread | None, now: dict) -> bool:
    """There is a mark, and every service it is about has read the list
    since: restarted here, or by hand. It must go then, or it would call the
    next one that stops a service that did not start after a change."""
    return mark is not None and all(
        sv["runs"] == "this" for sv in now["services"]
        if mark.covers(sv["unit"]))


def build_plan(domains: str, restart: Sequence[str], script: str,
               now: dict) -> dom.Plan:
    """`now`: a fresh look()."""
    plan = dom.Plan(token=secrets.token_urlsafe(18), action=ACTION,
                    target=TARGET, ok=False)
    pf = dom.parse(domains)
    if pf.error:
        plan.blockers.append(i18n.failed_with(
            "The domain list cannot be read", "لیست دامنه‌ها خوانده نمی‌شود",
            pf.error))
    elif now.get("error"):
        plan.blockers.append(i18n.activate_not_known(now["error"]))
    elif not now["needed"]:
        plan.blockers.append(i18n.ACTIVATE_NOTHING)
    elif not pf.entries:
        plan.blockers.append(i18n.ACTIVATE_EMPTY)
    if plan.blockers:
        return plan
    plan.file_mtime, plan.file_sha256 = pf.mtime, pf.sha256
    plan.units = [u for u in restart if u in now["units"]]
    plan.about = ", ".join(plan.units)
    plan.notes += [i18n.on_disk(len(pf.entries), pf.mtime),
                   i18n.runs_now(now["services"])]
    if others := [u for u in now["units"] if u not in restart]:
        plan.warnings.append(i18n.activate_not_ours(others))
    plan.warnings.append(i18n.activate_does(script, plan.units))
    plan.ok = True
    return plan


def run(plan: dom.Plan, domains: str, backup_dir: str, script: str,
        restart: Sequence[str], table: str, looked: Callable[[], dict],
        timeout: int = 120) -> dict:
    """The update script, then each service of the plan that still needs it:
    the script may have restarted some itself. `looked`: a fresh look()."""
    result: dict = {"ok": False, "steps": [], "backup": None, "error": None}
    with dom.writing(domains) as mine:
        if not mine:
            result["error"] = i18n.LIST_BEING_WRITTEN
            return result
        now = looked()
        result["error"] = (
            i18n.activate_not_known(now["error"]) if now.get("error")
            else i18n.PLAN_OTHER_ROUTE if plan.action != ACTION
            else i18n.apply_blocked() if not plan.ok
            else dom.changed_since(plan, domains)
            or (None if now["needed"] else i18n.ACTIVATE_NOTHING)
            # Another one has stopped, or is back: not what was confirmed.
            or (None if plan.units == [u for u in restart
                                       if u in now["units"]]
                else i18n.ACTIVATE_OTHER))
        if not result["error"]:
            _run_locked(plan, domains, backup_dir, script, table, looked,
                        now, timeout, result)
    return result


def _run_locked(plan: dom.Plan, domains: str, backup_dir: str, script: str,
                table: str, looked: Callable[[], dict], now: dict,
                timeout: int, result: dict) -> None:
    def step(name: str, ok: bool, detail: str = "") -> bool:
        result["steps"].append({"name": name, "ok": ok,
                                "detail": detail[-4000:]})
        return ok

    def ended(error: i18n.Msg | None) -> None:
        """What is on the disk and what each service runs with, now."""
        now = looked()
        if now.get("error"):
            error = error or i18n.activate_not_known(now["error"])
        elif settled(dom.unread(domains), now):
            dom._unread(domains, False)
        if not error and now["needed"]:
            error = i18n.activate_still(now["units"])
        result.update(ok=not error, error=error, services=now["services"],
                      said=[plan.notes[0], *([i18n.runs_now(now["services"])]
                              if now["services"] else [])])

    try:
        result["backup"] = dom.backup(domains, backup_dir)
        step("backup", True, result["backup"])
    except OSError as exc:
        result["error"] = i18n.backup_failed(str(exc))
        step("backup", False, str(exc))
        return
    # Of which it is not known whether they have read it stay marked.
    mark = dom.unread(domains)
    due = now["units"] + [
        sv["unit"] for sv in now["services"] if sv["runs"] == "unknown"
        and mark is not None and mark.covers(sv["unit"])]
    was = dom.made_table(table) if table else None
    rc, out = dom._run([script], timeout)
    if not step("update-script", rc == 0, out):
        dom._unread(domains, True, due, unmade=True)
        ended(i18n.activate_script_failed(script, rc))
        return
    # The same names in it as before: who has read them missed nothing.
    dom.keep_time(table, was)
    # The script may have restarted some. The others have yet to read the
    # list, whatever happens to this process: who starts from now on has.
    runs = {sv["unit"]: sv["runs"] for sv in looked()["services"]}
    due = [u for u in due if runs.get(u) != "this"]
    dom._unread(domains, bool(due), due)
    failed: list[str] = []
    for unit in plan.units:
        if runs.get(unit) == "this":
            step(f"restarted-by-script {unit}", True)
            continue
        if failed and runs.get(unit) != "down":
            # Something is wrong with this list or this machine: what runs
            # goes on.
            step(f"left-running {unit}", True, "another one did not start")
            continue
        rc, out = dom._run(["systemctl", "restart", unit],
                           dom.RESTART_TIMEOUT_S)
        if not step(f"restart {unit}", rc == 0, out):
            failed.append(unit)
    ended(i18n.activate_failed(failed) if failed else None)
