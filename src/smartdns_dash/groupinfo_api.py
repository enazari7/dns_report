"""The routes of what the admins say about the groups (groupinfo.py). None
of them touches the domain list.

    /api/groups/said           GET: the kinds, and what was said of each group
    /api/groups/names          GET: the names that an admin has put into a part
    /api/groups/kind           one group's kind
    /api/groups/say            of one group or several: kind, important,
                               platforms, a name for people
    /api/groups/kinds          a kind of one's own, new or changed
    /api/groups/kinds/remove   its groups are "not said yet" again
    /api/groups/part           a name is always a download, or always play
    /api/groups/export         all of it as one file for the other servers
    /api/groups/import/preview what such a file would change
    /api/groups/import         and it is kept
"""

from __future__ import annotations

import asyncio

from fastapi import Depends, FastAPI, HTTPException, Request

from . import groupinfo, i18n
from .bodylimit import body_of
from .i18n import M
from .settings_api import Guards, recorder, who_said
from .sources import domains as dom
from .state import AppState

NO_GROUP = M("There is no such group.", "چنین گروهی نیست.")
MOST_AT_ONCE = 1000
MOST_TARGET = 300               # of what was sent, in the audit log
TOO_MANY = M(f"At most {MOST_AT_ONCE} groups at a time.",
             f"هر بار حداکثر {i18n.fa(MOST_AT_ONCE)} گروه.")


def register(app: FastAPI, state: AppState, guards: Guards,
             session_of) -> None:
    session, operator = guards.session, guards.operator

    def anybody(request: Request) -> dict:
        sess = session_of(request)
        if not sess:
            raise HTTPException(401, "not authenticated")
        return sess

    recorded, about = recorder(state, guards), state.choices.about

    def noted(entry, was: dict, now: dict, groups) -> None:
        entry.diff = "\n".join(groupinfo.lines(was, now, groups))

    async def names_now() -> set[str]:
        """Of the list as it is now: without traffic nobody else has read
        it since it was changed."""
        await asyncio.to_thread(state.regroup)
        return state.groups.names()

    async def say(entry, groups: list[str], by: str, **what) -> None:
        have = await names_now()
        groups = list(dict.fromkeys(dom.group_key(g) for g in groups))
        entry.target = ", ".join(groups[:5])[:MOST_TARGET] + (
            f" +{len(groups) - 5}" if len(groups) > 5 else "")
        if not groups or any(g not in have for g in groups):
            raise HTTPException(404, NO_GROUP)
        was, now = await asyncio.to_thread(
            lambda: about.say(groups, by, **what))
        noted(entry, was, now, groups)
        state.first.clear()

    @app.get("/api/groups/said")
    async def api_groups_said(sess: dict = Depends(anybody)):
        """The Logs account's page writes groups, too: their names for
        people, and nothing else of them."""
        names = await names_now()
        if (sess.get("r") or "operator") == "logs":
            said = await asyncio.to_thread(about.said, names)
            return {"v": state.said_version(), "kinds": [], "platforms": [],
                    "groups": {g: {"kind": "", "pin": False, "platforms": [],
                                   "en": it["en"], "fa": it["fa"]}
                               for g, it in said["groups"].items()
                               if it["en"] or it["fa"]}}
        return await asyncio.to_thread(lambda: guards.shown(sess, "said", {
            "v": state.said_version(), "all": sorted(names),
            "platforms": groupinfo.PLATFORMS, "most": groupinfo.MOST_KINDS,
            "offered": about.offered(), **about.said(names)}))

    @app.get("/api/groups/names")
    async def api_groups_names(sess: dict = Depends(session)):
        """Those on the list now."""
        def work() -> dict:
            rows = [{"sni": n, "group": state.groups.listed(n),
                     **who_said(sess, it)}
                    for n, it in sorted(about.parts().items())]
            return {"names": [r for r in rows if r["group"] is not None],
                    "most": groupinfo.MOST_PARTS}
        return await asyncio.to_thread(
            lambda: guards.shown(sess, "groups", work()))

    @app.post("/api/groups/kind")
    async def api_groups_kind(request: Request,
                              sess: dict = Depends(operator)):
        """\"\": not said any more."""
        async with recorded(request, sess, "group:kind") as entry:
            body = await body_of(request, group=str, kind=str)
            kind = body.get("kind") or ""
            entry.detail = kind or "not said"
            await say(entry, [body.get("group") or ""], entry.actor,
                      kind=kind)
        return {"ok": True}

    @app.post("/api/groups/say")
    async def api_groups_say(request: Request,
                             sess: dict = Depends(operator)):
        """A field that is not there stays as it is. `add` and `drop`:
        platforms, for several groups that have different ones."""
        async with recorded(request, sess, "group:say") as entry:
            body = await body_of(request, groups=list, kind=str, pin=bool,
                                 platforms=list, add=list, drop=list,
                                 en=str, fa=str)
            groups = body.get("groups") or []
            lists = [body.get(k) or () for k in ("platforms", "add", "drop")]
            if len(groups) > MOST_AT_ONCE:
                raise HTTPException(400, TOO_MANY)
            if not all(
                    isinstance(x, str) for x in (*groups, *sum(
                        map(list, lists), []))):
                raise HTTPException(400, NO_GROUP)
            what = {k: body.get(k) for k in ("kind", "pin", "platforms", "en",
                                             "fa")}
            entry.detail = ", ".join(k for k in (
                "kind", "pin", "platforms", "add", "drop", "en", "fa")
                if body.get(k) is not None)
            if len(groups) > 1 and (what["en"] or what["fa"]):
                raise HTTPException(400, M(
                    "A name for people is given to one group at a time.",
                    "نام نمایشی را هر بار به یک گروه می‌شود داد."))
            await say(entry, groups, entry.actor, **what,
                      add=lists[1], drop=lists[2])
        return {"ok": True}

    @app.post("/api/groups/kinds")
    async def api_groups_kinds(request: Request,
                               sess: dict = Depends(operator)):
        async with recorded(request, sess, "group:kinds") as entry:
            body = await body_of(request, id=str, en=str, fa=str, colour=int)
            en, fa = body.get("en") or "", body.get("fa") or ""
            entry.target = en[:groupinfo.NAME_MOST]
            key, was, now = await asyncio.to_thread(
                about.keep_kind, body.get("id") or None, en, fa,
                body.get("colour") or 0, entry.actor)
            noted(entry, was, now, ())
            state.first.clear()
        return {"ok": True, "id": key}

    @app.post("/api/groups/kinds/remove")
    async def api_groups_kinds_remove(request: Request,
                                      sess: dict = Depends(operator)):
        async with recorded(request, sess, "group:kinds-remove") as entry:
            body = await body_of(request, id=str)
            gone, was, now = await asyncio.to_thread(
                about.drop_kind, body.get("id") or "")
            entry.target = was["own_kinds"][body["id"]]["en"]
            have = state.groups.names()
            gone = [g for g in gone if g in have]
            entry.detail = f"{len(gone)} groups are not said yet again"
            noted(entry, was, now, gone)
            state.first.clear()
        return {"ok": True, "groups": gone}

    @app.post("/api/groups/part")
    async def api_groups_part(request: Request,
                              sess: dict = Depends(operator)):
        """`part` "download" or "play"; "": as its numbers say."""
        async with recorded(request, sess, "group:part") as entry:
            body = await body_of(request, name=str, part=str)
            name = body.get("name") or ""
            entry.target = name[:MOST_TARGET]
            part = body.get("part") or ""
            entry.detail = {"download": "always a download",
                            "play": "always play"}.get(
                                part, "as its numbers say")
            await asyncio.to_thread(about.put_name, name, part,
                                    entry.actor, state.groups.listed)
        return {"ok": True}

    @app.post("/api/groups/export")
    async def api_groups_export(request: Request,
                                sess: dict = Depends(operator)):
        async with recorded(request, sess, "group:export") as entry:
            got = await asyncio.to_thread(
                about.export, await names_now(), state.groups.listed)
            entry.detail = (f"{len(got['groups'])} groups, "
                            f"{len(got['kinds'])} kinds, "
                            f"{len(got['names'])} names")
        return got

    @app.post("/api/groups/import/preview")
    async def api_groups_import_preview(request: Request,
                                        sess: dict = Depends(operator)):
        """What the file would change, and what it leaves out. Nothing is
        kept, and only a refusal is written down."""
        async with recorded(request, sess, "group:import",
                            only_refusals=True):
            body = await body_of(request, text=str)
            return await asyncio.to_thread(
                about.preview, body.get("text") or "", await names_now(),
                state.groups.listed, state.groups.version)

    @app.post("/api/groups/import")
    async def api_groups_import(request: Request,
                                sess: dict = Depends(operator)):
        """`stamp`: the preview's."""
        async with recorded(request, sess, "group:import") as entry:
            body = await body_of(request, text=str, stamp=str)
            names = await names_now()
            try:
                left, was, now = await asyncio.to_thread(
                    about.take, body.get("text") or "",
                    body.get("stamp") or "", names, state.groups.listed,
                    entry.actor, state.groups.version)
            except groupinfo.Changed as exc:
                raise HTTPException(409, exc.msg) from None
            noted(entry, was, now, names)
            entry.detail = "left out: " + (", ".join(
                left["groups"] + left["names"]) or "nothing")
            state.first.clear()
        return {"ok": True, "left_out": left}
