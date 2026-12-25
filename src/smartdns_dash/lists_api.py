"""The routes that hand the domain list out and that make a backup of it:
for admins only. None of them writes to the list.

All three are POST: with that they need the page's CSRF token, and a try of
another account is refused and written down, like a try to change something."""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import socket
import time

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import Response

from . import i18n
from .bodylimit import body_of
from .config import Config
from .settings_api import Failed, Guards, recorder
from .sources import domains as dom
from .state import AppState


def file_word(text: str, most: int = 60) -> str:
    """A name as a part of a file's name, on every system and in a header."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-.")[:most]


def server_word(cfg: Config) -> str:
    """This server in a file's name: its name in the dashboard, or the host's
    where nothing of that can stand in one."""
    return (file_word(cfg.display_name) or file_word(socket.gethostname())
            or "server")


def as_file(content: bytes, name: str) -> Response:
    # Not as text: nothing on the way may touch the ends of its lines.
    return Response(content, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="{name}"',
        "Cache-Control": "no-store"})


def read_file(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def read_backup(backup_dir: str, base: str, name: str) -> bytes | None:
    """The content of one of the backups in the list; None if none has this
    name there. No path is made of the name."""
    for b in dom.list_backups(backup_dir, base):
        if b["name"] == name:
            return read_file(b["path"])
    return None


def register(app: FastAPI, cfg: Config, state: AppState,
             guards: Guards) -> None:
    operator = guards.operator
    recorded = recorder(state, guards)
    base = os.path.basename(cfg.domains)

    def cannot_read(why: object) -> Failed:
        return Failed(500, i18n.failed_with(
            "The file cannot be read", "فایل خوانده نمی‌شود", why))

    @app.post("/api/domains/export")
    async def api_domains_export(request: Request,
                                 sess: dict = Depends(operator)):
        """`file`: domains.txt as it is, to the byte. `names`: only the names
        that are proxied, one on a line; with `group` those of one group."""
        async with recorded(request, sess, "domains:export") as entry:
            body = await body_of(request, what=str, group=str)
            what = body.get("what") or ""
            group = dom.group_key(body.get("group") or "")
            entry.target = "names" if what == "names" else base
            if what not in ("file", "names") or (group and what == "file"):
                raise HTTPException(400, i18n.EXPORT_WHAT)
            if group and not dom.GROUP_NAME_RE.fullmatch(group):
                raise HTTPException(400, i18n.bad_group_name(group[:60]))
            entry.target = group or entry.target
            parts = ["domains", server_word(cfg)]
            if what == "file":
                try:
                    content = await asyncio.to_thread(read_file, cfg.domains)
                except OSError as exc:
                    raise cannot_read(exc) from None
                entry.detail = (f"the whole file, {len(content)} bytes, "
                                f"sha256 {hashlib.sha256(content).hexdigest()}")
            else:
                pf, names = await asyncio.to_thread(dom.active_names,
                                                    cfg.domains, group)
                if pf.error:
                    raise cannot_read(pf.error)
                if group and not names:
                    raise HTTPException(404, i18n.GROUP_HAS_NONE)
                content = "".join(f"{n}\n" for n in names).encode()
                entry.detail = f"active names: {len(names)}"
                parts += [file_word(group) or "group"] if group else ["active"]
            parts.append(time.strftime("%Y-%m-%d"))
        return as_file(content, "-".join(parts) + ".txt")

    @app.post("/api/backups/make")
    async def api_backup_make(request: Request,
                              sess: dict = Depends(operator)):
        """A backup now. It changes nothing, and replaces no other."""
        async with recorded(request, sess, "backup:make") as entry:
            body = await body_of(request, note=str)
            entry.target = base
            if busy := await asyncio.to_thread(state.start_writing):
                raise HTTPException(409, busy)
            try:
                made = await asyncio.to_thread(
                    dom.backup_by_hand, cfg.domains, cfg.backup_dir,
                    body.get("note") or "")
            finally:
                state.write_lock.release()
            if not made["ok"]:
                if made["error"] == i18n.LIST_BEING_WRITTEN:
                    raise HTTPException(409, made["error"])
                raise Failed(500, made["error"])
            entry.target = made["name"]
            entry.backup = made["path"]
            entry.detail = (i18n.pick(made["warning"]) if made["warning"]
                            else made["note"])
        return {k: made[k] for k in ("ok", "name", "note", "warning")}

    @app.post("/api/backups/download")
    async def api_backup_download(request: Request,
                                  sess: dict = Depends(operator)):
        """One of the backups in the list, by its name there."""
        async with recorded(request, sess, "backup:download") as entry:
            body = await body_of(request, name=str)
            name = body.get("name") or ""
            entry.target = name[:255]
            try:
                content = await asyncio.to_thread(read_backup, cfg.backup_dir,
                                                  base, name)
            except OSError as exc:
                raise cannot_read(exc) from None
            if content is None:
                raise HTTPException(404, i18n.BACKUP_NOT_FOUND)
            entry.detail = f"{len(content)} bytes"
        return as_file(content, file_word(name, 200) or "backup")
