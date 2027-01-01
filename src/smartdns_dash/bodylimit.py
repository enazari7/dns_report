"""How much a request may send, counted before anything reads it; and the
one way a JSON body is read (body_of).

Content-Length is only what the client says, and a chunked body says
nothing at all. So the bytes are counted as they arrive, and a request that
goes over its limit is answered 413 without its body being read to the end.
This runs before the session is looked at: whoever is not signed in cannot
make the process hold more than the limit of the path they send to.
"""

from __future__ import annotations

import json
import math
from typing import Any

from fastapi import HTTPException, Request

from .i18n import M

KIB = 1024
MIB = 1024 * KIB

# A sign-in form is a name and a password.
LOGIN = 16 * KIB
# Everything else of the panel.
DEFAULT = MIB
# The whole allow-list of the other server pasted into Compare servers: at
# most 2,000,000 characters, which are at most four bytes each in UTF-8. And
# the groups of another server.
TEXT = 8 * MIB
# What a body is made of takes many times its length in memory, if it is
# little bits: so many commas and brackets at most.
MOST_BITS = 200_000

TOO_LARGE = M("The request is too large.", "درخواست بیش از حد بزرگ است.")


class TooLarge(HTTPException):
    """Raised from `receive` once a body is over its limit. An HTTPException,
    so that whatever is reading the body answers 413."""

    def __init__(self) -> None:
        super().__init__(413, TOO_LARGE)


class BodyLimit:
    """ASGI middleware. `limits` is ((path prefix, bytes), ...), the first
    match wins; `default` is for every other path. Paths are without the
    root_path."""

    def __init__(self, app, limits: tuple = (), default: int = DEFAULT,
                 root_path: str = ""):
        self.app = app
        self.limits = tuple(limits)
        self.default = default
        self.root_path = root_path

    def limit_of(self, path: str) -> int:
        if self.root_path and path.startswith(self.root_path + "/"):
            path = path[len(self.root_path):]
        for prefix, limit in self.limits:
            if path == prefix or path.startswith(prefix):
                return limit
        return self.default

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = self.limit_of(scope.get("path", ""))
        for name, value in scope.get("headers") or ():
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    declared = limit + 1
                if declared > limit:
                    await _answer(send)
                    return
        seen = 0
        started = False

        async def counted():
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body") or b"")
                if seen > limit:
                    raise TooLarge()
            return message

        async def watched(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, counted, watched)
        except TooLarge:
            # Nobody between here and the reader turned it into an answer.
            if started:
                raise
            await _answer(send)


def parse(raw: bytes) -> dict | None:
    """The JSON object in a body, or None; TooLarge if it is made of too
    many pieces. None too for what JSON does not
    have but Python reads: NaN, infinity, and text that is no Unicode (half
    of a surrogate pair). No answer could hold those."""
    if len(raw) > MOST_BITS and sum(map(raw.count, b",[{")) > MOST_BITS:
        raise TooLarge
    try:
        body = json.loads(raw)
        _look(body)
    except (ValueError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


def _look(x: Any) -> None:
    """ValueError if something in it could not be said in JSON again."""
    if isinstance(x, str):
        if not x.isascii():
            x.encode()
    elif isinstance(x, float):
        if not math.isfinite(x):
            raise ValueError(x)
    elif isinstance(x, dict):
        for k, v in x.items():
            _look(k)
            _look(v)
    elif isinstance(x, list):
        for v in x:
            _look(v)


# Typed into a field of the page: it may come as either.
NUMBER = (int, float, str)


async def body_of(request: Request, /, **kinds: Any) -> dict:
    """The JSON object a request carries. `kinds`: what each field that the
    route reads has to be, a type or several; one that is missing or null is
    no matter. Anything else is an HTTPException 400, for the route to write
    down."""
    body = parse(await request.body())
    if body is None:
        raise HTTPException(400, M("The request has no JSON object.",
                                   "درخواست شیء JSON ندارد."))
    refused_kind(body, kinds)
    return body


def refused_kind(body: dict, kinds: dict[str, Any]) -> None:
    """HTTPException 400 for a field that is of another kind."""
    for key, kind in kinds.items():
        value = body.get(key)
        allowed = kind if isinstance(kind, tuple) else (kind,)
        # True is an int to Python, and to nobody else.
        if value is not None and (not isinstance(value, allowed) or (
                isinstance(value, bool) and bool not in allowed)):
            raise HTTPException(400, M(
                f"The field {key} is not of the kind it has to be.",
                f"نوع مقدار «{key}» درست نیست."))


async def _answer(send) -> None:
    body = json.dumps({"detail": TOO_LARGE}).encode()
    await send({"type": "http.response.start", "status": 413,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                            (b"connection", b"close")]})
    await send({"type": "http.response.body", "body": body})
