"""How much a request may send, counted before anything reads it.

Content-Length is only what the client says, and a chunked body says
nothing at all. So the bytes are counted as they arrive, and a request that
goes over its limit is answered 413 without its body being read to the end.
This runs before the session is looked at: whoever is not signed in cannot
make the process hold more than the limit of the path they send to.
"""

from __future__ import annotations

import json

from fastapi import HTTPException

from .i18n import M

KIB = 1024
MIB = 1024 * KIB

# A sign-in form is a name and a password.
LOGIN = 16 * KIB
# Everything else of the panel. The largest is the whole allow-list of the
# other server pasted into Compare servers: at most 2,000,000 characters,
# which are at most four bytes each in UTF-8.
DEFAULT = 8 * MIB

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


async def _answer(send) -> None:
    body = json.dumps({"detail": TOO_LARGE}).encode()
    await send({"type": "http.response.start", "status": 413,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(body)).encode()),
                            (b"connection", b"close")]})
    await send({"type": "http.response.body", "body": body})
