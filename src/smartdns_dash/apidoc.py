"""The OpenAPI document of /api/v1 (apiv1.py) and of the webhooks.

Written here by hand, so that the shared parts are said once and every field
has a meaning; the tests hold each real answer against it. Usernames come
with a later version.
"""

from __future__ import annotations

import functools
from typing import Any

from . import __version__

Schema = dict[str, Any]

S: Schema = {"type": "string"}
I: Schema = {"type": "integer"}  # noqa: E741 - S, I, N, B: the types
N: Schema = {"type": "number"}
B: Schema = {"type": "boolean"}
T: Schema = {"type": "string", "format": "date-time",
             "description": "UTC, ISO-8601"}


def ref(name: str) -> Schema:
    return {"$ref": f"#/components/schemas/{name}"}


def obj(props: Schema, optional: tuple = (), **more: Any) -> Schema:
    """Every field is there in every answer, but the `optional` ones."""
    return {"type": "object", "properties": props,
            "required": [k for k in props if k not in optional], **more}


def many(of: Schema, **more: Any) -> Schema:
    return {"type": "array", "items": of, **more}


def maybe(of: Schema, **more: Any) -> Schema:
    return {"anyOf": [of, {"type": "null"}], **more}


def says(text: str, of: Schema = S) -> Schema:
    return {**of, "description": text}


LEVEL = {**S, "enum": ["ok", "warn", "bad", "unknown", "off"]}
COUNTED = {"conns": I, "problems": I, "bytes_down": I, "bytes_up": I}
SERVER = {
    "name": S, "hostname": S, "version": S,
    "api_version": {"const": "1"},
    "role": {**S, "enum": ["dns", "dns-psn-direct", "heavy-only"]},
    "public_ip": S, "exit_ip": maybe(S), "exit_ip_google": maybe(S),
    "started_at": says("Since when the dashboard runs. UTC, ISO-8601", T),
    "utc_offset": says("Of the server's clock, as +0330")}
GAPS = many(obj({"start": T, "end": T}), description="When nothing was "
            "counted: the dashboard was off, or it is not kept (any more). "
            "No traffic there means that nobody knows")
PING = {
    "slot": I, "label": S, "method": {**S, "enum": ["icmp", "tcp"]},
    "host": S, "port": maybe(I), "level": ref("Level"),
    "why": says("What the level is about: a word that stays the same"),
    "avg_ms": maybe(N), "p95_ms": maybe(N), "jitter_ms": maybe(N),
    "loss_pct": maybe(N)}

SCHEMAS: Schema = {
    "Error": obj({
        "code": says("For programs; it stays the same. token, address, "
                     "https, scope, rate, busy, server_busy, too_long, "
                     "range, time, query, job, history, failed"),
        "message": says("For people, in English; it may change")}),
    "Level": LEVEL,
    "Server": obj(SERVER),
    "Service": obj({"unit": S, "state": S, "healthy": B, "since": maybe(T),
                    "restarts_24h": I}),
    "PingTarget": obj(PING),
    "Resources": obj({
        "at": T, "rx_mbps": maybe(N), "tx_mbps": maybe(N),
        "cpu_pct": maybe(N), "load1": maybe(N), "mem_pct": maybe(N),
        "disk_root_pct": maybe(N), "disk_log_pct": maybe(N)}),
    "Peer": obj({
        "paired": B, "name": maybe(S), "reachable": maybe(B),
        "lists": {**S, "enum": ["same", "same-names", "differ", "unknown"]},
        "compared_at": maybe(T)}),
    "Status": obj({
        "generated_at": T, "server": ref("Server"),
        "health": obj({
            "verdict": ref("Level"), "failing": many(S),
            "problems": many(ref("Problem")),
            "checks": {"type": "object", "additionalProperties": obj({
                "level": ref("Level"), "summary": S, "ran_at": maybe(T)})}}),
        "services": many(ref("Service")), "ping": many(ref("PingTarget")),
        "resources": maybe(ref("Resources")), "peer": ref("Peer"),
        "activity_log": obj({"recording": B, "days_kept": I}),
        "domains": maybe(ref("DomainList")),
        "planned_work": maybe(ref("PlannedWork")),
        "open_alerts": maybe(I, description="null: not known")}),
    "Problem": obj({
        "id": S, "severity": S, "subject": S, "count": I,
        "text": obj({"en": S, "fa": S})}),
    "DomainList": obj({"names": I, "sha256": S, "names_sha256": S}),
    "PlannedWork": obj({"since": T, "until": T, "reason": S}),
    "Health": obj({
        "verdict": ref("Level"),
        "checks": many(obj({
            "id": S, "level": ref("Level"), "summary": S,
            "details": many(S),
            "problems": many(obj({"severity": S, "detail": S})),
            "ran_at": maybe(T), "every_s": I}))}),
    "Ping": obj({
        "hours": I, "step_s": I,
        "targets": many(obj({**PING, "series": many(obj({
            "at": T, "sent": I, "lost": I, "loss_pct": maybe(N),
            "min_ms": maybe(N), "avg_ms": maybe(N), "max_ms": maybe(N),
            "p95_ms": maybe(N), "jitter_ms": maybe(N)}))}))}),
    "ResourceSeries": obj({
        "hours": I, "step_s": I, "series": many(ref("Resources")),
        "peaks_7d": obj({"rx_mbps": maybe(N), "tx_mbps": maybe(N),
                         "cpu_pct": maybe(N), "mem_pct": maybe(N)})}),
    "Alert": obj({
        "id": I,
        "fingerprint": says("The same trouble has the same one, each time "
                            "it comes"),
        "severity": {**S, "enum": ["critical", "warning", "info"]},
        "kind": S, "subject": S, "detail": S, "started_at": T,
        "resolved_at": maybe(T), "acknowledged_at": maybe(T)}),
    "Alerts": obj({
        "open": many(ref("Alert")),
        "changed": many(ref("Alert"), description="What began, got worse, "
                        "ended or was acknowledged since the cursor, the "
                        "earliest first. "
                        "The newest may come again in the next answer"),
        "next": says("Send it as `since` the next time")}),
    "Counted": obj(COUNTED),
    "Traffic": obj({
        "counted_by": {"const": "ip"}, "start": T, "end": T, "step_s": I,
        "total": ref("Counted"), "series": many(obj({"at": T, **COUNTED})),
        "gaps": GAPS}),
    "Clients": obj({
        "counted_by": {"const": "ip"}, "start": T, "end": T,
        "clients": many(obj({"ip": S, **COUNTED, "last_seen": T})),
        "gaps": GAPS}),
    "ClientTraffic": obj({
        "counted_by": {"const": "ip"}, "ip": S, "start": T, "end": T,
        "step_s": I, "total": ref("Counted"),
        "series": many(obj({"at": T, **COUNTED})), "gaps": GAPS}),
    "LogRow": obj({
        "at": T, "ip": S, "kind": {**S, "enum": ["dns", "conn"]},
        "name": S, "proxied": B,
        "type": says("dns: A, AAAA, HTTPS..."), "rcode": says("dns"),
        "count": says("dns: so often in that minute", I),
        "bytes_down": says("conn", I), "bytes_up": says("conn", I),
        "seconds": says("conn", N), "result": says("conn: ok, or what "
                                                   "went wrong")},
        ("type", "rcode", "count", "bytes_down", "bytes_up", "seconds",
         "result")),
    "LogPage": obj({
        "start": T, "end": T, "rows": many(ref("LogRow")),
        "total": I,
        "next": maybe(S, description="Send it as `cursor`, with the same "
                      "question, for the next page. null: that was all"),
        "notes": many(S, description="What of the range the log does not "
                      "have")}),
    "Complaint": obj({
        "ip": S, "at": T, "window_s": I, "site": S,
        "findings": many(obj({"level": S, "code": S, "text": S,
                              "fix": S})),
        "totals": obj({"dns": I, "conns": I, "failed": I}),
        "rows": many(ref("LogRow")), "rows_total": I, "notes": many(S)}),
    "Domains": obj({
        "sha256": says("Of `text`: the file's own if nothing is withheld"),
        "names": I,
        "text": says("The file, comments included. What is private in a "
                     "comment reads \u2022\u2022\u2022")}),
    "Delivery": obj({
        "id": says("The same on every try: drop what you have had"),
        "event": {**S, "enum": ["alert.opened", "alert.escalated",
                                "alert.resolved", "heartbeat", "test"]},
        "server": obj({"name": S, "public_ip": S, "version": S}),
        "sent_at": says("When it was first due. UTC, ISO-8601", T),
        "planned_work_until": maybe(says(
            "Somebody works on the server: no problem is told before", T)),
        "alert": maybe(ref("Alert"))}),
}

SAY_NO = {"401": {"$ref": "#/components/responses/Token"},
          "403": {"$ref": "#/components/responses/Forbidden"},
          "422": {"$ref": "#/components/responses/Unprocessable"},
          "429": {"$ref": "#/components/responses/Slow"}}
NO_HISTORY = {"503": {"$ref": "#/components/responses/History"}}
LATER = {"202": {"$ref": "#/components/responses/Accepted"}}


def param(name: str, text: str, of: Schema = S, required: bool = False,
          **more: Any) -> Schema:
    return {"name": name, "in": "query", "required": required,
            "description": text, "schema": {**of, **more}}


START = param("start", "Default: one hour before `end`", T)
END = param("end", "Not included. Default: now", T)
IP = {"name": "ip", "in": "path", "required": True, "schema": S}
JOB = {"name": "job_id", "in": "path", "required": True, "schema": S}


def body(name: str) -> Schema:
    return {"application/json": {"schema": ref(name)}}


def get(scope: str, summary: str, schema: str, text: str = "",
        params: tuple = (), long: bool = False,
        history: bool = False) -> Schema:
    return {"get": {
        "summary": summary,
        "description": " ".join(filter(None, (
            text, f"Scope: `{scope}`.",
            "**A long query**: one at a time, see the guide." if long
            else ""))),
        "tags": [scope], "parameters": list(params),
        "security": [{"token": []}],
        "responses": {
            "200": {"description": "OK", "content": body(schema), "headers": {
                "ETag": {"schema": S}}},
            "304": {"description": "The same as the one with the `ETag` that "
                    "was sent in `If-None-Match`"},
            **(LATER if long else {}), **SAY_NO,
            **(NO_HISTORY if history else {})}}}


PATHS: Schema = {
    "/server": get("monitor", "Who this server is", "Server"),
    "/status": get(
        "monitor", "Everything a monitoring system asks for, in one answer",
        "Status", "Ask this once a minute; the other `monitor` paths are its "
        "parts in detail."),
    "/health": get("monitor", "Each health check in detail", "Health"),
    "/ping": get("monitor", "Ping and network quality over time", "Ping",
                 params=(param("hours", "", I, enum=[1, 6, 24, 168],
                               default=1),)),
    "/resources": get(
        "monitor", "Network speed (Mb/s), processor, memory and disk",
        "ResourceSeries", params=(param(
            "hours", "", I, enum=[1, 3, 6, 24, 168], default=1),)),
    "/alerts": get(
        "alerts", "Open alerts, and what changed since a cursor", "Alerts",
        "For a system that was away and missed webhooks.",
        (param("since", "The `next` of the last answer"),
         param("limit", "", I, default=100, maximum=500))),
    "/traffic": get(
        "traffic", "Totals over a range", "Traffic", "At most 31 days, of "
        "what the history keeps. More than 24 hours is a long query.",
        (START, END), True, True),
    "/traffic/clients": get(
        "traffic", "The busiest addresses of a range", "Clients",
        "More than 24 hours is a long query.",
        (START, END, param("limit", "", I, default=50, maximum=1000),
         param("sort", "", S, enum=["bytes", "conns", "problems"],
               default="bytes")), True, True),
    "/traffic/clients/{ip}": get(
        "traffic", "One address over a range", "ClientTraffic",
        "More than 24 hours is a long query.", (IP, START, END), True, True),
    "/logs/search": get(
        "logs", "Rows of the activity log", "LogPage",
        "An `ip`, a `domain`, or both. At most 31 days, with a domain alone "
        "24 hours. 500 rows a page.",
        (param("ip", ""), param("domain", "The name and every name under "
                                "it"), START, END,
         param("kind", "", S, enum=["dns", "conn"]),
         param("failed", "Only what failed", B),
         param("cursor", "The `next` of the last page"),
         param("limit", "", I, default=500, maximum=500)), True),
    "/logs/complaint": get(
        "logs", "What was wrong for an address at a moment", "Complaint",
        params=(param("ip", "", required=True),
                param("at", "", T, True),
                param("window_s", "To each side of the moment", I,
                      enum=[300, 600, 1800], default=600),
                param("site", "Only this name and those under it")),
        long=True),
    "/jobs/{job_id}": {
        "parameters": [JOB],
        "get": {
            "summary": "The answer of a long query that was still running",
            "description": "With the same token. Kept for 5 minutes.",
            "tags": ["logs"], "security": [{"token": []}],
            "responses": {"200": {"description": "The answer of the query"},
                          **LATER, "404": {"$ref":
                                           "#/components/responses/Gone"},
                          **SAY_NO, **NO_HISTORY}},
        "delete": {
            "summary": "Cancel it", "tags": ["logs"],
            "security": [{"token": []}],
            "responses": {"204": {"description": "Cancelled"},
                          "404": {"$ref": "#/components/responses/Gone"},
                          **SAY_NO}}},
    "/domains": get(
        "domains:read", "The domain list, to compare with another server's",
        "Domains", "With `If-None-Match` an unchanged list costs an empty "
        "304."),
    "/openapi.json": {"get": {
        "summary": "This document", "description": "Any valid token.",
        "security": [{"token": []}],
        "responses": {"200": {"description": "OK"}, **SAY_NO}}},
}


def _no(text: str) -> Schema:
    return {"description": text, "content": body("Error")}


@functools.lru_cache(4)
def document(root_path: str = "") -> Schema:
    """Not to be changed by the caller."""
    return {
        "openapi": "3.1.0",
        "info": {"title": "Smart DNS dashboard API", "version": __version__,
                 "description": "Read-only, of one server. Times are UTC. "
                 "Within v1 a field is never removed or given another "
                 "meaning; new ones may come. Guide: docs/API-v1.md."},
        "servers": [{"url": f"{root_path}/api/v1"}],
        "tags": [
            {"name": "monitor"}, {"name": "alerts"},
            {"name": "traffic", "description": "Counted by address, not by "
             "user. For diagnosis, not for accounting."},
            {"name": "logs", "description": "The activity log. Every query "
             "is in the server's audit log, with the token's name."},
            {"name": "domains:read"}],
        "paths": PATHS,
        "webhooks": {"delivery": {"post": {
            "summary": "Sent to the address that an admin has set",
            "description": "Any 2xx within 5 seconds is taken as received; "
            "anything else is tried again for 24 hours.",
            "parameters": [
                {"name": n, "in": "header", "required": True, "schema": S,
                 "description": d} for n, d in (
                    ("X-SmartDNS-Delivery", "The `id` of the body"),
                    ("X-SmartDNS-Timestamp", "Seconds since 1970, of this "
                     "try"),
                    ("X-SmartDNS-Signature", "`v1=` and the hex of "
                     "HMAC-SHA256(secret, timestamp + \".\" + body)"))],
            "requestBody": {"required": True, "content": body("Delivery")},
            "responses": {"200": {"description": "Received"}}}}},
        "components": {
            "securitySchemes": {"token": {
                "type": "http", "scheme": "bearer",
                "bearerFormat": "sd1_<id>_<secret>"}},
            "schemas": SCHEMAS,
            "responses": {
                "Token": _no("No token, or one that is wrong, revoked or "
                             "expired"),
                "Forbidden": _no("Not from this address, not over plain "
                                 "HTTP, or not with this scope"),
                "History": _no("The server's history is switched off, or "
                               "cannot be read now"),
                "Gone": _no("Not a query of this token, or too long ago"),
                "Unprocessable": _no("The question is wrong or asks for too "
                                     "much"),
                "Slow": {**_no("Too many requests, or the server is busy: "
                               "DNS goes first"), "headers": {
                    "Retry-After": {"schema": I, "description": "Seconds"}}},
                "Accepted": {
                    "description": "Still running: ask at `Location`",
                    "headers": {"Location": {"schema": S},
                                "Retry-After": {"schema": I}},
                    "content": {"application/json": {"schema": obj(
                        {"job": S, "done": {"const": False}})}}}}},
    }
