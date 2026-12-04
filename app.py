"""Public ticket intake and token-protected inbox for the private Shield panel."""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from inspect import signature

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from psycopg.rows import dict_row
from starlette.concurrency import run_in_threadpool

from support_tickets import INBOX, MAX_BODY, PAGE_SIZE, SUBMIT, TOKEN, TicketError, validate


# Vercel already instruments ASGI with its bundled OpenTelemetry. Avoid a second
# instrumentation layer that expects a newer OpenTelemetry API at request time.
runtime_options = {}
if "telemetry" in signature(FastAPI).parameters:
    runtime_options["telemetry"] = dict(tracing=False, metrics=False, logs=False, auto_configure=False)
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False, **runtime_options)
PRIVATE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
log = logging.getLogger("shield.database")


def token():
    value = os.environ.get("AZRAEL_SUPPORT_READER_TOKEN", "")
    if not TOKEN.fullmatch(value):
        raise TicketError(503, "unavailable")
    return value


def connect():
    uri = os.environ.get("DATABASE_URL", "").strip()
    if not uri:
        log.warning("SHIELD_DB stage=connect reason=database_url_missing")
        raise TicketError(503, "unavailable")
    try:
        return psycopg.connect(uri, connect_timeout=4, sslmode="require", prepare_threshold=None, row_factory=dict_row)
    except psycopg.Error as exc:
        database_log("connect", exc)
        raise TicketError(503, "unavailable") from exc


def database_log(stage, exc):
    # Inspect locally, emit only fixed categories and validated SQLSTATE. libpq messages can include secrets.
    state = exc.sqlstate if re.fullmatch(r"[A-Z0-9]{5}", exc.sqlstate or "") else None
    message = str(exc).lower()
    reason = {
        "28P01": "password_rejected", "28000": "database_access_rejected",
        "42P01": "table_not_found", "42703": "column_not_found", "42501": "permission_denied",
        "57014": "query_timeout", "53300": "connection_limit"
    }.get(state)
    if not reason:
        patterns = (
            ("tenant or user not found", "pooler_user_or_project_not_found"),
            ("password authentication failed", "password_rejected"),
            ("ssl", "tls_failure"),
            ("timeout", "connection_timeout"),
            ("could not translate host", "host_resolution_failed"),
            ("invalid connection", "invalid_database_url"),
            ("invalid uri", "invalid_database_url"),
        )
        reason = next((label for fragment, label in patterns if fragment in message), "database_error")
    log.warning("SHIELD_DB stage=%s reason=%s sqlstate=%s", stage, reason, state or "none")


def address(request):
    if os.environ.get("VERCEL") == "1":
        value = request.headers.get("x-vercel-forwarded-for", "").split(",", 1)[0].strip()
    else:
        value = request.client.host if request.client else ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return "unknown"


def save_ticket(raw, peer):
    fields = validate(raw)
    request_id = fields.pop("request_id")
    digest = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
    bucket = hmac.new(token().encode(), peer.encode(), hashlib.sha256).hexdigest()
    now = int(time.time())
    with connect() as db:
        db.execute("SET LOCAL statement_timeout = '4s'")
        # Serialize quota checks and request IDs across function instances until commit.
        db.execute("SELECT pg_advisory_xact_lock(19001750, 1)")
        found = db.execute("SELECT protocol,payload_hash FROM shield_support.tickets WHERE request_id=%s",
                           (request_id,)).fetchone()
        if found:
            if not hmac.compare_digest(found["payload_hash"], digest):
                raise TicketError(409, "request_conflict")
            return found["protocol"]
        db.execute("DELETE FROM shield_support.rate WHERE at<=%s", (now-3600,))
        counts = db.execute("SELECT count(*) AS total, count(*) FILTER (WHERE bucket=%s) AS sender FROM shield_support.rate",
                            (bucket,)).fetchone()
        if counts["total"] >= 250 or counts["sender"] >= 10:
            raise TicketError(429, "rate_limited")
        protocol = "AZ-" + secrets.token_hex(8).upper()
        db.execute("""INSERT INTO shield_support.tickets(request_id,payload_hash,protocol,received_at,type,server,
            "character",code,reference,email,description) VALUES(%(request_id)s,%(digest)s,%(protocol)s,%(now)s,
            %(type)s,%(server)s,%(character)s,%(code)s,%(reference)s,%(email)s,%(description)s)""",
            dict(fields, request_id=request_id, digest=digest, protocol=protocol, now=now))
        db.execute("INSERT INTO shield_support.rate(bucket,at) VALUES (%s,%s)", (bucket, now))
    return protocol


def list_tickets(page):
    with connect() as db:
        db.execute("SET LOCAL statement_timeout = '4s'")
        rows = db.execute("""SELECT protocol,received_at,type,server,"character",code,reference,email,description
            FROM shield_support.tickets ORDER BY id DESC LIMIT %s OFFSET %s""",
            (PAGE_SIZE+1, (page-1)*PAGE_SIZE)).fetchall()
    return {"items": rows[:PAGE_SIZE], "has_more": len(rows) > PAGE_SIZE}


@app.exception_handler(TicketError)
async def ticket_error(_request, exc):
    return PlainTextResponse(str(exc), status_code=exc.status, headers=PRIVATE)


@app.exception_handler(psycopg.Error)
async def database_error(_request, exc):
    database_log("query", exc)
    return PlainTextResponse("unavailable", status_code=503, headers=PRIVATE)


@app.get("/")
async def index():
    return PlainTextResponse("Azrael Shield Support", headers=PRIVATE)


@app.post(SUBMIT)
async def submit(request: Request):
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        raise TicketError(415, "unsupported")
    if request.url.query:
        raise TicketError(400, "invalid")
    body = bytearray()
    async for chunk in request.stream():
        if len(body)+len(chunk) > MAX_BODY:
            raise TicketError(413, "invalid_length")
        body.extend(chunk)
    protocol = await run_in_threadpool(save_ticket, bytes(body), address(request))
    return PlainTextResponse(protocol, status_code=201, headers=PRIVATE)


@app.get(INBOX)
async def inbox(request: Request):
    supplied = request.headers.get("authorization", "").encode()
    if not hmac.compare_digest(supplied, b"Bearer " + token().encode()):
        raise TicketError(401, "unauthorized")
    page = request.query_params.get("page", "1")
    if not re.fullmatch(r"[1-9][0-9]{0,4}", page):
        raise TicketError(400, "invalid_page")
    return JSONResponse(await run_in_threadpool(list_tickets, int(page)), headers=PRIVATE)
