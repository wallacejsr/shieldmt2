"""Public ticket intake and token-protected inbox for the private Shield panel."""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import time

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from psycopg.rows import dict_row
from starlette.concurrency import run_in_threadpool

from support_tickets import INBOX, MAX_BODY, PAGE_SIZE, SUBMIT, TOKEN, TicketError, validate


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
PRIVATE = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


def token():
    value = os.environ.get("AZRAEL_SUPPORT_READER_TOKEN", "")
    if not TOKEN.fullmatch(value):
        raise TicketError(503, "unavailable")
    return value


def connect():
    uri = os.environ.get("DATABASE_URL", "")
    if not uri:
        raise TicketError(503, "unavailable")
    return psycopg.connect(uri, connect_timeout=4, sslmode="require", prepare_threshold=None, row_factory=dict_row)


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
async def database_error(_request, _exc):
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
