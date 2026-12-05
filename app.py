"""Public ticket intake and token-protected inbox for the private Shield panel."""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import struct
import time
from inspect import signature
from io import BytesIO

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from PIL import Image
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
IMAGE_ROUTE = "/v1/support/images"
IMAGE_CODES = {"ASC-B101", "ASC-B102", "ASC-O990"}
IMAGE_TTL = 7 * 86400
MAX_IMAGE = 54 + 640 * 360 * 3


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


def image_key(code, reference):
    if code not in IMAGE_CODES or not re.fullmatch(r"[a-f0-9]{32}", reference):
        raise TicketError(400, "invalid_image_reference")
    return code, reference


def validate_image(body, kind):
    if not 54 <= len(body) <= MAX_IMAGE:
        raise TicketError(413, "invalid_image_size")
    if kind == "image/jpeg":
        if not body.startswith(b"\xff\xd8\xff") or not body.endswith(b"\xff\xd9"):
            raise TicketError(400, "invalid_image")
        try:
            with Image.open(BytesIO(body), formats=["JPEG"]) as image:
                if not 1 <= image.width <= 1920 or not 1 <= image.height <= 1080:
                    raise TicketError(400, "invalid_image")
                image.load()
        except (OSError, ValueError, Image.DecompressionBombError) as exc:
            raise TicketError(400, "invalid_image") from exc
        return
    magic, size, reserved1, reserved2, offset = struct.unpack_from("<2sIHHI", body)
    header, width, height, planes, bits, compression, pixels, xppm, yppm, colors, important = (
        struct.unpack_from("<IiiHHIIiiII", body, 14))
    if ((magic, size, reserved1, reserved2, offset, header, planes, bits, compression,
         xppm, yppm, colors, important) != (b"BM", len(body), 0, 0, 54, 40, 1, 24, 0, 0, 0, 0, 0)
            or not 1 <= width <= 640 or not -360 <= height <= -1
            or pixels != ((width * 3 + 3) & ~3) * -height or len(body) != 54 + pixels):
        raise TicketError(400, "invalid_image")


def save_image(code, reference, body, kind, peer):
    validate_image(body, kind)
    bucket = hmac.new(token().encode(), peer.encode(), hashlib.sha256).hexdigest()
    now = int(time.time())
    with connect() as db:
        db.execute("SET LOCAL statement_timeout = '4s'")
        db.execute("SELECT pg_advisory_xact_lock(19001750, 2)")
        db.execute("DELETE FROM shield_support.images WHERE received_at <= %s", (now - IMAGE_TTL,))
        if db.execute("SELECT 1 FROM shield_support.images WHERE code=%s AND reference=%s",
                      (code, reference)).fetchone():
            return
        counts = db.execute("""SELECT count(*) AS total,
            count(*) FILTER (WHERE received_at > %s) AS recent,
            count(*) FILTER (WHERE sender_bucket=%s AND received_at > %s) AS sender
            FROM shield_support.images""", (now - 3600, bucket, now - 3600)).fetchone()
        if counts["total"] >= 100 or counts["recent"] >= 25 or counts["sender"] >= 6:
            raise TicketError(429, "image_rate_limited")
        db.execute("""INSERT INTO shield_support.images(code,reference,received_at,sender_bucket,body)
            VALUES (%s,%s,%s,%s,%s)""", (code, reference, now, bucket, body))


def find_image(code, reference):
    now = int(time.time())
    with connect() as db:
        db.execute("SET LOCAL statement_timeout = '4s'")
        row = db.execute("""SELECT body FROM shield_support.images
            WHERE code=%s AND reference=%s AND received_at > %s""",
            (code, reference, now - IMAGE_TTL)).fetchone()
    return row["body"] if row else None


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


@app.post(IMAGE_ROUTE)
async def submit_image(request: Request):
    if os.environ.get("AZRAEL_SHIELD_IMAGES") != "1":
        raise TicketError(404, "not_found")
    kind = request.headers.get("content-type")
    if kind not in {"image/bmp", "image/jpeg"} or request.url.query:
        raise TicketError(415, "unsupported")
    code, reference = image_key(request.headers.get("x-shield-code", ""),
                                request.headers.get("x-shield-reference", ""))
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_IMAGE:
            raise TicketError(413, "invalid_image_size")
        body.extend(chunk)
    await run_in_threadpool(save_image, code, reference, bytes(body), kind, address(request))
    return Response(status_code=204, headers=PRIVATE)


@app.get(IMAGE_ROUTE)
async def get_image(request: Request):
    supplied = request.headers.get("authorization", "").encode()
    if not hmac.compare_digest(supplied, b"Bearer " + token().encode()):
        raise TicketError(401, "unauthorized")
    if os.environ.get("AZRAEL_SHIELD_IMAGES") != "1":
        raise TicketError(404, "not_found")
    code, reference = image_key(request.query_params.get("code", ""), request.query_params.get("reference", ""))
    body = await run_in_threadpool(find_image, code, reference)
    if body is None:
        raise TicketError(404, "not_found")
    kind = "image/jpeg" if body.startswith(b"\xff\xd8\xff") else "image/bmp"
    return Response(body, media_type=kind, headers=PRIVATE)
