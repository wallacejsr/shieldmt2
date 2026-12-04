"""Dedicated ticket receiver and private inbox client. Python 3.9+, standard library."""

import argparse
import hashlib
import hmac
from ipaddress import ip_address
import json
import os
import re
import secrets
import sqlite3
import ssl
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


SUBMIT = "/v1/support/requests"
INBOX = "/v1/support/inbox"
TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}")
ID = re.compile(r"[a-f0-9]{32}")
PROTOCOL = re.compile(r"AZ-[A-F0-9]{16}")
CODE = re.compile(r"ASC-[A-Z][0-9]{3}")
TYPES = {"review", "appeal"}
FIELD_LIMITS = {"server": 100, "character": 64, "email": 254, "description": 1800,
                "code": 8, "reference": 32, "type": 6, "request_id": 32}
MAX_BODY = 24576
PAGE_SIZE = 25


class TicketError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def validate(raw):
    try:
        values = parse_qs(raw.decode("ascii"), keep_blank_values=True, strict_parsing=True,
                          encoding="utf-8", errors="strict", max_num_fields=len(FIELD_LIMITS))
    except (ValueError, UnicodeError) as exc:
        raise TicketError(400, "invalid") from exc
    if values.keys() != FIELD_LIMITS.keys() or any(len(v) != 1 for v in values.values()):
        raise TicketError(400, "invalid")
    fields = {key: value[0].strip() for key, value in values.items()}
    for key, value in fields.items():
        if len(value) > FIELD_LIMITS[key] or any((ord(c) < 32 and
                (key != "description" or c not in "\r\n\t")) or ord(c) == 127 for c in value):
            raise TicketError(400, "invalid")
    if (not ID.fullmatch(fields["request_id"]) or fields["type"] not in TYPES or
            not CODE.fullmatch(fields["code"]) or not fields["description"] or not fields["server"]):
        raise TicketError(400, "invalid")
    reference = fields["reference"].lower()
    if reference and not ID.fullmatch(reference):
        raise TicketError(400, "invalid")
    if fields["email"] and not re.fullmatch(r"[^\s@]+@[^\s@]+", fields["email"]):
        raise TicketError(400, "invalid")
    fields["reference"] = reference
    return fields


class TicketStore:
    def __init__(self, directory, reader_token):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db_path = self.directory / "tickets.sqlite3"
        self.reader_token = reader_token
        with closing(self.connect()) as db, db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS tickets (
                    id INTEGER PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, payload_hash TEXT NOT NULL,
                    protocol TEXT NOT NULL UNIQUE, received_at INTEGER NOT NULL, type TEXT NOT NULL,
                    server TEXT NOT NULL, character TEXT NOT NULL, code TEXT NOT NULL, reference TEXT NOT NULL,
                    email TEXT NOT NULL, description TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS rate (bucket TEXT NOT NULL, at INTEGER NOT NULL);
                CREATE INDEX IF NOT EXISTS rate_time ON rate(at);
                CREATE INDEX IF NOT EXISTS rate_bucket ON rate(bucket,at);
            """)

    def connect(self):
        db = sqlite3.connect(self.db_path, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    def submit(self, raw, address):
        values = validate(raw)
        request_id = values.pop("request_id")
        digest = hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()
        bucket = hmac.new(self.reader_token.encode(), address.encode(), hashlib.sha256).hexdigest()
        now = int(time.time())
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT protocol,payload_hash FROM tickets WHERE request_id=?", (request_id,)).fetchone()
            if existing:
                if not hmac.compare_digest(existing["payload_hash"], digest):
                    raise TicketError(409, "request_conflict")
                return existing["protocol"]
            db.execute("DELETE FROM rate WHERE at<=?", (now-3600,))
            if (db.execute("SELECT COUNT(*) FROM rate WHERE bucket=?", (bucket,)).fetchone()[0] >= 10 or
                    db.execute("SELECT COUNT(*) FROM rate").fetchone()[0] >= 250):
                raise TicketError(429, "rate_limited")
            protocol = "AZ-" + secrets.token_hex(8).upper()
            db.execute("""INSERT INTO tickets(request_id,payload_hash,protocol,received_at,type,server,character,
                code,reference,email,description) VALUES(:request_id,:payload_hash,:protocol,:received_at,:type,
                :server,:character,:code,:reference,:email,:description)""",
                dict(values, request_id=request_id, payload_hash=digest, protocol=protocol, received_at=now))
            db.execute("INSERT INTO rate VALUES (?,?)", (bucket, now))
        return protocol

    def inbox(self, page):
        with closing(self.connect()) as db, db:
            rows = [dict(row) for row in db.execute("""SELECT protocol,received_at,type,server,character,code,
                reference,email,description FROM tickets ORDER BY id DESC LIMIT ? OFFSET ?""",
                (PAGE_SIZE+1, (page-1)*PAGE_SIZE))]
        return dict(items=rows[:PAGE_SIZE], has_more=len(rows)>PAGE_SIZE)


class TicketHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, status, body, content_type="text/plain; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def sender_address(self):
        peer = self.client_address[0]
        if peer == "127.0.0.1" and getattr(self.server, "trusted_local_proxy", False):
            forwarded = self.headers.get_all("X-Real-IP", [])
            if len(forwarded) == 1:
                try:
                    return str(ip_address(forwarded[0]))
                except ValueError:
                    pass
        return peer

    def run_request(self, method):
        self.connection.settimeout(5)
        store = self.server.store
        try:
            url = urlsplit(self.path)
            if method == "POST" and url.path == SUBMIT and not url.query:
                if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                    raise TicketError(415, "unsupported")
                length = self.headers.get_all("Content-Length", [])
                if self.headers.get("Transfer-Encoding") or len(length) != 1 or not re.fullmatch(r"[0-9]{1,5}", length[0]):
                    raise TicketError(400, "invalid_length")
                size = int(length[0])
                if not 0 < size <= MAX_BODY:
                    raise TicketError(413, "invalid_length")
                body = self.rfile.read(size)
                if len(body) != size:
                    raise TicketError(400, "invalid_length")
                return self.reply(201, store.submit(body, self.sender_address()).encode("ascii"))
            if method == "GET" and url.path == INBOX:
                expected = b"Bearer " + store.reader_token.encode("ascii")
                if not hmac.compare_digest(self.headers.get("Authorization", "").encode("utf-8"), expected):
                    raise TicketError(401, "unauthorized")
                query = parse_qs(url.query).get("page", ["1"])[0]
                if not re.fullmatch(r"[1-9][0-9]{0,4}", query):
                    raise TicketError(400, "invalid_page")
                data = json.dumps(store.inbox(int(query)), ensure_ascii=False).encode("utf-8")
                return self.reply(200, data, "application/json; charset=utf-8")
            raise TicketError(404, "not_found")
        except TicketError as exc:
            self.reply(exc.status, str(exc).encode("ascii"))
        except (sqlite3.Error, OSError, ValueError):
            self.close_connection = True
            try:
                self.reply(503, b"unavailable")
            except OSError:
                pass

    def do_POST(self):
        self.run_request("POST")

    def do_GET(self):
        self.run_request("GET")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def panel_inbox(store, page):
    config_path = store.directory / "support-reader.json"
    if not config_path.is_file():
        return dict(configured=False, items=[], has_more=False)
    try:
        config = json.loads(config_path.read_text(encoding="utf-8-sig"))
        origin = urlsplit(config["origin"])
        token = config["token"]
        if (origin.scheme != "https" or not origin.hostname or origin.username or origin.password or
                origin.path not in {"", "/"} or origin.query or origin.fragment or not TOKEN.fullmatch(token)):
            raise ValueError("invalid support configuration")
        endpoint = origin._replace(path=INBOX, query=urlencode({"page": page})).geturl()
        request = Request(endpoint, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
        with build_opener(ProxyHandler({}), NoRedirect).open(request, timeout=5) as response:
            raw = response.read(262145)
        if len(raw) > 262144:
            raise ValueError("inbox response too large")
        result = json.loads(raw)
        rows = result["items"]
        if not isinstance(rows, list) or len(rows)>PAGE_SIZE or not isinstance(result["has_more"], bool):
            raise ValueError("invalid inbox result")
        with store.connect() as db:
            for row in rows:
                fields = set(FIELD_LIMITS) - {"request_id"}
                if (not isinstance(row, dict) or set(row) != fields | {"protocol", "received_at"} or
                        not isinstance(row["received_at"], int) or not PROTOCOL.fullmatch(row["protocol"]) or
                        any(not isinstance(row[k], str) or len(row[k]) > FIELD_LIMITS[k] for k in fields)):
                    raise ValueError("invalid ticket")
                match = db.execute("""SELECT id FROM events WHERE reference=? AND code=?
                    ORDER BY id DESC LIMIT 1""", (row["reference"], row["code"])).fetchone() if row["reference"] else None
                row["event_id"] = match["id"] if match else None
        return dict(configured=True, items=rows, has_more=result["has_more"])
    except (KeyError, TypeError, ValueError, OSError, URLError) as exc:
        raise TicketError(502, "Não foi possível consultar a caixa de solicitações. Confira a configuração do suporte.") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", required=True, type=Path)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", default=8775, type=int)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--trusted-local-proxy", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    token = os.environ.get("AZRAEL_SUPPORT_READER_TOKEN", "")
    if not TOKEN.fullmatch(token):
        parser.error("defina AZRAEL_SUPPORT_READER_TOKEN (mínimo 32 caracteres aleatórios)")
    if bool(args.cert) != bool(args.key) or (not args.cert and args.bind != "127.0.0.1"):
        parser.error("use certificado e chave para TLS, ou loopback atrás de um proxy HTTPS")
    if args.trusted_local_proxy and args.bind != "127.0.0.1":
        parser.error("o proxy local exige bind em 127.0.0.1")
    with ThreadingHTTPServer((args.bind, args.port), TicketHandler) as server:
        server.store = TicketStore(args.data, token)
        server.trusted_local_proxy = args.trusted_local_proxy
        if args.cert:
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(args.cert, args.key)
            server.socket = tls.wrap_socket(server.socket, server_side=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
