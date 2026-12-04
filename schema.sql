BEGIN;

CREATE SCHEMA IF NOT EXISTS shield_support;
REVOKE ALL ON SCHEMA shield_support FROM PUBLIC, anon, authenticated;

CREATE TABLE IF NOT EXISTS shield_support.tickets (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id text NOT NULL UNIQUE,
    payload_hash text NOT NULL,
    protocol text NOT NULL UNIQUE,
    received_at bigint NOT NULL,
    type text NOT NULL CHECK (type IN ('review', 'appeal')),
    server text NOT NULL,
    "character" text NOT NULL,
    code text NOT NULL,
    reference text NOT NULL,
    email text NOT NULL,
    description text NOT NULL
);

CREATE TABLE IF NOT EXISTS shield_support.rate (
    bucket text NOT NULL,
    at bigint NOT NULL
);

CREATE INDEX IF NOT EXISTS shield_rate_at_idx ON shield_support.rate (at);
REVOKE ALL ON ALL TABLES IN SCHEMA shield_support FROM PUBLIC, anon, authenticated;

COMMIT;
