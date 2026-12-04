BEGIN;

CREATE TABLE IF NOT EXISTS shield_support.images (
    code text NOT NULL CHECK (code IN ('ASC-B101', 'ASC-B102', 'ASC-O990')),
    reference text NOT NULL CHECK (reference ~ '^[a-f0-9]{32}$'),
    received_at bigint NOT NULL,
    sender_bucket text NOT NULL,
    body bytea NOT NULL CHECK (octet_length(body) BETWEEN 58 AND 691254),
    PRIMARY KEY (code, reference)
);

ALTER TABLE shield_support.images ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON shield_support.images FROM PUBLIC, anon, authenticated;

COMMIT;
