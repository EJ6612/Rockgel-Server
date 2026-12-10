-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Rockgel server schema, version 1.
-- The server holds only hashes of access keys and data encrypted on the phones (R11.8c).
-- It holds no names, email addresses, IP addresses or planning data.

-- A SHA-256 hash of each access key. The key itself never reaches the database.
CREATE TABLE access_keys (
    key_hash     BYTEA PRIMARY KEY CHECK (length(key_hash) = 32),
    kind         TEXT  NOT NULL CHECK (kind IN ('backup', 'sync')),
    -- Day only, to keep timing metadata to a minimum; enough for the 12-month rule (R11.9d).
    last_used_on DATE  NOT NULL
);

-- Encrypted cloud backups (R11.7). Only the 5 newest per key are kept (R11.9a).
CREATE TABLE backups (
    id             UUID        PRIMARY KEY,
    seq            BIGSERIAL   NOT NULL,          -- internal ordering only, never returned
    key_hash       BYTEA       NOT NULL REFERENCES access_keys (key_hash) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ NOT NULL,
    size_bytes     INTEGER     NOT NULL,
    format_version INTEGER     NOT NULL,
    data           BYTEA       NOT NULL
);
CREATE INDEX backups_by_key ON backups (key_hash, seq DESC);

-- Sync mailboxes (R11.4b). The id is chosen by the phones, derived from a secret the server never has.
CREATE TABLE mailboxes (
    id           BYTEA       PRIMARY KEY CHECK (length(id) = 32),
    next_seq     BIGINT      NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL,
    last_used_on DATE        NOT NULL
);

-- Which access keys may use which mailbox, and how.
--   owner : send, fetch, acknowledge, manage readers and grants, delete the mailbox
--   reader: fetch and acknowledge (viewers on the group mailbox; a vendor on their vendor mailbox)
--   sender: send only (anyone in the group, on a member's personal inbox)
CREATE TABLE mailbox_grants (
    mailbox_id BYTEA NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    key_hash   BYTEA NOT NULL REFERENCES access_keys (key_hash) ON DELETE CASCADE,
    role       TEXT  NOT NULL CHECK (role IN ('owner', 'reader', 'sender')),
    PRIMARY KEY (mailbox_id, key_hash)
);
CREATE INDEX mailbox_grants_by_key ON mailbox_grants (key_hash);

-- One row per receiving device, by a random id that means nothing outside this mailbox.
-- A message is deleted once every reader has acknowledged it (R11.9b).
CREATE TABLE mailbox_readers (
    mailbox_id BYTEA  NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    reader_id  BYTEA  NOT NULL CHECK (length(reader_id) = 16),
    acked_seq  BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, reader_id)
);

-- Encrypted, signed sync messages waiting to be fetched. Kept at most 30 days (R11.9b).
CREATE TABLE messages (
    mailbox_id BYTEA       NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    seq        BIGINT      NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    body       BYTEA       NOT NULL,
    PRIMARY KEY (mailbox_id, seq)
);
CREATE INDEX messages_by_age ON messages (created_at);

-- Invites (R11.2). Stored by a hash of the invite token; the link's secret never reaches the server.
CREATE TABLE invites (
    token_hash       BYTEA       PRIMARY KEY CHECK (length(token_hash) = 32),
    creator_key_hash BYTEA       NOT NULL REFERENCES access_keys (key_hash) ON DELETE CASCADE,
    state            TEXT        NOT NULL CHECK (state IN ('open', 'requested', 'approved')),
    expires_at       TIMESTAMPTZ NOT NULL,
    join_request     BYTEA,      -- encrypted by the joining phone
    approval         BYTEA       -- encrypted by the inviter's phone
);
CREATE INDEX invites_by_expiry ON invites (expires_at);
