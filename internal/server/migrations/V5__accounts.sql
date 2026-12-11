-- SPDX-License-Identifier: AGPL-3.0-or-later
-- API version 2: accounts, devices and the web portal (SRS R12; docs/cloud-api.md).
-- Version 1 was never released, so its tables are replaced rather than migrated: nothing moves across.
-- The server still holds no real names, email addresses, phone numbers, passwords or planning data. With an
-- account it holds a username chosen by the user, hashes of keys derived from the password, the encrypted
-- keyring, the account's devices, and a 30-day sign-in history with IP addresses (R12.4d).

DROP TABLE IF EXISTS invites, messages, mailbox_readers, mailbox_grants, mailboxes, backups, access_keys CASCADE;

-- Accounts (R12.1, R12.2). Deleted at once by their owner (R12.7) or after 12 months unused.
CREATE TABLE accounts (
    id                BYTEA       PRIMARY KEY CHECK (length(id) = 16),
    username          TEXT        NOT NULL CHECK (username ~ '^[A-Za-z0-9_]{3,30}$'), -- as typed at sign-up
    username_lower    TEXT        NOT NULL UNIQUE,                                     -- for comparing
    login_hash        BYTEA       NOT NULL CHECK (length(login_hash) = 32),            -- SHA-256(loginKey)
    recovery_hash     BYTEA       NOT NULL CHECK (length(recovery_hash) = 32),         -- SHA-256(recoveryLoginKey)
    wrapped_password  BYTEA       NOT NULL, -- the account key, encrypted with a key from the password
    wrapped_recovery  BYTEA       NOT NULL, -- the account key, encrypted with a key from the recovery code
    keyring           BYTEA       NOT NULL, -- encrypted with the account key
    keyring_version   BIGINT      NOT NULL,
    require_approval  BOOLEAN     NOT NULL DEFAULT false, -- R12.5
    created_on        DATE        NOT NULL,
    last_used_on      DATE        NOT NULL
);

-- A SHA-256 hash of each device key. The key itself never reaches the database.
--   account: a device signed into an account, with its id, name and platform (R12.4)
--   key    : a viewer's device key, or an inbox send key; it opens only the mailboxes granted to it
CREATE TABLE access_keys (
    key_hash     BYTEA       PRIMARY KEY CHECK (length(key_hash) = 32),
    kind         TEXT        NOT NULL CHECK (kind IN ('account', 'key')),
    account_id   BYTEA       REFERENCES accounts (id) ON DELETE CASCADE,
    device_id    BYTEA       CHECK (length(device_id) = 16),
    device_name  TEXT,
    platform     TEXT        CHECK (platform IN ('android', 'ios', 'other')),
    signed_in_at TIMESTAMPTZ,
    last_used_on DATE        NOT NULL,
    CHECK ((kind = 'account') = (account_id IS NOT NULL)),
    CHECK ((kind = 'account') = (device_id IS NOT NULL AND device_name IS NOT NULL AND platform IS NOT NULL
                                 AND signed_in_at IS NOT NULL))
);
CREATE UNIQUE INDEX access_keys_device ON access_keys (account_id, device_id);

-- Each sign-in to an account, for the account's owner to check (R12.4d). Kept 30 days.
CREATE TABLE sign_ins (
    account_id BYTEA       NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    at         TIMESTAMPTZ NOT NULL,
    ip         TEXT        NOT NULL,
    via        TEXT        NOT NULL -- the device's name, or "web portal"
);
CREATE INDEX sign_ins_by_account ON sign_ins (account_id, at DESC);
CREATE INDEX sign_ins_by_age ON sign_ins (at);

-- Sign-ins waiting for approval on a signed-in device (R12.5). Kept until answered and collected, or 10 minutes.
CREATE TABLE approvals (
    id               BYTEA       PRIMARY KEY CHECK (length(id) = 16),
    token_hash       BYTEA       NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    account_id       BYTEA       NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    kind             TEXT        NOT NULL CHECK (kind IN ('device', 'portal')),
    code             TEXT        NOT NULL,
    ip               TEXT        NOT NULL,
    device_id        BYTEA,
    device_key_hash  BYTEA,
    device_name      TEXT,
    platform         TEXT,
    approved         BOOLEAN     NOT NULL DEFAULT false,
    expires_at       TIMESTAMPTZ NOT NULL
);

-- Web portal sessions (R12.8e), by a hash of the cookie's token.
CREATE TABLE portal_sessions (
    token_hash   BYTEA       PRIMARY KEY CHECK (length(token_hash) = 32),
    account_id   BYTEA       NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    created_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ NOT NULL
);

-- Encrypted cloud backups (R11.7), per account. Only the 3 newest are kept (R11.9a). The data is a large
-- object, deleted with its row (trigger below).
CREATE TABLE backups (
    id             UUID        PRIMARY KEY,
    seq            BIGSERIAL   NOT NULL, -- internal ordering only, never returned
    account_id     BYTEA       NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_name    TEXT        NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL,
    size_bytes     INTEGER     NOT NULL,
    format_version INTEGER     NOT NULL,
    data_oid       OID         NOT NULL
);
CREATE INDEX backups_by_account ON backups (account_id, seq DESC);
CREATE TRIGGER backups_unlink_data AFTER DELETE ON backups
    FOR EACH ROW EXECUTE FUNCTION backups_unlink_data();

-- Sync mailboxes (R11.4b). The id is chosen by the devices, derived from a secret the server never has.
CREATE TABLE mailboxes (
    id           BYTEA       PRIMARY KEY CHECK (length(id) = 32),
    kind         TEXT        NOT NULL CHECK (kind IN ('group', 'vendor', 'inbox')),
    next_seq     BIGINT      NOT NULL DEFAULT 1,
    created_at   TIMESTAMPTZ NOT NULL,
    last_used_on DATE        NOT NULL
);

-- Who may use each mailbox: an account (every device signed into it), or a key. Which roles each kind of
-- mailbox allows is checked by the server (docs/cloud-api.md, Mailboxes).
CREATE TABLE mailbox_grants (
    mailbox_id BYTEA NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    account_id BYTEA REFERENCES accounts (id) ON DELETE CASCADE,
    key_hash   BYTEA REFERENCES access_keys (key_hash) ON DELETE CASCADE,
    role       TEXT  NOT NULL CHECK (role IN ('owner', 'writer', 'reader', 'sender')),
    CHECK ((account_id IS NULL) <> (key_hash IS NULL))
);
CREATE UNIQUE INDEX mailbox_grants_account ON mailbox_grants (mailbox_id, account_id) WHERE account_id IS NOT NULL;
CREATE UNIQUE INDEX mailbox_grants_key ON mailbox_grants (mailbox_id, key_hash) WHERE key_hash IS NOT NULL;
CREATE INDEX mailbox_grants_by_account ON mailbox_grants (account_id);
CREATE INDEX mailbox_grants_by_key ON mailbox_grants (key_hash);

-- One row per receiving device, by a random id that means nothing outside this mailbox. A message is deleted
-- once every reader has acknowledged it (R11.9b). A reader belongs to a device, and goes when it signs out.
CREATE TABLE mailbox_readers (
    mailbox_id      BYTEA  NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    reader_id       BYTEA  NOT NULL CHECK (length(reader_id) = 16),
    device_key_hash BYTEA  NOT NULL REFERENCES access_keys (key_hash) ON DELETE CASCADE,
    acked_seq       BIGINT NOT NULL,
    PRIMARY KEY (mailbox_id, reader_id)
);
CREATE INDEX mailbox_readers_by_device ON mailbox_readers (device_key_hash);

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
    join_request     BYTEA,      -- encrypted by the joining device
    approval         BYTEA,      -- encrypted by the inviter's device
    delivered_at     TIMESTAMPTZ
);
CREATE INDEX invites_by_expiry ON invites (expires_at);
