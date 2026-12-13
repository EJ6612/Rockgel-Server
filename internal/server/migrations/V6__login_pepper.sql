-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Settings the server keeps about itself. The first is login_pepper_check: once the login and recovery key
-- hashes are keyed with the server's pepper (pepper.go), an HMAC of a fixed label under the pepper, so the
-- server can tell at start-up whether it was given the same pepper. It reveals nothing about the pepper.
CREATE TABLE server_settings (
    setting TEXT  PRIMARY KEY,
    value   BYTEA NOT NULL
);
