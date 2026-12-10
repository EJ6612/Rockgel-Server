-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Each phone now has its own access key (docs/sync-protocol.md). A new role lets the Day-of Coordinator's
-- phone send to and read the group mailbox without being able to change who else may use it.
--   writer: send, fetch, acknowledge, manage its own reader ids
ALTER TABLE mailbox_grants DROP CONSTRAINT mailbox_grants_role_check;
ALTER TABLE mailbox_grants ADD CONSTRAINT mailbox_grants_role_check
    CHECK (role IN ('owner', 'writer', 'reader', 'sender'));
