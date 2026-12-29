-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Storage limits per account (storage.go): a mailbox's data counts toward the account that made it, whoever
-- else owns it later, so nobody can use up another account's room by granting it a mailbox. NULL for a
-- viewer's inbox, which has no account, and once the account is deleted.
ALTER TABLE mailboxes ADD COLUMN created_by BYTEA REFERENCES accounts (id) ON DELETE SET NULL;

-- Mailboxes made before this didn't record it: they count toward one of their owners.
UPDATE mailboxes m SET created_by = (
    SELECT g.account_id FROM mailbox_grants g
    WHERE g.mailbox_id = m.id AND g.role = 'owner' AND g.account_id IS NOT NULL
    ORDER BY g.account_id LIMIT 1);

CREATE INDEX mailboxes_by_creator ON mailboxes (created_by);
CREATE INDEX invites_by_creator ON invites (creator_key_hash);
