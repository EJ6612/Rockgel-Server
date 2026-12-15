-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The team cloud (SRS R11.7, revision 19) replaces each account's own cloud backups: one encrypted copy of
-- the plan per group mailbox, kept up to date by the team's devices, and the server's daily backups of it.

-- Account backups go. Deleting the rows first lets their trigger unlink the data; dropping the table alone
-- would leave it behind.
DELETE FROM backups;
DROP TABLE backups;
DROP FUNCTION backups_unlink_data();

-- The current copy. The data is a large object, streamed in chunks like the backups were. version goes up by
-- one with each update, so devices can update it with compare-and-swap; epoch is the group epoch it is
-- encrypted for, which the devices send and the server only passes on.
CREATE TABLE team_clouds (
    mailbox_id BYTEA       PRIMARY KEY REFERENCES mailboxes (id) ON DELETE CASCADE,
    version    BIGINT      NOT NULL CHECK (version >= 1),
    epoch      BIGINT      NOT NULL,
    size_bytes BIGINT      NOT NULL,
    data_oid   OID         NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

-- The copy as it stood at the end of each UTC day on which it changed; the 3 newest are kept (R11.7e,
-- R11.9a). A backup shares its large object with the current copy, or with another backup, rather than
-- copying it: day is the day of that copy's last update.
CREATE TABLE team_cloud_backups (
    id         UUID   PRIMARY KEY,
    mailbox_id BYTEA  NOT NULL REFERENCES mailboxes (id) ON DELETE CASCADE,
    day        DATE   NOT NULL,
    version    BIGINT NOT NULL,
    epoch      BIGINT NOT NULL,
    size_bytes BIGINT NOT NULL,
    data_oid   OID    NOT NULL,
    UNIQUE (mailbox_id, day)
);
CREATE INDEX team_cloud_backups_by_oid ON team_cloud_backups (data_oid);
CREATE INDEX team_clouds_by_oid ON team_clouds (data_oid);

-- A large object goes once no current copy or backup uses it: when a row is deleted (an update replacing
-- the copy, a backup past the newest 3, or its mailbox being deleted) or a copy is replaced. The check
-- against pg_largeobject_metadata makes a second unlink of the same data harmless, as when a mailbox's copy
-- and its backups are deleted together.
CREATE FUNCTION team_cloud_unlink_data() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM team_clouds WHERE data_oid = OLD.data_oid)
       AND NOT EXISTS (SELECT 1 FROM team_cloud_backups WHERE data_oid = OLD.data_oid) THEN
        PERFORM lo_unlink(oid) FROM pg_largeobject_metadata WHERE oid = OLD.data_oid;
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER team_clouds_unlink_data AFTER DELETE OR UPDATE OF data_oid ON team_clouds
    FOR EACH ROW EXECUTE FUNCTION team_cloud_unlink_data();
CREATE TRIGGER team_cloud_backups_unlink_data AFTER DELETE ON team_cloud_backups
    FOR EACH ROW EXECUTE FUNCTION team_cloud_unlink_data();
