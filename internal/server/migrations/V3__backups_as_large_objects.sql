-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Backups move from a BYTEA column to PostgreSQL large objects, which the server streams in small chunks,
-- so a 32 MiB backup no longer passes through memory whole. They stay inside the database, deleted in the
-- same transaction as their row.
ALTER TABLE backups ADD COLUMN data_oid OID;
UPDATE backups SET data_oid = lo_from_bytea(0, data);
ALTER TABLE backups ALTER COLUMN data_oid SET NOT NULL;
ALTER TABLE backups DROP COLUMN data;

-- Whenever a backup row goes (kept-5 rule, "Delete all", or its key expiring and cascading), its data goes too.
CREATE FUNCTION backups_unlink_data() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM lo_unlink(OLD.data_oid);
    RETURN OLD;
END
$$;
CREATE TRIGGER backups_unlink_data AFTER DELETE ON backups
    FOR EACH ROW EXECUTE FUNCTION backups_unlink_data();
