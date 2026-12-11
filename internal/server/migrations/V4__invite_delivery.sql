-- SPDX-License-Identifier: AGPL-3.0-or-later
-- The joiner's phone now confirms it has the approval before the invite is deleted, so an answer lost on
-- the way can be fetched again. delivered_at is when the approval was first sent: an approval nobody
-- confirms is deleted an hour after that (ApprovalPickupTime), instead of waiting out the 72 hours.
ALTER TABLE invites ADD COLUMN delivered_at TIMESTAMPTZ;
