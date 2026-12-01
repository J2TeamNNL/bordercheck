-- Targeted requests reuse the approval queue. An empty target identifies a
-- whole-check waiver. A NULL approval deadline is permanent only after approval.
ALTER TABLE waiver_requests ADD COLUMN target_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE waiver_requests ADD COLUMN target_id TEXT NOT NULL DEFAULT '';
ALTER TABLE waiver_requests ADD COLUMN approved_until TEXT;
ALTER TABLE waiver_requests ADD COLUMN revoked_at TEXT;
-- Who revoked an approved exception, and the note they left for the person.
ALTER TABLE waiver_requests ADD COLUMN revoked_by TEXT;
ALTER TABLE waiver_requests ADD COLUMN revoke_note TEXT NOT NULL DEFAULT '';
CREATE INDEX waiver_requests_browser_exceptions
  ON waiver_requests (install_id, approved_until)
  WHERE target_kind <> '' AND status = 'approved' AND revoked_at IS NULL;
