-- User approval gate: newly signed-in Google accounts default to 'pending'
-- and are blocked from all catalog, companion, ticket, secret, and admin endpoints
-- until explicitly approved by an administrator.

ALTER TABLE users
  ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (approval_status IN ('pending', 'approved'));

ALTER TABLE users
  ADD COLUMN approved_by TEXT;

ALTER TABLE users
  ADD COLUMN approved_at INTEGER;

CREATE INDEX IF NOT EXISTS idx_users_approval_status
  ON users(approval_status);

-- Keep existing admins approved so deployments never lock out administrators.
-- Also preserve approval for existing users who already received explicit per-item grants.
-- Any other existing non-admin account remains 'pending' (fail-closed).
UPDATE users
SET approval_status = 'approved',
    approved_by = COALESCE(approved_by, 'system:migration'),
    approved_at = COALESCE(last_login_at, created_at)
WHERE role = 'admin'
   OR EXISTS (SELECT 1 FROM item_access ia WHERE ia.email = users.email);
