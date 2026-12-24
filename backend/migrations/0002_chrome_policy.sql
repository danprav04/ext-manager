-- Architecture 1: Cloud Allowlist + CWS-style instant click-to-install
-- 1) Optional direct .crx download URL on chrome_extension_meta (falls back to resolving update_xml_url).
ALTER TABLE chrome_extension_meta ADD COLUMN crx_url TEXT;

-- 2) Singleton Google Chrome Policy API connection & sync state (refresh token encrypted with AES-256-GCM).
CREATE TABLE IF NOT EXISTS chrome_policy_config (
  id TEXT PRIMARY KEY CHECK (id = 'default'),
  customer_id TEXT NOT NULL DEFAULT 'my_customer',
  org_unit_id TEXT,
  org_unit_name TEXT,
  admin_email TEXT,
  refresh_token_ciphertext_b64 TEXT,
  refresh_token_iv_b64 TEXT,
  key_version INTEGER NOT NULL DEFAULT 1,
  auto_sync INTEGER NOT NULL DEFAULT 1 CHECK (auto_sync IN (0, 1)),
  last_sync_at INTEGER,
  last_sync_status TEXT,
  last_sync_error TEXT,
  last_synced_count INTEGER NOT NULL DEFAULT 0,
  connected_by TEXT,
  connected_at INTEGER,
  updated_at INTEGER NOT NULL
);

-- 3) Short-lived PKCE/state rows for the 1-click "Connect Google Admin" Chrome Policy OAuth flow.
CREATE TABLE IF NOT EXISTS chrome_policy_oauth_states (
  state_hash TEXT PRIMARY KEY,
  code_verifier TEXT NOT NULL,
  nonce TEXT NOT NULL,
  actor_email TEXT NOT NULL CHECK (actor_email = lower(actor_email)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chrome_policy_oauth_states_expires_at
  ON chrome_policy_oauth_states(expires_at);
