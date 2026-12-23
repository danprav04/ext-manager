-- Phase 2 unified D1 schema for ext-manager (Unified Tool & Extension Manager).
-- All emails are stored lower(trim()) and all timestamps are unix epoch seconds (INTEGER).

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL CHECK (email = lower(email)),
  name TEXT,
  avatar_url TEXT,
  role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
  created_at INTEGER NOT NULL,
  last_login_at INTEGER,
  sessions_revoked_at INTEGER
);

CREATE TABLE IF NOT EXISTS catalog_items (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN ('chrome_extension', 'utility_app')),
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '0.0.0',
  icon_url TEXT,
  homepage_url TEXT,
  is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
  is_public_to_team INTEGER NOT NULL DEFAULT 0 CHECK (is_public_to_team IN (0, 1)),
  allow_downgrade INTEGER NOT NULL DEFAULT 0 CHECK (allow_downgrade IN (0, 1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_catalog_items_type
  ON catalog_items(type);

CREATE TABLE IF NOT EXISTS chrome_extension_meta (
  item_id TEXT PRIMARY KEY REFERENCES catalog_items(id) ON DELETE CASCADE,
  update_xml_url TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS item_artifacts (
  id TEXT PRIMARY KEY,
  item_id TEXT NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
  platform TEXT NOT NULL CHECK (platform IN ('win-x64', 'win-arm64', 'linux-x64', 'linux-arm64')),
  strategy TEXT NOT NULL CHECK (strategy IN ('portable_archive', 'single_binary', 'installer', 'package_manager')),
  version TEXT NOT NULL,
  url TEXT,
  sha256 TEXT,
  size_bytes INTEGER,
  filename TEXT,
  archive_format TEXT CHECK (archive_format IS NULL OR archive_format IN ('zip', 'tar.gz')),
  entrypoint TEXT,
  launch_args_json TEXT NOT NULL DEFAULT '[]',
  installer_kind TEXT CHECK (installer_kind IS NULL OR installer_kind IN ('msi', 'exe', 'deb')),
  deb_package TEXT,
  pm_kind TEXT CHECK (pm_kind IS NULL OR pm_kind IN ('winget', 'flatpak', 'apt')),
  pm_package_id TEXT,
  pm_version TEXT,
  create_shortcut INTEGER NOT NULL DEFAULT 0 CHECK (create_shortcut IN (0, 1)),
  cli_shim_name TEXT,
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (item_id, platform)
);

CREATE INDEX IF NOT EXISTS idx_item_artifacts_item_id
  ON item_artifacts(item_id);

CREATE TABLE IF NOT EXISTS item_access (
  email TEXT NOT NULL CHECK (email = lower(email)),
  item_id TEXT NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
  granted_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (email, item_id)
);

CREATE INDEX IF NOT EXISTS idx_item_access_item_id
  ON item_access(item_id);

CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  scope TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  key_version INTEGER NOT NULL DEFAULT 1,
  description TEXT NOT NULL DEFAULT '',
  tool_readable INTEGER NOT NULL DEFAULT 0 CHECK (tool_readable IN (0, 1)),
  updated_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (scope, name)
);

CREATE INDEX IF NOT EXISTS idx_secrets_scope
  ON secrets(scope);

CREATE TABLE IF NOT EXISTS tool_tokens (
  token_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL CHECK (email = lower(email)),
  item_id TEXT NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
  uses INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tool_tokens_email
  ON tool_tokens(email);

CREATE INDEX IF NOT EXISTS idx_tool_tokens_expires_at
  ON tool_tokens(expires_at);

CREATE TABLE IF NOT EXISTS companion_releases (
  platform TEXT PRIMARY KEY CHECK (platform IN ('win-x64', 'win-arm64', 'linux-x64', 'linux-arm64')),
  version TEXT NOT NULL,
  url TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER,
  release_notes TEXT NOT NULL DEFAULT '',
  updated_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_email TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  ip TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
  ON audit_logs(created_at);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_email
  ON audit_logs(actor_email);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action
  ON audit_logs(action);

CREATE INDEX IF NOT EXISTS idx_audit_logs_target_type
  ON audit_logs(target_type);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL CHECK (email = lower(email)),
  client TEXT NOT NULL CHECK (client IN ('web', 'extension')),
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  auth_time INTEGER NOT NULL,
  user_agent TEXT,
  ip TEXT
);

CREATE INDEX IF NOT EXISTS idx_sessions_email
  ON sessions(email);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at
  ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS oauth_states (
  state_hash TEXT PRIMARY KEY,
  code_verifier TEXT NOT NULL,
  nonce TEXT NOT NULL,
  client TEXT NOT NULL CHECK (client IN ('web', 'extension')),
  ext_code_challenge TEXT,
  is_reauth INTEGER NOT NULL DEFAULT 0 CHECK (is_reauth IN (0, 1)),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_states_expires_at
  ON oauth_states(expires_at);

CREATE TABLE IF NOT EXISTS auth_handoffs (
  code_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL CHECK (email = lower(email)),
  ext_code_challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_handoffs_expires_at
  ON auth_handoffs(expires_at);
