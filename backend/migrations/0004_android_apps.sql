-- Support Android apps ('android_app') in catalog_items and add android_app_meta.
-- Because Cloudflare D1 ignores PRAGMA foreign_keys = OFF and ON DELETE CASCADE still fires
-- when dropping a parent table even under PRAGMA defer_foreign_keys = ON, we snapshot and drop
-- referencing child tables BEFORE rebuilding catalog_items, then recreate and restore them verbatim.

PRAGMA defer_foreign_keys = ON;

CREATE TABLE _bak_chrome_extension_meta AS SELECT item_id, update_xml_url, crx_url FROM chrome_extension_meta;
CREATE TABLE _bak_item_artifacts AS SELECT
  id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
  archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
  pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
  updated_by, updated_at
FROM item_artifacts;
CREATE TABLE _bak_item_access AS SELECT email, item_id, granted_by, created_at FROM item_access;
CREATE TABLE _bak_tool_tokens AS SELECT token_hash, email, item_id, uses, created_at, expires_at FROM tool_tokens;

DROP TABLE chrome_extension_meta;
DROP TABLE item_artifacts;
DROP TABLE item_access;
DROP TABLE tool_tokens;

CREATE TABLE catalog_items_new (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN ('chrome_extension', 'utility_app', 'android_app')),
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

INSERT INTO catalog_items_new (
  id, type, name, description, version, icon_url, homepage_url,
  is_active, is_public_to_team, allow_downgrade, created_at, updated_at
)
SELECT
  id, type, name, description, version, icon_url, homepage_url,
  is_active, is_public_to_team, allow_downgrade, created_at, updated_at
FROM catalog_items;

DROP TABLE catalog_items;
ALTER TABLE catalog_items_new RENAME TO catalog_items;

CREATE INDEX IF NOT EXISTS idx_catalog_items_type
  ON catalog_items(type);

CREATE TABLE chrome_extension_meta (
  item_id TEXT PRIMARY KEY REFERENCES catalog_items(id) ON DELETE CASCADE,
  update_xml_url TEXT NOT NULL,
  crx_url TEXT
);

INSERT INTO chrome_extension_meta (item_id, update_xml_url, crx_url)
SELECT item_id, update_xml_url, crx_url FROM _bak_chrome_extension_meta;
DROP TABLE _bak_chrome_extension_meta;

CREATE TABLE item_artifacts (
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

INSERT INTO item_artifacts (
  id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
  archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
  pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
  updated_by, updated_at
)
SELECT
  id, item_id, platform, strategy, version, url, sha256, size_bytes, filename,
  archive_format, entrypoint, launch_args_json, installer_kind, deb_package,
  pm_kind, pm_package_id, pm_version, create_shortcut, cli_shim_name,
  updated_by, updated_at
FROM _bak_item_artifacts;
DROP TABLE _bak_item_artifacts;

CREATE TABLE item_access (
  email TEXT NOT NULL CHECK (email = lower(email)),
  item_id TEXT NOT NULL REFERENCES catalog_items(id) ON DELETE CASCADE,
  granted_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (email, item_id)
);

CREATE INDEX IF NOT EXISTS idx_item_access_item_id
  ON item_access(item_id);

INSERT INTO item_access (email, item_id, granted_by, created_at)
SELECT email, item_id, granted_by, created_at FROM _bak_item_access;
DROP TABLE _bak_item_access;

CREATE TABLE tool_tokens (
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

INSERT INTO tool_tokens (token_hash, email, item_id, uses, created_at, expires_at)
SELECT token_hash, email, item_id, uses, created_at, expires_at FROM _bak_tool_tokens;
DROP TABLE _bak_tool_tokens;

CREATE TABLE IF NOT EXISTS android_app_meta (
  item_id TEXT PRIMARY KEY REFERENCES catalog_items(id) ON DELETE CASCADE,
  package_name TEXT,
  apk_url TEXT,
  apk_sha256 TEXT,
  apk_size_bytes INTEGER,
  apk_filename TEXT,
  play_store_url TEXT,
  min_android_version TEXT
);
