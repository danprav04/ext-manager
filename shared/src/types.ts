/**
 * Shared API, ticket, and native-messaging contracts (v2 — Unified Tool & Extension Manager).
 * Single source of truth for backend, admin-web, and extension.
 * Companion mirrors the validation & ticket/native schemas in Python.
 * All timestamps are unix epoch SECONDS. All emails are normalized lowercase.
 */

export type Role = 'admin' | 'user';
export const APPROVAL_STATUSES = ['pending', 'approved'] as const;
export type ApprovalStatus = (typeof APPROVAL_STATUSES)[number];
export type ClientKind = 'web' | 'extension';

export const ITEM_TYPES = ['chrome_extension', 'utility_app', 'android_app'] as const;
export type CatalogItemType = (typeof ITEM_TYPES)[number];

export const PLATFORMS = ['win-x64', 'win-arm64', 'linux-x64', 'linux-arm64'] as const;
export type Platform = (typeof PLATFORMS)[number];

export const INSTALL_STRATEGIES = [
  'portable_archive',
  'single_binary',
  'installer',
  'package_manager',
] as const;
export type InstallStrategy = (typeof INSTALL_STRATEGIES)[number];

export const ARCHIVE_FORMATS = ['zip', 'tar.gz'] as const;
export type ArchiveFormat = (typeof ARCHIVE_FORMATS)[number];

export const INSTALLER_KINDS = ['msi', 'exe', 'deb'] as const;
export type InstallerKind = (typeof INSTALLER_KINDS)[number];

export const PACKAGE_MANAGER_KINDS = ['winget', 'flatpak', 'apt'] as const;
export type PackageManagerKind = (typeof PACKAGE_MANAGER_KINDS)[number];

export const TICKET_OPS = ['install', 'update', 'uninstall'] as const;
export type TicketOp = (typeof TICKET_OPS)[number];

// ---------- Errors ----------
export interface ApiError {
  error: { code: ApiErrorCode; message: string };
}

export type ApiErrorCode =
  | 'BAD_REQUEST'
  | 'VALIDATION_FAILED'
  | 'UNAUTHENTICATED'
  | 'FORBIDDEN'
  | 'ACCOUNT_PENDING'
  | 'REAUTH_REQUIRED'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'LAST_ADMIN'
  | 'PAYLOAD_TOO_LARGE'
  | 'RATE_LIMITED'
  | 'UPSTREAM_ERROR'
  | 'INTERNAL';

// ---------- Auth & Sessions ----------
export interface User {
  id: string;
  email: string;
  name: string | null;
  avatar_url: string | null;
  role: Role;
  approval_status: ApprovalStatus;
  approved_by: string | null;
  approved_at: number | null;
  created_at: number;
  last_login_at: number | null;
}

export interface MeResponse {
  user: User;
  session: {
    id: string;
    client: ClientKind;
    expires_at: number;
    auth_time: number;
    reauth_valid_until: number;
  };
  config: {
    r2_public_host: string | null;
    allowed_github_owners: string[];
    manager_extension_id?: string | null;
  };
}

export interface SessionSummary {
  id: string;
  email: string;
  client: ClientKind;
  created_at: number;
  last_seen_at: number;
  expires_at: number;
  auth_time: number;
  user_agent: string | null;
  ip: string | null;
  is_current: boolean;
}

export interface AuthTokenRequest {
  code: string;
  code_verifier: string;
}

export interface AuthTokenResponse {
  token: string;
  token_type: 'Bearer';
  expires_at: number;
  user: User;
}

// ---------- Unified Catalog (Chrome Extensions + Utility Apps) ----------
export interface ItemArtifact {
  id: string;
  item_id: string;
  platform: Platform;
  strategy: InstallStrategy;
  version: string;
  url: string | null;
  sha256: string | null;
  size_bytes: number | null;
  filename: string | null;
  archive_format: ArchiveFormat | null;
  entrypoint: string | null;
  launch_args: string[];
  installer_kind: InstallerKind | null;
  deb_package: string | null;
  pm_kind: PackageManagerKind | null;
  pm_package_id: string | null;
  pm_version: string | null;
  create_shortcut: boolean;
  cli_shim_name: string | null;
  updated_by: string;
  updated_at: number;
}

export interface ItemArtifactInput {
  platform: Platform;
  strategy: InstallStrategy;
  version: string;
  url?: string | null;
  sha256?: string | null;
  size_bytes?: number | null;
  filename?: string | null;
  archive_format?: ArchiveFormat | null;
  entrypoint?: string | null;
  launch_args?: string[];
  installer_kind?: InstallerKind | null;
  deb_package?: string | null;
  pm_kind?: PackageManagerKind | null;
  pm_package_id?: string | null;
  pm_version?: string | null;
  create_shortcut?: boolean;
  cli_shim_name?: string | null;
}

export interface CatalogItem {
  id: string;
  type: CatalogItemType;
  name: string;
  description: string;
  version: string;
  icon_url: string | null;
  homepage_url: string | null;
  update_xml_url: string | null; // non-null when type === 'chrome_extension'
  crx_url?: string | null; // optional direct .crx download URL for chrome_extension
  package_name?: string | null; // optional Android applicationId for android_app
  apk_url?: string | null; // optional direct .apk download URL for android_app
  apk_sha256?: string | null; // optional SHA-256 hex digest for android_app APK
  apk_size_bytes?: number | null; // optional APK file size in bytes
  apk_filename?: string | null; // optional safe APK filename
  play_store_url?: string | null; // optional Google Play or store URL for android_app
  min_android_version?: string | null; // optional minimum Android version label
  is_active: boolean;
  is_public_to_team: boolean;
  allow_downgrade: boolean;
  artifacts: ItemArtifact[]; // empty when type !== 'utility_app'
  created_at: number;
  updated_at: number;
  policy_sync?: ChromePolicyInlineSyncStatus;
}

export interface UserCatalogItem {
  id: string;
  type: CatalogItemType;
  name: string;
  description: string;
  version: string;
  icon_url: string | null;
  homepage_url: string | null;
  update_xml_url: string | null;
  crx_url?: string | null;
  package_name?: string | null;
  apk_url?: string | null;
  apk_sha256?: string | null;
  apk_size_bytes?: number | null;
  apk_filename?: string | null;
  play_store_url?: string | null;
  min_android_version?: string | null;
  allow_downgrade: boolean;
  artifacts: ItemArtifact[];
  access: 'team' | 'granted' | 'admin';
  /** True if at least one tool_readable secret is available for this item (or global). */
  has_tool_secrets: boolean;
}

export interface ExtensionManualPackage {
  item_id: string;
  version: string | null;
  source: 'cws' | 'zip' | 'release' | 'update_xml';
  download_url: string | null;
  filename: string | null;
  size_bytes: number | null;
  sha256: string | null;
  release_url: string | null;
  cws_url: string | null;
}

export interface CatalogItemInput {
  id: string;
  type: CatalogItemType;
  name: string;
  description?: string;
  version?: string;
  icon_url?: string | null;
  homepage_url?: string | null;
  update_xml_url?: string | null;
  crx_url?: string | null;
  package_name?: string | null;
  apk_url?: string | null;
  apk_sha256?: string | null;
  apk_size_bytes?: number | null;
  apk_filename?: string | null;
  play_store_url?: string | null;
  min_android_version?: string | null;
  is_active?: boolean;
  is_public_to_team?: boolean;
  allow_downgrade?: boolean;
  artifacts?: ItemArtifactInput[];
}

export type CatalogItemUpdate = Partial<Omit<CatalogItemInput, 'id' | 'type'>>;

// ---------- Signed Install Tickets (Ed25519) ----------
export const TICKET_DOMAIN_PREFIX = 'extmgr-ticket-v1\n' as const;

export interface InstallTicketRequest {
  platform: Platform;
  op: TicketOp;
}

export interface SignedTicketEnvelope {
  /** base64url (unpadded) UTF-8 JSON of InstallTicketPayload or CompanionUpdateTicketPayload */
  payload_b64: string;
  /** base64url (unpadded) 64-byte Ed25519 signature over UTF-8(TICKET_DOMAIN_PREFIX + payload_b64) */
  sig_b64: string;
  kid: string;
}

export interface TicketArtifactDescriptor {
  strategy: InstallStrategy;
  version: string;
  url: string | null;
  sha256: string | null;
  size_bytes: number | null;
  filename: string | null;
  archive_format: ArchiveFormat | null;
  entrypoint: string | null;
  launch_args: string[];
  installer_kind: InstallerKind | null;
  deb_package: string | null;
  pm_kind: PackageManagerKind | null;
  pm_package_id: string | null;
  pm_version: string | null;
  create_shortcut: boolean;
  cli_shim_name: string | null;
}

export interface InstallTicketPayload {
  v: 1;
  kind: 'item';
  kid: string;
  jti: string;
  iat: number;
  exp: number;
  sub: string;
  op: TicketOp;
  platform: Platform;
  allow_downgrade: boolean;
  item: {
    id: string;
    type: CatalogItemType;
    name: string;
    version: string;
  };
  chrome?: {
    update_xml_url: string;
  };
  artifact?: TicketArtifactDescriptor;
}

export interface CompanionUpdateTicketPayload {
  v: 1;
  kind: 'companion_update';
  kid: string;
  jti: string;
  iat: number;
  exp: number;
  sub: string;
  platform: Platform;
  version: string;
  url: string;
  sha256: string;
  size_bytes: number | null;
}

// ---------- Companion Releases ----------
export interface CompanionRelease {
  platform: Platform;
  version: string;
  url: string;
  sha256: string;
  size_bytes: number | null;
  release_notes: string;
  updated_by: string;
  updated_at: number;
}

export interface CompanionReleaseInput {
  version: string;
  url: string;
  sha256: string;
  size_bytes?: number | null;
  release_notes?: string;
}

// ---------- Access Control ----------
export interface AccessGrant {
  email: string;
  item_id: string;
  granted_by: string;
  created_at: number;
}

export interface AccessChangeRequest {
  email: string;
  item_ids: string[]; // 1..200
}

export interface AccessChangeResponse {
  changed: number;
}

export interface UserSummary {
  email: string;
  name: string | null;
  avatar_url: string | null;
  role: Role;
  approval_status: ApprovalStatus;
  approved_by: string | null;
  approved_at: number | null;
  has_logged_in: boolean;
  last_login_at: number | null;
  active_session_count: number;
  granted_item_ids: string[];
}

export interface RoleChangeRequest {
  role: Role;
}

export interface ApprovalChangeRequest {
  approval_status: ApprovalStatus;
}

// ---------- Secrets & Tool-Scoped Secret Tokens ----------
export type SecretScope = 'global' | string; // 'global' or a catalog_items.id

export interface SecretMetadata {
  id: string;
  name: string;
  scope: SecretScope;
  description: string;
  tool_readable: boolean;
  key_version: number;
  updated_by: string;
  created_at: number;
  updated_at: number;
  masked: '••••••••';
}

export interface SecretCreate {
  name: string;
  scope: SecretScope;
  value: string;
  description?: string;
  tool_readable?: boolean;
}

export interface SecretUpdate {
  name?: string;
  scope?: SecretScope;
  value?: string;
  description?: string;
  tool_readable?: boolean;
}

export interface SecretRevealResponse {
  id: string;
  name: string;
  scope: SecretScope;
  value: string;
}

export interface ToolTokenResponse {
  token: string;
  token_type: 'Bearer';
  item_id: string;
  expires_at: number;
}

export interface ToolSecretsResponse {
  item_id: string;
  secrets: Array<{
    name: string;
    scope: SecretScope;
    value: string;
  }>;
}

// ---------- GitHub Release Auto-Importer ----------
export interface GitHubImportRequest {
  /** "owner/repo" or full https://github.com/owner/repo(/releases/tag/...) URL */
  repo: string;
  /** Release tag; omit to fetch the latest release */
  tag?: string;
}

export interface ImportedGitHubAsset {
  filename: string;
  url: string;
  size_bytes: number;
  detected_platform: Platform | null;
  detected_strategy: InstallStrategy | null;
  detected_archive_format: ArchiveFormat | null;
  detected_installer_kind: InstallerKind | null;
  sha256: string | null;
  sha256_source: 'checksums_file' | 'github_digest' | 'none';
}

export interface GitHubImportResult {
  repo: string;
  tag: string;
  release_url: string;
  release_name: string;
  published_at: string | null;
  suggested_type: CatalogItemType;
  suggested_version: string;
  suggested_description: string;
  update_xml_url: string | null;
  crx_url?: string | null;
  apk_url?: string | null;
  apk_filename?: string | null;
  apk_size_bytes?: number | null;
  apk_sha256?: string | null;
  apk_sha256_source?: 'checksums_file' | 'github_digest' | 'none';
  checksums_file: string | null;
  assets: ImportedGitHubAsset[];
}

export interface ComputeSha256Request {
  url: string;
}

export interface ComputeSha256Response {
  url: string;
  sha256: string;
  size_bytes: number;
  source: 'server_tofu';
}

// ---------- Chrome Enterprise Core (CBCM) Cloud Policy Sync ----------
export interface ChromePolicyInlineSyncStatus {
  attempted: boolean;
  ok: boolean;
  synced_count?: number;
  error?: string;
}

export interface ChromePolicyStatus {
  connected: boolean;
  uses_dedicated_admin_oauth: boolean;
  oauth_redirect_uri: string;
  customer_id: string;
  org_unit_id: string | null;
  org_unit_name: string | null;
  admin_email: string | null;
  auto_sync: boolean;
  install_sources: string[];
  unified_update_xml_url: string;
  active_extension_count: number;
  last_sync_at: number | null;
  last_sync_status: 'ok' | 'error' | null;
  last_sync_error: string | null;
  last_synced_count: number;
  connected_by: string | null;
  connected_at: number | null;
}

export interface ChromePolicyConfigUpdate {
  org_unit_id?: string | null;
  org_unit_name?: string | null;
  customer_id?: string;
  auto_sync?: boolean;
}

export interface ChromePolicyOrgUnit {
  org_unit_id: string;
  name: string;
  org_unit_path: string;
}

export interface ChromePolicyOrgUnitsResponse {
  org_units: ChromePolicyOrgUnit[];
  directory_api_available: boolean;
  hint?: string;
}

export interface ChromePolicySyncResult {
  ok: boolean;
  synced_extension_ids: string[];
  install_sources: string[];
  org_unit_id: string;
  synced_at: number;
  error?: string;
}

// ---------- Audit ----------
export const AUDIT_ACTIONS = [
  'auth.login',
  'auth.reauth',
  'auth.logout',
  'session.revoke',
  'session.revoke_all',
  'user.auto_promote',
  'user.role_change',
  'user.approve',
  'user.revoke_approval',
  'user.delete',
  'item.create',
  'item.update',
  'item.delete',
  'artifact.upsert',
  'artifact.delete',
  'ticket.issue',
  'companion_release.upsert',
  'companion_release.delete',
  'companion.update_ticket',
  'access.grant',
  'access.revoke',
  'secret.create',
  'secret.update',
  'secret.rotate',
  'secret.reveal',
  'secret.tool_token',
  'secret.tool_fetch',
  'secret.delete',
  'github.import',
  'chrome_policy.connect',
  'chrome_policy.disconnect',
  'chrome_policy.update',
  'chrome_policy.sync',
] as const;
export type AuditAction = (typeof AUDIT_ACTIONS)[number];

export const AUDIT_TARGET_TYPES = [
  'user',
  'item',
  'artifact',
  'access',
  'secret',
  'session',
  'companion_release',
  'github',
  'chrome_policy',
] as const;
export type AuditTargetType = (typeof AUDIT_TARGET_TYPES)[number];

export interface AuditLog {
  id: number;
  actor_email: string;
  action: AuditAction;
  target_type: AuditTargetType;
  target_id: string | null;
  metadata: Record<string, unknown>;
  ip: string | null;
  created_at: number;
}

export interface AuditLogQuery {
  actor?: string;
  action?: AuditAction;
  target_type?: AuditTargetType;
  since?: number;
  until?: number;
  cursor?: string;
  limit?: number;
}

export interface AuditLogPage {
  items: AuditLog[];
  next_cursor: string | null;
}

// ---------- Native Messaging Protocol v2 (extension <-> companion) ----------
export const NATIVE_HOST_NAME = 'com.extmanager.host' as const;

export const NATIVE_ERROR_CODES = [
  'INVALID_REQUEST',
  'INVALID_EXTENSION_ID',
  'INVALID_UPDATE_URL',
  'INVALID_TICKET',
  'SIGNATURE_INVALID',
  'TICKET_EXPIRED',
  'TICKET_REPLAYED',
  'DOWNGRADE_BLOCKED',
  'CONSENT_DENIED',
  'CONSENT_UI_UNAVAILABLE',
  'DOWNLOAD_FAILED',
  'REDIRECT_BLOCKED',
  'HASH_MISMATCH',
  'ARCHIVE_UNSAFE',
  'ELEVATION_DENIED',
  'ELEVATION_UNAVAILABLE',
  'POLICY_WRITE_FAILED',
  'INSTALL_FAILED',
  'LAUNCH_FAILED',
  'NOT_INSTALLED',
  'BUSY',
  'UNSUPPORTED_PLATFORM',
  'INTERNAL',
] as const;
export type NativeErrorCode = (typeof NATIVE_ERROR_CODES)[number];

export interface InstalledAppRecord {
  id: string;
  name: string;
  version: string;
  platform: Platform;
  strategy: InstallStrategy;
  installPath: string;
  entrypoint: string | null;
  launchArgs: string[];
  sha256: string | null;
  shortcuts: string[];
  shims: string[];
  pmKind: PackageManagerKind | null;
  pmPackageId: string | null;
  installerKind: InstallerKind | null;
  debPackage: string | null;
  installedAt: number;
  updatedAt: number;
}

export type NativeProgressStage =
  | 'verifying'
  | 'consent'
  | 'downloading'
  | 'hashing'
  | 'installing'
  | 'finalizing';

export type NativeRequest =
  | { action: 'ping'; reqId?: string }
  | { action: 'list'; reqId?: string }
  | { action: 'state'; reqId?: string }
  | { action: 'execute'; reqId?: string; ticket: SignedTicketEnvelope }
  | {
      action: 'uninstall_revoked';
      reqId?: string;
      itemId: string;
      itemType: CatalogItemType;
    }
  | {
      action: 'launch';
      reqId?: string;
      itemId: string;
      apiBaseUrl?: string;
      toolToken?: string;
    }
  | { action: 'open_folder'; reqId?: string; itemId: string }
  | { action: 'logs'; reqId?: string; limit?: number }
  | { action: 'self_update'; reqId?: string; ticket: SignedTicketEnvelope };

export interface NativePingResponse {
  ok: true;
  action: 'ping';
  reqId?: string;
  version: string;
  os: 'windows' | 'linux' | 'other';
  arch: 'x64' | 'arm64' | 'other';
  platform: Platform | null;
  policyWritable: boolean;
  managedDir: string;
  consentUi: 'win32' | 'zenity' | 'kdialog' | 'tkinter' | 'none';
  polkitAgent: boolean | null;
  chromeVariant: 'chrome' | 'chromium' | 'flatpak' | 'snap' | 'unknown';
  keyIds: string[];
}

export interface NativeProgressEvent {
  ok: true;
  event: 'progress';
  reqId?: string;
  stage: NativeProgressStage;
  percent?: number;
  message: string;
}

export type NativeResponse =
  | NativePingResponse
  | NativeProgressEvent
  | {
      ok: true;
      action: 'list';
      reqId?: string;
      entries: { extensionId: string; updateUrl: string }[];
    }
  | {
      ok: true;
      action: 'state';
      reqId?: string;
      apps: InstalledAppRecord[];
      managedExtensions: string[];
    }
  | {
      ok: true;
      action: 'execute';
      reqId?: string;
      itemId: string;
      itemType: CatalogItemType;
      op: TicketOp;
      changed: boolean;
      version?: string;
      installPath?: string;
      requiresPolicyReload?: boolean;
    }
  | {
      ok: true;
      action: 'uninstall_revoked';
      reqId?: string;
      itemId: string;
      itemType: CatalogItemType;
      changed: boolean;
    }
  | { ok: true; action: 'launch'; reqId?: string; itemId: string; pid?: number }
  | { ok: true; action: 'open_folder'; reqId?: string; itemId: string }
  | { ok: true; action: 'logs'; reqId?: string; lines: string[] }
  | { ok: true; action: 'self_update'; reqId?: string; version: string; changed: boolean }
  | { ok: false; reqId?: string; error: NativeErrorCode; message: string };
